package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

// FormatOptions locate files for reports read by code hosts.
type FormatOptions struct {
	// PathPrefix is the workspace root relative to the repository root ("" when they are the
	// same), with forward slashes: code scanning and GitLab want repository-relative paths.
	PathPrefix string
	// ConfigPath is the configuration file relative to the workspace root; results with no
	// manifest point at it.
	ConfigPath string
	// ToolVersion is the gate's version.
	ToolVersion string
}

func (fo FormatOptions) repoPath(p string) string {
	if p == "" {
		p = fo.ConfigPath
	}
	if p == "" {
		p = DefaultConfigPath
	}
	if fo.PathPrefix != "" && fo.PathPrefix != "." {
		p = path.Join(fo.PathPrefix, p)
	}
	return strings.TrimPrefix(p, "./")
}

// item is one open finding or licence problem, as written to SARIF and Code Quality reports.
type item struct {
	ruleID      string
	title       string
	text        string // one-line description with the fix
	help        string // Markdown help
	severity    string
	cvss        float64
	violated    bool
	fingerprint string
	file        string
	line        int
	url         string
}

// items lists the release's actionable open findings (VEX not_affected/fixed and accepted risks
// left out) and the licence violations, each with its fix.
func (r *Report) items() []item {
	violated := map[string]bool{}
	all := append([]Violation{}, r.Evaluation.Violations...)
	if r.Diff != nil {
		all = append(all, r.Diff.ExistingViolations...)
	}
	for _, v := range all {
		if v.FindingID != "" {
			violated[v.FindingID] = true
		}
	}
	var out []item
	seen := map[string]bool{}
	for _, f := range r.findings {
		if f.Status != "open" || f.Vex.Status == "not_affected" || f.Vex.Status == "fixed" || f.RiskAccepted {
			continue
		}
		pk := packageKey(f.Component.Purl, f.Component.Name)
		fp := sha256.Sum256([]byte(pk + "|" + f.VulnerabilityID))
		if seen[string(fp[:])] {
			continue
		}
		seen[string(fp[:])] = true
		m := r.fixIndex[pk+"@"+f.Component.Version]
		sev := f.Signals.Severity
		if sev == "" {
			sev = "unknown"
		}
		it := item{ruleID: f.VulnerabilityID, severity: sev, violated: violated[f.ID], fingerprint: hex.EncodeToString(fp[:]),
			file: m.Manifest, line: m.Line}
		if f.Signals.Cvss != nil {
			it.cvss = f.Signals.Cvss.Score
		}
		if r.AppURL != "" {
			it.url = FindingURL(r.AppURL, r.OrganizationID, f.ID)
		}
		it.title = f.VulnerabilityID
		if f.Summary != nil && *f.Summary != "" {
			it.title = f.VulnerabilityID + ": " + *f.Summary
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s is affected by %s (severity %s", component(f), f.VulnerabilityID, sev)
		if f.Signals.Kev {
			b.WriteString(", listed in CISA KEV")
		}
		b.WriteString(").")
		mf := MinimumFixedVersion(f.Component.Version, f.FixedVersions)
		if mf != "" {
			fmt.Fprintf(&b, " Fixed in %s.", mf)
		} else {
			b.WriteString(" No fixed version is published yet.")
		}
		if len(m.Commands) > 0 {
			fmt.Fprintf(&b, " Upgrade: %s", strings.Join(m.Commands, " && "))
		} else if m.Snippet != "" {
			fmt.Fprintf(&b, " Change %s (see the gate report).", m.SnippetFile)
		}
		if it.violated {
			b.WriteString(" This finding breaks the policy in .wideowl.yaml.")
		}
		it.text = b.String()
		it.help = remediationHelp(f, m, it.url)
		out = append(out, it)
	}
	for _, v := range all {
		if v.Rule != RuleLicense {
			continue
		}
		fp := sha256.Sum256([]byte("license|" + v.PackageKey + "|" + v.License))
		lic := v.License
		if lic == "" {
			lic = "none declared"
		}
		out = append(out, item{ruleID: "wideowl/license", title: "Licence not allowed by .wideowl.yaml", severity: "medium", violated: true,
			fingerprint: hex.EncodeToString(fp[:]), text: v.Message,
			help: "The component's licence, as declared in the release's SBOM (" + mdCell(lic) + "), breaks `gate.fail_on.licenses` in `.wideowl.yaml`. Replace the component, or change the licence rules after a review."})
	}
	return out
}

func remediationHelp(f Finding, m Remediation, url string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s** in `%s`\n\n", mdCell(f.VulnerabilityID), mdCell(component(f)))
	if f.Summary != nil && *f.Summary != "" {
		fmt.Fprintf(&b, "%s\n\n", mdCell(*f.Summary))
	}
	if m.Package != "" {
		fmt.Fprintf(&b, "%s\n\n", mdCell(remediationTitle(m)))
	}
	if len(m.Commands) > 0 {
		c := strings.Join(m.Commands, "\n")
		fmt.Fprintf(&b, "%ssh\n%s\n%s\n\n", fence(c), c, fence(c))
	}
	if m.Snippet != "" {
		fmt.Fprintf(&b, "In `%s`:\n\n%s\n%s\n%s\n\n", mdCell(m.SnippetFile), fence(m.Snippet), m.Snippet, fence(m.Snippet))
	}
	if m.Note != "" {
		fmt.Fprintf(&b, "%s\n\n", mdCell(m.Note))
	}
	if url != "" {
		fmt.Fprintf(&b, "[Open in WideOwl](%s)\n", url)
	}
	return b.String()
}

// WriteSARIF writes a SARIF 2.1.0 log for GitHub code scanning (and other SARIF consumers).
func WriteSARIF(w io.Writer, r *Report, fo FormatOptions) error {
	type msg struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown,omitempty"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name,omitempty"`
		ShortDescription msg            `json:"shortDescription"`
		Help             msg            `json:"help"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       map[string]any `json:"properties"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type physical struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region region `json:"region"`
	}
	type location struct {
		PhysicalLocation physical `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []location        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
	}
	items := r.items()
	var rules []rule
	index := map[string]int{}
	var results []result
	for _, it := range items {
		ri, ok := index[it.ruleID]
		if !ok {
			props := map[string]any{"tags": []string{"security", "vulnerability", "dependency"}, "precision": "high"}
			if it.ruleID == "wideowl/license" {
				props = map[string]any{"tags": []string{"license", "dependency"}, "precision": "high"}
			} else if it.cvss > 0 {
				props["security-severity"] = strconv.FormatFloat(it.cvss, 'f', 1, 64)
			} else if s, ok := map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}[it.severity]; ok {
				props["security-severity"] = s
			}
			ri = len(rules)
			index[it.ruleID] = ri
			rules = append(rules, rule{ID: it.ruleID, Name: it.ruleID, ShortDescription: msg{Text: truncate(it.title, 1000)},
				Help: msg{Text: it.text, Markdown: it.help}, HelpURI: it.url, Properties: props})
		}
		level := "warning"
		switch {
		case it.violated:
			level = "error"
		case it.severity == "low" || it.severity == "none" || it.severity == "unknown":
			level = "note"
		}
		var loc location
		loc.PhysicalLocation.ArtifactLocation.URI = fo.repoPath(it.file)
		loc.PhysicalLocation.Region.StartLine = max(it.line, 1)
		results = append(results, result{RuleID: it.ruleID, RuleIndex: ri, Level: level, Message: msg{Text: it.text},
			Locations: []location{loc}, PartialFingerprints: map[string]string{"wideowlFinding/v1": it.fingerprint}})
		if len(results) == 5000 {
			break
		}
	}
	if rules == nil {
		rules = []rule{}
	}
	if results == nil {
		results = []result{}
	}
	ver := fo.ToolVersion
	if ver == "" {
		ver = "dev"
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "WideOwl gate", "informationUri": "https://github.com/geomtech/wideowl-gate", "semanticVersion": strings.TrimPrefix(ver, "v"),
				"rules": rules}},
			"automationDetails": map[string]any{"id": "wideowl-gate/" + r.Release.ProductID + "/"},
			"results":           results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// WriteCodeQuality writes a GitLab Code Quality report (a JSON array), shown in merge requests.
func WriteCodeQuality(w io.Writer, r *Report, fo FormatOptions) error {
	type lines struct {
		Begin int `json:"begin"`
	}
	type loc struct {
		Path  string `json:"path"`
		Lines lines  `json:"lines"`
	}
	type issue struct {
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    loc    `json:"location"`
	}
	out := []issue{}
	for _, it := range r.items() {
		sev := map[string]string{"critical": "critical", "high": "major", "medium": "minor"}[it.severity]
		if sev == "" {
			sev = "info"
		}
		if it.violated {
			sev = "blocker"
		}
		out = append(out, issue{Description: truncate(it.text, 2000), CheckName: "wideowl-gate:" + it.ruleID, Fingerprint: it.fingerprint,
			Severity: sev, Location: loc{Path: fo.repoPath(it.file), Lines: lines{Begin: max(it.line, 1)}}})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteJUnit writes a JUnit XML summary: one failed test case per violation, one skipped test case
// per violation already present on the base release (diff mode), and one passing test case when
// the release meets the policy.
func WriteJUnit(w io.Writer, r *Report) error {
	type failure struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Body    string `xml:",chardata"`
	}
	type skipped struct {
		Message string `xml:"message,attr"`
	}
	type testcase struct {
		Name      string   `xml:"name,attr"`
		Classname string   `xml:"classname,attr"`
		Time      string   `xml:"time,attr"`
		Failure   *failure `xml:"failure,omitempty"`
		Skipped   *skipped `xml:"skipped,omitempty"`
	}
	type testsuite struct {
		Name      string     `xml:"name,attr"`
		Tests     int        `xml:"tests,attr"`
		Failures  int        `xml:"failures,attr"`
		Skipped   int        `xml:"skipped,attr"`
		Timestamp string     `xml:"timestamp,attr"`
		Cases     []testcase `xml:"testcase"`
	}
	type testsuites struct {
		XMLName  xml.Name    `xml:"testsuites"`
		Name     string      `xml:"name,attr"`
		Tests    int         `xml:"tests,attr"`
		Failures int         `xml:"failures,attr"`
		Suites   []testsuite `xml:"testsuite"`
	}
	fix := map[string]Remediation{}
	for _, m := range r.Remediations {
		fix[m.Key] = m
	}
	ts := testsuite{Name: "WideOwl gate: " + r.Release.ProductName + " " + r.Release.Version, Timestamp: r.EvaluatedAt.Format("2006-01-02T15:04:05")}
	for _, v := range r.Evaluation.Violations {
		body := v.Message
		if m, ok := fix[v.PackageKey]; ok && v.Rule != RuleLicense {
			body += "\n\n" + remediationTitle(m)
			for _, c := range m.Commands {
				body += "\n  $ " + c
			}
			if m.Snippet != "" {
				body += "\nIn " + m.SnippetFile + ":\n" + m.Snippet
			}
			if m.Note != "" {
				body += "\n" + m.Note
			}
		}
		if v.URL != "" {
			body += "\n" + v.URL
		}
		name := v.Component
		if v.Vuln != "" {
			name = v.Vuln + " in " + v.Component
		}
		if name == "" {
			name = ruleTitles[v.Rule]
		}
		ts.Cases = append(ts.Cases, testcase{Name: name, Classname: "wideowl." + v.Rule, Time: "0",
			Failure: &failure{Message: truncate(v.Message, 500), Type: v.Rule, Body: body}})
		ts.Failures++
	}
	if r.Diff != nil {
		for _, v := range r.Diff.ExistingViolations {
			name := v.Component
			if v.Vuln != "" {
				name = v.Vuln + " in " + v.Component
			}
			ts.Cases = append(ts.Cases, testcase{Name: name, Classname: "wideowl." + v.Rule, Time: "0",
				Skipped: &skipped{Message: "Already in " + r.Diff.Base.Version + ": not enforced in diff mode. " + truncate(v.Message, 400)}})
			ts.Skipped++
		}
	}
	if ts.Failures == 0 {
		ts.Cases = append(ts.Cases, testcase{Name: "The release meets the policy in .wideowl.yaml", Classname: "wideowl.policy", Time: "0"})
	}
	sort.SliceStable(ts.Cases, func(i, j int) bool { return (ts.Cases[i].Failure != nil) && (ts.Cases[j].Failure == nil) })
	ts.Tests = len(ts.Cases)
	doc := testsuites{Name: "WideOwl gate", Tests: ts.Tests, Failures: ts.Failures, Suites: []testsuite{ts}}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
