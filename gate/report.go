package gate

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

var ruleTitles = map[string]string{
	RuleExploitation: "Exploitation signal",
	RuleSeverity:     "Severity threshold",
	RuleOverdue:      "Overdue fix",
	RuleUntriaged:    "Missing VEX triage",
	RuleNoSBOM:       "No SBOM",
	RuleLicense:      "Licence",
}

// WriteText prints a human-readable report.
func WriteText(w io.Writer, r *Report) {
	fmt.Fprintf(w, "WideOwl gate: %s %s\n", r.Release.ProductName, r.Release.Version)
	if d := r.Diff; d != nil {
		fmt.Fprintf(w, "Compared with %s: only new findings and new licence problems can fail (diff mode)\n", d.Base.Version)
	}
	p := r.Policy
	untriaged := "off"
	if p.UntriagedAfterDays != nil {
		untriaged = fmt.Sprintf("after %d days", *p.UntriagedAfterDays)
	}
	fmt.Fprintf(w, "Policy: severity %s, exploitation %s, overdue %s, untriaged %s\n", p.Severity, p.Exploitation, onOff(p.Overdue), untriaged)
	e := r.Evaluation
	label := "Open findings"
	if r.Diff != nil {
		label = "New open findings"
	}
	fmt.Fprintf(w, "%s: %d (%d actionable, %d not affected or fixed per VEX, %d risk accepted)\n",
		label, e.Open, e.Actionable, e.ExcludedByVex, e.RiskAccepted)
	if d := r.Diff; d != nil {
		fmt.Fprintf(w, "Already in %s: %d open findings. Fixed by this change: %d.\n", d.Base.Version, d.ExistingFindings, len(d.Fixed))
	}
	if len(e.Violations) > 0 {
		fmt.Fprintf(w, "\n%d violation(s):\n", len(e.Violations))
		for _, v := range e.Violations {
			fmt.Fprintf(w, "  [%s] %s\n", ruleTitles[v.Rule], v.Message)
			if v.URL != "" {
				fmt.Fprintf(w, "      %s\n", v.URL)
			}
		}
	}
	if fixes := fixesFor(r); len(fixes) > 0 {
		fmt.Fprintf(w, "\nHow to fix:\n")
		for _, m := range fixes {
			fmt.Fprintf(w, "  %s\n", remediationTitle(m))
			for _, c := range m.Commands {
				fmt.Fprintf(w, "      $ %s\n", c)
			}
			if m.Snippet != "" {
				fmt.Fprintf(w, "      In %s:\n", m.SnippetFile)
				for _, l := range strings.Split(m.Snippet, "\n") {
					fmt.Fprintf(w, "        %s\n", l)
				}
			}
			if m.Note != "" {
				fmt.Fprintf(w, "      %s\n", m.Note)
			}
		}
	}
	if d := r.Diff; d != nil && len(d.ExistingViolations) > 0 {
		fmt.Fprintf(w, "\nAlready in %s, not failing in diff mode: %d violation(s)\n", d.Base.Version, len(d.ExistingViolations))
		for i, v := range d.ExistingViolations {
			if i == 20 {
				fmt.Fprintf(w, "  …and %d more\n", len(d.ExistingViolations)-20)
				break
			}
			fmt.Fprintf(w, "  [%s] %s\n", ruleTitles[v.Rule], v.Message)
		}
	}
	if d := r.Diff; d != nil && len(d.Fixed) > 0 {
		fmt.Fprintf(w, "\nFixed by this change:\n")
		for i, f := range d.Fixed {
			if i == 20 {
				fmt.Fprintf(w, "  …and %d more\n", len(d.Fixed)-20)
				break
			}
			fmt.Fprintf(w, "  %s in %s\n", f.Vuln, f.Component)
		}
	}
	for _, s := range r.Warnings {
		fmt.Fprintf(w, "\nWarning: %s\n", s)
	}
	if r.Result == "pass" {
		fmt.Fprintf(w, "\nPASS: no finding breaks the policy.\n")
	} else {
		fmt.Fprintf(w, "\nFAIL: the release breaks the policy (exit code %d).\n", ExitPolicy)
	}
	fmt.Fprintf(w, "%s\n", r.Disclaimer)
}

// fixesFor returns the remediations to show: those of packages with a violation first, then the
// rest, at most 50.
func fixesFor(r *Report) []Remediation {
	broken := map[string]bool{}
	for _, v := range r.Evaluation.Violations {
		if v.Rule != RuleLicense && v.PackageKey != "" {
			broken[v.PackageKey] = true
		}
	}
	var first, rest []Remediation
	for _, m := range r.Remediations {
		if broken[m.Key] {
			first = append(first, m)
		} else {
			rest = append(rest, m)
		}
	}
	out := append(first, rest...)
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// remediationTitle is "lodash 4.17.20 → 4.17.21 (fixes CVE-1, CVE-2; direct dependency)".
func remediationTitle(m Remediation) string {
	var b strings.Builder
	b.WriteString(m.Package)
	if m.FixedVersion != "" {
		fmt.Fprintf(&b, " %s → %s", m.CurrentVersion, m.FixedVersion)
	} else {
		fmt.Fprintf(&b, " %s (no fixed version published)", m.CurrentVersion)
	}
	var parts []string
	if len(m.Fixes) > 0 {
		parts = append(parts, "fixes "+joinMax(m.Fixes, 5))
	}
	if len(m.Unfixed) > 0 {
		parts = append(parts, "no fix yet for "+joinMax(m.Unfixed, 5))
	}
	switch {
	case m.Direct == nil:
	case *m.Direct:
		parts = append(parts, "direct dependency")
	case len(m.Via) > 0:
		parts = append(parts, "via "+strings.Join(m.Via, ", "))
	default:
		parts = append(parts, "transitive dependency")
	}
	if m.Ecosystem != "" {
		parts = append(parts, m.Ecosystem)
	}
	if len(parts) > 0 {
		b.WriteString(" (" + strings.Join(parts, "; ") + ")")
	}
	return b.String()
}

func joinMax(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + fmt.Sprintf(" and %d more", len(s)-n)
}

// WriteJSON prints the report as one JSON document.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteErrorJSON prints a run that ended without an evaluation.
func WriteErrorJSON(w io.Writer, code int, err error) error {
	kind := map[int]string{ExitConfig: "config", ExitAPI: "api", ExitTimeout: "timeout"}[code]
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"result": "error", "exitCode": code, "error": map[string]string{"kind": kind, "message": err.Error()}})
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// escapeData and escapeProperty follow the GitHub Actions workflow command encoding.
func escapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// WriteGitHubAnnotations emits workflow commands: one error per violation (at most 20, then a
// count) and one warning per warning. A violation whose package was found in a manifest is
// annotated on that line, so it shows next to the dependency in the pull request's diff.
func WriteGitHubAnnotations(w io.Writer, r *Report, fo ...FormatOptions) {
	const max = 20
	loc := map[string]Remediation{}
	for _, m := range r.Remediations {
		if m.Manifest != "" && m.Line > 0 {
			loc[m.Key] = m
		}
	}
	for i, v := range r.Evaluation.Violations {
		if i == max {
			fmt.Fprintf(w, "::error title=%s::%s\n", escapeProperty("WideOwl gate"),
				escapeData(fmt.Sprintf("%d more violation(s); see the job summary.", len(r.Evaluation.Violations)-max)))
			break
		}
		where := ""
		if m, ok := loc[v.PackageKey]; ok && len(fo) > 0 {
			where = fmt.Sprintf("file=%s,line=%d,", escapeProperty(fo[0].repoPath(m.Manifest)), m.Line)
		}
		msg := v.Message
		if m, ok := loc[v.PackageKey]; ok && len(m.Commands) > 0 {
			msg += ". Fix: " + strings.Join(m.Commands, " && ")
		}
		fmt.Fprintf(w, "::error %stitle=%s::%s\n", where, escapeProperty("WideOwl gate: "+ruleTitles[v.Rule]), escapeData(msg))
	}
	for _, s := range r.Warnings {
		fmt.Fprintf(w, "::warning title=%s::%s\n", escapeProperty("WideOwl gate"), escapeData(s))
	}
}
