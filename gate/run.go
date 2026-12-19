package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Disclaimer is printed with every result.
const Disclaimer = "A passing gate means this release met the thresholds in your WideOwl configuration when it was evaluated. " +
	"It is not a conformity assessment and does not show compliance with Regulation (EU) 2024/2847 (Cyber Resilience Act)."

// Options configure one gate run.
type Options struct {
	Config    *Config
	Client    *Client
	ReleaseID string // either ReleaseID or Version
	Version   string
	// Now is the clock (tests override it); PollInterval is the delay between summary polls.
	Now          func() time.Time
	PollInterval time.Duration
	// Log receives progress lines (stderr in the CLI); nil discards them.
	Log io.Writer

	// Diff mode: compare with a base release and fail only on what is new. At most one of
	// BaseReleaseID, BaseVersion and BaseLatest (the product's most recent "released" release).
	BaseReleaseID string
	BaseVersion   string
	BaseLatest    bool
	// Workspace is the repository checkout, used to tailor upgrade commands (files are only
	// stat-ed and searched for the package name, never executed).
	Workspace Workspace
	// AppURL is the WideOwl web application's base URL, for links to findings; "" for no links.
	AppURL string
	// MaxComponentPages bounds the component listing (200 per page); default 250.
	MaxComponentPages int
}

// DiffReport compares the evaluated release with its base release.
type DiffReport struct {
	Base ReleaseRef `json:"base"`
	// NewFindings and ExistingFindings split the evaluated release's open findings: only new
	// findings (and new licence problems) can fail the gate in diff mode.
	NewFindings      int `json:"newFindings"`
	ExistingFindings int `json:"existingFindings"`
	// Fixed lists the base release's open findings that the evaluated release no longer has.
	Fixed []FixedFinding `json:"fixed"`
	// ExistingViolations would fail the gate outside diff mode; they are reported, not enforced.
	ExistingViolations []Violation `json:"existingViolations"`
}

// FixedFinding is a vulnerability of the base release that the evaluated release no longer has.
type FixedFinding struct {
	Vuln      string `json:"vulnerabilityId"`
	Component string `json:"component"`
}

// ReleaseRef identifies the evaluated release in a report.
type ReleaseRef struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	ProductID   string `json:"productId"`
	ProductName string `json:"productName,omitempty"`
}

// PolicyView is the effective policy, as reported.
type PolicyView struct {
	Severity                         string `json:"severity"`
	UnknownSeverity                  bool   `json:"unknownSeverity"`
	Exploitation                     string `json:"exploitation"`
	Overdue                          bool   `json:"overdue"`
	UntriagedAfterDays               *int   `json:"untriagedAfterDays"`
	RiskAcceptanceWaivesExploitation bool   `json:"riskAcceptanceWaivesExploitation"`
}

// Report is the outcome of a run that reached an evaluation.
type Report struct {
	Result         string     `json:"result"` // pass | fail
	ExitCode       int        `json:"exitCode"`
	OrganizationID string     `json:"organizationId"`
	Release        ReleaseRef `json:"release"`
	EvaluatedAt    time.Time  `json:"evaluatedAt"`
	MatchedAt      *time.Time `json:"matchedAt"`
	Components     int        `json:"components"`
	Policy         PolicyView `json:"policy"`
	Evaluation     Evaluation `json:"evaluation"`
	// Diff is set in diff mode.
	Diff *DiffReport `json:"diff,omitempty"`
	// Remediations say how to fix the actionable findings in scope, one entry per installed package.
	Remediations []Remediation `json:"remediations"`
	AppURL       string        `json:"appUrl,omitempty"`
	Warnings     []string      `json:"warnings"`
	Disclaimer   string        `json:"disclaimer"`

	// For SARIF and Code Quality: every open finding of the release (not only the diff scope, so
	// code scanning and GitLab can compare branches themselves) and how to fix each package.
	findings []Finding
	fixIndex map[string]Remediation // packageKey@version -> remediation
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Options) logf(format string, a ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, format+"\n", a...)
	}
}

// Run resolves the release, waits for vulnerability matching, lists open findings and applies the
// policy. Errors are *ConfigError, *APIError or *TimeoutError; use ExitCode to map them.
func Run(ctx context.Context, o Options) (*Report, error) {
	cfg, c := o.Config, o.Client
	poll := o.PollInterval
	if poll == 0 {
		poll = 5 * time.Second
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}

	var rel Release
	switch {
	case o.ReleaseID != "":
		r, err := c.GetRelease(ctx, cfg.Organization, o.ReleaseID)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(r.ProductID, cfg.Product) {
			return nil, configErr("release %s belongs to product %s, not to the product %s configured in .wideowl.yaml", r.ID, r.ProductID, cfg.Product)
		}
		rel = r
	case o.Version != "":
		r, err := c.FindRelease(ctx, cfg.Organization, cfg.Product, o.Version)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return nil, &APIError{Status: 404, Path: "/products/" + cfg.Product + "/releases",
				Detail: fmt.Sprintf("the product has no release %q (upload its SBOM first, for example with upload-sbom.sh)", o.Version)}
		}
		rel = *r
	default:
		return nil, configErr("name the release: --release-version <version> (or WIDEOWL_RELEASE_VERSION), or --release-id <id> (or WIDEOWL_RELEASE_ID)")
	}
	rep := &Report{OrganizationID: cfg.Organization, Disclaimer: Disclaimer, Warnings: []string{}, Remediations: []Remediation{},
		Release: ReleaseRef{ID: rel.ID, Version: rel.Version, ProductID: rel.ProductID, ProductName: rel.ProductName},
		Policy: PolicyView{Severity: cfg.Policy.Severity, UnknownSeverity: cfg.Policy.UnknownSeverity, Exploitation: cfg.Policy.Exploitation,
			Overdue: cfg.Policy.Overdue, UntriagedAfterDays: cfg.Policy.UntriagedAfterDays,
			RiskAcceptanceWaivesExploitation: cfg.Policy.RiskAcceptanceWaivesExploitation}}
	o.logf("Evaluating %s %s (release %s)", rel.ProductName, rel.Version, rel.ID)

	// Wait until the release's processed SBOMs are matched against vulnerability data.
	waitUntil := o.now().Add(cfg.Policy.WaitForMatching)
	var sum Summary
	for {
		s, err := c.GetSummary(ctx, cfg.Organization, rel.ID)
		if err != nil {
			return nil, err
		}
		sum = s
		if s.Matching.State == "up_to_date" {
			break
		}
		if s.Matching.State == "not_matched" {
			r, err := c.GetRelease(ctx, cfg.Organization, rel.ID)
			if err != nil {
				return nil, err
			}
			if r.SBOMCount == 0 {
				rep.EvaluatedAt = o.now().UTC()
				rep.Evaluation = Evaluation{BySeverity: map[string]int{}, Violations: []Violation{{Rule: RuleNoSBOM,
					Message: "The release has no SBOM, so there is nothing to evaluate. Upload one before the gate runs."}}}
				rep.Result, rep.ExitCode = "fail", ExitPolicy
				return rep, nil
			}
		}
		if !o.now().Before(waitUntil) {
			return nil, &TimeoutError{Msg: fmt.Sprintf("vulnerability matching of release %s did not finish within %s (state: %s). "+
				"Check that its SBOMs were processed in WideOwl, or raise gate.wait_for_matching.", rel.Version,
				cfg.Policy.WaitForMatching, s.Matching.State)}
		}
		o.logf("Waiting for vulnerability matching (state: %s)", s.Matching.State)
		if err := sleep(ctx, poll); err != nil {
			return nil, &TimeoutError{Msg: fmt.Sprintf("the run reached its time limit while waiting for vulnerability matching of release %s (state: %s)",
				rel.Version, s.Matching.State)}
		}
	}
	rep.MatchedAt, rep.Components = sum.Matching.MatchedAt, sum.Matching.Components
	if sum.Matching.PrivateComponents > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d private components are not matched against public advisories.", sum.Matching.PrivateComponents))
	}

	findings, err := c.OpenFindings(ctx, cfg.Organization, rel.ID)
	if err != nil {
		return nil, err
	}
	base, err := resolveBase(ctx, &o, rel, rep)
	if err != nil {
		return nil, err
	}
	now := o.now()
	rep.EvaluatedAt = now.UTC()
	scope := findings
	var baseFindings []Finding
	if base != nil {
		baseFindings, err = c.OpenFindings(ctx, cfg.Organization, base.ID)
		if err != nil {
			return nil, err
		}
		var existing []Finding
		var fixed []FixedFinding
		scope, existing, fixed = splitByBase(findings, baseFindings)
		rep.Diff = &DiffReport{Base: ReleaseRef{ID: base.ID, Version: base.Version, ProductID: base.ProductID, ProductName: base.ProductName},
			NewFindings: len(scope), ExistingFindings: len(existing), Fixed: fixed,
			ExistingViolations: Evaluate(cfg.Policy, existing, now).Violations}
		o.logf("Diff mode: %d new and %d existing open findings compared with %s", len(scope), len(existing), base.Version)
	}
	rep.Evaluation = Evaluate(cfg.Policy, scope, now)
	rep.Evaluation.Article14Flags = countArticle14(findings)

	// Components: licence rules (required) and the dependency graph for upgrade paths (best effort).
	maxPages := o.MaxComponentPages
	if maxPages == 0 {
		maxPages = 250
	}
	comps, cerr := c.Components(ctx, cfg.Organization, rel.ID, maxPages)
	if cerr != nil {
		if errors.Is(cerr, ErrTooManyComponents) {
			cerr = &APIError{Status: 200, Path: "/releases/" + rel.ID + "/components",
				Detail: fmt.Sprintf("the release has more than %d components; the gate stops listing them", maxPages*200)}
		}
		if cfg.Policy.Licenses.On() {
			return nil, cerr
		}
		rep.Warnings = append(rep.Warnings, "Upgrade paths through direct dependencies are not shown: "+cerr.Error())
		comps = nil
	}
	if cfg.Policy.Licenses.On() {
		lv := EvaluateLicenses(cfg.Policy.Licenses, comps)
		if base != nil {
			baseComps, err := c.Components(ctx, cfg.Organization, base.ID, maxPages)
			if err != nil && !errors.Is(err, ErrTooManyComponents) {
				return nil, err
			}
			old := map[string]bool{}
			for _, v := range EvaluateLicenses(cfg.Policy.Licenses, baseComps) {
				old[v.PackageKey+"|"+v.License] = true
			}
			var fresh []Violation
			for _, v := range lv {
				if old[v.PackageKey+"|"+v.License] {
					rep.Diff.ExistingViolations = append(rep.Diff.ExistingViolations, v)
				} else {
					fresh = append(fresh, v)
				}
			}
			lv = fresh
			sortViolations(rep.Diff.ExistingViolations)
		}
		rep.Evaluation.Violations = append(rep.Evaluation.Violations, lv...)
		sortViolations(rep.Evaluation.Violations)
	}
	var deps *DependencyIndex
	if comps != nil {
		deps = dependencyIndex(ctx, &o, rel.ID, comps, rep)
	}
	var actionable []Finding
	for _, f := range scope {
		if f.Vex.Status != "not_affected" && f.Vex.Status != "fixed" && !f.RiskAccepted {
			actionable = append(actionable, f)
		}
	}
	rep.Remediations = BuildRemediations(actionable, deps, o.Workspace)
	rep.findings = findings
	rep.fixIndex = map[string]Remediation{}
	for _, m := range BuildRemediations(findings, deps, o.Workspace) {
		rep.fixIndex[m.Key+"@"+m.CurrentVersion] = m
	}
	if o.AppURL != "" {
		rep.AppURL = o.AppURL
		link := func(vs []Violation) {
			for i := range vs {
				if vs[i].FindingID != "" {
					vs[i].URL = FindingURL(o.AppURL, cfg.Organization, vs[i].FindingID)
				}
			}
		}
		link(rep.Evaluation.Violations)
		if rep.Diff != nil {
			link(rep.Diff.ExistingViolations)
		}
	}
	if n := rep.Evaluation.Article14Flags; n > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d finding(s) carry an exploitation signal your organization has not assessed. "+
			"Assess them in WideOwl: Article 14(1) of Regulation (EU) 2024/2847 requires notifying an actively exploited vulnerability "+
			"(early warning within 24 hours of becoming aware). This gate notifies no one.", n))
	}
	if rep.Evaluation.Passed() {
		rep.Result, rep.ExitCode = "pass", ExitPass
	} else {
		rep.Result, rep.ExitCode = "fail", ExitPolicy
	}
	return rep, nil
}

// ExitCode maps a Run error to the documented exit code.
func ExitCode(err error) int {
	var ce *ConfigError
	var ae *APIError
	var te *TimeoutError
	switch {
	case err == nil:
		return ExitPass
	case errors.As(err, &ce):
		return ExitConfig
	case errors.As(err, &te), errors.Is(err, context.DeadlineExceeded):
		return ExitTimeout
	case errors.As(err, &ae):
		return ExitAPI
	}
	return ExitAPI
}

// FindingURL is the stable WideOwl link to a finding: it resolves the organization from the
// signed-in user's memberships, so it needs no organization slug.
func FindingURL(appURL, org, finding string) string {
	return strings.TrimRight(appURL, "/") + "/go/orgs/" + url.PathEscape(org) + "/findings/" + url.PathEscape(finding)
}

func countArticle14(findings []Finding) int {
	n := 0
	for _, f := range findings {
		if f.Status == "open" && f.Vex.Status != "not_affected" && f.Vex.Status != "fixed" && f.Signals.Article14ReviewRequired {
			n++
		}
	}
	return n
}

// resolveBase finds the base release of diff mode, or nil outside diff mode. When asked for the
// latest released release and there is none (a new product), it warns and returns nil: every
// finding is then evaluated.
func resolveBase(ctx context.Context, o *Options, head Release, rep *Report) (*Release, error) {
	cfg, c := o.Config, o.Client
	var base *Release
	switch {
	case o.BaseReleaseID != "":
		r, err := c.GetRelease(ctx, cfg.Organization, o.BaseReleaseID)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(r.ProductID, cfg.Product) {
			return nil, configErr("base release %s belongs to product %s, not to the product %s configured in .wideowl.yaml", r.ID, r.ProductID, cfg.Product)
		}
		base = &r
	case o.BaseVersion != "":
		r, err := c.FindRelease(ctx, cfg.Organization, cfg.Product, o.BaseVersion)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return nil, &APIError{Status: 404, Path: "/products/" + cfg.Product + "/releases",
				Detail: fmt.Sprintf("the product has no base release %q", o.BaseVersion)}
		}
		base = r
	case o.BaseLatest:
		items, err := c.ListReleases(ctx, cfg.Organization, cfg.Product)
		if err != nil {
			return nil, err
		}
		base = latestReleased(items, head.ID)
		if base == nil {
			rep.Warnings = append(rep.Warnings, "The product has no other release with status \"released\" to compare with, so every open finding was evaluated.")
			return nil, nil
		}
	default:
		return nil, nil
	}
	if base.ID == head.ID {
		return nil, configErr("the base release and the evaluated release are the same (%s)", head.Version)
	}
	s, err := c.GetSummary(ctx, cfg.Organization, base.ID)
	if err != nil {
		return nil, err
	}
	if s.Matching.State != "up_to_date" {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("The base release %s is not fully matched yet (state: %s): some findings may be reported as new.",
			base.Version, s.Matching.State))
	}
	return base, nil
}

// latestReleased picks the release with status "released" and the latest release date (then
// creation time), other than exclude.
func latestReleased(items []Release, exclude string) *Release {
	var best *Release
	key := func(r *Release) string {
		d := ""
		if r.ReleasedAt != nil {
			d = *r.ReleasedAt
		}
		return d + "|" + r.CreatedAt.UTC().Format(time.RFC3339Nano)
	}
	for i := range items {
		r := &items[i]
		if r.Status != "released" || r.ID == exclude {
			continue
		}
		if best == nil || key(r) > key(best) {
			best = r
		}
	}
	return best
}

// findingKeys identify a finding across releases: its package (without version) and each of its
// vulnerability identifiers, so a CVE matched through a GHSA alias in one release and the CVE in
// another still count as the same finding.
func findingKeys(f Finding) []string {
	pk := packageKey(f.Component.Purl, f.Component.Name)
	keys := []string{pk + "|" + f.VulnerabilityID}
	for _, a := range f.Aliases {
		keys = append(keys, pk+"|"+a)
	}
	return keys
}

// splitByBase splits the evaluated release's findings into new and existing ones, and lists the
// base findings that are gone.
func splitByBase(head, base []Finding) (fresh, existing []Finding, fixed []FixedFinding) {
	inBase := map[string]bool{}
	for _, f := range base {
		for _, k := range findingKeys(f) {
			inBase[k] = true
		}
	}
	inHead := map[string]bool{}
	for _, f := range head {
		known := false
		for _, k := range findingKeys(f) {
			inHead[k] = true
			if inBase[k] {
				known = true
			}
		}
		if known {
			existing = append(existing, f)
		} else {
			fresh = append(fresh, f)
		}
	}
	seen := map[string]bool{}
	for _, f := range base {
		gone := true
		for _, k := range findingKeys(f) {
			if inHead[k] {
				gone = false
				break
			}
		}
		k := f.VulnerabilityID + "|" + component(f)
		if gone && !seen[k] {
			seen[k] = true
			fixed = append(fixed, FixedFinding{Vuln: f.VulnerabilityID, Component: component(f)})
		}
	}
	sort.Slice(fixed, func(i, j int) bool {
		if fixed[i].Vuln != fixed[j].Vuln {
			return fixed[i].Vuln < fixed[j].Vuln
		}
		return fixed[i].Component < fixed[j].Component
	})
	if fixed == nil {
		fixed = []FixedFinding{}
	}
	return fresh, existing, fixed
}

// dependencyIndex loads the dependency graphs of the release's processed SBOMs (at most 20).
// Failures only cost the upgrade paths, so they become warnings.
func dependencyIndex(ctx context.Context, o *Options, release string, comps []Component, rep *Report) *DependencyIndex {
	cfg, c := o.Config, o.Client
	sboms, err := c.ListSBOMs(ctx, cfg.Organization, release)
	if err != nil {
		rep.Warnings = append(rep.Warnings, "Upgrade paths through direct dependencies are not shown: "+err.Error())
		return NewDependencyIndex(comps, nil)
	}
	graphs := map[string]Graph{}
	for i, s := range sboms {
		if i == 20 {
			break
		}
		if s.Status != "ready" {
			continue
		}
		g, err := c.GetGraph(ctx, cfg.Organization, s.ID)
		if err != nil {
			rep.Warnings = append(rep.Warnings, "Upgrade paths through direct dependencies are incomplete: "+err.Error())
			continue
		}
		graphs[s.ID] = g
	}
	return NewDependencyIndex(comps, graphs)
}
