package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	Warnings       []string   `json:"warnings"`
	Disclaimer     string     `json:"disclaimer"`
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
	rep := &Report{OrganizationID: cfg.Organization, Disclaimer: Disclaimer, Warnings: []string{},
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
	now := o.now()
	rep.EvaluatedAt = now.UTC()
	rep.Evaluation = Evaluate(cfg.Policy, findings, now)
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
