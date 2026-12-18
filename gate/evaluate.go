package gate

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Finding is the part of the API's Finding object the gate reads.
type Finding struct {
	ID              string   `json:"id"`
	VulnerabilityID string   `json:"vulnerabilityId"`
	Aliases         []string `json:"aliases"`
	Status          string   `json:"status"`
	Component       struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"component"`
	FixedVersions []string `json:"fixedVersions"`
	Signals       struct {
		Severity                string `json:"severity"`
		Kev                     bool   `json:"kev"`
		Article14ReviewRequired bool   `json:"article14ReviewRequired"`
	} `json:"signals"`
	Vex struct {
		Status string `json:"status"`
	} `json:"vex"`
	Exploitation struct {
		Determination string `json:"determination"`
	} `json:"exploitation"`
	DueDate      *string   `json:"dueDate"`
	RiskAccepted bool      `json:"riskAccepted"`
	FirstSeenAt  time.Time `json:"firstSeenAt"`
}

// Rule names, as they appear in reports and JSON output.
const (
	RuleSeverity     = "severity"
	RuleExploitation = "exploitation"
	RuleOverdue      = "overdue"
	RuleUntriaged    = "untriaged"
	RuleNoSBOM       = "no_sbom"
)

// Violation is one reason the gate fails.
type Violation struct {
	Rule      string `json:"rule"`
	FindingID string `json:"findingId,omitempty"`
	Vuln      string `json:"vulnerabilityId,omitempty"`
	Component string `json:"component,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Message   string `json:"message"`
}

// Evaluation is the outcome of applying a policy to a release's open findings.
type Evaluation struct {
	Violations []Violation `json:"violations"`
	// Counts of open findings by how the policy treated them.
	Open           int            `json:"open"`
	Actionable     int            `json:"actionable"`
	ExcludedByVex  int            `json:"excludedByVex"`
	RiskAccepted   int            `json:"riskAccepted"`
	BySeverity     map[string]int `json:"actionableBySeverity"`
	Article14Flags int            `json:"article14ReviewRequired"`
}

// Passed reports whether no rule was broken.
func (e *Evaluation) Passed() bool { return len(e.Violations) == 0 }

func component(f Finding) string {
	if f.Component.Version == "" {
		return f.Component.Name
	}
	return f.Component.Name + "@" + f.Component.Version
}

// Evaluate applies the policy to open findings. now is the evaluation time; "today" for due dates
// is its UTC calendar date, as on the server. It is deterministic: the same findings and policy
// always give the same violations, in the same order.
func Evaluate(p Policy, findings []Finding, now time.Time) Evaluation {
	ev := Evaluation{BySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "unknown": 0}}
	today := now.UTC().Format(time.DateOnly)
	threshold, sevOn := severityRank[p.Severity]
	sevOn = sevOn && p.Severity != "off"
	for _, f := range findings {
		if f.Status != "open" {
			continue
		}
		ev.Open++
		if f.Vex.Status == "not_affected" || f.Vex.Status == "fixed" {
			ev.ExcludedByVex++
			continue
		}
		if f.Signals.Article14ReviewRequired {
			ev.Article14Flags++
		}
		sev := f.Signals.Severity
		if _, ok := ev.BySeverity[sev]; !ok {
			sev = "unknown"
		}
		v := Violation{FindingID: f.ID, Vuln: f.VulnerabilityID, Component: component(f), Severity: sev}
		add := func(rule, msg string) {
			v.Rule, v.Message = rule, msg
			ev.Violations = append(ev.Violations, v)
		}

		exploited := false
		switch p.Exploitation {
		case "signal":
			exploited = f.Signals.Kev || f.Exploitation.Determination == "actively_exploited"
		case "determined":
			exploited = f.Exploitation.Determination == "actively_exploited"
		}
		if exploited && !(f.RiskAccepted && p.RiskAcceptanceWaivesExploitation) {
			var why []string
			if f.Exploitation.Determination == "actively_exploited" {
				why = append(why, "your organization determined it is actively exploited")
			}
			if f.Signals.Kev && p.Exploitation == "signal" {
				why = append(why, "listed in CISA KEV (a signal, not proof that this product is exploited)")
			}
			add(RuleExploitation, fmt.Sprintf("%s in %s: exploitation signal: %s", f.VulnerabilityID, component(f), strings.Join(why, "; ")))
		}

		if f.RiskAccepted {
			ev.RiskAccepted++
			continue
		}
		ev.Actionable++
		ev.BySeverity[sev]++

		if sevOn {
			if r := severityRank[sev]; r >= threshold {
				add(RuleSeverity, fmt.Sprintf("%s in %s: severity %s is at or above the %s threshold%s", f.VulnerabilityID,
					component(f), sev, p.Severity, fixHint(f)))
			} else if sev == "unknown" && p.UnknownSeverity {
				add(RuleSeverity, fmt.Sprintf("%s in %s: no severity data (unknown_severity is enabled)%s", f.VulnerabilityID,
					component(f), fixHint(f)))
			}
		}
		if p.Overdue && f.DueDate != nil && *f.DueDate < today {
			add(RuleOverdue, fmt.Sprintf("%s in %s: remediation was due on %s", f.VulnerabilityID, component(f), *f.DueDate))
		}
		if d := p.UntriagedAfterDays; d != nil && f.Vex.Status == "under_investigation" &&
			!f.FirstSeenAt.IsZero() && now.Sub(f.FirstSeenAt) >= time.Duration(*d)*24*time.Hour {
			add(RuleUntriaged, fmt.Sprintf("%s in %s: no VEX decision %d days after detection (first seen %s)", f.VulnerabilityID,
				component(f), int(now.Sub(f.FirstSeenAt).Hours()/24), f.FirstSeenAt.UTC().Format(time.DateOnly)))
		}
	}
	ruleOrder := map[string]int{RuleExploitation: 0, RuleSeverity: 1, RuleOverdue: 2, RuleUntriaged: 3}
	sort.SliceStable(ev.Violations, func(i, j int) bool {
		a, b := ev.Violations[i], ev.Violations[j]
		if ruleOrder[a.Rule] != ruleOrder[b.Rule] {
			return ruleOrder[a.Rule] < ruleOrder[b.Rule]
		}
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] > severityRank[b.Severity]
		}
		if a.Vuln != b.Vuln {
			return a.Vuln < b.Vuln
		}
		return a.Component < b.Component
	})
	if ev.Violations == nil {
		ev.Violations = []Violation{}
	}
	return ev
}

func fixHint(f Finding) string {
	if len(f.FixedVersions) == 0 {
		return ""
	}
	return "; fixed in " + strings.Join(f.FixedVersions, ", ")
}
