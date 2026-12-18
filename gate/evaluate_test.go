package gate

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type fopt func(*Finding)

func mk(id, sev string, opts ...fopt) Finding {
	f := Finding{ID: id, VulnerabilityID: "CVE-2026-" + id, Status: "open", FirstSeenAt: now.Add(-time.Hour)}
	f.Component.Name, f.Component.Version = "lib"+id, "1.0.0"
	f.Signals.Severity = sev
	f.Vex.Status = "under_investigation"
	f.Exploitation.Determination = "not_assessed"
	for _, o := range opts {
		o(&f)
	}
	return f
}

func vex(s string) fopt           { return func(f *Finding) { f.Vex.Status = s } }
func kev() fopt                   { return func(f *Finding) { f.Signals.Kev = true } }
func accepted() fopt              { return func(f *Finding) { f.RiskAccepted = true } }
func determined(d string) fopt    { return func(f *Finding) { f.Exploitation.Determination = d } }
func due(d string) fopt           { return func(f *Finding) { f.DueDate = &d } }
func seen(ago time.Duration) fopt { return func(f *Finding) { f.FirstSeenAt = now.Add(-ago) } }
func resolved() fopt              { return func(f *Finding) { f.Status = "resolved" } }

func rules(e Evaluation) []string {
	var out []string
	for _, v := range e.Violations {
		out = append(out, v.Rule+":"+v.FindingID)
	}
	return out
}

func intp(i int) *int { return &i }

func TestEvaluateRules(t *testing.T) {
	def := DefaultPolicy()
	cases := []struct {
		name     string
		policy   func(*Policy)
		findings []Finding
		want     []string
	}{
		{"nothing open passes", nil, []Finding{mk("1", "critical", resolved())}, nil},
		{"below threshold passes", nil, []Finding{mk("1", "medium"), mk("2", "low"), mk("3", "none"), mk("4", "unknown")}, nil},
		{"at and above threshold fail", nil, []Finding{mk("1", "high"), mk("2", "critical"), mk("3", "medium")},
			[]string{"severity:2", "severity:1"}},
		{"VEX not_affected and fixed are excluded from every rule", nil,
			[]Finding{mk("1", "critical", vex("not_affected"), kev(), due("2026-01-01")), mk("2", "critical", vex("fixed"))}, nil},
		{"VEX affected still counts", nil, []Finding{mk("1", "critical", vex("affected"))}, []string{"severity:1"}},
		{"risk acceptance waives severity and overdue", nil, []Finding{mk("1", "critical", accepted(), due("2026-01-01"))}, nil},
		{"risk acceptance does not waive exploitation by default", nil, []Finding{mk("1", "low", accepted(), kev())},
			[]string{"exploitation:1"}},
		{"risk acceptance waives exploitation when configured", func(p *Policy) { p.RiskAcceptanceWaivesExploitation = true },
			[]Finding{mk("1", "low", accepted(), kev())}, nil},
		{"KEV is a signal", nil, []Finding{mk("1", "low", kev())}, []string{"exploitation:1"}},
		{"determined mode ignores KEV alone", func(p *Policy) { p.Exploitation = "determined" },
			[]Finding{mk("1", "low", kev()), mk("2", "low", determined("actively_exploited"))}, []string{"exploitation:2"}},
		{"exploitation off", func(p *Policy) { p.Exploitation = "off" },
			[]Finding{mk("1", "low", kev(), determined("actively_exploited"))}, nil},
		{"severity off", func(p *Policy) { p.Severity = "off" }, []Finding{mk("1", "critical")}, nil},
		{"unknown severity only when enabled", func(p *Policy) { p.UnknownSeverity = true },
			[]Finding{mk("1", "unknown"), mk("2", "")}, []string{"severity:1", "severity:2"}},
		{"unknown severity ignored when severity off", func(p *Policy) { p.Severity, p.UnknownSeverity = "off", true },
			[]Finding{mk("1", "unknown")}, nil},
		{"overdue strictly before today", nil,
			[]Finding{mk("1", "low", due("2026-12-17")), mk("2", "low", due("2026-12-18")), mk("3", "low", due("2027-01-01"))},
			[]string{"overdue:1"}},
		{"overdue off", func(p *Policy) { p.Overdue = false }, []Finding{mk("1", "low", due("2020-01-01"))}, nil},
		{"untriaged after grace period", func(p *Policy) { p.UntriagedAfterDays = intp(7) },
			[]Finding{mk("1", "low", seen(8*24*time.Hour)), mk("2", "low", seen(6*24*time.Hour)),
				mk("3", "low", seen(30*24*time.Hour), vex("affected"))},
			[]string{"untriaged:1"}},
		{"untriaged zero days means any untriaged finding", func(p *Policy) { p.UntriagedAfterDays = intp(0) },
			[]Finding{mk("1", "low")}, []string{"untriaged:1"}},
		{"one finding can break several rules, ordered by rule", func(p *Policy) { p.UntriagedAfterDays = intp(1) },
			[]Finding{mk("1", "critical", kev(), due("2026-12-01"), seen(48*time.Hour))},
			[]string{"exploitation:1", "severity:1", "overdue:1", "untriaged:1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := def
			if tc.policy != nil {
				tc.policy(&p)
			}
			got := rules(Evaluate(p, tc.findings, now))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("violations = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluateCountsAndMessages(t *testing.T) {
	fs := []Finding{mk("1", "critical"), mk("2", "high", vex("not_affected")), mk("3", "medium", accepted()),
		mk("4", "low", kev()), mk("5", "critical", resolved())}
	fs[0].FixedVersions = []string{"1.2.3"}
	fs[3].Signals.Article14ReviewRequired = true
	e := Evaluate(DefaultPolicy(), fs, now)
	if e.Open != 4 || e.Actionable != 2 || e.ExcludedByVex != 1 || e.RiskAccepted != 1 || e.Article14Flags != 1 {
		t.Fatalf("counts: %+v", e)
	}
	if e.BySeverity["critical"] != 1 || e.BySeverity["low"] != 1 || e.BySeverity["medium"] != 0 {
		t.Fatalf("bySeverity: %v", e.BySeverity)
	}
	var kevMsg, sevMsg string
	for _, v := range e.Violations {
		switch v.Rule {
		case RuleExploitation:
			kevMsg = v.Message
		case RuleSeverity:
			sevMsg = v.Message
		}
	}
	// KEV is never presented as proof of exploitation of this product.
	if !strings.Contains(kevMsg, "not proof") || strings.Contains(kevMsg, "is actively exploited") {
		t.Errorf("KEV message: %q", kevMsg)
	}
	if !strings.Contains(sevMsg, "fixed in 1.2.3") || !strings.Contains(sevMsg, "lib1@1.0.0") {
		t.Errorf("severity message: %q", sevMsg)
	}
	if e.Passed() {
		t.Error("passed")
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	fs := []Finding{mk("b", "high"), mk("a", "critical"), mk("c", "high", kev())}
	first := Evaluate(DefaultPolicy(), fs, now)
	rev := []Finding{fs[2], fs[1], fs[0]}
	if got := Evaluate(DefaultPolicy(), rev, now); !reflect.DeepEqual(rules(got), rules(first)) {
		t.Fatalf("order depends on input: %v vs %v", rules(got), rules(first))
	}
}
