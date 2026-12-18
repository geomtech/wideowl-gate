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
}

// WriteText prints a human-readable report.
func WriteText(w io.Writer, r *Report) {
	fmt.Fprintf(w, "WideOwl gate: %s %s\n", r.Release.ProductName, r.Release.Version)
	p := r.Policy
	untriaged := "off"
	if p.UntriagedAfterDays != nil {
		untriaged = fmt.Sprintf("after %d days", *p.UntriagedAfterDays)
	}
	fmt.Fprintf(w, "Policy: severity %s, exploitation %s, overdue %s, untriaged %s\n", p.Severity, p.Exploitation, onOff(p.Overdue), untriaged)
	e := r.Evaluation
	fmt.Fprintf(w, "Open findings: %d (%d actionable, %d not affected or fixed per VEX, %d risk accepted)\n",
		e.Open, e.Actionable, e.ExcludedByVex, e.RiskAccepted)
	if len(e.Violations) > 0 {
		fmt.Fprintf(w, "\n%d violation(s):\n", len(e.Violations))
		for _, v := range e.Violations {
			fmt.Fprintf(w, "  [%s] %s\n", ruleTitles[v.Rule], v.Message)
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
// count) and one warning per warning.
func WriteGitHubAnnotations(w io.Writer, r *Report) {
	const max = 20
	for i, v := range r.Evaluation.Violations {
		if i == max {
			fmt.Fprintf(w, "::error title=%s::%s\n", escapeProperty("WideOwl gate"),
				escapeData(fmt.Sprintf("%d more violation(s); see the job summary.", len(r.Evaluation.Violations)-max)))
			break
		}
		fmt.Fprintf(w, "::error title=%s::%s\n", escapeProperty("WideOwl gate: "+ruleTitles[v.Rule]), escapeData(v.Message))
	}
	for _, s := range r.Warnings {
		fmt.Fprintf(w, "::warning title=%s::%s\n", escapeProperty("WideOwl gate"), escapeData(s))
	}
}

func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

// WriteMarkdownSummary writes the GitHub job summary ($GITHUB_STEP_SUMMARY).
func WriteMarkdownSummary(w io.Writer, r *Report) {
	icon := "✅ Passed"
	if r.Result != "pass" {
		icon = "❌ Failed"
	}
	fmt.Fprintf(w, "### WideOwl gate: %s — %s %s\n\n", icon, mdCell(r.Release.ProductName), mdCell(r.Release.Version))
	e := r.Evaluation
	fmt.Fprintf(w, "Open findings: **%d** (%d actionable, %d not affected or fixed per VEX, %d risk accepted)\n\n",
		e.Open, e.Actionable, e.ExcludedByVex, e.RiskAccepted)
	if len(e.Violations) > 0 {
		fmt.Fprintf(w, "| Rule | Vulnerability | Component | Severity | Detail |\n|---|---|---|---|---|\n")
		for i, v := range e.Violations {
			if i == 200 {
				fmt.Fprintf(w, "\n…and %d more.\n", len(e.Violations)-200)
				break
			}
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", ruleTitles[v.Rule], mdCell(v.Vuln), mdCell(v.Component), mdCell(v.Severity), mdCell(v.Message))
		}
		fmt.Fprintln(w)
	}
	for _, s := range r.Warnings {
		fmt.Fprintf(w, "> **Warning:** %s\n\n", mdCell(s))
	}
	fmt.Fprintf(w, "_%s_\n", r.Disclaimer)
}
