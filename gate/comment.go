package gate

import (
	"fmt"
	"io"
	"regexp"
	"strings"
)

// CommentMarker identifies the gate's pull request or merge request comment for a product, so a
// later run updates it in place instead of adding a new one.
func CommentMarker(product string) string { return "<!-- wideowl-gate product=" + product + " -->" }

// mentionLike matches "@name" tokens (npm scopes such as @babel/core, or text from advisories):
// GitHub and GitLab would notify a user, organization team or group of that name.
var mentionLike = regexp.MustCompile(`(^|[^\w` + "`" + `])(@[A-Za-z0-9][A-Za-z0-9._~^/@-]*)`)

// mdCell escapes text for a Markdown table cell or paragraph: no table breaks, no HTML, no code
// spans of its own, and "@name" tokens wrapped in code spans so nobody is notified.
func mdCell(s string) string {
	s = strings.NewReplacer("|", "\\|", "\n", " ", "\r", "", "<", "&lt;", ">", "&gt;", "`", "'").Replace(s)
	return mentionLike.ReplaceAllString(s, "$1`$2`")
}

// mdLink is a Markdown link when url is set, else the escaped text.
func mdLink(text, url string) string {
	if url == "" {
		return mdCell(text)
	}
	return "[" + strings.NewReplacer("[", "\\[", "]", "\\]").Replace(mdCell(text)) + "](" + url + ")"
}

// fence returns a code fence longer than any backtick run in s.
func fence(s string) string {
	n, run := 3, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run >= n {
				n = run + 1
			}
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", n)
}

var severityIcon = map[string]string{"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "none": "⬜", "unknown": "⬜"}

// reason is a violation's message without its "<vulnerability> in <component>: " prefix.
func reason(v Violation) string {
	m := v.Message
	if _, after, ok := strings.Cut(m, ": "); ok && v.Rule != RuleNoSBOM {
		m = after
	}
	// The table has its own "Fixed in" column.
	for _, sep := range []string{"; fixed in ", "; no fixed version published yet"} {
		if i := strings.Index(m, sep); i >= 0 {
			m = m[:i]
		}
	}
	return m
}

// WriteMarkdownSummary writes the GitHub job summary ($GITHUB_STEP_SUMMARY).
func WriteMarkdownSummary(w io.Writer, r *Report) { writeMarkdown(w, r, "") }

// WriteComment writes the pull request / merge request comment: the job summary with a marker.
func WriteComment(w io.Writer, r *Report) { writeMarkdown(w, r, CommentMarker(r.Release.ProductID)) }

func writeMarkdown(w io.Writer, r *Report, marker string) {
	if marker != "" {
		fmt.Fprintln(w, marker)
	}
	icon := "✅ WideOwl gate passed"
	if r.Result != "pass" {
		icon = "❌ WideOwl gate failed"
	}
	fmt.Fprintf(w, "### %s: %s %s\n\n", icon, mdCell(r.Release.ProductName), mdCell(r.Release.Version))
	e := r.Evaluation
	if d := r.Diff; d != nil {
		fmt.Fprintf(w, "Compared with **%s**: %d new open finding(s), %d already there, **%d fixed by this change**. Only what is new can fail the gate.\n\n",
			mdCell(d.Base.Version), d.NewFindings, d.ExistingFindings, len(d.Fixed))
		fmt.Fprintf(w, "New open findings: **%d** (%d actionable, %d not affected or fixed per VEX, %d risk accepted)\n\n",
			e.Open, e.Actionable, e.ExcludedByVex, e.RiskAccepted)
	} else {
		fmt.Fprintf(w, "Open findings: **%d** (%d actionable, %d not affected or fixed per VEX, %d risk accepted)\n\n",
			e.Open, e.Actionable, e.ExcludedByVex, e.RiskAccepted)
	}

	if len(e.Violations) > 0 {
		fmt.Fprintf(w, "#### What breaks the policy\n\n")
		writeViolationTable(w, e.Violations, 50)
	}

	if fixes := fixesFor(r); len(fixes) > 0 {
		fmt.Fprintf(w, "#### How to fix\n\n")
		for i, m := range fixes {
			if i == 25 {
				fmt.Fprintf(w, "…and %d more package(s): see the JSON report or WideOwl.\n\n", len(fixes)-25)
				break
			}
			fmt.Fprintf(w, "**%s**\n\n", mdCell(remediationTitle(m)))
			if len(m.Commands) > 0 {
				body := strings.Join(m.Commands, "\n")
				f := fence(body)
				fmt.Fprintf(w, "%ssh\n%s\n%s\n\n", f, body, f)
			}
			if m.Snippet != "" {
				lang := ""
				switch {
				case strings.HasSuffix(m.SnippetFile, ".json"):
					lang = "json"
				case strings.HasSuffix(m.SnippetFile, ".yaml"):
					lang = "yaml"
				case strings.HasSuffix(m.SnippetFile, ".xml"), strings.HasSuffix(m.SnippetFile, ".props"):
					lang = "xml"
				case strings.HasSuffix(m.SnippetFile, ".kts"):
					lang = "kotlin"
				case strings.HasSuffix(m.SnippetFile, ".gradle"):
					lang = "groovy"
				}
				f := fence(m.Snippet)
				fmt.Fprintf(w, "In `%s`:\n\n%s%s\n%s\n%s\n\n", mdCell(m.SnippetFile), f, lang, m.Snippet, f)
			}
			if m.Note != "" {
				fmt.Fprintf(w, "%s\n\n", mdCell(m.Note))
			}
		}
	}

	if d := r.Diff; d != nil && len(d.ExistingViolations) > 0 {
		fmt.Fprintf(w, "<details><summary>Already in %s, not failing this change: %d violation(s)</summary>\n\n", mdCell(d.Base.Version), len(d.ExistingViolations))
		writeViolationTable(w, d.ExistingViolations, 50)
		fmt.Fprintf(w, "</details>\n\n")
	}
	if d := r.Diff; d != nil && len(d.Fixed) > 0 {
		fmt.Fprintf(w, "<details><summary>Fixed by this change: %d</summary>\n\n", len(d.Fixed))
		for i, f := range d.Fixed {
			if i == 50 {
				fmt.Fprintf(w, "- …and %d more\n", len(d.Fixed)-50)
				break
			}
			fmt.Fprintf(w, "- %s in %s\n", mdCell(f.Vuln), mdCell(f.Component))
		}
		fmt.Fprintf(w, "\n</details>\n\n")
	}
	for _, s := range r.Warnings {
		fmt.Fprintf(w, "> **Warning:** %s\n\n", mdCell(s))
	}
	if r.Result != "pass" {
		fmt.Fprintf(w, "A finding that does not affect this product is closed in WideOwl with a VEX statement; an accepted risk needs an approved, time-limited risk acceptance. Exceptions are never listed in `.wideowl.yaml`.\n\n")
	}
	fmt.Fprintf(w, "_%s_\n", r.Disclaimer)
}

func writeViolationTable(w io.Writer, vs []Violation, max int) {
	fmt.Fprintf(w, "| | Finding | Package | Why | Fixed in |\n|---|---|---|---|---|\n")
	for i, v := range vs {
		if i == max {
			fmt.Fprintf(w, "\n…and %d more.\n", len(vs)-max)
			break
		}
		ic := severityIcon[v.Severity]
		if v.Rule == RuleLicense || v.Rule == RuleNoSBOM {
			ic = "⚖️"
			if v.Rule == RuleNoSBOM {
				ic = "⛔"
			}
		}
		what := v.Vuln
		if what == "" {
			what = ruleTitles[v.Rule]
		}
		fix := v.FixedVersion
		if fix == "" && v.FindingID != "" {
			fix = "no fix published"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s: %s | %s |\n", ic, mdLink(what, v.URL), mdCell(v.Component), ruleTitles[v.Rule],
			mdCell(reason(v)), mdCell(fix))
	}
	fmt.Fprintln(w)
}
