package gate

import (
	"fmt"
	"sort"
	"strings"
)

// LicensePolicy is gate.licenses in .wideowl.yaml. Patterns are SPDX license identifiers compared
// case-insensitively; a trailing "*" matches any suffix ("GPL-3.0*", "AGPL-*").
type LicensePolicy struct {
	Deny    []string
	Allow   []string // when non-empty, every other licence fails
	Unknown bool     // fail components whose SBOM entry has no licence
}

// On reports whether any licence rule is configured.
func (lp LicensePolicy) On() bool { return len(lp.Deny) > 0 || len(lp.Allow) > 0 || lp.Unknown }

func licenseMatch(pattern, id string) bool {
	p, i := strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(strings.TrimSpace(id))
	if pre, ok := strings.CutSuffix(p, "*"); ok {
		return strings.HasPrefix(i, pre)
	}
	return p == i
}

// acceptable reports whether one licence identifier passes the policy, and the pattern that
// refused it.
func (lp LicensePolicy) acceptable(id string) (bool, string) {
	base, _, _ := strings.Cut(id, " WITH ")
	for _, d := range lp.Deny {
		if licenseMatch(d, id) || licenseMatch(d, base) {
			return false, "denied by " + d
		}
	}
	if len(lp.Allow) == 0 {
		return true, ""
	}
	for _, a := range lp.Allow {
		if licenseMatch(a, id) || licenseMatch(a, base) {
			return true, ""
		}
	}
	return false, "not in the allow list"
}

// licenseExpr is a parsed SPDX license expression.
type licenseExpr struct {
	op   string // "", "AND", "OR"
	id   string // leaf: identifier, possibly "X WITH Y"
	args []*licenseExpr
}

// parseLicenseExpression parses an SPDX expression (AND, OR, WITH, parentheses; AND binds tighter
// than OR). It returns nil when the text is not a well-formed expression.
func parseLicenseExpression(s string) *licenseExpr {
	var toks []string
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	pos := 0
	var parseOr, parseAnd, parseAtom func() *licenseExpr
	parseAtom = func() *licenseExpr {
		if pos >= len(toks) {
			return nil
		}
		t := toks[pos]
		if t == "(" {
			pos++
			e := parseOr()
			if e == nil || pos >= len(toks) || toks[pos] != ")" {
				return nil
			}
			pos++
			return e
		}
		up := strings.ToUpper(t)
		if t == ")" || up == "AND" || up == "OR" || up == "WITH" {
			return nil
		}
		pos++
		id := t
		if pos+1 < len(toks) && strings.ToUpper(toks[pos]) == "WITH" {
			id += " WITH " + toks[pos+1]
			pos += 2
		}
		return &licenseExpr{id: id}
	}
	parseAnd = func() *licenseExpr {
		e := parseAtom()
		if e == nil {
			return nil
		}
		args := []*licenseExpr{e}
		for pos < len(toks) && strings.ToUpper(toks[pos]) == "AND" {
			pos++
			n := parseAtom()
			if n == nil {
				return nil
			}
			args = append(args, n)
		}
		if len(args) == 1 {
			return e
		}
		return &licenseExpr{op: "AND", args: args}
	}
	parseOr = func() *licenseExpr {
		e := parseAnd()
		if e == nil {
			return nil
		}
		args := []*licenseExpr{e}
		for pos < len(toks) && strings.ToUpper(toks[pos]) == "OR" {
			pos++
			n := parseAnd()
			if n == nil {
				return nil
			}
			args = append(args, n)
		}
		if len(args) == 1 {
			return e
		}
		return &licenseExpr{op: "OR", args: args}
	}
	e := parseOr()
	if e == nil || pos != len(toks) {
		return nil
	}
	return e
}

// eval reports whether the expression can be satisfied under the policy (one acceptable branch of
// every OR, every term of every AND) and why not.
func (e *licenseExpr) eval(lp LicensePolicy) (bool, string) {
	switch e.op {
	case "OR":
		var reasons []string
		for _, a := range e.args {
			ok, why := a.eval(lp)
			if ok {
				return true, ""
			}
			reasons = append(reasons, why)
		}
		return false, strings.Join(reasons, "; ")
	case "AND":
		for _, a := range e.args {
			if ok, why := a.eval(lp); !ok {
				return false, why
			}
		}
		return true, ""
	}
	ok, why := lp.acceptable(e.id)
	if !ok {
		return false, e.id + " " + why
	}
	return true, ""
}

// componentLicense returns the licence text shown for a component and whether it passes.
func (lp LicensePolicy) check(c Component) (label string, ok bool, why string) {
	if c.LicenseExpression != nil && strings.TrimSpace(*c.LicenseExpression) != "" {
		label = strings.TrimSpace(*c.LicenseExpression)
		if e := parseLicenseExpression(label); e != nil {
			ok, why = e.eval(lp)
			return label, ok, why
		}
		ok, why = lp.acceptable(label)
		if !ok {
			why = label + " " + why
		}
		return label, ok, why
	}
	var ids []string
	for _, l := range c.Licenses {
		if l = strings.TrimSpace(l); l != "" {
			ids = append(ids, l)
		}
	}
	if len(ids) == 0 {
		if lp.Unknown {
			return "", false, "the SBOM declares no licence (unknown licences fail per gate.licenses.unknown)"
		}
		return "", true, ""
	}
	// Several declared licences without an expression: each one applies (the conservative reading).
	label = strings.Join(ids, ", ")
	for _, id := range ids {
		if ok, w := lp.acceptable(id); !ok {
			return label, false, id + " " + w
		}
	}
	return label, true, ""
}

// EvaluateLicenses returns one violation per distinct package version whose licence breaks the
// policy. The product's own (primary) components are skipped.
func EvaluateLicenses(lp LicensePolicy, components []Component) []Violation {
	if !lp.On() {
		return nil
	}
	seen := map[string]bool{}
	var out []Violation
	for _, c := range components {
		if c.Primary {
			continue
		}
		label, ok, why := lp.check(c)
		if ok {
			continue
		}
		key := packageKey(c.purl(), c.Name) + "@" + c.Version + "|" + label
		if seen[key] {
			continue
		}
		seen[key] = true
		name := c.Name
		if p, ok := ParsePurl(c.purl()); ok {
			name = p.FullName()
		}
		comp := name
		if c.Version != "" {
			comp += "@" + c.Version
		}
		lic := label
		if lic == "" {
			lic = "no licence declared"
		}
		out = append(out, Violation{Rule: RuleLicense, Component: comp, License: label, PackageKey: packageKey(c.purl(), c.Name),
			Message: fmt.Sprintf("%s: licence %s (%s)", comp, lic, why)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Component < out[j].Component })
	return out
}
