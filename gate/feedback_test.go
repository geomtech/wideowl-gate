package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParsePurl(t *testing.T) {
	for in, want := range map[string]Purl{
		"pkg:npm/%40babel/core@7.24.0":                                  {Type: "npm", Namespace: "@babel", Name: "core", Version: "7.24.0"},
		"pkg:npm/@babel/core@7.24.0":                                    {Type: "npm", Namespace: "@babel", Name: "core", Version: "7.24.0"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar": {Type: "maven", Namespace: "org.apache.logging.log4j", Name: "log4j-core", Version: "2.14.1"},
		"pkg:golang/github.com/gin-gonic/gin@v1.9.0":                    {Type: "golang", Namespace: "github.com/gin-gonic", Name: "gin", Version: "v1.9.0"},
		"pkg:pypi/Django@4.2#sub":                                       {Type: "pypi", Name: "Django", Version: "4.2"},
		"pkg:cargo/serde":                                               {Type: "cargo", Name: "serde"},
	} {
		got, ok := ParsePurl(in)
		if !ok || got != want {
			t.Errorf("%s: got %+v %v, want %+v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "npm/x", "pkg:", "pkg:npm", "pkg:npm/"} {
		if _, ok := ParsePurl(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if k1, k2 := packageKey("pkg:pypi/Foo_Bar@1", ""), packageKey("pkg:pypi/foo-bar@2", ""); k1 != k2 {
		t.Errorf("PEP 503 names: %s != %s", k1, k2)
	}
	if got := (Purl{Type: "maven", Namespace: "g", Name: "a"}).FullName(); got != "g:a" {
		t.Errorf("maven name %s", got)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1}, {"v1.2.3", "1.2.3", 0}, {"1.0", "1.0.0", 0}, {"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0rc1", "1.0.0", -1}, {"1.0.0-alpha", "1.0.0-beta", -1}, {"2.0.0", "10.0.0", -1},
		{"1.0.0.post1", "1.0.0", 1}, {"4.17.21", "4.17.20", 1}, {"1.0.0+build.5", "1.0.0", 0},
		{"0.0.0-20230101-abcdef", "0.0.0-20220101-abcdef", 1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
	for _, c := range []struct {
		cur   string
		fixed []string
		want  string
	}{
		{"2.0.1", []string{"1.2.5", "2.0.3", "3.0.0"}, "2.0.3"},
		{"1.0.0", []string{"1.0.0"}, ""},
		{"4.17.20", []string{"4.17.21"}, "4.17.21"},
		{"", []string{"2.0", "1.5"}, "1.5"},
		{"1.0", nil, ""},
	} {
		if got := MinimumFixedVersion(c.cur, c.fixed); got != c.want {
			t.Errorf("MinimumFixedVersion(%s, %v) = %q, want %q", c.cur, c.fixed, got, c.want)
		}
	}
}

func comp(name, version, purl, expr string, lic ...string) Component {
	c := Component{ID: name + version, Name: name, Version: version, Licenses: lic}
	if purl != "" {
		c.Purl = &purl
	}
	if expr != "" {
		c.LicenseExpression = &expr
	}
	return c
}

func TestLicenseRules(t *testing.T) {
	deny := LicensePolicy{Deny: []string{"GPL-3.0*", "AGPL-*"}}
	cases := []struct {
		c    Component
		lp   LicensePolicy
		fail bool
	}{
		{comp("a", "1", "", "MIT"), deny, false},
		{comp("b", "1", "", "GPL-3.0-only"), deny, true},
		{comp("c", "1", "", "MIT OR GPL-3.0-only"), deny, false},     // one acceptable alternative
		{comp("d", "1", "", "MIT AND GPL-3.0-or-later"), deny, true}, // every term applies
		{comp("e", "1", "", "(Apache-2.0 OR AGPL-3.0-only) AND BSD-3-Clause"), deny, false},
		{comp("f", "1", "", "GPL-3.0-only WITH Classpath-exception-2.0"), deny, true},
		{comp("g", "1", "", "", "MIT", "AGPL-3.0-only"), deny, true}, // listed licences all apply
		{comp("h", "1", "", ""), deny, false},                        // unknown passes by default
		{comp("h", "1", "", ""), LicensePolicy{Unknown: true}, true},
		{comp("i", "1", "", "BSD-2-Clause"), LicensePolicy{Allow: []string{"MIT", "Apache-2.0"}}, true},
		{comp("j", "1", "", "mit"), LicensePolicy{Allow: []string{"MIT"}}, false}, // case-insensitive
		{comp("k", "1", "", "MIT"), LicensePolicy{Allow: []string{"MIT"}, Deny: []string{"MIT"}}, true},
		{comp("l", "1", "", "MIT OR ("), deny, false}, // malformed: treated as one identifier
	}
	for _, c := range cases {
		vs := EvaluateLicenses(c.lp, []Component{c.c})
		if (len(vs) > 0) != c.fail {
			t.Errorf("%s %v under %+v: violations %+v", c.c.Name, c.c.LicenseExpression, c.lp, vs)
		}
	}
	// The product's own component and duplicates are skipped.
	p := comp("self", "1", "", "AGPL-3.0-only")
	p.Primary = true
	dup := comp("b", "1", "pkg:npm/b@1", "GPL-3.0-only")
	vs := EvaluateLicenses(deny, []Component{p, dup, dup})
	if len(vs) != 1 || vs[0].Rule != RuleLicense || vs[0].Component != "b@1" || !strings.Contains(vs[0].Message, "denied by GPL-3.0*") {
		t.Fatalf("violations: %+v", vs)
	}
	if EvaluateLicenses(LicensePolicy{}, []Component{dup}) != nil {
		t.Fatal("no rules, no violations")
	}
}

func finding(id, vuln, name, version, purl string, fixed ...string) Finding {
	f := Finding{ID: id, VulnerabilityID: vuln, Status: "open", FixedVersions: fixed}
	f.Component.Name, f.Component.Version, f.Component.Purl = name, version, purl
	f.Signals.Severity = "high"
	return f
}

func workspace(t *testing.T, files map[string]string) Workspace {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return DetectWorkspace(dir)
}

func TestRemediationCommands(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name   string
		files  map[string]string
		f      Finding
		direct *bool
		via    []string
		cmd    string // expected substring of the commands
		snip   string // expected substring of the snippet
		line   int
	}{
		{"npm direct", map[string]string{"package.json": "{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.20\"\n  }\n}", "package-lock.json": "{}"},
			finding("1", "CVE-1", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "4.17.21"), &yes, nil, "npm install lodash@^4.17.21", "", 3},
		{"npm transitive", map[string]string{"package.json": "{}"},
			finding("1", "CVE-1", "minimist", "1.2.5", "pkg:npm/minimist@1.2.5", "1.2.6"), &no, []string{"mkdirp@0.5.5"}, "npm update minimist", `"overrides"`, 1},
		{"pnpm direct", map[string]string{"package.json": "{}", "pnpm-lock.yaml": ""},
			finding("1", "CVE-1", "core", "7.0.0", "pkg:npm/%40babel/core@7.0.0", "7.1.0"), &yes, nil, "pnpm add @babel/core@^7.1.0", "", 1},
		{"pnpm transitive", map[string]string{"package.json": "{}", "pnpm-lock.yaml": ""},
			finding("1", "CVE-1", "x", "1.0.0", "pkg:npm/x@1.0.0", "1.0.1"), &no, nil, "pnpm update --recursive x@1.0.1", "overrides:", 1},
		{"yarn", map[string]string{"yarn.lock": ""},
			finding("1", "CVE-1", "x", "1.0.0", "pkg:npm/x@1.0.0", "1.0.1"), nil, nil, "yarn add x@^1.0.1", "", 0},
		{"go", map[string]string{"go.mod": "module m\n\nrequire golang.org/x/net v0.17.0\n"},
			finding("1", "CVE-1", "golang.org/x/net", "v0.17.0", "pkg:golang/golang.org/x/net@v0.17.0", "0.23.0"), nil, nil, "go get golang.org/x/net@v0.23.0", "", 3},
		{"go stdlib", nil, finding("1", "CVE-1", "stdlib", "go1.22.1", "pkg:golang/stdlib@go1.22.1", "1.22.2"), nil, nil, "go get toolchain@go1.22.2", "", 0},
		{"pip", map[string]string{"requirements.txt": "django==4.2\n"},
			finding("1", "CVE-1", "Django", "4.2", "pkg:pypi/django@4.2", "4.2.11"), nil, nil, "pip install --upgrade 'django>=4.2.11'", "", 1},
		{"uv transitive", map[string]string{"uv.lock": "", "pyproject.toml": ""},
			finding("1", "CVE-1", "idna", "3.6", "pkg:pypi/idna@3.6", "3.7"), &no, nil, "uv lock --upgrade-package idna==3.7", "", 0},
		{"poetry", map[string]string{"poetry.lock": ""},
			finding("1", "CVE-1", "requests", "2.30.0", "pkg:pypi/requests@2.30.0", "2.32.0"), &yes, nil, "poetry add requests@^2.32.0", "", 0},
		{"maven direct", map[string]string{"pom.xml": "<project>\n<dependency>\n<artifactId>log4j-core</artifactId>\n</dependency>\n</project>"},
			finding("1", "CVE-1", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.17.1"), &yes, nil,
			"mvn versions:use-dep-version -Dincludes=org.apache.logging.log4j:log4j-core -DdepVersion=2.17.1 -DforceVersion=true", "", 3},
		{"maven transitive", map[string]string{"pom.xml": "<project/>"},
			finding("1", "CVE-1", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.17.1"), &no, nil, "", "<dependencyManagement>", 1},
		{"gradle transitive", map[string]string{"build.gradle.kts": ""},
			finding("1", "CVE-1", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.17.1"), &no, nil, "",
			`implementation("org.apache.logging.log4j:log4j-core:2.17.1")`, 1},
		{"cargo", map[string]string{"Cargo.toml": ""},
			finding("1", "CVE-1", "h2", "0.3.24", "pkg:cargo/h2@0.3.24", "0.3.26"), nil, nil, "cargo update --package h2 --precise 0.3.26", "", 1},
		{"nuget", nil, finding("1", "CVE-1", "Newtonsoft.Json", "12.0.1", "pkg:nuget/Newtonsoft.Json@12.0.1", "13.0.1"), nil, nil,
			"dotnet add package Newtonsoft.Json --version 13.0.1", "", 0},
		{"nuget central", map[string]string{"Directory.Packages.props": "<Project/>"},
			finding("1", "CVE-1", "Newtonsoft.Json", "12.0.1", "pkg:nuget/Newtonsoft.Json@12.0.1", "13.0.1"), nil, nil, "", `<PackageVersion Include="Newtonsoft.Json" Version="13.0.1" />`, 1},
		{"composer direct", map[string]string{"composer.json": ""},
			finding("1", "CVE-1", "http-kernel", "5.4.0", "pkg:composer/symfony/http-kernel@5.4.0", "5.4.20"), &yes, nil, "composer require symfony/http-kernel:^5.4.20", "", 1},
		{"composer transitive", nil,
			finding("1", "CVE-1", "http-kernel", "5.4.0", "pkg:composer/symfony/http-kernel@5.4.0", "5.4.20"), &no, nil, "composer update symfony/http-kernel --with-all-dependencies", "", 0},
		{"shell quoting", nil, finding("1", "CVE-1", "x", "1", "pkg:npm/x%3Brm@1", "2"), nil, nil, "npm install 'x;rm@^2'", "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := Workspace{}
			if c.files != nil {
				w = workspace(t, c.files)
			}
			rs := BuildRemediations([]Finding{c.f}, &fakeDeps{direct: c.direct, via: c.via}, w)
			if len(rs) != 1 {
				t.Fatalf("remediations: %+v", rs)
			}
			r := rs[0]
			if c.cmd != "" && !strings.Contains(strings.Join(r.Commands, "\n"), c.cmd) {
				t.Errorf("commands %q, want %q", r.Commands, c.cmd)
			}
			if c.snip != "" && !strings.Contains(r.Snippet, c.snip) {
				t.Errorf("snippet %q, want %q", r.Snippet, c.snip)
			}
			if c.line != 0 && r.Line != c.line {
				t.Errorf("line %d, want %d (manifest %s)", r.Line, c.line, r.Manifest)
			}
			if r.FixedVersion == "" || len(r.Fixes) != 1 {
				t.Errorf("fix: %+v", r)
			}
		})
	}
}

// fakeDeps makes BuildRemediations testable without a graph.
type fakeDeps struct {
	direct *bool
	via    []string
}

func (f *fakeDeps) Position(string, string, string) (*bool, []string) { return f.direct, f.via }

func TestRemediationGroupsAndUnfixed(t *testing.T) {
	fs := []Finding{
		finding("1", "CVE-1", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15", "4.17.16"),
		finding("2", "CVE-2", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15", "4.17.21"),
		finding("3", "CVE-3", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15"),
		finding("4", "CVE-4", "left-pad", "1.0.0", "pkg:npm/left-pad@1.0.0"),
	}
	rs := BuildRemediations(fs, nil, Workspace{})
	if len(rs) != 2 || rs[0].Package != "lodash" || rs[0].FixedVersion != "4.17.21" ||
		!reflect.DeepEqual(rs[0].Fixes, []string{"CVE-1", "CVE-2"}) || !reflect.DeepEqual(rs[0].Unfixed, []string{"CVE-3"}) {
		t.Fatalf("lodash: %+v", rs)
	}
	if rs[1].FixedVersion != "" || len(rs[1].Commands) != 0 || !strings.Contains(rs[1].Note, "No advisory lists a fixed version") {
		t.Fatalf("left-pad: %+v", rs[1])
	}
}

func TestDependencyIndex(t *testing.T) {
	// app -> express -> body-parser -> qs ; app -> qs is not direct; app -> lodash direct.
	comps := []Component{
		{ID: "app", SbomID: "s1", Name: "app", Primary: true},
		{ID: "ex", SbomID: "s1", Name: "express", Version: "4.17.0", Purl: ptr("pkg:npm/express@4.17.0")},
		{ID: "bp", SbomID: "s1", Name: "body-parser", Version: "1.19.0", Purl: ptr("pkg:npm/body-parser@1.19.0")},
		{ID: "qs", SbomID: "s1", Name: "qs", Version: "6.7.0", Purl: ptr("pkg:npm/qs@6.7.0")},
		{ID: "lo", SbomID: "s1", Name: "lodash", Version: "4.17.20", Purl: ptr("pkg:npm/lodash@4.17.20")},
		{ID: "x", SbomID: "s2", Name: "other", Version: "1", Purl: ptr("pkg:npm/other@1")},
	}
	var g Graph
	g.Nodes = append(g.Nodes, struct {
		ID      string `json:"id"`
		Primary bool   `json:"primary"`
	}{ID: "app", Primary: true})
	for _, e := range [][2]string{{"app", "ex"}, {"ex", "bp"}, {"bp", "qs"}, {"app", "lo"}} {
		g.Edges = append(g.Edges, struct {
			From string `json:"from"`
			To   string `json:"to"`
			Kind string `json:"kind"`
		}{e[0], e[1], "depends_on"})
	}
	d := NewDependencyIndex(comps, map[string]Graph{"s1": g, "s2": {}})
	if dir, via := d.Position("pkg:npm/qs@6.7.0", "qs", "6.7.0"); dir == nil || *dir || !reflect.DeepEqual(via, []string{"express@4.17.0"}) {
		t.Fatalf("qs: %v %v", dir, via)
	}
	if dir, _ := d.Position("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"); dir == nil || !*dir {
		t.Fatalf("lodash: %v", dir)
	}
	if dir, _ := d.Position("pkg:npm/other@1", "other", "1"); dir != nil {
		t.Fatal("an SBOM without a graph says nothing")
	}
	g.Truncated = true
	d = NewDependencyIndex(comps, map[string]Graph{"s1": g})
	if dir, _ := d.Position("pkg:npm/qs@6.7.0", "qs", "6.7.0"); dir != nil {
		t.Fatal("a truncated graph is not used")
	}
}

func ptr(s string) *string { return &s }

func TestSplitByBase(t *testing.T) {
	base := []Finding{
		finding("b1", "GHSA-aaaa", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15"),
		finding("b2", "CVE-9", "minimist", "1.2.0", "pkg:npm/minimist@1.2.0"),
	}
	base[0].Aliases = []string{"CVE-1"}
	head := []Finding{
		finding("h1", "CVE-1", "lodash", "4.17.19", "pkg:npm/lodash@4.17.19"), // same vulnerability, other version
		finding("h2", "CVE-2", "lodash", "4.17.19", "pkg:npm/lodash@4.17.19"),
	}
	fresh, existing, fixed := splitByBase(head, base)
	if len(fresh) != 1 || fresh[0].ID != "h2" || len(existing) != 1 || existing[0].ID != "h1" {
		t.Fatalf("fresh %+v existing %+v", fresh, existing)
	}
	if !reflect.DeepEqual(fixed, []FixedFinding{{Vuln: "CVE-9", Component: "minimist@1.2.0"}}) {
		t.Fatalf("fixed: %+v", fixed)
	}
}

func sampleReport() *Report {
	f := finding("f1", "CVE-2021-23337", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "4.17.21")
	f.Signals.Severity = "critical"
	f.Signals.Cvss = &struct {
		Version string  `json:"version"`
		Score   float64 `json:"score"`
	}{"3.1", 7.2}
	sum := "Command injection | in `template` <script> reported by @octocat"
	f.Summary = &sum
	low := finding("f2", "CVE-2", "ms", "2.0.0", "pkg:npm/ms@2.0.0", "2.0.1")
	low.Signals.Severity = "low"
	ev := Evaluate(DefaultPolicy(), []Finding{f, low}, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))
	ev.Violations = append(ev.Violations, Violation{Rule: RuleLicense, Component: "gpl-lib@1", License: "GPL-3.0-only",
		PackageKey: "pkg:npm//gpl-lib", Message: "gpl-lib@1: licence GPL-3.0-only (GPL-3.0-only denied by GPL-3.0*)"})
	w := Workspace{}
	r := &Report{Result: "fail", ExitCode: 1, OrganizationID: "org", Release: ReleaseRef{ID: "rel", Version: "1.0.0", ProductID: "prod", ProductName: "Gateway"},
		EvaluatedAt: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), Evaluation: ev, Disclaimer: Disclaimer, Warnings: []string{},
		AppURL: "https://wideowl.example", findings: []Finding{f, low}}
	r.Remediations = BuildRemediations([]Finding{f, low}, nil, w)
	r.fixIndex = map[string]Remediation{}
	for _, m := range r.Remediations {
		r.fixIndex[m.Key+"@"+m.CurrentVersion] = m
	}
	for i := range r.Evaluation.Violations {
		if r.Evaluation.Violations[i].FindingID != "" {
			r.Evaluation.Violations[i].URL = FindingURL(r.AppURL, "org", r.Evaluation.Violations[i].FindingID)
		}
	}
	r.Diff = &DiffReport{Base: ReleaseRef{Version: "0.9.0"}, NewFindings: 2, ExistingFindings: 1,
		Fixed:              []FixedFinding{{Vuln: "CVE-7", Component: "qs@6.0.0"}},
		ExistingViolations: []Violation{{Rule: RuleSeverity, FindingID: "f9", Vuln: "CVE-8", Component: "a@1", Severity: "high", Message: "CVE-8 in a@1: severity high"}}}
	return r
}

func TestSARIF(t *testing.T) {
	r := sampleReport()
	var b bytes.Buffer
	if err := WriteSARIF(&b, r, FormatOptions{PathPrefix: "services/api", ToolVersion: "v0.2.0"}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
						Help       struct {
							Markdown string `json:"markdown"`
						} `json:"help"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Message   struct{ Text string }
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if doc.Version != "2.1.0" || run.Tool.Driver.Name != "WideOwl gate" || len(run.Results) != 3 {
		t.Fatalf("sarif: %s", b.String())
	}
	byRule := map[string]int{}
	for i, res := range run.Results {
		byRule[res.RuleID] = i
		if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.Region.StartLine < 1 || res.PartialFingerprints["wideowlFinding/v1"] == "" {
			t.Fatalf("result %d: %+v", i, res)
		}
		if res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "services/api/.wideowl.yaml" {
			t.Fatalf("uri %s", res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	}
	crit := run.Results[byRule["CVE-2021-23337"]]
	if crit.Level != "error" || !strings.Contains(crit.Message.Text, "Fixed in 4.17.21") || !strings.Contains(crit.Message.Text, "npm install lodash@^4.17.21") {
		t.Fatalf("critical: %+v", crit)
	}
	if run.Results[byRule["CVE-2"]].Level != "note" || run.Results[byRule["wideowl/license"]].Level != "error" {
		t.Fatalf("levels: %+v", run.Results)
	}
	if run.Tool.Driver.Rules[0].Properties["security-severity"] != "7.2" {
		t.Fatalf("security-severity: %+v", run.Tool.Driver.Rules[0].Properties)
	}
	if !strings.Contains(run.Tool.Driver.Rules[0].Help.Markdown, "https://wideowl.example/go/orgs/org/findings/f1") {
		t.Fatalf("help: %s", run.Tool.Driver.Rules[0].Help.Markdown)
	}
}

func TestCodeQualityAndJUnit(t *testing.T) {
	r := sampleReport()
	var b bytes.Buffer
	if err := WriteCodeQuality(&b, r, FormatOptions{}); err != nil {
		t.Fatal(err)
	}
	var issues []struct {
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	if err := json.Unmarshal(b.Bytes(), &issues); err != nil || len(issues) != 3 {
		t.Fatalf("code quality: %v %s", err, b.String())
	}
	for _, i := range issues {
		if i.Description == "" || i.CheckName == "" || len(i.Fingerprint) != 64 || i.Location.Path != ".wideowl.yaml" || i.Location.Lines.Begin != 1 {
			t.Fatalf("issue: %+v", i)
		}
		if !strings.Contains("info minor major critical blocker", i.Severity) {
			t.Fatalf("severity %s", i.Severity)
		}
	}
	b.Reset()
	if err := WriteJUnit(&b, r); err != nil {
		t.Fatal(err)
	}
	var suites struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
		Suite    struct {
			Skipped int `xml:"skipped,attr"`
			Cases   []struct {
				Name    string `xml:"name,attr"`
				Failure *struct {
					Body string `xml:",chardata"`
				} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(b.Bytes(), &suites); err != nil {
		t.Fatalf("junit: %v\n%s", err, b.String())
	}
	if suites.Failures != 2 || suites.Suite.Skipped != 1 || suites.Tests != 3 {
		t.Fatalf("junit counts: %+v\n%s", suites, b.String())
	}
	if c := suites.Suite.Cases[0]; c.Failure == nil || !strings.Contains(c.Failure.Body, "$ npm install lodash@^4.17.21") {
		t.Fatalf("first case: %+v", c)
	}
}

func TestCommentMarkdown(t *testing.T) {
	r := sampleReport()
	var b strings.Builder
	WriteComment(&b, r)
	s := b.String()
	for _, want := range []string{
		CommentMarker("prod") + "\n", "❌ WideOwl gate failed: Gateway 1.0.0", "Compared with **0.9.0**", "**1 fixed by this change**",
		"[CVE-2021-23337](https://wideowl.example/go/orgs/org/findings/f1)", "| 4.17.21 |", "```sh\nnpm install lodash@^4.17.21\n```",
		"<details><summary>Already in 0.9.0, not failing this change: 1 violation(s)</summary>", "- CVE-7 in qs@6.0.0", "Licence",
		"not a conformity assessment",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("comment lacks %q:\n%s", want, s)
		}
	}
	// The summary is advisory text: it never reaches the comment unescaped.
	if strings.Contains(s, "<script>") {
		t.Fatal("unescaped HTML")
	}
	if !strings.HasPrefix(s, CommentMarker("prod")) {
		t.Fatal("the marker must open the comment")
	}
	// "@name" would notify a user or team: npm scopes and advisory text are wrapped in code spans.
	if got := mdCell("@babel/core@7.0.0 via @acme/ui, mail a@b.c (@octocat)"); got != "`@babel/core@7.0.0` via `@acme/ui`, mail a@b.c (`@octocat`)" {
		t.Fatalf("mentions: %s", got)
	}
	var text bytes.Buffer
	WriteText(&text, r)
	for _, want := range []string{"Compared with 0.9.0", "How to fix:", "$ npm install lodash@^4.17.21", "Fixed by this change:", "https://wideowl.example/go/orgs/org/findings/f1"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, text.String())
		}
	}
	if f := fence("a ``` b ```` c"); f != "`````" {
		t.Fatalf("fence %q", f)
	}
}

func TestDetectCommentTarget(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(ev, []byte(`{"pull_request":{"number":42}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	gh := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": ev,
		"GITHUB_TOKEN": "ghs_x", "GITHUB_REPOSITORY": "acme/app"}
	tg, why := DetectCommentTarget(env(gh))
	if tg == nil || tg.Kind != "github" || tg.Number != 42 || tg.Repo != "acme/app" || tg.APIURL != "https://api.github.com" {
		t.Fatalf("github: %+v %s", tg, why)
	}
	gh["GITHUB_EVENT_NAME"] = "push"
	if tg, why := DetectCommentTarget(env(gh)); tg != nil || !strings.Contains(why, "not a pull_request event") {
		t.Fatalf("push: %+v %s", tg, why)
	}
	gl := map[string]string{"GITLAB_CI": "true", "CI_MERGE_REQUEST_IID": "7", "CI_PROJECT_ID": "99", "CI_API_V4_URL": "https://gitlab.example/api/v4"}
	if tg, why := DetectCommentTarget(env(gl)); tg != nil || !strings.Contains(why, "WIDEOWL_GITLAB_TOKEN") {
		t.Fatalf("gitlab without token: %+v %s", tg, why)
	}
	gl["WIDEOWL_GITLAB_TOKEN"] = "glpat-x"
	if tg, _ := DetectCommentTarget(env(gl)); tg == nil || tg.Kind != "gitlab" || tg.Number != 7 || tg.Display != "merge request !7" {
		t.Fatalf("gitlab: %+v", tg)
	}
	if tg, _ := DetectCommentTarget(env(map[string]string{})); tg != nil {
		t.Fatal("no CI, no target")
	}
}

// fakeForge is a minimal GitHub or GitLab comments API.
type fakeForge struct {
	kind     string
	token    string
	comments map[int64]string
	next     int64
	calls    []string
	status   int // forced status for writes
	locked   map[int64]bool
}

func (f *fakeForge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	ok := r.Header.Get("Authorization") == "Bearer "+f.token
	if f.kind == "gitlab" {
		ok = r.Header.Get("PRIVATE-TOKEN") == f.token
	}
	if !ok {
		w.WriteHeader(401)
		return
	}
	if r.Method != http.MethodGet && f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if r.Method == http.MethodPatch || r.Method == http.MethodPut {
		parts := strings.Split(r.URL.Path, "/")
		var id int64
		_ = json.Unmarshal([]byte(parts[len(parts)-1]), &id)
		if f.locked[id] {
			w.WriteHeader(403)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		var out []map[string]any
		for id := int64(1); id <= f.next; id++ {
			if body, ok := f.comments[id]; ok {
				out = append(out, map[string]any{"id": id, "body": body, "system": false})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case http.MethodPost, http.MethodPatch, http.MethodPut:
		var in struct{ Body string }
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &in)
		if r.Method == http.MethodPost {
			f.next++
			f.comments[f.next] = in.Body
		} else {
			parts := strings.Split(r.URL.Path, "/")
			var id int64
			_ = json.Unmarshal([]byte(parts[len(parts)-1]), &id)
			f.comments[id] = in.Body
		}
		_, _ = w.Write([]byte(`{"id":1}`))
	}
}

func TestPublishComment(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"github", "gitlab"} {
		t.Run(kind, func(t *testing.T) {
			f := &fakeForge{kind: kind, token: "secret-token-123", comments: map[int64]string{}}
			f.next = 1
			f.comments[1] = "a human comment that mentions " + CommentMarker("p") // not at the start: not ours
			srv := httptest.NewServer(f)
			defer srv.Close()
			tg := CommentTarget{Kind: kind, APIURL: srv.URL, Token: f.token, Repo: "acme/app", Number: 5, Display: "PR 5"}
			if kind == "gitlab" {
				tg.Repo = "42"
			}
			marker := CommentMarker("p")
			if a, err := PublishComment(ctx, nil, tg, marker, marker+"\nclean", false); err != nil || a != "skipped" {
				t.Fatalf("skip: %s %v", a, err)
			}
			if a, err := PublishComment(ctx, nil, tg, marker, marker+"\nfirst", true); err != nil || a != "created" {
				t.Fatalf("create: %s %v", a, err)
			}
			if a, err := PublishComment(ctx, nil, tg, marker, marker+"\nsecond", false); err != nil || a != "updated" {
				t.Fatalf("update: %s %v", a, err)
			}
			if len(f.comments) != 2 || f.comments[2] != marker+"\nsecond" || !strings.HasPrefix(f.comments[1], "a human") {
				t.Fatalf("comments: %+v (calls %v)", f.comments, f.calls)
			}
			long := marker + "\n" + strings.Repeat("é", 40000)
			if _, err := PublishComment(ctx, nil, tg, marker, long, true); err != nil || len(f.comments[2]) > maxCommentBytes+200 ||
				!strings.Contains(f.comments[2], "shortened") {
				t.Fatalf("long comment: %v %d", err, len(f.comments[2]))
			}
			f.status = 403
			_, err := PublishComment(ctx, nil, tg, marker, marker+"\nthird", true)
			if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), f.token) {
				t.Fatalf("403: %v", err)
			}
			// A comment planted by someone else, which this token cannot edit, does not hide the result.
			f.status = 0
			f.next++
			f.comments = map[int64]string{f.next: marker + "\nplanted"}
			f.locked = map[int64]bool{f.next: true}
			if a, err := PublishComment(ctx, nil, tg, marker, marker+"\nreal", false); err != nil || a != "created" || len(f.comments) != 2 {
				t.Fatalf("planted: %s %v %+v", a, err, f.comments)
			}
			bad := tg
			bad.APIURL = "http://forge.example"
			if _, err := PublishComment(ctx, nil, bad, marker, "x", true); err == nil {
				t.Fatal("plain http to a non-loopback host must be refused")
			}
		})
	}
}

func TestGitHubAnnotationsOnManifestLines(t *testing.T) {
	r := sampleReport()
	for i := range r.Remediations {
		if r.Remediations[i].Package == "lodash" {
			r.Remediations[i].Manifest, r.Remediations[i].Line = "package.json", 3
		}
	}
	var b strings.Builder
	WriteGitHubAnnotations(&b, r, FormatOptions{PathPrefix: "services/api"})
	if !strings.Contains(b.String(), "::error file=services/api/package.json,line=3,title=WideOwl gate%3A Severity threshold::CVE-2021-23337 in lodash@4.17.20") ||
		!strings.Contains(b.String(), "Fix: npm install lodash@^4.17.21") {
		t.Fatalf("annotations:\n%s", b.String())
	}
	b.Reset()
	WriteGitHubAnnotations(&b, r)
	if strings.Contains(b.String(), "file=") {
		t.Fatalf("no format options, no file: %s", b.String())
	}
}
