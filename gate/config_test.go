package gate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const org = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
const prod = "7a9e0b1c-2d3e-4f50-9a1b-2c3d4e5f6a7b"

func base(extra string) string {
	return "version: 1\norganization: " + org + "\nproduct: " + prod + "\n" + extra
}

func TestParseConfigDefaultsAndValues(t *testing.T) {
	c, err := ParseConfig("t", []byte(base("")))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Policy, DefaultPolicy()) || c.Organization != org || c.Product != prod {
		t.Fatalf("defaults: %+v", c)
	}
	c, err = ParseConfig("t", []byte(base(`api_url: https://wideowl.com/api
gate:
  fail_on:
    severity: "off"
    unknown_severity: true
    exploitation: determined
    overdue: false
    untriaged_after_days: 0
  risk_acceptance_waives_exploitation: true
  wait_for_matching: 90s
`)))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Policy
	if p.Severity != "off" || !p.UnknownSeverity || p.Exploitation != "determined" || p.Overdue || p.UntriagedAfterDays == nil ||
		*p.UntriagedAfterDays != 0 || !p.RiskAcceptanceWaivesExploitation || p.WaitForMatching != 90*time.Second || c.APIURL != "https://wideowl.com/api" {
		t.Fatalf("policy: %+v", c)
	}
	// YAML 1.1 "off" unquoted stays the string off (YAML 1.2 semantics), as editors show it.
	c, err = ParseConfig("t", []byte(base("gate:\n  fail_on:\n    severity: off\n    untriaged_after_days: null\n")))
	if err != nil || c.Policy.Severity != "off" || c.Policy.UntriagedAfterDays != nil {
		t.Fatalf("unquoted off: %+v %v", c, err)
	}
}

func TestParseConfigRejectsMalformed(t *testing.T) {
	key := "wideowl_abcdefghijkl_" + strings.Repeat("A", 43)
	legacy := "apogrc_abcdefghijkl_" + strings.Repeat("b", 43)
	cases := map[string]struct{ doc, want string }{
		"empty":              {"", "is empty"},
		"not yaml":           {"version: [1\n", "not valid YAML"},
		"two documents":      {base("") + "---\nversion: 1\n", "exactly one YAML document"},
		"wrong version":      {strings.Replace(base(""), "version: 1", "version: 2", 1), "/version"},
		"missing product":    {"version: 1\norganization: " + org + "\n", "product"},
		"bad uuid":           {strings.Replace(base(""), prod, "my-product", 1), "/product"},
		"unknown top key":    {base("api_key: x\n"), "api_key"},
		"unknown gate key":   {base("gate:\n  ignore: [CVE-2021-44228]\n"), "ignore"},
		"unknown rule":       {base("gate:\n  fail_on:\n    epss: 0.5\n"), "epss"},
		"bad severity":       {base("gate:\n  fail_on:\n    severity: severe\n"), "/gate/fail_on/severity"},
		"bad exploitation":   {base("gate:\n  fail_on:\n    exploitation: kev\n"), "/gate/fail_on/exploitation"},
		"negative days":      {base("gate:\n  fail_on:\n    untriaged_after_days: -1\n"), "untriaged_after_days"},
		"days as string":     {base("gate:\n  fail_on:\n    untriaged_after_days: \"7\"\n"), "untriaged_after_days"},
		"bool as string":     {base("gate:\n  fail_on:\n    overdue: \"yes\"\n"), "overdue"},
		"bad duration":       {base("gate:\n  wait_for_matching: 1h\n"), "wait_for_matching"},
		"duration too long":  {base("gate:\n  wait_for_matching: 61m\n"), "at most 60m"},
		"http url":           {base("api_url: http://wideowl.com/api\n"), "api_url"},
		"credentials in url": {base("api_url: https://user:pass@wideowl.com/api\n"), "api_url"},
		"query in url":       {base("api_url: https://wideowl.com/api?key=x\n"), "api_url"},
		"api key value":      {base("api_url: https://wideowl.com/" + key + "\n"), "contains a WideOwl API key"},
		"api key in comment": {base("# token: " + legacy + "\n"), "contains a WideOwl API key"},
		"not a mapping":      {"- version: 1\n", "/"},
		"duplicate key":      {base("product: " + prod + "\n"), "already"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig(".wideowl.yaml", []byte(tc.doc))
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("want ConfigError, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), legacy) {
				t.Fatalf("error echoes the API key: %v", err)
			}
		})
	}
}

func TestLoadConfigFileErrors(t *testing.T) {
	dir := t.TempDir()
	_, err := LoadConfig(filepath.Join(dir, ".wideowl.yaml"))
	if ExitCode(err) != ExitConfig || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing file: %v", err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, bytes.Repeat([]byte("# padding\n"), 8000), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("large file: %v", err)
	}
	// A billion-laughs style alias expansion is refused by the YAML decoder, not expanded.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n" +
		"d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n" +
		"g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: [*g,*g,*g,*g,*g,*g,*g,*g,*g,*g]\n"
	if _, err := ParseConfig("bomb", []byte(bomb)); err == nil {
		t.Fatal("alias bomb accepted")
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	example := ExampleConfig(org, prod)
	if !strings.Contains(example, "$schema="+SchemaURL) || !strings.Contains(example, "# api_url: https://app.wideowl.com/api") {
		t.Fatalf("example must point at the canonical schema and production API: %s", example)
	}
	c, err := ParseConfig("init", []byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.UntriagedAfterDays == nil || *c.Policy.UntriagedAfterDays != 14 {
		t.Fatalf("example policy: %+v", c.Policy)
	}
}

func TestValidateAPIURL(t *testing.T) {
	ok := map[string]string{
		"https://wideowl.com/api/":    "https://wideowl.com/api",
		"http://127.0.0.1:8080/api":   "http://127.0.0.1:8080/api",
		"http://localhost:3000/api":   "http://localhost:3000/api",
		"https://eu.example.com:8443": "https://eu.example.com:8443",
	}
	for in, want := range ok {
		got, err := ValidateAPIURL(in)
		if err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "wideowl.com/api", "http://wideowl.com/api", "https://u:p@wideowl.com/api",
		"https://wideowl.com/api?x=1", "ftp://wideowl.com", "http://10.0.0.1/api"} {
		if _, err := ValidateAPIURL(in); ExitCode(err) != ExitConfig {
			t.Errorf("%q accepted", in)
		}
	}
}
