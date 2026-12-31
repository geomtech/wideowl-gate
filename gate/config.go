// Package gate implements wideowl-gate, the CI gate that fails a pipeline when a release's open
// vulnerability findings break the policy committed in the repository's .wideowl.yaml.
//
// The package depends only on the standard library, YAML and JSON Schema so that it can be
// extracted and published as a standalone client. It talks to the public REST API with an API key
// holding the data:read scope; it never writes.
package gate

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v4"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// SchemaJSON is the JSON Schema of .wideowl.yaml version 1, also published at SchemaURL.
//
//go:embed schema/wideowl-v1.schema.json
var SchemaJSON []byte

const (
	SchemaURL         = "https://wideowl.com/schemas/wideowl-v1.schema.json"
	DefaultConfigPath = ".wideowl.yaml"
	maxConfigBytes    = 64 << 10
	maxMatchingWait   = time.Hour
)

// Exit codes. They are part of the public interface: pipelines branch on them.
const (
	ExitPass    = 0 // every rule passed
	ExitPolicy  = 1 // at least one finding (or the absence of an SBOM) breaks the policy
	ExitConfig  = 2 // invalid configuration, flags or environment
	ExitAPI     = 3 // the API refused the request or could not be reached
	ExitTimeout = 4 // the run did not finish within its deadline
)

// Severity ranks, highest first.
var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "unknown": -1}

// Policy is the gate section of .wideowl.yaml with defaults applied.
type Policy struct {
	Severity                         string // critical|high|medium|low|off
	UnknownSeverity                  bool
	Exploitation                     string // signal|determined|off
	Overdue                          bool
	UntriagedAfterDays               *int
	RiskAcceptanceWaivesExploitation bool
	WaitForMatching                  time.Duration
	Licenses                         LicensePolicy
}

// Config is a validated .wideowl.yaml.
type Config struct {
	Version      int
	Organization string
	Product      string
	APIURL       string
	Policy       Policy
}

// DefaultPolicy is applied to every property .wideowl.yaml leaves out (the schema's defaults).
func DefaultPolicy() Policy {
	return Policy{Severity: "high", Exploitation: "signal", Overdue: true, WaitForMatching: 5 * time.Minute}
}

// ConfigError is an invalid configuration file, flag or environment variable (exit code 2).
type ConfigError struct{ Msg string }

func (e *ConfigError) Error() string { return e.Msg }

func configErr(format string, a ...any) error { return &ConfigError{Msg: fmt.Sprintf(format, a...)} }

// apiKeyPattern matches WideOwl API keys (current and legacy prefixes) anywhere in the file,
// comments included: a key committed to a repository must be revoked.
var apiKeyPattern = regexp.MustCompile(`\b(?:wideowl|apogrc)_[a-z2-7]{12}_[A-Za-z0-9_-]{43}`)

var compiledSchema = func() *jsonschema.Schema {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(SchemaJSON))
	if err != nil {
		panic(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(SchemaURL, doc); err != nil {
		panic(err)
	}
	return c.MustCompile(SchemaURL)
}()

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path) // #nosec G304 -- the configuration path the pipeline passes; size-limited and schema-validated
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, configErr("%s not found. Create it (wideowl-gate init prints a starting point) or pass --config.", path)
		}
		return nil, configErr("cannot read %s: %v", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, configErr("cannot read %s: %v", path, err)
	}
	if len(b) > maxConfigBytes {
		return nil, configErr("%s is larger than %d KiB", path, maxConfigBytes>>10)
	}
	return ParseConfig(path, b)
}

// ParseConfig validates configuration bytes against the schema and applies defaults. name is
// used in messages only.
func ParseConfig(name string, b []byte) (*Config, error) {
	if apiKeyPattern.Match(b) {
		return nil, configErr("%s contains a WideOwl API key. Revoke that key now (Organization → API keys), remove it from the file and its history, and pass keys only through the WIDEOWL_API_KEY environment variable.", name)
	}
	var doc any
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, configErr("%s is empty", name)
		}
		return nil, configErr("%s is not valid YAML: %v", name, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, configErr("%s must contain exactly one YAML document", name)
	}
	// Round-trip through JSON so the validator sees JSON types (and non-string keys fail here).
	js, err := json.Marshal(doc)
	if err != nil {
		return nil, configErr("%s cannot be represented as JSON: %v", name, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return nil, configErr("%s: %v", name, err)
	}
	if err := compiledSchema.Validate(inst); err != nil {
		return nil, configErr("%s does not match the schema (%s):\n%s", name, SchemaURL, schemaMessage(err))
	}
	var raw struct {
		Version      int    `json:"version"`
		Organization string `json:"organization"`
		Product      string `json:"product"`
		APIURL       string `json:"api_url"`
		Gate         *struct {
			FailOn *struct {
				Severity           *string `json:"severity"`
				UnknownSeverity    *bool   `json:"unknown_severity"`
				Exploitation       *string `json:"exploitation"`
				Overdue            *bool   `json:"overdue"`
				UntriagedAfterDays *int    `json:"untriaged_after_days"`
				Licenses           *struct {
					Deny    []string `json:"deny"`
					Allow   []string `json:"allow"`
					Unknown bool     `json:"unknown"`
				} `json:"licenses"`
			} `json:"fail_on"`
			RiskAcceptanceWaivesExploitation *bool   `json:"risk_acceptance_waives_exploitation"`
			WaitForMatching                  *string `json:"wait_for_matching"`
		} `json:"gate"`
	}
	if err := json.Unmarshal(js, &raw); err != nil {
		return nil, configErr("%s: %v", name, err)
	}
	c := &Config{Version: raw.Version, Organization: strings.ToLower(raw.Organization),
		Product: strings.ToLower(raw.Product), APIURL: raw.APIURL, Policy: DefaultPolicy()}
	if g := raw.Gate; g != nil {
		if g.FailOn != nil {
			fo := g.FailOn
			if fo.Severity != nil {
				c.Policy.Severity = *fo.Severity
			}
			if fo.UnknownSeverity != nil {
				c.Policy.UnknownSeverity = *fo.UnknownSeverity
			}
			if fo.Exploitation != nil {
				c.Policy.Exploitation = *fo.Exploitation
			}
			if fo.Overdue != nil {
				c.Policy.Overdue = *fo.Overdue
			}
			c.Policy.UntriagedAfterDays = fo.UntriagedAfterDays
			if l := fo.Licenses; l != nil {
				c.Policy.Licenses = LicensePolicy{Deny: l.Deny, Allow: l.Allow, Unknown: l.Unknown}
			}
		}
		if g.RiskAcceptanceWaivesExploitation != nil {
			c.Policy.RiskAcceptanceWaivesExploitation = *g.RiskAcceptanceWaivesExploitation
		}
		if g.WaitForMatching != nil {
			d, err := parseShortDuration(*g.WaitForMatching)
			if err != nil || d > maxMatchingWait {
				return nil, configErr("%s: gate.wait_for_matching must be at most 60m", name)
			}
			c.Policy.WaitForMatching = d
		}
	}
	return c, nil
}

func parseShortDuration(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, errors.New("invalid duration")
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil {
		return 0, err
	}
	switch s[len(s)-1] {
	case 's':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Minute, nil
	}
	return 0, errors.New("invalid duration unit")
}

// schemaMessage flattens a validation error into one line per failing location.
func schemaMessage(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return "  " + err.Error()
	}
	printer := message.NewPrinter(language.English)
	var lines []string
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			loc := "/" + strings.Join(e.InstanceLocation, "/")
			lines = append(lines, fmt.Sprintf("  at %s: %s", loc, e.ErrorKind.LocalizedString(printer)))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// ValidateAPIURL checks an API base URL from the file, a flag or the environment: HTTPS, no
// credentials, no query or fragment. Plain HTTP is allowed only to a loopback host (local stacks).
func ValidateAPIURL(raw string) (string, error) {
	if raw == "" {
		return "", configErr("no API URL: set WIDEOWL_API_URL or api_url in .wideowl.yaml (for example https://app.wideowl.com/api)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", configErr("the API URL %q is not an absolute URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", configErr("the API URL must not contain credentials, a query or a fragment")
	}
	h := u.Hostname()
	loopback := h == "localhost" || h == "127.0.0.1" || h == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return "", configErr("the API URL must use https (plain http is accepted only for localhost)")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// ExampleConfig is what `wideowl-gate init` prints.
func ExampleConfig(org, product string) string {
	if org == "" {
		org = "00000000-0000-0000-0000-000000000000"
	}
	if product == "" {
		product = "00000000-0000-0000-0000-000000000000"
	}
	return `# yaml-language-server: $schema=` + SchemaURL + `
# WideOwl configuration. Commit this file; it holds no secrets. The API key goes in the
# WIDEOWL_API_KEY environment variable (a CI secret) and needs only the data:read scope.
version: 1
organization: ` + org + `   # Organization ID (Organization → API keys)
product: ` + product + `        # Product ID (in the product's URL)
# api_url: https://app.wideowl.com/api  # use your environment's URL or set WIDEOWL_API_URL

gate:
  fail_on:
    severity: high              # critical | high | medium | low | off
    unknown_severity: false     # also fail on findings with no severity data
    exploitation: signal        # signal (CISA KEV or your determination) | determined | off
    overdue: true               # remediation due date passed
    untriaged_after_days: 14    # still under_investigation (no VEX decision) after N days; null = off
    # licenses:                 # licences declared in the SBOM (SPDX identifiers; trailing * = prefix)
    #   deny: [AGPL-3.0*, GPL-3.0*]
    #   unknown: false          # also fail on components with no licence
  # Exceptions are VEX statements and approved risk acceptances recorded in WideOwl, not entries here.
  risk_acceptance_waives_exploitation: false
  wait_for_matching: 5m
`
}
