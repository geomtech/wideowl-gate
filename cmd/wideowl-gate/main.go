// Command wideowl-gate fails a CI pipeline when a release breaks the vulnerability policy committed
// in the repository's .wideowl.yaml.
//
//	wideowl-gate [check] --release-version 1.4.0     evaluate a release (default command)
//	wideowl-gate validate [--config .wideowl.yaml]    validate the configuration only (no API call)
//	wideowl-gate init [--org ID --product ID]         print a starting .wideowl.yaml
//	wideowl-gate schema                               print the configuration's JSON Schema
//	wideowl-gate version
//
// Environment: WIDEOWL_API_KEY (required for check; data:read scope), WIDEOWL_API_URL,
// WIDEOWL_RELEASE_VERSION, WIDEOWL_RELEASE_ID. The API key is never read from a file or a flag.
//
// Exit codes: 0 pass, 1 policy failure, 2 invalid configuration or usage, 3 API error, 4 timeout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/geomtech/wideowl-gate/gate"
)

// version is set at build time (-ldflags "-X main.version=v1.0.0").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// deps lets tests replace the clock and the HTTP client.
type deps struct {
	now          func() time.Time
	httpClient   *http.Client
	pollInterval time.Duration
	sleep        func(ctx context.Context, d time.Duration) error
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return runWith(ctx, args, getenv, stdout, stderr, deps{})
}

func runWith(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, d deps) int {
	cmd := "check"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "check":
		return check(ctx, args, getenv, stdout, stderr, d)
	case "validate":
		fs := flag.NewFlagSet("validate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		path := fs.String("config", gate.DefaultConfigPath, "configuration file")
		if err := fs.Parse(args); err != nil {
			return gate.ExitConfig
		}
		if _, err := gate.LoadConfig(*path); err != nil {
			fmt.Fprintln(stderr, "wideowl-gate:", err)
			return gate.ExitConfig
		}
		fmt.Fprintf(stdout, "%s is valid.\n", *path)
		return gate.ExitPass
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		org := fs.String("org", "", "organization ID")
		product := fs.String("product", "", "product ID")
		if err := fs.Parse(args); err != nil {
			return gate.ExitConfig
		}
		fmt.Fprint(stdout, gate.ExampleConfig(*org, *product))
		return gate.ExitPass
	case "schema":
		stdout.Write(gate.SchemaJSON)
		return gate.ExitPass
	case "version":
		fmt.Fprintln(stdout, "wideowl-gate", version)
		return gate.ExitPass
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return gate.ExitPass
	}
	fmt.Fprintf(stderr, "wideowl-gate: unknown command %q\n%s\n", cmd, usage)
	return gate.ExitConfig
}

const usage = `Usage:
  wideowl-gate [check] --release-version <version> | --release-id <id> [--config .wideowl.yaml] [--format text|json] [--timeout 15m]
  wideowl-gate validate [--config .wideowl.yaml]
  wideowl-gate init [--org <id>] [--product <id>]
  wideowl-gate schema | version

Environment: WIDEOWL_API_KEY (data:read scope), WIDEOWL_API_URL, WIDEOWL_RELEASE_VERSION, WIDEOWL_RELEASE_ID.
Exit codes: 0 pass, 1 policy failure, 2 invalid configuration or usage, 3 API error, 4 timeout.`

func check(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, d deps) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", gate.DefaultConfigPath, "configuration file")
	relVersion := fs.String("release-version", getenv("WIDEOWL_RELEASE_VERSION"), "release version to evaluate")
	relID := fs.String("release-id", getenv("WIDEOWL_RELEASE_ID"), "release ID to evaluate (instead of --release-version)")
	apiURL := fs.String("api-url", "", "API base URL (overrides WIDEOWL_API_URL and api_url)")
	format := fs.String("format", "text", "output format: text or json")
	timeout := fs.Duration("timeout", 15*time.Minute, "time limit for the whole run")
	if err := fs.Parse(args); err != nil {
		return gate.ExitConfig
	}
	jsonOut := *format == "json"
	fail := func(code int, err error) int {
		if jsonOut {
			_ = gate.WriteErrorJSON(stdout, code, err)
		}
		fmt.Fprintln(stderr, "wideowl-gate:", err)
		if getenv("GITHUB_ACTIONS") == "true" {
			fmt.Fprintf(stdout, "::error title=WideOwl gate::%s\n", strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(err.Error()))
			writeGitHubOutputs(getenv, "error", code, 0)
		}
		return code
	}
	if *format != "text" && *format != "json" {
		return fail(gate.ExitConfig, errors.New("--format must be text or json"))
	}
	if fs.NArg() > 0 {
		return fail(gate.ExitConfig, fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	if *timeout <= 0 || *timeout > 2*time.Hour {
		return fail(gate.ExitConfig, errors.New("--timeout must be between 1s and 2h"))
	}
	if *relVersion != "" && *relID != "" {
		return fail(gate.ExitConfig, errors.New("use either --release-version or --release-id, not both"))
	}
	cfg, err := gate.LoadConfig(*path)
	if err != nil {
		return fail(gate.ExitConfig, err)
	}
	base := *apiURL
	if base == "" {
		base = getenv("WIDEOWL_API_URL")
	}
	if base == "" {
		base = cfg.APIURL
	}
	base, err = gate.ValidateAPIURL(base)
	if err != nil {
		return fail(gate.ExitConfig, err)
	}
	key := strings.TrimSpace(getenv("WIDEOWL_API_KEY"))
	if key == "" {
		return fail(gate.ExitConfig, errors.New("WIDEOWL_API_KEY is not set (store an API key with the data:read scope as a CI secret)"))
	}
	if strings.IndexFunc(key, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		// Never echo the value: it is a secret even when malformed.
		return fail(gate.ExitConfig, errors.New("WIDEOWL_API_KEY contains spaces, line breaks or other characters an API key never has"))
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	client := &gate.Client{BaseURL: base, APIKey: key, UserAgent: "wideowl-gate/" + version, HTTP: d.httpClient, Sleep: d.sleep}
	rep, err := gate.Run(ctx, gate.Options{Config: cfg, Client: client, ReleaseID: *relID, Version: *relVersion,
		Now: d.now, PollInterval: d.pollInterval, Log: stderr})
	if err != nil {
		return fail(gate.ExitCode(err), err)
	}
	if jsonOut {
		if err := gate.WriteJSON(stdout, rep); err != nil {
			return fail(gate.ExitConfig, err)
		}
	} else {
		gate.WriteText(stdout, rep)
	}
	if getenv("GITHUB_ACTIONS") == "true" {
		gate.WriteGitHubAnnotations(stdout, rep)
		if p := getenv("GITHUB_STEP_SUMMARY"); p != "" {
			if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
				gate.WriteMarkdownSummary(f, rep)
				f.Close()
			}
		}
		writeGitHubOutputs(getenv, rep.Result, rep.ExitCode, len(rep.Evaluation.Violations))
	}
	return rep.ExitCode
}

// writeGitHubOutputs sets the step outputs result, exit-code and violations.
func writeGitHubOutputs(getenv func(string) string, result string, code, violations int) {
	p := getenv("GITHUB_OUTPUT")
	if p == "" {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "result=%s\nexit-code=%d\nviolations=%d\n", result, code, violations)
}
