package gate

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Remediation tells a developer how to remove the findings of one installed package: the version
// to move to and the change to make in the repository. It is guidance computed from the advisory
// data and the files present in the repository; the gate never runs these commands, and never
// runs anything from the repository (it only checks which manifest and lock files exist).
type Remediation struct {
	Key            string `json:"key"` // package identity (purl without version)
	Ecosystem      string `json:"ecosystem"`
	Package        string `json:"package"`
	CurrentVersion string `json:"currentVersion"`
	// FixedVersion is the lowest version that fixes every finding of this package that has a fix;
	// empty when no advisory lists a fixed version above the installed one.
	FixedVersion string   `json:"fixedVersion,omitempty"`
	Fixes        []string `json:"fixes"`             // vulnerabilities fixed by FixedVersion
	Unfixed      []string `json:"unfixed,omitempty"` // vulnerabilities with no known fixed version
	// Direct is true when the product depends on the package directly, false when it comes in
	// through other dependencies (listed in Via), nil when the SBOM has no dependency graph.
	Direct   *bool    `json:"direct"`
	Via      []string `json:"via,omitempty"`
	Commands []string `json:"commands,omitempty"`
	// Snippet is a change to make in SnippetFile when no command does it.
	Snippet     string `json:"snippet,omitempty"`
	SnippetFile string `json:"snippetFile,omitempty"`
	Note        string `json:"note,omitempty"`
	// Manifest and Line locate the dependency in the repository, for annotations.
	Manifest string `json:"manifest,omitempty"`
	Line     int    `json:"line,omitempty"`
}

// Workspace is what the gate knows about the repository checkout: which manifest and lock files
// exist at its root. Root "" means no checkout (commands are generic).
type Workspace struct {
	Root  string
	files map[string]bool
}

var workspaceFiles = []string{
	"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock",
	"go.mod",
	"requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
	"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle/libs.versions.toml",
	"Cargo.toml", "Cargo.lock",
	"packages.lock.json", "Directory.Packages.props",
	"composer.json", "composer.lock",
	"Gemfile", "Gemfile.lock",
}

// DetectWorkspace stats the known manifest files under root. It reads no file content.
func DetectWorkspace(root string) Workspace {
	w := Workspace{Root: root, files: map[string]bool{}}
	if root == "" {
		return w
	}
	for _, f := range workspaceFiles {
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(f))); err == nil && st.Mode().IsRegular() {
			w.files[f] = true
		}
	}
	if m, _ := filepath.Glob(filepath.Join(root, "*.csproj")); len(m) > 0 {
		w.files["*.csproj"] = true
	}
	return w
}

func (w Workspace) has(f string) bool { return w.files[f] }

// first returns the first of the files that exists.
func (w Workspace) first(files ...string) string {
	for _, f := range files {
		if w.files[f] {
			return f
		}
	}
	return ""
}

// ecosystemName maps a purl type to the name shown to developers.
var ecosystemName = map[string]string{
	"npm": "npm", "golang": "Go", "pypi": "PyPI", "maven": "Maven", "cargo": "Cargo", "nuget": "NuGet",
	"composer": "Composer", "gem": "RubyGems",
}

// sh quotes a value for POSIX shells when it holds anything but safe characters.
func sh(s string) string {
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./-_^~", r)) {
			safe = false
			break
		}
	}
	if safe && s != "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// remedyFor fills the commands, snippet and manifest of a remediation whose package, versions and
// dependency position are set.
func remedyFor(r *Remediation, p Purl, w Workspace) {
	name, to := p.FullName(), r.FixedVersion
	transitive := r.Direct != nil && !*r.Direct
	via := ""
	if len(r.Via) > 0 {
		via = strings.Join(r.Via, ", ")
	}
	upgradeParent := func() string {
		if via == "" {
			return ""
		}
		return fmt.Sprintf("It comes in through %s: upgrading %s to a version that requires %s %s or later is the cleanest fix. ", via,
			plural(len(r.Via), "that dependency", "those dependencies"), name, to)
	}
	switch p.Type {
	case "npm":
		r.Manifest = w.first("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock")
		switch {
		case w.has("pnpm-lock.yaml"):
			if transitive {
				r.Note = upgradeParent() + "Otherwise pin it with an override in pnpm-workspace.yaml, then run pnpm install."
				r.SnippetFile, r.Snippet = "pnpm-workspace.yaml", fmt.Sprintf("overrides:\n  %q: %q", name, "^"+to)
				r.Commands = []string{"pnpm update --recursive " + sh(name+"@"+to)}
			} else {
				r.Commands = []string{"pnpm add " + sh(name+"@^"+to)}
			}
		case w.has("yarn.lock"):
			if transitive {
				r.Note = upgradeParent() + "Otherwise pin it with a resolution in package.json, then run yarn install."
				r.SnippetFile, r.Snippet = "package.json", fmt.Sprintf("\"resolutions\": {\n  %q: %q\n}", name, "^"+to)
			} else {
				r.Commands = []string{"yarn add " + sh(name+"@^"+to)}
			}
		default:
			if transitive {
				r.Note = upgradeParent() + "Otherwise pin it with an override in package.json (npm 8.3 or later), then run npm install."
				r.SnippetFile, r.Snippet = "package.json", fmt.Sprintf("\"overrides\": {\n  %q: %q\n}", name, "^"+to)
				r.Commands = []string{"npm update " + sh(name)}
			} else {
				r.Commands = []string{"npm install " + sh(name+"@^"+to)}
			}
		}
	case "golang":
		r.Manifest = w.first("go.mod")
		if name == "stdlib" || p.Name == "stdlib" {
			gv := strings.TrimPrefix(strings.TrimPrefix(to, "v"), "go")
			r.Package = "Go standard library"
			r.Commands = []string{"go get toolchain@go" + gv}
			r.Note = fmt.Sprintf("The fix is in the Go toolchain: build with Go %s or later (also update the Go version your CI installs).", gv)
			break
		}
		v := to
		if v != "" && !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		r.Commands = []string{"go get " + sh(name+"@"+v), "go mod tidy"}
		if transitive {
			r.Note = upgradeParent() + "go get also works for an indirect dependency: it records the minimum version in go.mod."
		}
	case "pypi":
		r.Manifest = w.first("requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile")
		switch {
		case w.has("uv.lock"):
			if transitive {
				r.Commands = []string{"uv lock --upgrade-package " + sh(name+"=="+to)}
			} else {
				r.Commands = []string{"uv add " + sh(name+">="+to)}
			}
		case w.has("poetry.lock"):
			if transitive {
				r.Commands = []string{"poetry update " + sh(name)}
				r.Note = upgradeParent() + "If poetry keeps the old version, a dependency caps it: upgrade that dependency."
			} else {
				r.Commands = []string{"poetry add " + sh(name+"@^"+to)}
			}
		case w.has("Pipfile"):
			r.Commands = []string{"pipenv install " + sh(name+">="+to)}
		default:
			r.Commands = []string{"pip install --upgrade " + sh(name+">="+to)}
			if w.has("requirements.txt") {
				r.Note = fmt.Sprintf("Then pin it in requirements.txt: %s>=%s (or ==%s).", name, to, to)
			}
		}
	case "maven":
		group, artifact := p.Namespace, p.Name
		if w.first("build.gradle", "build.gradle.kts") != "" {
			r.Manifest = w.first("build.gradle.kts", "build.gradle", "gradle/libs.versions.toml")
			coord := fmt.Sprintf("%s:%s:%s", group, artifact, to)
			if transitive {
				r.Note = upgradeParent() + "Otherwise add a dependency constraint."
				r.SnippetFile = r.Manifest
				r.Snippet = fmt.Sprintf("dependencies {\n    constraints {\n        implementation(%q)\n    }\n}", coord)
			} else {
				r.SnippetFile = r.Manifest
				r.Snippet = fmt.Sprintf("implementation(%q)", coord)
				if w.has("gradle/libs.versions.toml") {
					r.Note = "If the version comes from the version catalog, change it in gradle/libs.versions.toml."
				}
			}
			break
		}
		r.Manifest = w.first("pom.xml")
		if transitive {
			r.Note = upgradeParent() + "Otherwise pin it in dependencyManagement in pom.xml."
			r.SnippetFile = "pom.xml"
			r.Snippet = fmt.Sprintf("<dependencyManagement>\n  <dependencies>\n    <dependency>\n      <groupId>%s</groupId>\n      <artifactId>%s</artifactId>\n      <version>%s</version>\n    </dependency>\n  </dependencies>\n</dependencyManagement>", group, artifact, to)
		} else {
			r.Commands = []string{fmt.Sprintf("mvn versions:use-dep-version -Dincludes=%s -DdepVersion=%s -DforceVersion=true", sh(group+":"+artifact), sh(to))}
		}
	case "cargo":
		r.Manifest = w.first("Cargo.toml", "Cargo.lock")
		r.Commands = []string{"cargo update --package " + sh(name) + " --precise " + sh(to)}
		r.Note = "If cargo refuses because Cargo.toml requires an older major version, raise the requirement there first."
		if transitive {
			r.Note = upgradeParent() + "If cargo refuses, a dependency requires an older version: upgrade that dependency."
		}
	case "nuget":
		r.Manifest = w.first("Directory.Packages.props", "packages.lock.json")
		if w.has("Directory.Packages.props") {
			r.SnippetFile = "Directory.Packages.props"
			r.Snippet = fmt.Sprintf("<PackageVersion Include=%q Version=%q />", name, to)
			r.Note = "Central package management: change the version in Directory.Packages.props."
			if transitive {
				r.Note += " For a transitive package, enable CentralPackageTransitivePinningEnabled or add the PackageVersion above."
			}
			break
		}
		r.Commands = []string{"dotnet add package " + sh(name) + " --version " + sh(to)}
		if transitive {
			r.Note = upgradeParent() + "Adding the package directly at the fixed version pins the transitive dependency."
		}
	case "composer":
		r.Manifest = w.first("composer.json", "composer.lock")
		if transitive {
			r.Commands = []string{"composer update " + sh(name) + " --with-all-dependencies"}
			r.Note = upgradeParent()
		} else {
			r.Commands = []string{"composer require " + sh(name+":^"+to)}
		}
	case "gem":
		r.Manifest = w.first("Gemfile", "Gemfile.lock")
		r.Commands = []string{"bundle update --conservative " + sh(name)}
		if !transitive {
			r.Note = fmt.Sprintf("If the Gemfile caps the version, change it to \"~> %s\" first.", to)
		}
	default:
		r.Note = fmt.Sprintf("Upgrade %s to %s or later.", name, to)
	}
	r.Note = strings.TrimSpace(r.Note)
	if r.Manifest != "" && w.Root != "" {
		r.Line = findLine(filepath.Join(w.Root, filepath.FromSlash(r.Manifest)), p)
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// findLine returns the first line of a manifest that mentions the package (1 when it is not
// found), so that code scanning and Code Quality annotations land near the dependency. It reads at
// most 4 MiB and never interprets the file.
func findLine(path string, p Purl) int {
	f, err := os.Open(path) // #nosec G304 -- a fixed manifest name under the workspace the user passed; read as text, never executed
	if err != nil {
		return 0
	}
	defer f.Close()
	needles := []string{`"` + p.FullName() + `"`, p.FullName()}
	if p.Type == "maven" {
		needles = []string{p.Namespace + ":" + p.Name, "<artifactId>" + p.Name + "</artifactId>"}
	}
	sc := bufio.NewScanner(&limitedReader{f: f, n: 4 << 20})
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		t := sc.Text()
		for _, n := range needles {
			if strings.Contains(t, n) {
				return line
			}
		}
	}
	return 1
}

type limitedReader struct {
	f *os.File
	n int64
}

func (l *limitedReader) Read(b []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("manifest too large")
	}
	if int64(len(b)) > l.n {
		b = b[:l.n]
	}
	n, err := l.f.Read(b)
	l.n -= int64(n)
	return n, err
}

// DependencyPositions tells whether an installed package is a direct dependency.
type DependencyPositions interface {
	Position(purl, name, version string) (direct *bool, via []string)
}

// BuildRemediations groups findings by installed package and computes, for each, the version that
// fixes all of its fixable findings and how to move to it. deps may be nil (no graph).
func BuildRemediations(findings []Finding, deps DependencyPositions, w Workspace) []Remediation {
	type group struct {
		r     Remediation
		purl  Purl
		fixes map[string]bool
		unfix map[string]bool
	}
	groups := map[string]*group{}
	var order []string
	for _, f := range findings {
		k := packageKey(f.Component.Purl, f.Component.Name) + "@" + f.Component.Version
		g := groups[k]
		if g == nil {
			p, ok := ParsePurl(f.Component.Purl)
			if !ok {
				p = Purl{Name: f.Component.Name}
			}
			g = &group{purl: p, fixes: map[string]bool{}, unfix: map[string]bool{},
				r: Remediation{Key: packageKey(f.Component.Purl, f.Component.Name), Package: p.FullName(),
					CurrentVersion: f.Component.Version, Ecosystem: ecosystemName[p.Type]}}
			if g.r.Ecosystem == "" {
				g.r.Ecosystem = f.Component.Ecosystem
			}
			if deps != nil {
				g.r.Direct, g.r.Via = deps.Position(f.Component.Purl, f.Component.Name, f.Component.Version)
			}
			groups[k] = g
			order = append(order, k)
		}
		if mf := MinimumFixedVersion(f.Component.Version, f.FixedVersions); mf != "" {
			g.fixes[f.VulnerabilityID] = true
			if g.r.FixedVersion == "" || CompareVersions(mf, g.r.FixedVersion) > 0 {
				g.r.FixedVersion = mf
			}
		} else {
			g.unfix[f.VulnerabilityID] = true
		}
	}
	out := make([]Remediation, 0, len(order))
	for _, k := range order {
		g := groups[k]
		g.r.Fixes, g.r.Unfixed = sortedKeys(g.fixes), sortedKeys(g.unfix)
		if len(g.r.Unfixed) == 0 {
			g.r.Unfixed = nil
		}
		if g.r.FixedVersion != "" {
			remedyFor(&g.r, g.purl, w)
		} else {
			g.r.Note = "No advisory lists a fixed version yet. Consider another package, a mitigation recorded as a VEX statement, or a time-limited risk acceptance in WideOwl."
			if g.purl.Type != "" {
				var tmp Remediation
				remedyFor(&tmp, g.purl, w)
				g.r.Manifest = tmp.Manifest
				if g.r.Manifest != "" && w.Root != "" {
					g.r.Line = findLine(filepath.Join(w.Root, filepath.FromSlash(g.r.Manifest)), g.purl)
				}
			}
		}
		out = append(out, g.r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Fixes) != len(out[j].Fixes) {
			return len(out[i].Fixes) > len(out[j].Fixes)
		}
		return out[i].Package < out[j].Package
	})
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
