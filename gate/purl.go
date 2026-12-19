package gate

import (
	"net/url"
	"strings"
)

// Purl is a parsed package URL (https://github.com/package-url/purl-spec). Only the parts the gate
// needs are kept; qualifiers and subpath are dropped.
type Purl struct {
	Type      string
	Namespace string
	Name      string
	Version   string
}

// ParsePurl parses a package URL. It returns false for anything that is not one.
func ParsePurl(s string) (Purl, bool) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return Purl{}, false
	}
	rest = strings.TrimLeft(rest, "/")
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return Purl{}, false
	}
	var p Purl
	p.Type = strings.ToLower(typ)
	// The version follows the last "@" of the path; an npm scope's "@" is percent-encoded or at
	// the start of a segment, never after the name.
	if i := strings.LastIndexByte(path, '@'); i > 0 && path[i-1] != '/' {
		p.Version, _ = url.PathUnescape(path[i+1:])
		path = path[:i]
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		if u, err := url.PathUnescape(s); err == nil {
			segs[i] = u
		}
	}
	p.Name = segs[len(segs)-1]
	p.Namespace = strings.Join(segs[:len(segs)-1], "/")
	if p.Name == "" {
		return Purl{}, false
	}
	return p, true
}

// FullName is the package name as the ecosystem's tools spell it: "@scope/name" for npm,
// "group:artifact" for Maven, "vendor/name" for Composer, the module path for Go.
func (p Purl) FullName() string {
	if p.Namespace == "" {
		return p.Name
	}
	switch p.Type {
	case "maven":
		return p.Namespace + ":" + p.Name
	}
	return p.Namespace + "/" + p.Name
}

// packageKey identifies a package independently of its version: the purl type, namespace and
// name, or the component name when there is no purl. It matches findings across releases.
func packageKey(purl, name string) string {
	if p, ok := ParsePurl(purl); ok {
		ns := p.Namespace
		n := p.Name
		switch p.Type {
		case "npm", "pypi", "nuget", "composer", "golang":
			// These registries treat names case-insensitively (Go module paths are lower case in
			// practice); PyPI also folds "_" and "." to "-" (PEP 503).
			ns, n = strings.ToLower(ns), strings.ToLower(n)
			if p.Type == "pypi" {
				n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
			}
		}
		return "pkg:" + p.Type + "/" + ns + "/" + n
	}
	return "name:" + strings.ToLower(name)
}
