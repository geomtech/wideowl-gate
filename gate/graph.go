package gate

// Component is the part of the API's SbomComponent the gate reads.
type Component struct {
	ID                string   `json:"id"`
	SbomID            string   `json:"sbomId"`
	Name              string   `json:"name"`
	Group             string   `json:"group"`
	Version           string   `json:"version"`
	Purl              *string  `json:"purl"`
	LicenseExpression *string  `json:"licenseExpression"`
	Licenses          []string `json:"licenses"`
	Primary           bool     `json:"primary"`
}

func (c Component) purl() string {
	if c.Purl == nil {
		return ""
	}
	return *c.Purl
}

// Graph is the part of the API's SbomGraph the gate reads.
type Graph struct {
	Nodes []struct {
		ID      string `json:"id"`
		Primary bool   `json:"primary"`
	} `json:"nodes"`
	Edges []struct {
		From string `json:"from"`
		To   string `json:"to"`
		Kind string `json:"kind"`
	} `json:"edges"`
	Truncated bool `json:"truncated"`
}

// DependencyIndex answers "is this package a direct dependency, and if not, which direct
// dependencies pull it in?" from the release's SBOM dependency graphs.
type DependencyIndex struct {
	byID    map[string]Component
	byPurl  map[string][]string // purl -> component IDs
	byName  map[string][]string // name@version -> component IDs
	parents map[string][]string // component ID -> IDs that depend on it
	direct  map[string]bool     // IDs the primary component depends on directly
	graphed map[string]bool     // SBOM IDs with a usable dependency graph
}

// NewDependencyIndex builds the index. graphs maps an SBOM ID to its graph; truncated graphs and
// graphs without dependency edges from the primary component are ignored.
func NewDependencyIndex(components []Component, graphs map[string]Graph) *DependencyIndex {
	d := &DependencyIndex{byID: map[string]Component{}, byPurl: map[string][]string{}, byName: map[string][]string{},
		parents: map[string][]string{}, direct: map[string]bool{}, graphed: map[string]bool{}}
	for _, c := range components {
		d.byID[c.ID] = c
		if p := c.purl(); p != "" {
			d.byPurl[p] = append(d.byPurl[p], c.ID)
		}
		d.byName[c.Name+"@"+c.Version] = append(d.byName[c.Name+"@"+c.Version], c.ID)
	}
	for sbom, g := range graphs {
		if g.Truncated {
			continue
		}
		primary := map[string]bool{}
		for _, n := range g.Nodes {
			if n.Primary {
				primary[n.ID] = true
			}
		}
		usable := false
		for _, e := range g.Edges {
			if e.Kind != "depends_on" {
				continue
			}
			d.parents[e.To] = append(d.parents[e.To], e.From)
			if primary[e.From] {
				d.direct[e.To] = true
				usable = true
			}
		}
		if usable {
			d.graphed[sbom] = true
		}
	}
	return d
}

// Position reports whether the installed package is a direct dependency (nil when no SBOM that
// contains it has a usable graph) and, when it is not, the direct dependencies that lead to it.
func (d *DependencyIndex) Position(purl, name, version string) (*bool, []string) {
	if d == nil {
		return nil, nil
	}
	ids := d.byPurl[purl]
	if len(ids) == 0 {
		ids = d.byName[name+"@"+version]
	}
	known, isDirect := false, false
	via := map[string]bool{}
	for _, id := range ids {
		if !d.graphed[d.byID[id].SbomID] {
			continue
		}
		known = true
		if d.direct[id] {
			isDirect = true
			continue
		}
		// Walk up the graph to the dependencies the primary component declares.
		seen := map[string]bool{id: true}
		queue := []string{id}
		for len(queue) > 0 && len(seen) < 20000 {
			cur := queue[0]
			queue = queue[1:]
			for _, p := range d.parents[cur] {
				if seen[p] {
					continue
				}
				seen[p] = true
				if d.direct[p] {
					c := d.byID[p]
					label := c.Name
					if pp, ok := ParsePurl(c.purl()); ok {
						label = pp.FullName()
					}
					if c.Version != "" {
						label += "@" + c.Version
					}
					via[label] = true
					continue
				}
				queue = append(queue, p)
			}
		}
	}
	if !known {
		return nil, nil
	}
	if isDirect {
		t := true
		return &t, nil
	}
	f := false
	out := sortedKeys(via)
	if len(out) > 5 {
		out = append(out[:5:5], "…")
	}
	return &f, out
}
