// Package inventory compares package snapshots. Pure functions, no database.
package inventory

import (
	"cmp"
	"slices"
	"sort"

	"github.com/join-way/daemon/protocol"
)

// Change actions, as stored in inventory_events.action.
const (
	Added   = "added"
	Removed = "removed"
	Changed = "changed"
)

// Package is one installed package as stored in agents.packages.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	// Source package, empty when the same as Name and Version (ADR-0006).
	// Diff ignores them: they describe a package, they do not change it.
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// FromProtocol converts the heartbeat's package list (arch defaults to "").
func FromProtocol(in []protocol.Package) []Package {
	out := make([]Package, len(in))
	for i, p := range in {
		out[i] = Package{Name: p.Name, Version: p.Version}
		if p.Arch != nil {
			out[i].Arch = *p.Arch
		}
		if p.SourceName != nil {
			out[i].SourceName = *p.SourceName
		}
		if p.SourceVersion != nil {
			out[i].SourceVersion = *p.SourceVersion
		}
	}
	return out
}

// Equal tells whether two snapshots hold the same packages in any order,
// source fields included: those do not make an inventory event, but they do
// change what a package is matched as.
func Equal(a, b []Package) bool {
	if len(a) != len(b) {
		return false
	}
	sorted := func(in []Package) []Package {
		out := slices.Clone(in)
		slices.SortFunc(out, func(x, y Package) int {
			return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Arch, y.Arch), cmp.Compare(x.Version, y.Version),
				cmp.Compare(x.SourceName, y.SourceName), cmp.Compare(x.SourceVersion, y.SourceVersion))
		})
		return out
	}
	return slices.Equal(sorted(a), sorted(b))
}

// Change is one difference between two snapshots.
type Change struct {
	Action     string
	Name       string
	Arch       string
	OldVersion *string
	NewVersion *string
}

type key struct{ name, arch string }

// Diff returns the changes from old to new, sorted by name then arch.
// Packages are keyed by (name, arch): multiarch hosts can have one name twice.
func Diff(old, new []Package) []Change {
	before, after := index(old), index(new)
	keys := make([]key, 0, len(before)+len(after))
	for k := range before {
		keys = append(keys, k)
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].arch < keys[j].arch
	})
	var changes []Change
	for _, k := range keys {
		was, hadIt := before[k]
		now, hasIt := after[k]
		switch {
		case !hadIt:
			changes = append(changes, Change{Added, k.name, k.arch, nil, &now})
		case !hasIt:
			changes = append(changes, Change{Removed, k.name, k.arch, &was, nil})
		case was != now:
			changes = append(changes, Change{Changed, k.name, k.arch, &was, &now})
		}
	}
	return changes
}

func index(pkgs []Package) map[key]string {
	m := make(map[key]string, len(pkgs))
	for _, p := range pkgs {
		m[key{p.Name, p.Arch}] = p.Version
	}
	return m
}
