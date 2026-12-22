package vulns

import (
	"cmp"
	"slices"
)

// Merge turns the findings of one source package into the list to show: one
// per record, sorted by id, without dropped ones. The same record matches
// several targets when a package is asked about by source and by binary name
// (Rocky Linux).
func Merge(findings []Finding) []Finding {
	byID := map[string]Finding{}
	for _, f := range findings {
		old, ok := byID[f.ID]
		if !ok {
			byID[f.ID] = f
			continue
		}
		if old.FixedVersion == nil {
			old.FixedVersion = f.FixedVersion
		}
		old.Drop = old.Drop || f.Drop
		byID[f.ID] = old
	}

	out := make([]Finding, 0, len(byID))
	for _, f := range byID {
		if !f.Drop {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b Finding) int { return cmp.Compare(a.ID, b.ID) })
	return out
}
