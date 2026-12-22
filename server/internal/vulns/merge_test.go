package vulns

import (
	"reflect"
	"testing"
)

func TestMerge(t *testing.T) {
	fix := "2"
	got := Merge([]Finding{
		{ID: "RLSA-2024:2"},
		{ID: "RLSA-2024:1"},                     // matched by source...
		{ID: "RLSA-2024:1", FixedVersion: &fix}, // ...and by binary name
		{ID: "DEBIAN-CVE-2024-1", Drop: true},
	})
	want := []Finding{{ID: "RLSA-2024:1", FixedVersion: &fix}, {ID: "RLSA-2024:2"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
