package inventory

import (
	"reflect"
	"testing"

	"github.com/join-way/daemon/protocol"
)

func s(v string) *string { return &v }

func TestDiff(t *testing.T) {
	old := []Package{
		{Name: "openssl", Version: "1", Arch: "amd64"},
		{Name: "openssl", Version: "1", Arch: "i386"},
		{Name: "gone", Version: "2", Arch: "amd64"},
		{Name: "same", Version: "3", Arch: "amd64"},
	}
	new := []Package{
		{Name: "openssl", Version: "2", Arch: "amd64"},
		{Name: "openssl", Version: "1", Arch: "i386"},
		{Name: "same", Version: "3", Arch: "amd64"},
		{Name: "fresh", Version: "4", Arch: ""},
	}
	want := []Change{
		{Added, "fresh", "", nil, s("4")},
		{Removed, "gone", "amd64", s("2"), nil},
		{Changed, "openssl", "amd64", s("1"), s("2")},
	}
	if got := Diff(old, new); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestDiffNoChanges(t *testing.T) {
	pkgs := []Package{{Name: "bash", Version: "5", Arch: "amd64"}}
	if got := Diff(pkgs, pkgs); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestFromProtocolDefaultsArch(t *testing.T) {
	got := FromProtocol([]protocol.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "2", Arch: s("arm64")}})
	want := []Package{{Name: "a", Version: "1", Arch: ""}, {Name: "b", Version: "2", Arch: "arm64"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

// An agent upgrade starts sending source fields for packages already stored
// without them. That is not a package change.
func TestDiffIgnoresSourceFields(t *testing.T) {
	old := []Package{{Name: "libssl3", Version: "3.0.2", Arch: "amd64"}}
	new := []Package{{Name: "libssl3", Version: "3.0.2", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2-0"}}
	if got := Diff(old, new); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestFromProtocolKeepsSourceFields(t *testing.T) {
	got := FromProtocol([]protocol.Package{{Name: "libssl3", Version: "2", SourceName: s("openssl"), SourceVersion: s("1")}})
	want := []Package{{Name: "libssl3", Version: "2", SourceName: "openssl", SourceVersion: "1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}
