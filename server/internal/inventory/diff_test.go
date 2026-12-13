package inventory

import (
	"reflect"
	"testing"

	"github.com/join-way/daemon/protocol"
)

func s(v string) *string { return &v }

func TestDiff(t *testing.T) {
	old := []Package{
		{"openssl", "1", "amd64"},
		{"openssl", "1", "i386"},
		{"gone", "2", "amd64"},
		{"same", "3", "amd64"},
	}
	new := []Package{
		{"openssl", "2", "amd64"},
		{"openssl", "1", "i386"},
		{"same", "3", "amd64"},
		{"fresh", "4", ""},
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
	pkgs := []Package{{"bash", "5", "amd64"}}
	if got := Diff(pkgs, pkgs); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestFromProtocolDefaultsArch(t *testing.T) {
	got := FromProtocol([]protocol.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "2", Arch: s("arm64")}})
	want := []Package{{"a", "1", ""}, {"b", "2", "arm64"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}
