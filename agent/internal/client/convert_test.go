package client

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/join-way/daemon/agent/internal/collect"
)

func TestUpdatesNil(t *testing.T) {
	if Updates(nil) != nil {
		t.Fatal("nil report must stay nil (not sent)")
	}
}

func TestUpdatesConversion(t *testing.T) {
	yes := true
	r := &collect.UpdatesReport{
		Manager: "apt",
		Updates: []collect.Update{
			{Name: "libc6", Arch: "amd64", CurrentVersion: "2.36-9", CandidateVersion: "2.36-9+deb12u15", Origin: "Debian-Security:12/stable-security", Security: &yes},
			{Name: "libdb5.3t64", Arch: "amd64", CandidateVersion: "5.3.28"},
			{Name: strings.Repeat("n", 513), CandidateVersion: "1"},
			{Name: "toolong", CandidateVersion: strings.Repeat("1", 257)},
			{Name: "nocandidate"},
			{Name: "longorigin", CandidateVersion: "1", Origin: strings.Repeat("o", 300)},
		},
		Reboot: collect.Reboot{Required: &yes, Reasons: []string{"linux-image-amd64"}},
	}
	out := Updates(r)
	if out.Manager != "apt" || out.Error != nil || !*out.RebootRequired || (*out.RebootReasons)[0] != "linux-image-amd64" {
		t.Fatalf("%+v", out)
	}
	if len(out.Updates) != 3 {
		t.Fatalf("got %d updates, want the 3 that fit: %+v", len(out.Updates), out.Updates)
	}
	if u := out.Updates[0]; *u.CurrentVersion != "2.36-9" || !*u.Security || *u.Arch != "amd64" {
		t.Errorf("libc6: %+v", u)
	}
	if u := out.Updates[1]; u.CurrentVersion != nil || u.Security != nil {
		t.Errorf("new package: %+v", u)
	}
	if u := out.Updates[2]; len(*u.Origin) != 256 {
		t.Errorf("origin not shortened: %d", len(*u.Origin))
	}
}

func TestUpdatesErrorIsShortened(t *testing.T) {
	out := Updates(&collect.UpdatesReport{Manager: "dnf", Error: strings.Repeat("é", 400)})
	if out.Error == nil || len(*out.Error) > 500 || !utf8.ValidString(*out.Error) || len(out.Updates) != 0 || out.Updates == nil {
		t.Fatalf("%+v", out)
	}
}

func TestOptionalSourceAndOSFields(t *testing.T) {
	h := HostInfo(collect.Host{OSID: "debian", OSVersionID: strings.Repeat("1", 65)})
	if h.OsId == nil || *h.OsId != "debian" || h.OsVersionId != nil {
		t.Errorf("host = %+v", h)
	}
	got := Packages([]collect.Package{
		{Name: "libssl3", Version: "3", SourceName: "openssl"},
		{Name: "bash", Version: "5"},
		{Name: "long", Version: "1", SourceName: strings.Repeat("n", 513), SourceVersion: strings.Repeat("1", 257)},
	})
	if got[0].SourceName == nil || *got[0].SourceName != "openssl" || got[0].SourceVersion != nil {
		t.Errorf("libssl3 = %+v", got[0])
	}
	for _, p := range got[1:] {
		if p.SourceName != nil || p.SourceVersion != nil {
			t.Errorf("%s: want no source fields, got %+v", p.Name, p)
		}
	}
}
