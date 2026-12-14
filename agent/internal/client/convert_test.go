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
