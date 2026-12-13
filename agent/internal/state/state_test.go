package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	in := State{Server: "https://daemon.example", AgentID: "a1", AgentToken: "dmn_agt_x"}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	in.StateVersion = Version
	if out != in {
		t.Errorf("got %+v, want %+v", out, in)
	}
}

func TestStateHasNoOperatorKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, State{Server: "s", AgentID: "a", AgentToken: "t"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "operator") {
		t.Errorf("trust material must not live in the agent-writable state file:\n%s", b)
	}
}

func TestMissingFileIsNotEnrolled(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("err = %v", err)
	}
}

func TestRejectsBadFiles(t *testing.T) {
	cases := map[string]string{
		"garbage":    "{",
		"version":    `{"state_version": 99, "server": "s", "agent_id": "a", "agent_token": "t"}`,
		"incomplete": `{"state_version": 1, "server": "s"}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil || errors.Is(err, ErrNotEnrolled) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestFileModeIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report Unix permissions")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, State{Server: "s", AgentID: "a", AgentToken: "t"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestOverwriteLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for i := 0; i < 3; i++ {
		if err := Save(path, State{Server: "s", AgentID: "a", AgentToken: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("want only state.json, got %v", entries)
	}
}
