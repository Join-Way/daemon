// Package state stores the agent's identity: the server it enrolled with, its
// agent ID and token. The file is owned by the agent user, mode 0600.
//
// Pinned operator keys are deliberately NOT here: they live in a root-owned
// file the agent can only read (see package keys and ADR-0001).
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/join-way/daemon/agent/internal/atomicfile"
)

// Version is the current state file format.
const Version = 1

// DefaultPath is the Linux default location.
const DefaultPath = "/var/lib/daemon-agent/state.json"

// FileMode keeps the agent token private to the agent user.
const FileMode os.FileMode = 0o600

// State is the agent identity.
type State struct {
	StateVersion int    `json:"state_version"`
	Server       string `json:"server"`
	AgentID      string `json:"agent_id"`
	AgentToken   string `json:"agent_token"`
}

// ErrNotEnrolled means there is no state file yet.
var ErrNotEnrolled = errors.New("agent is not enrolled")

// Load reads the state file. A missing file returns ErrNotEnrolled.
func Load(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, ErrNotEnrolled
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if s.StateVersion != Version {
		return State{}, fmt.Errorf("%s: unsupported state_version %d", path, s.StateVersion)
	}
	if s.Server == "" || s.AgentID == "" || s.AgentToken == "" {
		return State{}, fmt.Errorf("%s: incomplete state", path)
	}
	return s, nil
}

// Save writes the state file atomically with mode 0600.
func Save(path string, s State) error {
	s.StateVersion = Version
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), FileMode, nil)
}
