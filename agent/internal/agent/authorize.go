package agent

import (
	"errors"

	"github.com/join-way/daemon/agent/internal/keys"
	"github.com/join-way/daemon/protocol"
)

// readOnlyKinds may run without an operator signature. Every other kind is
// treated as mutating and needs a valid signature from a pinned key. The list
// is explicit on purpose: a new kind is mutating until someone adds it here.
var readOnlyKinds = map[string]bool{}

// Refusal reasons, exported for logs and tests.
var (
	ErrUnsignedMutating = errors.New("mutating task kind requires an operator signature")
	ErrNoPinnedKeys     = errors.New("no operator keys pinned: this host is read-only")
	ErrUnknownKey       = errors.New("task is signed with a key that is not pinned on this host")
	ErrNotImplemented   = errors.New("signed tasks are not supported by this agent version yet")
	ErrUnknownKind      = errors.New("unknown read-only task kind")
)

// Authorize decides whether a task may run. It defaults to deny.
func Authorize(t protocol.Task, pinned []keys.Key) error {
	if readOnlyKinds[t.Kind] {
		// Read-only kinds exist in the contract, but none is implemented yet.
		return ErrUnknownKind
	}
	keyID := deref(t.KeyId)
	if deref(t.EnvelopeB64) == "" || deref(t.SigB64) == "" || keyID == "" {
		return ErrUnsignedMutating
	}
	if len(pinned) == 0 {
		return ErrNoPinnedKeys
	}
	known := false
	for _, k := range pinned {
		if k.ID == keyID {
			known = true
			break
		}
	}
	if !known {
		return ErrUnknownKey
	}
	// Signature verification and the envelope checks (agent_id, expiry, replay)
	// arrive with the first mutating task kind (a later module).
	return ErrNotImplemented
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
