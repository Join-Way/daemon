// Package keys handles operator ed25519 keys: generating a keypair on the
// operator's machine and pinning public keys on a host.
//
// The pinned keys file is owned by root and only readable by the agent. Keys
// get into it only through local, root-run actions (the installer or
// `daemon-agent pin-key`), never from anything the server sends. See ADR-0001.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/join-way/daemon/agent/internal/atomicfile"
)

// FileVersion is the current keys file format.
const FileVersion = 1

// DefaultPath is the Linux default location of the pinned keys file.
const DefaultPath = "/etc/daemon-agent/operator-keys.json"

// FileMode lets root write and the agent's group read.
const FileMode os.FileMode = 0o640

// AgentGroup owns the keys file so the agent can read it.
const AgentGroup = "daemon-agent"

// Key is one pinned operator public key.
type Key struct {
	ID     string `json:"id"`
	PubKey string `json:"pubkey"`
}

// File is the pinned keys file.
type File struct {
	KeysVersion  int   `json:"keys_version"`
	OperatorKeys []Key `json:"operator_keys"`
}

// ParsePublicKey decodes a base64 (standard or URL, padded or not) ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty public key")
	}
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err = enc.DecodeString(s); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePublicKey returns the canonical (standard, padded base64) form.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// Fingerprint returns "ed25519:<base64url(sha256(pubkey))>", the key ID.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

// Generate creates a new operator keypair from r (crypto/rand.Reader if nil).
func Generate(r io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	return ed25519.GenerateKey(r)
}

// MarshalPrivateKey encodes a private key as PKCS#8 PEM, readable by openssl.
func MarshalPrivateKey(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKey decodes a PKCS#8 PEM ed25519 private key.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an ed25519 key")
	}
	return priv, nil
}

// Load reads the pinned keys file. A missing file means no pinned keys, which
// is valid: the host is then read-only. Every key is re-validated, and its ID
// must match its fingerprint.
func Load(path string) ([]Key, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if f.KeysVersion != FileVersion {
		return nil, fmt.Errorf("%s: unsupported keys_version %d", path, f.KeysVersion)
	}
	for _, k := range f.OperatorKeys {
		pub, err := ParsePublicKey(k.PubKey)
		if err != nil {
			return nil, fmt.Errorf("%s: key %q: %w", path, k.ID, err)
		}
		if k.ID != Fingerprint(pub) {
			return nil, fmt.Errorf("%s: key id %q does not match its public key", path, k.ID)
		}
	}
	return f.OperatorKeys, nil
}

// Pin adds pub to the keys file at path, creating it if needed. Adding a key
// that is already pinned is a no-op. It reports whether the file changed.
// Callers must run as root on a real host; see pinOwner for ownership.
func Pin(path string, pub ed25519.PublicKey) (bool, error) {
	existing, err := Load(path)
	if err != nil {
		return false, err
	}
	id := Fingerprint(pub)
	for _, k := range existing {
		if k.ID == id {
			return false, nil
		}
	}
	f := File{
		KeysVersion:  FileVersion,
		OperatorKeys: append(existing, Key{ID: id, PubKey: EncodePublicKey(pub)}),
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return false, err
	}
	if err := atomicfile.Write(path, append(b, '\n'), FileMode, pinOwner(path)); err != nil {
		return false, err
	}
	return true, nil
}
