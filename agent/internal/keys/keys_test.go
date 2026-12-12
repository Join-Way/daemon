package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := Generate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestParsePublicKeyAcceptsBase64Variants(t *testing.T) {
	pub := newKey(t)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		got, err := ParsePublicKey("  " + enc.EncodeToString(pub) + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(pub) {
			t.Error("decoded key differs")
		}
	}
}

func TestParsePublicKeyRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"empty":      "",
		"not base64": "not-a-key!!",
		"too short":  base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"too long":   base64.StdEncoding.EncodeToString(make([]byte, 64)),
		"pem":        "-----BEGIN PUBLIC KEY-----",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePublicKey(in); err == nil {
				t.Errorf("ParsePublicKey(%q) succeeded", in)
			}
		})
	}
}

func TestFingerprintIsStable(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{1}, 32))
	got := Fingerprint(pub)
	if got != Fingerprint(pub) || !strings.HasPrefix(got, "ed25519:") || len(got) != len("ed25519:")+43 {
		t.Errorf("fingerprint = %q", got)
	}
	if Fingerprint(newKey(t)) == got {
		t.Error("different keys share a fingerprint")
	}
}

func TestPrivateKeyPEMRoundTrip(t *testing.T) {
	pub, priv, err := Generate(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(b); block == nil || block.Type != "PRIVATE KEY" {
		t.Error("not a PKCS#8 PEM block")
	}
	back, err := ParsePrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Public().(ed25519.PublicKey).Equal(pub) {
		t.Error("round trip changed the key")
	}
}

func TestMissingKeysFileMeansNoKeys(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "operator-keys.json"))
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestPinRoundTripAndIdempotence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operator-keys.json")
	a, b := newKey(t), newKey(t)

	for i, step := range []struct {
		key     ed25519.PublicKey
		changed bool
		count   int
	}{
		{a, true, 1},
		{a, false, 1},
		{b, true, 2},
	} {
		changed, err := Pin(path, step.key)
		if err != nil {
			t.Fatal(err)
		}
		if changed != step.changed {
			t.Errorf("step %d: changed = %v", i, changed)
		}
		got, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != step.count {
			t.Fatalf("step %d: %d keys", i, len(got))
		}
	}
	got, _ := Load(path)
	if got[0].ID != Fingerprint(a) || got[1].ID != Fingerprint(b) || got[0].PubKey != EncodePublicKey(a) {
		t.Errorf("keys = %+v", got)
	}
}

func TestPinnedFileModeIs0640(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report Unix permissions")
	}
	path := filepath.Join(t.TempDir(), "operator-keys.json")
	if _, err := Pin(path, newKey(t)); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != FileMode {
		t.Errorf("mode = %v, want %v", fi.Mode().Perm(), FileMode)
	}
}

func TestLoadRejectsTamperedFiles(t *testing.T) {
	pub := newKey(t)
	other := newKey(t)
	cases := map[string]string{
		"garbage":       "{",
		"version":       `{"keys_version": 2, "operator_keys": []}`,
		"unknown field": `{"keys_version": 1, "operator_keys": [], "trust_server": true}`,
		"bad key":       `{"keys_version": 1, "operator_keys": [{"id": "x", "pubkey": "AAAA"}]}`,
		"id mismatch":   `{"keys_version": 1, "operator_keys": [{"id": "` + Fingerprint(other) + `", "pubkey": "` + EncodePublicKey(pub) + `"}]}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "operator-keys.json")
			if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Error("Load accepted a bad keys file")
			}
		})
	}
}
