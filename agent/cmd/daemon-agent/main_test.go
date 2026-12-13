package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/join-way/daemon/agent/internal/keys"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionAndUnknownCommand(t *testing.T) {
	if code, out, _ := runCLI(t, "version"); code != 0 || strings.TrimSpace(out) != version {
		t.Errorf("version: %d %q", code, out)
	}
	if code, _, _ := runCLI(t, "frobnicate"); code != exitUsage {
		t.Errorf("unknown command exit = %d", code)
	}
}

func TestKeygenThenPinKey(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "operator.key")
	keysFile := filepath.Join(dir, "operator-keys.json")

	code, out, errOut := runCLI(t, "keygen", "-out", keyFile)
	if code != 0 {
		t.Fatalf("keygen: %d %s", code, errOut)
	}
	lines := strings.Fields(out)
	var pub, fp string
	for i, l := range lines {
		if l == "--operator-key):" {
			pub = lines[i+1]
		}
		if strings.HasPrefix(l, "ed25519:") {
			fp = l
		}
	}
	if pub == "" || fp == "" {
		t.Fatalf("keygen output lacks key or fingerprint:\n%s", out)
	}

	pem, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.ParsePrivateKey(pem); err != nil {
		t.Fatal(err)
	}

	// keygen never overwrites an existing private key.
	if code, _, _ := runCLI(t, "keygen", "-out", keyFile); code == 0 {
		t.Error("keygen overwrote an existing key")
	}

	code, out, errOut = runCLI(t, "pin-key", "-operator-keys", keysFile, pub)
	if code != 0 || !strings.Contains(out, "Pinned "+fp) {
		t.Fatalf("pin-key: %d %q %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, "pin-key", "-operator-keys", keysFile, pub)
	if code != 0 || !strings.Contains(out, "Already pinned") {
		t.Errorf("second pin: %d %q", code, out)
	}
	got, err := keys.Load(keysFile)
	if err != nil || len(got) != 1 || got[0].ID != fp {
		t.Errorf("keys = %+v, %v", got, err)
	}
}

func TestPinKeyRejectsMalformedKey(t *testing.T) {
	keysFile := filepath.Join(t.TempDir(), "operator-keys.json")
	if code, _, _ := runCLI(t, "pin-key", "-operator-keys", keysFile, "not-a-key"); code == 0 {
		t.Error("malformed key accepted")
	}
	if _, err := os.Stat(keysFile); !os.IsNotExist(err) {
		t.Error("keys file created for a malformed key")
	}
}

func TestPinKeyFromEnv(t *testing.T) {
	pub, _, _ := keys.Generate(nil)
	t.Setenv("DAEMON_OPERATOR_KEY", keys.EncodePublicKey(pub))
	keysFile := filepath.Join(t.TempDir(), "operator-keys.json")
	if code, _, errOut := runCLI(t, "pin-key", "-operator-keys", keysFile); code != 0 {
		t.Fatalf("pin-key from env: %s", errOut)
	}
}

func TestRunNeedsEnrollmentOnFirstStart(t *testing.T) {
	t.Setenv("DAEMON_SERVER", "")
	t.Setenv("DAEMON_ENROLL_TOKEN", "")
	dir := t.TempDir()
	code, _, errOut := runCLI(t, "-once",
		"-state", filepath.Join(dir, "state.json"), "-operator-keys", filepath.Join(dir, "k.json"))
	if code != exitError || !strings.Contains(errOut, "enroll-token") {
		t.Errorf("code=%d stderr=%s", code, errOut)
	}
}

func TestRunRejectsBadIntervals(t *testing.T) {
	if code, _, _ := runCLI(t, "run", "-interval", "10ms"); code != exitUsage {
		t.Errorf("code = %d", code)
	}
}
