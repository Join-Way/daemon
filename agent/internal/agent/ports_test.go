package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The ports go with the first heartbeat, when they changed, with each
// inventory, and again after a heartbeat that failed.
func TestListeningPortsAreSentWhenNeeded(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	const header = "  sl  local_address rem_address   st\n"
	dir := filepath.Join(cfg.Collector.Root, "proc", "net")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	listen := func(hexPorts ...string) {
		t.Helper()
		table := header
		for _, p := range hexPorts {
			table += "   0: 00000000:" + p + " 00000000:0000 0A x\n"
		}
		for name, content := range map[string]string{"tcp": table, "udp": header} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	r := &runner{cfg: cfg, log: cfg.Logger}
	if err := r.ensureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	// beat sends one heartbeat and returns the ports it carried: -1 when it
	// carried no report.
	beat := func() int {
		t.Helper()
		if err := r.tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := f.got()
		report := got[len(got)-1].ListeningPorts
		if report == nil {
			return -1
		}
		return len(report.Ports)
	}
	expect := func(what string, want int) {
		t.Helper()
		if got := beat(); got != want {
			t.Errorf("%s: %d ports, want %d", what, got, want)
		}
	}

	listen("0016")
	expect("first heartbeat", 1)
	expect("unchanged", -1)

	listen("0016", "0050")
	expect("a port opened", 2)
	expect("unchanged", -1)

	listen("0016")
	f.failNext.Store(true)
	if err := r.tick(context.Background()); err == nil {
		t.Fatal("the heartbeat was meant to fail")
	}
	expect("after the failed heartbeat", 1)

	// Changed and changed back while the server was unreachable.
	listen("0016", "0050")
	f.failNext.Store(true)
	_ = r.tick(context.Background())
	listen("0016")
	expect("back to what was sent before", 1)

	r.lastInventory = r.lastInventory.Add(-2 * cfg.InventoryInterval)
	expect("with the inventory", 1)

	if err := os.Remove(filepath.Join(dir, "tcp")); err != nil {
		t.Fatal(err)
	}
	expect("unreadable", 0)
	got := f.got()
	if e := got[len(got)-1].ListeningPorts.Error; e == nil || *e == "" {
		t.Error("an unreadable table must be an error, not an empty list")
	}
	if (*got[len(got)-1].Capabilities)["listening_ports"] != false {
		t.Errorf("capabilities = %v", got[len(got)-1].Capabilities)
	}
	expect("still unreadable", -1)
}
