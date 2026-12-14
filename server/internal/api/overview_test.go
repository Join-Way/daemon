package api

import (
	"testing"
	"time"
)

func TestSummaryCarriesWhatTheAttentionListNeeds(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, nil)
	for _, key := range []string{"package_manager", "oldest_security_update_at", "reboot_required_since"} {
		if v, present := e.agents()[0][key]; !present || v != nil {
			t.Errorf("%s = %v, want present and null", key, v)
		}
	}

	r := report(
		upd("bash", "5.2.15-2+b2", "5.2.15-2+b13", false),
		upd("libc6", "2.36-9", "2.36-9+deb12u15", true),
		upd("openssl", "3.0.11-1", "3.0.15-1", true),
	)
	r["reboot_required"] = true
	e.heartbeat(token, map[string]any{"updates": r})
	// Fixed times: the oldest security update wins, an older ordinary one does not.
	oldest := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	e.exec(`UPDATE package_updates SET first_seen_at = $2 WHERE agent_id = $1 AND name = 'bash'`, id, oldest.Add(-time.Hour))
	e.exec(`UPDATE package_updates SET first_seen_at = $2 WHERE agent_id = $1 AND name = 'openssl'`, id, oldest)
	e.exec(`UPDATE agents SET reboot_required_since = $2 WHERE id = $1`, id, oldest.Add(time.Hour))

	a := e.agents()[0]
	if a["package_manager"] != "apt" || a["oldest_security_update_at"] != "2026-12-01T08:00:00Z" ||
		a["reboot_required_since"] != "2026-12-01T09:00:00Z" {
		t.Fatalf("summary: %v", a)
	}
	if len(e.agents()) != 1 || a["update_count"] != float64(3) || a["security_update_count"] != float64(2) {
		t.Fatalf("the extra join must not multiply rows: %v", a)
	}

	// A manager the contract does not list is unknown, not passed through.
	e.exec(`UPDATE agents SET package_manager = 'pacman' WHERE id = $1`, id)
	if v := e.agents()[0]["package_manager"]; v != nil {
		t.Errorf("package_manager = %v, want null", v)
	}
}
