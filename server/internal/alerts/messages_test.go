package alerts

import (
	"strings"
	"testing"
	"time"
)

func TestBackoffIsCapped(t *testing.T) {
	want := []time.Duration{30 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute}
	for attempts, w := range want {
		if got := Backoff(attempts); got != w {
			t.Errorf("Backoff(%d) = %v, want %v", attempts, got, w)
		}
	}
	if Backoff(10) != MaxBackoff || Backoff(1000) != MaxBackoff {
		t.Error("backoff not capped at an hour")
	}
}

func TestMessagesEscapeHTMLAndSupportLanguages(t *testing.T) {
	opened := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	down := Message{
		Kind: KindSiteDown, Severity: SeverityCritical, Subject: "<shop & co>",
		Details:  []byte(`{"url": "https://shop.example/?a=1&b=<2>", "error": "HTTP 503"}`),
		OpenedAt: opened,
	}
	en := Render(down, EventOpened, "en")
	for _, want := range []string{"🔴 <b>Site down</b>: &lt;shop &amp; co&gt;", "https://shop.example/?a=1&amp;b=&lt;2&gt;", "Error: HTTP 503"} {
		if !strings.Contains(en, want) {
			t.Errorf("en message lacks %q:\n%s", want, en)
		}
	}
	if !strings.Contains(Render(down, EventOpened, "ru"), "Сайт недоступен") {
		t.Error("ru title missing")
	}
	if !strings.Contains(Render(down, EventOpened, "de"), "Site down") {
		t.Error("unknown language must fall back to English")
	}

	resolvedAt := opened.Add(3 * time.Hour)
	down.ResolvedAt = &resolvedAt
	if got := Render(down, EventResolved, "ru"); !strings.Contains(got, "✅ <b>Сайт снова доступен</b>") || !strings.Contains(got, "Длилось: 3 ч") {
		t.Errorf("resolved ru:\n%s", got)
	}

	cert := Message{
		Kind: KindCertExpiring, Severity: SeverityWarning, Subject: "shop",
		Details: []byte(`{"url": "https://shop.example/", "expires_at": "2026-12-20T00:00:00Z", "days_left": 6}`),
	}
	got := Render(cert, EventOpened, "en")
	if !strings.Contains(got, "🟠 <b>TLS certificate expires in 6 days</b>") || !strings.Contains(got, "Expires: 2026-12-20 00:00 UTC") {
		t.Errorf("cert:\n%s", got)
	}

	offline := Message{Kind: KindAgentOffline, Severity: SeverityCritical, Subject: "web-1",
		Details: []byte(`{"last_seen_at": "2026-12-13T09:58:30.5Z"}`)}
	if got := Render(offline, EventOpened, "en"); !strings.Contains(got, "Last heartbeat: 2026-12-13 09:58 UTC") {
		t.Errorf("offline:\n%s", got)
	}
}

func TestRedact(t *testing.T) {
	if got := Redact(`Post "https://api.telegram.org/bot123:SECRET/sendMessage": dial tcp`, "123:SECRET"); strings.Contains(got, "SECRET") {
		t.Errorf("token leaked: %s", got)
	}
}

func TestDaysLeftRoundsDown(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if DaysLeft(now.Add(47*time.Hour), now) != 1 || DaysLeft(now.Add(-time.Hour), now) != -1 {
		t.Error("DaysLeft must round down")
	}
}

func TestUpdateAndRebootMessages(t *testing.T) {
	sec := Message{Kind: KindSecurityUpdate, Severity: SeverityWarning, Subject: "web-1",
		Details: []byte(`{"count": 7, "pending_since": "2026-12-09T08:00:00Z",
			"packages": ["openssl", "libc6", "curl", "libssl3", "<b>", "zlib1g"]}`)}
	got := Render(sec, EventOpened, "en")
	for _, want := range []string{"🟠 <b>Security updates pending</b>: web-1",
		"Packages: openssl, libc6, curl, libssl3, &lt;b&gt; (+2 more)", "Pending since: 2026-12-09 08:00 UTC"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if got := Render(sec, EventOpened, "ru"); !strings.Contains(got, "Не установлены обновления безопасности") || !strings.Contains(got, "(+2 ещё)") {
		t.Errorf("ru:\n%s", got)
	}

	reboot := Message{Kind: KindRebootPending, Severity: SeverityWarning, Subject: "web-1",
		Details: []byte(`{"pending_since": "2026-12-01T00:00:00Z", "reasons": ["linux-image-6.1.0-21-amd64"]}`)}
	got = Render(reboot, EventOpened, "ru")
	if !strings.Contains(got, "Нужна перезагрузка") || !strings.Contains(got, "Из-за: linux-image-6.1.0-21-amd64") {
		t.Errorf("reboot ru:\n%s", got)
	}
	if got := Render(reboot, EventResolved, "en"); !strings.Contains(got, "✅ <b>Reboot no longer required</b>: web-1") {
		t.Errorf("resolved:\n%s", got)
	}
}

func TestDiskUsageMessages(t *testing.T) {
	opened := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	disk := Message{
		Kind: KindDiskUsage, Severity: SeverityCritical, Subject: "db-1",
		Details:  []byte(`{"used_pct": 92, "disk_total_bytes": 107374182400}`),
		OpenedAt: opened,
	}
	en := Render(disk, EventOpened, "en")
	for _, want := range []string{"🔴 <b>Disk almost full</b>: db-1", "Used: 92% of 100 GB"} {
		if !strings.Contains(en, want) {
			t.Errorf("en disk lacks %q:\n%s", want, en)
		}
	}
	ru := Render(disk, EventOpened, "ru")
	for _, want := range []string{"🔴 <b>Заканчивается место на диске</b>: db-1", "Занято: 92% из 100 GB"} {
		if !strings.Contains(ru, want) {
			t.Errorf("ru disk lacks %q:\n%s", want, ru)
		}
	}
	resolvedAt := opened.Add(45 * time.Minute)
	disk.ResolvedAt = &resolvedAt
	got := Render(disk, EventResolved, "ru")
	if !strings.Contains(got, "✅ <b>Место на диске в норме</b>: db-1") || !strings.Contains(got, "Длилось: 45 мин") {
		t.Errorf("resolved ru:\n%s", got)
	}
}

func TestExploitedVulnerabilityMessage(t *testing.T) {
	m := Message{
		Kind: KindExploited, Severity: SeverityCritical, Subject: "web<1>",
		Details: []byte(`{"package": "linux", "installed_version": "6.1.0-1", "cves": ["CVE-2026-1", "CVE-2026-2"],
			"cve_count": 7, "command": "sudo apt-get update && sudo apt-get dist-upgrade", "reboot": true}`),
	}
	for lang, want := range map[string][]string{
		"en": {"<b>Exploited vulnerability</b>: web&lt;1&gt;", "Package: linux 6.1.0-1", "CVE: CVE-2026-1, CVE-2026-2 (+5 more)",
			"Fix: <code>sudo apt-get update &amp;&amp; sudo apt-get dist-upgrade</code>", "Reboot afterwards"},
		"ru": {"<b>Эксплуатируемая уязвимость</b>", "Пакет: linux", "(+5 ещё)", "Как исправить: <code>", "перезагрузите"},
	} {
		got := Render(m, EventOpened, lang)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s message lacks %q:\n%s", lang, w, got)
			}
		}
	}
	resolved := Render(m, EventResolved, "en")
	if !strings.Contains(resolved, "Package: linux") || strings.Contains(resolved, "apt-get") {
		t.Errorf("resolved:\n%s", resolved)
	}
}

func TestVulnerabilityKeyFitsTheColumn(t *testing.T) {
	agent := "00000000-0000-4000-8000-000000000000"
	long := strings.Repeat("x", 512)
	a, b := vulnerabilityKey(agent, long+"a"), vulnerabilityKey(agent, long+"b")
	if len(a) > 200 || a == b || !strings.HasPrefix(a, VulnerabilityKeyPrefix(agent)) {
		t.Errorf("keys %q and %q", a, b)
	}
}

func TestNewPortMessages(t *testing.T) {
	m := Message{Kind: KindNewPorts, Severity: SeverityWarning, Subject: "web-1", Details: []byte(`{"count": 3, "ports": [
		{"protocol": "tcp", "port": 4444, "address": "", "scope": "any"},
		{"protocol": "udp", "port": 1900, "address": "203.0.113.5", "scope": "public"}]}`)}
	en := Render(m, EventOpened, "en")
	for _, want := range []string{"🟠 <b>New listening port</b>: web-1", "tcp 4444: listens on all addresses",
		"udp 1900: listens on 203.0.113.5", "+1 more", "mark it as expected"} {
		if !strings.Contains(en, want) {
			t.Errorf("en lacks %q:\n%s", want, en)
		}
	}
	// What the firewall lets through is not known.
	if strings.Contains(en, "internet") {
		t.Errorf("claims too much:\n%s", en)
	}
	ru := Render(m, EventOpened, "ru")
	if !strings.Contains(ru, "Новый прослушиваемый порт") || !strings.Contains(ru, "слушает на всех адресах") {
		t.Errorf("ru:\n%s", ru)
	}
	if got := Render(m, EventResolved, "ru"); !strings.Contains(got, "✅") || !strings.Contains(got, "tcp 4444") || strings.Contains(got, "отметьте") {
		t.Errorf("resolved:\n%s", got)
	}
}
