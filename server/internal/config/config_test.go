package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func base() map[string]string {
	return map[string]string{
		"DAEMON_DATABASE_URL": "postgresql://u:p@db:5432/daemon",
		"DAEMON_ENROLL_TOKEN": "enroll-token-0123456789",
		"DAEMON_ADMIN_TOKEN":  "admin-token-0123456789",
	}
}

func TestDefaults(t *testing.T) {
	c, err := FromEnv(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgresql://u:p@db:5432/daemon" {
		t.Errorf("DatabaseURL = %s", c.DatabaseURL)
	}
	if c.ListenAddr != ":8080" || c.OfflineAfter != 90*time.Second || !c.AutoMigrate || !c.APIDocs || !c.VulnScan ||
		c.AlertLanguage != "en" || c.RetentionRawDays != 7 || c.Retention5mDays != 90 || c.Retention1hDays != 730 ||
		c.RetentionInventoryDays != 365 || c.CheckFailuresToDown != 2 || c.TelegramEnabled() ||
		c.SecurityUpdateWarnDays != 3 || c.RebootWarnDays != 7 || c.DiskWarnPct != 80 || c.DiskCritPct != 90 {
		t.Errorf("%+v", c)
	}
}

func TestReadsOverrides(t *testing.T) {
	m := base()
	m["DAEMON_OFFLINE_AFTER_SECONDS"] = "120"
	m["DAEMON_AUTO_MIGRATE"] = "false"
	m["DAEMON_API_DOCS"] = "false"
	m["DAEMON_VULN_SCAN"] = "false"
	m["DAEMON_ALERT_LANGUAGE"] = "ru"
	m["DAEMON_TELEGRAM_BOT_TOKEN"] = "1:x"
	m["DAEMON_TELEGRAM_CHAT_ID"] = "-100"
	m["DAEMON_DISK_WARN_PCT"] = "75"
	m["DAEMON_DISK_CRIT_PCT"] = "85"
	c, err := FromEnv(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.OfflineAfter != 2*time.Minute || c.AutoMigrate || c.APIDocs || c.VulnScan || c.AlertLanguage != "ru" || !c.TelegramEnabled() ||
		c.DiskWarnPct != 75 || c.DiskCritPct != 85 {
		t.Errorf("%+v", c)
	}
}

func TestReportsEveryProblem(t *testing.T) {
	m := base()
	delete(m, "DAEMON_DATABASE_URL")
	m["DAEMON_ENROLL_TOKEN"] = "short"
	m["DAEMON_OFFLINE_AFTER_SECONDS"] = "-1"
	m["DAEMON_ALERT_LANGUAGE"] = "de"
	m["DAEMON_AUTO_MIGRATE"] = "maybe"
	_, err := FromEnv(env(m))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"DAEMON_DATABASE_URL is required", "DAEMON_ENROLL_TOKEN must be at least 16",
		"DAEMON_OFFLINE_AFTER_SECONDS", "DAEMON_ALERT_LANGUAGE", "DAEMON_AUTO_MIGRATE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestAdminAndEnrollTokensMustDiffer(t *testing.T) {
	m := base()
	m["DAEMON_ADMIN_TOKEN"] = m["DAEMON_ENROLL_TOKEN"]
	if _, err := FromEnv(env(m)); err == nil {
		t.Fatal("the same token for enrollment and admin was accepted")
	}
}

func TestDiskAlertThresholdsValidate(t *testing.T) {
	for _, tc := range []struct {
		warn, crit string
	}{
		{"101", "90"},
		{"80", "101"},
		{"90", "90"},
		{"95", "90"},
	} {
		m := base()
		m["DAEMON_DISK_WARN_PCT"] = tc.warn
		m["DAEMON_DISK_CRIT_PCT"] = tc.crit
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("warn=%s crit=%s must be rejected", tc.warn, tc.crit)
		}
	}
}
