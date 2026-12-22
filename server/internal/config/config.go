// Package config reads daemon-server settings from DAEMON_* environment
// variables. It fails fast: a bad or missing value stops the server at startup
// with a message naming the variable.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MinSecretLength is the shortest accepted enrollment or admin token.
const MinSecretLength = 16

// Config is the validated server configuration.
type Config struct {
	DatabaseURL   string
	EnrollToken   string
	AdminToken    string
	ListenAddr    string
	OfflineAfter  time.Duration
	AutoMigrate   bool
	APIDocs       bool // serve /docs (interactive API docs)
	TelegramToken string
	TelegramChat  string
	AlertLanguage string // "en" or "ru"
	// VulnScan matches installed packages against OSV and CISA KEV
	// (ADR-0006). Off, the server makes no request for it.
	VulnScan bool

	CheckFailuresToDown int
	CertWarnDays        int
	DomainWarnDays      int
	// Days a security update or a reboot may stay pending before an alert.
	SecurityUpdateWarnDays int
	RebootWarnDays         int
	// Disk usage percentages that trigger warning and critical alerts.
	DiskWarnPct int
	DiskCritPct int

	RetentionRawDays          int
	Retention5mDays           int
	Retention1hDays           int
	RetentionCheckResultsDays int
	RetentionInventoryDays    int
}

// TelegramEnabled reports whether alerts are delivered to Telegram. Without a
// bot token and a chat id, alerts are only recorded and shown in the UI.
func (c Config) TelegramEnabled() bool {
	return c.TelegramToken != "" && c.TelegramChat != ""
}

// DefaultListenAddr is where the server listens unless DAEMON_LISTEN_ADDR says otherwise.
const DefaultListenAddr = ":8080"

// FromEnv builds a Config from a lookup function such as os.LookupEnv.
// It reports every problem at once, not just the first.
func FromEnv(lookup func(string) (string, bool)) (Config, error) {
	r := reader{lookup: lookup}
	c := Config{
		DatabaseURL:   r.required("DAEMON_DATABASE_URL"),
		EnrollToken:   r.secret("DAEMON_ENROLL_TOKEN"),
		AdminToken:    r.secret("DAEMON_ADMIN_TOKEN"),
		ListenAddr:    r.str("DAEMON_LISTEN_ADDR", DefaultListenAddr),
		OfflineAfter:  time.Duration(r.positive("DAEMON_OFFLINE_AFTER_SECONDS", 90)) * time.Second,
		AutoMigrate:   r.boolean("DAEMON_AUTO_MIGRATE", true),
		APIDocs:       r.boolean("DAEMON_API_DOCS", true),
		VulnScan:      r.boolean("DAEMON_VULN_SCAN", true),
		TelegramToken: r.str("DAEMON_TELEGRAM_BOT_TOKEN", ""),
		TelegramChat:  r.str("DAEMON_TELEGRAM_CHAT_ID", ""),
		AlertLanguage: r.oneOf("DAEMON_ALERT_LANGUAGE", "en", "en", "ru"),

		CheckFailuresToDown: r.positive("DAEMON_CHECK_FAILURES_TO_DOWN", 2),
		CertWarnDays:        r.positive("DAEMON_CERT_WARN_DAYS", 14),
		DomainWarnDays:      r.positive("DAEMON_DOMAIN_WARN_DAYS", 30),

		SecurityUpdateWarnDays: r.positive("DAEMON_SECURITY_UPDATE_WARN_DAYS", 3),
		RebootWarnDays:         r.positive("DAEMON_REBOOT_WARN_DAYS", 7),
		DiskWarnPct:            r.percent("DAEMON_DISK_WARN_PCT", 80),
		DiskCritPct:            r.percent("DAEMON_DISK_CRIT_PCT", 90),

		RetentionRawDays:          r.positive("DAEMON_RETENTION_RAW_DAYS", 7),
		Retention5mDays:           r.positive("DAEMON_RETENTION_5M_DAYS", 90),
		Retention1hDays:           r.positive("DAEMON_RETENTION_1H_DAYS", 730),
		RetentionCheckResultsDays: r.positive("DAEMON_RETENTION_CHECK_RESULTS_DAYS", 30),
		RetentionInventoryDays:    r.positive("DAEMON_RETENTION_INVENTORY_DAYS", 365),
	}
	if c.EnrollToken != "" && c.EnrollToken == c.AdminToken {
		r.fail("DAEMON_ADMIN_TOKEN must differ from DAEMON_ENROLL_TOKEN")
	}
	if c.DiskWarnPct <= 100 && c.DiskCritPct <= 100 && c.DiskWarnPct >= c.DiskCritPct {
		r.fail("DAEMON_DISK_WARN_PCT (%d) must be less than DAEMON_DISK_CRIT_PCT (%d)", c.DiskWarnPct, c.DiskCritPct)
	}
	if len(r.errs) > 0 {
		return Config{}, errors.Join(r.errs...)
	}
	return c, nil
}

type reader struct {
	lookup func(string) (string, bool)
	errs   []error
}

func (r *reader) fail(format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf(format, args...))
}

func (r *reader) get(name string) (string, bool) {
	v, ok := r.lookup(name)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (r *reader) str(name, def string) string {
	if v, ok := r.get(name); ok {
		return v
	}
	return def
}

func (r *reader) required(name string) string {
	v, ok := r.get(name)
	if !ok {
		r.fail("%s is required", name)
	}
	return v
}

func (r *reader) secret(name string) string {
	v := r.required(name)
	if v != "" && len(v) < MinSecretLength {
		r.fail("%s must be at least %d characters", name, MinSecretLength)
	}
	return v
}

func (r *reader) positive(name string, def int) int {
	v, ok := r.get(name)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		r.fail("%s must be a positive integer, got %q", name, v)
		return def
	}
	return n
}

func (r *reader) percent(name string, def int) int {
	n := r.positive(name, def)
	if n > 100 {
		r.fail("%s must be between 1 and 100, got %d", name, n)
		return def
	}
	return n
}

func (r *reader) boolean(name string, def bool) bool {
	v, ok := r.get(name)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail("%s must be true or false, got %q", name, v)
		return def
	}
	return b
}

func (r *reader) oneOf(name, def string, allowed ...string) string {
	v := r.str(name, def)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	r.fail("%s must be one of %s, got %q", name, strings.Join(allowed, ", "), v)
	return def
}
