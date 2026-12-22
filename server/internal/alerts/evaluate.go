// Package alerts turns the state of agents and site checks into alerts
// (ADR-0002) and delivers them to Telegram through an outbox.
//
// Evaluation is level-based: each run computes the set of current problems,
// opens alerts for new ones, resolves alerts whose problem is gone and
// escalates when the severity rises. Every change writes a notification row in
// the same transaction. Running it twice in a row changes nothing.
package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/db"
)

// Alert kinds and severities, as stored and as in the API.
const (
	KindAgentOffline   = "agent_offline"
	KindSiteDown       = "site_down"
	KindCertExpiring   = "cert_expiring"
	KindDomainExpiring = "domain_expiring"
	KindSecurityUpdate = "security_updates"
	KindRebootPending  = "reboot_required"
	KindDiskUsage      = "disk_usage"
	// KindExploited is a package with a vulnerability that is being exploited
	// and can be fixed (ADR-0006).
	KindExploited = "exploited_vulnerabilities"

	SeverityWarning  = "warning"
	SeverityCritical = "critical"

	// Notification events.
	EventOpened    = "opened"
	EventEscalated = "escalated"
	EventResolved  = "resolved"
)

// Days left at which an expiring certificate or domain becomes critical.
const (
	CriticalCertDays   = 3
	CriticalDomainDays = 7
)

var severityRank = map[string]int{SeverityWarning: 1, SeverityCritical: 2}

// Thresholds configure when problems are raised.
type Thresholds struct {
	OfflineAfter   time.Duration
	CertWarnDays   int
	DomainWarnDays int
	// Days a security update or a reboot may stay pending (ADR-0005).
	SecurityUpdateWarnDays int
	RebootWarnDays         int
	// Disk usage percentages that trigger warning and critical alerts.
	DiskWarnPct int
	DiskCritPct int
	// VulnScan is DAEMON_VULN_SCAN; off, there are no vulnerability alerts.
	VulnScan bool
}

// Problem is one current issue. Key identifies it across runs, for example
// "site_down:<check id>".
type Problem struct {
	Key      string
	Kind     string
	Severity string
	Subject  string
	Details  map[string]any
}

// Counts reports what one evaluation changed.
type Counts struct {
	Opened, Resolved, Escalated int
}

// AgentKey and CheckKey build alert keys; deleting an agent or a check uses
// them to drop its alerts silently.
func AgentKey(agentID string) string { return KindAgentOffline + ":" + agentID }

// AgentKeys are every alert key an agent can have.
func AgentKeys(agentID string) []string {
	return []string{
		AgentKey(agentID),
		KindSecurityUpdate + ":" + agentID,
		KindRebootPending + ":" + agentID,
		KindDiskUsage + ":" + agentID,
	}
}

// CheckKeys are every alert key a check can have.
func CheckKeys(checkID string) []string {
	return []string{KindSiteDown + ":" + checkID, KindCertExpiring + ":" + checkID, KindDomainExpiring + ":" + checkID}
}

// DaysLeft is the number of whole days until t, rounded down (negative when past).
func DaysLeft(t, now time.Time) int {
	return int(math.Floor(t.Sub(now).Hours() / 24))
}

func iso(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// CurrentProblems lists every problem that exists at now.
func CurrentProblems(ctx context.Context, q *db.Queries, th Thresholds, now time.Time) ([]Problem, error) {
	var problems []Problem

	offline, err := q.ListOfflineAgents(ctx, ptr(now.Add(-th.OfflineAfter)))
	if err != nil {
		return nil, err
	}
	for _, a := range offline {
		problems = append(problems, Problem{
			Key:      AgentKey(a.ID.String()),
			Kind:     KindAgentOffline,
			Severity: SeverityCritical,
			Subject:  a.Hostname,
			Details:  map[string]any{"last_seen_at": iso(*a.LastSeenAt)},
		})
	}

	backlog, err := q.ListSecurityUpdateBacklog(ctx, now.AddDate(0, 0, -th.SecurityUpdateWarnDays))
	if err != nil {
		return nil, err
	}
	for _, b := range backlog {
		problems = append(problems, Problem{
			Key:      KindSecurityUpdate + ":" + b.ID.String(),
			Kind:     KindSecurityUpdate,
			Severity: SeverityWarning,
			Subject:  b.Hostname,
			Details: map[string]any{
				"count": b.Pending, "pending_since": iso(b.Oldest), "packages": b.Sample,
			},
		})
	}

	reboots, err := q.ListPendingReboots(ctx, ptr(now.AddDate(0, 0, -th.RebootWarnDays)))
	if err != nil {
		return nil, err
	}
	for _, r := range reboots {
		reasons := []string{}
		if r.RebootReasons != nil {
			_ = json.Unmarshal(r.RebootReasons, &reasons) // a broken list still alerts, without reasons
		}
		problems = append(problems, Problem{
			Key:      KindRebootPending + ":" + r.ID.String(),
			Kind:     KindRebootPending,
			Severity: SeverityWarning,
			Subject:  r.Hostname,
			Details:  map[string]any{"pending_since": iso(*r.RebootRequiredSince), "reasons": reasons},
		})
	}

	diskProblems, err := diskProblems(ctx, q, th, now)
	if err != nil {
		return nil, err
	}
	problems = append(problems, diskProblems...)

	if th.VulnScan {
		exploited, err := exploitedProblems(ctx, q)
		if err != nil {
			return nil, err
		}
		problems = append(problems, exploited...)
	}

	checks, err := q.ListAllChecks(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range checks {
		id := c.ID.String()
		if c.Status == "down" {
			problems = append(problems, Problem{
				Key:      KindSiteDown + ":" + id,
				Kind:     KindSiteDown,
				Severity: SeverityCritical,
				Subject:  c.Name,
				Details:  map[string]any{"url": c.Url, "error": c.LastError, "http_status": c.LastHttpStatus},
			})
		}
		if c.CertExpiresAt != nil && c.CertExpiresAt.Before(now.AddDate(0, 0, th.CertWarnDays)) {
			days := DaysLeft(*c.CertExpiresAt, now)
			problems = append(problems, Problem{
				Key:      KindCertExpiring + ":" + id,
				Kind:     KindCertExpiring,
				Severity: severityFor(days, CriticalCertDays),
				Subject:  c.Name,
				Details:  map[string]any{"url": c.Url, "expires_at": iso(*c.CertExpiresAt), "days_left": days},
			})
		}
		if c.DomainExpiresAt != nil && c.DomainExpiresAt.Before(now.AddDate(0, 0, th.DomainWarnDays)) {
			days := DaysLeft(*c.DomainExpiresAt, now)
			subject := c.Name
			if c.Domain != nil && *c.Domain != "" {
				subject = *c.Domain
			}
			problems = append(problems, Problem{
				Key:      KindDomainExpiring + ":" + id,
				Kind:     KindDomainExpiring,
				Severity: severityFor(days, CriticalDomainDays),
				Subject:  subject,
				Details:  map[string]any{"url": c.Url, "expires_at": iso(*c.DomainExpiresAt), "days_left": days},
			})
		}
	}
	return problems, nil
}

func severityFor(daysLeft, criticalDays int) string {
	if daysLeft <= criticalDays {
		return SeverityCritical
	}
	return SeverityWarning
}

// Evaluate reconciles open alerts with current problems in one transaction.
// Concurrent evaluations (several replicas) are serialized by an advisory lock.
//
// With holdOutages no new offline or site down alert is opened: the server has
// not been watching long enough to tell an outage from its own absence. Open
// ones are updated and resolved as usual.
func Evaluate(ctx context.Context, pool *pgxpool.Pool, th Thresholds, now time.Time, holdOutages bool) (Counts, error) {
	var counts Counts
	err := db.InTx(ctx, pool, func(q *db.Queries, _ pgx.Tx) error {
		counts = Counts{}
		if err := q.LockAlertEvaluation(ctx); err != nil {
			return err
		}
		problems, err := CurrentProblems(ctx, q, th, now)
		if err != nil {
			return err
		}
		open, err := q.ListOpenAlerts(ctx)
		if err != nil {
			return err
		}
		openByKey := make(map[string]db.Alert, len(open))
		for _, a := range open {
			openByKey[a.Key] = a
		}
		current := make(map[string]bool, len(problems))

		for _, p := range problems {
			current[p.Key] = true
			details, err := json.Marshal(p.Details)
			if err != nil {
				return err
			}
			a, exists := openByKey[p.Key]
			if !exists {
				if holdOutages && (p.Kind == KindAgentOffline || p.Kind == KindSiteDown) {
					continue
				}
				id, err := q.OpenAlert(ctx, db.OpenAlertParams{
					Key: p.Key, Kind: p.Kind, Severity: p.Severity, Subject: p.Subject,
					Details: details, OpenedAt: now,
				})
				if err != nil {
					return err
				}
				if err := notify(ctx, q, id, EventOpened, now); err != nil {
					return err
				}
				counts.Opened++
				continue
			}
			escalated := severityRank[p.Severity] > severityRank[a.Severity]
			severity := a.Severity // never lowered while the alert stays open
			if escalated {
				severity = p.Severity
			}
			if severity != a.Severity || p.Subject != a.Subject || !jsonEqual(details, a.Details) {
				if err := q.UpdateOpenAlert(ctx, db.UpdateOpenAlertParams{
					ID: a.ID, Severity: severity, Subject: p.Subject, Details: details,
				}); err != nil {
					return err
				}
			}
			if escalated {
				if err := notify(ctx, q, a.ID, EventEscalated, now); err != nil {
					return err
				}
				counts.Escalated++
			}
		}

		for _, a := range open {
			if current[a.Key] {
				continue
			}
			if err := q.ResolveAlert(ctx, db.ResolveAlertParams{ID: a.ID, ResolvedAt: &now}); err != nil {
				return err
			}
			if err := notify(ctx, q, a.ID, EventResolved, now); err != nil {
				return err
			}
			counts.Resolved++
		}
		return nil
	})
	return counts, err
}

func notify(ctx context.Context, q *db.Queries, alertID int64, event string, now time.Time) error {
	return q.QueueNotification(ctx, db.QueueNotificationParams{AlertID: alertID, Event: event, CreatedAt: now})
}

// jsonEqual compares two JSON documents by value (jsonb reorders keys).
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

// diskClearMarginPct is how far below the warning threshold usage must fall
// before an open disk alert closes. Without it a disk hovering around the
// threshold (logs growing, nightly logrotate) opens and closes an alert, with
// a Telegram message each time.
const diskClearMarginPct = 5

// diskClearPct is the usage below which an open disk alert resolves.
func diskClearPct(warn int) int { return max(1, warn-diskClearMarginPct) }

// diskProblems lists hosts whose disk is too full. Only hosts that are
// reporting are judged: the numbers of a silent host prove nothing, and the
// offline alert already covers it. An alert that is open when its host goes
// silent stays as it is until fresh numbers decide, so a host that drops off
// does not produce a false "resolved".
func diskProblems(ctx context.Context, q *db.Queries, th Thresholds, now time.Time) ([]Problem, error) {
	disks, err := q.ListAgentDiskUsage(ctx)
	if err != nil {
		return nil, err
	}
	open, err := q.ListOpenAlerts(ctx)
	if err != nil {
		return nil, err
	}
	wasOpen := make(map[string]db.Alert)
	for _, a := range open {
		if a.Kind == KindDiskUsage {
			wasOpen[a.Key] = a
		}
	}
	cutoff := now.Add(-th.OfflineAfter)
	var problems []Problem
	for _, d := range disks {
		key := KindDiskUsage + ":" + d.ID.String()
		prev, isOpen := wasOpen[key]
		if d.LastSeenAt == nil || d.LastSeenAt.Before(cutoff) {
			if isOpen {
				problems = append(problems, holdDiskProblem(prev))
			}
			continue
		}
		pct := diskUsedPct(d.DiskTotalBytes, d.DiskFreeBytes)
		if d.DiskTotalBytes <= 0 {
			continue
		}
		stillOpen := isOpen && pct >= diskClearPct(th.DiskWarnPct)
		if pct < th.DiskWarnPct && !stillOpen {
			continue
		}
		sev := SeverityWarning
		if th.DiskCritPct > 0 && pct >= th.DiskCritPct {
			sev = SeverityCritical
		}
		problems = append(problems, Problem{
			Key:      key,
			Kind:     KindDiskUsage,
			Severity: sev,
			Subject:  d.Hostname,
			Details:  map[string]any{"used_pct": pct, "disk_total_bytes": d.DiskTotalBytes},
		})
	}
	return problems, nil
}

// holdDiskProblem repeats an open alert unchanged.
func holdDiskProblem(a db.Alert) Problem {
	var details map[string]any
	_ = json.Unmarshal(a.Details, &details) // unreadable details are rewritten on the next fresh reading
	return Problem{Key: a.Key, Kind: a.Kind, Severity: a.Severity, Subject: a.Subject, Details: details}
}

func diskUsedPct(total, free int64) int {
	if total <= 0 {
		return 0
	}
	used := float64(total-free) * 100 / float64(total)
	used = min(100, max(0, used))
	return int(math.Floor(used))
}

func ptr[T any](v T) *T { return &v }
