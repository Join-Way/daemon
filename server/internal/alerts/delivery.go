package alerts

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/db"
)

// recordTimeout bounds writing down the outcome of a send, which happens even
// when the run's own context has ended meanwhile.
const recordTimeout = 10 * time.Second

// DeliveryCounts reports one delivery run: messages sent, notifications that
// will never be sent on their own, and sends that failed.
type DeliveryCounts struct {
	Sent, Skipped, Failed int
}

// Deliver sends due notifications from the outbox, at most one message for each
// of up to batch alert keys. With sender == nil (Telegram not configured) they
// are marked as skipped, so enabling Telegram later does not flood the chat
// with old alerts.
//
// Messages about one key go out in the order their notifications were queued.
// Everything still unsent for an alert is merged into one message, so a chat
// never gets news that is already out of date. Each message has its own
// transaction: a run that is cut short does not forget what it sent.
func Deliver(ctx context.Context, pool *pgxpool.Pool, sender Sender, lang string, now time.Time, batch int32, log *slog.Logger) (DeliveryCounts, error) {
	var counts DeliveryCounts
	q := db.New(pool)
	if sender == nil {
		n, err := q.SkipDueNotifications(ctx, &now)
		counts.Skipped = int(n)
		return counts, err
	}
	heads, err := q.ListDueNotificationHeads(ctx, db.ListDueNotificationHeadsParams{Now: now, MaxKeys: batch})
	if err != nil {
		return counts, err
	}
	d := delivery{pool: pool, sender: sender, lang: lang, now: now, log: log}
	for _, head := range heads {
		if ctx.Err() != nil {
			break
		}
		stop, err := d.send(ctx, head, &counts)
		if err != nil || stop {
			return counts, err
		}
	}
	return counts, nil
}

type delivery struct {
	pool   *pgxpool.Pool
	sender Sender
	lang   string
	now    time.Time
	log    *slog.Logger
}

// send delivers the message of one key, if no other worker is doing so. stop
// tells that sending more now is pointless.
func (d delivery) send(ctx context.Context, head int64, counts *DeliveryCounts) (stop bool, err error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)

	if _, err := q.LockNotification(ctx, head); errors.Is(err, pgx.ErrNoRows) {
		return false, nil // sent meanwhile, or being sent
	} else if err != nil {
		return false, err
	}
	rows, err := q.ListUnsentForKey(ctx, head)
	if err != nil {
		return false, err
	}
	if len(rows) == 0 || rows[0].Notification.ID != head {
		return false, nil
	}

	// group is what this message covers: everything unsent of the oldest alert.
	// A later alert with the same key waits its turn.
	alert := rows[0].Alert
	var group []db.Notification
	ids := make([]int64, 0, len(rows))
	due := false
	for _, r := range rows {
		ids = append(ids, r.Notification.ID)
		due = due || !r.Notification.NextAttemptAt.After(d.now)
		if r.Notification.AlertID == alert.ID {
			group = append(group, r.Notification)
		}
	}
	if !due {
		return false, nil // another worker just failed to send it
	}

	sendErr := d.sender.Send(ctx, compose(Message{
		Kind: alert.Kind, Severity: alert.Severity, Subject: alert.Subject, Details: alert.Details,
		OpenedAt: alert.OpenedAt, ResolvedAt: alert.ResolvedAt,
	}, group, d.lang, d.now))

	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if sendErr != nil {
		var attempts int32
		for _, n := range group {
			attempts = max(attempts, n.Attempts)
		}
		attempts++
		next := d.now.Add(Backoff(int(attempts)))
		msg := truncate(sendErr.Error(), 500)
		// The whole key waits, or the rows behind would make it due at once.
		if err := q.PostponeNotifications(record, db.PostponeNotificationsParams{NextAttemptAt: next, Ids: ids}); err != nil {
			return false, err
		}
		for _, n := range group {
			if err := q.MarkNotificationFailed(record, db.MarkNotificationFailedParams{
				ID: n.ID, Attempts: attempts, NextAttemptAt: next, LastError: &msg,
			}); err != nil {
				return false, err
			}
		}
		counts.Failed++
		d.log.Warn("telegram delivery failed", "notification", head, "attempt", attempts, "error", msg)
		return true, tx.Commit(record)
	}

	// The newest notification stands for the message; the others are covered
	// by it.
	for i, n := range group {
		skipped := i < len(group)-1
		if err := q.MarkNotificationSent(record, db.MarkNotificationSentParams{ID: n.ID, SentAt: &d.now, Skipped: skipped}); err != nil {
			return false, err
		}
		if skipped {
			counts.Skipped++
		} else {
			counts.Sent++
		}
	}
	return false, tx.Commit(record)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
