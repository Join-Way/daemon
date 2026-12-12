package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/db"
)

// MaxBackoff caps the wait between delivery attempts.
const MaxBackoff = time.Hour

// Backoff is the wait after the given number of failed attempts:
// 30 s, 1 min, 2 min, … capped at 1 h.
func Backoff(attempts int) time.Duration {
	n := max(0, attempts-1)
	if n > 20 {
		return MaxBackoff
	}
	return min(30*time.Second<<n, MaxBackoff)
}

// Sender delivers one message. Telegram implements it; tests fake it.
type Sender interface {
	Send(ctx context.Context, text string) error
}

// Telegram sends messages through the Bot API. The bot token is part of the
// request URL, so it is redacted from every error this type returns, and the
// URL is never logged.
type Telegram struct {
	Client  *http.Client
	Token   string
	ChatID  string
	BaseURL string // https://api.telegram.org unless a test overrides it
}

// Send posts text to the chat in HTML parse mode.
func (t Telegram) Send(ctx context.Context, text string) error {
	base := t.BaseURL
	if base == "" {
		base = "https://api.telegram.org"
	}
	body, err := json.Marshal(map[string]any{
		"chat_id":                  t.ChatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+t.Token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return t.redact(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.Client.Do(req)
	if err != nil {
		return t.redact(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return t.redact(fmt.Errorf("telegram API %d: %s", resp.StatusCode, snippet))
	}
	return nil
}

func (t Telegram) redact(err error) error {
	return redactedError{msg: Redact(err.Error(), t.Token)}
}

type redactedError struct{ msg string }

func (e redactedError) Error() string { return e.msg }

// Redact replaces every occurrence of secret in text.
func Redact(text, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, "***")
}

// DeliveryCounts reports one delivery run.
type DeliveryCounts struct {
	Sent, Skipped, Failed int
}

// Deliver sends due notifications from the outbox. With sender == nil
// (Telegram not configured) they are marked as skipped, so enabling Telegram
// later does not flood the chat with old alerts.
func Deliver(ctx context.Context, pool *pgxpool.Pool, sender Sender, lang string, now time.Time, batch int32, log *slog.Logger) (DeliveryCounts, error) {
	var counts DeliveryCounts
	err := db.InTx(ctx, pool, func(q *db.Queries, _ pgx.Tx) error {
		counts = DeliveryCounts{}
		rows, err := q.ClaimDueNotifications(ctx, db.ClaimDueNotificationsParams{NextAttemptAt: now, Limit: batch})
		if err != nil {
			return err
		}
		for _, row := range rows {
			n, a := row.Notification, row.Alert
			if sender == nil {
				if err := q.MarkNotificationSent(ctx, db.MarkNotificationSentParams{ID: n.ID, SentAt: &now, Skipped: true}); err != nil {
					return err
				}
				counts.Skipped++
				continue
			}
			text := Render(Message{
				Kind: a.Kind, Severity: a.Severity, Subject: a.Subject, Details: a.Details,
				OpenedAt: a.OpenedAt, ResolvedAt: a.ResolvedAt,
			}, n.Event, lang)
			if sendErr := sender.Send(ctx, text); sendErr != nil {
				attempts := n.Attempts + 1
				msg := truncate(sendErr.Error(), 500)
				if err := q.MarkNotificationFailed(ctx, db.MarkNotificationFailedParams{
					ID: n.ID, Attempts: attempts, NextAttemptAt: now.Add(Backoff(int(attempts))), LastError: &msg,
				}); err != nil {
					return err
				}
				counts.Failed++
				log.Warn("telegram delivery failed", "notification", n.ID, "attempt", attempts, "error", msg)
				continue
			}
			if err := q.MarkNotificationSent(ctx, db.MarkNotificationSentParams{ID: n.ID, SentAt: &now, Skipped: false}); err != nil {
				return err
			}
			counts.Sent++
		}
		return nil
	})
	return counts, err
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
