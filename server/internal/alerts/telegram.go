package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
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
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return apiError(resp.StatusCode, Redact(string(snippet), t.Token))
	}
	return nil
}

// APIError is an answer of the Bot API that refuses a message.
type APIError struct {
	Status      int
	Description string
	// RetryAfter is how long Telegram asks to wait when it limits the rate.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("telegram API %d: %s", e.Status, e.Description)
}

func apiError(status int, body string) *APIError {
	var answer struct {
		Description string `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	e := &APIError{Status: status, Description: body} // not every proxy answers in JSON
	if json.Unmarshal([]byte(body), &answer) == nil && answer.Description != "" {
		e.Description = answer.Description
		e.RetryAfter = time.Duration(max(0, answer.Parameters.RetryAfter)) * time.Second
	}
	return e
}

// refusesMessage tells that Telegram rejects this text, not the bot or the
// chat: sending it again cannot succeed. Every complaint about the chat names
// it ("chat not found", "not enough rights to send text messages to the
// chat"); a blocked bot or a wrong token have their own statuses.
func (e *APIError) refusesMessage() bool {
	return e.Status == http.StatusBadRequest && !strings.Contains(strings.ToLower(e.Description), "chat")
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
