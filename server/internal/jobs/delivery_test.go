package jobs

// Order, merging and exactly-once delivery of the Telegram outbox (ADR-0002).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/server/internal/alerts"
)

// chat is a fake Telegram chat. It records what it accepted and refuses a
// message when refuse says so.
type chat struct {
	mu     sync.Mutex
	texts  []string
	calls  int
	delay  time.Duration
	refuse func(text string) (status int, body string)
}

func (c *chat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m struct {
		Text string `json:"text"`
	}
	_ = json.NewDecoder(r.Body).Decode(&m)
	time.Sleep(c.delay)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.refuse != nil {
		if status, body := c.refuse(m.Text); status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
	}
	c.texts = append(c.texts, m.Text)
	_, _ = w.Write([]byte(`{"ok": true}`))
}

func newChat(t *testing.T) (*chat, alerts.Telegram) {
	t.Helper()
	c := &chat{}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return c, alerts.Telegram{Client: srv.Client(), Token: botToken, ChatID: "-100123", BaseURL: srv.URL}
}

func down(string) (int, string) { return 502, `{"ok":false,"description":"Bad Gateway"}` }

func (e *tenv) deliver(s alerts.Sender, now time.Time) alerts.DeliveryCounts {
	e.t.Helper()
	c, err := alerts.Deliver(e.ctx, e.pool, s, "en", now, 20, quiet)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// wantMessages checks that the chat got exactly one message per entry, in
// order, each containing all the "|" separated parts of its entry.
func wantMessages(t *testing.T, c *chat, want ...string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.texts) != len(want) {
		t.Fatalf("%d messages, want %d:\n%s", len(c.texts), len(want), strings.Join(c.texts, "\n---\n"))
	}
	for i, w := range want {
		for _, part := range strings.Split(w, "|") {
			if !strings.Contains(c.texts[i], part) {
				t.Errorf("message %d lacks %q:\n%s", i, part, c.texts[i])
			}
		}
	}
}

// outbox lists "event:state" of every notification.
func (e *tenv) outbox() string {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT event || ':' || CASE WHEN sent_at IS NULL THEN 'pending'
		WHEN skipped THEN 'skipped' ELSE 'sent' END FROM notifications ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

// host is an agent that goes silent and comes back, evaluated at given times.
func (e *tenv) silent(id uuid.UUID, now time.Time) {
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, now.Add(-10*time.Minute))
	e.evaluate(now)
}

func (e *tenv) back(id uuid.UUID, now time.Time) {
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, now)
	e.evaluate(now)
}

var start = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func TestResolvedDoesNotOvertakeAnUnsentOpened(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	id := e.addAgent("web-1", nil)
	c.refuse = down
	e.silent(id, start)
	for i := range 4 { // the retry waits longer each time
		e.deliver(tg, start.Add(time.Duration(i*10)*time.Minute))
	}
	c.refuse = nil
	e.back(id, start.Add(31*time.Minute))
	for i := range 3 {
		e.deliver(tg, start.Add(31*time.Minute+time.Duration(i)*time.Hour))
	}
	wantMessages(t, c, "Already over|Server offline|web-1|From 2026-12-23 10:00 UTC to 2026-12-23 10:31 UTC")
	if got := e.outbox(); got != "opened:skipped,resolved:sent" {
		t.Errorf("outbox %s", got)
	}
}

func TestSupersededEscalationIsOneMessage(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	id := e.addCheck("https://shop.example.com/")
	expires := start.Add(10 * 24 * time.Hour)
	e.exec("UPDATE checks SET status = 'up', cert_expires_at = $2 WHERE id = $1", id, expires)
	e.evaluate(start)
	e.evaluate(expires.Add(-48 * time.Hour))
	e.deliver(tg, expires.Add(-48*time.Hour))
	wantMessages(t, c, "🔴|expires in 2 days")
	if got := e.outbox(); got != "opened:skipped,escalated:sent" {
		t.Errorf("outbox %s", got)
	}
}

func TestLaterAlertOfTheSameProblemWaits(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	id := e.addAgent("web-1", nil)
	e.silent(id, start)
	e.deliver(tg, start)
	c.refuse = down
	e.back(id, start.Add(time.Minute))
	for _, m := range []int{1, 2, 4, 8, 16} { // the next retry is now minute 24
		e.deliver(tg, start.Add(time.Duration(m)*time.Minute))
	}
	c.refuse = nil
	e.silent(id, start.Add(20*time.Minute))
	for i := range 3 {
		e.deliver(tg, start.Add(20*time.Minute+time.Duration(i)*time.Second))
	}
	wantMessages(t, c, "Server offline", "Server back online", "Server offline")
}

func TestFailingAlertDoesNotHoldUpOthers(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	a, b := e.addAgent("aaa", nil), e.addAgent("bbb", nil)
	c.refuse = func(text string) (int, string) {
		if strings.Contains(text, "aaa") {
			return down(text)
		}
		return 0, ""
	}
	e.silent(a, start)
	e.silent(b, start)
	for i := range 3 {
		e.deliver(tg, start.Add(time.Duration(i)*5*time.Second))
	}
	wantMessages(t, c, "bbb")
}

func TestTwoWorkersSendEachMessageOnce(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	c.delay = 50 * time.Millisecond
	for _, name := range []string{"aaa", "bbb", "ccc", "ddd"} {
		e.addAgent(name, nil)
	}
	// Each host: offline, back and offline again, all unsent.
	for _, step := range []struct{ seen, at time.Duration }{
		{-10 * time.Minute, 0}, {time.Minute, time.Minute}, {10 * time.Minute, 20 * time.Minute},
	} {
		e.exec("UPDATE agents SET last_seen_at = $1", start.Add(step.seen))
		e.evaluate(start.Add(step.at))
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for i := range 4 {
				_, err := alerts.Deliver(e.ctx, e.pool, tg, "en", start.Add(20*time.Minute+time.Duration(i)*time.Second), 20, quiet)
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	for _, name := range []string{"aaa", "bbb", "ccc", "ddd"} {
		var got []string
		for _, text := range c.texts {
			if strings.Contains(text, name) {
				got = append(got, strings.SplitN(text, "</b>", 2)[0])
			}
		}
		if len(got) != 2 || !strings.Contains(got[0], "Already over") || !strings.Contains(got[1], "Server offline") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A run cut short (job timeout, shutdown) must not forget what it already sent.
func TestCanceledRunKeepsWhatWasSent(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	a, b := e.addAgent("aaa", nil), e.addAgent("bbb", nil)
	e.silent(a, start)
	e.silent(b, start)
	ctx, cancel := context.WithCancel(e.ctx)
	c.refuse = func(text string) (int, string) {
		if strings.Contains(text, "bbb") {
			cancel()
			return down(text)
		}
		return 0, ""
	}
	_, _ = alerts.Deliver(ctx, e.pool, tg, "en", start, 20, quiet)
	c.refuse = nil
	e.deliver(tg, start.Add(time.Hour))
	wantMessages(t, c, "aaa", "bbb")
}

func TestLateMessageSaysWhenItHappened(t *testing.T) {
	for _, tc := range []struct {
		lang  string
		after time.Duration
		want  string
	}{
		{"en", 10 * time.Minute, ""},
		{"en", 42 * time.Minute, "Delayed message: this happened 42 min ago, at 2026-12-23 10:00 UTC"},
		{"ru", 26 * time.Hour, "Сообщение с задержкой: это произошло 26 ч назад, 2026-12-23 10:00 UTC"},
	} {
		e := newTEnv(t)
		c, tg := newChat(t)
		e.silent(e.addAgent("web-1", nil), start)
		if _, err := alerts.Deliver(e.ctx, e.pool, tg, tc.lang, start.Add(tc.after), 20, quiet); err != nil {
			t.Fatal(err)
		}
		if tc.want != "" {
			wantMessages(t, c, tc.want)
		} else if strings.Contains(c.texts[0], "Delayed") {
			t.Errorf("on time:\n%s", c.texts[0])
		}
	}
}

func TestLateRecoverySaysWhenItRecovered(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	id := e.addAgent("web-1", nil)
	e.silent(id, start)
	e.deliver(tg, start)
	e.back(id, start.Add(time.Minute))
	e.deliver(tg, start.Add(time.Hour))
	wantMessages(t, c, "Server offline", "Server back online|59 min ago, at 2026-12-23 10:01 UTC")
}

func TestRetryAfterIsHonored(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	e.silent(e.addAgent("aaa", nil), start)
	b := e.addAgent("bbb", nil)
	e.silent(b, start.Add(time.Second))
	c.refuse = func(string) (int, string) {
		return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 600","parameters":{"retry_after":600}}`
	}
	// The limit is for the chat: nothing else is tried, then or before it passes.
	for _, after := range []time.Duration{time.Second, 6 * time.Second, 5 * time.Minute, 9 * time.Minute} {
		e.deliver(tg, start.Add(after))
	}
	if c.calls != 1 {
		t.Fatalf("%d calls while rate limited", c.calls)
	}
	c.refuse = nil
	e.deliver(tg, start.Add(11*time.Minute))
	wantMessages(t, c, "aaa", "bbb")
}

func TestRefusedMessageIsGivenUpAndLaterOnesGoOut(t *testing.T) {
	e := newTEnv(t)
	c, tg := newChat(t)
	id := e.addAgent("web-1", nil)
	c.refuse = func(text string) (int, string) {
		if strings.Contains(text, "Server offline") {
			return 400, `{"ok":false,"error_code":400,"description":"Bad Request: can't parse entities"}`
		}
		return 0, ""
	}
	e.silent(id, start)
	for i := range 3 {
		e.deliver(tg, start.Add(time.Duration(i)*time.Hour))
	}
	if got := e.outbox(); got != "opened:skipped" {
		t.Fatalf("outbox %s", got)
	}
	var lastErr string
	if err := e.pool.QueryRow(e.ctx, "SELECT last_error FROM notifications").Scan(&lastErr); err != nil || !strings.Contains(lastErr, "parse entities") {
		t.Fatalf("%q %v", lastErr, err)
	}
	e.back(id, start.Add(4*time.Hour))
	e.deliver(tg, start.Add(4*time.Hour))
	wantMessages(t, c, "Server back online")
}

// A blocked bot or a wrong chat refuses everything. Nothing is given up: it all
// arrives, in order, once the chat works again.
func TestBrokenChatLosesNothing(t *testing.T) {
	for _, refusal := range []struct {
		status int
		body   string
	}{
		{400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`},
		{403, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`},
	} {
		e := newTEnv(t)
		c, tg := newChat(t)
		id := e.addAgent("web-1", nil)
		c.refuse = func(string) (int, string) { return refusal.status, refusal.body }
		e.silent(id, start)
		for i := range 30 {
			e.deliver(tg, start.Add(time.Duration(i)*time.Hour))
		}
		c.refuse = nil
		e.back(id, start.Add(30*time.Hour))
		e.deliver(tg, start.Add(31*time.Hour))
		wantMessages(t, c, "Already over|Server offline")
	}
}
