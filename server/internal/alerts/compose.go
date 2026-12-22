package alerts

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/join-way/daemon/server/internal/db"
)

// lateAfter is how long after an event its message has to say when it happened.
const lateAfter = 10 * time.Minute

// Texts about the delivery itself. What happened is worded by Render, so a new
// alert kind needs nothing here. Times are given as an age and in UTC, which
// read the same whatever the reader's time zone.
var deliveryTexts = map[string]struct{ over, fromTo, late string }{
	"en": {
		over:   "Already over",
		fromTo: "From %s to %s, ended %s ago",
		late:   "Delayed message: this happened %s ago, at %s",
	},
	"ru": {
		over:   "Уже прошло",
		fromTo: "С %s до %s, закончилось %s назад",
		late:   "Сообщение с задержкой: это произошло %s назад, %s",
	},
}

// compose words the one message that covers the unsent notifications of an
// alert, oldest first.
func compose(m Message, group []db.Notification, lang string, now time.Time) string {
	if _, ok := titles[lang]; !ok {
		lang = "en"
	}
	first, last := group[0], group[len(group)-1]
	switch {
	case last.Event == EventResolved && first.Event == EventOpened && m.ResolvedAt != nil:
		return missed(m, lang, now)
	case last.Event == EventResolved:
		return late(Render(m, EventResolved, lang), lang, last.CreatedAt, now)
	}
	// An escalation that was never sent apart from the opening is one opening,
	// with the severity and details of now.
	return late(Render(m, first.Event, lang), lang, first.CreatedAt, now)
}

// late adds when the event happened to a message that is sent long after it.
func late(text, lang string, at, now time.Time) string {
	if now.Sub(at) <= lateAfter {
		return text
	}
	return text + "\n" + fmt.Sprintf(deliveryTexts[lang].late, duration(at, now, lang), utcTime(at))
}

// missed is the message for a problem that began and ended before anything
// about it was delivered.
func missed(m Message, lang string, now time.Time) string {
	var d map[string]any
	_ = json.Unmarshal(m.Details, &d)
	title := titles[lang][titleKey{m.Kind, "open"}]
	if strings.Contains(title, "%v") {
		title = fmt.Sprintf(title, d["days_left"])
	}
	t := deliveryTexts[lang]
	lines := []string{fmt.Sprintf("%s <b>%s</b>: %s: %s", icons[EventResolved], t.over,
		html.EscapeString(title), html.EscapeString(m.Subject))}
	// The details under the title of the "resolved" message: address, package,
	// ports, how long it lasted. Never instructions for a problem that is gone.
	if _, rest, ok := strings.Cut(Render(m, EventResolved, lang), "\n"); ok {
		lines = append(lines, rest)
	}
	if e, ok := d["error"].(string); ok && e != "" && m.Kind == KindSiteDown {
		lines = append(lines, fmt.Sprintf("%s: %s", labels[lang]["error"], html.EscapeString(e)))
	}
	lines = append(lines, fmt.Sprintf(t.fromTo, utcTime(m.OpenedAt), utcTime(*m.ResolvedAt),
		duration(*m.ResolvedAt, now, lang)))
	return strings.Join(lines, "\n")
}

func utcTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
