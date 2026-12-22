package alerts

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/join-way/daemon/server/internal/db"
)

// Texts about the delivery itself. What happened is worded by Render, so a new
// alert kind needs nothing here.
var deliveryTexts = map[string]struct{ over, fromTo string }{
	"en": {over: "Already over", fromTo: "From %s to %s, ended %s ago"},
	"ru": {over: "Уже прошло", fromTo: "С %s до %s, закончилось %s назад"},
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
		return Render(m, EventResolved, lang)
	}
	// An escalation that was never sent apart from the opening is one opening,
	// with the severity and details of now.
	return Render(m, first.Event, lang)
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
