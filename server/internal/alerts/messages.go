package alerts

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"
)

var icons = map[string]string{SeverityWarning: "🟠", SeverityCritical: "🔴", EventResolved: "✅"}

type titleKey struct{ kind, state string }

var titles = map[string]map[titleKey]string{
	"en": {
		{KindAgentOffline, "open"}:       "Server offline",
		{KindAgentOffline, "resolved"}:   "Server back online",
		{KindSiteDown, "open"}:           "Site down",
		{KindSiteDown, "resolved"}:       "Site back up",
		{KindCertExpiring, "open"}:       "TLS certificate expires in %v days",
		{KindCertExpiring, "resolved"}:   "TLS certificate renewed",
		{KindDomainExpiring, "open"}:     "Domain expires in %v days",
		{KindDomainExpiring, "resolved"}: "Domain renewed",
	},
	"ru": {
		{KindAgentOffline, "open"}:       "Сервер не на связи",
		{KindAgentOffline, "resolved"}:   "Сервер снова на связи",
		{KindSiteDown, "open"}:           "Сайт недоступен",
		{KindSiteDown, "resolved"}:       "Сайт снова доступен",
		{KindCertExpiring, "open"}:       "TLS-сертификат истекает через %v дн.",
		{KindCertExpiring, "resolved"}:   "TLS-сертификат обновлён",
		{KindDomainExpiring, "open"}:     "Домен истекает через %v дн.",
		{KindDomainExpiring, "resolved"}: "Домен продлён",
	},
}

var labels = map[string]map[string]string{
	"en": {"last_seen": "Last heartbeat", "error": "Error", "expires": "Expires", "duration": "Lasted"},
	"ru": {"last_seen": "Последний heartbeat", "error": "Ошибка", "expires": "Истекает", "duration": "Длилось"},
}

// Message is what Render needs to know about an alert.
type Message struct {
	Kind       string
	Severity   string
	Subject    string
	Details    []byte // JSON object
	OpenedAt   time.Time
	ResolvedAt *time.Time
}

// Render returns the Telegram text (HTML parse mode) for an alert event:
// opened, escalated or resolved. Unknown languages fall back to English.
func Render(m Message, event, lang string) string {
	if _, ok := titles[lang]; !ok {
		lang = "en"
	}
	l := labels[lang]
	var d map[string]any
	_ = json.Unmarshal(m.Details, &d)

	state, icon := "open", icons[m.Severity]
	if event == EventResolved {
		state, icon = "resolved", icons[EventResolved]
	}
	title := titles[lang][titleKey{m.Kind, state}]
	if strings.Contains(title, "%v") {
		days, ok := d["days_left"]
		if !ok {
			days = "?"
		}
		title = fmt.Sprintf(title, days)
	}

	lines := []string{fmt.Sprintf("%s <b>%s</b>: %s", icon, html.EscapeString(title), html.EscapeString(m.Subject))}
	if url, ok := d["url"].(string); ok && url != "" {
		lines = append(lines, html.EscapeString(url))
	}
	if state == "open" {
		switch m.Kind {
		case KindAgentOffline:
			lines = append(lines, fmt.Sprintf("%s: %s", l["last_seen"], fmtTime(d["last_seen_at"])))
		case KindSiteDown:
			if e, ok := d["error"].(string); ok && e != "" {
				lines = append(lines, fmt.Sprintf("%s: %s", l["error"], html.EscapeString(e)))
			}
		case KindCertExpiring, KindDomainExpiring:
			lines = append(lines, fmt.Sprintf("%s: %s", l["expires"], fmtTime(d["expires_at"])))
		}
	} else if m.ResolvedAt != nil && (m.Kind == KindAgentOffline || m.Kind == KindSiteDown) {
		lines = append(lines, fmt.Sprintf("%s: %s", l["duration"], duration(m.OpenedAt, *m.ResolvedAt, lang)))
	}
	return strings.Join(lines, "\n")
}

func fmtTime(v any) string {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func duration(start, end time.Time, lang string) string {
	minutes := max(1, int(end.Sub(start).Minutes()))
	if minutes < 120 {
		if lang == "ru" {
			return fmt.Sprintf("%d мин", minutes)
		}
		return fmt.Sprintf("%d min", minutes)
	}
	if lang == "ru" {
		return fmt.Sprintf("%d ч", minutes/60)
	}
	return fmt.Sprintf("%d h", minutes/60)
}
