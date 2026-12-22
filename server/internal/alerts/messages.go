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
		{KindSecurityUpdate, "open"}:     "Security updates pending",
		{KindSecurityUpdate, "resolved"}: "Security updates installed",
		{KindRebootPending, "open"}:      "Reboot required",
		{KindRebootPending, "resolved"}:  "Reboot no longer required",
		{KindDiskUsage, "open"}:          "Disk almost full",
		{KindDiskUsage, "resolved"}:      "Disk space recovered",
		{KindExploited, "open"}:          "Exploited vulnerability",
		{KindExploited, "resolved"}:      "Exploited vulnerability no longer open",
		{KindNewPorts, "open"}:           "New listening port",
		{KindNewPorts, "resolved"}:       "New listening port closed or marked as expected",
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
		{KindSecurityUpdate, "open"}:     "Не установлены обновления безопасности",
		{KindSecurityUpdate, "resolved"}: "Обновления безопасности установлены",
		{KindRebootPending, "open"}:      "Нужна перезагрузка",
		{KindRebootPending, "resolved"}:  "Перезагрузка больше не нужна",
		{KindDiskUsage, "open"}:          "Заканчивается место на диске",
		{KindDiskUsage, "resolved"}:      "Место на диске в норме",
		{KindExploited, "open"}:          "Эксплуатируемая уязвимость",
		{KindExploited, "resolved"}:      "Эксплуатируемая уязвимость больше не числится",
		{KindNewPorts, "open"}:           "Новый прослушиваемый порт",
		{KindNewPorts, "resolved"}:       "Новый порт закрыт или отмечен как ожидаемый",
	},
}

var labels = map[string]map[string]string{
	"en": {
		"last_seen": "Last heartbeat", "error": "Error", "expires": "Expires", "duration": "Lasted",
		"packages": "Packages", "pending_since": "Pending since", "reasons": "Because of", "more": "more",
		"used": "Used", "of": "of",
		"package": "Package", "fix": "Fix", "reboot": "Reboot afterwards: the new kernel is used only then.",
		"all_addresses": "listens on all addresses", "on_address": "listens on %s",
		"expect": "If it is yours, mark it as expected on the server's page.",
	},
	"ru": {
		"last_seen": "Последний heartbeat", "error": "Ошибка", "expires": "Истекает", "duration": "Длилось",
		"packages": "Пакеты", "pending_since": "Ждёт с", "reasons": "Из-за", "more": "ещё",
		"used": "Занято", "of": "из",
		"package": "Пакет", "fix": "Как исправить", "reboot": "Затем перезагрузите сервер: новое ядро заработает только после этого.",
		"all_addresses": "слушает на всех адресах", "on_address": "слушает на %s",
		"expect": "Если это ваш сервис, отметьте порт как ожидаемый на странице сервера.",
	},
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
	if pkg, ok := d["package"].(string); ok && m.Kind == KindExploited {
		version, _ := d["installed_version"].(string)
		lines = append(lines, fmt.Sprintf("%s: %s %s", l["package"], html.EscapeString(pkg), html.EscapeString(version)))
	}
	if m.Kind == KindNewPorts {
		lines = append(lines, portLines(d, l)...)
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
		case KindSecurityUpdate:
			count, _ := d["count"].(float64)
			lines = append(lines,
				fmt.Sprintf("%s: %s", l["packages"], nameList(d["packages"], int(count), l["more"])),
				fmt.Sprintf("%s: %s", l["pending_since"], fmtTime(d["pending_since"])))
		case KindRebootPending:
			lines = append(lines, fmt.Sprintf("%s: %s", l["pending_since"], fmtTime(d["pending_since"])))
			if reasons, ok := d["reasons"].([]any); ok && len(reasons) > 0 {
				lines = append(lines, fmt.Sprintf("%s: %s", l["reasons"], nameList(d["reasons"], len(reasons), l["more"])))
			}
		case KindExploited:
			count, _ := d["cve_count"].(float64)
			lines = append(lines, fmt.Sprintf("CVE: %s", nameList(d["cves"], int(count), l["more"])))
			if command, ok := d["command"].(string); ok && command != "" {
				lines = append(lines, fmt.Sprintf("%s: <code>%s</code>", l["fix"], html.EscapeString(command)))
			}
			if reboot, _ := d["reboot"].(bool); reboot {
				lines = append(lines, l["reboot"])
			}
		case KindNewPorts:
			lines = append(lines, l["expect"])
		case KindDiskUsage:
			usedPct, _ := d["used_pct"].(float64)
			line := fmt.Sprintf("%s: %.0f%%", l["used"], usedPct)
			if total := fmtBytes(d["disk_total_bytes"]); total != "" {
				line += fmt.Sprintf(" %s %s", l["of"], total)
			}
			lines = append(lines, line)
		}
	} else if m.ResolvedAt != nil && (m.Kind == KindAgentOffline || m.Kind == KindSiteDown || m.Kind == KindDiskUsage) {
		lines = append(lines, fmt.Sprintf("%s: %s", l["duration"], duration(m.OpenedAt, *m.ResolvedAt, lang)))
	}
	return strings.Join(lines, "\n")
}

// portLines is one line per port of a new port alert. It says where the port
// listens and never that it is open to the internet: the firewall of the host
// is not known.
func portLines(d map[string]any, l map[string]string) []string {
	list, _ := d["ports"].([]any)
	var out []string
	for _, item := range list {
		p, _ := item.(map[string]any)
		protocol, _ := p["protocol"].(string)
		number, _ := p["port"].(float64)
		where := l["all_addresses"]
		if address, _ := p["address"].(string); address != "" {
			where = fmt.Sprintf(l["on_address"], html.EscapeString(address))
		}
		out = append(out, fmt.Sprintf("%s %.0f: %s", html.EscapeString(protocol), number, where))
	}
	count, _ := d["count"].(float64)
	if rest := int(count) - len(out); rest > 0 {
		out = append(out, fmt.Sprintf("+%d %s", rest, l["more"]))
	}
	return out
}

// nameList prints up to five names from a JSON list, escaped, and how many
// more there are out of total: "libc6, curl (+3 more)".
func nameList(v any, total int, more string) string {
	items, _ := v.([]any)
	var names []string
	for _, it := range items {
		if s, ok := it.(string); ok && len(names) < 5 {
			names = append(names, html.EscapeString(s))
		}
	}
	out := strings.Join(names, ", ")
	if out == "" {
		out = "—"
	}
	if rest := total - len(names); rest > 0 {
		out += fmt.Sprintf(" (+%d %s)", rest, more)
	}
	return out
}

func fmtBytes(v any) string {
	n, ok := v.(float64)
	if !ok || n <= 0 {
		return ""
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	unit := 0
	for n >= 1024 && unit < len(units)-1 {
		n /= 1024
		unit++
	}
	if n >= 10 || unit == 0 {
		return fmt.Sprintf("%.0f %s", n, units[unit])
	}
	return fmt.Sprintf("%.1f %s", n, units[unit])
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
