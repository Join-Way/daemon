"""Alert message texts for Telegram (HTML parse mode), in English and Russian."""

from datetime import datetime
from html import escape

from app.models import Alert

_ICON = {"warning": "🟠", "critical": "🔴", "resolved": "✅"}

_TITLES = {
    "en": {
        ("agent_offline", "open"): "Server offline",
        ("agent_offline", "resolved"): "Server back online",
        ("site_down", "open"): "Site down",
        ("site_down", "resolved"): "Site back up",
        ("cert_expiring", "open"): "TLS certificate expires in {days} days",
        ("cert_expiring", "resolved"): "TLS certificate renewed",
        ("domain_expiring", "open"): "Domain expires in {days} days",
        ("domain_expiring", "resolved"): "Domain renewed",
    },
    "ru": {
        ("agent_offline", "open"): "Сервер не на связи",
        ("agent_offline", "resolved"): "Сервер снова на связи",
        ("site_down", "open"): "Сайт недоступен",
        ("site_down", "resolved"): "Сайт снова доступен",
        ("cert_expiring", "open"): "TLS-сертификат истекает через {days} дн.",
        ("cert_expiring", "resolved"): "TLS-сертификат обновлён",
        ("domain_expiring", "open"): "Домен истекает через {days} дн.",
        ("domain_expiring", "resolved"): "Домен продлён",
    },
}

_LABELS = {
    "en": {
        "last_seen": "Last heartbeat",
        "error": "Error",
        "expires": "Expires",
        "duration": "Lasted",
    },
    "ru": {
        "last_seen": "Последний heartbeat",
        "error": "Ошибка",
        "expires": "Истекает",
        "duration": "Длилось",
    },
}


def _fmt_time(iso: str | None) -> str:
    if not iso:
        return "—"
    return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC")


def _duration(start: datetime, end: datetime, lang: str) -> str:
    minutes = max(1, int((end - start).total_seconds() // 60))
    if minutes < 120:
        return f"{minutes} min" if lang == "en" else f"{minutes} мин"
    hours = minutes // 60
    return f"{hours} h" if lang == "en" else f"{hours} ч"


def render(alert: Alert, event: str, lang: str = "en") -> str:
    """Telegram HTML text for an alert event: opened, escalated or resolved."""
    lang = lang if lang in _TITLES else "en"
    labels = _LABELS[lang]
    d = alert.details or {}
    state = "resolved" if event == "resolved" else "open"
    icon = _ICON["resolved" if state == "resolved" else alert.severity]
    title = _TITLES[lang][(alert.kind, state)].format(days=d.get("days_left", "?"))

    lines = [f"{icon} <b>{escape(title)}</b>: {escape(alert.subject)}"]
    if d.get("url"):
        lines.append(escape(str(d["url"])))
    if state == "open":
        if alert.kind == "agent_offline":
            lines.append(f"{labels['last_seen']}: {_fmt_time(d.get('last_seen_at'))}")
        elif alert.kind == "site_down" and d.get("error"):
            lines.append(f"{labels['error']}: {escape(str(d['error']))}")
        elif alert.kind in ("cert_expiring", "domain_expiring"):
            lines.append(f"{labels['expires']}: {_fmt_time(d.get('expires_at'))}")
    elif alert.resolved_at and alert.kind in ("agent_offline", "site_down"):
        lines.append(f"{labels['duration']}: {_duration(alert.opened_at, alert.resolved_at, lang)}")
    return "\n".join(lines)
