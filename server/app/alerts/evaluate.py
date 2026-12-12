"""Level-based alert evaluation (ADR-0002).

Each run computes the set of current problems, opens alerts for new ones,
resolves alerts whose problem is gone, and escalates when severity rises. Every
change writes a notification row in the same transaction (outbox). Running it
twice in a row changes nothing.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.models import Agent, Alert, Check, Notification

SEVERITY_RANK = {"warning": 1, "critical": 2}
CRITICAL_CERT_DAYS = 3
CRITICAL_DOMAIN_DAYS = 7


@dataclass(frozen=True, slots=True)
class Problem:
    key: str
    kind: str
    severity: str
    subject: str
    details: dict[str, Any] = field(default_factory=dict)


def _days_left(expires_at: datetime, now: datetime) -> int:
    return int((expires_at - now).total_seconds() // 86400)


async def current_problems(
    session: AsyncSession, settings: Settings, now: datetime
) -> list[Problem]:
    problems: list[Problem] = []

    offline_cutoff = now - timedelta(seconds=settings.offline_after_seconds)
    agents = await session.execute(
        select(Agent.id, Agent.hostname, Agent.last_seen_at).where(
            Agent.last_seen_at.is_not(None), Agent.last_seen_at < offline_cutoff
        )
    )
    for agent_id, hostname, last_seen in agents:
        problems.append(
            Problem(
                key=f"agent_offline:{agent_id}",
                kind="agent_offline",
                severity="critical",
                subject=hostname,
                details={"last_seen_at": last_seen.isoformat() if last_seen else None},
            )
        )

    checks = (await session.scalars(select(Check))).all()
    for c in checks:
        if c.status == "down":
            problems.append(
                Problem(
                    key=f"site_down:{c.id}",
                    kind="site_down",
                    severity="critical",
                    subject=c.name,
                    details={
                        "url": c.url,
                        "error": c.last_error,
                        "http_status": c.last_http_status,
                    },
                )
            )
        if c.cert_expires_at and c.cert_expires_at < now + timedelta(days=settings.cert_warn_days):
            days = _days_left(c.cert_expires_at, now)
            problems.append(
                Problem(
                    key=f"cert_expiring:{c.id}",
                    kind="cert_expiring",
                    severity="critical" if days <= CRITICAL_CERT_DAYS else "warning",
                    subject=c.name,
                    details={
                        "url": c.url,
                        "expires_at": c.cert_expires_at.isoformat(),
                        "days_left": days,
                    },
                )
            )
        if c.domain_expires_at and c.domain_expires_at < now + timedelta(
            days=settings.domain_warn_days
        ):
            days = _days_left(c.domain_expires_at, now)
            problems.append(
                Problem(
                    key=f"domain_expiring:{c.id}",
                    kind="domain_expiring",
                    severity="critical" if days <= CRITICAL_DOMAIN_DAYS else "warning",
                    subject=c.domain or c.name,
                    details={
                        "url": c.url,
                        "expires_at": c.domain_expires_at.isoformat(),
                        "days_left": days,
                    },
                )
            )
    return problems


def _notify(session: AsyncSession, alert: Alert, event: str, now: datetime) -> None:
    session.add(Notification(alert=alert, event=event, created_at=now, next_attempt_at=now))


async def evaluate_alerts(
    session: AsyncSession, settings: Settings, now: datetime
) -> dict[str, int]:
    """Reconcile open alerts with current problems. Commits. Returns change counts."""
    problems = {p.key: p for p in await current_problems(session, settings, now)}
    open_alerts = {
        a.key: a
        for a in (await session.scalars(select(Alert).where(Alert.resolved_at.is_(None)))).all()
    }
    counts = {"opened": 0, "resolved": 0, "escalated": 0}

    for key, p in problems.items():
        alert = open_alerts.get(key)
        if alert is None:
            alert = Alert(
                key=key,
                kind=p.kind,
                severity=p.severity,
                subject=p.subject,
                details=p.details,
                opened_at=now,
            )
            session.add(alert)
            _notify(session, alert, "opened", now)
            counts["opened"] += 1
            continue
        escalated = SEVERITY_RANK[p.severity] > SEVERITY_RANK[alert.severity]
        alert.severity = max(p.severity, alert.severity, key=SEVERITY_RANK.__getitem__)
        alert.subject = p.subject
        alert.details = p.details
        if escalated:
            _notify(session, alert, "escalated", now)
            counts["escalated"] += 1

    for key, alert in open_alerts.items():
        if key not in problems:
            alert.resolved_at = now
            _notify(session, alert, "resolved", now)
            counts["resolved"] += 1

    await session.commit()
    return counts
