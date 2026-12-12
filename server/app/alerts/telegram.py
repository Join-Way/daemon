"""Deliver pending notifications (the outbox) to Telegram, with retries."""

import logging
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.alerts.messages import render
from app.config import Settings
from app.models import Notification

log = logging.getLogger(__name__)

MAX_BACKOFF = timedelta(hours=1)


def backoff(attempts: int) -> timedelta:
    """30 s, 1 min, 2 min, … capped at 1 h."""
    return min(timedelta(seconds=30 * 2 ** max(0, attempts - 1)), MAX_BACKOFF)


def _redact(text: str, secret: str) -> str:
    return text.replace(secret, "***") if secret else text


async def send_telegram(http: httpx.AsyncClient, token: str, chat_id: str, text: str) -> None:
    resp = await http.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        },
        timeout=15.0,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Telegram API {resp.status_code}: {resp.text[:200]}")


async def deliver_pending(
    session: AsyncSession,
    settings: Settings,
    http: httpx.AsyncClient,
    now: datetime,
    batch: int = 20,
) -> dict[str, int]:
    """Send due notifications. Commits. Returns counts by outcome."""
    rows = (
        await session.scalars(
            select(Notification)
            .options(selectinload(Notification.alert))
            .where(Notification.sent_at.is_(None), Notification.next_attempt_at <= now)
            .order_by(Notification.id)
            .limit(batch)
            .with_for_update(skip_locked=True, of=Notification)
        )
    ).all()
    counts = {"sent": 0, "skipped": 0, "failed": 0}
    token = settings.telegram_bot_token.get_secret_value() if settings.telegram_bot_token else ""

    for n in rows:
        if not settings.telegram_enabled:
            n.sent_at, n.skipped = now, True
            counts["skipped"] += 1
            continue
        try:
            text = render(n.alert, n.event, settings.alert_language)
            await send_telegram(http, token, settings.telegram_chat_id or "", text)
        except Exception as exc:
            n.attempts += 1
            n.next_attempt_at = now + backoff(n.attempts)
            n.last_error = _redact(str(exc), token)[:500]
            counts["failed"] += 1
            log.warning("telegram delivery failed (attempt %d): %s", n.attempts, n.last_error)
        else:
            n.sent_at = now
            n.attempts += 1
            counts["sent"] += 1
    await session.commit()
    return counts
