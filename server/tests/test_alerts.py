"""Alert evaluation, the notification outbox, Telegram delivery, jobs, retention."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import SecretStr
from sqlalchemy import select, text, update

from app.alerts.evaluate import evaluate_alerts
from app.alerts.messages import render
from app.alerts.telegram import backoff, deliver_pending
from app.config import Settings
from app.jobs.retention import run_retention
from app.jobs.scheduler import claim
from app.models import Agent, Alert, Check, Heartbeat, Notification
from tests.test_agents import ADMIN, heartbeat, register

BOT_TOKEN = "123456:telegram-bot-token-for-tests"


async def evaluate(app: FastAPI, settings: Settings, now: datetime | None = None) -> dict:
    async with app.state.sessionmaker() as session:
        return await evaluate_alerts(session, settings, now or datetime.now(UTC))


async def alerts_and_notifications(app: FastAPI) -> tuple[list[Alert], list[Notification]]:
    async with app.state.sessionmaker() as session:
        alerts = (await session.scalars(select(Alert).order_by(Alert.id))).all()
        notes = (await session.scalars(select(Notification).order_by(Notification.id))).all()
        return list(alerts), list(notes)


async def go_offline(app: FastAPI, agent_id: str) -> None:
    async with app.state.sessionmaker() as session:
        await session.execute(
            update(Agent)
            .where(Agent.id == uuid.UUID(agent_id))
            .values(last_seen_at=datetime.now(UTC) - timedelta(minutes=10))
        )
        await session.commit()


async def test_offline_agent_opens_one_alert_and_resolves(
    client: AsyncClient, app: FastAPI, settings: Settings
) -> None:
    agent_id, token = await register(client)
    await heartbeat(client, token)
    assert await evaluate(app, settings) == {"opened": 0, "resolved": 0, "escalated": 0}

    await go_offline(app, agent_id)
    assert (await evaluate(app, settings))["opened"] == 1
    assert (await evaluate(app, settings))["opened"] == 0, "evaluation must be idempotent"

    alerts, notes = await alerts_and_notifications(app)
    assert [(a.kind, a.subject, a.resolved_at) for a in alerts] == [
        ("agent_offline", "web-1", None)
    ]
    assert [n.event for n in notes] == ["opened"]

    resp = await client.get("/api/v1/alerts", headers=ADMIN)
    assert [a["kind"] for a in resp.json()["alerts"]] == ["agent_offline"]
    assert resp.json()["telegram_enabled"] is False

    await heartbeat(client, token)
    assert (await evaluate(app, settings))["resolved"] == 1
    alerts, notes = await alerts_and_notifications(app)
    assert alerts[0].resolved_at is not None
    assert [n.event for n in notes] == ["opened", "resolved"]
    assert (await client.get("/api/v1/alerts", headers=ADMIN)).json()["alerts"] == []


async def test_never_seen_agent_does_not_alert(
    client: AsyncClient, app: FastAPI, settings: Settings
) -> None:
    await register(client)
    assert (await evaluate(app, settings))["opened"] == 0


async def test_deleting_an_agent_drops_its_alerts_silently(
    client: AsyncClient, app: FastAPI, settings: Settings
) -> None:
    agent_id, token = await register(client)
    await heartbeat(client, token)
    await go_offline(app, agent_id)
    await evaluate(app, settings)

    resp = await client.delete(f"/api/v1/agents/{agent_id}", headers=ADMIN)
    assert resp.status_code == 204
    assert await heartbeat(client, token) == 401, "a deleted agent's token stops working"
    await evaluate(app, settings)
    alerts, notes = await alerts_and_notifications(app)
    assert alerts == [] and notes == []


async def _add_check(app: FastAPI, **values) -> uuid.UUID:
    async with app.state.sessionmaker() as session:
        defaults = {
            "name": "Shop",
            "url": "https://shop.example.com/",
            "interval_seconds": 60,
            "status": "up",
            "consecutive_failures": 0,
        }
        check = Check(**(defaults | values))
        session.add(check)
        await session.commit()
        return check.id


async def test_cert_expiry_warns_then_escalates(app: FastAPI, settings: Settings) -> None:
    now = datetime.now(UTC)
    check_id = await _add_check(app, cert_expires_at=now + timedelta(days=10, hours=1))
    assert (await evaluate(app, settings, now))["opened"] == 1

    async with app.state.sessionmaker() as session:
        await session.execute(
            update(Check)
            .where(Check.id == check_id)
            .values(cert_expires_at=now + timedelta(days=2))
        )
        await session.commit()
    assert (await evaluate(app, settings, now))["escalated"] == 1

    alerts, notes = await alerts_and_notifications(app)
    assert alerts[0].severity == "critical"
    assert alerts[0].details["days_left"] == 2
    assert [n.event for n in notes] == ["opened", "escalated"]


async def test_site_down_and_domain_expiring(app: FastAPI, settings: Settings) -> None:
    now = datetime.now(UTC)
    await _add_check(
        app,
        status="down",
        last_error="HTTP 502",
        domain="example.com",
        domain_expires_at=now + timedelta(days=20),
    )
    await evaluate(app, settings, now)
    alerts, _ = await alerts_and_notifications(app)
    kinds = {a.kind: a for a in alerts}
    assert set(kinds) == {"site_down", "domain_expiring"}
    assert kinds["domain_expiring"].severity == "warning"
    assert kinds["domain_expiring"].subject == "example.com"


async def test_far_expiry_does_not_alert(app: FastAPI, settings: Settings) -> None:
    now = datetime.now(UTC)
    await _add_check(
        app,
        cert_expires_at=now + timedelta(days=60),
        domain_expires_at=now + timedelta(days=300),
    )
    assert (await evaluate(app, settings, now))["opened"] == 0


# --- delivery ------------------------------------------------------------------


async def _one_pending_notification(app: FastAPI, settings: Settings) -> None:
    await _add_check(app, status="down", last_error="timeout after 10s")
    await evaluate(app, settings)


async def test_without_telegram_notifications_are_skipped(app: FastAPI, settings: Settings) -> None:
    await _one_pending_notification(app, settings)
    http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    async with app.state.sessionmaker() as session:
        counts = await deliver_pending(session, settings, http, datetime.now(UTC))
    assert counts == {"sent": 0, "skipped": 1, "failed": 0}
    _, notes = await alerts_and_notifications(app)
    assert notes[0].skipped and notes[0].sent_at is not None


def _telegram_settings(settings: Settings, language: str = "ru") -> Settings:
    return settings.model_copy(
        update={
            "telegram_bot_token": SecretStr(BOT_TOKEN),
            "telegram_chat_id": "-100123",
            "alert_language": language,
        }
    )


async def test_telegram_delivery(app: FastAPI, settings: Settings) -> None:
    await _one_pending_notification(app, settings)
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/bot{BOT_TOKEN}/sendMessage"
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    tg = _telegram_settings(settings)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with app.state.sessionmaker() as session:
        assert (await deliver_pending(session, tg, http, datetime.now(UTC)))["sent"] == 1
    async with app.state.sessionmaker() as session:
        assert (await deliver_pending(session, tg, http, datetime.now(UTC)))["sent"] == 0

    assert len(sent) == 1
    assert sent[0]["chat_id"] == "-100123"
    assert sent[0]["parse_mode"] == "HTML"
    assert "Сайт недоступен" in sent[0]["text"]
    assert "timeout after 10s" in sent[0]["text"]


async def test_telegram_failure_is_retried_with_backoff_and_redacted(
    app: FastAPI, settings: Settings
) -> None:
    await _one_pending_notification(app, settings)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}")

    tg = _telegram_settings(settings)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    now = datetime.now(UTC)
    async with app.state.sessionmaker() as session:
        assert (await deliver_pending(session, tg, http, now))["failed"] == 1

    _, notes = await alerts_and_notifications(app)
    n = notes[0]
    assert n.sent_at is None and n.attempts == 1
    assert n.next_attempt_at == now + timedelta(seconds=30)
    assert n.last_error and BOT_TOKEN not in n.last_error, "the bot token must never be stored"

    async with app.state.sessionmaker() as session:
        counts = await deliver_pending(session, tg, http, now + timedelta(seconds=5))
    assert counts == {"sent": 0, "skipped": 0, "failed": 0}, "not due yet"


def test_backoff_is_capped() -> None:
    assert backoff(1) == timedelta(seconds=30)
    assert backoff(3) == timedelta(minutes=2)
    assert backoff(30) == timedelta(hours=1)


def test_messages_escape_html_and_support_languages() -> None:
    now = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)
    alert = Alert(
        kind="site_down",
        severity="critical",
        subject="<script>shop</script>",
        details={"url": "https://shop.example.com/?a=1&b=2", "error": "HTTP 502"},
        opened_at=now - timedelta(minutes=15),
        resolved_at=None,
    )
    opened = render(alert, "opened", "en")
    assert opened.startswith("🔴 <b>Site down</b>: &lt;script&gt;shop&lt;/script&gt;")
    assert "a=1&amp;b=2" in opened
    alert.resolved_at = now
    assert "Длилось: 15 мин" in render(alert, "resolved", "ru")

    cert = Alert(
        kind="cert_expiring",
        severity="warning",
        subject="Shop",
        details={"days_left": 9, "expires_at": "2026-12-22T00:00:00+00:00"},
        opened_at=now,
    )
    assert "expires in 9 days" in render(cert, "opened", "en")
    assert "Expires: 2026-12-22 00:00 UTC" in render(cert, "opened", "en")


# --- scheduler and retention -------------------------------------------------------


async def test_only_one_claim_wins(app: FastAPI) -> None:
    every = timedelta(minutes=5)
    async with app.state.sessionmaker() as session:
        await session.execute(text("DELETE FROM scheduled_jobs"))
        await session.commit()
        first = await claim(session, "test_job", every)
        second = await claim(session, "test_job", every)
    assert first is True
    assert second is False


async def test_retention_deletes_only_old_rows(
    client: AsyncClient, app: FastAPI, settings: Settings
) -> None:
    agent_id, _ = await register(client)
    now = datetime.now(UTC)
    async with app.state.sessionmaker() as session:
        for age_days in (1, 6, 8, 30):
            session.add(
                Heartbeat(
                    agent_id=uuid.UUID(agent_id),
                    received_at=now - timedelta(days=age_days),
                    uptime_seconds=1,
                    load1=0,
                    cpu_count=1,
                    mem_total_bytes=1,
                    mem_available_bytes=1,
                    disk_total_bytes=1,
                    disk_free_bytes=1,
                )
            )
        await session.commit()
    async with app.state.sessionmaker() as session:
        counts = await run_retention(session, settings, now)
        assert counts["heartbeats"] == 2
        left = await session.scalar(text("SELECT count(*) FROM heartbeats"))
    assert left == 2
