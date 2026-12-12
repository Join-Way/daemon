"""Site checks: API, claiming, probing outcomes and uptime. Real PostgreSQL."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select, text, update

from app.checks.probe import HttpResult
from app.checks.runner import Probes, claim_due, run_due_checks
from app.models import Alert, Check
from tests.test_agents import ADMIN

CERT_EXPIRY = datetime(2027, 1, 1, tzinfo=UTC)
DOMAIN_EXPIRY = datetime(2028, 1, 1, tzinfo=UTC)


class FakeProbes:
    def __init__(self) -> None:
        self.http_ok = True
        self.cert_calls = 0
        self.domain_calls: list[str] = []

    async def http(self, url: str) -> HttpResult:
        if self.http_ok:
            return HttpResult(True, 200, 42, None)
        return HttpResult(False, 502, 40, "HTTP 502")

    async def cert(self, url: str) -> datetime:
        self.cert_calls += 1
        return CERT_EXPIRY

    async def domain(self, domain: str) -> datetime:
        self.domain_calls.append(domain)
        return DOMAIN_EXPIRY

    def probes(self) -> Probes:
        return Probes(http=self.http, cert_expiry=self.cert, domain_expiry=self.domain)


async def create_check(client: AsyncClient, url: str = "https://shop.example.com/health") -> str:
    resp = await client.post("/api/v1/checks", headers=ADMIN, json={"name": "Shop", "url": url})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def make_due(app: FastAPI) -> None:
    async with app.state.engine.begin() as conn:
        await conn.execute(text("UPDATE checks SET next_run_at = now() - interval '1 second'"))


async def get_check(app: FastAPI, check_id: str) -> Check:
    async with app.state.sessionmaker() as session:
        check = await session.get(Check, uuid.UUID(check_id))
        assert check is not None
        return check


async def test_checks_api_requires_admin(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/checks")).status_code == 401
    resp = await client.post("/api/v1/checks", json={"name": "x", "url": "https://x.test"})
    assert resp.status_code == 401


async def test_create_validates_url_and_interval(client: AsyncClient) -> None:
    for body in (
        {"name": "x", "url": "ftp://example.com"},
        {"name": "x", "url": "not a url"},
        {"name": "x", "url": "https://example.com", "interval_seconds": 5},
        {"name": "", "url": "https://example.com"},
    ):
        resp = await client.post("/api/v1/checks", headers=ADMIN, json=body)
        assert resp.status_code == 422, body


async def test_successful_run_records_status_cert_and_domain(
    client: AsyncClient, app: FastAPI
) -> None:
    check_id = await create_check(client)
    fake = FakeProbes()
    ran = await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    assert ran == 1

    check = await get_check(app, check_id)
    assert check.status == "up"
    assert check.last_http_status == 200
    assert check.cert_expires_at == CERT_EXPIRY
    assert check.domain == "example.com"
    assert check.domain_expires_at == DOMAIN_EXPIRY

    listed = (await client.get("/api/v1/checks", headers=ADMIN)).json()["checks"]
    assert listed[0]["uptime_24h"] == 100.0


async def test_claimed_checks_are_not_claimed_again(client: AsyncClient, app: FastAPI) -> None:
    await create_check(client)
    async with app.state.sessionmaker() as session:
        first = await claim_due(session, 10)
    async with app.state.sessionmaker() as session:
        second = await claim_due(session, 10)
    assert len(first) == 1
    assert second == [], "next_run_at must move forward when a check is claimed"


async def test_site_is_down_only_after_consecutive_failures(
    client: AsyncClient, app: FastAPI
) -> None:
    check_id = await create_check(client)
    fake = FakeProbes()
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)

    fake.http_ok = False
    await make_due(app)
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    check = await get_check(app, check_id)
    assert check.status == "up", "one failure is a blip, not an outage"
    assert check.consecutive_failures == 1

    await make_due(app)
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    check = await get_check(app, check_id)
    assert check.status == "down"
    assert check.last_error == "HTTP 502"

    fake.http_ok = True
    await make_due(app)
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    check = await get_check(app, check_id)
    assert check.status == "up"
    assert check.consecutive_failures == 0

    listed = (await client.get("/api/v1/checks", headers=ADMIN)).json()["checks"]
    assert listed[0]["uptime_24h"] == 50.0


async def test_cert_and_domain_are_not_rechecked_every_run(
    client: AsyncClient, app: FastAPI
) -> None:
    await create_check(client)
    fake = FakeProbes()
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    await make_due(app)
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    assert fake.cert_calls == 1
    assert fake.domain_calls == ["example.com"]


async def test_probe_errors_are_recorded_not_raised(client: AsyncClient, app: FastAPI) -> None:
    check_id = await create_check(client)
    fake = FakeProbes()

    async def broken(_: str) -> datetime:
        raise RuntimeError("certificate verify failed")

    probes = fake.probes()
    probes.cert_expiry = broken
    probes.domain_expiry = broken
    await run_due_checks(app.state.sessionmaker, probes, failures_to_down=2)
    check = await get_check(app, check_id)
    assert check.status == "up"
    assert check.cert_error == "certificate verify failed"
    assert check.domain_error == "certificate verify failed"


async def test_plain_http_check_skips_cert(client: AsyncClient, app: FastAPI) -> None:
    check_id = await create_check(client, "http://legacy.example.org/")
    fake = FakeProbes()
    await run_due_checks(app.state.sessionmaker, fake.probes(), failures_to_down=2)
    check = await get_check(app, check_id)
    assert fake.cert_calls == 0
    assert check.cert_expires_at is None


async def test_delete_check_drops_its_alerts(client: AsyncClient, app: FastAPI) -> None:
    check_id = await create_check(client)
    async with app.state.sessionmaker() as session:
        session.add(
            Alert(
                key=f"site_down:{check_id}",
                kind="site_down",
                severity="critical",
                subject="Shop",
                details={},
                opened_at=datetime.now(UTC),
            )
        )
        await session.commit()
    resp = await client.delete(f"/api/v1/checks/{check_id}", headers=ADMIN)
    assert resp.status_code == 204
    async with app.state.sessionmaker() as session:
        assert (await session.scalars(select(Alert))).all() == []
    assert (await client.delete(f"/api/v1/checks/{check_id}", headers=ADMIN)).status_code == 404


async def test_not_due_checks_are_skipped(client: AsyncClient, app: FastAPI) -> None:
    await create_check(client)
    async with app.state.engine.begin() as conn:
        await conn.execute(update(Check).values(next_run_at=datetime.now(UTC) + timedelta(hours=1)))
    ran = await run_due_checks(app.state.sessionmaker, FakeProbes().probes(), failures_to_down=2)
    assert ran == 0
