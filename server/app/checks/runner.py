"""Run due site checks. Claimed with FOR UPDATE SKIP LOCKED (ADR-0002)."""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.checks.domain import DomainExpiryLookup, registrable_domain
from app.checks.probe import HttpResult, probe_cert_expiry, probe_http
from app.models import Check, CheckResult

log = logging.getLogger(__name__)

CERT_RECHECK = timedelta(hours=6)
DOMAIN_RECHECK = timedelta(hours=24)


@dataclass(frozen=True, slots=True)
class Claimed:
    id: uuid.UUID
    url: str
    cert_checked_at: datetime | None
    domain_checked_at: datetime | None


@dataclass(slots=True)
class Probes:
    """The probe functions, injectable for tests."""

    http: Callable[[str], Awaitable[HttpResult]]
    cert_expiry: Callable[[str], Awaitable[datetime]]
    domain_expiry: Callable[[str], Awaitable[datetime]]


def default_probes(client: httpx.AsyncClient) -> Probes:
    lookup = DomainExpiryLookup(client)
    return Probes(
        http=lambda url: probe_http(client, url),
        cert_expiry=probe_cert_expiry,
        domain_expiry=lookup.expiry,
    )


async def claim_due(session: AsyncSession, limit: int) -> list[Claimed]:
    """Claim up to `limit` due checks and push their next run forward."""
    rows = (
        await session.execute(
            select(Check.id, Check.url, Check.cert_checked_at, Check.domain_checked_at)
            .where(Check.next_run_at <= func.now())
            .order_by(Check.next_run_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    ).all()
    if rows:
        await session.execute(
            update(Check)
            .where(Check.id.in_([r.id for r in rows]))
            .values(
                next_run_at=func.now()
                + func.make_interval(0, 0, 0, 0, 0, 0, Check.interval_seconds)
            )
        )
    await session.commit()
    return [Claimed(r.id, r.url, r.cert_checked_at, r.domain_checked_at) for r in rows]


async def _run_one(
    claimed: Claimed,
    probes: Probes,
    sessionmaker: async_sessionmaker[AsyncSession],
    failures_to_down: int,
) -> None:
    now = datetime.now(UTC)
    result = await probes.http(claimed.url)
    values: dict[str, object] = {
        "last_checked_at": now,
        "last_http_status": result.status,
        "last_latency_ms": result.latency_ms,
        "last_error": result.error,
    }

    parts = urlsplit(claimed.url)
    if parts.scheme == "https" and (
        claimed.cert_checked_at is None or now - claimed.cert_checked_at >= CERT_RECHECK
    ):
        try:
            values["cert_expires_at"] = await probes.cert_expiry(claimed.url)
            values["cert_error"] = None
        except Exception as exc:
            values["cert_error"] = str(exc)[:300] or type(exc).__name__
        values["cert_checked_at"] = now

    domain = registrable_domain(parts.hostname or "")
    if domain and (
        claimed.domain_checked_at is None or now - claimed.domain_checked_at >= DOMAIN_RECHECK
    ):
        values["domain"] = domain
        try:
            values["domain_expires_at"] = await probes.domain_expiry(domain)
            values["domain_error"] = None
        except Exception as exc:
            values["domain_error"] = str(exc)[:300] or type(exc).__name__
        values["domain_checked_at"] = now

    async with sessionmaker() as session:
        check = await session.get(Check, claimed.id, with_for_update=True)
        if check is None:
            return  # deleted while probing
        if result.ok:
            check.consecutive_failures = 0
            check.status = "up"
        else:
            check.consecutive_failures += 1
            if check.consecutive_failures >= failures_to_down:
                check.status = "down"
        for key, value in values.items():
            setattr(check, key, value)
        session.add(
            CheckResult(
                check_id=claimed.id,
                checked_at=now,
                ok=result.ok,
                http_status=result.status,
                latency_ms=result.latency_ms,
                error=result.error,
            )
        )
        await session.commit()


async def run_due_checks(
    sessionmaker: async_sessionmaker[AsyncSession],
    probes: Probes,
    failures_to_down: int,
    batch: int = 50,
    concurrency: int = 10,
) -> int:
    """Run every due check once. Returns how many ran."""
    async with sessionmaker() as session:
        claimed = await claim_due(session, batch)
    if not claimed:
        return 0
    sem = asyncio.Semaphore(concurrency)

    async def guarded(c: Claimed) -> None:
        async with sem:
            try:
                await _run_one(c, probes, sessionmaker, failures_to_down)
            except Exception:
                log.exception("check %s (%s) failed", c.id, c.url)

    await asyncio.gather(*(guarded(c) for c in claimed))
    return len(claimed)
