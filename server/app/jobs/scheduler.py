"""In-process scheduler coordinated through PostgreSQL (ADR-0002).

Periodic jobs are claimed with an atomic UPDATE on `scheduled_jobs`, so with
several server replicas each run happens once. Site checks are claimed per item
with FOR UPDATE SKIP LOCKED inside the checks runner.
"""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.alerts.evaluate import evaluate_alerts
from app.alerts.telegram import deliver_pending
from app.checks.runner import Probes, default_probes, run_due_checks
from app.config import Settings
from app.jobs.retention import run_retention

log = logging.getLogger(__name__)

TICK_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class Job:
    name: str
    every: timedelta
    run: Callable[[AsyncSession, datetime], Awaitable[object]]


async def claim(session: AsyncSession, name: str, every: timedelta) -> bool:
    """True if this process won the right to run `name` now."""
    await session.execute(
        text(
            "INSERT INTO scheduled_jobs (name, next_run_at) VALUES (:name, now()) "
            "ON CONFLICT (name) DO NOTHING"
        ),
        {"name": name},
    )
    won = await session.scalar(
        text(
            "UPDATE scheduled_jobs SET next_run_at = now() + :every, last_started_at = now() "
            "WHERE name = :name AND next_run_at <= now() RETURNING name"
        ),
        {"name": name, "every": every},
    )
    await session.commit()
    return won is not None


async def _record(session: AsyncSession, name: str, error: str | None) -> None:
    await session.execute(
        text(
            "UPDATE scheduled_jobs SET last_finished_at = now(), last_error = :err "
            "WHERE name = :name"
        ),
        {"name": name, "err": error},
    )
    await session.commit()


class Scheduler:
    def __init__(
        self,
        settings: Settings,
        sessionmaker: async_sessionmaker[AsyncSession],
        http: httpx.AsyncClient,
        probes: Probes | None = None,
    ) -> None:
        self.settings = settings
        self.sessionmaker = sessionmaker
        self.http = http
        self.probes = probes or default_probes(http)
        self.jobs = [
            Job("evaluate_alerts", timedelta(seconds=15), self._evaluate),
            Job("deliver_notifications", timedelta(seconds=5), self._deliver),
            Job("retention", timedelta(hours=1), self._retention),
        ]
        self._task: asyncio.Task[None] | None = None

    async def _evaluate(self, session: AsyncSession, now: datetime) -> object:
        return await evaluate_alerts(session, self.settings, now)

    async def _deliver(self, session: AsyncSession, now: datetime) -> object:
        return await deliver_pending(session, self.settings, self.http, now)

    async def _retention(self, session: AsyncSession, now: datetime) -> object:
        return await run_retention(session, self.settings, now)

    async def tick(self) -> None:
        """One pass: run due checks, then every periodic job this process wins."""
        try:
            await run_due_checks(
                self.sessionmaker, self.probes, self.settings.check_failures_to_down
            )
        except Exception:
            log.exception("site checks failed")
        for job in self.jobs:
            async with self.sessionmaker() as session:
                try:
                    if not await claim(session, job.name, job.every):
                        continue
                except Exception:
                    log.exception("could not claim job %s", job.name)
                    continue
                error = None
                try:
                    result = await job.run(session, datetime.now(UTC))
                    log.debug("job %s: %s", job.name, result)
                except Exception as exc:
                    await session.rollback()
                    error = f"{type(exc).__name__}: {exc}"[:500]
                    log.exception("job %s failed", job.name)
                await _record(session, job.name, error)

    async def _loop(self) -> None:
        while True:
            await self.tick()
            await asyncio.sleep(TICK_SECONDS)

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="daemon-scheduler")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
