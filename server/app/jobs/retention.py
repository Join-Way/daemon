"""Retention: drop old raw data in small batches, never with one giant DELETE."""

from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings

BATCH = 10_000

# Table -> timestamp column. Only append-only time series belong here.
_TABLES = {
    "heartbeats": "received_at",
    "check_results": "checked_at",
}


async def delete_older_than(
    session: AsyncSession, table: str, cutoff: datetime, batch: int = BATCH
) -> int:
    """Delete rows older than `cutoff` in batches, committing after each. Returns the count."""
    column = _TABLES[table]  # KeyError for anything not allowlisted: no SQL from arguments
    stmt = text(
        f"DELETE FROM {table} WHERE ctid IN "  # noqa: S608 - table and column are allowlisted
        f"(SELECT ctid FROM {table} WHERE {column} < :cutoff LIMIT :batch)"
    )
    total = 0
    while True:
        result = await session.execute(stmt, {"cutoff": cutoff, "batch": batch})
        await session.commit()
        deleted = result.rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
        total += deleted
        if deleted < batch:
            return total


async def run_retention(session: AsyncSession, settings: Settings, now: datetime) -> dict[str, int]:
    return {
        "heartbeats": await delete_older_than(
            session, "heartbeats", now - timedelta(days=settings.retention_raw_days)
        ),
        "check_results": await delete_older_than(
            session, "check_results", now - timedelta(days=settings.retention_check_results_days)
        ),
    }
