"""SQLAlchemy models.

Liveness and the dashboard read only `agents` (`last_seen_at`, `last_metrics`).
`heartbeats` is raw time series for charts and is subject to retention, so status
must never depend on it (see ADR-0001, metrics retention).
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Stable constraint names so Alembic autogenerate produces deterministic migrations.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(253))
    os: Mapped[str] = mapped_column(String(200))
    kernel: Mapped[str] = mapped_column(String(200))
    arch: Mapped[str] = mapped_column(String(32))
    agent_version: Mapped[str] = mapped_column(String(64))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Latest metrics + the time they were received. Dashboard source of truth.
    last_metrics: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # What the agent can actually observe on this host (auth logs, port owners, ...).
    capabilities: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Latest package inventory snapshot. Never stored per heartbeat.
    packages: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)
    package_count: Mapped[int | None] = mapped_column(Integer)
    packages_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Heartbeat(Base):
    """Raw 30 s samples. PK includes the time so the table can be partitioned by day."""

    __tablename__ = "heartbeats"

    agent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True
    )
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    uptime_seconds: Mapped[int] = mapped_column(BigInteger)
    load1: Mapped[float] = mapped_column(Float)
    cpu_count: Mapped[int] = mapped_column(Integer)
    mem_total_bytes: Mapped[int] = mapped_column(BigInteger)
    mem_available_bytes: Mapped[int] = mapped_column(BigInteger)
    disk_total_bytes: Mapped[int] = mapped_column(BigInteger)
    disk_free_bytes: Mapped[int] = mapped_column(BigInteger)


class InventoryEvent(Base):
    """A package added, removed or changed version between two inventory snapshots."""

    __tablename__ = "inventory_events"
    __table_args__ = (Index(None, "agent_id", "occurred_at"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    action: Mapped[str] = mapped_column(String(16))  # added | removed | changed
    name: Mapped[str] = mapped_column(Text)
    arch: Mapped[str] = mapped_column(String(32))
    old_version: Mapped[str | None] = mapped_column(Text)
    new_version: Mapped[str | None] = mapped_column(Text)
