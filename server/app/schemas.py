"""Request and response schemas for API v1. These shape api/openapi.json."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, UrlConstraints

MAX_PACKAGES = 50_000

Str200 = Annotated[str, Field(max_length=200)]
NonNegInt = Annotated[int, Field(ge=0)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HostInfo(_Strict):
    hostname: Annotated[str, Field(min_length=1, max_length=253)]
    os: Str200
    kernel: Str200
    arch: Annotated[str, Field(max_length=32)]
    agent_version: Annotated[str, Field(max_length=64)]


class Metrics(_Strict):
    """Point-in-time host metrics. A missing source is reported as zero, not omitted."""

    uptime_seconds: NonNegInt
    load1: Annotated[float, Field(ge=0)]
    cpu_count: NonNegInt
    mem_total_bytes: NonNegInt
    mem_available_bytes: NonNegInt
    disk_total_bytes: NonNegInt
    disk_free_bytes: NonNegInt


class Package(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=512)]
    version: Annotated[str, Field(max_length=256)]
    arch: Annotated[str, Field(max_length=32)] = ""


CapabilityValue = bool | int | Annotated[str, Field(max_length=64)]


class RegisterRequest(_Strict):
    enroll_token: Annotated[str, Field(max_length=256)]
    host: HostInfo


class RegisterResponse(BaseModel):
    agent_id: uuid.UUID
    agent_token: str = Field(description="Shown once. The server stores only its hash.")


class HeartbeatRequest(_Strict):
    host: HostInfo
    metrics: Metrics
    capabilities: Annotated[
        dict[Annotated[str, Field(max_length=64)], CapabilityValue], Field(max_length=64)
    ] = Field(default_factory=dict)
    packages: (
        Annotated[
            list[Package],
            Field(
                max_length=MAX_PACKAGES,
                description="Full inventory. Sent on the first heartbeat, then every "
                "inventory interval; omit (null) otherwise.",
            ),
        ]
        | None
    ) = None


class Task(BaseModel):
    """A unit of work for the agent.

    Mutating kinds carry an operator-signed envelope (ADR-0001). The server relays
    `envelope_b64`, `key_id` and `sig_b64` untouched and never produces them itself.
    """

    task_id: uuid.UUID
    kind: str
    payload: dict[str, object] | None = None
    envelope_b64: str | None = None
    key_id: str | None = None
    sig_b64: str | None = None


class TasksResponse(BaseModel):
    tasks: list[Task]


class LastMetrics(Metrics):
    """Metrics as stored on the agent row. Read back from JSON written by older
    server versions, so unknown keys are ignored rather than rejected."""

    model_config = ConfigDict(extra="ignore")

    received_at: datetime


class AgentSummary(BaseModel):
    id: uuid.UUID
    hostname: str
    os: str
    kernel: str
    arch: str
    agent_version: str
    status: Literal["online", "offline"]
    created_at: datetime
    last_seen_at: datetime | None
    last_metrics: LastMetrics | None
    capabilities: dict[str, CapabilityValue]
    package_count: int | None
    packages_updated_at: datetime | None


class AgentList(BaseModel):
    agents: list[AgentSummary]
    offline_after_seconds: int


# --- site checks ---------------------------------------------------------------


class CheckCreate(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=200)]
    url: Annotated[AnyHttpUrl, UrlConstraints(max_length=2048)]
    interval_seconds: Annotated[int, Field(ge=30, le=3600)] = 60


class CheckOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    url: str
    interval_seconds: int
    created_at: datetime
    status: Literal["pending", "up", "down"]
    consecutive_failures: int
    last_checked_at: datetime | None
    last_http_status: int | None
    last_latency_ms: int | None
    last_error: str | None
    cert_expires_at: datetime | None
    cert_error: str | None
    domain: str | None
    domain_expires_at: datetime | None
    domain_error: str | None
    uptime_24h: float | None = Field(
        default=None, description="Share of successful probes in the last 24 h, 0-100."
    )


class CheckList(BaseModel):
    checks: list[CheckOut]


# --- alerts --------------------------------------------------------------------


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: Literal["agent_offline", "site_down", "cert_expiring", "domain_expiring"]
    severity: Literal["warning", "critical"]
    subject: str
    details: dict[str, object]
    opened_at: datetime
    resolved_at: datetime | None


class AlertList(BaseModel):
    alerts: list[AlertOut]
    telegram_enabled: bool
