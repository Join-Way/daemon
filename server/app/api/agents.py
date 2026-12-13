"""Agent-facing and dashboard endpoints under /api/v1/agents."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import defer

from app.db import Session
from app.inventory import diff_inventory
from app.models import Agent, Alert, Heartbeat, InventoryEvent
from app.schemas import (
    AgentList,
    AgentSummary,
    HeartbeatRequest,
    HostInfo,
    LastMetrics,
    RegisterRequest,
    RegisterResponse,
    TasksResponse,
)
from app.security import (
    CurrentAgent,
    SettingsDep,
    hash_token,
    new_agent_token,
    require_admin,
    secrets_equal,
)

router = APIRouter(prefix="/agents", tags=["agents"])


def _apply_host(agent: Agent, host: HostInfo) -> None:
    agent.hostname = host.hostname
    agent.os = host.os
    agent.kernel = host.kernel
    agent.arch = host.arch
    agent.agent_version = host.agent_version


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    body: RegisterRequest, session: Session, settings: SettingsDep
) -> RegisterResponse:
    if not secrets_equal(body.enroll_token, settings.enroll_token.get_secret_value()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid enrollment token")

    token = new_agent_token()
    agent = Agent(token_hash=hash_token(token))
    _apply_host(agent, body.host)
    session.add(agent)
    await session.commit()
    return RegisterResponse(agent_id=agent.id, agent_token=token)


@router.post("/heartbeat", status_code=status.HTTP_204_NO_CONTENT)
async def heartbeat(body: HeartbeatRequest, agent: CurrentAgent, session: Session) -> Response:
    now = datetime.now(UTC)
    metrics = body.metrics.model_dump()

    _apply_host(agent, body.host)
    agent.last_seen_at = now
    agent.last_metrics = {**metrics, "received_at": now.isoformat()}
    agent.capabilities = body.capabilities

    if body.packages is not None:
        new_packages = [p.model_dump() for p in body.packages]
        # The first snapshot is a baseline, not a burst of "added" events.
        if agent.packages is not None:
            changes = diff_inventory(agent.packages, new_packages)
            if changes:
                await session.execute(
                    insert(InventoryEvent),
                    [
                        {
                            "agent_id": agent.id,
                            "occurred_at": now,
                            "action": c.action,
                            "name": c.name,
                            "arch": c.arch,
                            "old_version": c.old_version,
                            "new_version": c.new_version,
                        }
                        for c in changes
                    ],
                )
        agent.packages = new_packages
        agent.package_count = len(new_packages)
        agent.packages_updated_at = now

    session.add(Heartbeat(agent_id=agent.id, received_at=now, **metrics))
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/tasks")
async def tasks(agent: CurrentAgent) -> TasksResponse:
    # The task queue arrives in a later milestone. The contract exists now so the
    # agent's poll loop never has to change.
    del agent
    return TasksResponse(tasks=[])


@router.get("", dependencies=[Depends(require_admin)])
async def list_agents(session: Session, settings: SettingsDep) -> AgentList:
    rows = await session.scalars(
        select(Agent).options(defer(Agent.packages)).order_by(Agent.hostname, Agent.id)
    )
    cutoff = datetime.now(UTC) - timedelta(seconds=settings.offline_after_seconds)
    agents = [
        AgentSummary(
            id=a.id,
            hostname=a.hostname,
            os=a.os,
            kernel=a.kernel,
            arch=a.arch,
            agent_version=a.agent_version,
            status="online" if a.last_seen_at and a.last_seen_at >= cutoff else "offline",
            created_at=a.created_at,
            last_seen_at=a.last_seen_at,
            last_metrics=LastMetrics.model_validate(a.last_metrics) if a.last_metrics else None,
            capabilities=a.capabilities or {},
            package_count=a.package_count,
            packages_updated_at=a.packages_updated_at,
        )
        for a in rows
    ]
    return AgentList(agents=agents, offline_after_seconds=settings.offline_after_seconds)


@router.delete(
    "/{agent_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)]
)
async def delete_agent(agent_id: uuid.UUID, session: Session) -> Response:
    """Forget an agent (for example after re-enrolling a host). Its token stops working."""
    agent = await session.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "agent not found")
    # Drop its alerts silently: a deleted agent must not send "back online" messages.
    await session.execute(delete(Alert).where(Alert.key == f"agent_offline:{agent_id}"))
    await session.delete(agent)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
