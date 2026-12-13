import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select, text, update

from app.models import Agent, InventoryEvent
from app.security import hash_token
from tests.conftest import ADMIN_TOKEN, ENROLL_TOKEN

HOST = {
    "hostname": "web-1",
    "os": "Ubuntu 24.04.1 LTS",
    "kernel": "6.8.0-45-generic",
    "arch": "amd64",
    "agent_version": "0.1.0",
}
METRICS = {
    "uptime_seconds": 3600,
    "load1": 0.42,
    "cpu_count": 4,
    "mem_total_bytes": 8_000_000_000,
    "mem_available_bytes": 6_000_000_000,
    "disk_total_bytes": 100_000_000_000,
    "disk_free_bytes": 40_000_000_000,
}
ADMIN = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def register(client: AsyncClient, hostname: str = "web-1") -> tuple[str, str]:
    resp = await client.post(
        "/api/v1/agents/register",
        json={"enroll_token": ENROLL_TOKEN, "host": {**HOST, "hostname": hostname}},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["agent_id"], body["agent_token"]


async def heartbeat(client: AsyncClient, token: str, **extra: Any) -> int:
    resp = await client.post(
        "/api/v1/agents/heartbeat",
        headers=bearer(token),
        json={"host": HOST, "metrics": METRICS, **extra},
    )
    return resp.status_code


async def list_agents(client: AsyncClient) -> list[dict[str, Any]]:
    resp = await client.get("/api/v1/agents", headers=ADMIN)
    assert resp.status_code == 200, resp.text
    return resp.json()["agents"]


# --- register ------------------------------------------------------------------


async def test_register_returns_prefixed_token_and_stores_only_hash(
    client: AsyncClient, app: FastAPI
) -> None:
    agent_id, token = await register(client)
    assert token.startswith("dmn_agt_")
    assert len(token) > 40

    async with app.state.sessionmaker() as session:
        agent = await session.get(Agent, uuid.UUID(agent_id))
    assert agent is not None
    assert agent.token_hash == hash_token(token)
    assert token not in agent.token_hash


async def test_register_rejects_wrong_enroll_token(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/agents/register", json={"enroll_token": "wrong-token-but-long", "host": HOST}
    )
    assert resp.status_code == 401


async def test_register_rejects_unknown_fields(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/agents/register",
        json={"enroll_token": ENROLL_TOKEN, "host": HOST, "operator_keys": ["x"]},
    )
    assert resp.status_code == 422


async def test_each_registration_gets_distinct_identity(client: AsyncClient) -> None:
    a = await register(client, "a")
    b = await register(client, "b")
    assert a[0] != b[0]
    assert a[1] != b[1]


# --- heartbeat -----------------------------------------------------------------


async def test_heartbeat_requires_agent_token(client: AsyncClient) -> None:
    resp = await client.post("/api/v1/agents/heartbeat", json={"host": HOST, "metrics": METRICS})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


async def test_heartbeat_with_unknown_token_is_401(client: AsyncClient) -> None:
    await register(client)
    assert await heartbeat(client, "dmn_agt_not-a-real-token") == 401


async def test_admin_token_is_not_an_agent_token(client: AsyncClient) -> None:
    assert await heartbeat(client, ADMIN_TOKEN) == 401


async def test_heartbeat_updates_dashboard(client: AsyncClient) -> None:
    agent_id, token = await register(client)
    packages = [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "amd64"},
        {"name": "bash", "version": "5.2.21-2ubuntu4", "arch": "amd64"},
    ]
    status = await heartbeat(
        client,
        token,
        packages=packages,
        capabilities={"auth_logs": "journald", "port_owners": False},
    )
    assert status == 204

    [agent] = await list_agents(client)
    assert agent["id"] == agent_id
    assert agent["status"] == "online"
    assert agent["package_count"] == 2
    assert agent["packages_updated_at"] is not None
    assert agent["capabilities"] == {"auth_logs": "journald", "port_owners": False}
    metrics = agent["last_metrics"]
    assert metrics["load1"] == 0.42
    assert metrics["mem_total_bytes"] == METRICS["mem_total_bytes"]
    assert "received_at" in metrics
    assert "packages" not in agent


async def test_heartbeat_without_packages_keeps_inventory(client: AsyncClient) -> None:
    _, token = await register(client)
    await heartbeat(client, token, packages=[{"name": "bash", "version": "1", "arch": "amd64"}])
    assert await heartbeat(client, token) == 204
    [agent] = await list_agents(client)
    assert agent["package_count"] == 1


async def test_heartbeat_rejects_negative_metrics(client: AsyncClient) -> None:
    _, token = await register(client)
    resp = await client.post(
        "/api/v1/agents/heartbeat",
        headers=bearer(token),
        json={"host": HOST, "metrics": {**METRICS, "load1": -1}},
    )
    assert resp.status_code == 422


async def test_inventory_changes_become_events(client: AsyncClient, app: FastAPI) -> None:
    agent_id, token = await register(client)
    first = [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.3", "arch": "amd64"},
        {"name": "telnet", "version": "0.17-44", "arch": "amd64"},
    ]
    second = [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "amd64"},
        {"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64"},
    ]
    await heartbeat(client, token, packages=first)

    async with app.state.sessionmaker() as session:
        count = await session.scalar(text("SELECT count(*) FROM inventory_events"))
    assert count == 0, "the first snapshot is a baseline, not 'added' events"

    await heartbeat(client, token, packages=second)
    async with app.state.sessionmaker() as session:
        rows = (
            await session.scalars(
                select(InventoryEvent)
                .where(InventoryEvent.agent_id == uuid.UUID(agent_id))
                .order_by(InventoryEvent.name)
            )
        ).all()
    assert [(r.action, r.name, r.old_version, r.new_version) for r in rows] == [
        ("added", "nginx", None, "1.24.0-2ubuntu7"),
        ("changed", "openssl", "3.0.13-0ubuntu3.3", "3.0.13-0ubuntu3.4"),
        ("removed", "telnet", "0.17-44", None),
    ]


# --- liveness --------------------------------------------------------------------


async def test_agent_goes_offline_after_threshold(client: AsyncClient, app: FastAPI) -> None:
    agent_id, token = await register(client)
    await heartbeat(client, token)
    async with app.state.sessionmaker() as session:
        await session.execute(
            update(Agent)
            .where(Agent.id == uuid.UUID(agent_id))
            .values(last_seen_at=datetime.now(UTC) - timedelta(seconds=91))
        )
        await session.commit()
    [agent] = await list_agents(client)
    assert agent["status"] == "offline"


async def test_registered_but_never_seen_is_offline(client: AsyncClient) -> None:
    await register(client)
    [agent] = await list_agents(client)
    assert agent["status"] == "offline"
    assert agent["last_metrics"] is None


async def test_status_does_not_depend_on_heartbeats_table(
    client: AsyncClient, app: FastAPI
) -> None:
    """Retention may empty `heartbeats`; the dashboard must not notice."""
    _, token = await register(client)
    await heartbeat(client, token)
    async with app.state.engine.begin() as conn:
        await conn.execute(text("DELETE FROM heartbeats"))
    [agent] = await list_agents(client)
    assert agent["status"] == "online"
    assert agent["last_metrics"]["cpu_count"] == 4


# --- tasks and admin ---------------------------------------------------------------


async def test_tasks_is_empty_for_now(client: AsyncClient) -> None:
    _, token = await register(client)
    resp = await client.get("/api/v1/agents/tasks", headers=bearer(token))
    assert resp.status_code == 200
    assert resp.json() == {"tasks": []}


async def test_tasks_requires_agent_token(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/agents/tasks")
    assert resp.status_code == 401


async def test_list_requires_admin_token(client: AsyncClient) -> None:
    _, token = await register(client)
    assert (await client.get("/api/v1/agents")).status_code == 401
    assert (await client.get("/api/v1/agents", headers=bearer(token))).status_code == 401
    wrong = bearer("x" * len(ADMIN_TOKEN))
    assert (await client.get("/api/v1/agents", headers=wrong)).status_code == 401


async def test_list_is_sorted_by_hostname(client: AsyncClient) -> None:
    for name in ("db-1", "app-2", "app-1"):
        await register(client, name)
    hostnames = [a["hostname"] for a in await list_agents(client)]
    assert hostnames == ["app-1", "app-2", "db-1"]


async def test_dashboard_tolerates_old_metrics_json(client: AsyncClient, app: FastAPI) -> None:
    """last_metrics is stored JSON; a key dropped from the schema must not break the list."""
    agent_id, token = await register(client)
    await heartbeat(client, token)
    async with app.state.engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE agents SET last_metrics = last_metrics || '{\"retired_metric\": 1}' "
                "WHERE id = :id"
            ),
            {"id": uuid.UUID(agent_id)},
        )
    [agent] = await list_agents(client)
    assert agent["last_metrics"]["cpu_count"] == 4
