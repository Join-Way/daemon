"""Test fixtures. Database tests run against real PostgreSQL (TEST_DATABASE_URL).

The schema is built by the Alembic migrations themselves (downgrade to base, then
upgrade to head), so every test run also exercises the migrations.
"""

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text

from app.config import Settings
from app.main import create_app

SERVER_DIR = Path(__file__).resolve().parents[1]
ENROLL_TOKEN = "test-enroll-token-0123456789"
ADMIN_TOKEN = "test-admin-token-0123456789"


def _database_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        return url
    if os.environ.get("CI"):
        pytest.fail("TEST_DATABASE_URL must be set in CI")
    pytest.skip("TEST_DATABASE_URL not set; skipping PostgreSQL tests")


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    url = _database_url()
    cfg = Config(str(SERVER_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(SERVER_DIR / "migrations"))
    previous = os.environ.get("DAEMON_DATABASE_URL")
    os.environ["DAEMON_DATABASE_URL"] = url
    try:
        command.downgrade(cfg, "base")
        command.upgrade(cfg, "head")
        yield url
    finally:
        if previous is None:
            os.environ.pop("DAEMON_DATABASE_URL", None)
        else:
            os.environ["DAEMON_DATABASE_URL"] = previous


@pytest.fixture
def settings(database_url: str) -> Settings:
    return Settings(
        database_url=database_url,
        enroll_token=SecretStr(ENROLL_TOKEN),
        admin_token=SecretStr(ADMIN_TOKEN),
        offline_after_seconds=90,
        jobs_enabled=False,
    )


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[FastAPI]:
    app = create_app(settings)
    async with app.state.engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE agents, checks, alerts, notifications, check_results, scheduled_jobs "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield app
    await app.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
