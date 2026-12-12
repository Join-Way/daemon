"""FastAPI application factory.

Run with `uvicorn app.main:create_app --factory`. Configuration comes from DAEMON_*
environment variables (see app.config).
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import APIRouter, FastAPI
from fastapi.staticfiles import StaticFiles

from app.api import agents, checks
from app.config import Settings
from app.db import make_engine, make_sessionmaker
from app.jobs.scheduler import Scheduler

API_VERSION = "0.1.0"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()  # pyright: ignore[reportCallIssue]  # filled from env
    engine = make_engine(settings.database_url)

    # httpx logs full request URLs at INFO; the Telegram URL contains the bot token.
    logging.getLogger("httpx").setLevel(logging.WARNING)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        http = httpx.AsyncClient(headers={"User-Agent": f"daemon-server/{API_VERSION}"})
        scheduler = Scheduler(settings, app.state.sessionmaker, http)
        if settings.jobs_enabled:
            scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            await http.aclose()
            await engine.dispose()

    app = FastAPI(title="daemon", version=API_VERSION, lifespan=lifespan)
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = make_sessionmaker(engine)

    @app.get("/healthz", tags=["meta"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    v1 = APIRouter(prefix="/api/v1")
    v1.include_router(agents.router)
    v1.include_router(checks.router)
    app.include_router(v1)

    # The built SPA. Mounted last so API routes always win.
    if settings.static_dir is not None and settings.static_dir.is_dir():
        app.mount("/", StaticFiles(directory=settings.static_dir, html=True), name="web")

    return app
