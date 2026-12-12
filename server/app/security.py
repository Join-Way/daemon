"""Token generation, hashing and the auth dependencies."""

import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from app.config import Settings
from app.db import Session
from app.models import Agent

# Public, fixed prefix that makes leaked tokens easy to find with secret scanners.
AGENT_TOKEN_PREFIX = "dmn_agt_"  # noqa: S105 - a prefix, not a secret

_bearer = HTTPBearer(auto_error=False)
BearerCredentials = Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]


def new_agent_token() -> str:
    return AGENT_TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def secrets_equal(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode(), expected.encode())


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


SettingsDep = Annotated[Settings, Depends(get_settings)]


async def current_agent(creds: BearerCredentials, session: Session) -> Agent:
    if creds is None or not creds.credentials.startswith(AGENT_TOKEN_PREFIX):
        raise _unauthorized("agent token required")
    token_hash = hash_token(creds.credentials)
    agent = await session.scalar(select(Agent).where(Agent.token_hash == token_hash))
    # The lookup is by hash; compare again in constant time so the check never depends
    # on how the database compares strings.
    if agent is None or not secrets_equal(agent.token_hash, token_hash):
        raise _unauthorized("unknown agent token; re-enroll this host")
    return agent


def require_admin(creds: BearerCredentials, settings: SettingsDep) -> None:
    expected = settings.admin_token.get_secret_value()
    if creds is None or not secrets_equal(creds.credentials, expected):
        raise _unauthorized("admin token required")


CurrentAgent = Annotated[Agent, Depends(current_agent)]
