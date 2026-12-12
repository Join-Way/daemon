"""Unit tests that need no database."""

import pytest
from pydantic import ValidationError

from app.config import Settings, async_database_url
from app.inventory import PackageChange, diff_inventory
from app.security import hash_token, new_agent_token, secrets_equal


def test_async_database_url_rewrites_libpq_urls() -> None:
    assert async_database_url("postgresql://u:p@h/db") == "postgresql+asyncpg://u:p@h/db"
    assert async_database_url("postgres://u:p@h/db") == "postgresql+asyncpg://u:p@h/db"
    assert async_database_url("postgresql+asyncpg://h/db") == "postgresql+asyncpg://h/db"


def test_settings_reject_short_tokens() -> None:
    with pytest.raises(ValidationError, match="at least 16"):
        Settings(
            database_url="postgresql://h/db",
            enroll_token="short",  # pyright: ignore[reportArgumentType]
            admin_token="long-enough-admin-token",  # pyright: ignore[reportArgumentType]
        )


def test_settings_read_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAEMON_DATABASE_URL", "postgres://h/db")
    monkeypatch.setenv("DAEMON_ENROLL_TOKEN", "e" * 16)
    monkeypatch.setenv("DAEMON_ADMIN_TOKEN", "a" * 16)
    monkeypatch.setenv("DAEMON_OFFLINE_AFTER_SECONDS", "120")
    s = Settings()  # pyright: ignore[reportCallIssue]
    assert s.database_url == "postgresql+asyncpg://h/db"
    assert s.offline_after_seconds == 120
    assert "e" * 16 not in repr(s)


def test_agent_tokens_are_unique_and_hashed() -> None:
    a, b = new_agent_token(), new_agent_token()
    assert a != b
    assert len(hash_token(a)) == 64
    assert hash_token(a) == hash_token(a)
    assert secrets_equal(a, a)
    assert not secrets_equal(a, b)


def test_diff_inventory() -> None:
    old = [
        {"name": "openssl", "version": "1", "arch": "amd64"},
        {"name": "openssl", "version": "1", "arch": "i386"},
        {"name": "gone", "version": "2", "arch": "amd64"},
        {"name": "same", "version": "3", "arch": "amd64"},
    ]
    new = [
        {"name": "openssl", "version": "2", "arch": "amd64"},
        {"name": "openssl", "version": "1", "arch": "i386"},
        {"name": "same", "version": "3", "arch": "amd64"},
        {"name": "fresh", "version": "4"},
    ]
    assert diff_inventory(old, new) == [
        PackageChange("added", "fresh", "", None, "4"),
        PackageChange("removed", "gone", "amd64", "2", None),
        PackageChange("changed", "openssl", "amd64", "1", "2"),
    ]


def test_diff_inventory_no_changes() -> None:
    pkgs = [{"name": "bash", "version": "5", "arch": "amd64"}]
    assert diff_inventory(pkgs, pkgs) == []
