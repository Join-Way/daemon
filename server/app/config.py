"""Server configuration, read from DAEMON_* environment variables."""

from pathlib import Path

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SECRET_LENGTH = 16


def async_database_url(value: str) -> str:
    """Accept plain libpq URLs (what most hosting panels hand out) and pick asyncpg."""
    for prefix in ("postgresql://", "postgres://"):
        if value.startswith(prefix):
            return "postgresql+asyncpg://" + value.removeprefix(prefix)
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DAEMON_", env_file=None, extra="ignore")

    database_url: str
    enroll_token: SecretStr
    admin_token: SecretStr
    offline_after_seconds: int = 90
    static_dir: Path | None = None

    @field_validator("database_url")
    @classmethod
    def _use_asyncpg(cls, value: str) -> str:
        return async_database_url(value)

    @field_validator("enroll_token", "admin_token")
    @classmethod
    def _long_enough(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < MIN_SECRET_LENGTH:
            raise ValueError(f"must be at least {MIN_SECRET_LENGTH} characters")
        return value

    @field_validator("offline_after_seconds")
    @classmethod
    def _positive(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be positive")
        return value
