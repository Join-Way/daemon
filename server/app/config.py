"""Server configuration, read from DAEMON_* environment variables."""

from pathlib import Path
from typing import Literal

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

    # Background jobs (ADR-0002). Tests turn this off and call jobs directly.
    jobs_enabled: bool = True
    # Telegram alerts. Without both, alerts are only recorded and shown in the UI.
    telegram_bot_token: SecretStr | None = None
    telegram_chat_id: str | None = None
    # Language of alert messages: "en" or "ru".
    alert_language: Literal["en", "ru"] = "en"
    # Thresholds.
    check_failures_to_down: int = 2
    cert_warn_days: int = 14
    domain_warn_days: int = 30
    # Retention (ADR-0001). Rollup tiers arrive with charts.
    retention_raw_days: int = 7
    retention_check_results_days: int = 30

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

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    @field_validator(
        "offline_after_seconds",
        "check_failures_to_down",
        "cert_warn_days",
        "domain_warn_days",
        "retention_raw_days",
        "retention_check_results_days",
    )
    @classmethod
    def _positive(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be positive")
        return value
