"""Runtime configuration, read from environment variables.

Security decisions:
* No secret has a hard-coded default. In production a missing/short signing key is a
  startup error (fail closed). In development a random key is generated once and kept in a
  git-ignored local file so the audit chain stays verifiable across restarts.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_DEV_KEY_FILE = Path(__file__).resolve().parent.parent / ".dev_audit_key"
MIN_KEY_LEN = 32


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    environment: str
    database_url: str
    audit_key: bytes
    cors_origins: tuple[str, ...]
    retention_days: int
    session_ttl_hours: int
    approval_ttl_minutes: int
    max_actions_per_session: int
    max_policies_per_session: int
    max_tasks_per_session: int
    rate_limit_per_minute: int
    session_create_per_minute: int

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


def _normalise_db_url(url: str) -> str:
    # Neon/Heroku style URLs use "postgres://" or "postgresql://"; SQLAlchemy needs the psycopg driver name.
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _load_key(environment: str) -> bytes:
    key = os.environ.get("AUDIT_HMAC_KEY", "").strip()
    if key:
        if len(key) < MIN_KEY_LEN:
            raise ConfigError(f"AUDIT_HMAC_KEY must be at least {MIN_KEY_LEN} characters.")
        return key.encode()
    if environment == "production":
        raise ConfigError("AUDIT_HMAC_KEY is required in production.")
    if _DEV_KEY_FILE.exists():
        return _DEV_KEY_FILE.read_text().strip().encode()
    generated = secrets.token_hex(32)
    _DEV_KEY_FILE.write_text(generated)
    try:
        _DEV_KEY_FILE.chmod(0o600)
    except OSError:
        pass
    return generated.encode()


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(os.environ.get(name, default))
    except ValueError:
        raise ConfigError(f"{name} must be an integer.") from None
    return max(lo, min(hi, v))


@lru_cache
def get_settings() -> Settings:
    environment = os.environ.get("ENVIRONMENT", "development").strip().lower()
    if environment not in {"development", "production", "test"}:
        raise ConfigError("ENVIRONMENT must be development, production or test.")
    origins = tuple(o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip())
    if environment == "production" and "*" in origins:
        raise ConfigError("Wildcard CORS origins are not allowed in production.")
    return Settings(
        environment=environment,
        database_url=_normalise_db_url(os.environ.get("DATABASE_URL", "sqlite:///./taskveil.db")),
        audit_key=_load_key(environment),
        cors_origins=origins,
        retention_days=_int("RETENTION_DAYS", 90, 1, 3650),
        session_ttl_hours=_int("SESSION_TTL_HOURS", 24, 1, 168),
        approval_ttl_minutes=_int("APPROVAL_TTL_MINUTES", 30, 1, 1440),
        max_actions_per_session=_int("MAX_ACTIONS_PER_SESSION", 500, 10, 5000),
        max_policies_per_session=_int("MAX_POLICIES_PER_SESSION", 50, 5, 500),
        max_tasks_per_session=_int("MAX_TASKS_PER_SESSION", 500, 10, 5000),
        rate_limit_per_minute=_int("RATE_LIMIT_PER_MINUTE", 240, 10, 10000),
        session_create_per_minute=_int("SESSION_CREATE_PER_MINUTE", 10, 1, 1000),
    )
