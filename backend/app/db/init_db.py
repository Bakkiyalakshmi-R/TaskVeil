from __future__ import annotations

from sqlalchemy import inspect, text

from app.db import models  # noqa: F401  (registers tables on Base.metadata)
from app.db.base import Base
from app.db.session import get_engine


def init_db() -> None:
    """Create tables if they do not exist and apply safe additive column upgrades."""
    engine = get_engine()
    Base.metadata.create_all(engine)
    insp = inspect(engine)
    if insp.has_table("tool_actions"):
        cols = {c["name"] for c in insp.get_columns("tool_actions")}
        if "idempotency_key" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE tool_actions ADD COLUMN idempotency_key VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_tool_actions_idempotency_key ON tool_actions (idempotency_key)"))
