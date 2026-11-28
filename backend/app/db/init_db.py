from __future__ import annotations

from app.db import models  # noqa: F401  (registers tables on Base.metadata)
from app.db.base import Base
from app.db.session import get_engine


def init_db() -> None:
    """Create tables if they do not exist. (No migration tool in this demo: see docs/limitations.)"""
    Base.metadata.create_all(get_engine())
