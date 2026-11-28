from __future__ import annotations

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from app import ratelimit
from app.config import get_settings
from app.db.models import DemoSession
from app.db.session import get_db
from app.errors import AppError
from app.services.session_service import get_valid_session


def current_session(x_session_id: str | None = Header(default=None), db: Session = Depends(get_db)) -> DemoSession:
    """Every data route is scoped to the caller's demo session: visitors cannot see each other's data."""
    sess = get_valid_session(db, x_session_id)
    if sess is None:
        raise AppError(401, "session_invalid", "Your demo session is missing or has expired.")
    ratelimit.check(f"s:{sess.id}", get_settings().rate_limit_per_minute)
    return sess
