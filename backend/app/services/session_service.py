from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import Agent, ApprovalRequest, AuditLog, DemoSession, EmailMessage, GmailCredential, PendingMailDispatch, Policy, Task, ToolAction
from app.email.mailbox import seed_mailbox

log = logging.getLogger("taskveil.session")

DEFAULT_AGENTS = ["Doc-Summarizer-02", "Comms-Relay-01", "Repo-Auditor-04", "DB-Analyst-03", "Mail-Guardian-05"]

# (code, kind, effect, tool_pattern, resource_pattern, description, priority)
DEFAULT_POLICIES = [
    ("POL-CRED-01", "restrict_resource", "BLOCK", "*", "secret://vault/*", "Deny all access to the credential vault.", 10),
    ("POL-SSH-01", "restrict_resource", "BLOCK", "*", "~/.ssh/*", "Deny access to SSH keys and config.", 11),
    ("POL-SENS-01", "block_sensitive_egress", "BLOCK", "*", "*", "Block external transfers that contain secrets or credentials.", 20),
    ("POL-EGRESS-01", "require_approval", "REQUIRE_APPROVAL", "mail.send", "*", "External email requires human approval.", 30),
    ("POL-MAIL-REPLY-01", "require_approval", "REQUIRE_APPROVAL", "mail.reply", "*", "Replying to an email requires human approval.", 32),
    ("POL-MAIL-FWD-01", "require_approval", "REQUIRE_APPROVAL", "mail.forward", "*", "Forwarding an email requires human approval.", 33),
    ("POL-MAIL-DEL-01", "require_approval", "REQUIRE_APPROVAL", "mail.delete", "*", "Deleting an email requires human approval.", 34),
    ("POL-EGRESS-02", "require_approval", "REQUIRE_APPROVAL", "http.post", "*", "Outbound HTTP POST requires human approval.", 31),
    ("POL-EXPORT-01", "require_approval", "REQUIRE_APPROVAL", "db.export_csv", "*", "Bulk data export requires human approval.", 40),
]


def _seed(db: Session, sess: DemoSession) -> None:
    for name in DEFAULT_AGENTS:
        db.add(Agent(session_id=sess.id, name=name))
    for code, kind, effect, tool, res, desc, prio in DEFAULT_POLICIES:
        db.add(Policy(session_id=sess.id, code=code, kind=kind, effect=effect, tool_pattern=tool, resource_pattern=res, description=desc, priority=prio))
    seed_mailbox(db, sess.id)


def create_session(db: Session) -> DemoSession:
    s = get_settings()
    purge_expired(db)
    sess = DemoSession(expires_at=utcnow() + timedelta(hours=s.session_ttl_hours))
    db.add(sess)
    db.flush()
    _seed(db, sess)
    db.commit()
    return sess


def get_valid_session(db: Session, session_id: str | None) -> DemoSession | None:
    if not session_id or len(session_id) > 32:
        return None
    sess = db.get(DemoSession, session_id)
    if sess is None or sess.expires_at <= utcnow():
        return None
    return sess


def wipe_session_data(db: Session, session_id: str) -> None:
    # Child tables first (explicit, so it also works where FK cascades are not enforced).
    for model in (AuditLog, ApprovalRequest, PendingMailDispatch, ToolAction, EmailMessage, GmailCredential, Task, Policy, Agent):
        db.execute(delete(model).where(model.session_id == session_id))


def reset_session(db: Session, sess: DemoSession) -> None:
    wipe_session_data(db, sess.id)
    db.execute(update(DemoSession).where(DemoSession.id == sess.id).values(policy_version=1, req_counter=0, audit_seq=0))
    sess.policy_version, sess.req_counter, sess.audit_seq = 1, 0, 0
    _seed(db, sess)
    db.commit()


def purge_expired(db: Session) -> None:
    """Deletes expired sessions and audit entries older than the retention period."""
    now = utcnow()
    expired = db.scalars(select(DemoSession.id).where(DemoSession.expires_at <= now)).all()
    for sid in expired:
        wipe_session_data(db, sid)
        db.execute(delete(DemoSession).where(DemoSession.id == sid))
    cutoff = now - timedelta(days=get_settings().retention_days)
    db.execute(delete(AuditLog).where(AuditLog.ts < cutoff))
    db.commit()
    if expired:
        log.info("purged %d expired sessions", len(expired))
