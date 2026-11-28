"""Tamper-evident audit ledger: each entry stores prev_hash and an HMAC over (prev_hash + entry fields).

Honest scope of the guarantee: editing, deleting or reordering a stored entry in the middle of the chain is
detectable by `verify`. It does NOT protect against someone who can write to the database AND knows the signing
secret (they can recompute the whole chain), nor against truncation of the newest entries or, after retention
purging, of the oldest. Clearing the log through the Settings page deliberately restarts the chain.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.base import new_id, utcnow
from app.db.models import AuditLog, DemoSession
from app.security.hashing import GENESIS, audit_mac
from app.security.redaction import redact_text


def _payload(e: AuditLog) -> dict:
    return {
        "seq": e.seq, "ts": e.ts.isoformat(), "session_id": e.session_id, "agent_name": e.agent_name, "task_id": e.task_id,
        "task_text": e.task_text, "action_id": e.action_id, "action": e.action, "decision": e.decision,
        "reason": e.reason, "risk": e.risk, "details": e.details,
    }


def append(db: Session, session_id: str, *, agent_name: str, task_id: str, task_text: str, action_id: str,
           action_label: str, decision: str, reason: str, risk: str, details: dict | None = None) -> AuditLog:
    # Atomic counter bump: serialises concurrent appends for one session (row lock on Postgres, writer lock on SQLite).
    db.execute(update(DemoSession).where(DemoSession.id == session_id).values(audit_seq=DemoSession.audit_seq + 1))
    seq = db.execute(select(DemoSession.audit_seq).where(DemoSession.id == session_id)).scalar_one()
    prev = db.execute(select(AuditLog.entry_hash).where(AuditLog.session_id == session_id).order_by(AuditLog.seq.desc()).limit(1)).scalar()
    entry = AuditLog(
        id=new_id(), session_id=session_id, seq=seq, ts=utcnow(), agent_name=agent_name[:80], task_id=task_id,
        task_text=redact_text(task_text, 500), action_id=action_id, action=redact_text(action_label, 400),
        decision=decision, reason=redact_text(reason, 400), risk=risk, details=details or {},
        prev_hash=prev or GENESIS, entry_hash="",
    )
    entry.entry_hash = audit_mac(entry.prev_hash, _payload(entry))
    db.add(entry)
    db.flush()
    return entry


def list_entries(db: Session, session_id: str, decision: str | None, agent: str | None, date: str | None, limit: int = 500) -> list[AuditLog]:
    q = select(AuditLog).where(AuditLog.session_id == session_id)
    if decision:
        q = q.where(AuditLog.decision == decision)
    if agent:
        q = q.where(AuditLog.agent_name == agent)
    if date:
        start = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        q = q.where(AuditLog.ts >= start, AuditLog.ts < start + timedelta(days=1))
    return list(db.scalars(q.order_by(AuditLog.seq.desc()).limit(limit)))


def verify(db: Session, session_id: str) -> dict:
    entries = list(db.scalars(select(AuditLog).where(AuditLog.session_id == session_id).order_by(AuditLog.seq)))
    note = "Detects edits, deletions and reordering inside the chain. Does not protect against an attacker who can modify the database and knows the signing secret."
    prev_hash: str | None = None
    prev_seq: int | None = None
    for idx, e in enumerate(entries):
        if prev_hash is None:
            if e.seq == 1 and e.prev_hash != GENESIS:
                return {"valid": False, "entries_checked": 0, "first_invalid_seq": e.seq, "note": note}
        else:
            if e.seq != (prev_seq or 0) + 1 or e.prev_hash != prev_hash:
                return {"valid": False, "entries_checked": idx, "first_invalid_seq": e.seq, "note": note}
        if audit_mac(e.prev_hash, _payload(e)) != e.entry_hash:
            return {"valid": False, "entries_checked": idx, "first_invalid_seq": e.seq, "note": note}
        prev_hash, prev_seq = e.entry_hash, e.seq
    return {"valid": True, "entries_checked": len(entries), "first_invalid_seq": None, "note": note}


def clear(db: Session, session_id: str) -> None:
    from sqlalchemy import delete
    db.execute(delete(AuditLog).where(AuditLog.session_id == session_id))
    db.execute(update(DemoSession).where(DemoSession.id == session_id).values(audit_seq=0))
