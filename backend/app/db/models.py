"""Database models. Portable across SQLite (local) and PostgreSQL (Neon): string ids, JSON columns,
no dialect-specific features. Every row belongs to a demo session so visitors never see each other's data."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, new_id, utcnow


def _pk() -> Mapped[str]:
    return mapped_column(String(32), primary_key=True, default=new_id)


def _sid() -> Mapped[str]:
    return mapped_column(String(32), ForeignKey("demo_sessions.id", ondelete="CASCADE"), index=True)


class DemoSession(Base):
    __tablename__ = "demo_sessions"
    id: Mapped[str] = _pk()
    display_name: Mapped[str] = mapped_column(String(80), default="Demo visitor")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    policy_version: Mapped[int] = mapped_column(Integer, default=1)
    req_counter: Mapped[int] = mapped_column(Integer, default=0)   # approval request numbering
    audit_seq: Mapped[int] = mapped_column(Integer, default=0)     # serialises audit-chain appends


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("session_id", "name"),)
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    name: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(10), default="active")  # active | paused
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Task(Base):
    """The user's original task. This is the ONLY source of task permissions."""
    __tablename__ = "tasks"
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    text: Mapped[str] = mapped_column(Text)
    scope_profile: Mapped[str] = mapped_column(String(60))
    scope_json: Mapped[dict] = mapped_column(JSON)
    task_hmac: Mapped[str] = mapped_column(String(64))  # binds text + scope; re-verified on every evaluation
    status: Mapped[str] = mapped_column(String(20), default="active")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ToolAction(Base):
    __tablename__ = "tool_actions"
    __table_args__ = (Index("ix_actions_session_created", "session_id", "created_at"),)
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(80))
    # Raw resources/arguments are never stored: only redacted text plus a hash for approval binding.
    resource_redacted: Mapped[str] = mapped_column(String(300))
    args_redacted: Mapped[str] = mapped_column(Text, default="")
    args_hash: Mapped[str] = mapped_column(String(64))
    context_excerpt: Mapped[str] = mapped_column(Text, default="")
    findings: Mapped[list] = mapped_column(JSON, default=list)  # sensitive-data kinds detected at submission
    recipient_keys: Mapped[list] = mapped_column(JSON, default=list)  # keyed fingerprints of addresses in the resource (no raw addresses)
    action_hash: Mapped[str] = mapped_column(String(64))
    idempotency_key: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # allowed | blocked | pending_approval | approved | rejected | invalidated
    status: Mapped[str] = mapped_column(String(20), default="blocked")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    task: Mapped[Task] = relationship(lazy="joined")
    agent: Mapped[Agent] = relationship(lazy="joined")
    decision: Mapped["SecurityDecision"] = relationship(back_populates="action", uselist=False, lazy="joined", cascade="all, delete-orphan")


class SecurityDecision(Base):
    __tablename__ = "security_decisions"
    id: Mapped[str] = _pk()
    action_id: Mapped[str] = mapped_column(ForeignKey("tool_actions.id", ondelete="CASCADE"), unique=True)
    decision: Mapped[str] = mapped_column(String(20))      # ALLOW | BLOCK | REQUIRE_APPROVAL
    risk_level: Mapped[str] = mapped_column(String(10))    # LOW | MEDIUM | HIGH
    reasons: Mapped[list] = mapped_column(JSON)
    matched_policies: Mapped[list] = mapped_column(JSON)
    scope_match: Mapped[float] = mapped_column(Float)      # rule-based Task Scope Match, not an AI score
    scope_rules: Mapped[list] = mapped_column(JSON)
    execution_state: Mapped[str] = mapped_column(String(80))
    policy_version: Mapped[int] = mapped_column(Integer)
    evaluated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    action: Mapped[ToolAction] = relationship(back_populates="decision")


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("session_id", "code"),)
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    code: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(30))
    effect: Mapped[str] = mapped_column(String(20))
    tool_pattern: Mapped[str] = mapped_column(String(80))
    resource_pattern: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    req_code: Mapped[str] = mapped_column(String(20))
    action_id: Mapped[str] = mapped_column(ForeignKey("tool_actions.id", ondelete="CASCADE"), unique=True)
    action_hash: Mapped[str] = mapped_column(String(64))  # approval is bound to this exact action
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|rejected|invalidated|expired
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    outcome_note: Mapped[str | None] = mapped_column(String(300), nullable=True)

    action: Mapped[ToolAction] = relationship(lazy="joined")


class AuditLog(Base):
    """Append-only (by convention and by API design), hash-chained and HMAC-signed: tamper-EVIDENT, not immutable."""
    __tablename__ = "audit_logs"
    __table_args__ = (UniqueConstraint("session_id", "seq"),)
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    seq: Mapped[int] = mapped_column(Integer)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    agent_name: Mapped[str] = mapped_column(String(80))
    task_id: Mapped[str] = mapped_column(String(32))
    task_text: Mapped[str] = mapped_column(Text)        # redacted copy, so the record stands alone
    action_id: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(400))    # redacted "tool(resource)" label
    decision: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(String(400))
    risk: Mapped[str] = mapped_column(String(10))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class EmailMessage(Base):
    """Mailbox item scoped to a demo session (either simulated fixture or synced from Gmail API)."""
    __tablename__ = "email_messages"
    __table_args__ = (Index("ix_emails_session_received", "session_id", "received_at"),)
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    gmail_message_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    gmail_thread_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    sender: Mapped[str] = mapped_column(String(160))
    recipient: Mapped[str] = mapped_column(String(160), default="user@taskveil.local")
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    folder: Mapped[str] = mapped_column(String(20), default="inbox")  # inbox | sent | archived | trash
    labels: Mapped[list] = mapped_column(JSON, default=list)
    category: Mapped[str | None] = mapped_column(String(30), nullable=True)  # Work | Personal | Important | Promotions | Suspicious
    priority: Mapped[str | None] = mapped_column(String(10), nullable=True)  # HIGH | MEDIUM | LOW
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    important_dates: Mapped[list] = mapped_column(JSON, default=list)
    action_items: Mapped[list] = mapped_column(JSON, default=list)
    reminder_text: Mapped[str | None] = mapped_column(String(300), nullable=True)
    draft_reply: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class GmailCredential(Base):
    """Server-side Google OAuth 2.0 tokens for a session. Never exposed to the AI agent or frontend."""
    __tablename__ = "gmail_credentials"
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = mapped_column(String(32), ForeignKey("demo_sessions.id", ondelete="CASCADE"), unique=True)
    gmail_address: Mapped[str | None] = mapped_column(String(160), nullable=True)
    access_token_enc: Mapped[str] = mapped_column(Text, default="")
    refresh_token_enc: Mapped[str] = mapped_column(Text, default="")
    token_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    scopes: Mapped[str] = mapped_column(Text, default="")
    oauth_state: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    code_verifier: Mapped[str | None] = mapped_column(String(128), nullable=True)
    connected: Mapped[bool] = mapped_column(Boolean, default=False)
    connected_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class PendingMailDispatch(Base):
    """Short-lived unmasked mail payload for Gmail API execution after human approval; deleted on close."""
    __tablename__ = "pending_mail_dispatches"
    id: Mapped[str] = _pk()
    session_id: Mapped[str] = _sid()
    action_id: Mapped[str] = mapped_column(String(32), ForeignKey("tool_actions.id", ondelete="CASCADE"), unique=True)
    recipient: Mapped[str] = mapped_column(String(160))
    subject: Mapped[str] = mapped_column(String(300), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    thread_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
