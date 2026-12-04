"""The TaskVeil security proxy: the ONLY code path that can lead to a (simulated) tool executing.

Order of operations for every proposed action:
  1. integrity checks owned by the proxy itself (task MAC valid, agent not paused) - independent of the engine
  2. decision engine (security.pipeline) - any exception or malformed result => BLOCK (fail closed)
  3. persist action + decision (+ approval request) and WRITE THE AUDIT ENTRY
  4. only then, on ALLOW, run the simulated tool. If step 3 fails nothing has executed.
Approvals are re-validated from scratch immediately before execution (agent status, task integrity,
action binding, engine re-run), so an approval can never bypass a hard restriction or a paused agent.
"""
from __future__ import annotations

import logging
import re
from datetime import timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import Agent, ApprovalRequest, DemoSession, EmailMessage, PendingMailDispatch, Policy, SecurityDecision, Task, ToolAction
from app.errors import AppError, not_found
from app.security import pipeline
from app.security.hashing import action_hash, recipient_keys, sha256_hex, task_mac, verify_task_mac
from app.security.interface import ActionContext, Evaluation, PolicyView, ScopeRuleResult, fail_closed
from app.security.redaction import mask_emails, redact, redact_text
from app.security.scope import derive_scope
from app.services import audit_service
from app.tools import executors

log = logging.getLogger("taskveil.proxy")
_VALID_DECISIONS = {"ALLOW", "BLOCK", "REQUIRE_APPROVAL"}
_VALID_RISK = {"LOW", "MEDIUM", "HIGH"}


# ---------------------------------------------------------------- tasks
def create_task(db: Session, sess: DemoSession, raw_text: str) -> Task:
    s = get_settings()
    n = db.scalar(select(func.count()).select_from(Task).where(Task.session_id == sess.id)) or 0
    if n >= s.max_tasks_per_session:
        raise AppError(429, "limit_reached", "Task limit reached for this demo session. Reset demo data in Settings.")
    scope = derive_scope(raw_text)                 # derived from the trusted user text only
    text = redact_text(raw_text, 500)              # the raw text is never stored (it may contain secrets/PII)
    task = Task(session_id=sess.id, text=text, scope_profile=scope["profile"], scope_json=scope, task_hmac="")
    db.add(task)
    db.flush()
    task.task_hmac = task_mac(sess.id, text, scope)
    db.commit()
    return task


# ---------------------------------------------------------------- engine access (fail closed)
def _policy_views(db: Session, session_id: str) -> list[PolicyView]:
    rows = db.scalars(select(Policy).where(Policy.session_id == session_id, Policy.enabled.is_(True)).order_by(Policy.priority))
    return [PolicyView(p.code, p.kind, p.effect, p.tool_pattern, p.resource_pattern, p.priority) for p in rows]


def _run_engine(db: Session, sess: DemoSession, ctx: ActionContext, approval_granted: bool) -> Evaluation:
    try:
        ev = pipeline.evaluate(ctx, _policy_views(db, sess.id), approval_granted)
        if ev.decision not in _VALID_DECISIONS or ev.risk_level not in _VALID_RISK or not ev.reasons:
            raise ValueError("malformed engine result")
        return ev
    except Exception:  # noqa: BLE001 - deliberately broad: ANY failure must block
        log.exception("decision engine failure; failing closed")
        return fail_closed("Security engine unavailable or failed; action blocked (fail-safe).")


def _precheck(task: Task, agent: Agent, sess: DemoSession) -> Evaluation | None:
    """Integrity checks the proxy enforces itself, regardless of engine behaviour."""
    if not verify_task_mac(sess.id, task.text, task.scope_json, task.task_hmac):
        return fail_closed("Task integrity check failed: the stored task or its scope was altered.")
    if agent.status != "active":
        return fail_closed("Agent is paused: all new tool actions are blocked, including previously approved ones.",
                           [ScopeRuleResult("Agent active", False, f"{agent.name} is paused")])
    return None


def _ctx(task: Task, agent: Agent, tool: str, resource: str, args: str, untrusted: str, rkeys: tuple[str, ...] = ()) -> ActionContext:
    return ActionContext(task_text=task.text, scope=task.scope_json, agent_name=agent.name, tool=tool,
                         resource=resource, args=args, untrusted_context=untrusted, recipient_keys=rkeys)


def _action_label(tool: str, resource: str) -> str:
    return f"{tool}({resource})"


def _next_req_code(db: Session, session_id: str) -> str:
    db.execute(update(DemoSession).where(DemoSession.id == session_id).values(req_counter=DemoSession.req_counter + 1))
    n = db.execute(select(DemoSession.req_counter).where(DemoSession.id == session_id)).scalar_one()
    return f"REQ-{4418 + n}"


# ---------------------------------------------------------------- submit
def submit_action(db: Session, sess: DemoSession, *, task_id: str, agent_id: str, tool: str, resource: str, args: str, context: str, idempotency_key: str | None = None) -> ToolAction:
    s = get_settings()
    if idempotency_key:
        existing = db.scalar(select(ToolAction).where(ToolAction.session_id == sess.id, ToolAction.idempotency_key == idempotency_key))
        if existing is not None:
            raise AppError(409, "duplicate_action", "Duplicate or replayed action request rejected (idempotency key already used).")
    n = db.scalar(select(func.count()).select_from(ToolAction).where(ToolAction.session_id == sess.id)) or 0
    if n >= s.max_actions_per_session:
        raise AppError(429, "limit_reached", "Action limit reached for this demo session. Reset demo data in Settings.")
    task = db.scalar(select(Task).where(Task.id == task_id, Task.session_id == sess.id))
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.session_id == sess.id))
    if task is None:
        raise not_found("Task")
    if agent is None:
        raise not_found("Agent")

    # Raw args/context/resource are inspected in memory only; what is stored is redacted.
    res_red, res_kinds = redact(mask_emails(resource), 300)   # recipients shown masked (a***@domain) so a reviewer can still see where it goes
    args_red, args_kinds = redact(args, 1000)
    ctx_red, _ = redact(context, 2000)
    rkeys = tuple(recipient_keys(resource, args))   # fingerprints only: the raw address is not stored, so approvals re-check against these
    ev = _precheck(task, agent, sess) or _run_engine(db, sess, _ctx(task, agent, tool, resource, args, context, rkeys), False)

    findings = sorted((set(ev.findings) | set(res_kinds) | set(args_kinds)) - {"redacted_marker"})
    a_hash = sha256_hex(args)
    action = ToolAction(
        session_id=sess.id, task_id=task.id, agent_id=agent.id, tool=tool, resource_redacted=res_red, args_redacted=args_red,
        args_hash=a_hash, context_excerpt=ctx_red[:600], findings=findings, recipient_keys=list(rkeys),
        action_hash=action_hash(sess.id, task.task_hmac, agent.id, tool, res_red, a_hash),
        idempotency_key=idempotency_key,
        status={"ALLOW": "allowed", "BLOCK": "blocked", "REQUIRE_APPROVAL": "pending_approval"}[ev.decision],
    )
    state = {"ALLOW": "Ready to execute", "BLOCK": "Halted before tool call", "REQUIRE_APPROVAL": "Awaiting human approval"}[ev.decision]
    action.decision = SecurityDecision(
        decision=ev.decision, risk_level=ev.risk_level, reasons=[redact_text(r, 300) for r in ev.reasons],
        matched_policies=ev.matched_policies, scope_match=max(0.0, min(1.0, ev.scope_match)),
        scope_rules=[{"rule": r.rule, "passed": r.passed, "detail": redact_text(r.detail, 200)} for r in ev.scope_rules],
        execution_state=state, policy_version=sess.policy_version,
    )
    db.add(action)
    db.flush()

    if ev.decision == "REQUIRE_APPROVAL":
        approval = ApprovalRequest(
            session_id=sess.id, req_code=_next_req_code(db, sess.id), action_id=action.id, action_hash=action.action_hash,
            expires_at=utcnow() + timedelta(minutes=s.approval_ttl_minutes),
        )
        db.add(approval)
        if tool in ("mail.send", "mail.reply", "mail.forward"):
            m_eid = re.search(r"\bemail_id=([A-Za-z0-9_-]{1,32})", args)
            m_subj = re.search(r"\bsubject=([^;]{1,200})", args)
            m_body = re.search(r"\bbody=(.+)$", args)
            ref_msg = db.scalar(select(EmailMessage).where(EmailMessage.id == m_eid.group(1), EmailMessage.session_id == sess.id)) if m_eid else None
            db.add(
                PendingMailDispatch(
                    session_id=sess.id,
                    action_id=action.id,
                    recipient=resource[:160],
                    subject=(m_subj.group(1).strip() if m_subj else (f"Re: {ref_msg.subject}" if ref_msg and tool == "mail.reply" else ""))[:300],
                    body=(m_body.group(1).strip() if m_body else "")[:2000],
                    thread_id=ref_msg.gmail_thread_id if ref_msg and tool == "mail.reply" else None,
                )
            )

    # Audit BEFORE execution: if this raises, the transaction rolls back and nothing runs.
    audit_service.append(db, sess.id, agent_name=agent.name, task_id=task.id, task_text=task.text, action_id=action.id,
                         action_label=_action_label(tool, res_red), decision=ev.decision, reason=ev.reasons[0], risk=ev.risk_level,
                         details={"matched_policies": ev.matched_policies, "scope_match": ev.scope_match, "findings": findings})
    if ev.decision == "ALLOW":
        result = executors.execute(tool, resource)
        exec_mode = executors.apply_mailbox_effect(db, sess.id, action.id, tool, res_red, args_red) if tool.startswith("mail.") else "simulated"
        action.decision.execution_state = "Executed (Gmail API)" if exec_mode == "gmail" else "Executed (simulated)"
        action.decision.reasons = [*action.decision.reasons, result]
    db.commit()
    return action


# ---------------------------------------------------------------- approvals
def _get_approval(db: Session, sess: DemoSession, approval_id: str) -> ApprovalRequest:
    a = db.scalar(select(ApprovalRequest).where(ApprovalRequest.id == approval_id, ApprovalRequest.session_id == sess.id))
    if a is None:
        raise not_found("Approval request")
    if a.status != "pending":
        raise AppError(409, "already_decided", f"This request was already {a.status}.")
    return a


def _claim(db: Session, a: ApprovalRequest, status: str) -> None:
    """Atomically move pending -> `status`. Exactly one concurrent caller wins; the rest get 409 and execute nothing."""
    res = db.execute(update(ApprovalRequest).where(ApprovalRequest.id == a.id, ApprovalRequest.status == "pending").values(status=status))
    if res.rowcount != 1:
        db.rollback()
        raise AppError(409, "already_decided", "This request was already decided.")


def _close(db: Session, sess: DemoSession, a: ApprovalRequest, status: str, note: str, audit_decision: str, reason: str) -> ApprovalRequest:
    _claim(db, a, status)
    act = a.action
    a.status, a.decided_at, a.decided_by, a.outcome_note = status, utcnow(), "demo-user", note[:300]
    act.status = {"approved": "approved", "rejected": "rejected"}.get(status, "invalidated")
    act.decision.execution_state = {"approved": "Executed (simulated) after approval", "rejected": "Rejected by reviewer"}.get(status, "Halted: approval invalidated")
    if status != "approved":
        db.execute(delete(PendingMailDispatch).where(PendingMailDispatch.action_id == act.id))
    audit_service.append(db, sess.id, agent_name=act.agent.name, task_id=act.task_id, task_text=act.task.text, action_id=act.id,
                         action_label=_action_label(act.tool, act.resource_redacted), decision=audit_decision, reason=reason,
                         risk=act.decision.risk_level, details={"approval": a.req_code, "outcome": status})
    return a


def reject(db: Session, sess: DemoSession, approval_id: str) -> ApprovalRequest:
    a = _get_approval(db, sess, approval_id)
    _close(db, sess, a, "rejected", "Rejected by human reviewer.", "BLOCK", "Rejected by human reviewer.")
    db.commit()
    return a


def approve(db: Session, sess: DemoSession, approval_id: str) -> ApprovalRequest:
    a = _get_approval(db, sess, approval_id)
    act = a.action
    task, agent = act.task, act.agent

    def invalidate(note: str) -> ApprovalRequest:
        _close(db, sess, a, "invalidated", note, "BLOCK", f"Approval not executed: {note}")
        db.commit()
        return a

    if a.expires_at <= utcnow():
        _close(db, sess, a, "expired", "Approval request expired.", "BLOCK", "Approval request expired before a decision.")
        db.commit()
        return a
    # --- revalidation, immediately before execution ---
    db.refresh(agent)
    pre = _precheck(task, agent, sess)                 # agent still active? task still intact?
    if pre is not None:
        return invalidate(pre.reasons[0])
    if action_hash(sess.id, task.task_hmac, agent.id, act.tool, act.resource_redacted, act.args_hash) != a.action_hash or a.action_hash != act.action_hash:
        return invalidate("The action no longer matches what was submitted for approval.")
    ev = _run_engine(db, sess, _ctx(task, agent, act.tool, act.resource_redacted, act.args_redacted, act.context_excerpt, tuple(act.recipient_keys or ())), True)
    if ev.decision != "ALLOW":
        return invalidate(ev.reasons[0])
    # --- execute only now ---
    _close(db, sess, a, "approved", "Approved by human reviewer after revalidation.", "ALLOW", "Approved by human reviewer after revalidation.")
    executors.execute(act.tool, act.resource_redacted)
    if act.tool.startswith("mail."):
        exec_mode = executors.apply_mailbox_effect(db, sess.id, act.id, act.tool, act.resource_redacted, act.args_redacted)
        if exec_mode == "gmail":
            act.decision.execution_state = "Executed (Gmail API) after approval"
    db.commit()
    return a
