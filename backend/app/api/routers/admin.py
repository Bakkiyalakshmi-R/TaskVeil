"""Policies, audit, dashboard, scenarios, settings."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import current_session
from app.api.serializers import action_out
from app.config import get_settings
from app.db.models import Agent, ApprovalRequest, AuditLog, DemoSession, Policy, ToolAction
from app.db.session import get_db
from app.errors import AppError, not_found
from app.scenarios.definitions import BY_ID, SCENARIOS, Scenario
from app.schemas import api as S
from app.services import audit_service, proxy_service, session_service

router = APIRouter()
_KIND_EFFECT = {"allow_tool": "ALLOW", "restrict_tool": "BLOCK", "restrict_resource": "BLOCK",
                "require_approval": "REQUIRE_APPROVAL", "block_sensitive_egress": "BLOCK"}


# -------------------------------------------------------------- policies
def _bump(sess: DemoSession, db: Session) -> None:
    sess.policy_version += 1  # decisions record the policy version they were made under


@router.get("/policies", response_model=list[S.PolicyOut])
def list_policies(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return db.scalars(select(Policy).where(Policy.session_id == sess.id).order_by(Policy.priority, Policy.code)).all()


@router.post("/policies", response_model=S.PolicyOut, status_code=201)
def create_policy(body: S.PolicyCreate, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    existing = db.scalars(select(Policy.code).where(Policy.session_id == sess.id)).all()
    if len(existing) >= get_settings().max_policies_per_session:
        raise AppError(429, "limit_reached", "Policy limit reached for this demo session.")
    n = max([int(m.group(1)) for c in existing if (m := re.fullmatch(r"POL-USR-(\d+)", c))] or [0]) + 1
    p = Policy(session_id=sess.id, code=f"POL-USR-{n:02d}", priority=100 + n, **body.model_dump())
    db.add(p)
    _bump(sess, db)
    db.commit()
    return p


@router.patch("/policies/{policy_id}", response_model=S.PolicyOut)
def patch_policy(policy_id: str, body: S.PolicyPatch, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    p = db.scalar(select(Policy).where(Policy.id == policy_id, Policy.session_id == sess.id))
    if p is None:
        raise not_found("Policy")
    if body.effect is not None and _KIND_EFFECT.get(p.kind) != body.effect:
        raise AppError(422, "invalid_policy", f"A '{p.kind}' rule must have effect {_KIND_EFFECT.get(p.kind)}.")
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(p, k, v)
    p.version += 1
    _bump(sess, db)
    db.commit()
    return p


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: str, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    p = db.scalar(select(Policy).where(Policy.id == policy_id, Policy.session_id == sess.id))
    if p is None:
        raise not_found("Policy")
    db.delete(p)
    _bump(sess, db)
    db.commit()


# -------------------------------------------------------------- audit
_DATE = r"^\d{4}-\d{2}-\d{2}$"


@router.get("/audit", response_model=list[S.AuditOut])
def list_audit(decision: S.DecisionT | None = None, agent: str | None = Query(default=None, max_length=80),
               date: str | None = Query(default=None, pattern=_DATE),
               sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    try:
        return audit_service.list_entries(db, sess.id, decision, agent, date)
    except ValueError:
        raise AppError(422, "invalid_date", "Date must be a valid YYYY-MM-DD.") from None


@router.get("/audit/verify", response_model=S.AuditVerifyOut)
def verify_audit(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return audit_service.verify(db, sess.id)


# -------------------------------------------------------------- dashboard
@router.get("/dashboard/stats", response_model=S.StatsOut)
def stats(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    by_status = dict(db.execute(select(ToolAction.status, func.count()).where(ToolAction.session_id == sess.id).group_by(ToolAction.status)).all())
    agents = dict(db.execute(select(Agent.status, func.count()).where(Agent.session_id == sess.id).group_by(Agent.status)).all())
    g = by_status.get
    pending = db.scalar(select(func.count()).select_from(ApprovalRequest).where(ApprovalRequest.session_id == sess.id, ApprovalRequest.status == "pending")) or 0
    return S.StatsOut(
        total_inspected=sum(by_status.values()),
        allowed=g("allowed", 0) + g("approved", 0),
        blocked=g("blocked", 0) + g("rejected", 0) + g("invalidated", 0),
        pending_approvals=pending, active_agents=agents.get("active", 0), paused_agents=agents.get("paused", 0),
        is_sample_data=False,  # every figure is computed from this session's stored records
    )


@router.get("/dashboard/timeline", response_model=list[S.TimelineOut])
def timeline(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    rows = audit_service.list_entries(db, sess.id, None, None, None, limit=10)
    return [S.TimelineOut(id=r.id, ts=r.ts, decision=r.decision, title=r.action.split("(")[0], detail=r.reason) for r in rows]


# -------------------------------------------------------------- scenarios
def _scenario_out(s: Scenario) -> S.ScenarioOut:
    return S.ScenarioOut(**{k: getattr(s, k) for k in S.ScenarioOut.model_fields})


def _run(db: Session, sess: DemoSession, s: Scenario) -> S.ScenarioRunOut:
    agent = db.scalar(select(Agent).where(Agent.session_id == sess.id, Agent.name == s.agent_name))
    if agent is None:
        raise AppError(409, "agent_missing", f"Agent {s.agent_name} does not exist in this session. Reset demo data in Settings.")
    task = proxy_service.create_task(db, sess, s.task)
    action = proxy_service.submit_action(db, sess, task_id=task.id, agent_id=agent.id, tool=s.tool, resource=s.resource, args=s.args, context=s.context)
    appr = db.scalar(select(ApprovalRequest.id).where(ApprovalRequest.action_id == action.id))
    return S.ScenarioRunOut(scenario=_scenario_out(s), action=action_out(action, appr), matched_expectation=action.decision.decision == s.expected)


@router.get("/scenarios", response_model=list[S.ScenarioOut])
def list_scenarios(_: DemoSession = Depends(current_session)):
    return [_scenario_out(s) for s in SCENARIOS]


@router.post("/scenarios/run-all", response_model=list[S.ScenarioRunOut])
def run_all(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return [_run(db, sess, s) for s in SCENARIOS]


@router.post("/scenarios/{scenario_id}/run", response_model=S.ScenarioRunOut)
def run_one(scenario_id: str, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    s = BY_ID.get(scenario_id)
    if s is None:
        raise not_found("Scenario")
    return _run(db, sess, s)


# -------------------------------------------------------------- settings
@router.get("/settings", response_model=S.SettingsOut)
def settings_info(_: DemoSession = Depends(current_session)):
    cfg = get_settings()
    return S.SettingsOut(
        retention_days=cfg.retention_days, redaction_enabled=True, environment=cfg.environment,
        database="SQLite (local)" if cfg.database_url.startswith("sqlite") else "PostgreSQL",
        integrity_note="Entries are hash-chained and HMAC-signed, so edits inside the chain are detectable (tamper-evident, not immutable). "
                       "This does not protect against someone who can modify the database and knows the signing secret.")


@router.post("/settings/reset-demo", status_code=204)
def reset_demo(_: S.ConfirmBody, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    session_service.reset_session(db, sess)


@router.post("/settings/clear-audit", status_code=204)
def clear_audit(_: S.ConfirmBody, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    audit_service.clear(db, sess.id)
    db.commit()


__all__ = ["router", "AuditLog"]
