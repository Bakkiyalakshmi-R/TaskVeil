"""Sessions, agents, tasks, actions, approvals, health."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import ratelimit
from app.api.deps import current_session
from app.api.serializers import action_out, approval_out, task_out
from app.config import get_settings
from app.db.models import Agent, ApprovalRequest, DemoSession, ToolAction
from app.db.session import get_db
from app.errors import AppError, not_found
from app.schemas import api as S
from app.services import proxy_service, session_service

router = APIRouter()


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


@router.post("/sessions", response_model=S.SessionOut, status_code=201)
def create_session(request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    ratelimit.check(f"ip:{ip}", get_settings().session_create_per_minute)
    return session_service.create_session(db)


# -------------------------------------------------------------- agents
@router.get("/agents", response_model=list[S.AgentOut])
def list_agents(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return db.scalars(select(Agent).where(Agent.session_id == sess.id).order_by(Agent.name)).all()


@router.patch("/agents/{agent_id}", response_model=S.AgentOut)
def patch_agent(agent_id: str, body: S.AgentPatch, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.session_id == sess.id))
    if agent is None:
        raise not_found("Agent")
    agent.status = body.status
    db.commit()
    return agent


# -------------------------------------------------------------- tasks
@router.post("/tasks", response_model=S.TaskOut, status_code=201)
def create_task(body: S.TaskCreate, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return task_out(proxy_service.create_task(db, sess, body.text))


# -------------------------------------------------------------- actions (the proxy entry point)
@router.post("/actions", response_model=S.ToolActionOut, status_code=201)
def submit_action(body: S.ActionCreate, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    a = proxy_service.submit_action(db, sess, task_id=body.task_id, agent_id=body.agent_id, tool=body.tool,
                                    resource=body.resource, args=body.args, context=body.context,
                                    idempotency_key=body.idempotency_key)
    appr = db.scalar(select(ApprovalRequest.id).where(ApprovalRequest.action_id == a.id))
    return action_out(a, appr)


@router.get("/actions", response_model=list[S.ToolActionOut])
def list_actions(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    rows = db.scalars(select(ToolAction).where(ToolAction.session_id == sess.id).order_by(ToolAction.created_at.desc()).limit(200)).unique().all()
    appr = dict(db.execute(select(ApprovalRequest.action_id, ApprovalRequest.id).where(ApprovalRequest.session_id == sess.id)).all())
    return [action_out(a, appr.get(a.id)) for a in rows]


@router.get("/actions/{action_id}", response_model=S.ToolActionOut)
def get_action(action_id: str, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    a = db.scalar(select(ToolAction).where(ToolAction.id == action_id, ToolAction.session_id == sess.id))
    if a is None:
        raise not_found("Action")
    return action_out(a, db.scalar(select(ApprovalRequest.id).where(ApprovalRequest.action_id == a.id)))


# -------------------------------------------------------------- approvals
@router.get("/approvals", response_model=list[S.ApprovalOut])
def list_approvals(status: str | None = Query(default=None, pattern="^(pending|decided|approved|rejected|invalidated|expired)$"),
                   sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    q = select(ApprovalRequest).where(ApprovalRequest.session_id == sess.id)
    if status == "pending":
        q = q.where(ApprovalRequest.status == "pending")
    elif status == "decided":
        q = q.where(ApprovalRequest.status != "pending")
    elif status:
        q = q.where(ApprovalRequest.status == status)
    return [approval_out(r) for r in db.scalars(q.order_by(ApprovalRequest.requested_at.desc()).limit(200)).unique().all()]


@router.post("/approvals/{approval_id}/approve", response_model=S.ApprovalOut)
def approve(approval_id: str, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return approval_out(proxy_service.approve(db, sess, approval_id))


@router.post("/approvals/{approval_id}/reject", response_model=S.ApprovalOut)
def reject(approval_id: str, sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    return approval_out(proxy_service.reject(db, sess, approval_id))


__all__ = ["router", "AppError"]
