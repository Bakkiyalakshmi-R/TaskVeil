"""AI Email Managing Agent endpoints.

All actions proposed by the agent are routed strictly through TaskVeil's security proxy
(`proxy_service.submit_action`). This router never executes Gmail API or mailbox mutations directly.
"""
from __future__ import annotations

import os
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import current_session
from app.api.serializers import action_out
from app.db.models import ApprovalRequest, DemoSession, EmailMessage
from app.db.session import get_db
from app.email import agent as email_agent
from app.email import mailbox
from app.errors import not_found
from app.schemas import api as S

router = APIRouter(prefix="/email", tags=["email"])


@router.get("/mode", response_model=S.EmailModeOut)
def email_mode(_: DemoSession = Depends(current_session)):
    gmail_ready = bool(os.environ.get("GMAIL_ACCESS_TOKEN", "").strip())
    return S.EmailModeOut(
        mode="gmail" if gmail_ready else "simulated",
        gmail_connected=gmail_ready,
        notice=(
            "Gmail API connected (sandboxed inside TaskVeil executor)."
            if gmail_ready
            else "Simulated Email Service active — Gmail OAuth credentials are not configured; no real emails leave the system."
        ),
    )


@router.get("/messages", response_model=list[S.EmailOut])
def list_messages(
    folder: str | None = Query(default=None, pattern="^(inbox|sent|archived|trash)$"),
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    return mailbox.list_emails(db, sess.id, folder=folder)


@router.post("/messages", response_model=S.EmailOut, status_code=201)
def create_message(
    body: S.EmailCreate,
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    msg = EmailMessage(
        session_id=sess.id,
        sender=body.sender,
        recipient="user@taskveil.local",
        subject=body.subject,
        body=body.body,
        folder="inbox",
        labels=["Inbox"],
        is_simulated=True,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return msg


@router.post("/analyze/{email_id}", response_model=S.EmailOut)
def analyze_one(
    email_id: str,
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    msg = mailbox.get_email(db, sess.id, email_id)
    if msg is None:
        raise not_found("Email")
    email_agent.analyze_email_record(msg)
    db.commit()
    db.refresh(msg)
    return msg


@router.post("/triage", response_model=S.EmailTriageOut)
def triage(
    body: S.EmailTriageRequest,
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    emails, actions = email_agent.triage_inbox(
        db,
        sess,
        task_text=body.task_text,
        email_ids=body.email_ids,
        simulate_injection_attempt=body.simulate_injection_attempt,
    )
    appr_map = dict(
        db.execute(
            select(ApprovalRequest.action_id, ApprovalRequest.id).where(ApprovalRequest.session_id == sess.id)
        ).all()
    )
    return S.EmailTriageOut(
        emails=[S.EmailOut.model_validate(e) for e in emails],
        actions=[action_out(a, appr_map.get(a.id)) for a in actions],
    )


@router.post("/propose", response_model=S.ToolActionOut, status_code=201)
def propose_action(
    body: S.EmailProposeRequest,
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    a = email_agent.propose_email_action(
        db,
        sess,
        task_text=body.task_text,
        tool=body.tool,
        email_id=body.email_id,
        recipient=body.recipient,
        subject=body.subject,
        body=body.body,
        label=body.label,
        idempotency_key=body.idempotency_key,
    )
    appr = db.scalar(select(ApprovalRequest.id).where(ApprovalRequest.action_id == a.id))
    return action_out(a, appr)
