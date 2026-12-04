"""AI Email Managing Agent & Gmail OAuth 2.0 endpoints.

All actions proposed by the agent (including reading/syncing Gmail messages) are routed strictly
through TaskVeil's security proxy (`proxy_service.submit_action`). The AI agent never receives
Gmail OAuth tokens or calls Gmail API directly.
"""
from __future__ import annotations

import re
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import current_session
from app.api.serializers import action_out
from app.config import get_settings
from app.db.models import ApprovalRequest, DemoSession, EmailMessage
from app.db.session import get_db
from app.email import agent as email_agent
from app.email import gmail_connector, mailbox
from app.errors import AppError, not_found
from app.schemas import api as S

router = APIRouter(prefix="/email", tags=["email"])


def _is_gmail_connected(db: Session, session_id: str) -> tuple[bool, str | None]:
    cred = gmail_connector.get_credential(db, session_id)
    if cred is not None and cred.connected:
        return True, cred.gmail_address
    return False, None


@router.get("/mode", response_model=S.EmailModeOut)
def email_mode(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    cfg = get_settings()
    connected, addr = _is_gmail_connected(db, sess.id)
    if connected:
        notice = f"Live Gmail connected ({addr}) — all reads and actions are enforced by TaskVeil."
    elif cfg.gmail_oauth_configured:
        notice = "Demo Mode (Simulated Mailbox) — click 'Connect Gmail' to authorize your real Gmail account."
    else:
        notice = "Demo Mode (Simulated Mailbox) — set GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET to enable real Gmail OAuth."
    return S.EmailModeOut(
        mode="gmail" if connected else "simulated",
        gmail_connected=connected,
        oauth_configured=cfg.gmail_oauth_configured,
        gmail_address=addr,
        notice=notice,
    )


_LOCAL_ORIGIN = re.compile(r"^https?://(localhost|127\.0\.0\.1)(:\d{1,5})?$")


@router.get("/oauth/start", response_model=S.OAuthUrlOut)
def oauth_start(
    frontend_origin: str | None = Query(default=None),
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    safe_origin = frontend_origin.rstrip("/") if frontend_origin and _LOCAL_ORIGIN.match(frontend_origin.rstrip("/")) else None
    return S.OAuthUrlOut(auth_url=gmail_connector.build_auth_url(db, sess.id, frontend_origin=safe_origin))


@router.get("/oauth/callback")
def oauth_callback(
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    cfg = get_settings()
    origin = gmail_connector.extract_origin_from_state(state, cfg.frontend_url)
    target = f"{origin}/email"
    if error:
        return RedirectResponse(f"{target}?{urlencode({'gmail_error': error})}")
    if not code or not state:
        return RedirectResponse(f"{target}?{urlencode({'gmail_error': 'missing_code_or_state'})}")
    try:
        cred = gmail_connector.exchange_code(db, state=state, code=code)
        return RedirectResponse(f"{target}?{urlencode({'gmail': 'connected', 'address': cred.gmail_address or ''})}")
    except AppError as exc:
        return RedirectResponse(f"{target}?{urlencode({'gmail_error': exc.message})}")


@router.post("/oauth/disconnect", status_code=204)
def oauth_disconnect(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    gmail_connector.disconnect(db, sess.id)


@router.post("/sync", response_model=S.EmailSyncOut)
def sync_gmail(sess: DemoSession = Depends(current_session), db: Session = Depends(get_db)):
    connected, _ = _is_gmail_connected(db, sess.id)
    if not connected:
        raise AppError(400, "gmail_not_connected", "Connect a Gmail account first before syncing.")
    act = email_agent.request_gmail_sync(db, sess)
    appr = db.scalar(select(ApprovalRequest.id).where(ApprovalRequest.action_id == act.id))
    emails = mailbox.list_emails(db, sess.id, folder="inbox", is_simulated=False)
    return S.EmailSyncOut(
        action=action_out(act, appr),
        emails=[S.EmailOut.model_validate(e) for e in emails],
    )


@router.get("/messages", response_model=list[S.EmailOut])
def list_messages(
    folder: str | None = Query(default=None, pattern="^(inbox|sent|archived|trash)$"),
    sess: DemoSession = Depends(current_session),
    db: Session = Depends(get_db),
):
    connected, _ = _is_gmail_connected(db, sess.id)
    return mailbox.list_emails(db, sess.id, folder=folder, is_simulated=not connected)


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
    connected, _ = _is_gmail_connected(db, sess.id)
    emails, actions = email_agent.triage_inbox(
        db,
        sess,
        task_text=body.task_text,
        email_ids=body.email_ids,
        simulate_injection_attempt=body.simulate_injection_attempt,
        is_simulated=not connected,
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
