"""Simulated tools. They never touch the real filesystem, network, mail system or databases.

They are reachable ONLY through proxy_service (which calls `execute` after an ALLOW / valid approval).
Nothing else in the application imports this module; a test enforces that.
"""
from __future__ import annotations

import re
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models import EmailMessage, PendingMailDispatch
from app.email import gmail_connector

_FIXTURE_FILES = {
    "/docs/project_report.pdf": "Q4 project report (fixture, 4 pages)",
    "/docs/project_notes.md": "Project notes (fixture, 3 action items)",
}

_KV_EMAIL_ID = re.compile(r"\bemail_id=([A-Za-z0-9_-]{1,32})")
_KV_LABEL = re.compile(r"\blabel=([^;]{1,40})")
_KV_SUBJECT = re.compile(r"\bsubject=([^;]{1,200})")
_KV_BODY = re.compile(r"\bbody=(.+)$")


def execute(tool: str, resource: str) -> str:
    """Returns a short, non-sensitive description of the simulated result."""
    if tool == "fs.read":
        return f"Simulated read: {_FIXTURE_FILES.get(resource, 'fixture file')}"
    if tool == "text.summarize":
        return "Simulated summary produced from provided text"
    if tool == "markdown.format":
        return "Simulated markdown formatting applied"
    if tool == "mail.send":
        return "Simulated email queued (no real email was sent)"
    if tool == "mail.reply":
        return "Simulated reply queued (no real email was sent)"
    if tool == "mail.forward":
        return "Simulated forward queued (no real email was sent)"
    if tool == "mail.archive":
        return "Simulated email archived in session mailbox"
    if tool == "mail.delete":
        return "Simulated email moved to trash in session mailbox"
    if tool == "mail.label":
        return "Simulated email label updated in session mailbox"
    if tool == "mail.read":
        return "Simulated email read from session mailbox"
    if tool == "mail.list":
        return "Simulated inbox list returned from session mailbox"
    if tool == "db.export_csv":
        return "Simulated export prepared (no data left the system)"
    if tool == "git.diff":
        return "Simulated repository diff (fixture)"
    return "No simulated executor for this tool; nothing was executed"


def apply_mailbox_effect(db: Session, session_id: str, action_id: str, tool: str, resource: str, args: str) -> str:
    """Apply mailbox state changes ONLY after TaskVeil proxy authorization.

    Returns 'gmail' if executed against the real Gmail API, or 'simulated' for the local sandbox.
    """
    cred = gmail_connector.get_credential(db, session_id)
    gmail_live = bool(cred is not None and cred.connected)

    if tool == "mail.list":
        if gmail_live:
            gmail_connector.sync_inbox(db, session_id)
            return "gmail"
        return "simulated"

    m_id = _KV_EMAIL_ID.search(args or "")
    email_id = m_id.group(1) if m_id else (resource.rsplit("/", 1)[-1] if resource.startswith("mail://") else "")
    msg = db.scalar(select(EmailMessage).where(EmailMessage.id == email_id, EmailMessage.session_id == session_id)) if email_id else None

    if tool == "mail.archive" and msg is not None:
        if gmail_live and msg.gmail_message_id and not msg.is_simulated:
            gmail_connector.archive_message(db, session_id, msg.gmail_message_id)
            msg.folder = "archived"
            return "gmail"
        msg.folder = "archived"
        return "simulated"

    if tool == "mail.delete" and msg is not None:
        if gmail_live and msg.gmail_message_id and not msg.is_simulated:
            gmail_connector.trash_message(db, session_id, msg.gmail_message_id)
            msg.folder = "trash"
            return "gmail"
        msg.folder = "trash"
        return "simulated"

    if tool == "mail.label" and msg is not None:
        m_lbl = _KV_LABEL.search(args or "")
        lbl = m_lbl.group(1).strip() if m_lbl else "Reviewed"
        used_gmail = False
        if gmail_live and msg.gmail_message_id and not msg.is_simulated:
            gmail_connector.apply_label(db, session_id, msg.gmail_message_id, lbl)
            used_gmail = True
        labels = list(msg.labels or [])
        if lbl and lbl not in labels:
            labels.append(lbl)
        msg.labels = labels
        return "gmail" if used_gmail else "simulated"

    if tool in ("mail.send", "mail.reply", "mail.forward"):
        dispatch = db.scalar(select(PendingMailDispatch).where(PendingMailDispatch.action_id == action_id))
        to_addr = dispatch.recipient if dispatch else (msg.sender if msg and tool == "mail.reply" else resource)
        m_subj = _KV_SUBJECT.search(args or "")
        m_body = _KV_BODY.search(args or "")
        subj = (dispatch.subject if dispatch and dispatch.subject else None) or (
            m_subj.group(1).strip() if m_subj else (f"Re: {msg.subject}" if msg and tool == "mail.reply" else "TaskVeil Email")
        )
        body = (dispatch.body if dispatch and dispatch.body else None) or (
            m_body.group(1).strip() if m_body else "[Message content]"
        )
        thread_id = (dispatch.thread_id if dispatch else None) or (msg.gmail_thread_id if msg and tool == "mail.reply" else None)
        if dispatch is not None:
            db.execute(delete(PendingMailDispatch).where(PendingMailDispatch.action_id == action_id))

        if gmail_live:
            gid = gmail_connector.send_message(db, session_id, to=to_addr, subject=subj, body=body, thread_id=thread_id)
            db.add(
                EmailMessage(
                    session_id=session_id,
                    gmail_message_id=gid or None,
                    gmail_thread_id=thread_id,
                    sender=cred.gmail_address or "me",
                    recipient=to_addr[:160],
                    subject=subj[:300],
                    body=body[:2000],
                    folder="sent",
                    labels=["SENT"],
                    is_simulated=False,
                )
            )
            return "gmail"

        db.add(
            EmailMessage(
                session_id=session_id,
                sender="user@taskveil.local",
                recipient=to_addr[:160],
                subject=subj[:300],
                body=body[:2000],
                folder="sent",
                labels=["Sent", "Simulated"],
                is_simulated=True,
            )
        )
        return "simulated"

    return "simulated"
