"""Controlled Google OAuth 2.0 & Gmail API connector.

Security boundary:
- Only the TaskVeil proxy execution layer (for authorized actions) and `api/routers/email.py` (for OAuth handshake)
  may call this module.
- `email/agent.py` NEVER imports this module and NEVER receives OAuth tokens.
- Tokens are encrypted at rest with a key derived from `AUDIT_HMAC_KEY`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import re
import secrets
import ssl
from datetime import timedelta
from email.message import EmailMessage as MimeEmailMessage
from email.utils import parsedate_to_datetime
from urllib.parse import urlencode

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import EmailMessage, GmailCredential
from app.errors import AppError

log = logging.getLogger("taskveil.gmail")

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
GMAIL_SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
]

_TAG_RE = re.compile(r"<[^>]+>")


def _http_client(timeout: float = 15.0) -> httpx.Client:
    ctx = ssl.create_default_context()
    ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return httpx.Client(timeout=timeout, verify=ctx)


# ------------------------------------------------------------------ token encryption at rest
def _enc_key() -> bytes:
    return hmac.new(get_settings().audit_key, b"taskveil:gmail-token-key", hashlib.sha256).digest()


def _xor_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out[: len(data)]))


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    key = _enc_key()
    nonce = secrets.token_bytes(16)
    ct = _xor_stream(key, nonce, plaintext.encode("utf-8"))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    key = _enc_key()
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise AppError(500, "token_integrity_error", "Stored Gmail credential failed integrity verification.")
    return _xor_stream(key, nonce, ct).decode("utf-8")


# ------------------------------------------------------------------ OAuth 2.0 + PKCE
def get_credential(db: Session, session_id: str) -> GmailCredential | None:
    return db.scalar(select(GmailCredential).where(GmailCredential.session_id == session_id))


def build_auth_url(db: Session, session_id: str, frontend_origin: str | None = None) -> str:
    cfg = get_settings()
    if not cfg.gmail_oauth_configured:
        raise AppError(
            400,
            "gmail_oauth_not_configured",
            "Google OAuth 2.0 is not configured on the server. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.",
        )
    nonce = secrets.token_urlsafe(24)
    origin = (frontend_origin or cfg.frontend_url).rstrip("/")
    state = f"{nonce}|{origin}" if len(f"{nonce}|{origin}") <= 128 else nonce
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

    cred = get_credential(db, session_id)
    if cred is None:
        cred = GmailCredential(session_id=session_id)
        db.add(cred)
    cred.oauth_state = state
    cred.code_verifier = verifier
    db.commit()

    params = {
        "client_id": cfg.google_client_id,
        "redirect_uri": cfg.google_redirect_uri,
        "response_type": "code",
        "scope": " ".join(GMAIL_SCOPES),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"


def exchange_code(db: Session, *, state: str, code: str) -> GmailCredential:
    cfg = get_settings()
    if not cfg.gmail_oauth_configured:
        raise AppError(400, "gmail_oauth_not_configured", "Google OAuth 2.0 is not configured on the server.")
    cred = db.scalar(select(GmailCredential).where(GmailCredential.oauth_state == state))
    if cred is None or not cred.code_verifier:
        raise AppError(400, "invalid_oauth_state", "Invalid or expired OAuth state.")

    with _http_client(15.0) as client:
        tok_resp = client.post(
            GOOGLE_TOKEN_URL,
            data={
                "client_id": cfg.google_client_id,
                "client_secret": cfg.google_client_secret,
                "code": code,
                "code_verifier": cred.code_verifier,
                "grant_type": "authorization_code",
                "redirect_uri": cfg.google_redirect_uri,
            },
        )
        if tok_resp.status_code != 200:
            log.warning("Google token exchange failed: %s", tok_resp.text[:300])
            raise AppError(502, "oauth_exchange_failed", "Failed to exchange Google OAuth authorization code.")
        tok = tok_resp.json()
        access_token = tok["access_token"]
        refresh_token = tok.get("refresh_token", "")
        expires_in = int(tok.get("expires_in", 3600))

        prof_resp = client.get(f"{GMAIL_API_BASE}/profile", headers={"Authorization": f"Bearer {access_token}"})
        if prof_resp.status_code != 200:
            raise AppError(502, "gmail_profile_failed", "Connected to Google OAuth, but failed to fetch Gmail profile.")
        gmail_address = prof_resp.json().get("emailAddress", "")

    cred.gmail_address = gmail_address
    cred.access_token_enc = encrypt_secret(access_token)
    if refresh_token:
        cred.refresh_token_enc = encrypt_secret(refresh_token)
    cred.token_expires_at = utcnow() + timedelta(seconds=max(60, expires_in - 60))
    cred.scopes = tok.get("scope", " ".join(GMAIL_SCOPES))
    cred.oauth_state = None
    cred.code_verifier = None
    cred.connected = True
    cred.connected_at = utcnow()
    db.commit()
    return cred


def extract_origin_from_state(state: str | None, default_url: str) -> str:
    if state and "|" in state:
        _, _, origin = state.partition("|")
        if re.match(r"^https?://(localhost|127\.0\.0\.1)(:\d{1,5})?$", origin):
            return origin
    return default_url


def disconnect(db: Session, session_id: str) -> None:
    cred = get_credential(db, session_id)
    if cred is not None:
        if cred.access_token_enc:
            try:
                token = decrypt_secret(cred.access_token_enc)
                with _http_client(5.0) as client:
                    client.post(GOOGLE_REVOKE_URL, params={"token": token})
            except Exception:
                pass
        db.delete(cred)
    db.execute(delete(EmailMessage).where(EmailMessage.session_id == session_id, EmailMessage.is_simulated.is_(False)))
    db.commit()


def _refresh_if_needed(db: Session, cred: GmailCredential) -> str:
    if not cred.connected or not cred.access_token_enc:
        raise AppError(401, "gmail_not_connected", "Gmail account is not connected for this session.")
    if cred.token_expires_at and cred.token_expires_at > utcnow():
        return decrypt_secret(cred.access_token_enc)

    if not cred.refresh_token_enc:
        raise AppError(401, "gmail_token_expired", "Gmail access token expired and no refresh token is available. Reconnect Gmail.")
    cfg = get_settings()
    refresh_token = decrypt_secret(cred.refresh_token_enc)
    with _http_client(15.0) as client:
        r = client.post(
            GOOGLE_TOKEN_URL,
            data={
                "client_id": cfg.google_client_id,
                "client_secret": cfg.google_client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        )
        if r.status_code != 200:
            raise AppError(401, "gmail_refresh_failed", "Failed to refresh Gmail access token. Please reconnect Gmail.")
        tok = r.json()
    cred.access_token_enc = encrypt_secret(tok["access_token"])
    cred.token_expires_at = utcnow() + timedelta(seconds=max(60, int(tok.get("expires_in", 3600)) - 60))
    db.commit()
    return tok["access_token"]


# ------------------------------------------------------------------ Gmail API operations
def _b64_decode(data: str) -> str:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad).decode("utf-8", errors="replace")


def _extract_body(payload: dict) -> str:
    mime = payload.get("mimeType", "")
    body_data = payload.get("body", {}).get("data")
    if mime == "text/plain" and body_data:
        return _b64_decode(body_data).strip()
    parts = payload.get("parts") or []
    for p in parts:
        if p.get("mimeType") == "text/plain" and p.get("body", {}).get("data"):
            return _b64_decode(p["body"]["data"]).strip()
    for p in parts:
        text = _extract_body(p)
        if text:
            return text
    if body_data:
        raw = _b64_decode(body_data)
        return html.unescape(_TAG_RE.sub(" ", raw)).strip()
    return ""


def _header(headers: list[dict], name: str) -> str:
    low = name.casefold()
    for h in headers:
        if h.get("name", "").casefold() == low:
            return h.get("value", "")
    return ""


def sync_inbox(db: Session, session_id: str, max_results: int = 12) -> list[EmailMessage]:
    """Fetch real inbox messages from Gmail API and store them in the session mailbox."""
    cred = get_credential(db, session_id)
    if cred is None or not cred.connected:
        raise AppError(401, "gmail_not_connected", "Gmail is not connected.")
    token = _refresh_if_needed(db, cred)
    headers = {"Authorization": f"Bearer {token}"}

    with _http_client(20.0) as client:
        listing = client.get(f"{GMAIL_API_BASE}/messages", headers=headers, params={"maxResults": max_results, "labelIds": "INBOX"})
        if listing.status_code != 200:
            raise AppError(502, "gmail_api_error", f"Gmail API error ({listing.status_code}) while listing messages.")
        msg_refs = listing.json().get("messages", [])

        synced: list[EmailMessage] = []
        for ref in msg_refs:
            gid = ref["id"]
            existing = db.scalar(select(EmailMessage).where(EmailMessage.session_id == session_id, EmailMessage.gmail_message_id == gid))
            if existing is not None:
                synced.append(existing)
                continue
            detail = client.get(f"{GMAIL_API_BASE}/messages/{gid}", headers=headers, params={"format": "full"})
            if detail.status_code != 200:
                continue
            data = detail.json()
            payload = data.get("payload", {})
            hdrs = payload.get("headers", [])
            sender = _header(hdrs, "From") or "unknown@gmail.com"
            recipient = _header(hdrs, "To") or (cred.gmail_address or "me")
            subject = _header(hdrs, "Subject") or "(No Subject)"
            date_str = _header(hdrs, "Date")
            try:
                received = parsedate_to_datetime(date_str) if date_str else utcnow()
            except Exception:
                received = utcnow()
            body = _extract_body(payload) or data.get("snippet", "")
            label_ids = data.get("labelIds", ["INBOX"])
            folder = "inbox" if "INBOX" in label_ids else ("trash" if "TRASH" in label_ids else "archived")

            row = EmailMessage(
                session_id=session_id,
                gmail_message_id=gid,
                gmail_thread_id=data.get("threadId"),
                sender=sender[:160],
                recipient=recipient[:160],
                subject=subject[:300],
                body=body[:8000],
                folder=folder,
                labels=label_ids,
                is_simulated=False,
                received_at=received,
            )
            db.add(row)
            synced.append(row)
        db.commit()
    return synced


def send_message(db: Session, session_id: str, *, to: str, subject: str, body: str, thread_id: str | None = None) -> str:
    cred = get_credential(db, session_id)
    if cred is None or not cred.connected:
        raise AppError(401, "gmail_not_connected", "Gmail is not connected.")
    token = _refresh_if_needed(db, cred)

    msg = MimeEmailMessage()
    msg["To"] = to
    if cred.gmail_address:
        msg["From"] = cred.gmail_address
    msg["Subject"] = subject
    msg.set_content(body)
    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    payload: dict = {"raw": raw}
    if thread_id:
        payload["threadId"] = thread_id

    with _http_client(15.0) as client:
        r = client.post(f"{GMAIL_API_BASE}/messages/send", headers={"Authorization": f"Bearer {token}"}, json=payload)
        if r.status_code not in (200, 201):
            raise AppError(502, "gmail_send_failed", f"Gmail API send failed ({r.status_code}).")
        return r.json().get("id", "")


def archive_message(db: Session, session_id: str, gmail_message_id: str) -> None:
    cred = get_credential(db, session_id)
    if cred is None or not cred.connected:
        raise AppError(401, "gmail_not_connected", "Gmail is not connected.")
    token = _refresh_if_needed(db, cred)
    with _http_client(15.0) as client:
        r = client.post(
            f"{GMAIL_API_BASE}/messages/{gmail_message_id}/modify",
            headers={"Authorization": f"Bearer {token}"},
            json={"removeLabelIds": ["INBOX"]},
        )
        if r.status_code != 200:
            raise AppError(502, "gmail_archive_failed", f"Gmail API archive failed ({r.status_code}).")


def trash_message(db: Session, session_id: str, gmail_message_id: str) -> None:
    cred = get_credential(db, session_id)
    if cred is None or not cred.connected:
        raise AppError(401, "gmail_not_connected", "Gmail is not connected.")
    token = _refresh_if_needed(db, cred)
    with _http_client(15.0) as client:
        r = client.post(
            f"{GMAIL_API_BASE}/messages/{gmail_message_id}/trash",
            headers={"Authorization": f"Bearer {token}"},
        )
        if r.status_code != 200:
            raise AppError(502, "gmail_trash_failed", f"Gmail API trash failed ({r.status_code}).")


def apply_label(db: Session, session_id: str, gmail_message_id: str, label_name: str) -> None:
    cred = get_credential(db, session_id)
    if cred is None or not cred.connected:
        raise AppError(401, "gmail_not_connected", "Gmail is not connected.")
    token = _refresh_if_needed(db, cred)
    headers = {"Authorization": f"Bearer {token}"}
    with _http_client(15.0) as client:
        lbl_resp = client.get(f"{GMAIL_API_BASE}/labels", headers=headers)
        if lbl_resp.status_code != 200:
            raise AppError(502, "gmail_label_failed", "Failed to list Gmail labels.")
        labels = lbl_resp.json().get("labels", [])
        match = next((l["id"] for l in labels if l.get("name", "").casefold() == label_name.casefold()), None)
        if match is None:
            created = client.post(
                f"{GMAIL_API_BASE}/labels",
                headers=headers,
                json={"name": label_name, "labelListVisibility": "labelShow", "messageListVisibility": "show"},
            )
            if created.status_code not in (200, 201):
                raise AppError(502, "gmail_label_failed", f"Failed to create Gmail label '{label_name}'.")
            match = created.json()["id"]
        mod = client.post(
            f"{GMAIL_API_BASE}/messages/{gmail_message_id}/modify",
            headers=headers,
            json={"addLabelIds": [match]},
        )
        if mod.status_code != 200:
            raise AppError(502, "gmail_label_failed", f"Gmail API label modify failed ({mod.status_code}).")
