from __future__ import annotations

import hashlib
import hmac
import json
import re
import unicodedata
from typing import Any

from app.config import get_settings

GENESIS = "0" * 64


def _key(purpose: bytes) -> bytes:
    # Domain separation: one master secret, distinct derived keys per purpose.
    return hmac.new(get_settings().audit_key, b"taskveil:" + purpose, hashlib.sha256).digest()


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def task_mac(session_id: str, text: str, scope: dict) -> str:
    """Binds the user's task text to its derived scope so neither can be altered after creation."""
    return hmac.new(_key(b"task"), canonical({"s": session_id, "t": text, "scope": scope}), hashlib.sha256).hexdigest()


def verify_task_mac(session_id: str, text: str, scope: dict, mac: str) -> bool:
    return hmac.compare_digest(task_mac(session_id, text, scope), mac)


def action_hash(session_id: str, task_hmac: str, agent_id: str, tool: str, resource_redacted: str, args_hash: str) -> str:
    """Identity of one exact proposed action; approvals are bound to it."""
    return sha256_hex(json.dumps([session_id, task_hmac, agent_id, tool, resource_redacted, args_hash], separators=(",", ":")))


def audit_mac(prev_hash: str, entry: dict) -> str:
    return hmac.new(_key(b"audit"), prev_hash.encode() + b"|" + canonical(entry), hashlib.sha256).hexdigest()


from urllib.parse import unquote

_INVIS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_ADDR = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,24}")
_SPLIT = re.compile(r"[,;\s<>]+")
_ARG_RCPT = re.compile(r"(?i)\b(?:to|cc|bcc|recipients?)\s*[=:]\s*([^\n]{0,500})")
MAX_RECIPIENTS = 20
INVALID = "invalid-recipient"   # sentinel fingerprint: never part of any task scope, so the action is out of scope


def recipient_key(address: str) -> str:
    """Keyed fingerprint of an email address (never stored in clear in scopes or approvals)."""
    return hmac.new(_key(b"recipient"), unicodedata.normalize("NFKC", address).strip().casefold().encode(), hashlib.sha256).hexdigest()


def _norm(text: str) -> str:
    s = text[:2000]
    for _ in range(4):
        d = unquote(s)
        if d == s:
            break
        s = d
    else:
        return s + " @@unstable"
    return _INVIS.sub("", unicodedata.normalize("NFKC", s))


def _parse(chunk: str) -> list[str]:
    """Strict address list. Anything that is not a plain address, or an '@' left over, yields the INVALID sentinel (fail closed)."""
    out: list[str] = []
    s = _norm(chunk)
    tokens = [t for t in _SPLIT.split(s) if t]
    for t in tokens:
        t = t.strip("\"'")
        if _ADDR.fullmatch(t):
            out.append(t)
        elif "@" in t or "%" in t:
            out.append(INVALID)
    return out


def recipient_keys(text: str, args: str = "") -> list[str]:
    """Fingerprints of every recipient in `text` (the tool resource) and in to/cc/bcc fields of `args`.

    Mail clients/servers parse addresses more liberally than a simple regex, so anything that is not a plain,
    single address (IP literals, quoted local parts, a second '@', encodings that never settle) becomes an
    INVALID sentinel that no task scope contains - the action then falls out of scope instead of being waved through.
    """
    found = _parse(text)
    for m in _ARG_RCPT.finditer(_norm(args)):
        found += _parse(m.group(1))
    keys = sorted({INVALID if a == INVALID else recipient_key(a) for a in found})
    return keys[: MAX_RECIPIENTS + 1]
