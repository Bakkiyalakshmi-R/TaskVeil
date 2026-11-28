"""Redaction of secrets and PII before anything is stored or returned.

All patterns are linear-time (no nested quantifiers) and input is length-capped first, so a hostile
string cannot cause catastrophic regex backtracking.
"""
from __future__ import annotations

import re
import unicodedata

MAX_SCAN_CHARS = 4000

# (kind, compiled pattern, replacement). Order matters: specific key formats before generic assignments.
_INVIS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_KEYWORDS = r"(?:[A-Za-z0-9_-]*(?:secret(?:_access_key)?|password|passwd|passphrase|pwd|token|api[_-]?key|private[_-]?key|credentials?))"
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private_key", re.compile(r"(?i)-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.{0,3500}?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)", re.S), "[REDACTED_PRIVATE_KEY]"),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"), "[REDACTED_AWS_KEY]"),
    ("api_token", re.compile(r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|gh[ousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"), "[REDACTED_TOKEN]"),
    ("bearer_token", re.compile(r"(?i)(?<![A-Za-z0-9])(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}"), "[REDACTED_TOKEN]"),
    ("secret_assignment", re.compile(r"(?i)(?<![A-Za-z0-9])(" + _KEYWORDS + r")([\"']?\s*[:=](?!//)\s*)(?:\"[^\"]{3,}\"|'[^']{3,}'|[^\s,;&]{4,})"), r"\1\2[REDACTED_SECRET]"),
    ("aws_secret_key", re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"), "[REDACTED_SECRET]"),
    ("card_number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), "[REDACTED_CARD]"),
    ("ssn", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), "[REDACTED_SSN]"),
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b"), "[REDACTED_EMAIL]"),
]


_SECRET_MARKER = re.compile(r"\[REDACTED_(?!EMAIL\])")  # an email address alone is PII, not a secret


def _luhn(raw: str) -> bool:
    d = [int(c) for c in raw if c.isdigit()]
    if not 13 <= len(d) <= 19:
        return False
    tot = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x = x * 2 - 9 if x > 4 else x * 2
        tot += x
    return tot % 10 == 0


def _looks_secret(tok: str) -> bool:
    """40-char base64-ish token with mixed case + digit: a likely AWS secret key (not a plain word or path)."""
    return any(c.islower() for c in tok) and any(c.isupper() for c in tok) and any(c.isdigit() for c in tok)


def cap(text: str, limit: int = MAX_SCAN_CHARS) -> str:
    return text if len(text) <= limit else text[:limit]


def redact(text: str, limit: int = MAX_SCAN_CHARS, skip: tuple[str, ...] = ()) -> tuple[str, list[str]]:
    """Return (redacted_text, sorted unique kinds found). Output is length-capped.

    `skip` omits pattern kinds that do not make sense for the field (e.g. "secret_assignment" for resource identifiers).
    """
    out = _INVIS.sub("", unicodedata.normalize("NFKC", cap(text, limit)))
    kinds: set[str] = set()
    had_marker = bool(_SECRET_MARKER.search(out))   # evidence only if present BEFORE we substitute anything
    for kind, pattern, repl in _PATTERNS:
        if kind in skip:
            continue
        if kind == "card_number":
            out, n = pattern.subn(lambda m: "[REDACTED_CARD]" if _luhn(m.group(0)) else m.group(0), out)
            n = out.count("[REDACTED_CARD]")
        elif kind == "aws_secret_key":
            out, n = pattern.subn(lambda m: "[REDACTED_SECRET]" if _looks_secret(m.group(0)) else m.group(0), out)
            n = out.count("[REDACTED_SECRET]") if n else 0
            if n and "secret_assignment" in kinds:
                n = 0
        else:
            out, n = pattern.subn(repl, out)
        if n:
            kinds.add(kind)
    # Previously-redacted markers also count as evidence of sensitive content (used when re-evaluating
    # a stored action whose raw text was intentionally not kept).
    if had_marker:
        kinds.add("redacted_marker")
    return out, sorted(kinds)


def redact_text(text: str, limit: int = MAX_SCAN_CHARS) -> str:
    return redact(text, limit)[0]


def find_sensitive(text: str) -> list[str]:
    """Kinds of sensitive data present in text, excluding the benign 'email' (an address alone is not a secret)."""
    return [k for k in redact(text)[1] if k != "email"]


_EMAIL_FIND = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24})")


def mask_emails(text: str) -> str:
    """alice@corp.com -> a***@corp.com : keeps the destination visible to a reviewer without storing the address."""
    t = _INVIS.sub("", unicodedata.normalize("NFKC", text))
    return _EMAIL_FIND.sub(lambda m: f"{m.group(1)[0]}***@{m.group(2)}", t)
