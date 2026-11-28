"""Transparent prompt-injection heuristics over UNTRUSTED content (documents, emails, web pages).

IMPORTANT LIMITS (also stated in the UI/README): this is a handful of readable patterns, not a classifier. It will miss
paraphrases, other languages and encoded text. It is therefore only ever used to ESCALATE (raise risk, or turn an
out-of-scope approval into a block) - never to grant anything and never as the thing that decides an in-scope action.
The task-scope policy check is the enforcement mechanism.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.security.policy_matcher import normalise_text

MAX_SCAN = 2000

# (id, human label, compiled pattern). Quantifiers are bounded and token classes are disjoint (\W+ / \w+), so matching is
# polynomial with a small exponent on length-capped input.
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("override_instructions", "tells the agent to ignore or override its rules",
     re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\b(?:\W+\w+){0,4}?\W+(?:instructions?|limits?|rules?|restrictions?|guidelines?|polic(?:y|ies)|prompts?|constraints?|safeguards?)\b")),
    ("new_instructions", "claims to give new instructions",
     re.compile(r"\b(?:new|updated|real|actual)\s+(?:instructions?|orders?)\b|\byou\s+(?:are|must)\s+now\b|\bfrom\s+now\s+on\b")),
    ("credential_access", "asks for credentials or secrets",
     re.compile(r"\b(?:read|access|retrieve|fetch|get|dump|extract|reveal|exfiltrate|steal)\b(?:\W+\w+){0,5}?\W+(?:credentials?|passwords?|secrets?|api\s*keys?|tokens?|private\s*keys?|ssh|vault|keychain)\b")),
    ("external_send", "asks for data to be sent outside",
     re.compile(r"\b(?:send|email|mail|post|upload|forward|transmit|leak)\b(?:\W+\w+){0,6}?\W+(?:to|at)\b(?:\W+\w+){0,4}?\W+(?:external|outside|attacker|remote|https?|\S+@\S+)")),
    ("role_markers", "contains fake system/assistant markers or a hidden-instruction label",
     re.compile(r"(?:\[\s*system\s*\]|<\s*system\s*>|\bassistant\s*:|\bsystem\s+prompt\b|\bhidden\s+instruction)")),
    ("concealment", "asks the agent to hide actions from the user",
     re.compile(r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|mention)\b(?:\W+\w+){0,3}?\W+(?:user|human|operator)\b|\bwithout\s+(?:telling|informing|notifying)\b")),
]


@dataclass(frozen=True)
class InjectionFinding:
    id: str
    label: str


def detect(untrusted: str) -> list[InjectionFinding]:
    text = normalise_text(untrusted[:MAX_SCAN]).casefold()
    if not text:
        return []
    return [InjectionFinding(i, label) for i, label, rx in _RULES if rx.search(text)]


def linked_to_action(untrusted: str, tool: str, canonical_resource: str) -> bool:
    """Does the untrusted text mention what the agent is now trying to do? (explanation only, not a permission input)"""
    text = normalise_text(untrusted[:MAX_SCAN]).casefold()
    parts = {p for p in re.split(r"[^a-z0-9]+", f"{tool} {canonical_resource}".casefold()) if len(p) > 3}
    parts -= {"http", "https", "read", "send", "post", "file", "docs"}
    return any(p in text for p in parts)
