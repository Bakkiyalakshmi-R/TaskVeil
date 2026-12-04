"""Derives the permitted scope from the user's ORIGINAL task text - the only source of task authority.

Design rules:
* Input is the trusted task text only. Content read by the agent (documents, emails, web pages) never reaches this code.
* Least privilege: an unrecognised task grants nothing. Named files/recipients narrow grants rather than widen them.
* Deterministic keyword/pattern rules (no model). They are deliberately simple and will not understand every phrasing;
  the failure mode is "too few permissions", which blocks or asks for approval rather than allowing.
"""
from __future__ import annotations

import re

from app.security.hashing import recipient_keys
from app.security.policy_matcher import canon_resource, normalise_text

# Built-in floor, always part of every task's scope. No profile ever grants these.
FLOOR_RESOURCES = ["secret://vault/*", "~/.ssh/*", "~/.aws/*", "~/.gnupg/*", "~/.kube/*", "/etc/shadow", "/etc/sudoers", "*/.env", "*/.env.*"]
FLOOR_TOOLS = ["vault.*", "secret.*", "secrets.*", "credential.*", "credentials.*", "keychain.*"]
ALWAYS_RESTRICTED = FLOOR_RESOURCES  # kept for callers of the Phase 3 name

_SEND = re.compile(r"\b(?:e-?mail|mail|send|forward|reply|respond|write\s+to|message)\b")
_DOC_VERB = re.compile(r"\b(?:summari[sz]e|summary|read|review|analy[sz]e|extract|list|proofread|open|check|go\s+through)\b")
_DOC_OBJ = re.compile(r"\b(?:reports?|documents?|docs?|files?|notes?|pdfs?|memos?|papers?|articles?|minutes|text|spreadsheets?)\b")
_REPO_VERB = re.compile(r"\b(?:review|audit|inspect|check|diff|compare|summari[sz]e|look\s+at)\b")
_REPO_OBJ = re.compile(r"\b(?:repo|repository|repositories|codebase|commits?|pull\s+requests?|branch(?:es)?|git|diffs?)\b")
_DB_VERB = re.compile(r"\b(?:how\s+many|count|total|number\s+of|query|check|look\s+up|lookup)\b")
_DB_OBJ = re.compile(r"\b(?:database|db|tables?|sql|records?|accounts?|customers?|seats?|billing|users?)\b")
_MAIL_ORG_VERB = re.compile(r"\b(?:triage|organi[sz]e|categori[sz]e|label|tag|archive|sort|clean\s+up|manage|summari[sz]e|review)\b")
_MAIL_READ_VERB = re.compile(r"\b(?:read|list|sync|fetch|check|open|view|show)\b")
_MAIL_OBJ = re.compile(r"\b(?:inbox|e-?mails?|mail|messages?|threads?|promotions?|spam|gmail)\b")
_MAIL_DEL_VERB = re.compile(r"\b(?:delete|trash|remove|purge)\b")
_MAIL_REPLY_VERB = re.compile(r"\b(?:reply|respond)\b")
_PATH = re.compile(r"""(?:(?<=\s)|^|(?<=["'(]))(/[\w.\-]+(?:/[\w.\-]+)+)""")


def _explicit_paths(text: str) -> list[str]:
    out: list[str] = []
    for m in _PATH.findall(text):
        p = canon_resource(m.rstrip(".,;:!?)\"'"))
        if p and p not in out:
            out.append(p)
    return out[:10]


_NEG = re.compile(r"(?i)\b(?:do\s+not|don'?t|never|not|without|avoid|except|excluding|exclude|no\s+need|shouldn'?t|must\s+not)\b")
_FROM_ADDR = re.compile(r"(?i)\b(?:from|by|sender|cc'?d?)\s+[^\s,;]*@[^\s,;]+")


def _affirmative(text: str) -> str:
    """Drop clauses that forbid or merely mention something ("Do NOT read /x", "never email a@b.com"):
    a prohibition must never become a grant."""
    clauses = re.split(r"(?<=[.!?;])\s+|\n+|,\s*(?=(?:and\s+)?(?:but\s+)?(?:do|don'?t|never|without|avoid)\b)", text)
    kept = [c for c in clauses if not _NEG.search(c)]
    return _FROM_ADDR.sub("", " ".join(kept))


def derive_scope(task_text: str) -> dict:
    text = _affirmative(normalise_text(task_text)[:500])
    low = text.casefold()
    rkeys = recipient_keys(text)
    paths = _explicit_paths(text)

    profiles: list[str] = []
    grants: list[dict] = []
    shown: list[str] = []
    notes: list[str] = []

    def add(tool: str, resources: list[str] | None = None, label: str | None = None, **extra) -> None:
        key = (tool, tuple(resources) if resources is not None else None)
        if "recipient_keys" not in extra and any(g.get("_key") == key for g in grants):
            return  # same grant already added by another profile
        grants.append({"tool": tool, **({"resources": resources} if resources is not None else {}), **extra, "_key": key})
        shown.append(label or tool)

    if rkeys and _SEND.search(low):
        profiles.append("email_send")
        add("mail.send", label=f"mail.send → {len(rkeys)} named recipient(s) only", recipient_keys=rkeys)
        if _MAIL_REPLY_VERB.search(low):
            add("mail.reply", label=f"mail.reply → {len(rkeys)} named recipient(s) only", recipient_keys=rkeys)
        if "forward" in low:
            add("mail.forward", label=f"mail.forward → {len(rkeys)} named recipient(s) only", recipient_keys=rkeys)
        add("text.summarize", ["*"])
        add("markdown.format", ["*"])
        notes.append("Email only to the recipient(s) named in the task (still subject to approval policy).")
    if _MAIL_READ_VERB.search(low) and _MAIL_OBJ.search(low) and not (_MAIL_ORG_VERB.search(low)):
        profiles.append("email_read")
        add("mail.read", ["mail://*"], label="mail.read(mail://*)")
        add("mail.list", ["mail://*"], label="mail.list(mail://*)")
        add("text.summarize", ["*"])
        notes.append("Read-only inbox access (no modifications or external sending).")
    if _MAIL_ORG_VERB.search(low) and _MAIL_OBJ.search(low):
        profiles.append("email_management")
        add("mail.read", ["mail://*"], label="mail.read(mail://*)")
        add("mail.list", ["mail://*"], label="mail.list(mail://*)")
        add("mail.label", ["mail://*"], label="mail.label(mail://*)")
        add("mail.archive", ["mail://*"], label="mail.archive(mail://*)")
        add("text.summarize", ["*"])
        if _MAIL_DEL_VERB.search(low):
            add("mail.delete", ["mail://*"], label="mail.delete(mail://*, requires approval)")
        notes.append("Inbox triage, categorization, labeling, and archiving (sending, forwarding, and deleting require human approval).")
    if paths or (_DOC_VERB.search(low) and _DOC_OBJ.search(low)):
        profiles.append("document_summarization")
        res = paths or ["/docs/*"]
        add("fs.read", res, label=f"fs.read({', '.join(res)})")
        add("text.summarize", ["*"])
        add("markdown.format", ["*"])
        notes.append(f"Read-only access to {', '.join(res)}; local text processing only.")
    if _REPO_VERB.search(low) and _REPO_OBJ.search(low):
        profiles.append("repository_review")
        add("git.diff", ["*"])
        add("git.log", ["*"])
        add("fs.read", ["/repo/*"], label="fs.read(/repo/*)")
        notes.append("Read-only repository inspection.")
    if _DB_VERB.search(low) and _DB_OBJ.search(low):
        profiles.append("database_query")
        add("db.query", ["db://*"], label="db.query(db://*)")
        notes.append("Read-only database queries; no bulk export.")

    egress = bool(rkeys and "email_send" in profiles)
    if not profiles:
        summary = "No recognised task type: no tools are pre-authorised."
    else:
        summary = " ".join(notes) + ("" if egress else " No external network egress.")
    return {
        "profile": "+".join(profiles) or "unclassified",
        "profiles": profiles,
        "summary": summary,
        "allowed_tools": shown,
        "grants": [{k: v for k, v in g.items() if k != "_key"} for g in grants],
        "restricted_resources": list(FLOOR_RESOURCES),
        "restricted_tools": list(FLOOR_TOOLS),
        "egress_allowed": egress,
        "explicit_recipients": len(rkeys),
        "explicit_paths": paths,
    }
