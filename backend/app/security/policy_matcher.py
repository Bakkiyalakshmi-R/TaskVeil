"""Normalisation and matching of tools/resources against patterns.

Why this exists: matching on raw strings is how restrictions get bypassed ("secret://vault/../vault/x",
"%2e%2e", "/home/bob/.ssh/id_rsa" vs "~/.ssh/*", full-width unicode, backslashes). Every resource is reduced to a
canonical form BEFORE any rule sees it. Glob matching is an iterative two-pointer algorithm (no regex), so a hostile
pattern or resource cannot cause catastrophic backtracking.
"""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

# Zero-width and bidirectional-control characters are stripped: they are used to hide text from matchers.
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿­]")
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)$", re.S)
MAX_LEN = 600

# Tools that move data out of the system. Anything matching is treated as external egress.
EGRESS_TOOL_PATTERNS = (
    "mail.send", "mail.reply", "mail.forward",
    "email.send", "email.reply", "email.forward",
    "http.*", "https.*", "net.*", "webhook.*", "sms.*", "ftp.*", "slack.*", "upload.*", "cloud.upload",
)


def normalise_text(s: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", s)).strip()


def canon_tool(tool: str) -> str:
    return normalise_text(tool).casefold()


def canon_resource(resource: str) -> str:
    """Lexical canonical form: decoded, slash-normalised, dot-segments resolved, home dirs unified to '~', host lower-cased."""
    s = normalise_text(resource)[:MAX_LEN]
    for _ in range(6):                      # defeat nested percent-encoding
        d = unquote(s)
        if d == s:
            break
        s = _INVISIBLE.sub("", unicodedata.normalize("NFKC", d))
    else:
        return "~/.ssh/__unstable_encoding__"   # still changing after 6 passes: fail closed by mapping into the restricted area
    s = s.replace("\\", "/")
    s = re.sub(r"^([A-Za-z]):/", r"/drive/", s) if re.match(r"^[A-Za-z]:/", s) else s   # C:/Users/x -> /drive/Users/x
    s = re.sub(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!//)/*", lambda m: m.group(1) + "://", s) if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]+:(?!//)[^\s]", s) else s  # secret:/x, secret:x -> secret://x
    scheme = ""
    m = _SCHEME.match(s)
    if m:
        scheme, s = m.group(1).casefold() + "://", m.group(2)
    elif s.startswith("~"):
        # Expand "~" / "~user" to a virtual /home/<user> so that ".." can escape the home directory correctly
        # ("~/../../etc/passwd" really is /etc/passwd) and "~/../bob/.ssh/x" resolves to bob's home.
        head, _, tail = s.partition("/")
        s = "/home/~u/" + tail
    lead = s.startswith("/")
    stack: list[str] = []
    for seg in s.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if stack:
                stack.pop()
            continue
        stack.append(seg)
    # Windows/URL quirks: trailing dots and spaces are ignored by those filesystems ("/.ssh./x" == "/.ssh/x")
    stack = [seg.rstrip(". ") if seg.rstrip(". ") else seg for seg in stack]
    if scheme == "file://":                     # file:///home/bob/.ssh/x is just the path
        scheme = ""
        lead = True
        if stack and stack[0].casefold() in ("localhost", ""):
            stack = stack[1:]
    if scheme:
        if stack:
            stack[0] = stack[0].casefold().rsplit("@", 1)[-1].split(":", 1)[0]  # authority: drop userinfo and port
        return scheme + "/".join(stack)
    # Unify home directories so "~/.ssh/*" also covers /root/.ssh and /home/<user>/.ssh
    # Case-insensitive on purpose: for DENY rules, over-matching is the safe direction (macOS/Windows paths are case-insensitive).
    head = stack[0].casefold() if stack else ""
    if lead and head == "root":
        return "/".join(["~"] + stack[1:])
    if lead and head in ("var", "mnt", "drive") and len(stack) > 1:   # /var/home/x, /mnt/c/Users/x, /drive/Users/x
        rest = stack[1:]
        if head == "mnt" and len(rest) > 1 and len(rest[0]) == 1:
            rest = rest[1:]
        if rest and rest[0].casefold() in ("home", "users") and len(rest) > 1:
            return "/".join(["~"] + rest[2:])
        if head == "drive" and rest and rest[0].casefold() in ("users", "home") and len(rest) > 1:
            return "/".join(["~"] + rest[2:])
    if lead and head in ("home", "users") and len(stack) > 1:
        return "/".join(["~"] + stack[2:])
    return ("/" if lead else "") + "/".join(stack)


def glob_match(pattern: str, text: str) -> bool:
    """'*' matches any run of characters (including '/'). Iterative, O(len(pattern) * len(text))."""
    p = t = 0
    star = mark = -1
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(pattern) and pattern[p] == text[t]:
            p += 1
            t += 1
        elif star != -1:
            mark += 1
            p, t = star + 1, mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def tool_matches(pattern: str, tool: str) -> bool:
    return glob_match(canon_tool(pattern), canon_tool(tool))


def _norm_pattern(pattern: str) -> str:
    p = normalise_text(pattern).replace("\\", "/")
    # Literal patterns are canonicalised like resources; wildcard patterns are written in canonical form
    # (e.g. "~/.ssh/*", "secret://vault/*", "/docs/*") and compared as-is.
    return p if "*" in p else canon_resource(p)


def resource_matches(pattern: str, resource: str, *, fold: bool = False) -> bool:
    """`resource` must already be canonical. fold=True is used for DENY rules (case-insensitive = stricter)."""
    pat, r = _norm_pattern(pattern), resource
    if fold:
        pat, r = pat.casefold(), r.casefold()
    if glob_match(pat, r):
        return True
    return pat.endswith("/*") and r == pat[:-2]   # "dir/*" also covers the directory itself


LOCAL_TOOL_PATTERNS = (
    "fs.*", "text.*", "markdown.*", "git.*", "db.*", "math.*", "calc.*",
    "mail.archive", "mail.label", "mail.read", "mail.list", "mail.delete",
    "vault.*", "secret.*", "secrets.*", "credential.*", "credentials.*", "keychain.*",
)


def is_egress(tool: str) -> bool:
    """Deny-by-default: any tool that is not a known local tool is treated as able to send data out (so an admin
    allow-rule for e.g. `smtp.*` cannot be used to dodge the sensitive-egress block)."""
    t = canon_tool(tool)
    if any(tool_matches(p, t) for p in EGRESS_TOOL_PATTERNS):
        return True
    return not any(tool_matches(p, t) for p in LOCAL_TOOL_PATTERNS)
