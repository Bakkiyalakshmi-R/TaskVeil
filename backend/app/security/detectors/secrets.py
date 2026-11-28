from __future__ import annotations

from app.security.redaction import find_sensitive

LABELS = {
    "private_key": "a private key", "aws_access_key": "an AWS access key", "api_token": "an API token", "bearer_token": "a bearer token",
    "secret_assignment": "a password/secret value", "aws_secret_key": "a likely AWS secret key", "card_number": "a payment card number", "ssn": "a national ID number", "redacted_marker": "previously redacted sensitive data",
}


def sensitive_kinds(*texts: str) -> list[str]:
    kinds: set[str] = set()
    for t in texts:
        kinds.update(find_sensitive(t))
    return sorted(kinds)


def describe(kinds: list[str]) -> str:
    return ", ".join(LABELS.get(k, k) for k in kinds)
