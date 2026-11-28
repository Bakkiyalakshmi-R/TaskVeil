# Security model
Principles: default-deny, deny-overrides, fail closed, least privilege, untrusted content is data.
Sensitive-data handling: redaction before storage; no raw secrets in responses; recipients shown masked (`a***@domain`).
An independent adversarial review found 9 issues; 8 were reproduced and fixed with regression tests
(`tests/test_review_regressions.py`). The 9th (deleting default protective policies) is a documented design choice.
Not defended: compromised DB + signing key; encoded/obfuscated secrets; semantic prompt injection beyond heuristics.
