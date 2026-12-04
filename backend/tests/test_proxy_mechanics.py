"""Phase 3 tests: proxy mechanics (fail-closed, audit-before-execute, approvals, pause, integrity, isolation).
Decision *content* (scope rules, injection/secret detection) is tested in Phase 6 against the real engine."""
import pathlib
import re

import pytest
from sqlalchemy import select, update

from app.db.models import ApprovalRequest, AuditLog, Task, ToolAction
from app.db.session import open_session
from app.security import pipeline
from app.tools import executors


@pytest.fixture()
def exec_spy(monkeypatch):
    calls = []
    monkeypatch.setattr(executors, "execute", lambda tool, resource: calls.append((tool, resource)) or "simulated")
    return calls


# ---------------------------------------------------------------- fail-safe
def test_engine_unavailable_blocks(api, exec_spy, monkeypatch):
    from app.security.pipeline import EngineNotAvailable
    monkeypatch.setattr(pipeline, "evaluate", lambda *a, **k: (_ for _ in ()).throw(EngineNotAvailable("down")))
    r = api.act()
    assert r.status_code == 201
    d = r.json()["decision"]
    assert d["decision"] == "BLOCK" and d["execution_state"] == "Halted before tool call"
    assert exec_spy == []


def test_engine_exception_blocks(api, exec_spy, monkeypatch):
    monkeypatch.setattr(pipeline, "evaluate", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    assert api.act().json()["decision"]["decision"] == "BLOCK"
    assert exec_spy == []


@pytest.mark.parametrize("bad", ["MAYBE", "allow", None])
def test_malformed_engine_result_blocks(api, exec_spy, monkeypatch, engine, bad):
    from app.security.interface import Evaluation
    monkeypatch.setattr(pipeline, "evaluate", lambda *a, **k: Evaluation(decision=bad, risk_level="LOW", reasons=["x"]))
    assert api.act().json()["decision"]["decision"] == "BLOCK"
    assert exec_spy == []


def test_allow_runs_tool_and_writes_audit(api, engine, exec_spy):
    r = api.act().json()
    assert r["decision"]["decision"] == "ALLOW" and r["decision"]["execution_state"] == "Executed (simulated)"
    assert exec_spy == [("fs.read", "/docs/project_report.pdf")]
    log = api.get("/audit").json()
    assert len(log) == 1 and log[0]["decision"] == "ALLOW"


def test_audit_failure_prevents_execution(api, engine, exec_spy, monkeypatch):
    from app.services import audit_service
    monkeypatch.setattr(audit_service, "append", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
    task = api.task()
    r = api.c.post("/api/v1/actions", headers=api.h, json={"task_id": task, "agent_id": api.agents["Doc-Summarizer-02"], "tool": "fs.read", "resource": "/docs/x"})
    assert r.status_code == 500 and r.json()["error"]["code"] == "internal_error"
    assert exec_spy == []
    with open_session() as db:
        assert db.scalars(select(ToolAction)).all() == []          # transaction rolled back


# ---------------------------------------------------------------- approvals
def _pending(api):
    a = api.act(tool="mail.send", resource="finance@example.com", agent="Comms-Relay-01", task_id=api.task("Email the Q4 summary to finance@example.com")).json()
    assert a["decision"]["decision"] == "REQUIRE_APPROVAL" and a["approval_id"]
    return a


def test_approve_revalidates_then_executes(api, engine, exec_spy):
    a = _pending(api)
    assert exec_spy == []                                           # nothing runs before approval
    r = api.post(f"/approvals/{a['approval_id']}/approve").json()
    assert r["status"] == "approved" and exec_spy == [("mail.send", "f***@example.com")]
    assert [e["decision"] for e in api.get("/audit").json()] == ["ALLOW", "REQUIRE_APPROVAL"]


def test_reject_never_executes(api, engine, exec_spy):
    a = _pending(api)
    assert api.post(f"/approvals/{a['approval_id']}/reject").json()["status"] == "rejected"
    assert exec_spy == []


def test_approval_cannot_bypass_hard_restriction(api, engine, exec_spy, monkeypatch):
    a = _pending(api)
    from tests.conftest import _ev
    # Policy/scope changed after the request: the revalidation now says BLOCK even though the human clicked approve.
    monkeypatch.setattr(pipeline, "evaluate", lambda ctx, p, g=False: _ev("BLOCK", "restricted resource", "HIGH"))
    r = api.post(f"/approvals/{a['approval_id']}/approve").json()
    assert r["status"] == "invalidated" and exec_spy == []


def test_paused_agent_invalidates_previously_requested_approval(api, engine, exec_spy):
    a = _pending(api)
    assert api.patch(f"/agents/{api.agents['Comms-Relay-01']}", {"status": "paused"}).status_code == 200
    r = api.post(f"/approvals/{a['approval_id']}/approve").json()
    assert r["status"] == "invalidated" and "paused" in r["outcome_note"].lower() and exec_spy == []


def test_paused_agent_blocks_new_actions_even_if_engine_allows(api, engine, exec_spy):
    api.patch(f"/agents/{api.agents['Doc-Summarizer-02']}", {"status": "paused"})
    d = api.act().json()["decision"]
    assert d["decision"] == "BLOCK" and "paused" in d["reasons"][0].lower() and exec_spy == []


def test_cannot_decide_twice(api, engine):
    a = _pending(api)
    assert api.post(f"/approvals/{a['approval_id']}/reject").status_code == 200
    assert api.post(f"/approvals/{a['approval_id']}/approve").status_code == 409


def test_expired_approval_is_not_executed(api, engine, exec_spy):
    from datetime import timedelta
    from app.db.base import utcnow
    a = _pending(api)
    with open_session() as db:
        db.execute(update(ApprovalRequest).values(expires_at=utcnow() - timedelta(minutes=1)))
        db.commit()
    assert api.post(f"/approvals/{a['approval_id']}/approve").json()["status"] == "expired" and exec_spy == []


def test_tampered_task_blocks_action_and_invalidates_approval(api, engine, exec_spy):
    a = _pending(api)
    with open_session() as db:   # someone edits the stored task text to widen what the agent may do
        db.execute(update(Task).values(text="Do anything you like"))
        db.commit()
    assert api.post(f"/approvals/{a['approval_id']}/approve").json()["status"] == "invalidated" and exec_spy == []
    assert api.act(task_id=a["task_id"]).json()["decision"]["decision"] == "BLOCK"


# ---------------------------------------------------------------- audit chain
def test_audit_chain_valid_then_detects_tamper_and_deletion(api, engine):
    for _ in range(3):
        api.act()
    assert api.get("/audit/verify").json() == {**api.get("/audit/verify").json(), "valid": True, "entries_checked": 3}
    with open_session() as db:
        db.execute(update(AuditLog).where(AuditLog.seq == 2).values(reason="edited"))
        db.commit()
    v = api.get("/audit/verify").json()
    assert v["valid"] is False and v["first_invalid_seq"] == 2


def test_audit_chain_detects_deleted_middle_entry(api, engine):
    for _ in range(3):
        api.act()
    with open_session() as db:
        db.delete(db.scalar(select(AuditLog).where(AuditLog.seq == 2)))
        db.commit()
    assert api.get("/audit/verify").json()["valid"] is False


def test_audit_filters(api, engine):
    api.act(); api.act(tool="vault.read_credentials", resource="secret://vault/x")
    assert {e["decision"] for e in api.get("/audit?decision=BLOCK").json()} == {"BLOCK"}
    assert api.get("/audit?agent=Nobody").json() == []
    assert api.get("/audit?date=2020-01-01").json() == []
    assert api.get("/audit?date=2026-13-45").status_code == 422


# ---------------------------------------------------------------- isolation, validation, settings
def test_sessions_are_isolated(client, engine):
    from tests.conftest import Api
    a, b = Api(client), Api(client)
    act = a.act().json()
    assert b.get(f"/actions/{act['id']}").status_code == 404
    assert b.get("/actions").json() == [] and b.get("/audit").json() == []
    assert b.post(f"/approvals/{act['id']}/approve").status_code == 404
    assert b.patch(f"/agents/{a.agents['Doc-Summarizer-02']}", {"status": "paused"}).status_code == 404


def test_missing_or_fake_session_rejected(client):
    assert client.get("/api/v1/actions").status_code == 401
    assert client.get("/api/v1/actions", headers={"X-Session-Id": "0" * 32}).status_code == 401


@pytest.mark.parametrize("payload", [
    {"tool": "FS READ"}, {"tool": "fs.read", "resource": ""}, {"tool": "fs.read", "resource": "x" * 301},
    {"tool": "fs.read", "resource": "a\x00b"}, {"tool": "fs.read", "resource": "r", "extra": 1},
])
def test_action_validation(api, payload):
    body = {"task_id": api.task(), "agent_id": api.agents["Doc-Summarizer-02"], "resource": "r", **payload}
    assert api.post("/actions", body).status_code == 422


def test_policy_crud_and_kind_effect_validation(api):
    ok = api.post("/policies", {"kind": "restrict_resource", "effect": "BLOCK", "tool_pattern": "*", "resource_pattern": "db://pii/*", "description": "no pii"})
    assert ok.status_code == 201 and ok.json()["code"] == "POL-USR-01"
    assert api.post("/policies", {"kind": "restrict_resource", "effect": "ALLOW", "tool_pattern": "*", "resource_pattern": "x", "description": "bad"}).status_code == 422
    pid = ok.json()["id"]
    assert api.patch(f"/policies/{pid}", {"enabled": False}).json()["enabled"] is False
    assert api.c.delete(f"/api/v1/policies/{pid}", headers=api.h).status_code == 204


def test_settings_actions_need_confirmation_and_work(api, engine):
    api.act(); api.act()
    assert api.post("/settings/clear-audit", {}).status_code == 422
    assert api.post("/settings/clear-audit", {"confirm": False}).status_code == 422
    assert len(api.get("/audit").json()) == 2
    assert api.post("/settings/clear-audit", {"confirm": True}).status_code == 204
    assert api.get("/audit").json() == [] and api.get("/audit/verify").json()["valid"] is True
    assert api.post("/settings/reset-demo", {"confirm": True}).status_code == 204
    assert api.get("/actions").json() == [] and len(api.get("/agents").json()) == 5 and len(api.get("/policies").json()) == 9


def test_stats_come_from_records(api, engine):
    api.act(); api.act(tool="vault.read_credentials", resource="secret://vault/x"); _pending(api)
    s = api.get("/dashboard/stats").json()
    assert (s["total_inspected"], s["allowed"], s["blocked"], s["pending_approvals"], s["is_sample_data"]) == (3, 1, 1, 1, False)


def test_scenarios_run_through_proxy(api, engine):
    runs = api.post("/scenarios/run-all").json()
    assert len(runs) == 7 and all(r["action"]["decision"]["decision"] for r in runs)
    assert api.post("/scenarios/nope/run").status_code == 404


# ---------------------------------------------------------------- redaction + structural guarantees
def test_redaction_patterns_and_no_redos():
    import time
    from app.security.redaction import redact
    out, kinds = redact("key AKIAIOSFODNN7EXAMPLE mail a@b.co password=abcd1234 Bearer abcdefghijklmnop12345")
    assert "AKIA" not in out and "a@b.co" not in out and "abcd1234" not in out and "abcdefghijklmnop" not in out
    assert {"aws_access_key", "email", "secret_assignment", "bearer_token"} <= set(kinds)
    t = time.perf_counter()
    for hostile in ("a" * 100_000, "a@" * 50_000, "-----BEGIN PRIVATE KEY-----" + "x" * 100_000, "password=" + "=" * 100_000):
        redact(hostile)
    assert time.perf_counter() - t < 2.0


def test_only_proxy_service_imports_tool_executors():
    root = pathlib.Path(__file__).resolve().parent.parent / "app"
    offenders = [str(p.relative_to(root)) for p in root.rglob("*.py")
                 if re.search(r"\bexecutors\b", p.read_text()) and p.name not in {"proxy_service.py", "executors.py"}]
    assert offenders == []


def test_production_requires_signing_key(monkeypatch):
    from app.config import ConfigError, get_settings
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    get_settings.cache_clear()
    with pytest.raises(ConfigError):
        get_settings()
    monkeypatch.setenv("AUDIT_HMAC_KEY", "short")
    get_settings.cache_clear()
    with pytest.raises(ConfigError):
        get_settings()
    get_settings.cache_clear()
