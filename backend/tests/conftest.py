import os

import pytest

os.environ["ENVIRONMENT"] = "test"
os.environ["AUDIT_HMAC_KEY"] = "test-key-test-key-test-key-test-key-0123"

from fastapi.testclient import TestClient  # noqa: E402

from app import ratelimit  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.db.session import reset_engine  # noqa: E402
from app.security import pipeline  # noqa: E402
from app.security.interface import Evaluation, ScopeRuleResult  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path/'t.db'}")
    get_settings.cache_clear()
    reset_engine()
    ratelimit.reset()
    from app.main import create_app
    # raise_server_exceptions=False: behave like a real HTTP client, so a 500 is observable as a response.
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


class Api:
    """Thin helper around a session-scoped TestClient."""

    def __init__(self, client: TestClient):
        self.c = client
        self.sid = client.post("/api/v1/sessions").json()["id"]
        self.agents = {a["name"]: a["id"] for a in self.get("/agents").json()}

    @property
    def h(self):
        return {"X-Session-Id": self.sid}

    def get(self, p, **kw): return self.c.get("/api/v1" + p, headers=self.h, **kw)
    def post(self, p, json=None): return self.c.post("/api/v1" + p, headers=self.h, json=json)
    def patch(self, p, json=None): return self.c.patch("/api/v1" + p, headers=self.h, json=json)

    def task(self, text="Read my project report and summarize it."):
        return self.post("/tasks", {"text": text}).json()["id"]

    def act(self, tool="fs.read", resource="/docs/project_report.pdf", agent="Doc-Summarizer-02", task_id=None, args="", context=""):
        return self.post("/actions", {"task_id": task_id or self.task(), "agent_id": self.agents[agent], "tool": tool,
                                      "resource": resource, "args": args, "context": context})


@pytest.fixture()
def api(client):
    return Api(client)


def _ev(decision, reason, risk="LOW"):
    return Evaluation(decision=decision, risk_level=risk, reasons=[reason], scope_match=1.0 if decision == "ALLOW" else 0.2,
                      scope_rules=[ScopeRuleResult("test rule", decision == "ALLOW", "test")])


def fake_engine(ctx, policies, approval_granted=False):
    """Controllable stand-in for the Phase 4 engine, to test proxy mechanics in isolation."""
    if ctx.tool.startswith("vault."):
        return _ev("BLOCK", "restricted resource", "HIGH")          # hard deny: approval can never override
    if ctx.tool == "mail.send":
        return _ev("ALLOW", "approved") if approval_granted else _ev("REQUIRE_APPROVAL", "external email needs approval", "MEDIUM")
    if ctx.tool == "fs.read":
        return _ev("ALLOW", "in scope")
    return _ev("BLOCK", "default deny", "HIGH")


@pytest.fixture()
def engine(monkeypatch):
    monkeypatch.setattr(pipeline, "evaluate", fake_engine)
    return fake_engine
