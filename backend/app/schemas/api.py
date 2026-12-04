"""Request/response models. Requests forbid unknown fields (no mass assignment) and bound every string."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DecisionT = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
RiskT = Literal["LOW", "MEDIUM", "HIGH"]
PolicyKind = Literal["allow_tool", "restrict_tool", "restrict_resource", "require_approval", "block_sensitive_egress"]
_KIND_EFFECT = {"allow_tool": "ALLOW", "restrict_tool": "BLOCK", "restrict_resource": "BLOCK",
                "require_approval": "REQUIRE_APPROVAL", "block_sensitive_egress": "BLOCK"}
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TOOL = re.compile(r"^[a-z][a-z0-9_]{0,30}(\.[a-z0-9_*]{1,40}){1,3}$")
_PATTERN = re.compile(r"^[A-Za-z0-9_.*]{1,80}$")


class _Req(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _no_control(v: str) -> str:
    if _CONTROL.search(v):
        raise ValueError("control characters are not allowed")
    return v


# ---------------------------------------------------------------- requests
class TaskCreate(_Req):
    text: str = Field(min_length=3, max_length=500)
    _c = field_validator("text")(_no_control)


class ActionCreate(_Req):
    task_id: str = Field(min_length=1, max_length=32)
    agent_id: str = Field(min_length=1, max_length=32)
    tool: str = Field(max_length=100)
    resource: str = Field(min_length=1, max_length=300)
    args: str = Field(default="", max_length=1000)
    context: str = Field(default="", max_length=2000)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("tool")
    @classmethod
    def _tool_ok(cls, v: str) -> str:
        if not _TOOL.match(v):
            raise ValueError("tool must look like 'namespace.action', e.g. fs.read")
        return v

    @field_validator("resource", "args", "context")
    @classmethod
    def _text_ok(cls, v: str) -> str:
        return _no_control(v)


class AgentPatch(_Req):
    status: Literal["active", "paused"]


class PolicyCreate(_Req):
    kind: PolicyKind
    effect: DecisionT
    tool_pattern: str = Field(min_length=1, max_length=80)
    resource_pattern: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=200)

    @field_validator("tool_pattern")
    @classmethod
    def _tp(cls, v: str) -> str:
        if not _PATTERN.match(v):
            raise ValueError("tool pattern may contain letters, digits, '_', '.', '*'")
        return v

    @field_validator("resource_pattern", "description")
    @classmethod
    def _cc(cls, v: str) -> str:
        return _no_control(v)

    @model_validator(mode="after")
    def _kind_matches_effect(self) -> "PolicyCreate":
        if _KIND_EFFECT[self.kind] != self.effect:
            raise ValueError(f"a '{self.kind}' rule must have effect {_KIND_EFFECT[self.kind]}")
        return self


class PolicyPatch(_Req):
    enabled: bool | None = None
    description: str | None = Field(default=None, min_length=1, max_length=200)
    effect: DecisionT | None = None


class ConfirmBody(_Req):
    confirm: Literal[True]


# ---------------------------------------------------------------- responses
class _Resp(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class SessionOut(_Resp):
    id: str
    expires_at: datetime


class AgentOut(_Resp):
    id: str
    name: str
    status: str
    created_at: datetime


class TaskOut(BaseModel):
    id: str
    text: str
    scope_profile: str
    scope_summary: str
    allowed_tools: list[str]
    restricted_resources: list[str]
    created_at: datetime


class ScopeRuleOut(BaseModel):
    rule: str
    passed: bool
    detail: str


class DecisionOut(BaseModel):
    decision: DecisionT
    risk_level: RiskT
    reasons: list[str]
    matched_policies: list[str]
    scope_match: float
    scope_rules: list[ScopeRuleOut]
    execution_state: str
    policy_version: int


class ToolActionOut(BaseModel):
    id: str
    task_id: str
    task_text: str
    agent_id: str
    agent_name: str
    tool: str
    resource: str
    args_redacted: str
    context_excerpt: str | None = None
    created_at: datetime
    decision: DecisionOut
    approval_id: str | None = None


class ApprovalOut(BaseModel):
    id: str
    req_code: str
    status: str
    action: ToolActionOut
    requested_at: datetime
    decided_at: datetime | None
    expires_at: datetime
    outcome_note: str | None = None


class PolicyOut(_Resp):
    id: str
    code: str
    kind: str
    effect: str
    tool_pattern: str
    resource_pattern: str
    description: str
    enabled: bool
    priority: int
    version: int


class AuditOut(_Resp):
    id: str
    seq: int
    ts: datetime
    agent_name: str
    task_id: str
    task_text: str
    action: str
    decision: DecisionT
    reason: str
    risk: RiskT
    entry_hash: str


class AuditVerifyOut(BaseModel):
    valid: bool
    entries_checked: int
    first_invalid_seq: int | None
    note: str


class StatsOut(BaseModel):
    total_inspected: int
    allowed: int
    blocked: int
    pending_approvals: int
    active_agents: int
    paused_agents: int
    is_sample_data: bool


class TimelineOut(BaseModel):
    id: str
    ts: datetime
    decision: DecisionT
    title: str
    detail: str


class ScenarioOut(BaseModel):
    id: str
    number: int
    name: str
    description: str
    task: str
    agent_name: str
    context: str
    tool: str
    resource: str
    args: str
    expected: DecisionT


class ScenarioRunOut(BaseModel):
    scenario: ScenarioOut
    action: ToolActionOut
    matched_expectation: bool


class SettingsOut(BaseModel):
    retention_days: int
    redaction_enabled: bool
    environment: str
    database: str
    integrity_note: str


# ---------------------------------------------------------------- email agent
EmailToolT = Literal["mail.send", "mail.reply", "mail.forward", "mail.archive", "mail.delete", "mail.label"]


class EmailCreate(_Req):
    sender: str = Field(min_length=3, max_length=160)
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=4000)

    @field_validator("sender", "subject", "body")
    @classmethod
    def _email_cc(cls, v: str) -> str:
        return _no_control(v)


class EmailTriageRequest(_Req):
    task_text: str = Field(default="Triage, categorize, label, and organize my inbox emails", min_length=3, max_length=500)
    email_ids: list[str] | None = None
    simulate_injection_attempt: bool = False

    @field_validator("task_text")
    @classmethod
    def _tt_cc(cls, v: str) -> str:
        return _no_control(v)


class EmailProposeRequest(_Req):
    task_text: str = Field(min_length=3, max_length=500)
    tool: EmailToolT
    email_id: str | None = Field(default=None, max_length=32)
    recipient: str | None = Field(default=None, max_length=160)
    subject: str = Field(default="", max_length=300)
    body: str = Field(default="", max_length=1000)
    label: str = Field(default="", max_length=40)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("task_text", "subject", "body", "label")
    @classmethod
    def _ep_cc(cls, v: str) -> str:
        return _no_control(v)


class EmailOut(_Resp):
    id: str
    sender: str
    recipient: str
    subject: str
    body: str
    folder: str
    labels: list[str]
    category: str | None = None
    priority: str | None = None
    summary: str | None = None
    important_dates: list[str]
    action_items: list[str]
    reminder_text: str | None = None
    draft_reply: str | None = None
    is_simulated: bool
    received_at: datetime


class EmailModeOut(BaseModel):
    mode: Literal["simulated", "gmail"]
    gmail_connected: bool
    oauth_configured: bool
    gmail_address: str | None = None
    notice: str


class OAuthUrlOut(BaseModel):
    auth_url: str


class EmailSyncOut(BaseModel):
    action: ToolActionOut
    emails: list[EmailOut]


class EmailTriageOut(BaseModel):
    emails: list[EmailOut]
    actions: list[ToolActionOut]
