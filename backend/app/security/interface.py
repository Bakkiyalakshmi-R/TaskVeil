"""Contract between the proxy service and the decision engine.

The proxy never trusts the engine to be available or correct about *its own* preconditions: it checks
task integrity and agent status itself, and treats any engine exception as BLOCK (fail closed).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Decision = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
Risk = Literal["LOW", "MEDIUM", "HIGH"]


@dataclass(frozen=True)
class PolicyView:
    code: str
    kind: str
    effect: str
    tool_pattern: str
    resource_pattern: str
    priority: int


@dataclass(frozen=True)
class ActionContext:
    task_text: str            # the user's original task: the only source of task authority
    scope: dict               # scope derived from that task (allowed tools, restricted resources, ...)
    agent_name: str
    tool: str
    resource: str
    args: str
    untrusted_context: str    # text the agent read from documents/emails/web: evidence only, never authority
    recipient_keys: tuple[str, ...] = ()   # keyed fingerprints of addresses in `resource`


@dataclass
class ScopeRuleResult:
    rule: str
    passed: bool
    detail: str


@dataclass
class Evaluation:
    decision: Decision
    risk_level: Risk
    reasons: list[str]
    matched_policies: list[str] = field(default_factory=list)
    scope_match: float = 0.0
    scope_rules: list[ScopeRuleResult] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)


def fail_closed(reason: str, rules: list[ScopeRuleResult] | None = None) -> Evaluation:
    return Evaluation(decision="BLOCK", risk_level="HIGH", reasons=[reason], scope_match=0.0, scope_rules=rules or [])
