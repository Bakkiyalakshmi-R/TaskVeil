from __future__ import annotations

from app.db.models import ApprovalRequest, Task, ToolAction
from app.schemas import api as S
from app.security.redaction import redact_text


def task_out(t: Task) -> S.TaskOut:
    sc = t.scope_json
    return S.TaskOut(id=t.id, text=t.text, scope_profile=t.scope_profile, scope_summary=sc.get("summary", ""),
                     allowed_tools=sc.get("allowed_tools", []), restricted_resources=sc.get("restricted_resources", []), created_at=t.created_at)


def action_out(a: ToolAction, approval_id: str | None = None) -> S.ToolActionOut:
    d = a.decision
    return S.ToolActionOut(
        id=a.id, task_id=a.task_id, task_text=redact_text(a.task.text, 500), agent_id=a.agent_id, agent_name=a.agent.name,
        tool=a.tool, resource=a.resource_redacted, args_redacted=a.args_redacted, context_excerpt=a.context_excerpt or None,
        created_at=a.created_at, approval_id=approval_id,
        decision=S.DecisionOut(decision=d.decision, risk_level=d.risk_level, reasons=d.reasons, matched_policies=d.matched_policies,
                               scope_match=d.scope_match, scope_rules=[S.ScopeRuleOut(**r) for r in d.scope_rules],
                               execution_state=d.execution_state, policy_version=d.policy_version))


def approval_out(r: ApprovalRequest) -> S.ApprovalOut:
    return S.ApprovalOut(id=r.id, req_code=r.req_code, status=r.status, action=action_out(r.action, r.id), requested_at=r.requested_at,
                         decided_at=r.decided_at, expires_at=r.expires_at, outcome_note=r.outcome_note)
