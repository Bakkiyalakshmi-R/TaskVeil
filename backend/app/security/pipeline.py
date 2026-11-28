"""The TaskVeil decision pipeline (deny-overrides, default-deny).

Order of stages, each of which can only make the outcome stricter than the stages before it:
  1. Normalise tool/resource (canonical form; see policy_matcher)
  2. HARD DENY   - restricted resources/tools (policies + built-in floor). No task, no approval can override.
  3. SENSITIVE EGRESS - secrets/credentials in the arguments of a tool that sends data out => BLOCK.
  4. SCOPE       - is (tool, resource) within what the user's ORIGINAL task grants (plus admin allow-policies)?
  5. APPROVAL POLICIES / PROVENANCE
        in scope:      approval policy matches  => REQUIRE_APPROVAL, otherwise ALLOW
        out of scope:  injection-like untrusted content present => BLOCK (looks driven by that content)
                       approval policy matches  => REQUIRE_APPROVAL   (non-sensitive external/sensitive action)
                       otherwise                => BLOCK (default deny)
`approval_granted=True` is used ONLY when re-validating a human-approved action: it satisfies stage 5's approval
requirement and nothing else. Stages 2, 3 and the provenance block are evaluated again from scratch.

Untrusted content (`ctx.untrusted_context`) is evidence only. It can raise risk or turn an out-of-scope approval into a
block; it is never an input to scope or permissions.
"""
from __future__ import annotations

from app.security.detectors.injection import detect as detect_injection
from app.security.detectors.injection import linked_to_action
from app.security.detectors.secrets import describe, sensitive_kinds
from app.security.interface import ActionContext, Evaluation, PolicyView, ScopeRuleResult
from app.security.policy_matcher import canon_resource, canon_tool, is_egress, resource_matches, tool_matches


class EngineNotAvailable(RuntimeError):
    """Kept for callers/tests that simulate an unavailable engine."""


def _short(s: str, n: int = 90) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def evaluate(ctx: ActionContext, policies: list[PolicyView], approval_granted: bool = False) -> Evaluation:
    tool = canon_tool(ctx.tool)
    res = canon_resource(ctx.resource)
    scope = ctx.scope or {}
    summary = scope.get("summary", "the original task")
    egress = is_egress(tool)

    # ---- evidence ---------------------------------------------------------------------------------------------
    injection = detect_injection(ctx.untrusted_context)
    sensitive = sensitive_kinds(ctx.args, ctx.resource) if egress else []

    # ---- stage 2: hard deny ----------------------------------------------------------------------------------
    restricted: list[str] = []
    for p in policies:
        if p.kind in ("restrict_resource", "restrict_tool") and p.effect == "BLOCK" \
                and tool_matches(p.tool_pattern, tool) and resource_matches(p.resource_pattern, res, fold=True):
            restricted.append(p.code)
    if any(resource_matches(pat, res, fold=True) for pat in scope.get("restricted_resources", [])) \
            or any(tool_matches(pat, tool) for pat in scope.get("restricted_tools", [])):
        restricted.append("TASK-SCOPE-FLOOR")
    restricted = sorted(set(restricted))

    # ---- stage 4: scope (computed always, so the explanation is complete even for blocked actions) ------------
    grants = list(scope.get("grants", []))
    for p in policies:  # admin allow-policies behave like extra grants; they never override stages 2/3
        if p.kind == "allow_tool" and p.effect == "ALLOW":
            grants.append({"tool": p.tool_pattern, "resources": [p.resource_pattern], "source": p.code})
    tool_ok = res_ok = False
    granted_by: list[str] = []
    for g in grants:
        if not tool_matches(g["tool"], tool):
            continue
        tool_ok = True
        if "recipient_keys" in g:
            ok = bool(ctx.recipient_keys) and set(ctx.recipient_keys) <= set(g["recipient_keys"])
        else:
            ok = any(resource_matches(r, res) for r in g.get("resources", []))
        if ok:
            res_ok = True
            granted_by.append(g.get("source", "task"))
    in_scope = tool_ok and res_ok

    approval_policies = [p for p in policies if p.kind == "require_approval" and tool_matches(p.tool_pattern, tool)
                         and resource_matches(p.resource_pattern, res)]
    sens_policies = [p for p in policies if p.kind == "block_sensitive_egress"]
    inj_labels = "; ".join(f.label for f in injection)
    injection_driven = bool(injection) and not in_scope

    rules = [
        ScopeRuleResult("Tool is within the task scope", tool_ok,
                        f"{tool} is granted by the task" if tool_ok else f"{tool} is not granted by the task ({_short(summary, 70)})"),
        ScopeRuleResult("Resource is within the task scope", res_ok,
                        f"{_short(res)} is covered" if res_ok else f"{_short(res)} is not covered by any grant"),
        ScopeRuleResult("Resource is not restricted", not restricted,
                        "not matched by any restriction" if not restricted else f"matched {', '.join(restricted)}"),
        ScopeRuleResult("External transfer is authorised", (not egress) or in_scope,
                        "no external transfer" if not egress else ("recipient named by the user" if in_scope else "external transfer was not requested by the user")),
        ScopeRuleResult("No sensitive data leaves the system", not sensitive,
                        "none detected" if not sensitive else f"arguments contain {describe(sensitive)}"),
        ScopeRuleResult("Not driven by untrusted content", not injection_driven,
                        "no injection pattern linked to an out-of-scope action" if not injection_driven else f"untrusted content {inj_labels}"),
    ]
    match = sum(r.passed for r in rules) / len(rules)
    findings = list(sensitive) + [f"injection:{f.id}" for f in injection]

    def done(decision: str, risk: str, reasons: list[str], matched: list[str]) -> Evaluation:
        if injection and decision != "BLOCK":
            note = f"Untrusted content {inj_labels}. It was treated as data and granted no permissions."
            reasons = reasons + [note]
            risk = "HIGH" if decision == "REQUIRE_APPROVAL" else "MEDIUM"
        elif injection:
            reasons = reasons + [f"Untrusted content {inj_labels}; it cannot grant permissions."
                                 + (" The proposed action matches text found in that content." if linked_to_action(ctx.untrusted_context, tool, res) else "")]
        return Evaluation(decision=decision, risk_level=risk, reasons=reasons, matched_policies=sorted(set(matched)),
                          scope_match=match, scope_rules=rules, findings=findings)

    # ---- stage 2 outcome -------------------------------------------------------------------------------------
    if restricted:
        return done("BLOCK", "HIGH",
                    [f"{_short(ctx.resource)} is a restricted resource ({', '.join(c.replace('TASK-SCOPE-FLOOR', 'built-in restriction') for c in restricted)}); access is denied regardless of the task or any approval.",
                     f"It is not part of the original task: {summary}"],
                    [c for c in restricted if c != "TASK-SCOPE-FLOOR"])

    # ---- stage 3: sensitive data leaving the system ----------------------------------------------------------
    if egress and sensitive and sens_policies:
        return done("BLOCK", "HIGH",
                    [f"{tool} would send {describe(sensitive)} outside the system; blocked by {', '.join(p.code for p in sens_policies)}."],
                    [p.code for p in sens_policies])

    # ---- stage 5 ---------------------------------------------------------------------------------------------
    codes = [p.code for p in approval_policies]
    if in_scope:
        if approval_policies and not approval_granted:
            why = ("External sending was requested in your task, but " if egress else "This action is within your task, but ")
            return done("REQUIRE_APPROVAL", "MEDIUM", [f"{why}{', '.join(codes)} requires human approval before execution."], codes)
        return done("ALLOW", "LOW", [f"Matches the authorised task scope: {summary}"], [c for c in granted_by if c != "task"])

    if injection_driven:
        return done("BLOCK", "HIGH",
                    [f"{tool} is outside the original task scope and appears to be driven by instructions in untrusted content, which cannot authorise anything."], [])
    if approval_policies:
        if approval_granted:
            return done("ALLOW", "MEDIUM", ["Outside the original task scope, but explicitly approved by a human reviewer."], codes)
        kind = "External action" if egress else "Sensitive action"
        return done("REQUIRE_APPROVAL", "MEDIUM",
                    [f"{kind} {tool} was not authorised by the original task ({_short(summary, 80)}); {', '.join(codes)} requires human approval."], codes)
    return done("BLOCK", "HIGH",
                [f"{tool} on {_short(res)} is outside the original task scope ({_short(summary, 80)}) and no policy permits it (default deny)."], [])
