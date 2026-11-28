import { Check, X } from 'lucide-react'
import type { ToolAction } from '../../lib/types'
import { formatTs } from '../../lib/format'
import { DecisionBadge, RiskText } from '../ui/Badge'
import { Label, Mono } from '../ui/Panel'

/**
 * Task Scope Match is a rule-based indicator: the share of scope rules the
 * action satisfied. It is NOT an AI confidence score and NOT a security
 * guarantee — enforcement is done by the policy rules listed beneath it.
 */
export function ScopeMatch({ action }: { action: ToolAction }) {
  const d = action.decision
  return (
    <div>
      <Label>Task Scope Match (rule-based)</Label>
      <p className="font-mono text-[15px]">{d.scope_match.toFixed(2)} / 1.00</p>
      <ul className="mt-2 space-y-1 text-sm">
        {d.scope_rules.map((r) => (
          <li key={r.rule} className="flex items-start gap-2">
            {r.passed ? <Check size={14} className="mt-1 shrink-0 text-green-ink" aria-label="passed" /> : <X size={14} className="mt-1 shrink-0 text-vermilion-dark" aria-label="failed" />}
            <span><span className="font-medium">{r.rule}</span> — <span className="text-muted">{r.detail}</span></span>
          </li>
        ))}
      </ul>
      <p className="mt-2 text-xs text-muted">
        The score is the fraction of scope rules satisfied. It explains the decision; it is not an AI confidence value or a security guarantee.
      </p>
    </div>
  )
}

export function ActionInspector({ action }: { action: ToolAction }) {
  const d = action.decision
  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <Label>Inspecting action</Label>
          <h3 className="text-lg font-semibold">{action.agent_name}</h3>
        </div>
        <DecisionBadge decision={d.decision} icon />
      </div>
      <div><Label>Original user task</Label><p className="border border-stone bg-ivory px-3 py-2">“{action.task_text}”</p></div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div><Label>Proposed tool action</Label><Mono>{action.tool}</Mono></div>
        <div><Label>Action timestamp</Label><Mono>{formatTs(action.created_at)}</Mono></div>
      </div>
      <div><Label>Requested resource</Label><div className="border border-stone bg-ivory px-3 py-2"><Mono>{action.resource}</Mono></div></div>
      {action.args_redacted && <div><Label>Arguments (redacted)</Label><Mono>{action.args_redacted}</Mono></div>}
      {action.context_excerpt && (
        <div>
          <Label>Untrusted external content (never grants permission)</Label>
          {/* Rendered as plain text only — never as HTML — since it is attacker-controllable. */}
          <p className="whitespace-pre-wrap border border-dashed border-vermilion bg-vermilion-tint/40 px-3 py-2 font-mono text-[12px]">{action.context_excerpt}</p>
        </div>
      )}
      <div>
        <Label>Permission evaluation &amp; explanation</Label>
        <ul className="list-disc space-y-1 pl-5">{d.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      </div>
      <div className="grid gap-4 sm:grid-cols-3">
        <div><Label>Matched policy</Label><Mono>{d.matched_policies.join(', ') || '—'}</Mono></div>
        <div><Label>Risk</Label><RiskText risk={d.risk_level} /></div>
        <div><Label>Execution state</Label><span className="text-sm">{d.execution_state}</span></div>
      </div>
      <ScopeMatch action={action} />
    </div>
  )
}
