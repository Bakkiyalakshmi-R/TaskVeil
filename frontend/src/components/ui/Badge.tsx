import { Ban, CheckCircle2, ShieldAlert } from 'lucide-react'
import type { Decision, RiskLevel } from '../../lib/types'
import { decisionLabel } from '../../lib/format'

const decisionStyle: Record<Decision, string> = {
  ALLOW: 'bg-sage text-green-ink',
  BLOCK: 'bg-vermilion-tint text-vermilion-dark',
  REQUIRE_APPROVAL: 'bg-amber-tint text-amber-ink',
}

export function DecisionBadge({ decision, icon = false }: { decision: Decision; icon?: boolean }) {
  const Icon = decision === 'ALLOW' ? CheckCircle2 : decision === 'BLOCK' ? Ban : ShieldAlert
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-1 font-mono text-[11px] font-medium tracking-wider ${decisionStyle[decision]}`}>
      {icon && <Icon size={12} aria-hidden />}
      {decisionLabel[decision]}
    </span>
  )
}

const riskStyle: Record<RiskLevel, string> = {
  LOW: 'text-green-ink',
  MEDIUM: 'text-amber-ink',
  HIGH: 'text-vermilion-dark',
}

export function RiskText({ risk }: { risk: RiskLevel }) {
  return <span className={`font-mono text-[11px] font-medium tracking-wider ${riskStyle[risk]}`}>{risk}</span>
}

export function StatusDot({ tone }: { tone: 'ok' | 'warn' | 'off' }) {
  const c = tone === 'ok' ? 'bg-green-ink' : tone === 'warn' ? 'bg-amber-ink' : 'bg-olive'
  return <span className={`inline-block h-2 w-2 rounded-full ${c}`} aria-hidden />
}
