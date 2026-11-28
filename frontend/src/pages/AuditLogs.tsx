import { ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { DecisionBadge, RiskText } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Mono, Panel } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { formatTs } from '../lib/format'
import type { AuditVerification, Decision } from '../lib/types'

const tabs: { label: string; value: Decision | '' }[] = [
  { label: 'All', value: '' }, { label: 'Allowed', value: 'ALLOW' }, { label: 'Blocked', value: 'BLOCK' }, { label: 'Pending approval', value: 'REQUIRE_APPROVAL' },
]
const input = 'border border-stone bg-white px-3 py-2 font-mono text-xs'

export function AuditLogs() {
  const [decision, setDecision] = useState<Decision | ''>('')
  const [agent, setAgent] = useState('')
  const [date, setDate] = useState('')
  const agents = useAsync(() => api.agents.list(), [])
  const logs = useAsync(() => api.audit.list({ decision, agent, date }), [decision, agent, date])
  const [verify, setVerify] = useState<AuditVerification | null>(null)
  const [verifyErr, setVerifyErr] = useState<string | null>(null)

  async function runVerify() {
    setVerifyErr(null)
    try { setVerify(await api.audit.verify()) } catch (e) { setVerifyErr(e instanceof Error ? e.message : 'Verification failed.') }
  }

  return (
    <>
      <PageHeader title="Security Audit Logs" subtitle="Tamper-evident decision ledger with automatic PII and credential redaction."
        aside={<span>Retention: 90 days · Redaction: on</span>} />
      <PageBody>
        <Panel className="flex flex-wrap items-center justify-between gap-3 p-3">
          <div role="tablist" aria-label="Decision filter" className="flex flex-wrap gap-1">
            {tabs.map((t) => (
              <button key={t.label} role="tab" aria-selected={decision === t.value} onClick={() => setDecision(t.value)}
                className={`px-3 py-1.5 font-mono text-xs uppercase tracking-wider ${decision === t.value ? 'bg-charcoal text-ivory' : 'hover:bg-sage'}`}>{t.label}</button>
            ))}
          </div>
          <div className="flex flex-wrap gap-2">
            <select aria-label="Filter by agent" className={input} value={agent} onChange={(e) => setAgent(e.target.value)}>
              <option value="">All Agents</option>{agents.data?.map((a) => <option key={a.id} value={a.name}>{a.name}</option>)}
            </select>
            <input aria-label="Filter by date" type="date" className={input} value={date} onChange={(e) => setDate(e.target.value)} />
          </div>
        </Panel>

        {logs.loading && !logs.data ? <Loading /> : logs.error ? <ErrorState message={logs.error} onRetry={logs.reload} /> : !logs.data?.length ? (
          <Panel><EmptyState title="No audit entries match">Adjust the filters, or run a scenario in the Testing Playground to create records.</EmptyState></Panel>
        ) : (
          <Panel className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left">
              <thead><tr className="border-b border-stone">{['Timestamp', 'Agent', 'Task', 'Requested action', 'Decision', 'Reason', 'Risk'].map((h) => <th key={h} className="label-mono px-4 py-3 font-normal">{h}</th>)}</tr></thead>
              <tbody>{logs.data.map((l) => (
                <tr key={l.id} className="border-b border-stone align-top last:border-0">
                  <td className="px-4 py-3 font-mono text-[12px] whitespace-nowrap">{formatTs(l.ts)}<br /><span className="text-muted">#{l.seq}</span></td>
                  <td className="px-4 py-3">{l.agent_name}</td>
                  <td className="px-4 py-3 text-sm">“{l.task_text}”</td>
                  <td className="px-4 py-3"><Mono>{l.action}</Mono></td>
                  <td className="px-4 py-3"><DecisionBadge decision={l.decision} /></td>
                  <td className="px-4 py-3 text-sm">{l.reason}</td>
                  <td className="px-4 py-3"><RiskText risk={l.risk} /></td>
                </tr>))}
              </tbody>
            </table>
          </Panel>
        )}

        <Panel className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold">Integrity check</h2>
              <p className="max-w-2xl text-sm text-muted">Each entry is hash-chained and HMAC-signed, so edits to stored entries are detectable. This is tamper-<em>evident</em>, not immutable: someone with database write access and the signing secret could rewrite the whole chain.</p>
            </div>
            <Button variant="outline" onClick={() => void runVerify()} icon={<ShieldCheck size={14} />}>Verify chain</Button>
          </div>
          {verifyErr && <div className="mt-3"><ErrorState message={verifyErr} /></div>}
          {verify && <p role="status" className={`mt-3 font-mono text-xs ${verify.valid ? 'text-green-ink' : 'text-vermilion-dark'}`}>{verify.valid ? 'VALID' : 'INVALID'} — {verify.entries_checked} entries checked. {verify.note}</p>}
        </Panel>
      </PageBody>
    </>
  )
}
