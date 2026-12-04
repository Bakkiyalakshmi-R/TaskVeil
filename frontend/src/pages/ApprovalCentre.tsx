import { Ban, CheckCircle2 } from 'lucide-react'
import { useState } from 'react'
import { RiskText } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Label, Mono, Panel } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { formatTs } from '../lib/format'
import type { ApprovalRequest } from '../lib/types'

export function ApprovalCentre() {
  const pending = useAsync(() => api.approvals.list('pending'), [])
  const history = useAsync(() => api.approvals.list('decided'), [])
  const [busy, setBusy] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null)

  async function decide(r: ApprovalRequest, kind: 'approve' | 'reject') {
    setBusy(r.id); setNotice(null)
    try {
      const res = kind === 'approve' ? await api.approvals.approve(r.id) : await api.approvals.reject(r.id)
      // The server re-runs the full security pipeline on approve; the result may be a BLOCK.
      const text = res.status === 'approved' ? `${r.req_code} approved and executed.`
        : res.status === 'rejected' ? `${r.req_code} rejected.`
        : `${r.req_code} was not executed (${res.status}): ${res.outcome_note ?? 'it no longer passed revalidation.'}`
      setNotice({ tone: res.status === 'invalidated' ? 'err' : 'ok', text })
      pending.reload(); history.reload()
    } catch (e) { setNotice({ tone: 'err', text: e instanceof Error ? e.message : 'Request failed.' }) } finally { setBusy(null) }
  }

  const list = pending.data ?? []
  return (
    <>
      <PageHeader title="Approval Centre" subtitle="Deliberate human authorization for out-of-scope or high-risk agent requests." aside={<span className="text-amber-ink">{list.length} {list.length === 1 ? 'action' : 'actions'} pending review</span>} />
      <PageBody>
        <div aria-live="polite">{notice && (notice.tone === 'err' ? <ErrorState message={notice.text} /> : <p className="border border-green-ink bg-sage px-4 py-3 text-green-ink">{notice.text}</p>)}</div>
        {pending.loading && !pending.data ? <Loading /> : pending.error ? <ErrorState message={pending.error} onRetry={pending.reload} /> : !list.length ? (
          <Panel><EmptyState title="No pending approvals">Actions that need a human decision appear here. Try the “explicit email” scenario in the Testing Playground.</EmptyState></Panel>
        ) : list.map((r) => (
          <Panel key={r.id} className="p-6">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-stone pb-4">
              <div className="flex items-baseline gap-3">
                <span className="font-mono text-xs text-muted">{r.req_code}</span>
                <h2 className="text-lg font-semibold">{r.action.tool}</h2>
                <span className="border border-stone bg-ivory px-2 py-0.5 font-mono text-[11px] text-muted">
                  Risk: <RiskText risk={r.action.decision.risk_level} />
                </span>
                {r.action.tool.startsWith('mail.') && (
                  <span className="border border-stone bg-white px-2 py-0.5 font-mono text-[11px] text-muted">SIMULATED MAILBOX</span>
                )}
              </div>
              <span className="bg-amber-tint px-2 py-1 font-mono text-[11px] tracking-wider text-amber-ink">REQUIRE APPROVAL</span>
            </div>
            <div className="grid gap-4 py-4 md:grid-cols-2">
              <div><Label>Original user task &amp; agent</Label><p>“{r.action.task_text}”</p><p className="mt-1 font-mono text-xs text-muted">Agent: {r.action.agent_name}</p></div>
              <div>
                <Label>Target email / recipient &amp; parameters</Label>
                <p><Mono>{r.action.tool}({r.action.resource})</Mono></p>
                {r.action.args_redacted && (
                  <div className="mt-2 border border-stone bg-ivory p-2 font-mono text-xs text-charcoal whitespace-pre-wrap break-words">
                    {r.action.args_redacted}
                  </div>
                )}
              </div>
            </div>
            <div className="border border-stone bg-ivory p-3">
              <Label>Security decision reason{r.action.decision.matched_policies.length ? ` (${r.action.decision.matched_policies.join(', ')})` : ''}</Label>
              <p>{r.action.decision.reasons.join(' ')}</p>
            </div>
            <p className="mt-3 text-xs text-muted">Requested {formatTs(r.requested_at)} · expires {formatTs(r.expires_at)}. On approval TaskVeil re-checks the agent, task and policies; an approval never overrides a hard block.</p>
            <div className="mt-4 flex justify-end gap-3">
              <Button variant="danger" disabled={busy === r.id} onClick={() => void decide(r, 'reject')} icon={<Ban size={14} />}>Reject Action</Button>
              <Button variant="dark" disabled={busy === r.id} onClick={() => void decide(r, 'approve')} icon={<CheckCircle2 size={14} />}>Approve &amp; Execute</Button>
            </div>
          </Panel>
        ))}

        {!!history.data?.length && (
          <section>
            <h2 className="mb-3 text-[17px] font-semibold">Decided requests</h2>
            <Panel className="overflow-x-auto">
              <table className="w-full text-left">
                <thead><tr className="border-b border-stone">{['Request', 'Tool', 'Outcome', 'Decided'].map((h) => <th key={h} className="label-mono px-4 py-3 font-normal">{h}</th>)}</tr></thead>
                <tbody>{history.data.map((r) => (
                  <tr key={r.id} className="border-b border-stone last:border-0">
                    <td className="px-4 py-3"><Mono>{r.req_code}</Mono></td><td className="px-4 py-3"><Mono>{r.action.tool}</Mono></td>
                    <td className="px-4 py-3 font-mono text-[11px] uppercase tracking-wider">{r.status}</td>
                    <td className="px-4 py-3 font-mono text-[13px]">{r.decided_at ? formatTs(r.decided_at) : '—'}</td>
                  </tr>))}
                </tbody>
              </table>
            </Panel>
          </section>
        )}
      </PageBody>
    </>
  )
}
