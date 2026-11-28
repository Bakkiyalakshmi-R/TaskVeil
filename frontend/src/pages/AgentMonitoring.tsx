import { useState } from 'react'
import { ActionInspector } from '../components/domain/ActionInspector'
import { DecisionBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Panel, SectionHeading, Mono } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { shortTime } from '../lib/format'

export function AgentMonitoring() {
  const actions = useAsync(() => api.actions.list(), [])
  const agents = useAsync(() => api.agents.list(), [])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)

  const list = actions.data ?? []
  const selected = list.find((a) => a.id === selectedId) ?? list[0]

  async function toggle(id: string, status: 'active' | 'paused') {
    setBusy(id); setErr(null)
    try { await api.agents.setStatus(id, status); agents.reload() } catch (e) { setErr(e instanceof Error ? e.message : 'Failed to update agent.') } finally { setBusy(null) }
  }

  return (
    <>
      <PageHeader title="Agent Monitoring" subtitle="Every proposed tool action, with the reasoning behind each decision." />
      <PageBody>
        <section>
          <SectionHeading title="Agents" aside={<span className="text-muted">Pausing an agent blocks all of its new actions, even previously approved ones.</span>} />
          {err && <ErrorState message={err} />}
          {agents.loading && !agents.data ? <Loading /> : agents.error ? <ErrorState message={agents.error} onRetry={agents.reload} /> : (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {agents.data?.map((a) => (
                <Panel key={a.id} className="flex items-center justify-between p-4">
                  <div><Mono>{a.name}</Mono><p className={`font-mono text-[11px] uppercase tracking-wider ${a.status === 'active' ? 'text-green-ink' : 'text-amber-ink'}`}>{a.status}</p></div>
                  <Button variant="outline" disabled={busy === a.id} onClick={() => toggle(a.id, a.status === 'active' ? 'paused' : 'active')}>
                    {a.status === 'active' ? 'Pause' : 'Resume'}
                  </Button>
                </Panel>
              ))}
            </div>
          )}
        </section>

        <div className="grid gap-8 xl:grid-cols-[3fr_2fr]">
          <section className="min-w-0">
            <SectionHeading title="Agent Action Stream" aside={<span className="text-muted">Select a row to inspect</span>} />
            {actions.loading && !actions.data ? <Loading /> : actions.error ? <ErrorState message={actions.error} onRetry={actions.reload} /> : !list.length ? (
              <Panel><EmptyState title="No actions recorded">Agent actions appear here after they are submitted through the security proxy.</EmptyState></Panel>
            ) : (
              <Panel className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead><tr className="border-b border-stone">{['Agent', 'Proposed action', 'Decision', 'Time'].map((h) => <th key={h} className="label-mono px-3 py-3 font-normal">{h}</th>)}</tr></thead>
                  <tbody>
                    {list.map((a) => (
                      <tr key={a.id} className={`border-b border-stone last:border-0 ${selected?.id === a.id ? 'bg-sage/60' : 'hover:bg-ivory'}`}>
                        <td className="px-3 py-3">
                          <button className="text-left font-medium underline-offset-2 hover:underline" onClick={() => setSelectedId(a.id)} aria-pressed={selected?.id === a.id}>{a.agent_name}</button>
                        </td>
                        <td className="px-3 py-3"><Mono>{a.tool}</Mono></td>
                        <td className="px-3 py-3"><DecisionBadge decision={a.decision.decision} icon /></td>
                        <td className="px-3 py-3 font-mono text-[13px] whitespace-nowrap">{shortTime(a.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </Panel>
            )}
          </section>
          <aside aria-label="Action inspection" className="min-w-0">
            <Panel className="p-6">{selected ? <ActionInspector action={selected} /> : <EmptyState title="Nothing selected" />}</Panel>
          </aside>
        </div>
      </PageBody>
    </>
  )
}
