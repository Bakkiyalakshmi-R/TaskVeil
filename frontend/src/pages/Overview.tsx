import { ArrowRight, FlaskConical } from 'lucide-react'
import { Link } from 'react-router-dom'
import { DecisionBadge } from '../components/ui/Badge'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Panel, SectionHeading, Label, Mono } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { shortTime } from '../lib/format'

function Metric({ label, value, tone, to }: { label: string; value: number; tone?: string; to?: string }) {
  return (
    <div className="border-r border-stone p-4 last:border-r-0">
      <Label>{label}</Label>
      <div className="flex items-baseline justify-between">
        <span className={`font-heading text-[28px] font-semibold ${tone ?? ''}`}>{value}</span>
        {to && <Link to={to} className="font-mono text-xs text-vermilion-dark hover:underline">Review →</Link>}
      </div>
    </div>
  )
}

export function Overview() {
  const stats = useAsync(() => api.dashboard.stats(), [])
  const actions = useAsync(() => api.actions.list(), [])
  const timeline = useAsync(() => api.dashboard.timeline(), [])

  const latest = actions.data?.[0]
  const s = stats.data

  return (
    <>
      <PageHeader
        title="Security Overview"
        subtitle="Intent-bound authorization for every agent tool call."
        aside={<Link to="/playground" className="inline-flex items-center gap-2 border border-charcoal px-3 py-2 hover:bg-sage"><FlaskConical size={14} />Open Testing Playground</Link>}
      />
      <PageBody>
        {stats.error && <ErrorState message={stats.error} onRetry={stats.reload} />}
        <section aria-label="Gateway metrics">
          {stats.loading && !s ? <Loading /> : s && (
            <>
              <div className="grid grid-cols-2 border border-stone bg-white md:grid-cols-5">
                <Metric label="Active agents" value={s.active_agents} />
                <Metric label="Actions inspected" value={s.total_inspected} />
                <Metric label="Allowed" value={s.allowed} tone="text-green-ink" />
                <Metric label="Blocked" value={s.blocked} tone="text-vermilion-dark" />
                <Metric label="Pending approvals" value={s.pending_approvals} to="/approvals" />
              </div>
              <p className="mt-2 text-xs text-muted">
                {s.is_sample_data ? 'Illustrative sample data seeded for this demo session — not live security statistics.' : 'Figures are computed from the records stored in this session.'}
                {s.paused_agents > 0 && ` ${s.paused_agents} agent(s) paused.`}
              </p>
            </>
          )}
        </section>

        <section>
          <SectionHeading title="Live TaskVeil Security Checkpoint" aside={<span className="font-mono uppercase tracking-wider text-muted">Most recent inspected action</span>} />
          <Panel className="p-4">
            {actions.loading && !latest ? <Loading /> : actions.error ? <ErrorState message={actions.error} onRetry={actions.reload} /> : !latest ? (
              <EmptyState title="No actions inspected yet">Run a scenario in the Testing Playground to see a decision here.</EmptyState>
            ) : (
              <div className="grid gap-3 md:grid-cols-4">
                <div className="border border-stone p-3"><Label>1. User intent</Label><p>“{latest.task_text}”</p></div>
                <div className="border border-stone p-3"><Label>2. Proposed action</Label><Mono>{latest.tool}({latest.resource})</Mono></div>
                <div className="border border-stone p-3"><Label>3. Security check</Label><p className="text-sm">{latest.decision.reasons[0]}</p></div>
                <div className="border border-stone p-3"><Label>4. Decision</Label><DecisionBadge decision={latest.decision.decision} icon /></div>
              </div>
            )}
          </Panel>
        </section>

        <div className="grid gap-8 lg:grid-cols-3">
          <section className="min-w-0 lg:col-span-2">
            <SectionHeading title="Recent Security Events" aside={<Link to="/audit" className="inline-flex items-center gap-1 font-mono uppercase tracking-wider hover:underline">View all logs <ArrowRight size={12} /></Link>} />
            <Panel className="overflow-x-auto">
              {!actions.data?.length ? <EmptyState title="No events yet" /> : (
                <table className="w-full text-left">
                  <thead><tr className="border-b border-stone">{['Time', 'Agent', 'Action', 'Decision'].map((h) => <th key={h} className="label-mono px-4 py-3 font-normal">{h}</th>)}</tr></thead>
                  <tbody>
                    {actions.data.slice(0, 5).map((a) => (
                      <tr key={a.id} className="border-b border-stone last:border-0">
                        <td className="px-4 py-3 font-mono text-[13px] whitespace-nowrap">{shortTime(a.created_at)}</td>
                        <td className="px-4 py-3">{a.agent_name}</td>
                        <td className="px-4 py-3"><Mono>{a.tool}</Mono></td>
                        <td className="px-4 py-3"><DecisionBadge decision={a.decision.decision} icon /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>
          </section>
          <section className="min-w-0">
            <SectionHeading title="Activity Timeline" />
            <Panel className="p-4">
              {timeline.loading && !timeline.data ? <Loading /> : timeline.error ? <ErrorState message={timeline.error} onRetry={timeline.reload} /> : !timeline.data?.length ? <EmptyState title="Nothing yet" /> : (
                <ol className="space-y-4">
                  {timeline.data.slice(0, 5).map((t) => (
                    <li key={t.id} className="flex gap-3 border-b border-stone pb-4 last:border-0 last:pb-0">
                      <span className={`mt-2 h-2 w-2 shrink-0 rounded-full ${t.decision === 'ALLOW' ? 'bg-green-ink' : t.decision === 'BLOCK' ? 'bg-vermilion' : 'bg-amber-ink'}`} aria-hidden />
                      <div><p className="font-mono text-xs text-muted">{shortTime(t.ts)} · {t.title}</p><p className="text-sm">{t.detail}</p></div>
                    </li>
                  ))}
                </ol>
              )}
            </Panel>
          </section>
        </div>
      </PageBody>
    </>
  )
}
