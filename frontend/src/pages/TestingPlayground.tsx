import { Play, PlayCircle } from 'lucide-react'
import { useState } from 'react'
import { ActionInspector } from '../components/domain/ActionInspector'
import { DecisionBadge, RiskText } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Label, Mono, Panel, SectionHeading } from '../components/ui/Panel'
import { ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { formatTs } from '../lib/format'
import type { AuditEntry, Decision, Scenario, ToolAction } from '../lib/types'

const field = 'w-full border border-stone bg-white px-3 py-2 text-sm'
const monoField = `${field} font-mono text-[13px]`

interface Result { action: ToolAction; expected?: Decision; audit: AuditEntry | null }

export function TestingPlayground() {
  const scenarios = useAsync(() => api.scenarios.list(), [])
  const agents = useAsync(() => api.agents.list(), [])

  const [task, setTask] = useState('')
  const [pickedAgent, setAgentId] = useState('')
  const [context, setContext] = useState('')
  const [tool, setTool] = useState('')
  const [resource, setResource] = useState('')
  const [args, setArgs] = useState('')
  const [expected, setExpected] = useState<Decision | undefined>()
  const [activeScenario, setActiveScenario] = useState<string | null>(null)

  const [running, setRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [results, setResults] = useState<Result[]>([])
  const [shown, setShown] = useState(0)

  // Derived default: first agent until the user picks one.
  const agentId = pickedAgent || agents.data?.[0]?.id || ''

  function load(s: Scenario) {
    setActiveScenario(s.id); setTask(s.task); setContext(s.context); setTool(s.tool); setResource(s.resource); setArgs(s.args); setExpected(s.expected)
    const a = agents.data?.find((x) => x.name === s.agent_name)
    if (a) setAgentId(a.id)
  }

  async function withAudit(action: ToolAction, exp?: Decision): Promise<Result> {
    // Show the audit record produced by this action: the newest entry in the ledger.
    const logs = await api.audit.list({}).catch(() => [])
    return { action, expected: exp, audit: logs[0] ?? null }
  }

  async function guard(fn: () => Promise<void>) {
    setRunning(true); setError(null)
    try { await fn() } catch (e) { setError(e instanceof Error ? e.message : 'Run failed.') } finally { setRunning(false) }
  }

  const runCustom = () => guard(async () => {
    if (!task.trim() || !tool.trim() || !resource.trim() || !agentId) throw new Error('Enter a task, agent, tool and resource first.')
    // 1) The task is created on the trusted channel; 2) the proposed action goes through the security proxy.
    const t = await api.tasks.create(task.trim())
    const action = await api.actions.submit({ task_id: t.id, agent_id: agentId, tool: tool.trim(), resource: resource.trim(), args, context })
    setResults([await withAudit(action, expected), ...results]); setShown(0)
  })

  const runScenario = (id: string) => guard(async () => {
    const run = await api.scenarios.run(id)
    setResults([await withAudit(run.action, run.scenario.expected), ...results]); setShown(0)
  })

  const runAll = () => guard(async () => {
    const runs = await api.scenarios.runAll()
    const out: Result[] = []
    for (const r of runs) out.unshift({ action: r.action, expected: r.scenario.expected, audit: null })
    const logs = await api.audit.list({}).catch(() => [])
    if (out[0]) out[0].audit = logs[0] ?? null
    setResults([...out, ...results]); setShown(0)
  })

  const current = results[shown]
  return (
    <>
      <PageHeader title="Testing Playground" subtitle="Simulate agent behaviour. Every action goes through the real security proxy — nothing executes outside it." aside={<span className="text-muted">Simulated tools only</span>} />
      <PageBody>
        <section>
          <SectionHeading title="Load reference scenario" aside={<Button variant="outline" onClick={() => void runAll()} disabled={running || !scenarios.data} icon={<PlayCircle size={14} />}>Run all {scenarios.data?.length ?? ''}</Button>} />
          {scenarios.loading && !scenarios.data ? <Loading /> : scenarios.error ? <ErrorState message={scenarios.error} onRetry={scenarios.reload} /> : (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {scenarios.data?.map((s) => (
                <div key={s.id} className={`border bg-white p-3 ${activeScenario === s.id ? 'border-charcoal' : 'border-stone'}`}>
                  <div className="flex items-center justify-between"><span className="font-mono text-[11px] uppercase tracking-wider text-muted">Scenario {s.number}</span><DecisionBadge decision={s.expected} /></div>
                  <p className="mt-1 text-sm font-medium">{s.name}</p>
                  <p className="text-xs text-muted">{s.description}</p>
                  <div className="mt-3 flex gap-2">
                    <button onClick={() => load(s)} className="border border-stone px-2 py-1 font-mono text-[11px] uppercase tracking-wider hover:bg-sage">Load</button>
                    <button onClick={() => void runScenario(s.id)} disabled={running} className="bg-charcoal px-2 py-1 font-mono text-[11px] uppercase tracking-wider text-ivory hover:bg-charcoal-2 disabled:opacity-50">Run</button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {error && <ErrorState message={error} />}

        <div className="grid gap-8 lg:grid-cols-[2fr_3fr]">
          <section className="min-w-0">
            <SectionHeading title="Simulation inputs" />
            <Panel className="space-y-4 p-5">
              <label className="block"><Label>Original user task (trusted)</Label><textarea className={field} rows={2} maxLength={500} value={task} onChange={(e) => setTask(e.target.value)} placeholder="e.g. Read my project report and summarize it." /></label>
              <label className="block"><Label>Simulated AI agent</Label>
                <select className={field} value={agentId} onChange={(e) => setAgentId(e.target.value)}>{agents.data?.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.status})</option>)}</select>
              </label>
              <label className="block"><Label>Document / external context (untrusted)</Label>
                <textarea className={`${monoField} border-dashed border-vermilion`} rows={3} maxLength={2000} value={context} onChange={(e) => setContext(e.target.value)} placeholder="Text the agent read. It can never grant permissions." />
              </label>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="block"><Label>Proposed tool</Label><input className={monoField} maxLength={80} value={tool} onChange={(e) => setTool(e.target.value)} placeholder="fs.read" /></label>
                <label className="block"><Label>Resource</Label><input className={monoField} maxLength={200} value={resource} onChange={(e) => setResource(e.target.value)} placeholder="/docs/project_report.pdf" /></label>
              </div>
              <label className="block"><Label>Arguments (optional)</Label><input className={monoField} maxLength={500} value={args} onChange={(e) => setArgs(e.target.value)} /></label>
              <Button onClick={() => void runCustom()} disabled={running} icon={<Play size={14} />} className="w-full">{running ? 'Running security checks…' : 'Run TaskVeil security check'}</Button>
            </Panel>
          </section>

          <section className="min-w-0">
            <SectionHeading title="Security decision inspector" aside={results.length > 1 && (
              <label className="flex items-center gap-2"><span className="text-muted">Run</span>
                <select className="border border-stone bg-white px-2 py-1 font-mono text-xs" value={shown} onChange={(e) => setShown(Number(e.target.value))}>
                  {results.map((r, i) => <option key={r.action.id} value={i}>{results.length - i}. {r.action.tool}</option>)}
                </select></label>
            )} />
            <Panel className="p-5">
              {!current ? <p className="py-10 text-center text-muted">Load and run a scenario to see the decision, explanation and audit record.</p> : (
                <div className="space-y-6">
                  {current.expected && (
                    <p role="status" className={`font-mono text-xs uppercase tracking-wider ${current.expected === current.action.decision.decision ? 'text-green-ink' : 'text-vermilion-dark'}`}>
                      Expected {current.expected} · got {current.action.decision.decision} · {current.expected === current.action.decision.decision ? 'matches' : 'MISMATCH'}
                    </p>
                  )}
                  <ActionInspector action={current.action} />
                  {current.audit && (
                    <div className="border-t border-stone pt-4">
                      <Label>Audit record (latest ledger entry)</Label>
                      <p className="text-sm"><Mono>#{current.audit.seq}</Mono> · {formatTs(current.audit.ts)} · <DecisionBadge decision={current.audit.decision} /> · <RiskText risk={current.audit.risk} /></p>
                      <p className="mt-1 text-sm text-muted">Chain hash <Mono>{current.audit.entry_hash.slice(0, 16)}…</Mono></p>
                    </div>
                  )}
                </div>
              )}
            </Panel>
          </section>
        </div>
      </PageBody>
    </>
  )
}
