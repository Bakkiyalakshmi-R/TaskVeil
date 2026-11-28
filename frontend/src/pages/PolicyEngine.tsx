import { Plus, Trash2 } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { DecisionBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Label, Mono, Panel, SectionHeading } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import type { Policy } from '../lib/types'

const kinds: Policy['kind'][] = ['allow_tool', 'restrict_tool', 'restrict_resource', 'require_approval', 'block_sensitive_egress']
const effects: Policy['effect'][] = ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL']
const field = 'w-full border border-stone bg-white px-3 py-2 font-mono text-[13px]'

export function PolicyEngine() {
  const policies = useAsync(() => api.policies.list(), [])
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [form, setForm] = useState({ kind: 'restrict_resource' as Policy['kind'], effect: 'BLOCK' as Policy['effect'], tool_pattern: '*', resource_pattern: '', description: '' })

  async function run(fn: () => Promise<unknown>) {
    setBusy(true); setErr(null)
    try { await fn(); policies.reload() } catch (e) { setErr(e instanceof Error ? e.message : 'Request failed.') } finally { setBusy(false) }
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    void run(async () => { await api.policies.create(form); setForm({ ...form, resource_pattern: '', description: '' }) })
  }

  const list = policies.data ?? []
  return (
    <>
      <PageHeader title="Policy Engine" subtitle="Rules that bound what any task can do. Untrusted content can never edit them." />
      <PageBody>
        <section>
          <SectionHeading title="How authority works" />
          <div className="grid gap-4 md:grid-cols-3">
            <Panel className="p-4"><Label>Original task scope</Label><p className="font-medium">Derived from the user’s own task text</p><p className="mt-1 text-sm text-muted">The task is mapped to a scope profile by deterministic rules. It is the only source of task permissions.</p></Panel>
            <Panel className="p-4"><Label>Policies (below)</Label><p className="font-medium">Deny overrides allow</p><p className="mt-1 text-sm text-muted">Restricted resources are hard blocks; sensitive egress is blocked; external actions require human approval.</p></Panel>
            <Panel className="p-4"><Label>Untrusted content</Label><p className="font-medium">Evidence only, never authority</p><p className="mt-1 text-sm text-muted">Text found in documents, emails or pages can raise risk but cannot widen permissions.</p></Panel>
          </div>
        </section>

        <section>
          <SectionHeading title="Active Enforcement Rules" aside={<span className="text-muted">Changes apply to new actions immediately</span>} />
          {err && <ErrorState message={err} />}
          {policies.loading && !policies.data ? <Loading /> : policies.error ? <ErrorState message={policies.error} onRetry={policies.reload} /> : !list.length ? <Panel><EmptyState title="No policies" /></Panel> : (
            <Panel className="overflow-x-auto">
              <table className="w-full text-left">
                <thead><tr className="border-b border-stone">{['Rule', 'Applies to', 'Effect', 'Enabled', ''].map((h) => <th key={h} className="label-mono px-4 py-3 font-normal">{h}</th>)}</tr></thead>
                <tbody>
                  {list.map((p) => (
                    <tr key={p.id} className="border-b border-stone last:border-0 align-top">
                      <td className="px-4 py-3"><Mono>{p.code}</Mono><p className="text-sm">{p.description}</p></td>
                      <td className="px-4 py-3"><Mono>{p.tool_pattern}</Mono><br /><Mono className="text-muted">{p.resource_pattern}</Mono></td>
                      <td className="px-4 py-3"><DecisionBadge decision={p.effect} /></td>
                      <td className="px-4 py-3">
                        <input type="checkbox" className="h-4 w-4 accent-charcoal" checked={p.enabled} disabled={busy} aria-label={`Toggle ${p.code}`}
                          onChange={(e) => void run(() => api.policies.update(p.id, { enabled: e.target.checked }))} />
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button aria-label={`Delete ${p.code}`} disabled={busy} className="p-1 text-muted hover:text-vermilion-dark" onClick={() => void run(() => api.policies.remove(p.id))}><Trash2 size={16} /></button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Panel>
          )}
        </section>

        <section>
          <SectionHeading title="Add a rule" />
          <Panel className="p-4">
            <form onSubmit={submit} className="grid gap-4 md:grid-cols-2">
              <label><Label>Kind</Label><select className={field} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as Policy['kind'] })}>{kinds.map((k) => <option key={k}>{k}</option>)}</select></label>
              <label><Label>Effect</Label><select className={field} value={form.effect} onChange={(e) => setForm({ ...form, effect: e.target.value as Policy['effect'] })}>{effects.map((k) => <option key={k}>{k}</option>)}</select></label>
              <label><Label>Tool pattern</Label><input required maxLength={80} className={field} value={form.tool_pattern} onChange={(e) => setForm({ ...form, tool_pattern: e.target.value })} placeholder="e.g. mail.send or *" /></label>
              <label><Label>Resource pattern</Label><input required maxLength={160} className={field} value={form.resource_pattern} onChange={(e) => setForm({ ...form, resource_pattern: e.target.value })} placeholder="e.g. secret://vault/*" /></label>
              <label className="md:col-span-2"><Label>Description</Label><input required maxLength={200} className={field} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
              <div className="md:col-span-2"><Button type="submit" disabled={busy} icon={<Plus size={14} />}>Add rule</Button></div>
            </form>
          </Panel>
        </section>
      </PageBody>
    </>
  )
}
