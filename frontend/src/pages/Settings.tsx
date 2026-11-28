import { useState } from 'react'
import { Confirm } from '../components/ui/Confirm'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Label, Mono, Panel } from '../components/ui/Panel'
import { ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'

type Pending = 'reset' | 'clear' | null

export function SettingsPage() {
  const info = useAsync(() => api.settings.info(), [])
  const [pending, setPending] = useState<Pending>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null)

  async function confirm() {
    if (!pending) return
    setBusy(true); setMsg(null)
    try {
      if (pending === 'reset') await api.settings.resetDemo(); else await api.settings.clearAudit()
      setMsg({ tone: 'ok', text: pending === 'reset' ? 'Demo data was reset to the seeded sample state.' : 'Audit logs were cleared. A new chain starts with the next decision.' })
      info.reload()
    } catch (e) { setMsg({ tone: 'err', text: e instanceof Error ? e.message : 'Request failed.' }) } finally { setBusy(false); setPending(null) }
  }

  const i = info.data
  return (
    <>
      <PageHeader title="Settings" subtitle="Minimal controls for this demo environment." />
      <PageBody>
        <div aria-live="polite">{msg && (msg.tone === 'err' ? <ErrorState message={msg.text} /> : <p className="border border-green-ink bg-sage px-4 py-3 text-green-ink">{msg.text}</p>)}</div>
        <Panel className="p-6">
          <h2 className="mb-4 text-[17px] font-semibold">Audit retention</h2>
          {info.loading && !i ? <Loading /> : info.error ? <ErrorState message={info.error} onRetry={info.reload} /> : i && (
            <dl className="grid gap-4 sm:grid-cols-3">
              <div><Label>Retention</Label><Mono>{i.retention_days} days</Mono></div>
              <div><Label>Redaction</Label><Mono>{i.redaction_enabled ? 'On' : 'Off'}</Mono></div>
              <div><Label>Database</Label><Mono>{i.database}</Mono></div>
              <div className="sm:col-span-3"><Label>Integrity</Label><p className="text-sm">{i.integrity_note}</p></div>
            </dl>
          )}
        </Panel>
        <Panel className="p-6">
          <h2 className="mb-1 text-[17px] font-semibold">Demo data</h2>
          <p className="mb-4 text-sm text-muted">These actions affect only your demo session.</p>
          <div className="flex flex-wrap gap-3">
            <Button variant="outline" onClick={() => setPending('reset')}>Reset demo data</Button>
            <Button variant="danger" onClick={() => setPending('clear')}>Clear audit logs</Button>
          </div>
        </Panel>
      </PageBody>
      {pending && (
        <Confirm busy={busy} onCancel={() => setPending(null)} onConfirm={() => void confirm()}
          title={pending === 'reset' ? 'Reset demo data?' : 'Clear all audit logs?'}
          body={pending === 'reset' ? 'This deletes your tasks, actions, approvals and audit entries and restores the seeded sample state.' : 'This permanently deletes every audit entry in your session. The integrity chain restarts empty. This cannot be undone.'}
          confirmLabel={pending === 'reset' ? 'Reset' : 'Clear logs'} />
      )}
    </>
  )
}
