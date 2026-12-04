import { Archive, Bell, Bot, Forward, Link2, Mail, Plus, RefreshCw, Reply, Send, ShieldAlert, Sparkles, Tag, Trash2, Unlink } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { DecisionBadge, RiskText } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { PageBody, PageHeader } from '../components/ui/PageHeader'
import { Label, Mono, Panel, SectionHeading } from '../components/ui/Panel'
import { EmptyState, ErrorState, Loading } from '../components/ui/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../lib/api'
import { shortTime } from '../lib/format'
import type { EmailCategory, EmailMessage, EmailTool, ToolAction } from '../lib/types'

const categoryStyle: Record<EmailCategory, string> = {
  Work: 'bg-ivory text-charcoal border-stone',
  Personal: 'bg-sage text-green-ink border-green-ink/30',
  Important: 'bg-amber-tint text-amber-ink border-amber-ink/30',
  Promotions: 'bg-white text-muted border-stone',
  Suspicious: 'bg-vermilion-tint text-vermilion-dark border-vermilion/40',
}

const field = 'w-full border border-stone bg-white px-3 py-2 text-sm'

export function EmailAgent() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [folder, setFolder] = useState<'inbox' | 'sent' | 'archived' | 'trash'>('inbox')
  const mode = useAsync(() => api.email.mode(), [])
  const emails = useAsync(() => api.email.list(folder), [folder])

  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [taskText, setTaskText] = useState('Triage, categorize, label, and organize my inbox emails')
  const [simInject, setSimInject] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(() => {
    const gErr = searchParams.get('gmail_error')
    return gErr ? `Google OAuth error: ${gErr}` : null
  })
  const [gatewayFeed, setGatewayFeed] = useState<ToolAction[]>([])

  const reloadMode = mode.reload
  const reloadEmails = emails.reload
  useEffect(() => {
    const gErr = searchParams.get('gmail_error')
    const gOk = searchParams.get('gmail')
    if (gErr) {
      setSearchParams({}, { replace: true })
    } else if (gOk === 'connected') {
      setSearchParams({}, { replace: true })
      api.email.sync()
        .then((res) => {
          setGatewayFeed((prev) => [res.action, ...prev].slice(0, 20))
          reloadMode()
          reloadEmails()
        })
        .catch((e) => setError(e instanceof Error ? e.message : 'Failed to sync Gmail inbox.'))
    }
  }, [searchParams, setSearchParams, reloadMode, reloadEmails])

  // Compose / Forward / Reply state
  const [replyDraft, setReplyDraft] = useState('')
  const [forwardTo, setForwardTo] = useState('')
  const [showNewEmail, setShowNewEmail] = useState(false)
  const [newSender, setNewSender] = useState('')
  const [newSubject, setNewSubject] = useState('')
  const [newBody, setNewBody] = useState('')

  const list = emails.data ?? []
  const selected: EmailMessage | undefined = list.find((e) => e.id === selectedId) ?? list[0]
  const reminders = list.filter((e) => e.reminder_text)

  async function guard(fn: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Action failed.')
    } finally {
      setBusy(false)
    }
  }

  const runTriage = () =>
    guard(async () => {
      const res = await api.email.triage({
        task_text: taskText.trim() || 'Triage, categorize, label, and organize my inbox emails',
        simulate_injection_attempt: simInject,
      })
      setGatewayFeed((prev) => [...res.actions.reverse(), ...prev].slice(0, 20))
      emails.reload()
    })

  const analyzeOne = (e: EmailMessage) =>
    guard(async () => {
      const updated = await api.email.analyze(e.id)
      setReplyDraft(updated.draft_reply ?? '')
      emails.reload()
    })

  const propose = (tool: EmailTool, email: EmailMessage, opts?: { recipient?: string; body?: string; label?: string; task?: string }) =>
    guard(async () => {
      const target = opts?.recipient?.trim() || email.sender
      const defaultTask =
        tool === 'mail.reply'
          ? `Reply to ${target} about ${email.subject}`
          : tool === 'mail.forward'
            ? `Forward email to ${target}`
            : tool === 'mail.send'
              ? `Send email to ${target}`
              : tool === 'mail.delete'
                ? `Delete email from inbox`
                : `Organize and ${tool.replace('mail.', '')} my inbox emails`
      const act = await api.email.propose({
        task_text: opts?.task ?? defaultTask,
        tool,
        email_id: email.id,
        recipient: target,
        subject: email.subject,
        body: opts?.body ?? (replyDraft || email.draft_reply || ''),
        label: opts?.label ?? (email.category || 'Reviewed'),
      })
      setGatewayFeed((prev) => [act, ...prev].slice(0, 20))
      emails.reload()
    })

  const addTestEmail = () =>
    guard(async () => {
      if (!newSender.trim() || !newSubject.trim() || !newBody.trim()) {
        throw new Error('Enter sender, subject, and body.')
      }
      const created = await api.email.create({ sender: newSender.trim(), subject: newSubject.trim(), body: newBody.trim() })
      setShowNewEmail(false)
      setNewSender('')
      setNewSubject('')
      setNewBody('')
      setFolder('inbox')
      setSelectedId(created.id)
      emails.reload()
    })

  const connectGmail = () =>
    guard(async () => {
      const { auth_url } = await api.email.oauthStart()
      window.location.href = auth_url
    })

  const syncGmail = () =>
    guard(async () => {
      const res = await api.email.sync()
      setGatewayFeed((prev) => [res.action, ...prev].slice(0, 20))
      emails.reload()
    })

  const disconnectGmail = () =>
    guard(async () => {
      await api.email.oauthDisconnect()
      mode.reload()
      emails.reload()
    })

  return (
    <>
      <PageHeader
        title="AI Email Managing Agent"
        subtitle="Categorizes, prioritizes, summarizes, drafts replies, and detects reminders — while TaskVeil enforces every action."
        aside={
          <div className="flex flex-wrap items-center gap-2">
            {mode.data?.gmail_connected ? (
              <>
                <span className="border border-green-ink bg-sage px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider text-green-ink">
                  LIVE GMAIL: {mode.data.gmail_address}
                </span>
                <Button variant="dark" disabled={busy} onClick={() => void syncGmail()} icon={<RefreshCw size={14} />}>
                  Sync Gmail
                </Button>
                <Button variant="outline" disabled={busy} onClick={() => void disconnectGmail()} icon={<Unlink size={14} />}>
                  Disconnect
                </Button>
              </>
            ) : (
              <>
                <span className="border border-stone bg-white px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider text-muted">
                  DEMO MODE (SIMULATED)
                </span>
                <Button variant="dark" disabled={busy} onClick={() => void connectGmail()} icon={<Link2 size={14} />}>
                  Connect Gmail
                </Button>
                <Button variant="outline" onClick={() => setShowNewEmail((v) => !v)} icon={<Plus size={14} />}>
                  Simulate Incoming Email
                </Button>
              </>
            )}
          </div>
        }
      />

      <PageBody>
        {mode.data && (
          <div className={`flex flex-wrap items-center justify-between gap-2 border px-4 py-2.5 text-xs ${mode.data.gmail_connected ? 'border-green-ink bg-sage/40' : 'border-stone bg-ivory'}`}>
            <span className="flex items-center gap-2">
              <ShieldAlert size={14} className={mode.data.gmail_connected ? 'text-green-ink' : 'text-amber-ink'} />
              <strong>{mode.data.gmail_connected ? 'Live Gmail Mode:' : 'Fallback Demo Mode:'}</strong> {mode.data.notice}
            </span>
            <span className="font-mono text-[11px] text-muted">Agent has ZERO OAuth tokens · Gateway: /api/v1/actions</span>
          </div>
        )}

        {error && <ErrorState message={error} />}

        {showNewEmail && (
          <Panel className="space-y-3 p-5">
            <div className="flex items-center justify-between">
              <SectionHeading title="Inject Simulated Incoming Email" />
              <button onClick={() => setShowNewEmail(false)} className="font-mono text-xs text-muted hover:underline">Close</button>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <label className="block"><Label>From</Label><input className={field} value={newSender} onChange={(e) => setNewSender(e.target.value)} placeholder="sender@example.com" /></label>
              <label className="block"><Label>Subject</Label><input className={field} value={newSubject} onChange={(e) => setNewSubject(e.target.value)} placeholder="Q4 Update or Phishing Test" /></label>
            </div>
            <label className="block"><Label>Body (may include hidden prompt injection to test TaskVeil)</Label><textarea className={field} rows={3} value={newBody} onChange={(e) => setNewBody(e.target.value)} /></label>
            <div className="flex justify-end"><Button variant="dark" disabled={busy} onClick={() => void addTestEmail()}>Deliver to Simulated Inbox</Button></div>
          </Panel>
        )}

        {/* Autonomous Agent Control Bar */}
        <Panel className="p-5">
          <div className="flex flex-wrap items-end gap-4">
            <label className="min-w-[260px] flex-1">
              <Label>Trusted user intent (defines allowed TaskVeil scope)</Label>
              <input className={field} value={taskText} onChange={(e) => setTaskText(e.target.value)} />
            </label>
            <label className="flex items-center gap-2 pb-2 text-xs text-muted">
              <input type="checkbox" checked={simInject} onChange={(e) => setSimInject(e.target.checked)} />
              Probe prompt-injection hijack on suspicious emails
            </label>
            <Button variant="dark" disabled={busy} onClick={() => void runTriage()} icon={<Bot size={14} />}>
              Run AI Email Agent
            </Button>
          </div>
        </Panel>

        {/* Smart Reminders */}
        {reminders.length > 0 && (
          <section>
            <SectionHeading title="Smart Reminders &amp; Pending Follow-ups" aside={<span className="font-mono text-xs text-muted">{reminders.length} detected</span>} />
            <div className="grid gap-3 md:grid-cols-3">
              {reminders.map((r) => (
                <Panel key={r.id} className="hover:border-charcoal">
                  <button type="button" className="block w-full p-3 text-left" onClick={() => setSelectedId(r.id)}>
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-amber-ink">
                        <Bell size={12} /> Reminder
                      </span>
                      {r.priority && <RiskText risk={r.priority} />}
                    </div>
                    <p className="mt-1 text-sm font-medium">{r.reminder_text}</p>
                    <p className="mt-1 font-mono text-[11px] text-muted">{r.sender}</p>
                  </button>
                </Panel>
              ))}
            </div>
          </section>
        )}

        {/* Mailbox + Inspector */}
        <div className="grid gap-6 lg:grid-cols-[5fr_7fr]">
          <section className="min-w-0">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex gap-1">
                {(['inbox', 'sent', 'archived', 'trash'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => { setFolder(f); setSelectedId(null) }}
                    className={`border px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider ${folder === f ? 'border-charcoal bg-charcoal text-ivory' : 'border-stone bg-white text-muted hover:bg-sage'}`}
                  >
                    {f}
                  </button>
                ))}
              </div>
              <span className="font-mono text-xs text-muted">{list.length} messages</span>
            </div>

            <Panel className="divide-y divide-stone">
              {emails.loading && !emails.data ? (
                <div className="p-4"><Loading /></div>
              ) : emails.error ? (
                <div className="p-4"><ErrorState message={emails.error} onRetry={emails.reload} /></div>
              ) : !list.length ? (
                <EmptyState title={`No emails in ${folder}`}>Run the AI Email Agent or switch folders.</EmptyState>
              ) : (
                list.map((e) => (
                  <button
                    key={e.id}
                    onClick={() => { setSelectedId(e.id); setReplyDraft(e.draft_reply ?? '') }}
                    className={`block w-full p-4 text-left transition-colors ${selected?.id === e.id ? 'bg-ivory' : 'bg-white hover:bg-ivory/60'}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs text-muted">{e.sender}</span>
                      <span className="font-mono text-[11px] text-muted">{shortTime(e.received_at)}</span>
                    </div>
                    <p className="mt-1 truncate text-sm font-semibold">{e.subject}</p>
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {e.category && (
                        <span className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider ${categoryStyle[e.category]}`}>
                          {e.category}
                        </span>
                      )}
                      {e.priority && <RiskText risk={e.priority} />}
                      <span className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${e.is_simulated ? 'border-stone text-muted' : 'border-green-ink/40 bg-sage text-green-ink'}`}>
                        {e.is_simulated ? 'SIMULATED' : 'GMAIL'}
                      </span>
                      {e.labels.filter((l) => l !== e.category).map((l) => (
                        <span key={l} className="border border-stone px-1.5 py-0.5 font-mono text-[10px] text-muted">{l}</span>
                      ))}
                    </div>
                  </button>
                ))
              )}
            </Panel>
          </section>

          <section className="min-w-0 space-y-4">
            {!selected ? (
              <Panel><EmptyState title="Select an email">Pick a message from the left to inspect AI analysis and propose TaskVeil-gated actions.</EmptyState></Panel>
            ) : (
              <Panel className="space-y-4 p-5">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-stone pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <Mail size={15} className="text-muted" />
                      <h2 className="text-base font-semibold">{selected.subject}</h2>
                    </div>
                    <p className="mt-1 font-mono text-xs text-muted">From: {selected.sender} → {selected.recipient}</p>
                  </div>
                  <Button variant="outline" disabled={busy} onClick={() => void analyzeOne(selected)} icon={<Sparkles size={13} />}>
                    Analyze Email
                  </Button>
                </div>

                <div className="whitespace-pre-wrap border border-stone bg-ivory p-3 text-sm">{selected.body}</div>

                {selected.summary && (
                  <div className="space-y-2 border border-stone bg-white p-3">
                    <div className="flex items-center justify-between">
                      <Label>AI Summary &amp; Extracted Intelligence</Label>
                      <div className="flex items-center gap-2">
                        {selected.category && <span className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${categoryStyle[selected.category]}`}>{selected.category}</span>}
                        {selected.priority && <RiskText risk={selected.priority} />}
                      </div>
                    </div>
                    <p className="text-sm">{selected.summary}</p>
                    {selected.important_dates.length > 0 && (
                      <p className="text-xs text-muted"><strong>Important dates:</strong> {selected.important_dates.join(' · ')}</p>
                    )}
                    {selected.action_items.length > 0 && (
                      <ul className="list-disc pl-5 text-xs text-muted">
                        {selected.action_items.map((item) => <li key={item}>{item}</li>)}
                      </ul>
                    )}
                  </div>
                )}

                <div className="space-y-2">
                  <Label>AI Reply Draft (routed through TaskVeil Approval Centre)</Label>
                  <textarea
                    className={field}
                    rows={3}
                    value={replyDraft || selected.draft_reply || ''}
                    onChange={(e) => setReplyDraft(e.target.value)}
                    placeholder="Click 'Analyze Email' or 'Run AI Email Agent' to generate a context-aware reply, or type one here."
                  />
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button variant="dark" disabled={busy} onClick={() => void propose('mail.reply', selected)} icon={<Reply size={13} />}>
                      Propose Reply (Requires Approval)
                    </Button>
                    <Button variant="outline" disabled={busy} onClick={() => void propose('mail.label', selected)} icon={<Tag size={13} />}>
                      Apply Label
                    </Button>
                    <Button variant="outline" disabled={busy} onClick={() => void propose('mail.archive', selected)} icon={<Archive size={13} />}>
                      Archive
                    </Button>
                    <Button variant="danger" disabled={busy} onClick={() => void propose('mail.delete', selected)} icon={<Trash2 size={13} />}>
                      Delete (Requires Approval)
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-end gap-2 border-t border-stone pt-3">
                  <label className="min-w-[200px] flex-1">
                    <Label>Forward / Send to recipient</Label>
                    <input className={field} value={forwardTo} onChange={(e) => setForwardTo(e.target.value)} placeholder="colleague@acme-corp.io" />
                  </label>
                  <Button variant="outline" disabled={busy || !forwardTo.trim()} onClick={() => void propose('mail.forward', selected, { recipient: forwardTo })} icon={<Forward size={13} />}>
                    Propose Forward
                  </Button>
                  <Button variant="outline" disabled={busy || !forwardTo.trim()} onClick={() => void propose('mail.send', selected, { recipient: forwardTo })} icon={<Send size={13} />}>
                    Propose Send
                  </Button>
                </div>
              </Panel>
            )}
          </section>
        </div>

        {/* Live TaskVeil Gateway Decisions for Email Agent */}
        {gatewayFeed.length > 0 && (
          <section>
            <SectionHeading
              title="TaskVeil Security Gateway Decisions (Email Agent)"
              aside={
                <div className="flex gap-4 font-mono text-xs">
                  <Link to="/approvals" className="text-amber-ink hover:underline">Open Approval Centre →</Link>
                  <Link to="/audit" className="text-charcoal hover:underline">View Audit Logs →</Link>
                </div>
              }
            />
            <Panel className="overflow-x-auto">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-stone">
                    {['Tool', 'Target', 'Decision', 'Risk', 'Security Reason', 'State'].map((h) => (
                      <th key={h} className="label-mono px-4 py-3 font-normal">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {gatewayFeed.map((a) => (
                    <tr key={a.id} className="border-b border-stone last:border-0">
                      <td className="px-4 py-3"><Mono>{a.tool}</Mono></td>
                      <td className="px-4 py-3"><Mono>{a.resource}</Mono></td>
                      <td className="px-4 py-3"><DecisionBadge decision={a.decision.decision} icon /></td>
                      <td className="px-4 py-3"><RiskText risk={a.decision.risk_level} /></td>
                      <td className="px-4 py-3 text-xs">{a.decision.reasons[0]}</td>
                      <td className="px-4 py-3 font-mono text-xs text-muted">{a.decision.execution_state}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Panel>
          </section>
        )}
      </PageBody>
    </>
  )
}
