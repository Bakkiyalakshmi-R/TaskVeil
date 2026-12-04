import type {
  Agent, ApprovalRequest, AuditEntry, AuditFilters, AuditVerification,
  DashboardStats, EmailMessage, EmailMode, EmailSyncResult, EmailTool, EmailTriageResult,
  Policy, Scenario, ScenarioRun, SettingsInfo, Task,
  TimelineEvent, ToolAction,
} from './types'

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') || '/api/v1'
const SESSION_KEY = 'taskveil.session'

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

/** The demo session id isolates each visitor's data (see Phase 1 plan: public-demo safeguards). */
export function getSessionId(): string | null {
  try { return localStorage.getItem(SESSION_KEY) } catch { return null }
}
function setSessionId(id: string) {
  try { localStorage.setItem(SESSION_KEY, id) } catch { /* private mode: session lives only for this page load */ }
}

let sessionPromise: Promise<string> | null = null
async function ensureSession(): Promise<string> {
  const existing = getSessionId()
  if (existing) return existing
  sessionPromise ??= fetch(`${BASE}/sessions`, { method: 'POST' })
    .then(async (r) => {
      if (!r.ok) throw new ApiError('Could not start a demo session.', r.status)
      const body = (await r.json()) as { id: string }
      setSessionId(body.id)
      return body.id
    })
    .finally(() => { sessionPromise = null })
  return sessionPromise
}

function clearSession() {
  try { localStorage.removeItem(SESSION_KEY) } catch { /* ignore */ }
}

async function request<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  let res: Response
  try {
    const session = await ensureSession()
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { 'Content-Type': 'application/json', 'X-Session-Id': session, ...(init.headers ?? {}) },
    })
  } catch (e) {
    if (e instanceof ApiError) throw e
    throw new ApiError('Cannot reach the TaskVeil API. Is the backend running?', 0)
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`
    let code: string | undefined
    try {
      const body = await res.json()
      code = body?.error?.code
      message = body?.error?.message ?? body?.detail ?? message
    } catch { /* non-JSON error body */ }
    // The demo session expired or was purged: start a fresh one and retry once.
    if (res.status === 401 && code === 'session_invalid' && !retried) {
      clearSession()
      return request<T>(path, init, true)
    }
    throw new ApiError(typeof message === 'string' ? message : JSON.stringify(message), res.status)
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T)
}

const qs = (params: Record<string, string | undefined>) => {
  const p = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => v && p.set(k, v))
  const s = p.toString()
  return s ? `?${s}` : ''
}
const json = (method: string, body?: unknown): RequestInit => ({ method, body: body === undefined ? undefined : JSON.stringify(body) })

export const api = {
  dashboard: {
    stats: () => request<DashboardStats>('/dashboard/stats'),
    timeline: () => request<TimelineEvent[]>('/dashboard/timeline'),
  },
  agents: {
    list: () => request<Agent[]>('/agents'),
    setStatus: (id: string, status: 'active' | 'paused') => request<Agent>(`/agents/${id}`, json('PATCH', { status })),
  },
  tasks: {
    create: (text: string) => request<Task>('/tasks', json('POST', { text })),
  },
  actions: {
    list: () => request<ToolAction[]>('/actions'),
    get: (id: string) => request<ToolAction>(`/actions/${id}`),
    submit: (body: { task_id: string; agent_id: string; tool: string; resource: string; args?: string; context?: string }) =>
      request<ToolAction>('/actions', json('POST', body)),
  },
  approvals: {
    list: (status?: string) => request<ApprovalRequest[]>(`/approvals${qs({ status })}`),
    approve: (id: string) => request<ApprovalRequest>(`/approvals/${id}/approve`, json('POST')),
    reject: (id: string) => request<ApprovalRequest>(`/approvals/${id}/reject`, json('POST')),
  },
  policies: {
    list: () => request<Policy[]>('/policies'),
    update: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'description' | 'effect'>>) =>
      request<Policy>(`/policies/${id}`, json('PATCH', patch)),
    create: (p: Pick<Policy, 'kind' | 'effect' | 'tool_pattern' | 'resource_pattern' | 'description'>) =>
      request<Policy>('/policies', json('POST', p)),
    remove: (id: string) => request<void>(`/policies/${id}`, json('DELETE')),
  },
  audit: {
    list: (f: AuditFilters) => request<AuditEntry[]>(`/audit${qs({ decision: f.decision || undefined, agent: f.agent || undefined, date: f.date || undefined })}`),
    verify: () => request<AuditVerification>('/audit/verify'),
  },
  scenarios: {
    list: () => request<Scenario[]>('/scenarios'),
    run: (id: string) => request<ScenarioRun>(`/scenarios/${id}/run`, json('POST')),
    runAll: () => request<ScenarioRun[]>('/scenarios/run-all', json('POST')),
  },
  settings: {
    info: () => request<SettingsInfo>('/settings'),
    resetDemo: () => request<void>('/settings/reset-demo', json('POST', { confirm: true })),
    clearAudit: () => request<void>('/settings/clear-audit', json('POST', { confirm: true })),
  },
  email: {
    mode: () => request<EmailMode>('/email/mode'),
    oauthStart: () => request<{ auth_url: string }>(`/email/oauth/start?frontend_origin=${encodeURIComponent(window.location.origin)}`),
    oauthDisconnect: () => request<void>('/email/oauth/disconnect', json('POST')),
    sync: () => request<EmailSyncResult>('/email/sync', json('POST')),
    list: (folder?: string) => request<EmailMessage[]>(`/email/messages${qs({ folder })}`),
    create: (body: { sender: string; subject: string; body: string }) => request<EmailMessage>('/email/messages', json('POST', body)),
    analyze: (id: string) => request<EmailMessage>(`/email/analyze/${id}`, json('POST')),
    triage: (body: { task_text?: string; email_ids?: string[]; simulate_injection_attempt?: boolean }) =>
      request<EmailTriageResult>('/email/triage', json('POST', body)),
    propose: (body: {
      task_text: string
      tool: EmailTool
      email_id?: string
      recipient?: string
      subject?: string
      body?: string
      label?: string
    }) => request<ToolAction>('/email/propose', json('POST', body)),
  },
}
