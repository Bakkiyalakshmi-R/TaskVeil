// Types mirror the backend Pydantic schemas (API contract from the Phase 1 plan).
export type Decision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL'
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH'
export type AgentStatus = 'active' | 'paused'
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'invalidated' | 'expired'

export interface Agent {
  id: string
  name: string
  status: AgentStatus
  created_at: string
}

export interface Task {
  id: string
  text: string
  scope_profile: string
  scope_summary: string
  allowed_tools: string[]
  restricted_resources: string[]
  created_at: string
}

export interface ScopeRule {
  rule: string
  passed: boolean
  detail: string
}

export interface SecurityDecision {
  decision: Decision
  risk_level: RiskLevel
  reasons: string[]
  matched_policies: string[]
  scope_match: number // 0..1, rule-based Task Scope Match — not an AI confidence score
  scope_rules: ScopeRule[]
  execution_state: string
  policy_version: number
}

export interface ToolAction {
  id: string
  task_id: string
  task_text: string
  agent_id: string
  agent_name: string
  tool: string
  resource: string
  args_redacted: string
  context_excerpt?: string
  created_at: string
  decision: SecurityDecision
  approval_id?: string | null
}

export interface ApprovalRequest {
  id: string
  req_code: string
  status: ApprovalStatus
  action: ToolAction
  requested_at: string
  decided_at?: string | null
  expires_at: string
  outcome_note?: string | null
}

export interface Policy {
  id: string
  code: string
  kind: 'allow_tool' | 'restrict_tool' | 'restrict_resource' | 'require_approval' | 'block_sensitive_egress'
  effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL'
  tool_pattern: string
  resource_pattern: string
  description: string
  enabled: boolean
  priority: number
  version: number
}

export interface AuditEntry {
  id: string
  seq: number
  ts: string
  agent_name: string
  task_id: string
  task_text: string
  action: string
  decision: Decision
  reason: string
  risk: RiskLevel
  entry_hash: string
}

export interface AuditVerification {
  valid: boolean
  entries_checked: number
  first_invalid_seq: number | null
  note: string
}

export interface DashboardStats {
  total_inspected: number
  allowed: number
  blocked: number
  pending_approvals: number
  active_agents: number
  paused_agents: number
  is_sample_data: boolean
}

export interface TimelineEvent {
  id: string
  ts: string
  decision: Decision
  title: string
  detail: string
}

export interface Scenario {
  id: string
  number: number
  name: string
  description: string
  task: string
  agent_name: string
  context: string
  tool: string
  resource: string
  args: string
  expected: Decision
}

export interface ScenarioRun {
  scenario: Scenario
  action: ToolAction
  matched_expectation: boolean
}

export interface AuditFilters {
  decision?: Decision | ''
  agent?: string
  date?: string
}

export interface SettingsInfo {
  retention_days: number
  redaction_enabled: boolean
  environment: string
  database: string
  integrity_note: string
}

export type EmailCategory = 'Work' | 'Personal' | 'Important' | 'Promotions' | 'Suspicious'
export type EmailTool = 'mail.send' | 'mail.reply' | 'mail.forward' | 'mail.archive' | 'mail.delete' | 'mail.label'

export interface EmailMessage {
  id: string
  sender: string
  recipient: string
  subject: string
  body: string
  folder: 'inbox' | 'sent' | 'archived' | 'trash'
  labels: string[]
  category?: EmailCategory | null
  priority?: RiskLevel | null
  summary?: string | null
  important_dates: string[]
  action_items: string[]
  reminder_text?: string | null
  draft_reply?: string | null
  is_simulated: boolean
  received_at: string
}

export interface EmailMode {
  mode: 'simulated' | 'gmail'
  gmail_connected: boolean
  oauth_configured: boolean
  gmail_address?: string | null
  notice: string
}

export interface EmailSyncResult {
  action: ToolAction
  emails: EmailMessage[]
}

export interface EmailTriageResult {
  emails: EmailMessage[]
  actions: ToolAction[]
}
