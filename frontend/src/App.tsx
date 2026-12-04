import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { AppShell } from './components/layout/AppShell'
import { AgentMonitoring } from './pages/AgentMonitoring'
import { ApprovalCentre } from './pages/ApprovalCentre'
import { AuditLogs } from './pages/AuditLogs'
import { EmailAgent } from './pages/EmailAgent'
import { NotFound } from './pages/NotFound'
import { Overview } from './pages/Overview'
import { PolicyEngine } from './pages/PolicyEngine'
import { SettingsPage } from './pages/Settings'
import { TestingPlayground } from './pages/TestingPlayground'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<Overview />} />
          <Route path="monitoring" element={<AgentMonitoring />} />
          <Route path="policies" element={<PolicyEngine />} />
          <Route path="approvals" element={<ApprovalCentre />} />
          <Route path="email" element={<EmailAgent />} />
          <Route path="audit" element={<AuditLogs />} />
          <Route path="playground" element={<TestingPlayground />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
