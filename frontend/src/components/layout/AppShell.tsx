import { ClipboardCheck, Eye, FlaskConical, LayoutGrid, Mail, Menu, ScrollText, Settings, ShieldCheck, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { api } from '../../lib/api'

const nav = [
  { to: '/', label: 'Overview', icon: LayoutGrid, end: true },
  { to: '/monitoring', label: 'Agent Monitoring', icon: Eye },
  { to: '/policies', label: 'Policy Engine', icon: ShieldCheck },
  { to: '/approvals', label: 'Approval Centre', icon: ClipboardCheck, badge: true },
  { to: '/email', label: 'Email Agent', icon: Mail },
  { to: '/audit', label: 'Audit Logs', icon: ScrollText },
  { to: '/playground', label: 'Testing Playground', icon: FlaskConical },
]

function usePendingCount() {
  const [n, setN] = useState<number | null>(null)
  const { pathname } = useLocation()
  useEffect(() => {
    let live = true
    api.dashboard.stats().then((s) => { if (live) setN(s.pending_approvals) }).catch(() => { if (live) setN(null) })
    return () => { live = false }
  }, [pathname])
  return n
}

function NavItem({ to, label, icon: Icon, end, count, onClick }: {
  to: string; label: string; icon: typeof Eye; end?: boolean; count?: number | null; onClick: () => void
}) {
  return (
    <NavLink
      to={to}
      end={end}
      onClick={onClick}
      className={({ isActive }) =>
        `flex items-center justify-between px-3 py-2 text-sm transition-colors ${isActive ? 'border border-olive bg-charcoal-2 text-white' : 'border border-transparent text-stone hover:bg-charcoal-2 hover:text-white'}`}
    >
      <span className="flex items-center gap-3"><Icon size={18} aria-hidden />{label}</span>
      {count ? <span className="bg-amber-ink px-1.5 font-mono text-[11px] text-white">{count}</span> : null}
    </NavLink>
  )
}

export function AppShell() {
  const [open, setOpen] = useState(false)
  const pending = usePendingCount()
  const close = () => setOpen(false)

  return (
    <div className="min-h-full lg:grid lg:grid-cols-[256px_1fr]">
      {/* Mobile top bar */}
      <div className="flex items-center justify-between bg-charcoal px-4 py-3 text-ivory lg:hidden">
        <span className="font-heading font-semibold">TaskVeil</span>
        <button aria-label={open ? 'Close navigation' : 'Open navigation'} aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? <X size={22} /> : <Menu size={22} />}
        </button>
      </div>

      <aside className={`${open ? 'block' : 'hidden'} bg-charcoal text-ivory lg:sticky lg:top-0 lg:block lg:h-screen`}>
        <div className="flex h-full flex-col">
          <div className="hidden items-center gap-3 border-b border-charcoal-2 px-6 py-4 lg:flex">
            <img src="/favicon.svg" alt="" width={24} height={24} />
            <div>
              <div className="font-heading text-sm font-semibold leading-tight">TaskVeil</div>
              <div className="font-mono text-[11px] text-olive">GATEWAY v1.0</div>
            </div>
          </div>
          <nav aria-label="Primary" className="flex-1 space-y-1 p-3">
            {nav.map((n) => (
              <NavItem key={n.to} to={n.to} label={n.label} icon={n.icon} end={n.end} count={n.badge ? pending : undefined} onClick={close} />
            ))}
            <div className="my-3 border-t border-charcoal-2" />
            <NavItem to="/settings" label="Settings" icon={Settings} onClick={close} />
          </nav>
          <div className="border-t border-charcoal-2 p-4 font-mono text-[11px] leading-relaxed text-olive">
            <p className="text-stone">Demo session</p>
            <p>Your data is private to this browser and may be reset.</p>
          </div>
        </div>
      </aside>

      <main className="min-w-0"><Outlet /></main>
    </div>
  )
}
