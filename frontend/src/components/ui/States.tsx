import { AlertTriangle, Inbox, Loader2 } from 'lucide-react'
import type { ReactNode } from 'react'

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-2 px-6 py-10 text-muted">
      <Loader2 size={16} className="animate-spin" aria-hidden />
      <span className="font-mono text-xs uppercase tracking-wider">{label}</span>
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-3 border border-vermilion bg-vermilion-tint px-4 py-3 text-vermilion-dark">
      <AlertTriangle size={18} className="mt-0.5 shrink-0" aria-hidden />
      <div className="flex-1">
        <p className="font-medium">Something went wrong</p>
        <p className="text-sm">{message}</p>
      </div>
      {onRetry && (
        <button onClick={onRetry} className="border border-vermilion-dark px-3 py-1 font-mono text-xs uppercase tracking-wider hover:bg-white">
          Retry
        </button>
      )}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-12 text-center text-muted">
      <Inbox size={22} aria-hidden />
      <p className="font-medium text-charcoal">{title}</p>
      {children && <p className="max-w-md text-sm">{children}</p>}
    </div>
  )
}
