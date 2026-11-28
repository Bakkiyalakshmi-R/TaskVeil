import type { ReactNode } from 'react'

export function PageHeader({ title, subtitle, aside }: { title: string; subtitle: string; aside?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-4 border-b border-stone px-6 py-4 lg:px-8">
      <div>
        <h1 className="text-[32px] font-semibold leading-tight">{title}</h1>
        <p className="text-sm text-charcoal">{subtitle}</p>
      </div>
      {aside && <div className="pt-2 font-mono text-xs uppercase tracking-wider">{aside}</div>}
    </header>
  )
}

export function PageBody({ children }: { children: ReactNode }) {
  return <div className="space-y-8 px-6 py-8 lg:px-8">{children}</div>
}
