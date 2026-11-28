import type { ReactNode } from 'react'

export function Panel({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <section className={`border border-stone bg-white ${className}`}>{children}</section>
}

export function SectionHeading({ title, aside }: { title: string; aside?: ReactNode }) {
  return (
    <div className="mb-3 flex items-end justify-between gap-4">
      <h2 className="text-[17px] font-semibold">{title}</h2>
      {aside && <div className="text-xs">{aside}</div>}
    </div>
  )
}

export function Label({ children }: { children: ReactNode }) {
  return <div className="label-mono mb-1 text-muted">{children}</div>
}

export function Mono({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <span className={`font-mono text-[13px] break-all ${className}`}>{children}</span>
}
