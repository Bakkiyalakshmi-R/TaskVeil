import type { ButtonHTMLAttributes, ReactNode } from 'react'

type Variant = 'dark' | 'danger' | 'outline'
const styles: Record<Variant, string> = {
  dark: 'bg-charcoal text-ivory hover:bg-charcoal-2',
  danger: 'bg-vermilion text-white hover:bg-vermilion-dark',
  outline: 'border border-charcoal bg-transparent text-charcoal hover:bg-sage',
}

export function Button({ variant = 'dark', icon, children, className = '', ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; icon?: ReactNode }) {
  return (
    <button
      {...rest}
      className={`inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium transition-colors disabled:opacity-50 ${styles[variant]} ${className}`}
    >
      {icon}
      {children}
    </button>
  )
}
