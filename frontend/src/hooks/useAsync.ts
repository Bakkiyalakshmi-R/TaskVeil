import { useCallback, useEffect, useRef, useState } from 'react'

export interface AsyncState<T> {
  data: T | null
  error: string | null
  loading: boolean
  reload: () => void
}

interface Settled<T> { key: string; data: T | null; error: string | null }

/**
 * Loads data when `deps` change or `reload()` is called. `loading` is derived
 * (the settled result's key differs from the current key), and responses from
 * superseded requests are discarded. Previous data stays visible while reloading.
 */
export function useAsync<T>(fn: () => Promise<T>, deps: readonly unknown[] = []): AsyncState<T> {
  const [nonce, setNonce] = useState(0)
  const [settled, setSettled] = useState<Settled<T> | null>(null)
  const fnRef = useRef(fn)
  useEffect(() => { fnRef.current = fn })

  const key = `${nonce}:${JSON.stringify(deps)}`
  useEffect(() => {
    let live = true
    fnRef.current()
      .then((data) => { if (live) setSettled({ key, data, error: null }) })
      .catch((e: unknown) => {
        if (live) setSettled((prev) => ({ key, data: prev?.data ?? null, error: e instanceof Error ? e.message : 'Something went wrong.' }))
      })
    return () => { live = false }
  }, [key])

  const reload = useCallback(() => setNonce((n) => n + 1), [])
  return { data: settled?.data ?? null, error: settled?.key === key ? settled.error : null, loading: settled?.key !== key, reload }
}
