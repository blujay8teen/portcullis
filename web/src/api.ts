import { useCallback, useEffect, useRef, useState } from 'react'

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly field: string) {
    super(message)
  }
}

let onSignedOut = () => {}
export const whenSignedOut = (f: () => void) => { onSignedOut = f }

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response
  try {
    res = await fetch('/api' + path, {
      method,
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, "Can't reach Portcullis. Check that the container is running.", '')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    if (res.status === 401 && path !== '/login') onSignedOut()
    throw new ApiError(res.status, data.error ?? 'Something went wrong', data.field ?? '')
  }
  return data as T
}

export const get = <T,>(path: string) => api<T>('GET', path)

export const message = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong')

/** Loads data and optionally keeps it fresh. The old data stays on screen while new data loads. */
export function useData<T>(path: string | null, every = 0) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const latest = useRef(0)
  const reload = useCallback(async () => {
    if (!path) return
    const mine = ++latest.current
    setLoading(true)
    try {
      const v = await get<T>(path)
      if (mine === latest.current) { setData(v); setError('') }
    } catch (e) {
      if (mine === latest.current) setError(message(e))
    } finally {
      if (mine === latest.current) setLoading(false)
    }
  }, [path])
  useEffect(() => {
    reload()
    if (!every) return
    const t = setInterval(() => { if (!document.hidden) reload() }, every)
    return () => clearInterval(t)
  }, [reload, every])
  return { data, error, loading, reload, setData }
}
