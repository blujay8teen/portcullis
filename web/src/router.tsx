import { type AnchorHTMLAttributes, type MouseEvent, useEffect, useSyncExternalStore } from 'react'

const listeners = new Set<() => void>()
let dirty: (() => Promise<boolean>) | null = null
let current = location.pathname + location.search

const emit = () => { current = location.pathname + location.search; listeners.forEach((f) => f()) }

window.addEventListener('popstate', async () => {
  if (dirty) {
    const wanted = location.pathname + location.search
    history.pushState(null, '', current) // stay put while asking
    if (!(await dirty())) return
    dirty = null
    history.pushState(null, '', wanted)
  }
  emit()
})
window.addEventListener('beforeunload', (e) => { if (dirty) e.preventDefault() })

export async function navigate(to: string, opts: { force?: boolean; replace?: boolean } = {}) {
  if (dirty && !opts.force && !(await dirty())) return
  dirty = null
  history[opts.replace ? 'replaceState' : 'pushState'](null, '', to)
  emit()
  window.scrollTo(0, 0)
}

export function useLocation() {
  const url = useSyncExternalStore((f) => { listeners.add(f); return () => listeners.delete(f) }, () => current)
  const u = new URL(url, location.origin)
  return { path: u.pathname, query: u.searchParams }
}

/** Asks before leaving a page with unsaved changes. */
export function useUnsaved(changed: boolean, ask: () => Promise<boolean>) {
  useEffect(() => {
    if (!changed) return
    dirty = ask
    return () => { if (dirty === ask) dirty = null }
  }, [changed, ask])
}

export function Link({ href, onClick, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  const click = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e)
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return
    e.preventDefault()
    navigate(href)
  }
  return <a href={href} onClick={click} {...rest} />
}
