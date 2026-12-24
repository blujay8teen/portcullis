import { type ReactNode, useCallback, useEffect, useState } from 'react'
import { ApiError, message } from './api'
import { useUnsaved } from './router'
import { Button, Note, type Problem, ProblemContext, useServices } from './ui'

/** Editing state for one document: the draft, whether it changed, and what is wrong with it. */
export function useDraft<T>(initial: T | undefined) {
  const [saved, setSaved] = useState(initial)
  const [draft, setDraft] = useState(initial)
  useEffect(() => { if (initial !== undefined && saved === undefined) { setSaved(initial); setDraft(initial) } }, [initial, saved])
  const changed = draft !== undefined && JSON.stringify(draft) !== JSON.stringify(saved)
  const set = useCallback((patch: Partial<T> | ((d: T) => T)) => setDraft((d) => (typeof patch === 'function' ? patch(d as T) : { ...(d as T), ...patch })), [])
  const reset = useCallback((v: T) => { setSaved(v); setDraft(v) }, [])
  return { draft, set, reset, changed, revert: () => setDraft(saved) }
}

/** A form with a save bar that stays in view and errors placed beside their fields. */
export function Form({ changed, onSave, onRevert, saveLabel = 'Save changes', always, extra, children }: {
  changed: boolean; onSave: () => Promise<unknown>; onRevert?: () => void; saveLabel?: string; always?: boolean; extra?: ReactNode; children: ReactNode
}) {
  const { ask } = useServices()
  const [problem, setProblem] = useState<Problem>(null)
  const [busy, setBusy] = useState(false)
  useUnsaved(changed, useCallback(() => ask({ title: 'Leave without saving?', text: 'Your changes on this page will be lost.', confirm: 'Leave', danger: true }), [ask]))
  const save = async () => {
    setBusy(true); setProblem(null)
    try { await onSave() } catch (e) {
      setProblem({ field: e instanceof ApiError ? e.field : '', message: message(e) })
    } finally { setBusy(false) }
  }
  return (
    <ProblemContext.Provider value={problem}>
      <form onSubmit={(e) => { e.preventDefault(); save() }} noValidate>
        {children}
        {(changed || always) && (
          <div className="save-bar">
            {problem && <Note tone="bad">{problem.message}</Note>}
            <div>
              {extra}<span className="grow" />
              {changed && onRevert && <Button onClick={() => { onRevert(); setProblem(null) }}>Undo changes</Button>}
              <Button kind="primary" type="submit" busy={busy}>{saveLabel}</Button>
            </div>
          </div>
        )}
      </form>
    </ProblemContext.Provider>
  )
}
