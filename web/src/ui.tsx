import { type ButtonHTMLAttributes, createContext, type InputHTMLAttributes, type KeyboardEvent, type ReactNode, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from 'react'
import { message } from './api'
import { Icon, type IconName } from './icons'
import { Link } from './router'

export const cx = (...c: (string | false | undefined)[]) => c.filter(Boolean).join(' ')

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { kind?: 'primary' | 'plain' | 'danger' | 'quiet'; icon?: IconName; busy?: boolean; small?: boolean }
export function Button({ kind = 'plain', icon, busy, small, children, className, disabled, ...rest }: ButtonProps) {
  return (
    <button type="button" className={cx('btn', kind, small && 'small', !children && 'icon-only', className)} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {icon && <Icon name={icon} size={small ? 16 : 18} />}{children}
    </button>
  )
}
export const LinkButton = ({ href, kind = 'plain', icon, small, children }: { href: string; kind?: 'primary' | 'plain' | 'quiet'; icon?: IconName; small?: boolean; children: ReactNode }) => (
  <Link href={href} className={cx('btn', kind, small && 'small')}>{icon && <Icon name={icon} size={small ? 16 : 18} />}{children}</Link>
)

/* ---- forms ---- */

export type Problem = { field: string; message: string } | null

/** Lets fields find their own error message without passing it down by hand. */
export const ProblemContext = createContext<Problem>(null)
const useProblem = (name?: string) => {
  const p = useContext(ProblemContext)
  return name && p && p.field === name ? p.message : ''
}

export function Field({ label, help, name, children, wide }: { label: string; help?: ReactNode; name?: string; children: (id: string, described: string | undefined, bad: boolean) => ReactNode; wide?: boolean }) {
  const id = useId()
  const error = useProblem(name)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { if (error) ref.current?.scrollIntoView({ block: 'center', behavior: 'smooth' }) }, [error])
  const described = error ? id + 'e' : help ? id + 'h' : undefined
  return (
    <div className={cx('field', wide && 'wide', !!error && 'bad')} ref={ref}>
      <label htmlFor={id}>{label}</label>
      {children(id, described, !!error)}
      {error ? <p className="error" id={id + 'e'} role="alert">{error}</p> : help ? <p className="help" id={id + 'h'}>{help}</p> : null}
    </div>
  )
}

type InputProps = Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange' | 'value'> & { label: string; help?: ReactNode; name?: string; value: string; onChange: (v: string) => void; wide?: boolean; mono?: boolean }
export const Input = ({ label, help, name, value, onChange, wide, mono, className, ...rest }: InputProps) => (
  <Field {...{ label, help, name, wide }}>
    {(id, d, bad) => <input id={id} className={cx(mono && 'mono', className)} aria-describedby={d} aria-invalid={bad || undefined} value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} autoComplete="off" {...rest} />}
  </Field>
)

export function NumberInput({ label, help, name, value, onChange, suffix, min = 0, max, step }: { label: string; help?: ReactNode; name?: string; value: number; onChange: (v: number) => void; suffix?: string; min?: number; max?: number; step?: number }) {
  const [text, setText] = useState(String(value || (min === 0 ? 0 : '')))
  useEffect(() => { setText((t) => (Number(t) === value ? t : String(value))) }, [value])
  return (
    <Field {...{ label, help, name }}>
      {(id, d, bad) => (
        <div className="with-suffix">
          <input id={id} inputMode="decimal" type="number" min={min} max={max} step={step ?? 1} value={text} aria-describedby={d} aria-invalid={bad || undefined}
            onChange={(e) => { setText(e.target.value); onChange(Number(e.target.value) || 0) }} />
          {suffix && <span>{suffix}</span>}
        </div>
      )}
    </Field>
  )
}

export const Area = ({ label, help, name, value, onChange, rows = 3, placeholder, mono = true }: { label: string; help?: ReactNode; name?: string; value: string; onChange: (v: string) => void; rows?: number; placeholder?: string; mono?: boolean }) => (
  <Field {...{ label, help, name }} wide>
    {(id, d, bad) => <textarea id={id} rows={rows} className={cx(mono && 'mono')} placeholder={placeholder} aria-describedby={d} aria-invalid={bad || undefined} value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} />}
  </Field>
)

export const Select = <T extends string | number>({ label, help, name, value, onChange, options, wide }: { label: string; help?: ReactNode; name?: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; wide?: boolean }) => (
  <Field {...{ label, help, name, wide }}>
    {(id, d) => (
      <select id={id} aria-describedby={d} value={String(value)} onChange={(e) => onChange(options.find((o) => String(o.value) === e.target.value)!.value)}>
        {options.map((o) => <option key={String(o.value)} value={String(o.value)}>{o.label}</option>)}
      </select>
    )}
  </Field>
)

export function Toggle({ label, help, checked, onChange, disabled }: { label: string; help?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId()
  return (
    <div className="toggle-row">
      <div><label htmlFor={id}>{label}</label>{help && <p className="help" id={id + 'h'}>{help}</p>}</div>
      <Switch id={id} checked={checked} onChange={onChange} disabled={disabled} described={help ? id + 'h' : undefined} />
    </div>
  )
}
export const Switch = ({ id, checked, onChange, disabled, label, described }: { id?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label?: string; described?: string }) => (
  <button type="button" role="switch" id={id} className="switch" aria-checked={checked} aria-label={label} aria-describedby={described} disabled={disabled} onClick={() => onChange(!checked)}><i /></button>
)

/** A set of choices that each need a sentence of explanation. */
export function Choices<T extends string>({ label, value, onChange, options, name }: { label: string; value: T; onChange: (v: T) => void; options: { value: T; label: string; help?: ReactNode }[]; name?: string }) {
  const id = useId()
  const error = useProblem(name)
  return (
    <fieldset className="choices">
      <legend>{label}</legend>
      <div>
        {options.map((o) => (
          <label key={o.value} className={cx('choice', o.value === value && 'on')}>
            <input type="radio" name={id} checked={o.value === value} onChange={() => onChange(o.value)} />
            <span><b>{o.label}</b>{o.help && <small>{o.help}</small>}</span>
          </label>
        ))}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
    </fieldset>
  )
}

export function Segments<T extends string | number>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[] }) {
  return (
    <div className="segments" role="group" aria-label={label}>
      {options.map((o) => <button type="button" key={String(o.value)} aria-pressed={o.value === value} onClick={() => onChange(o.value)}>{o.label}</button>)}
    </div>
  )
}

/** Several short values, such as domains or addresses. Accepts pasted lists. */
export function Tags({ label, help, name, value, onChange, placeholder }: { label: string; help?: ReactNode; name?: string; value: string[]; onChange: (v: string[]) => void; placeholder?: string }) {
  const [text, setText] = useState('')
  const add = (raw: string) => {
    const next = raw.split(/[\s,]+/).filter(Boolean)
    if (next.length) onChange([...new Set([...value, ...next])])
    setText('')
  }
  const key = (e: KeyboardEvent<HTMLInputElement>) => {
    if ((e.key === 'Enter' || e.key === ',' || e.key === ' ') && text.trim()) { e.preventDefault(); add(text) }
    else if (e.key === 'Enter') e.preventDefault()
    else if (e.key === 'Backspace' && !text && value.length) onChange(value.slice(0, -1))
  }
  return (
    <Field {...{ label, help, name }} wide>
      {(id, d, bad) => (
        <div className="tags">
          {value.map((v) => <span key={v} className="tag">{v}<button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}><Icon name="close" size={13} /></button></span>)}
          <input id={id} value={text} aria-describedby={d} aria-invalid={bad || undefined} placeholder={value.length ? '' : placeholder} spellCheck={false} autoCapitalize="none" autoComplete="off"
            onChange={(e) => (/[\s,]/.test(e.target.value.trim()) ? add(e.target.value) : setText(e.target.value))} onKeyDown={key} onBlur={() => text.trim() && add(text)} />
        </div>
      )}
    </Field>
  )
}

/* ---- layout ---- */

export function Page({ title, intro, actions, back, children }: { title: string; intro?: ReactNode; actions?: ReactNode; back?: { href: string; label: string }; children: ReactNode }) {
  useEffect(() => { document.title = `${title} · Portcullis` }, [title])
  return (
    <>
      <header className="page-head">
        <div>
          {back && <Link href={back.href} className="back"><Icon name="back" size={15} />{back.label}</Link>}
          <h1>{title}</h1>
          {intro && <p>{intro}</p>}
        </div>
        {actions && <div className="actions">{actions}</div>}
      </header>
      {children}
    </>
  )
}

export const Section = ({ title, help, actions, children, id }: { title: string; help?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string }) => (
  <section className="section" id={id}>
    <div className="section-head"><div><h2>{title}</h2>{help && <p>{help}</p>}</div>{actions && <div className="actions">{actions}</div>}</div>
    <div className="section-body">{children}</div>
  </section>
)

export type Tone = 'good' | 'bad' | 'warn' | 'idle' | 'info'
export const Status = ({ tone, children }: { tone: Tone; children: ReactNode }) => <span className={cx('status', tone)}><i aria-hidden="true" />{children}</span>

export const Note = ({ tone = 'info', children }: { tone?: 'info' | 'warn' | 'bad' | 'good'; children: ReactNode }) => (
  <div className={cx('note', tone)}><Icon name={tone === 'good' ? 'check' : tone === 'info' ? 'tip' : 'alert'} /><div>{children}</div></div>
)

export const Empty = ({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) => (
  <div className="empty"><h2>{title}</h2>{children && <p>{children}</p>}{action}</div>
)

/** Shows loading and failure the same way everywhere. */
export function Loaded<T>({ from, children }: { from: { data?: T; error: string; reload: () => void }; children: (v: T) => ReactNode }) {
  if (from.data !== undefined) return <>{children(from.data)}</>
  if (from.error) return <Note tone="bad">{from.error} <button type="button" className="textlink" onClick={from.reload}>Try again</button></Note>
  return <p className="loading" role="status">Loading…</p>
}

export function Copy({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(text) } catch {
      const t = document.createElement('textarea') // the clipboard API needs HTTPS
      t.value = text; document.body.append(t); t.select(); document.execCommand('copy'); t.remove()
    }
    setDone(true); setTimeout(() => setDone(false), 1500)
  }
  return <Button small icon={done ? 'check' : 'copy'} onClick={copy}>{done ? 'Copied' : label}</Button>
}

/* ---- dialogs and messages ---- */

type Ask = { title: string; text: ReactNode; confirm: string; danger?: boolean }
type Services = { toast: (text: string, tone?: 'good' | 'bad') => void; ask: (a: Ask) => Promise<boolean> }
const ServicesContext = createContext<Services>(null!)
export const useServices = () => useContext(ServicesContext)

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { const d = ref.current!; d.showModal(); return () => d.close() }, [])
  return (
    <dialog ref={ref} className={cx(wide && 'wide')} onCancel={(e) => { e.preventDefault(); onClose() }} aria-labelledby="dialog-title">
      <div className="dialog-head"><h2 id="dialog-title">{title}</h2><Button kind="quiet" icon="close" aria-label="Close" onClick={onClose} /></div>
      {children}
    </dialog>
  )
}

export function ServicesProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<{ id: number; text: string; tone: string }[]>([])
  const [question, setQuestion] = useState<(Ask & { done: (v: boolean) => void }) | null>(null)
  const next = useRef(0)
  const toast = useCallback((text: string, tone: 'good' | 'bad' = 'good') => {
    const id = ++next.current
    setToasts((t) => [...t.slice(-2), { id, text, tone }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === 'bad' ? 9000 : 3500)
  }, [])
  const ask = useCallback((a: Ask) => new Promise<boolean>((done) => setQuestion({ ...a, done })), [])
  const value = useMemo(() => ({ toast, ask }), [toast, ask])
  const answer = (v: boolean) => { question?.done(v); setQuestion(null) }
  return (
    <ServicesContext.Provider value={value}>
      {children}
      {question && (
        <Dialog title={question.title} onClose={() => answer(false)}>
          <div className="dialog-body"><p>{question.text}</p></div>
          <div className="dialog-foot">
            <Button onClick={() => answer(false)}>Cancel</Button>
            <Button kind={question.danger ? 'danger' : 'primary'} autoFocus onClick={() => answer(true)}>{question.confirm}</Button>
          </div>
        </Dialog>
      )}
      <div className="toasts" role="status" aria-live="polite">{toasts.map((t) => <div key={t.id} className={cx('toast', t.tone)}><Icon name={t.tone === 'bad' ? 'alert' : 'check'} />{t.text}</div>)}</div>
    </ServicesContext.Provider>
  )
}

/** Runs a button's action, showing that it is busy and reporting failure. */
export function useAction() {
  const { toast } = useServices()
  const [busy, setBusy] = useState('')
  const run = useCallback(async (name: string, f: () => Promise<unknown>, done?: string) => {
    setBusy(name)
    try { await f(); if (done) toast(done); return true } catch (e) { toast(message(e), 'bad'); return false } finally { setBusy('') }
  }, [toast])
  return { busy, run }
}
