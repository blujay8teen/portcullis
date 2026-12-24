import { Fragment, type ReactNode, useCallback, useEffect, useRef, useState } from 'react'
import { api, get, message, useData } from '../api'
import { bytes, clock, countries, countryName, date, dateTime, reason, reasons } from '../format'
import { navigate, useLocation } from '../router'
import type { Host, LogEntry, Stream } from '../types'
import { Button, cx, Input, Note, Page, Segments, Select, Status, useAction } from '../ui'

type Rule = { id: number; message: string; where: string }
const parse = (s: string): Rule[] => { try { return JSON.parse(s) ?? [] } catch { return [] } }

export function Log() {
  const { query } = useLocation()
  const f = { action: query.get('action') ?? '', reason: query.get('reason') ?? '', target: query.get('target') ?? '', country: query.get('country') ?? '', ip: query.get('ip') ?? '', search: query.get('search') ?? '' }
  const key = new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString()
  const [rows, setRows] = useState<LogEntry[]>()
  const [error, setError] = useState('')
  const [more, setMore] = useState(false)
  const [open, setOpen] = useState(0)
  const [search, setSearch] = useState(f.search)
  const hosts = useData<Host[]>('/hosts')
  const streams = useData<Stream[]>('/streams')
  const wanted = useRef(key)
  wanted.current = key

  const load = useCallback(async (before = 0) => {
    try {
      const page = await get<LogEntry[]>(`/log?${key}${before ? `&before=${before}` : ''}`)
      if (wanted.current !== key) return
      setError('')
      if (before) { setRows((r) => [...(r ?? []), ...page]); setMore(page.length === 100) }
      else setRows((r) => {
        // Keep older pages already loaded when refreshing the newest one.
        const last = page.at(-1)?.id ?? 0
        const older = page.length === 100 && r?.some((x) => x.id === last) ? r.filter((x) => x.id < last) : []
        if (!older.length) setMore(page.length === 100)
        return [...page, ...older]
      })
    } catch (e) { setError(message(e)) }
  }, [key])
  useEffect(() => {
    setRows(undefined); setOpen(0); load()
    const t = setInterval(() => { if (!document.hidden && window.scrollY < 200) load() }, 4000)
    return () => clearInterval(t)
  }, [load])
  const set = (p: Partial<typeof f>) => {
    const q = new URLSearchParams(Object.entries({ ...f, ...p }).filter(([, v]) => v)).toString()
    navigate('/log' + (q ? '?' + q : ''), { replace: true })
  }
  const latest = useRef(set)
  latest.current = set
  useEffect(() => { if (search === f.search) return; const t = setTimeout(() => latest.current({ search }), 350); return () => clearTimeout(t) }, [search, f.search])
  const targets = [{ value: '', label: 'Any site or port' }, ...(hosts.data ?? []).map((h) => ({ value: `host:${h.id}`, label: h.name })), ...(streams.data ?? []).map((s) => ({ value: `stream:${s.id}`, label: s.name }))]
  let day = ''
  return (
    <Page title="Log" intro="Every request and connection. Search terms in web addresses are never recorded, because they can hold passwords and keys.">
      <div className="filters">
        <Segments label="Show" value={f.action} onChange={(action) => set({ action })} options={[{ value: '', label: 'Everything' }, { value: 'security', label: 'Security' }, { value: 'blocked', label: 'Blocked' }, { value: 'allowed', label: 'Allowed' }]} />
        <div className="grid tight">
          <Input label="Search" type="search" value={search} onChange={setSearch} placeholder="Address, path or browser" />
          <Select label="Reason" value={f.reason} onChange={(r) => set({ reason: r })} options={[{ value: '', label: 'Any reason' }, ...Object.entries(reasons).map(([value, label]) => ({ value, label }))]} />
          <Select label="Site or port" value={f.target} onChange={(target) => set({ target })} options={targets} />
          <Select label="Country" value={f.country} onChange={(country) => set({ country })} options={[{ value: '', label: 'Any country' }, ...countries.map((c) => ({ value: c.c, label: c.n }))]} />
        </div>
        {f.ip && <span className="tag">Only {f.ip}<button type="button" aria-label="Show every address" onClick={() => set({ ip: '' })}>×</button></span>}
      </div>
      {error && <Note tone="bad">{error}</Note>}
      {!rows ? !error && <p className="loading" role="status">Loading…</p> : !rows.length ? <p className="muted pad">Nothing in the log matches.</p> : (
        <div className="table-wrap">
          <table className="rows log">
            <thead><tr><th>Time</th><th>Result</th><th>Visitor</th><th>Request</th><th className="num">Size</th></tr></thead>
            <tbody>{rows.map((e) => {
              const d = date(e.at), first = d !== day
              day = d
              const toggle = () => setOpen(open === e.id ? 0 : e.id)
              return (
                <Fragment key={e.id}>
                  {first && <tr className="day"><td colSpan={5}>{d}</td></tr>}
                  <tr className={cx('clickable', open === e.id && 'open')} onClick={toggle}>
                    <td data-l="Time"><button type="button" className="textlink" aria-expanded={open === e.id} onClick={(x) => { x.stopPropagation(); toggle() }}>{clock(e.at)}</button></td>
                    <td data-l="Result"><Result e={e} /></td>
                    <td data-l="Visitor"><span className="mono">{e.ip}</span><small>{e.country ? countryName(e.country) : ''}</small></td>
                    <td data-l="Request"><span className="wrap">{e.kind === 'http' ? <><b>{e.method}</b> {e.host}{e.path}</> : e.host || 'No site asked for'}</span></td>
                    <td data-l="Size" className="num">{e.bytes ? bytes(e.bytes) : ''}</td>
                  </tr>
                  {open === e.id && <tr className="detail"><td colSpan={5}><Detail e={e} hosts={hosts.data} onIP={() => set({ ip: e.ip })} onExcluded={hosts.reload} /></td></tr>}
                </Fragment>
              )
            })}</tbody>
          </table>
        </div>
      )}
      {more && rows && <div className="center"><Button onClick={() => load(rows[rows.length - 1].id)}>Show older entries</Button></div>}
    </Page>
  )
}

function Result({ e }: { e: LogEntry }) {
  if (e.action === 'blocked') return <Status tone="bad">{reason(e.reason)}</Status>
  if (e.action === 'flagged') return <Status tone="warn">{e.reason === 'attack_filter' ? 'Would be blocked' : reason(e.reason)}</Status>
  if (e.reason) return <Status tone="warn">{reason(e.reason)}</Status>
  return <Status tone="idle">{e.status ? `Allowed (${e.status})` : 'Allowed'}</Status>
}

const kinds = { http: 'Website request', tls: 'Refused before the site was shown', tcp: 'TCP connection', udp: 'UDP connection' }

function Detail({ e, hosts, onIP, onExcluded }: { e: LogEntry; hosts?: Host[]; onIP: () => void; onExcluded: () => void }) {
  const { busy, run } = useAction()
  const host = hosts?.find((h) => e.target === `host:${h.id}`)
  const rules = e.reason === 'attack_filter' ? parse(e.detail) : []
  const local = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|f[cd]|fe80|::1)/i.test(e.ip)
  const facts: [string, ReactNode][] = [
    ['Time', dateTime(e.at)], ['Type', kinds[e.kind]], ['Network', e.network && `${e.network} (AS${e.asn})`], ['Took', e.duration_ms > 0 && `${e.duration_ms} ms`],
    ['Answer', e.status > 0 && e.status], ['Browser', e.user_agent], ['Details', !rules.length && e.detail],
  ]
  return (
    <div className="log-detail">
      <dl>{facts.filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      {rules.length > 0 && (
        <div>
          <h3>Attack rules that matched</h3>
          <ul className="list">{rules.map((r, i) => {
            const off = host?.security.waf_exclusions.includes(r.id)
            return (
              <li key={i}><div className="grow"><b>{r.message}</b><small>Rule {r.id}{r.where && `, in ${r.where}`}</small></div>
                {host && (off ? <Status tone="idle">Ignored for {host.name}</Status> : <Button small busy={busy === `r${r.id}`} onClick={() => run(`r${r.id}`, async () => {
                  await api('PUT', `/hosts/${host.id}`, { ...host, security: { ...host.security, waf_exclusions: [...host.security.waf_exclusions, r.id] } }); onExcluded()
                }, `Rule ${r.id} is now ignored for ${host.name}`)}>Ignore for {host.name}</Button>)}
              </li>
            )
          })}</ul>
          <p className="help">Ignore a rule only if you recognise this request as harmless.</p>
        </div>
      )}
      <div className="inline">
        <Button small onClick={onIP}>Show only this address</Button>
        {!local && <Button small kind="danger" icon="ban" busy={busy === 'ban'} onClick={() => run('ban', () => api('POST', '/bans', { address: e.ip, minutes: 0, reason: 'Banned from the log' }), `${e.ip} banned`)}>Ban this address</Button>}
      </div>
    </div>
  )
}
