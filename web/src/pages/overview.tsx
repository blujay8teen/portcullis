import { useEffect, useMemo, useRef, useState } from 'react'
import { useData } from '../api'
import { ago, bytes, count, countryName, reason } from '../format'
import { Icon } from '../icons'
import { Link } from '../router'
import type { Host, Live, LogEntry, Overview as Data, StatRow, Stream } from '../types'
import { cx, Empty, LinkButton, Loaded, Page, Segments, Status } from '../ui'
import { WorldMap } from '../world'
import { health } from './hosts'

const ranges = [{ value: 24, label: '24 hours' }, { value: 168, label: '7 days' }, { value: 720, label: '30 days' }]
const sum = (rows: StatRow[], f: (r: StatRow) => boolean, k: 'count' | 'bytes' = 'count') => rows.reduce((n, r) => n + (f(r) ? r[k] : 0), 0)
const isBlocked = (r: StatRow) => r.action === 'blocked'

export function Overview() {
  const [hours, setHours] = useState(24)
  const data = useData<Data>(`/overview?hours=${hours}`, 10000)
  const live = useData<Live>('/live', 5000)
  const hosts = useData<Host[]>('/hosts')
  const streams = useData<Stream[]>('/streams')
  return (
    <Page title="Overview" actions={<Segments label="Time range" value={hours} onChange={setHours} options={ranges} />}>
      <Loaded from={data}>{(d) => {
        const total = sum(d.hour, () => true), blocked = sum(d.hour, isBlocked)
        const watched = [...(hosts.data ?? []).filter((h) => h.enabled).map((h) => ({ key: `h${h.id}`, name: h.name, href: `/hosts/${h.id}`, state: health(h, live.data) })),
          ...(streams.data ?? []).filter((s) => s.enabled && s.protocol !== 'udp').map((s) => ({ key: `s${s.id}`, name: s.name, href: `/ports/${s.id}`, state: health(s, live.data, 'stream') }))]
        return (
          <div className={cx('overview', data.loading && d.hours !== hours && 'stale')}>
            {d.advice.length > 0 && (
              <ul className="advice">
                {[...d.advice].sort((a, b) => order[a.level] - order[b.level]).map((a) => (
                  <li key={a.title} className={a.level}><Icon name={a.level === 'tip' ? 'tip' : 'alert'} /><div><b>{a.title}</b><p>{a.text}</p></div><LinkButton small href={a.link}>{a.action}</LinkButton></li>
                ))}
              </ul>
            )}
            {hosts.data && streams.data && hosts.data.length + streams.data.length === 0 && (
              <Empty title="Add your first site" action={<LinkButton href="/hosts/new" kind="primary" icon="plus">Add host</LinkButton>}>Nothing is being served yet. Unknown visitors are turned away without an answer.</Empty>
            )}
            <dl className="figures">
              <div><dt>Requests</dt><dd>{count(total)}</dd><small>{bytes(sum(d.hour, () => true, 'bytes'))} sent</small></div>
              <div><dt>Blocked</dt><dd>{count(blocked)}</dd><small>{total ? `${share(blocked / total)} of requests` : 'None yet'}</small></div>
              <div><dt>Banned now</dt><dd>{count(d.bans)}</dd><small><Link href="/bans">See bans</Link></small></div>
              <div><dt>Connected now</dt><dd>{count((live.data?.connections ?? 0) + Object.values(live.data?.streams ?? {}).reduce((n, s) => n + s.active, 0))}</dd><small>open connections</small></div>
            </dl>
            <section className="panel">
              <h2>Traffic</h2>
              <Traffic data={d} />
            </section>
            <Origins rows={d.country} />
            <div className="pair">
              <section className="panel">
                <h2>Why visitors were blocked</h2>
                <Reasons rows={d.reason} />
              </section>
              <section className="panel">
                <h2>Apps</h2>
                {watched.length ? <ul className="plain-list">{watched.map((w) => <li key={w.key}><Link href={w.href}>{w.name}</Link>{w.state}</li>)}</ul> : <p className="muted">Apps you add appear here.</p>}
              </section>
            </div>
            <section className="panel">
              <div className="panel-head"><h2>Latest security events</h2><Link href="/log?action=security">See all</Link></div>
              <Recent rows={d.recent} />
            </section>
          </div>
        )
      }}</Loaded>
    </Page>
  )
}
const order = { problem: 0, warning: 1, tip: 2 }
const share = (x: number) => (x > 0 && x < 0.01 ? 'Under 1%' : `${Math.round(x * 100)}%`)

/** Allowed and blocked requests over time. */
function Traffic({ data }: { data: Data }) {
  const box = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(800)
  const [at, setAt] = useState<number | null>(null)
  useEffect(() => {
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(260, e.contentRect.width)))
    ro.observe(box.current!)
    return () => ro.disconnect()
  }, [])
  const step = data.hours <= 24 ? 1 : data.hours <= 168 ? 6 : 24
  const bars = useMemo(() => {
    const out: { start: Date; allowed: number; blocked: number }[] = []
    const first = new Date(data.since * 1000)
    if (step > 1) first.setHours(Math.floor(first.getHours() / step) * step, 0, 0, 0) // line up with local days
    const n = Math.ceil((data.since * 1000 + data.hours * 3600e3 - first.getTime()) / (step * 3600e3))
    for (let i = 0; i < n; i++) out.push({ start: new Date(first.getTime() + i * step * 3600e3), allowed: 0, blocked: 0 })
    for (const r of data.hour) {
      const b = out[Math.floor((r.hour! * 1000 - first.getTime()) / (step * 3600e3))]
      if (b) b[isBlocked(r) ? 'blocked' : 'allowed'] += r.count
    }
    return out
  }, [data, step])
  const top = nice(Math.max(1, ...bars.map((b) => b.allowed + b.blocked)))
  const h = 200, left = 44, bottom = 24, plot = h - bottom - 10
  const slot = (width - left) / bars.length
  const bar = Math.min(24, Math.max(2, slot - 2))
  const y = (v: number) => (v / top) * plot
  const label = (d: Date) => (step === 1 ? d.toLocaleTimeString(undefined, { hour: 'numeric' }) : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }))
  const every = Math.ceil(64 / slot) * (step === 6 && 64 / slot < 4 ? 4 / Math.ceil(64 / slot) : 1)
  const long = (d: Date) => (step === 24 ? d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' }) : `${d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' })}, ${d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`)
  const hit = at === null ? null : bars[at]
  return (
    <>
      <div className="legend"><span><i className="allowed" />Allowed</span><span><i className="blocked" />Blocked</span></div>
      <div className="chart" ref={box} onPointerLeave={() => setAt(null)}>
        <svg width={width} height={h} role="img" aria-label="Allowed and blocked requests over time. The same numbers are in the table below.">
          {[0, 0.5, 1].map((f) => <g key={f}><line x1={left} x2={width} y1={h - bottom - plot * f} y2={h - bottom - plot * f} className={f ? 'grid-line' : 'base-line'} /><text x={left - 8} y={h - bottom - plot * f + 4} textAnchor="end">{short(top * f)}</text></g>)}
          {bars.map((b, i) => {
            const x = left + i * slot + (slot - bar) / 2, a = y(b.allowed), k = y(b.blocked), base = h - bottom
            const gap = a > 0 && k > 0 ? 2 : 0
            return (
              <g key={i} className={cx('bar', at === i && 'on')} onPointerMove={() => setAt(i)}>
                <rect x={left + i * slot} y={0} width={slot} height={h} fill="transparent" />
                {a > 0 && <path className="allowed" d={column(x, base, bar, Math.max(a, 1), !k)} />}
                {k > 0 && <path className="blocked" d={column(x, base - a - gap, bar, Math.max(k, 1.5), true)} />}
                {i % every === 0 && left + i * slot + 40 < width && <text x={left + i * slot + slot / 2} y={h - 6} textAnchor="middle">{label(b.start)}</text>}
              </g>
            )
          })}
        </svg>
        {hit && at !== null && (
          <div className="tip" style={{ left: Math.min(Math.max(left + (at + 0.5) * slot, 90), width - 90), top: 30 }}>
            <span>{long(hit.start)}</span><b><i className="allowed" />{count(hit.allowed)} allowed</b><b><i className="blocked" />{count(hit.blocked)} blocked</b>
          </div>
        )}
      </div>
      <details className="as-table"><summary>Show as a table</summary>
        <div className="table-wrap"><table><thead><tr><th>Time</th><th>Allowed</th><th>Blocked</th></tr></thead><tbody>{bars.filter((b) => b.allowed + b.blocked).reverse().map((b) => <tr key={+b.start}><td>{long(b.start)}</td><td>{count(b.allowed)}</td><td>{count(b.blocked)}</td></tr>)}</tbody></table></div>
      </details>
    </>
  )
}
const column = (x: number, base: number, w: number, h: number, round: boolean) => {
  const r = round ? Math.min(4, w / 2, h) : 0
  return `M${x} ${base}V${base - h + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${base}z`
}
const nice = (v: number) => { const p = 10 ** Math.floor(Math.log10(v)); return ([1, 2, 4, 5, 10].find((m) => m * p >= v) ?? 10) * p < 2 ? 2 : ([1, 2, 4, 5, 10].find((m) => m * p >= v) ?? 10) * p }
const short = (v: number) => Intl.NumberFormat(undefined, { notation: 'compact' }).format(v)

/** Where blocked and allowed visitors come from. */
function Origins({ rows }: { rows: StatRow[] }) {
  const [show, setShow] = useState<'blocked' | 'allowed'>('blocked')
  const { by, list, max } = useMemo(() => {
    const by = new Map<string, number>()
    for (const r of rows) if (r.country && isBlocked(r) === (show === 'blocked')) by.set(r.country, (by.get(r.country) ?? 0) + r.count)
    const list = [...by].sort((a, b) => b[1] - a[1])
    return { by, list, max: list[0]?.[1] ?? 0 }
  }, [rows, show])
  // Counts differ by orders of magnitude, so shade on a log scale.
  const shade = (c: string) => { const n = by.get(c); return n ? 1 + Math.min(4, Math.floor((Math.log(n) / Math.log(Math.max(max, 2))) * 4.999)) : 0 }
  return (
    <section className="panel">
      <div className="panel-head"><h2>Where visitors come from</h2><Segments label="Show" value={show} onChange={setShow} options={[{ value: 'blocked', label: 'Blocked' }, { value: 'allowed', label: 'Allowed' }]} /></div>
      <div className="origins">
        <div>
          <WorldMap label={`World map of ${show} requests by country`} look={(c) => ({ className: shade(c) ? `s${shade(c)} ${show}` : '' })}
            tip={(c) => <><b>{countryName(c)}</b><span>{count(by.get(c) ?? 0)} {show}</span></>} />
          {max > 0 && <div className="scale"><span>Fewer</span>{[1, 2, 3, 4, 5].map((i) => <i key={i} className={`s${i} ${show}`} />)}<span>More</span></div>}
        </div>
        {list.length ? <ol className="ranking">{list.slice(0, 8).map(([c, n]) => (
          <li key={c}><Link href={`/log?country=${c}${show === 'blocked' ? '&action=blocked' : ''}`}>{countryName(c)}</Link><span>{count(n)}</span><i className={show} style={{ width: `${Math.max(1, (n / max) * 100)}%` }} /></li>
        ))}</ol> : <p className="muted">No visitors from the internet were {show} in this time.</p>}
      </div>
    </section>
  )
}

function Reasons({ rows }: { rows: StatRow[] }) {
  const list = rows.filter(isBlocked).sort((a, b) => b.count - a.count)
  if (!list.length) return <p className="muted">Nothing was blocked in this time.</p>
  return <ol className="ranking">{list.slice(0, 8).map((r) => <li key={r.reason}><Link href={`/log?reason=${r.reason}`}>{reason(r.reason!)}</Link><span>{count(r.count)}</span><i className="blocked" style={{ width: `${Math.max(1, (r.count / list[0].count) * 100)}%` }} /></li>)}</ol>
}

function Recent({ rows }: { rows: LogEntry[] }) {
  if (!rows.length) return <p className="muted">No security events yet.</p>
  return (
    <ul className="events">{rows.map((e) => (
      <li key={e.id}><Status tone={e.action === 'blocked' ? 'bad' : 'warn'}>{reason(e.reason)}</Status><span className="grow"><span className="mono">{e.ip}</span> {e.country && <>from {countryName(e.country)} </>}{e.host && <>to <span className="wrap">{e.host}{e.path}</span></>}</span><time dateTime={e.at}>{ago(e.at)}</time></li>
    ))}</ul>
  )
}
