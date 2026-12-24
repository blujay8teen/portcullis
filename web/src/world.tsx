import { type CSSProperties, type PointerEvent, memo, type ReactNode, useMemo, useRef, useState } from 'react'
import { countries, mapSize, otherAreas, regions } from './format'
import type { GeoPolicy } from './types'
import { Button, cx, Input, Toggle } from './ui'

/** The world map. Colour and tooltip for each country come from the caller. */
export const WorldMap = memo(function WorldMap({ look, tip, onPick, label }: { look: (code: string) => { className?: string; fill?: string }; tip: (code: string) => ReactNode; onPick?: (code: string) => void; label: string }) {
  const box = useRef<HTMLDivElement>(null)
  const [hover, setHover] = useState<{ code: string; x: number; y: number } | null>(null)
  const move = (e: PointerEvent, code: string) => {
    const r = box.current!.getBoundingClientRect()
    setHover({ code, x: Math.min(Math.max(e.clientX - r.left, 70), r.width - 70), y: e.clientY - r.top })
  }
  return (
    <div className={cx('map', !!onPick && 'pickable')} ref={box} onPointerLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${mapSize.width} ${mapSize.height}`} role="img" aria-label={label}>
        {otherAreas.map((p, i) => <path key={i} d={p} className="land" />)}
        {countries.map((c) => {
          if (!c.p) return null
          const { className, fill } = look(c.c)
          return <path key={c.c} d={c.p} className={cx('land', className)} style={fill ? ({ fill } as CSSProperties) : undefined}
            onPointerMove={(e) => move(e, c.c)} onClick={onPick && (() => onPick(c.c))} />
        })}
      </svg>
      {hover && <div className="tip" style={{ left: hover.x, top: hover.y }}>{tip(hover.code)}</div>}
    </div>
  )
})

const byRegion = regions.map((r) => ({ region: r, list: countries.filter((c) => c.r === r) }))

/** Chooses the countries of a geofilter, on the map or from the list. */
export function GeoPicker({ policy, onChange, errorName }: { policy: GeoPolicy; onChange: (p: GeoPolicy) => void; errorName?: string }) {
  const [search, setSearch] = useState('')
  const chosen = useMemo(() => new Set(policy.countries), [policy.countries])
  const set = (codes: string[]) => onChange({ ...policy, countries: [...new Set(codes)].sort() })
  const toggle = (code: string) => set(chosen.has(code) ? policy.countries.filter((c) => c !== code) : [...policy.countries, code])
  const allow = policy.mode === 'allow'
  const allowed = (code: string) => policy.mode === 'off' || chosen.has(code) === allow
  const q = search.trim().toLowerCase()
  const shown = byRegion.map((r) => ({ ...r, list: r.list.filter((c) => !q || c.n.toLowerCase().includes(q) || c.c.toLowerCase() === q) })).filter((r) => r.list.length)
  return (
    <div className="geo-picker">
      <WorldMap label="World map showing which countries can connect" onPick={policy.mode === 'off' ? undefined : toggle}
        look={(c) => ({ className: allowed(c) ? 'yes' : 'no' })}
        tip={(c) => <><b>{countries.find((x) => x.c === c)!.n}</b><span>{allowed(c) ? 'Can connect' : 'Blocked'}</span></>} />
      <div className="map-key"><span><i className="yes" />Can connect</span><span><i className="no" />Blocked</span></div>
      {policy.mode !== 'off' && (
        <>
          <div className="picker-bar">
            <Input label="Find a country" name={errorName} value={search} onChange={setSearch} type="search" placeholder="Australia" />
            <span className="grow" />
            <span className="muted">{chosen.size} {allow ? 'allowed' : 'blocked'}</span>
            {chosen.size > 0 && <Button small onClick={() => set([])}>Clear all</Button>}
          </div>
          <div className="regions">
            {shown.map(({ region, list }) => {
              const all = list.every((c) => chosen.has(c.c))
              return (
                <fieldset key={region}>
                  <legend>{region}<button type="button" className="textlink" aria-label={`${all ? 'Clear' : 'Choose'} all of ${region}${q ? ' shown' : ''}`}
                    onClick={() => set(all ? policy.countries.filter((c) => !list.some((x) => x.c === c)) : [...policy.countries, ...list.map((x) => x.c)])}>{all ? 'Clear' : 'Choose all'}</button></legend>
                  <div>
                    {list.map((c) => <label key={c.c} className={cx(chosen.has(c.c) && 'on')}><input type="checkbox" checked={chosen.has(c.c)} onChange={() => toggle(c.c)} />{c.n}</label>)}
                  </div>
                </fieldset>
              )
            })}
            {!shown.length && <p className="muted">No country matches “{search}”.</p>}
          </div>
          <Toggle label="Block unknown locations" checked={policy.block_unknown} onChange={(v) => onChange({ ...policy, block_unknown: v })}
            help="Some addresses belong to no country. Computers on your own network are always let through." />
        </>
      )}
    </div>
  )
}

/** Network numbers typed as "AS13335" or "13335". */
export const parseASNs = (v: string[]) => v.map((x) => Number(x.replace(/^as/i, ''))).filter((n) => Number.isInteger(n) && n > 0 && n < 2 ** 32)
export const showASNs = (v: number[]) => v.map((n) => `AS${n}`)
