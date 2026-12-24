import { type FormEvent, useState } from 'react'
import { api, get, message, useData } from '../api'
import { ago, countryName, date, reason } from '../format'
import { Form, useDraft } from '../form'
import type { Live, Lookup, Settings } from '../types'
import { Button, Choices, Input, Loaded, Note, Page, Section, Status, Tags, useAction, useServices } from '../ui'
import { GeoPicker, parseASNs, showASNs } from '../world'

export function Geofilter() {
  const settings = useData<Settings>('/settings')
  return (
    <Page title="Geofilter" intro="Choose which countries can connect. Applies to every host and port forward that doesn't have its own.">
      <Loaded from={settings}>{(s) => <Editor saved={s} onSaved={settings.setData} />}</Loaded>
    </Page>
  )
}

function Editor({ saved, onSaved }: { saved: Settings; onSaved: (s: Settings) => void }) {
  const { draft: d, set, reset, changed, revert } = useDraft<Settings>(saved)
  const live = useData<Live>('/live', 5000)
  const { toast } = useServices()
  const { busy, run } = useAction()
  if (!d) return null
  const save = async () => {
    const out = await api<Settings>('PUT', '/settings', { geo: d.geo, geo_source: d.geo_source, maxmind_account: d.maxmind_account, maxmind_license: d.maxmind_license, block_response: d.block_response })
    reset(out); onSaved(out); toast('Geofilter saved')
  }
  const geo = live.data?.geo
  return (
    <>
      <Form changed={changed} onSave={save} onRevert={revert}>
        <section className="section">
          <div className="section-body first">
            <Choices label="Mode" value={d.geo.mode} onChange={(mode) => set({ geo: { ...d.geo, mode } })} options={[
              { value: 'allow', label: 'Allow only chosen countries', help: 'The safest choice. Everyone else is refused.' },
              { value: 'block', label: 'Block chosen countries', help: 'Everyone else can connect.' },
              { value: 'off', label: 'Off', help: 'Any country can connect.' },
            ]} />
            {d.geo.mode !== 'off' && geo && !geo.country_ready && <Note tone="bad">The location data hasn't been downloaded yet. Until it is, every visitor counts as an unknown location.</Note>}
            <GeoPicker errorName="geo.countries" policy={d.geo} onChange={(g) => set({ geo: g })} />
          </div>
        </section>
        <Section title="Blocked networks" help="Refuse whole companies, such as hosting providers that attacks often come from. Works in every mode.">
          <Tags label="Network numbers" name="geo.blocked_asns" value={showASNs(d.geo.blocked_asns)} onChange={(v) => set({ geo: { ...d.geo, blocked_asns: parseASNs(v) } })} placeholder="AS14061" help="The log shows the network number of every visitor." />
        </Section>
        <Section title="What blocked visitors see">
          <Choices label="Response" value={d.block_response} onChange={(block_response) => set({ block_response })} options={[
            { value: 'drop', label: 'Nothing', help: "The connection closes before they learn that a site exists." },
            { value: 'page', label: 'An “Access denied” page', help: 'Clearer for people you know who are travelling.' },
          ]} />
        </Section>
        <Section title="Location data" help="Turns an address into a country and network. Updated every week." actions={<Button small icon="refresh" busy={busy === 'geo' || geo?.updating} onClick={() => run('geo', async () => { await api('POST', '/geo/update'); await live.reload() }, 'Location data updated')}>Update now</Button>}>
          {geo && (geo.country_ready ? <Status tone={geo.last_error ? 'warn' : 'good'}>Ready. Data from {date(geo.country_built)}.</Status> : <Status tone="bad">Not downloaded</Status>)}
          {geo?.last_error && <Note tone="warn">The last update failed {ago(geo.checked_at)}: {geo.last_error}</Note>}
          <Choices label="Source" value={d.geo_source} onChange={(geo_source) => set({ geo_source })} options={[
            { value: 'dbip', label: 'DB-IP Lite', help: 'Free, with no account needed.' },
            { value: 'maxmind', label: 'MaxMind GeoLite2', help: 'Free with an account at maxmind.com.' },
          ]} />
          {d.geo_source === 'maxmind' && (
            <div className="grid">
              <Input label="Account ID" name="maxmind_account" value={d.maxmind_account} onChange={(maxmind_account) => set({ maxmind_account })} />
              <Input label="Licence key" name="maxmind_license" type="password" value={d.maxmind_license} onChange={(maxmind_license) => set({ maxmind_license })} />
            </div>
          )}
          <p className="credit"><a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a></p>
        </Section>
      </Form>
      <CheckAddress />
    </>
  )
}

export function CheckAddress() {
  const [ip, setIp] = useState('')
  const [found, setFound] = useState<Lookup>()
  const [error, setError] = useState('')
  const go = async (e: FormEvent) => {
    e.preventDefault()
    try { setFound(await get<Lookup>(`/lookup?ip=${encodeURIComponent(ip)}`)); setError('') } catch (x) { setError(message(x)); setFound(undefined) }
  }
  return (
    <Section title="Check an address" help="See what would happen if someone connected from it, using the saved settings.">
      <form className="check" onSubmit={go}>
        <Input label="IP address" value={ip} onChange={setIp} placeholder="203.0.113.7" mono />
        <Button type="submit" icon="search">Check</Button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {found && (
        <div className="lookup">
          <p><b className="mono">{found.ip}</b> {found.kind === 'lan' ? 'is on your home network.' : found.kind === 'gateway' ? 'is Docker or your router, so it hides the real visitor.' : <>is in <b>{countryName(found.country)}</b>{found.network && <>, on {found.network} (AS{found.asn})</>}.</>}
            {found.never_block && ' It is on your never-block list.'}</p>
          {found.results.length ? <ul>{found.results.map((r) => <li key={r.target}><span>{r.name}</span><Status tone={r.reason ? 'bad' : 'good'}>{r.reason ? `Blocked: ${reason(r.reason).toLowerCase()}${r.reason === 'blocklist' ? ` (${r.detail})` : ''}` : 'Can connect'}</Status></li>)}</ul>
            : <p className="muted">There are no hosts or port forwards to check against yet.</p>}
        </div>
      )}
    </Section>
  )
}
