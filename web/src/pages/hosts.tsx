import { useEffect, useState } from 'react'
import { api, useData } from '../api'
import { appOf, apps } from '../apps'
import { date, plural } from '../format'
import { Form, useDraft } from '../form'
import { Icon } from '../icons'
import { Link, navigate } from '../router'
import type { AccessList, Certificate, CertStatus, DNSAccount, Header, Host, Live, PathRule, Settings, Upstream } from '../types'
import { Button, Choices, Copy, Empty, Input, LinkButton, Loaded, Note, NumberInput, Page, Section, Select, Status, Switch, Tags, Toggle, useAction, useServices } from '../ui'
import { GeoPicker } from '../world'

export const wafNames = { off: 'Off', detect: 'Log only', block: 'Block' }

function health(h: { id: number; enabled: boolean; monitor: boolean }, live: Live | undefined, prefix = 'host') {
  if (!h.enabled) return <Status tone="idle">Turned off</Status>
  if (!h.monitor) return <Status tone="idle">Not checked</Status>
  const s = live?.health[`${prefix}:${h.id}`]
  if (!s) return <Status tone="idle">Checking</Status>
  return s.up ? <Status tone="good">Responding</Status> : <Status tone="bad">Not responding</Status>
}
export { health }

function https(h: Host, certs: CertStatus[] = []) {
  if (h.tls.mode === 'off') return <Status tone="warn">No HTTPS</Status>
  if (h.tls.mode === 'custom') return <Status tone="good">Own certificate</Status>
  const mine = certs.filter((c) => c.host_id === h.id)
  if (mine.some((c) => c.state === 'failed')) return <Status tone="bad">No certificate</Status>
  if (!h.enabled) return <Status tone="idle">Paused</Status>
  if (!mine.length || mine.some((c) => c.state === 'pending')) return <Status tone="info">Getting certificate</Status>
  const end = mine.map((c) => c.not_after!).sort()[0]
  return <Status tone="good">Until {date(end)}</Status>
}

function geoText(mode: string, g: Host['security']['geo'], s?: Settings) {
  const p = mode === 'inherit' ? s?.geo : mode === 'off' ? undefined : g
  if (!p || p.mode === 'off') return 'Any country'
  return `${p.mode === 'allow' ? 'Only' : 'Not'} ${p.countries.length <= 4 ? p.countries.join(', ') : plural(p.countries.length, 'country', 'countries')}`
}
export { geoText }

export function Hosts() {
  const hosts = useData<Host[]>('/hosts')
  const live = useData<Live>('/live', 5000)
  const settings = useData<Settings>('/settings')
  const { run } = useAction()
  const toggle = (h: Host, enabled: boolean) => run('toggle', async () => { await api('PUT', `/hosts/${h.id}`, { ...h, enabled }); await hosts.reload() }, `${h.name} turned ${enabled ? 'on' : 'off'}`)
  return (
    <Page title="Proxy hosts" intro="Websites people reach by domain name." actions={<LinkButton href="/hosts/new" kind="primary" icon="plus">Add host</LinkButton>}>
      <Loaded from={hosts}>{(list) => !list.length ? (
        <Empty title="No proxy hosts yet" action={<LinkButton href="/hosts/new" kind="primary" icon="plus">Add your first host</LinkButton>}>
          A host connects a domain name, such as jellyfin.example.com, to an app on your server.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table className="rows">
            <thead><tr><th>Site</th><th>App</th><th>HTTPS</th><th>Who can connect</th><th>Attack filter</th><th>On</th></tr></thead>
            <tbody>{list.map((h) => {
              const waf = h.security.waf === 'inherit' ? settings.data?.waf_mode : h.security.waf
              return (
                <tr key={h.id}>
                  <td data-l="Site"><Link href={`/hosts/${h.id}`} className="main">{h.name}</Link>
                    <small>{h.name !== h.domains[0] || h.domains.length > 1 ? h.domains.slice(0, 2).join(', ') + (h.domains.length > 2 ? ` and ${h.domains.length - 2} more` : '') : ''}</small></td>
                  <td data-l="App">{health(h, live.data)}<small className="mono">{h.upstream.scheme}://{h.upstream.host}:{h.upstream.port}</small></td>
                  <td data-l="HTTPS">{https(h, live.data?.certs)}</td>
                  <td data-l="Who can connect">{geoText(h.security.geo_mode, h.security.geo, settings.data)}{h.security.access_list_id > 0 && <small>Access list applied</small>}</td>
                  <td data-l="Attack filter">{waf ? wafNames[waf] : ''}</td>
                  <td data-l="On"><Switch label={`${h.name} on`} checked={h.enabled} onChange={(v) => toggle(h, v)} /></td>
                </tr>
              )
            })}</tbody>
          </table>
        </div>
      )}</Loaded>
    </Page>
  )
}

const blank: Host = {
  id: 0, enabled: true, name: '', app: 'jellyfin', domains: [], upstream: { scheme: 'http', host: '', port: 8096, verify_tls: true },
  tls: { mode: 'auto', challenge: 'http', dns_account_id: 0, certificate_id: 0, force_https: true, hsts: true, hsts_subdomains: false },
  paths: [], request_headers: [], response_headers: [], max_body_mb: 0,
  security: {
    geo_mode: 'inherit', geo: { mode: 'allow', countries: [], block_unknown: true, blocked_asns: [] }, access_list_id: 0, waf: 'inherit', waf_exclusions: appOf('jellyfin').ignore!,
    rate_mode: 'inherit', rate: { per_second: 50, burst: 300 }, security_headers: true, block_exploits: true, login_guard: false, login_paths: appOf('jellyfin').login!,
  },
  monitor: true,
}

export function HostEditor({ id }: { id: number }) {
  const list = useData<Host[]>(id ? '/hosts' : null)
  const access = useData<AccessList[]>('/access-lists')
  const dns = useData<DNSAccount[]>('/dns-accounts')
  const certs = useData<Certificate[]>('/certificates')
  const settings = useData<Settings>('/settings')
  const initial = id ? list.data?.find((h) => h.id === id) : blank
  const { draft, set, reset, changed, revert } = useDraft(initial)
  const { toast, ask } = useServices()
  const { busy, run } = useAction()
  const [test, setTest] = useState<{ ok: boolean; message: string }>()
  useEffect(() => setTest(undefined), [draft?.upstream])

  if (id && list.data && !initial) return <Page title="Host not found" back={{ href: '/hosts', label: 'Proxy hosts' }}><p>It may have been deleted.</p></Page>
  if (!draft) return <Loaded from={list}>{() => null}</Loaded>
  const app = appOf(draft.app)
  const sec = (p: Partial<Host['security']>) => set((d) => ({ ...d, security: { ...d.security, ...p } }))
  const tls = (p: Partial<Host['tls']>) => set((d) => ({ ...d, tls: { ...d.tls, ...p } }))
  const up = (p: Partial<Upstream>) => set((d) => ({ ...d, upstream: { ...d.upstream, ...p } }))
  const pickApp = (v: string) => {
    const a = appOf(v)
    set((d) => ({ ...d, app: v, upstream: { ...d.upstream, port: a.port, scheme: a.scheme ?? 'http', verify_tls: a.scheme !== 'https' }, security: { ...d.security, login_paths: a.login ?? [], login_guard: false, waf_exclusions: a.ignore ?? [] } }))
  }
  const save = async () => {
    const out = await api<Host>(id ? 'PUT' : 'POST', id ? `/hosts/${id}` : '/hosts', draft)
    toast(id ? 'Saved' : `${out.name} added`)
    reset(out)
    if (!id) navigate('/hosts', { force: true })
  }
  const remove = async () => {
    if (!(await ask({ title: `Delete ${draft.name || draft.domains[0]}?`, text: 'Visitors will no longer be able to reach it. The app itself is not affected.', confirm: 'Delete host', danger: true }))) return
    if (await run('delete', () => api('DELETE', `/hosts/${id}`), 'Host deleted')) navigate('/hosts', { force: true })
  }
  const wildcard = draft.domains.some((d) => d.startsWith('*.'))
  return (
    <Page title={id ? draft.name || draft.domains[0] || 'Host' : 'Add host'} back={{ href: '/hosts', label: 'Proxy hosts' }}
      actions={id ? <Button kind="quiet" icon="trash" busy={busy === 'delete'} onClick={remove}>Delete</Button> : undefined}>
      <Form changed={changed} always={!id} onSave={save} onRevert={id ? revert : undefined} saveLabel={id ? 'Save changes' : 'Add host'}>
        <Section title="Site and app" help="Where visitors go, and where their requests are sent.">
          <div className="grid">
            <Select label="App" value={draft.app || 'other'} onChange={pickApp} options={apps.map((a) => ({ value: a.id, label: a.label }))} help="Fills in the usual port and sign-in page." />
            <Input label="Name" name="name" value={draft.name} onChange={(name) => set({ name })} placeholder={draft.domains[0] ?? app.label} help="Shown here and in alerts. Optional." />
            <Tags label="Domain names" name="domains" value={draft.domains} onChange={(domains) => set({ domains })} placeholder="jellyfin.example.com" help="Each needs a DNS record that points to your home's public address." />
          </div>
          <div className="grid target">
            <Select label="Connect with" name="upstream.scheme" value={draft.upstream.scheme} onChange={(scheme) => up({ scheme })} options={[{ value: 'http', label: 'http' }, { value: 'https', label: 'https' }]} help="How the app itself is served." />
            <Input label="App address" name="upstream.host" value={draft.upstream.host} onChange={(host) => up({ host })} placeholder="192.168.1.10 or jellyfin" mono help="Your Unraid server's IP address, or a container name." />
            <NumberInput label="App port" name="upstream.port" min={1} max={65535} value={draft.upstream.port} onChange={(port) => up({ port })} />
          </div>
          {draft.upstream.scheme === 'https' && <Toggle label="Check the app's certificate" checked={draft.upstream.verify_tls} onChange={(verify_tls) => up({ verify_tls })} help="Turn this off if the app uses a self-signed certificate." />}
          <div className="inline">
            <Button icon="refresh" busy={busy === 'test'} disabled={!draft.upstream.host} onClick={() => run('test', async () => setTest(await api('POST', '/upstream/test', draft.upstream)))}>Test connection</Button>
            {test && <Status tone={test.ok ? 'good' : 'bad'}>{test.message}</Status>}
          </div>
          {app.tip && <Note><p>{app.tip}</p>{app.code && <div className="code"><pre>{app.code}</pre><Copy text={app.code} /></div>}</Note>}
        </Section>

        <Section title="HTTPS" help="Encrypts the connection between visitors and your home.">
          <Choices label="Certificate" value={draft.tls.mode} onChange={(mode) => tls({ mode, ...(mode !== 'off' && draft.tls.mode === 'off' ? { force_https: true, hsts: true } : {}) })} options={[
            { value: 'auto', label: 'Automatic', help: "Free from Let's Encrypt and renewed for you." },
            { value: 'custom', label: 'My own', help: 'Use a certificate you uploaded.' },
            { value: 'off', label: 'None', help: 'Not encrypted. Passwords can be read along the way.' },
          ]} />
          {draft.tls.mode === 'auto' && (
            <>
              <Choices label="How to prove you own the domain" name="tls.challenge" value={draft.tls.challenge} onChange={(challenge) => tls({ challenge })} options={[
                { value: 'http', label: 'Through ports 80 and 443', help: 'Works once your router forwards both ports here.' },
                { value: 'dns', label: 'Through my DNS provider', help: 'Needed for wildcard names. Works even with port 80 closed.' },
              ]} />
              {wildcard && draft.tls.challenge === 'http' && <Note tone="warn">Wildcard names need the DNS method.</Note>}
              {draft.tls.challenge === 'dns' && (dns.data?.length ? (
                <Select label="DNS account" name="tls.dns_account_id" value={draft.tls.dns_account_id} onChange={(dns_account_id) => tls({ dns_account_id })} options={[{ value: 0, label: 'Choose an account' }, ...dns.data.map((d) => ({ value: d.id, label: d.name }))]} />
              ) : <Note>Add a DNS account first, on the <Link href="/certificates">Certificates</Link> page.</Note>)}
            </>
          )}
          {draft.tls.mode === 'custom' && (certs.data?.length ? (
            <Select label="Certificate to use" name="tls.certificate_id" value={draft.tls.certificate_id} onChange={(certificate_id) => tls({ certificate_id })} options={[{ value: 0, label: 'Choose a certificate' }, ...certs.data.map((c) => ({ value: c.id, label: c.name }))]} />
          ) : <Note>Upload a certificate first, on the <Link href="/certificates">Certificates</Link> page.</Note>)}
          {draft.tls.mode !== 'off' && (
            <>
              <Toggle label="Always use HTTPS" checked={draft.tls.force_https} onChange={(force_https) => tls({ force_https, hsts: force_https && draft.tls.hsts })} help="Sends visitors who arrive over http to the https address." />
              <Toggle label="Tell browsers to remember HTTPS" checked={draft.tls.hsts} disabled={!draft.tls.force_https} onChange={(hsts) => tls({ hsts })} help="Browsers then refuse to use plain http for a year (HSTS)." />
              {draft.tls.hsts && <Toggle label="Include subdomains" checked={draft.tls.hsts_subdomains} onChange={(hsts_subdomains) => tls({ hsts_subdomains })} help="Turn on only if every subdomain of this name uses HTTPS." />}
            </>
          )}
        </Section>

        <Section title="Who can connect" help="Checked before a visitor sees anything.">
          <Choices label="Countries" value={draft.security.geo_mode} onChange={(geo_mode) => sec({ geo_mode })} options={[
            { value: 'inherit', label: 'Use the main geofilter', help: settings.data ? `Now: ${geoText('inherit', draft.security.geo, settings.data).toLowerCase().replace(/\b[a-z]{2}\b(?=,|$)/g, (x) => x.toUpperCase())}` : undefined },
            { value: 'custom', label: 'Choose for this site', help: 'Replaces the main geofilter here.' },
            { value: 'off', label: 'Any country', help: 'Bans and blocklists still apply.' },
          ]} />
          {draft.security.geo_mode === 'custom' && (
            <>
              <Choices label="Listed countries" value={draft.security.geo.mode === 'off' ? 'allow' : draft.security.geo.mode} onChange={(mode) => sec({ geo: { ...draft.security.geo, mode } })}
                options={[{ value: 'allow', label: 'Allow only these' }, { value: 'block', label: 'Block these' }]} />
              <GeoPicker errorName="security.geo.countries" policy={{ ...draft.security.geo, mode: draft.security.geo.mode === 'off' ? 'allow' : draft.security.geo.mode }} onChange={(geo) => sec({ geo })} />
            </>
          )}
          <Select label="Access list" name="security.access_list_id" value={draft.security.access_list_id} onChange={(access_list_id) => sec({ access_list_id })}
            options={[{ value: 0, label: 'No access list' }, ...(access.data ?? []).map((a) => ({ value: a.id, label: a.name }))]} help={<>Limits this site to certain addresses. Create them on the <Link href="/access">Access lists</Link> page.</>} />
        </Section>

        <Section title="Protection" help="Checked on every request.">
          <Toggle label="Ban after failed sign-ins" checked={draft.security.login_guard} onChange={(login_guard) => sec({ login_guard })} help="Counts sign-ins the app refuses with 401 or 403, then bans the address. Leave this off if you rely on the app's own limit, as Jellyfin has." />
          {draft.security.login_guard && <Tags label="Sign-in addresses" name="security.login_paths" value={draft.security.login_paths} onChange={(login_paths) => sec({ login_paths })} placeholder="/login" help="The path the app's sign-in form is sent to. Leave empty to watch every form." />}
          <Select label="Attack filter" value={draft.security.waf} onChange={(waf) => sec({ waf })} options={[
            { value: 'inherit', label: `Same as main setting${settings.data ? ` (${wafNames[settings.data.waf_mode].toLowerCase()})` : ''}` }, { value: 'off', label: 'Off' }, { value: 'detect', label: 'Log only' }, { value: 'block', label: 'Block' },
          ]} help="Looks for SQL injection, script injection and similar attacks." />
          {draft.security.waf !== 'off' && <Tags label="Attack rules to ignore" name="security.waf_exclusions" value={draft.security.waf_exclusions.map(String)} onChange={(v) => sec({ waf_exclusions: v.map(Number).filter(Number.isInteger) })} placeholder="942100" help="Add a rule's number, found in the log, if it blocks something harmless." />}
          <Select label="Request limit" value={draft.security.rate_mode} onChange={(rate_mode) => sec({ rate_mode })} options={[{ value: 'inherit', label: 'Same as main setting' }, { value: 'custom', label: 'Choose for this site' }, { value: 'off', label: 'No limit' }]} />
          {draft.security.rate_mode === 'custom' && (
            <div className="grid">
              <NumberInput label="Steady rate" name="security.rate.per_second" value={draft.security.rate.per_second} step={0.1} onChange={(per_second) => sec({ rate: { ...draft.security.rate, per_second } })} suffix="per second" />
              <NumberInput label="Burst" name="security.rate.burst" value={draft.security.rate.burst} onChange={(burst) => sec({ rate: { ...draft.security.rate, burst } })} suffix="requests" />
            </div>
          )}
          <Toggle label="Refuse known attack paths" checked={draft.security.block_exploits} onChange={(block_exploits) => sec({ block_exploits })} help="Answers “not found” for paths such as /.env and /wp-login.php, and counts them towards a ban." />
          <Toggle label="Add security headers" checked={draft.security.security_headers} onChange={(security_headers) => sec({ security_headers })} help="Tells browsers to block some attacks, and hides which software the app runs on." />
        </Section>

        <Section title="Private paths" help="Treat part of the site differently from the rest.">
          <Paths value={draft.paths} onChange={(paths) => set({ paths })} />
        </Section>

        <details className="section more">
          <summary><Icon name="next" size={16} />More options</summary>
          <div className="section-body">
            <NumberInput label="Largest upload" name="max_body_mb" value={draft.max_body_mb} onChange={(max_body_mb) => set({ max_body_mb })} suffix="MB" help="0 means no limit." />
            <Toggle label="Check that the app is running" checked={draft.monitor} onChange={(monitor) => set({ monitor })} help="Every 30 seconds. Sends an alert if it stops answering." />
            <Headers label="Headers sent to the app" value={draft.request_headers} onChange={(request_headers) => set({ request_headers })} />
            <Headers label="Headers sent to visitors" value={draft.response_headers} onChange={(response_headers) => set({ response_headers })} />
          </div>
        </details>
      </Form>
    </Page>
  )
}

function Paths({ value, onChange }: { value: PathRule[]; onChange: (v: PathRule[]) => void }) {
  const edit = (i: number, p: Partial<PathRule>) => onChange(value.map((x, j) => (j === i ? { ...x, ...p } : x)))
  return (
    <div className="stack-list">
      {value.map((p, i) => (
        <div key={i} className="path-rule">
          <Input label="Path" name="paths" value={p.path} onChange={(path) => edit(i, { path })} placeholder="/admin" mono />
          <Select label="What to do" value={p.action} onChange={(action) => edit(i, { action, upstream: action === 'proxy' ? p.upstream ?? { scheme: 'http', host: '', port: 80, verify_tls: true } : undefined })}
            options={[{ value: 'lan_only', label: 'Home network only' }, { value: 'deny', label: 'Block everyone' }, { value: 'proxy', label: 'Send to another app' }]} />
          <Button kind="quiet" icon="trash" aria-label={`Remove ${p.path || 'path'}`} onClick={() => onChange(value.filter((_, j) => j !== i))} />
          {p.upstream && (
            <div className="path-target">
              <Select label="Connect with" value={p.upstream.scheme} onChange={(scheme) => edit(i, { upstream: { ...p.upstream!, scheme } })} options={[{ value: 'http', label: 'http' }, { value: 'https', label: 'https' }]} />
              <Input label="App address" value={p.upstream.host} onChange={(host) => edit(i, { upstream: { ...p.upstream!, host } })} mono />
              <NumberInput label="Port" min={1} value={p.upstream.port} onChange={(port) => edit(i, { upstream: { ...p.upstream!, port } })} />
            </div>
          )}
        </div>
      ))}
      <Button icon="plus" onClick={() => onChange([...value, { path: '', action: 'lan_only' }])}>Add path</Button>
    </div>
  )
}

function Headers({ label, value, onChange }: { label: string; value: Header[]; onChange: (v: Header[]) => void }) {
  const edit = (i: number, p: Partial<Header>) => onChange(value.map((x, j) => (j === i ? { ...x, ...p } : x)))
  return (
    <fieldset className="stack-list">
      <legend>{label}</legend>
      {value.map((h, i) => (
        <div key={i} className="header-row">
          <Input label="Name" value={h.name} onChange={(name) => edit(i, { name })} mono />
          <Input label="Value" value={h.value} onChange={(v) => edit(i, { value: v })} mono placeholder="Empty removes the header" />
          <Button kind="quiet" icon="trash" aria-label={`Remove ${h.name || 'header'}`} onClick={() => onChange(value.filter((_, j) => j !== i))} />
        </div>
      ))}
      <Button small icon="plus" onClick={() => onChange([...value, { name: '', value: '' }])}>Add header</Button>
    </fieldset>
  )
}
