import { type ReactNode, useState } from 'react'
import { api, get, message, useData } from '../api'
import { ago, dateTime, lines } from '../format'
import { Form, useDraft } from '../form'
import { Link, useLocation } from '../router'
import type { AuditEntry, Me, Meta, Settings as S } from '../types'
import { Area, Button, Choices, Copy, Dialog, Input, Loaded, Note, NumberInput, Page, Section, Status, Tags, Toggle, useAction, useServices } from '../ui'

const tabs = [{ href: '/settings', label: 'General' }, { href: '/settings/account', label: 'Account' }, { href: '/settings/history', label: 'Change history' }]

export function Settings({ meta }: { meta: Meta }) {
  const { path } = useLocation()
  return (
    <Page title="Settings">
      <nav className="tabs" aria-label="Settings">{tabs.map((t) => <Link key={t.href} href={t.href} aria-current={path === t.href ? 'page' : undefined}>{t.label}</Link>)}</nav>
      {path === '/settings/account' ? <Account /> : path === '/settings/history' ? <History /> : <General meta={meta} />}
    </Page>
  )
}

function General({ meta }: { meta: Meta }) {
  const settings = useData<S>('/settings')
  return <Loaded from={settings}>{(s) => <GeneralForm meta={meta} saved={s} onSaved={settings.setData} />}</Loaded>
}

function GeneralForm({ meta, saved, onSaved }: { meta: Meta; saved: S; onSaved: (s: S) => void }) {
  const { draft: d, set, reset, changed, revert } = useDraft<S>(saved)
  const { toast } = useServices()
  const { busy, run } = useAction()
  if (!d) return null
  const save = async () => {
    const o = await api<S>('PUT', '/settings', { gateway_treatment: d.gateway_treatment, hiding_addresses: d.hiding_addresses, trusted_proxies: d.trusted_proxies, log_days: d.log_days, log_requests: d.log_requests })
    reset(o); onSaved(o); toast('Settings saved')
  }
  return (
    <>
      <Form changed={changed} onSave={save} onRevert={revert}>
        <Section title="Hidden addresses" help="Docker or a router sometimes replaces a visitor's address with its own. Portcullis then can't tell a neighbour from a stranger on the other side of the world.">
          <Choices label="Treat these connections as" value={d.gateway_treatment} onChange={(gateway_treatment) => set({ gateway_treatment })} options={[
            { value: 'visitor', label: 'Strangers', help: 'The safe choice. They count as an unknown location.' },
            { value: 'lan', label: 'My home network', help: 'They skip the geofilter, bans and blocklists. Choose this only if you are sure no internet traffic arrives this way.' },
          ]} />
          <Tags label="Other addresses that hide visitors" name="hiding_addresses" value={d.hiding_addresses} onChange={(hiding_addresses) => set({ hiding_addresses })} placeholder="192.168.1.1" help="Docker's address is found automatically. Add your router if visitors from the internet show up in the log with its address." />
          <Note tone="warn"><p>If the Overview warns about this, fix the cause as well:</p>
            <ol>
              <li>If your domains have an AAAA (IPv6) record, remove it, or turn on IPv6 for the Docker network.</li>
              <li>If you open your own domains from home, your router may be the one hiding the address. Set your home DNS to point them straight at your server.</li>
              <li>If every visitor is affected, give the container its own address on br0, or use host networking.</li>
            </ol></Note>
        </Section>
        <Section title="Trusted proxies" help="Leave this empty when your router forwards ports straight here. If you put another proxy in front, such as Cloudflare, list its addresses so that Portcullis sees the real visitor.">
          <Area label="Addresses" name="trusted_proxies" value={d.trusted_proxies.join('\n')} onChange={(v) => set({ trusted_proxies: v.endsWith('\n') ? [...lines(v), ''] : lines(v) })} help="One address or range per line. Anyone at these addresses can claim to be any visitor. If a proxy here doesn't say who the visitor is, they count as a stranger." />
        </Section>
        <Section title="Log">
          <NumberInput label="Keep entries for" name="log_days" min={1} max={365} value={d.log_days} onChange={(log_days) => set({ log_days })} suffix="days" help="The oldest entries go sooner if there are more than 500,000." />
          <Toggle label="Log ordinary requests" checked={d.log_requests} onChange={(log_requests) => set({ log_requests })} help="When off, only blocked and suspicious requests are kept. Totals are still counted." />
        </Section>
      </Form>
      <Section title="Backups" help="The database is copied every day into the backups folder in your appdata, and the last 7 copies are kept."
        actions={<Button small busy={busy === 'backup'} onClick={() => run('backup', () => api('POST', '/backup'), 'Backup saved')}>Back up now</Button>}>
        <p className="muted">To move to another server, copy the whole appdata folder. Passwords and keys inside it can't be read without the secret.key file.</p>
      </Section>
      <Section title="About">
        <p>Portcullis {meta.version}. Listening on port {meta.http_port} for http, {meta.https_port} for https and {meta.admin_port} for this page, inside the container.</p>
      </Section>
    </>
  )
}

function Account() {
  const me = useData<Me>('/me')
  return <Loaded from={me}>{(m) => <AccountPage me={m} reload={me.reload} />}</Loaded>
}

function AccountPage({ me, reload }: { me: Me; reload: () => void }) {
  const [v, setV] = useState({ current: '', password: '' })
  const [dialog, setDialog] = useState<'on' | 'off'>()
  const { toast } = useServices()
  const { busy, run } = useAction()
  return (
    <>
      <Section title="Two-factor sign-in" help="Asks for a code from your phone as well as your password."
        actions={me.totp ? <Button small onClick={() => setDialog('off')}>Turn off</Button> : <Button small kind="primary" onClick={() => setDialog('on')}>Turn on</Button>}>
        {me.totp ? <><Status tone="good">On</Status><p className="muted">{me.recovery_left} of 10 recovery codes left.{me.recovery_left < 3 && ' Turn two-factor sign-in off and on again to get new ones.'}</p></> : <Status tone="warn">Off</Status>}
      </Section>
      <Section title="Password" help={`You sign in as ${me.username}.`}>
        <Form changed={!!(v.current || v.password)} saveLabel="Change password" onSave={async () => { await api('PUT', '/me/password', v); setV({ current: '', password: '' }); toast('Password changed. Other browsers were signed out.'); reload() }}>
          <div className="grid">
            <Input label="Current password" name="current" type="password" autoComplete="current-password" value={v.current} onChange={(current) => setV({ ...v, current })} />
            <Input label="New password" name="password" type="password" autoComplete="new-password" value={v.password} onChange={(password) => setV({ ...v, password })} help="At least 12 characters." />
          </div>
        </Form>
      </Section>
      <Section title="Signed-in browsers" actions={me.sessions.length > 1 && <Button small busy={busy === 'all'} onClick={() => run('all', async () => { await api('DELETE', '/sessions'); reload() }, 'Signed out everywhere else')}>Sign out all others</Button>}>
        <ul className="list">{me.sessions.map((s) => (
          <li key={s.id}><div className="grow"><b>{browser(s.user_agent)}</b><small>{s.ip}, {s.current ? 'this browser' : `last used ${ago(s.last_seen)}`}</small></div>
            {!s.current && <Button small busy={busy === s.id} onClick={() => run(s.id, async () => { await api('DELETE', `/sessions/${s.id}`); reload() }, 'Signed out')}>Sign out</Button>}</li>
        ))}</ul>
      </Section>
      {dialog === 'on' && <TurnOn onClose={() => { setDialog(undefined); reload() }} />}
      {dialog === 'off' && <TurnOff onClose={() => setDialog(undefined)} onDone={() => { setDialog(undefined); reload() }} />}
    </>
  )
}

function browser(ua: string) {
  const b = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Unknown browser'
  const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : ''
  return os ? `${b} on ${os}` : b
}

function QR({ bits }: { bits: boolean[][] }) {
  const n = bits.length
  return <svg className="qr" viewBox={`-3 -3 ${n + 6} ${n + 6}`} role="img" aria-label="QR code for your authenticator app" shapeRendering="crispEdges"><rect x="-3" y="-3" width={n + 6} height={n + 6} fill="#fff" /><path fill="#000" d={bits.flatMap((r, y) => r.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : ''))).join('')} /></svg>
}

function TurnOn({ onClose }: { onClose: () => void }) {
  const [current, setCurrent] = useState('')
  const [code, setCode] = useState('')
  const [setup, setSetup] = useState<{ secret: string; qr: boolean[][] }>()
  const [codes, setCodes] = useState<string[]>()
  let body: ReactNode
  if (codes) body = (
    <>
      <div className="dialog-body"><Note tone="good">Two-factor sign-in is on.</Note><p>Save these recovery codes somewhere safe. Each one works once if you lose your phone. They won't be shown again.</p>
        <div className="code"><pre>{codes.join('\n')}</pre><Copy text={codes.join('\n')} /></div></div>
      <div className="dialog-foot"><Button kind="primary" onClick={onClose}>I've saved them</Button></div>
    </>
  )
  else if (setup) body = (
    <Form key="code" changed={false} always saveLabel="Turn on" onSave={async () => setCodes((await api<{ recovery: string[] }>('PUT', '/me/totp', { code })).recovery)}>
      <div className="dialog-body"><p>Scan this with an authenticator app, then enter the code it shows.</p><QR bits={setup.qr} />
        <p className="help">Can't scan it? Enter this key instead: <span className="mono wrap">{setup.secret}</span></p>
        <Input label="6-digit code" name="code" value={code} onChange={setCode} inputMode="numeric" autoComplete="one-time-code" autoFocus /></div>
    </Form>
  )
  else body = (
    <Form key="pw" changed={false} always saveLabel="Continue" onSave={async () => setSetup(await api('POST', '/me/totp', { current }))}>
      <div className="dialog-body"><Input label="Your password" name="current" type="password" autoComplete="current-password" value={current} onChange={setCurrent} autoFocus /></div>
    </Form>
  )
  return <Dialog title="Turn on two-factor sign-in" onClose={onClose}>{body}</Dialog>
}

function TurnOff({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [current, setCurrent] = useState('')
  const { toast } = useServices()
  return (
    <Dialog title="Turn off two-factor sign-in" onClose={onClose}>
      <Form changed={false} always saveLabel="Turn off" onSave={async () => { await api('DELETE', '/me/totp', { current }); toast('Two-factor sign-in is off'); onDone() }}>
        <div className="dialog-body"><p>Your password alone will be enough to sign in.</p><Input label="Your password" name="current" type="password" autoComplete="current-password" value={current} onChange={setCurrent} autoFocus /></div>
      </Form>
    </Dialog>
  )
}

function History() {
  const first = useData<AuditEntry[]>('/audit')
  const [older, setOlder] = useState<AuditEntry[]>([])
  const [end, setEnd] = useState(false)
  const { toast } = useServices()
  return (
    <Section title="Change history" help="Every sign-in and change made here, kept for a year.">
      <Loaded from={first}>{(rows) => {
        const all = [...rows, ...older]
        const more = async () => {
          try { const p = await get<AuditEntry[]>(`/audit?before=${all[all.length - 1].id}`); setOlder((o) => [...o, ...p]); setEnd(p.length < 100) } catch (e) { toast(message(e), 'bad') }
        }
        return (
          <>
            <div className="table-wrap"><table className="rows"><thead><tr><th>Time</th><th>What</th><th>Change</th><th>Who</th></tr></thead>
              <tbody>{all.map((e) => <tr key={e.id}><td data-l="Time">{dateTime(e.at)}</td><td data-l="What">{e.target}</td><td data-l="Change">{e.detail}</td><td data-l="Who">{e.actor}<small className="mono">{e.ip}</small></td></tr>)}</tbody></table></div>
            {rows.length === 100 && !end && <div className="center"><Button onClick={more}>Show older changes</Button></div>}
          </>
        )
      }}</Loaded>
    </Section>
  )
}
