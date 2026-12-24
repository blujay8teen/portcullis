import { useState } from 'react'
import { api, useData } from '../api'
import { ago, date } from '../format'
import { Form, useDraft } from '../form'
import { Link } from '../router'
import type { Certificate, DNSAccount, Live, Meta, Settings } from '../types'
import { Area, Button, Dialog, Input, Loaded, Note, Page, Section, Select, Status, Toggle, useAction, useServices } from '../ui'

export function Certificates({ meta }: { meta: Meta }) {
  const live = useData<Live>('/live', 3000)
  const settings = useData<Settings>('/settings')
  const uploaded = useData<Certificate[]>('/certificates')
  const dns = useData<DNSAccount[]>('/dns-accounts')
  const [cert, setCert] = useState<Certificate>()
  const [acct, setAcct] = useState<DNSAccount>()
  const { busy, run } = useAction()
  const { ask } = useServices()
  const remove = async (path: string, name: string, reload: () => void) => {
    if (await ask({ title: `Delete ${name}?`, text: 'This only works if no host uses it.', confirm: 'Delete', danger: true })) run('delete', async () => { await api('DELETE', path); reload() }, 'Deleted')
  }
  return (
    <Page title="Certificates" intro="What lets browsers trust your sites and encrypt the connection.">
      <Section title="Automatic certificates" help="Free from Let's Encrypt. Renewed about a month before they end.">
        <Loaded from={live}>{(l) => !l.certs.length ? <p className="muted">Certificates appear here when you add a host that uses automatic HTTPS.</p> : (
          <ul className="list">{l.certs.map((c) => (
            <li key={c.domain} className="tall">
              <div className="grow"><b>{c.domain}</b><small>For <Link href={`/hosts/${c.host_id}`}>{c.host}</Link>{c.issuer && `, issued by ${c.issuer}`}</small>
                {c.error && <Note tone={c.state === 'valid' ? 'warn' : 'bad'}><p>{c.hint}</p><details><summary>Technical details</summary><p className="mono wrap">{c.error}</p></details></Note>}</div>
              {c.state === 'valid' ? <Status tone="good">Until {date(c.not_after!)}</Status> : c.state === 'failed' ? <Status tone="bad">Not issued</Status> : <Status tone="info">Requesting</Status>}
              {c.error && <Button small icon="refresh" busy={busy === c.domain} onClick={() => run(c.domain, () => api('POST', '/certificates/retry', { domain: c.domain }), 'Asking again')}>Try again</Button>}
            </li>
          ))}</ul>
        )}</Loaded>
      </Section>
      <Loaded from={settings}>{(s) => <Acme saved={s} onSaved={settings.setData} />}</Loaded>
      <Section title="DNS accounts" help="Let Portcullis prove you own a domain by editing its DNS. Needed for wildcard names, such as *.example.com."
        actions={<Button small icon="plus" onClick={() => setAcct({ id: 0, name: '', provider: meta.dns_providers[0].id, credentials: {} })}>Add account</Button>}>
        <Loaded from={dns}>{(rows) => rows.length ? <ul className="list">{rows.map((d) => (
          <li key={d.id}><div className="grow"><b>{d.name}</b><small>{meta.dns_providers.find((p) => p.id === d.provider)?.label}</small></div><Button small onClick={() => setAcct(d)}>Edit</Button>
            <Button kind="quiet" small icon="trash" aria-label={`Delete ${d.name}`} onClick={() => remove(`/dns-accounts/${d.id}`, d.name, dns.reload)} /></li>
        ))}</ul> : <p className="muted">None added.</p>}</Loaded>
      </Section>
      <Section title="Your own certificates" help="Upload one bought elsewhere, or from your own authority." actions={<Button small icon="plus" onClick={() => setCert({ id: 0, name: '', cert_pem: '', key_pem: '' })}>Upload</Button>}>
        <Loaded from={uploaded}>{(rows) => rows.length ? <ul className="list">{rows.map((c) => {
          const u = live.data?.uploaded[c.id]
          const soon = u && new Date(u.not_after).getTime() - Date.now() < 14 * 86400e3
          return (
            <li key={c.id}><div className="grow"><b>{c.name}</b><small>{u?.domains.join(', ')}</small></div>{u && <Status tone={soon ? 'warn' : 'good'}>{soon ? `Ends ${ago(u.not_after)}` : `Until ${date(u.not_after)}`}</Status>}
              <Button small onClick={() => setCert({ ...c, cert_pem: '', key_pem: '' })}>Replace</Button><Button kind="quiet" small icon="trash" aria-label={`Delete ${c.name}`} onClick={() => remove(`/certificates/${c.id}`, c.name, uploaded.reload)} /></li>
          )
        })}</ul> : <p className="muted">None uploaded.</p>}</Loaded>
      </Section>
      {cert && <EditCert value={cert} onClose={() => setCert(undefined)} onSaved={() => { setCert(undefined); uploaded.reload(); live.reload() }} />}
      {acct && <EditAccount meta={meta} value={acct} onClose={() => setAcct(undefined)} onSaved={() => { setAcct(undefined); dns.reload() }} />}
    </Page>
  )
}

function Acme({ saved, onSaved }: { saved: Settings; onSaved: (s: Settings) => void }) {
  const { draft: d, set, reset, changed, revert } = useDraft<Settings>(saved)
  const { toast } = useServices()
  if (!d) return null
  return (
    <Form changed={changed} onRevert={revert} onSave={async () => { const o = await api<Settings>('PUT', '/settings', { acme_email: d.acme_email, acme_staging: d.acme_staging }); reset(o); onSaved(o); toast('Saved') }}>
      <Section title="Let's Encrypt" help="Using automatic certificates means you accept Let's Encrypt's subscriber agreement.">
        <Input label="Email address" name="acme_email" type="email" value={d.acme_email} onChange={(acme_email) => set({ acme_email })} help="Optional. Kept with your Let's Encrypt account." />
        <Toggle label="Test mode" checked={d.acme_staging} onChange={(acme_staging) => set({ acme_staging })} help="Gets practice certificates that browsers don't trust. Use it while you set up port forwarding, so mistakes don't use up Let's Encrypt's weekly limits." />
      </Section>
    </Form>
  )
}

function EditCert({ value, onClose, onSaved }: { value: Certificate; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(value)
  const { toast } = useServices()
  return (
    <Dialog title={value.id ? `Replace ${value.name}` : 'Upload certificate'} onClose={onClose} wide>
      <Form changed={false} always saveLabel="Save certificate" onSave={async () => { await api(v.id ? 'PUT' : 'POST', '/certificates' + (v.id ? `/${v.id}` : ''), v); toast('Certificate saved'); onSaved() }}>
        <div className="dialog-body">
          <Input label="Name" name="name" value={v.name} onChange={(name) => setV({ ...v, name })} />
          <Area label="Certificate" name="cert_pem" rows={7} value={v.cert_pem} onChange={(cert_pem) => setV({ ...v, cert_pem })} placeholder="-----BEGIN CERTIFICATE-----" help="Include any intermediate certificates below your own." />
          <Area label="Private key" name="key_pem" rows={5} value={v.key_pem} onChange={(key_pem) => setV({ ...v, key_pem })} placeholder="-----BEGIN PRIVATE KEY-----" help="Stored encrypted and never shown again." />
        </div>
      </Form>
    </Dialog>
  )
}

function EditAccount({ meta, value, onClose, onSaved }: { meta: Meta; value: DNSAccount; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(value)
  const { toast } = useServices()
  const p = meta.dns_providers.find((x) => x.id === v.provider)!
  return (
    <Dialog title={value.id ? `Edit ${value.name}` : 'Add DNS account'} onClose={onClose}>
      <Form changed={false} always saveLabel="Save account" onSave={async () => { await api(v.id ? 'PUT' : 'POST', '/dns-accounts' + (v.id ? `/${v.id}` : ''), v); toast('DNS account saved'); onSaved() }}>
        <div className="dialog-body">
          <Select label="Provider" name="provider" value={v.provider} onChange={(provider) => setV({ ...v, provider, credentials: {} })} options={meta.dns_providers.map((x) => ({ value: x.id, label: x.label }))} help={p.help} />
          <Input label="Name" name="name" value={v.name} onChange={(name) => setV({ ...v, name })} placeholder={p.label} />
          {p.fields.map((f) => <Input key={f.key} label={f.label} name={`credentials.${f.key}`} type="password" autoComplete="new-password" value={v.credentials[f.key] ?? ''} onChange={(x) => setV({ ...v, credentials: { ...v.credentials, [f.key]: x } })} />)}
        </div>
      </Form>
    </Dialog>
  )
}
