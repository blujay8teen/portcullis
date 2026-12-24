import { useState } from 'react'
import { api, useData } from '../api'
import { ago } from '../format'
import { Form } from '../form'
import type { Channel, Live, Meta } from '../types'
import { Button, Dialog, Empty, Input, Loaded, Page, Select, Status, Switch, useAction, useServices } from '../ui'

export function Alerts({ meta }: { meta: Meta }) {
  const rows = useData<Channel[]>('/channels')
  const live = useData<Live>('/live', 5000)
  const [editing, setEditing] = useState<Channel>()
  const { busy, run } = useAction()
  const { ask } = useServices()
  const add = () => setEditing({ id: 0, enabled: true, name: '', type: meta.alert_providers[0].id, config: {}, events: ['ban', 'login', 'cert', 'service_down', 'update_failed'] })
  const remove = async (c: Channel) => {
    if (await ask({ title: `Delete ${c.name}?`, text: 'Alerts will no longer be sent there.', confirm: 'Delete', danger: true })) run('delete', async () => { await api('DELETE', `/channels/${c.id}`); await rows.reload() }, 'Deleted')
  }
  return (
    <Page title="Alerts" intro="Get a message when something needs your attention." actions={<Button kind="primary" icon="plus" onClick={add}>Add alert channel</Button>}>
      <Loaded from={rows}>{(list) => !list.length ? <Empty title="No alerts are being sent" action={<Button icon="plus" onClick={add}>Add alert channel</Button>}>Send them to Discord, ntfy, Gotify, Telegram or your own webhook.</Empty> : (
        <ul className="list boxed">{list.map((c) => {
          const r = live.data?.channels[c.id]
          return (
            <li key={c.id}>
              <div className="grow"><b>{c.name}</b><small>{c.events.map((e) => meta.alert_events.find((x) => x.id === e)?.label).join('. ')}.</small>{r?.error && <p className="error wrap">The last alert wasn't delivered: {r.error}</p>}</div>
              {r && !r.error && <Status tone="good">Last sent {ago(r.at)}</Status>}
              <Button small busy={busy === `t${c.id}`} onClick={() => run(`t${c.id}`, () => api('POST', `/channels/${c.id}/test`), 'Test sent')}>Send test</Button>
              <Button small onClick={() => setEditing(c)}>Edit</Button>
              <Button kind="quiet" small icon="trash" aria-label={`Delete ${c.name}`} onClick={() => remove(c)} />
              <Switch label={`${c.name} on`} checked={c.enabled} onChange={(enabled) => run('toggle', async () => { await api('PUT', `/channels/${c.id}`, { ...c, enabled }); await rows.reload() })} />
            </li>
          )
        })}</ul>
      )}</Loaded>
      {editing && <Edit meta={meta} value={editing} onClose={() => setEditing(undefined)} onSaved={() => { setEditing(undefined); rows.reload() }} />}
    </Page>
  )
}

function Edit({ meta, value, onClose, onSaved }: { meta: Meta; value: Channel; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(value)
  const { toast } = useServices()
  const p = meta.alert_providers.find((x) => x.id === v.type)!
  const flip = (id: string) => setV({ ...v, events: v.events.includes(id) ? v.events.filter((e) => e !== id) : [...v.events, id] })
  return (
    <Dialog title={value.id ? `Edit ${value.name}` : 'Add alert channel'} onClose={onClose}>
      <Form changed={false} always saveLabel="Save channel" onSave={async () => { await api(v.id ? 'PUT' : 'POST', '/channels' + (v.id ? `/${v.id}` : ''), v); toast('Alert channel saved'); onSaved() }}>
        <div className="dialog-body">
          <Select label="Send to" name="type" value={v.type} onChange={(type) => setV({ ...v, type, config: {} })} options={meta.alert_providers.map((x) => ({ value: x.id, label: x.label }))} help={p.help} />
          <Input label="Name" name="name" value={v.name} onChange={(name) => setV({ ...v, name })} placeholder={p.label} />
          {p.fields.map((f) => <Input key={f.key} label={f.label + (f.optional ? ' (optional)' : '')} help={f.help} name={`config.${f.key}`} type={f.secret ? 'password' : 'text'} autoComplete="new-password" value={v.config[f.key] ?? ''} onChange={(x) => setV({ ...v, config: { ...v.config, [f.key]: x } })} />)}
          <fieldset className="checks"><legend>Tell me when</legend>{meta.alert_events.map((e) => <label key={e.id}><input type="checkbox" checked={v.events.includes(e.id)} onChange={() => flip(e.id)} />{e.label}</label>)}</fieldset>
        </div>
      </Form>
    </Dialog>
  )
}
