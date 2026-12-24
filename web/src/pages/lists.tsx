import { useState } from 'react'
import { api, useData } from '../api'
import { ago, countryName, date, lines, plural } from '../format'
import { Form } from '../form'
import type { AccessList, Ban } from '../types'
import { Area, Button, Dialog, Empty, Input, Loaded, Page, Select, useAction, useServices } from '../ui'

export function Bans() {
  const bans = useData<Ban[]>('/bans', 5000)
  const [adding, setAdding] = useState(false)
  const { busy, run } = useAction()
  return (
    <Page title="Bans" intro="Addresses that can't connect to anything." actions={<Button kind="primary" icon="plus" onClick={() => setAdding(true)}>Ban an address</Button>}>
      <Loaded from={bans}>{(rows) => !rows.length ? <Empty title="Nobody is banned">Addresses that guess passwords or look for weaknesses are banned automatically and listed here.</Empty> : (
        <div className="table-wrap"><table className="rows">
          <thead><tr><th>Address</th><th>Reason</th><th>Country</th><th>Banned</th><th>Ends</th><th><span className="sr">Action</span></th></tr></thead>
          <tbody>{rows.map((b) => (
            <tr key={b.id}>
              <td data-l="Address" className="mono">{b.prefix.replace(/\/32$/, '')}</td>
              <td data-l="Reason">{b.reason}<small>{b.source === 'auto' ? 'Automatic' : 'By hand'}</small></td>
              <td data-l="Country">{b.country ? countryName(b.country) : ''}</td>
              <td data-l="Banned">{ago(b.created_at)}</td>
              <td data-l="Ends">{b.expires_at ? <span title={date(b.expires_at)}>{ago(b.expires_at)}</span> : 'When you lift it'}</td>
              <td className="num"><Button small busy={busy === `b${b.id}`} onClick={() => run(`b${b.id}`, async () => { await api('DELETE', `/bans/${b.id}`); await bans.reload() }, 'Ban lifted')}>Lift ban</Button></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}</Loaded>
      {adding && <AddBan onClose={() => setAdding(false)} onAdded={() => { setAdding(false); bans.reload() }} />}
    </Page>
  )
}

function AddBan({ onClose, onAdded }: { onClose: () => void; onAdded: () => void }) {
  const [v, setV] = useState({ address: '', minutes: 0, reason: '' })
  const { toast } = useServices()
  return (
    <Dialog title="Ban an address" onClose={onClose}>
      <Form changed={false} always saveLabel="Ban" onSave={async () => { await api('POST', '/bans', v); toast('Banned'); onAdded() }}>
        <div className="dialog-body">
          <Input label="Address or range" name="address" value={v.address} onChange={(address) => setV({ ...v, address })} placeholder="203.0.113.7 or 203.0.113.0/24" mono autoFocus />
          <Select label="Lasts" name="minutes" value={v.minutes} onChange={(minutes) => setV({ ...v, minutes })} options={[{ value: 60, label: '1 hour' }, { value: 1440, label: '1 day' }, { value: 10080, label: '1 week' }, { value: 43200, label: '30 days' }, { value: 0, label: 'Until I lift it' }]} />
          <Input label="Reason" name="reason" value={v.reason} onChange={(reason) => setV({ ...v, reason })} help="Optional, to remind you later." />
        </div>
      </Form>
    </Dialog>
  )
}

export function Access() {
  const lists = useData<AccessList[]>('/access-lists')
  const [editing, setEditing] = useState<AccessList>()
  const { run } = useAction()
  const { ask } = useServices()
  const remove = async (a: AccessList) => {
    if (await ask({ title: `Delete ${a.name}?`, text: 'This only works if no host or port forward uses it.', confirm: 'Delete list', danger: true }))
      run('delete', async () => { await api('DELETE', `/access-lists/${a.id}`); await lists.reload() }, 'Access list deleted')
  }
  return (
    <Page title="Access lists" intro="Limit a site or port to certain addresses, then choose the list when you edit it."
      actions={<Button kind="primary" icon="plus" onClick={() => setEditing({ id: 0, name: '', allow: [], deny: [] })}>Add access list</Button>}>
      <Loaded from={lists}>{(rows) => !rows.length ? (
        <Empty title="No access lists yet" action={<Button icon="plus" onClick={() => setEditing({ id: 0, name: 'Home network only', allow: ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', 'fc00::/7'], deny: [] })}>Start with “Home network only”</Button>}>
          Use one to keep an app private to your home while still giving it a proper name and certificate.
        </Empty>
      ) : (
        <ul className="list boxed">{rows.map((a) => (
          <li key={a.id}><div className="grow"><b>{a.name}</b><small>{[a.allow.length && `Only ${plural(a.allow.length, 'address', 'addresses')} allowed`, a.deny.length && `${plural(a.deny.length, 'address', 'addresses')} refused`].filter(Boolean).join(', ')}</small></div>
            <Button small onClick={() => setEditing(a)}>Edit</Button><Button kind="quiet" small icon="trash" aria-label={`Delete ${a.name}`} onClick={() => remove(a)} /></li>
        ))}</ul>
      )}</Loaded>
      {editing && <EditAccess list={editing} onClose={() => setEditing(undefined)} onSaved={() => { setEditing(undefined); lists.reload() }} />}
    </Page>
  )
}

function EditAccess({ list, onClose, onSaved }: { list: AccessList; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(list.name)
  const [allow, setAllow] = useState(list.allow.join('\n'))
  const [deny, setDeny] = useState(list.deny.join('\n'))
  const { toast } = useServices()
  return (
    <Dialog title={list.id ? `Edit ${list.name}` : 'Add access list'} onClose={onClose}>
      <Form changed={false} always saveLabel="Save list" onSave={async () => {
        await api(list.id ? 'PUT' : 'POST', '/access-lists' + (list.id ? `/${list.id}` : ''), { name, allow: lines(allow), deny: lines(deny) })
        toast('Access list saved'); onSaved()
      }}>
        <div className="dialog-body">
          <Input label="Name" name="name" value={name} onChange={setName} autoFocus={!list.id} />
          <Area label="Allow only" name="allow" value={allow} onChange={setAllow} rows={5} placeholder="192.168.0.0/16" help="One address or range per line. Everyone else is refused. Leave empty to allow everyone except those below." />
          <Area label="Refuse" name="deny" value={deny} onChange={setDeny} rows={3} help="Refused even if allowed above." />
        </div>
      </Form>
    </Dialog>
  )
}
