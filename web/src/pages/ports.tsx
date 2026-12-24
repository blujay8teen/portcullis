import { api, useData } from '../api'
import { Form, useDraft } from '../form'
import { Link, navigate } from '../router'
import type { AccessList, Live, Settings, Stream } from '../types'
import { Button, Choices, Empty, Input, LinkButton, Loaded, Note, NumberInput, Page, Section, Select, Status, Switch, Toggle, useAction, useServices } from '../ui'
import { GeoPicker } from '../world'
import { geoText, health } from './hosts'

const protocols = { tcp: 'TCP', udp: 'UDP', both: 'TCP and UDP' }

export function Ports() {
  const list = useData<Stream[]>('/streams')
  const live = useData<Live>('/live', 5000)
  const settings = useData<Settings>('/settings')
  const { run } = useAction()
  const toggle = (s: Stream, enabled: boolean) => run('toggle', async () => { await api('PUT', `/streams/${s.id}`, { ...s, enabled }); await Promise.all([list.reload(), live.reload()]) }, `${s.name} turned ${enabled ? 'on' : 'off'}`)
  return (
    <Page title="Port forwards" intro="Raw TCP and UDP ports for things that aren't websites, such as game servers." actions={<LinkButton href="/ports/new" kind="primary" icon="plus">Add port forward</LinkButton>}>
      <Loaded from={list}>{(rows) => !rows.length ? (
        <Empty title="No port forwards yet" action={<LinkButton href="/ports/new" kind="primary" icon="plus">Add your first port forward</LinkButton>}>
          Send a port through Portcullis instead of straight to the app, and the geofilter, bans and blocklists protect it too.
        </Empty>
      ) : (
        <div className="table-wrap"><table className="rows">
          <thead><tr><th>Name</th><th>Port</th><th>Sent to</th><th>Who can connect</th><th>Connected now</th><th>On</th></tr></thead>
          <tbody>{rows.map((s) => {
            const st = live.data?.streams[s.id]
            return (
              <tr key={s.id}>
                <td data-l="Name"><Link href={`/ports/${s.id}`} className="main">{s.name}</Link></td>
                <td data-l="Port">{s.listen_port} <small className="same">{protocols[s.protocol]}</small>{st?.error && <Status tone="bad">{st.error}</Status>}</td>
                <td data-l="Sent to">{s.protocol === 'udp' ? (s.enabled ? <Status tone="idle">Not checked</Status> : <Status tone="idle">Turned off</Status>) : health(s, live.data, 'stream')}<small className="mono">{s.target_host}:{s.target_port}</small></td>
                <td data-l="Who can connect">{geoText(s.geo_mode, s.geo, settings.data)}{s.access_list_id > 0 && <small>Access list applied</small>}</td>
                <td data-l="Connected now">{st?.active ?? 0}</td>
                <td data-l="On"><Switch label={`${s.name} on`} checked={s.enabled} onChange={(v) => toggle(s, v)} /></td>
              </tr>
            )
          })}</tbody>
        </table></div>
      )}</Loaded>
    </Page>
  )
}

const blank: Stream = {
  id: 0, enabled: true, name: '', protocol: 'tcp', listen_port: 0, target_host: '', target_port: 0, geo_mode: 'inherit', geo: { mode: 'allow', countries: [], block_unknown: true, blocked_asns: [] },
  access_list_id: 0, max_conns_per_ip: 10, max_conns: 500, new_per_minute: 60, idle_seconds: 600, proxy_protocol: false, monitor: true,
}

export function PortEditor({ id }: { id: number }) {
  const list = useData<Stream[]>(id ? '/streams' : null)
  const access = useData<AccessList[]>('/access-lists')
  const settings = useData<Settings>('/settings')
  const initial = id ? list.data?.find((s) => s.id === id) : blank
  const { draft, set, reset, changed, revert } = useDraft(initial)
  const { toast, ask } = useServices()
  const { busy, run } = useAction()
  if (id && list.data && !initial) return <Page title="Port forward not found" back={{ href: '/ports', label: 'Port forwards' }}><p>It may have been deleted.</p></Page>
  if (!draft) return <Loaded from={list}>{() => null}</Loaded>
  const save = async () => {
    const out = await api<Stream>(id ? 'PUT' : 'POST', id ? `/streams/${id}` : '/streams', draft)
    toast(id ? 'Saved' : `${out.name} added`)
    reset(out)
    if (!id) navigate('/ports', { force: true })
  }
  const remove = async () => {
    if (!(await ask({ title: `Delete ${draft.name}?`, text: 'Everyone connected through it will be cut off.', confirm: 'Delete port forward', danger: true }))) return
    if (await run('delete', () => api('DELETE', `/streams/${id}`), 'Port forward deleted')) navigate('/ports', { force: true })
  }
  return (
    <Page title={id ? draft.name : 'Add port forward'} back={{ href: '/ports', label: 'Port forwards' }} actions={id ? <Button kind="quiet" icon="trash" busy={busy === 'delete'} onClick={remove}>Delete</Button> : undefined}>
      <Form changed={changed} always={!id} onSave={save} onRevert={id ? revert : undefined} saveLabel={id ? 'Save changes' : 'Add port forward'}>
        <Section title="Port and app" help="What to listen on, and where to send it.">
          <div className="grid">
            <Input label="Name" name="name" value={draft.name} onChange={(name) => set({ name })} placeholder="Minecraft" />
            <Select label="Protocol" name="protocol" value={draft.protocol} onChange={(protocol) => set({ protocol, proxy_protocol: protocol === 'tcp' && draft.proxy_protocol })} options={[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }, { value: 'both', label: 'TCP and UDP' }]} />
            <NumberInput label="Port to listen on" name="listen_port" min={1} max={65535} value={draft.listen_port} onChange={(listen_port) => set({ listen_port, ...(!draft.target_port || draft.target_port === draft.listen_port ? { target_port: listen_port } : {}) })} help="The port inside this container." />
            <span className="grid-gap" />
            <Input label="App address" name="target_host" value={draft.target_host} onChange={(target_host) => set({ target_host })} placeholder="192.168.1.10 or minecraft" mono help="Your Unraid server's IP address, or a container name." />
            <NumberInput label="App port" name="target_port" min={1} max={65535} value={draft.target_port} onChange={(target_port) => set({ target_port })} />
          </div>
          <Note>
            <p>Two more steps make this work from the internet:</p>
            <ol>
              <li>In Unraid, edit the Portcullis container and add a port mapping for {draft.listen_port ? <b>{draft.listen_port} ({protocols[draft.protocol]})</b> : 'this port'}. Skip this if the container has its own address on br0 or uses host networking.</li>
              <li>On your router, forward the port to Portcullis, not to the app.</li>
            </ol>
          </Note>
        </Section>
        <Section title="Who can connect" help="Checked before anything reaches the app.">
          <Choices label="Countries" value={draft.geo_mode} onChange={(geo_mode) => set({ geo_mode })} options={[
            { value: 'inherit', label: 'Use the main geofilter' }, { value: 'custom', label: 'Choose for this port', help: 'Replaces the main geofilter here.' }, { value: 'off', label: 'Any country', help: 'Bans and blocklists still apply.' },
          ]} />
          {draft.geo_mode === 'inherit' && settings.data?.geo.mode === 'off' && <Note tone="warn">The main geofilter is off, so any country can connect.</Note>}
          {draft.geo_mode === 'custom' && (
            <>
              <Choices label="Listed countries" value={draft.geo.mode === 'off' ? 'allow' : draft.geo.mode} onChange={(mode) => set({ geo: { ...draft.geo, mode } })} options={[{ value: 'allow', label: 'Allow only these' }, { value: 'block', label: 'Block these' }]} />
              <GeoPicker errorName="geo.countries" policy={{ ...draft.geo, mode: draft.geo.mode === 'off' ? 'allow' : draft.geo.mode }} onChange={(geo) => set({ geo })} />
            </>
          )}
          <Select label="Access list" name="access_list_id" value={draft.access_list_id} onChange={(access_list_id) => set({ access_list_id })} options={[{ value: 0, label: 'No access list' }, ...(access.data ?? []).map((a) => ({ value: a.id, label: a.name }))]} help="Limits this port to certain addresses." />
        </Section>
        <Section title="Limits" help="Stops one visitor from using up every connection.">
          <div className="grid">
            <NumberInput label="Connections per visitor" name="max_conns_per_ip" min={1} value={draft.max_conns_per_ip} onChange={(max_conns_per_ip) => set({ max_conns_per_ip })} />
            <NumberInput label="Connections in total" name="max_conns" min={1} value={draft.max_conns} onChange={(max_conns) => set({ max_conns })} />
            <NumberInput label="New connections per visitor" name="new_per_minute" value={draft.new_per_minute} onChange={(new_per_minute) => set({ new_per_minute })} suffix="per minute" help="0 means no limit." />
            <NumberInput label="Close when idle for" name="idle_seconds" min={5} value={draft.idle_seconds} onChange={(idle_seconds) => set({ idle_seconds })} suffix="seconds" />
          </div>
          {draft.protocol === 'tcp' && <Toggle label="Send the visitor's address to the app" checked={draft.proxy_protocol} onChange={(proxy_protocol) => set({ proxy_protocol })} help="Uses the PROXY protocol. Turn on only if the app is set up to expect it, or nothing will connect." />}
          {draft.protocol !== 'udp' && <Toggle label="Check that the app is running" checked={draft.monitor} onChange={(monitor) => set({ monitor })} help="Every 30 seconds. Sends an alert if it stops answering." />}
        </Section>
      </Form>
    </Page>
  )
}
