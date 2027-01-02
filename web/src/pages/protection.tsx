import { type ReactNode, useState } from 'react'
import { api, useData } from '../api'
import { ago, count, lines, plural } from '../format'
import { Form, useDraft } from '../form'
import type { Blocklist, Live, Settings } from '../types'
import { Area, Button, Choices, Dialog, Input, Loaded, NumberInput, Page, Section, Select, Status, Switch, Toggle, useAction, useServices } from '../ui'

const span = (m: number) => (m % 1440 === 0 ? plural(m / 1440, 'day') : m % 60 === 0 ? plural(m / 60, 'hour') : plural(m, 'minute'))

export function Protection() {
  const settings = useData<Settings>('/settings')
  return (
    <Page title="Protection" intro="Main settings for every host and port forward.">
      <Loaded from={settings}>{(s) => <Editor saved={s} onSaved={settings.setData} />}</Loaded>
      <Lists />
    </Page>
  )
}

function Editor({ saved, onSaved }: { saved: Settings; onSaved: (s: Settings) => void }) {
  const { draft: d, set, reset, changed, revert } = useDraft<Settings>(saved)
  const { toast } = useServices()
  if (!d) return null
  const ban = (p: Partial<Settings['ban']>) => set((x) => ({ ...x, ban: { ...x.ban, ...p } }))
  const save = async () => {
    const { ban: b, waf_mode, waf_paranoia, waf_threshold, rate_enabled, rate, max_conns_per_ip, max_conns, never_block } = d
    const out = await api<Settings>('PUT', '/settings', { ban: b, waf_mode, waf_paranoia, waf_threshold, rate_enabled, rate, max_conns_per_ip, max_conns, never_block })
    reset(out); onSaved(out); toast('Protection saved')
  }
  const times = [...new Set([15, 60, 240, 1440, 10080, 43200, d.ban.ban_minutes])].sort((a, b) => a - b)
  const row = (label: string, field: 'login_failures' | 'probes' | 'waf_hits' | 'rate_hits', help: ReactNode) => (
    <NumberInput label={label} name={`ban.${field}`} min={1} value={d.ban[field]} onChange={(v) => ban({ [field]: v })} help={help} />
  )
  return (
    <Form changed={changed} onSave={save} onRevert={revert}>
      <Section title="Attack filter" help="Inspects requests using the OWASP Core Rule Set.">
        <Choices label="Mode" value={d.waf_mode} onChange={(waf_mode) => set({ waf_mode })} options={[
          { value: 'detect', label: 'Log only', help: 'Start here. Use your apps for a week, then check the log for anything harmless.' },
          { value: 'block', label: 'Block', help: 'Refuses requests that look like attacks.' },
          { value: 'off', label: 'Off' },
        ]} />
        {d.waf_mode !== 'off' && (
          <Select label="Strictness" value={d.waf_paranoia} onChange={(waf_paranoia) => set({ waf_paranoia })} options={[{ value: 1, label: '1: standard' }, { value: 2, label: '2: strict' }, { value: 3, label: '3: very strict' }, { value: 4, label: '4: extreme' }]}
            help="Levels above 1 catch more, but block many ordinary requests until you add exceptions." />
        )}
      </Section>
      <Section title="Automatic bans" help="Shuts out addresses that misbehave. Your home network is never banned.">
        <Toggle label="Ban automatically" checked={d.ban.enabled} onChange={(enabled) => ban({ enabled })} />
        {d.ban.enabled && (
          <>
            <div className="grid">
              <Select label="First ban lasts" name="ban.ban_minutes" value={d.ban.ban_minutes} onChange={(ban_minutes) => ban({ ban_minutes })} options={times.map((m) => ({ value: m, label: span(m) }))} />
              <NumberInput label="Count events within" name="ban.window_minutes" min={1} value={d.ban.window_minutes} onChange={(window_minutes) => ban({ window_minutes })} suffix="minutes" />
            </div>
            <Toggle label="Make repeat bans longer" checked={d.ban.escalate} onChange={(escalate) => ban({ escalate })} help="Doubles the time for each ban in the last 30 days, up to 30 days." />
            <h3>Ban after this many</h3>
            <div className="grid">
              {row('Failed sign-ins', 'login_failures', 'Only on hosts where you turned this on.')}
              {row('Attack paths or unknown sites', 'probes', 'Requests for paths such as /.env.')}
              {row('Attack filter blocks', 'waf_hits', 'Counts only while the filter is set to block.')}
              {row('Requests over the limit', 'rate_hits', 'Requests refused for being too fast.')}
            </div>
          </>
        )}
      </Section>
      <Section title="Request limits" help="Slows down anyone who sends far more requests than a person would.">
        <Toggle label="Limit requests" checked={d.rate_enabled} onChange={(rate_enabled) => set({ rate_enabled })} />
        <div className="grid">
          {d.rate_enabled && (
            <>
              <NumberInput label="Steady rate" name="rate.per_second" value={d.rate.per_second} step={0.1} onChange={(per_second) => set({ rate: { ...d.rate, per_second } })} suffix="per second" help="For each visitor, on each site." />
              <NumberInput label="Burst" name="rate.burst" min={1} value={d.rate.burst} onChange={(burst) => set({ rate: { ...d.rate, burst } })} suffix="requests" help="Media apps load hundreds of pictures at once, so keep this high." />
            </>
          )}
          <NumberInput label="Open connections" name="max_conns_per_ip" min={10} value={d.max_conns_per_ip} onChange={(max_conns_per_ip) => set({ max_conns_per_ip })} suffix="per visitor" />
          <NumberInput label="Open connections, everyone" name="max_conns" min={100} value={d.max_conns} onChange={(max_conns) => set({ max_conns })} suffix="in total" help="Stops a flood from many addresses using up your server. Your home network always gets in." />
        </div>
      </Section>
      <Section title="Never block" help="These addresses skip the geofilter, blocklists, bans and limits. Access lists still apply.">
        <Area label="Addresses" name="never_block" value={d.never_block.join('\n')} onChange={(v) => set({ never_block: v.endsWith('\n') ? [...lines(v), ''] : lines(v) })} placeholder={'203.0.113.7\n198.51.100.0/24'} help="One address or range per line, such as your workplace." />
      </Section>
    </Form>
  )
}

function Lists() {
  const lists = useData<Blocklist[]>('/blocklists')
  const live = useData<Live>('/live', 5000)
  const { busy, run } = useAction()
  const { ask } = useServices()
  const [adding, setAdding] = useState(false)
  const total = Object.entries(live.data?.blocklists ?? {}).reduce((n, [id, s]) => n + (lists.data?.find((l) => String(l.id) === id)?.enabled ? s.entries : 0), 0)
  const remove = async (l: Blocklist) => {
    if (await ask({ title: `Delete ${l.name}?`, text: 'Addresses on it will be able to connect again, unless something else blocks them.', confirm: 'Delete list', danger: true }))
      run('list', async () => { await api('DELETE', `/blocklists/${l.id}`); await lists.reload() }, 'List deleted')
  }
  return (
    <Section title="Blocklists" help={`Known bad addresses, shared by security groups. ${total ? `${count(total)} entries in use, refreshed twice a day.` : ''}`}
      actions={<><Button small icon="refresh" busy={busy === 'refresh'} onClick={() => run('refresh', async () => { try { await api('POST', '/blocklists/refresh') } finally { await live.reload() } }, 'Blocklists updated')}>Update now</Button><Button small icon="plus" onClick={() => setAdding(true)}>Add list</Button></>}>
      <Loaded from={lists}>{(rows) => (
        <ul className="list">{rows.map((l) => {
          const s = live.data?.blocklists[l.id]
          return (
            <li key={l.id}>
              <div className="grow"><b>{l.name}</b><small>{l.description || l.url}</small></div>
              {l.enabled && (s?.last_error ? <Status tone="warn">{s.entries ? 'Using an older copy' : 'Download failed'}</Status> : s?.entries ? <Status tone="good">{plural(s.entries, 'entry', 'entries')}, {ago(s.updated_at)}</Status> : <Status tone="info">Downloading</Status>)}
              {!l.builtin && <Button kind="quiet" small icon="trash" aria-label={`Delete ${l.name}`} onClick={() => remove(l)} />}
              <Switch label={`Use ${l.name}`} checked={l.enabled} onChange={(enabled) => run('list', async () => { await api('PUT', `/blocklists/${l.id}`, { ...l, enabled }); await lists.reload(); await live.reload() })} />
            </li>
          )
        })}</ul>
      )}</Loaded>
      {adding && <AddList onClose={() => setAdding(false)} onAdded={() => { setAdding(false); lists.reload() }} />}
    </Section>
  )
}

function AddList({ onClose, onAdded }: { onClose: () => void; onAdded: () => void }) {
  const [v, setV] = useState({ name: '', url: '' })
  const { toast } = useServices()
  return (
    <Dialog title="Add blocklist" onClose={onClose}>
      <Form changed={false} always saveLabel="Add list" onSave={async () => { await api('POST', '/blocklists', { ...v, enabled: true }); toast('List added'); onAdded() }}>
        <div className="dialog-body">
          <Input label="Name" name="name" value={v.name} onChange={(name) => setV({ ...v, name })} autoFocus />
          <Input label="Address of the list" name="url" value={v.url} onChange={(url) => setV({ ...v, url })} placeholder="https://" mono help="A text file with one address or range on each line." />
        </div>
      </Form>
    </Dialog>
  )
}
