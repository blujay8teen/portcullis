import '@fontsource-variable/hanken-grotesk/index.css'
import './style.css'
import { type ReactNode, StrictMode, useCallback, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { api, get, message, useData, whenSignedOut } from './api'
import { Icon, type IconName, Logo } from './icons'
import { Alerts } from './pages/alerts'
import { Certificates } from './pages/certificates'
import { Geofilter } from './pages/geofilter'
import { HostEditor, Hosts } from './pages/hosts'
import { Access, Bans } from './pages/lists'
import { Log } from './pages/log'
import { Overview } from './pages/overview'
import { PortEditor, Ports } from './pages/ports'
import { Protection } from './pages/protection'
import { Settings } from './pages/settings'
import { Setup, SignIn } from './pages/signin'
import { Link, navigate, useLocation } from './router'
import type { Meta } from './types'
import { Button, cx, Loaded, Note, Page, ServicesProvider } from './ui'

const nav: { group?: string; items: { href: string; label: string; icon: IconName }[] }[] = [
  { items: [{ href: '/', label: 'Overview', icon: 'overview' }, { href: '/log', label: 'Log', icon: 'log' }] },
  { group: 'Traffic', items: [{ href: '/hosts', label: 'Proxy hosts', icon: 'hosts' }, { href: '/ports', label: 'Port forwards', icon: 'ports' }, { href: '/certificates', label: 'Certificates', icon: 'cert' }] },
  { group: 'Security', items: [{ href: '/geofilter', label: 'Geofilter', icon: 'geo' }, { href: '/protection', label: 'Protection', icon: 'shield' }, { href: '/bans', label: 'Bans', icon: 'ban' }, { href: '/access', label: 'Access lists', icon: 'list' }] },
  { group: 'System', items: [{ href: '/alerts', label: 'Alerts', icon: 'bell' }, { href: '/settings', label: 'Settings', icon: 'settings' }] },
]

function route(path: string, meta: Meta): ReactNode {
  const [, page, id] = path.split('/')
  const num = Number(id)
  switch (page) {
    case '': return <Overview />
    case 'log': return <Log />
    case 'hosts': return id ? <HostEditor key={id} id={id === 'new' ? 0 : num} /> : <Hosts />
    case 'ports': return id ? <PortEditor key={id} id={id === 'new' ? 0 : num} /> : <Ports />
    case 'certificates': return <Certificates meta={meta} />
    case 'geofilter': return <Geofilter />
    case 'protection': return <Protection />
    case 'bans': return <Bans />
    case 'access': return <Access />
    case 'alerts': return <Alerts meta={meta} />
    case 'settings': return <Settings meta={meta} />
  }
  return <Page title="Page not found"><p><Link href="/">Go to the overview</Link></p></Page>
}

function Shell({ onSignOut }: { onSignOut: () => void }) {
  const { path } = useLocation()
  const [open, setOpen] = useState(false)
  const meta = useData<Meta>('/meta')
  useEffect(() => setOpen(false), [path])
  const active = (href: string) => (href === '/' ? path === '/' : path === href || path.startsWith(href + '/'))
  return (
    <div className="shell">
      <a className="skip" href="#content">Skip to content</a>
      <aside className={cx(open && 'open')}>
        <div className="brand"><Link href="/"><Logo /><span>Portcullis</span></Link><button type="button" className="menu" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}><Icon name={open ? 'close' : 'menu'} size={22} /><span className="sr">Menu</span></button></div>
        <nav id="nav" aria-label="Main">
          {nav.map((g, i) => <div key={i}>{g.group && <h2>{g.group}</h2>}{g.items.map((n) => <Link key={n.href} href={n.href} aria-current={active(n.href) ? 'page' : undefined}><Icon name={n.icon} />{n.label}</Link>)}</div>)}
          <button type="button" onClick={async () => { await api('POST', '/logout').catch(() => {}); onSignOut() }}><Icon name="out" />Sign out</button>
        </nav>
      </aside>
      <main id="content" tabIndex={-1}><Loaded from={meta}>{(m) => route(path, m)}</Loaded></main>
    </div>
  )
}

function App() {
  const [state, setState] = useState<'loading' | 'setup' | 'out' | 'in'>('loading')
  const [error, setError] = useState('')
  const check = useCallback(async () => {
    try {
      const s = await get<{ setup_needed: boolean; signed_in: boolean }>('/status')
      setError(''); setState(s.setup_needed ? 'setup' : s.signed_in ? 'in' : 'out')
    } catch (e) { setError(message(e)) }
  }, [])
  useEffect(() => { whenSignedOut(() => setState('out')); check() }, [check])
  if (error) return <main className="gate"><div className="gate-card"><Note tone="bad">{error}</Note><Button onClick={check}>Try again</Button></div></main>
  if (state === 'loading') return null
  if (state === 'setup') return <Setup onDone={() => { setState('in'); navigate('/', { force: true }) }} />
  if (state === 'out') return <SignIn onDone={() => setState('in')} />
  return <Shell onSignOut={() => setState('out')} />
}

createRoot(document.getElementById('root')!).render(<StrictMode><ServicesProvider><App /></ServicesProvider></StrictMode>)
