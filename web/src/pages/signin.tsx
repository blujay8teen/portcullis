import { type ReactNode, useState } from 'react'
import { api } from '../api'
import { Form } from '../form'
import { Logo } from '../icons'
import { Input, Note } from '../ui'

const Gate = ({ title, children }: { title: string; children: ReactNode }) => (
  <main className="gate"><div className="gate-card"><div className="gate-brand"><Logo size={44} /><span>Portcullis</span></div><h1>{title}</h1>{children}</div></main>
)

export function SignIn({ onDone }: { onDone: () => void }) {
  const [v, setV] = useState({ username: '', password: '', code: '' })
  const [asking, setAsking] = useState(false)
  const save = async () => {
    const r = await api<{ code_needed?: boolean }>('POST', '/login', v)
    if (r.code_needed) setAsking(true); else onDone()
  }
  return (
    <Gate title={asking ? 'Enter your code' : 'Sign in'}>
      <Form changed={false} always saveLabel={asking ? 'Continue' : 'Sign in'} onSave={save}>
        {asking ? <Input key="code" label="Code from your authenticator app" name="code" value={v.code} onChange={(code) => setV({ ...v, code })} inputMode="numeric" autoComplete="one-time-code" autoFocus help="Or use one of your recovery codes." /> : (
          <>
            <Input label="Username" name="username" value={v.username} onChange={(username) => setV({ ...v, username })} autoComplete="username" autoCapitalize="none" autoFocus />
            <Input label="Password" name="password" type="password" value={v.password} onChange={(password) => setV({ ...v, password })} autoComplete="current-password" />
          </>
        )}
      </Form>
    </Gate>
  )
}

export function Setup({ onDone }: { onDone: () => void }) {
  const [v, setV] = useState({ token: '', username: '', password: '' })
  return (
    <Gate title="Create your account">
      <Note><p>The setup code is in the container's log. In Unraid, click the Portcullis icon on the Docker tab, then Logs.</p></Note>
      <Form changed={false} always saveLabel="Create account" onSave={async () => { await api('POST', '/setup', v); onDone() }}>
        <Input label="Setup code" name="token" value={v.token} onChange={(token) => setV({ ...v, token })} mono autoCapitalize="none" autoFocus placeholder="xxxx-xxxx-xxxx-xxxx" />
        <Input label="Username" name="username" value={v.username} onChange={(username) => setV({ ...v, username })} autoComplete="username" autoCapitalize="none" />
        <Input label="Password" name="password" type="password" value={v.password} onChange={(password) => setV({ ...v, password })} autoComplete="new-password" help="At least 12 characters. A few unrelated words work well." />
      </Form>
    </Gate>
  )
}
