import world from './data/world.json'

export type Country = { c: string; n: string; r: string; p?: string }
export const countries = world.countries as Country[]
export const mapSize = { width: world.width, height: world.height }
export const otherAreas = world.rest as string[]
const names = new Map(countries.map((c) => [c.c, c.n]))
export const countryName = (code: string) => (code ? names.get(code) ?? code : 'Unknown')
export const regions = ['Africa', 'Asia', 'Europe', 'North America', 'Oceania', 'South America']

export const count = (n: number) => n.toLocaleString()
export const plural = (n: number, one: string, many = one + 's') => `${count(n)} ${n === 1 ? one : many}`

export function bytes(n: number) {
  if (n < 1000) return `${n} B`
  const units = ['kB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1000; i++ } while (n >= 999.5 && i < units.length - 1)
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`
}

const rel = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })
export function ago(iso: string) {
  const s = (new Date(iso).getTime() - Date.now()) / 1000
  const a = Math.abs(s)
  if (a < 45) return s <= 0 ? 'just now' : 'in a moment'
  if (a < 3600) return rel.format(Math.round(s / 60), 'minute')
  if (a < 86400) return rel.format(Math.round(s / 3600), 'hour')
  return rel.format(Math.round(s / 86400), 'day')
}
export const dateTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
export const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' })
export const clock = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })

/** Why a connection was refused, in words. The keys come from the guard package. */
export const reasons: Record<string, string> = {
  banned: 'Banned address',
  blocklist: 'On a blocklist',
  access_list: 'Not on the access list',
  country: 'Country not allowed',
  network: 'Blocked network',
  unknown_location: 'Unknown location',
  hidden_address: 'Real address hidden',
  rate_limit: 'Too many requests',
  too_many_connections: 'Too many connections',
  attack_filter: 'Attack filter',
  probe: 'Looking for weaknesses',
  path_rule: 'Private path',
  unknown_host: 'Unknown site',
  body_too_large: 'Upload refused',
  failed_login: 'Failed sign-in',
  app_unreachable: "App didn't answer",
}
export const reason = (r: string) => reasons[r] ?? r

export const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
