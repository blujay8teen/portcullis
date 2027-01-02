export type GeoPolicy = { mode: 'off' | 'allow' | 'block'; countries: string[]; block_unknown: boolean; blocked_asns: number[] }
export type Rate = { per_second: number; burst: number }
export type Upstream = { scheme: 'http' | 'https'; host: string; port: number; verify_tls: boolean }
export type PathRule = { path: string; action: 'deny' | 'lan_only' | 'proxy'; upstream?: Upstream }
export type Header = { name: string; value: string }
export type Mode = 'inherit' | 'custom' | 'off'

export type Host = {
  id: number; enabled: boolean; name: string; app: string; domains: string[]; upstream: Upstream
  tls: { mode: 'auto' | 'custom' | 'off'; challenge: 'http' | 'dns'; dns_account_id: number; certificate_id: number; force_https: boolean; hsts: boolean; hsts_subdomains: boolean }
  paths: PathRule[]; request_headers: Header[]; response_headers: Header[]; max_body_mb: number
  security: {
    geo_mode: Mode; geo: GeoPolicy; access_list_id: number; waf: 'inherit' | 'off' | 'detect' | 'block'; waf_exclusions: number[]
    rate_mode: Mode; rate: Rate; security_headers: boolean; block_exploits: boolean; login_guard: boolean; login_paths: string[]
  }
  monitor: boolean
}
export type Stream = {
  id: number; enabled: boolean; name: string; protocol: 'tcp' | 'udp' | 'both'; listen_port: number; target_host: string; target_port: number
  geo_mode: Mode; geo: GeoPolicy; access_list_id: number; max_conns_per_ip: number; max_conns: number; new_per_minute: number
  idle_seconds: number; proxy_protocol: boolean; monitor: boolean
}
export type AccessList = { id: number; name: string; allow: string[]; deny: string[] }
export type Blocklist = { id: number; enabled: boolean; name: string; description: string; url: string; builtin: boolean }
export type DNSAccount = { id: number; name: string; provider: string; credentials: Record<string, string> }
export type Certificate = { id: number; name: string; cert_pem: string; key_pem: string }
export type Channel = { id: number; enabled: boolean; name: string; type: string; config: Record<string, string>; events: string[] }
export type Settings = {
  acme_email: string; acme_staging: boolean; geo: GeoPolicy; geo_source: 'dbip' | 'maxmind'; maxmind_account: string; maxmind_license: string
  block_response: 'drop' | 'page'; gateway_treatment: 'visitor' | 'lan'; hiding_addresses: string[]; waf_mode: 'off' | 'detect' | 'block'; waf_paranoia: number; waf_threshold: number
  rate_enabled: boolean; rate: Rate; max_conns_per_ip: number; max_conns: number
  ban: { enabled: boolean; window_minutes: number; ban_minutes: number; escalate: boolean; login_failures: number; probes: number; waf_hits: number; rate_hits: number }
  never_block: string[]; trusted_proxies: string[]; log_days: number; log_requests: boolean
}
export type ProviderField = { key: string; label: string; help?: string; secret: boolean; optional?: boolean }
export type Provider = { id: string; label: string; help: string; fields: ProviderField[] }
export type Meta = {
  version: string; http_port: number; https_port: number; admin_port: number
  dns_providers: Provider[]; alert_providers: Provider[]; alert_events: { id: string; label: string }[]; defaults: Settings
}
export type Health = { up: boolean; since: string; checked_at: string; latency_ms: number; error: string }
export type CertStatus = { domain: string; state: 'pending' | 'valid' | 'failed'; issuer: string; not_after: string | null; error: string; hint: string; challenge: string; host_id: number; host: string }
export type Live = {
  health: Record<string, Health>
  streams: Record<string, { listening: boolean; error: string; active: number }>
  certs: CertStatus[]
  uploaded: Record<string, { domains: string[]; not_after: string; issuer: string }>
  geo: { source: string; country_ready: boolean; network_ready: boolean; country_built: string; checked_at: string; last_error: string; updating: boolean }
  blocklists: Record<string, { entries: number; updated_at: string; last_error: string }>
  channels: Record<string, { at: string; error: string }>
  connections: number
}
export type LogEntry = {
  id: number; at: string; kind: 'http' | 'tls' | 'tcp' | 'udp'; target: string; host: string; method: string; path: string; status: number
  duration_ms: number; bytes: number; ip: string; country: string; asn: number; network: string; user_agent: string
  action: 'allowed' | 'blocked' | 'flagged'; reason: string; detail: string
}
export type StatRow = { hour?: number; target?: string; country?: string; action: string; reason?: string; count: number; bytes: number }
export type Advice = { level: 'problem' | 'warning' | 'tip'; title: string; text: string; link: string; action: string }
export type Overview = {
  since: number; hours: number; hour: StatRow[]; country: StatRow[]; reason: StatRow[]; target: StatRow[]
  bans: number; recent: LogEntry[]; advice: Advice[]; started: string
}
export type Ban = { id: number; prefix: string; source: 'auto' | 'manual'; reason: string; country: string; created_at: string; expires_at: string | null }
export type Lookup = {
  ip: string; kind: 'public' | 'lan' | 'gateway'; never_block: boolean; country: string; asn: number; network: string
  results: { target: string; name: string; reason: string; detail: string }[]
}
export type Session = { id: string; created_at: string; last_seen: string; ip: string; user_agent: string; current: boolean }
export type Me = { username: string; totp: boolean; recovery_left: number; sessions: Session[] }
export type AuditEntry = { id: number; at: string; actor: string; ip: string; action: string; target: string; detail: string }
