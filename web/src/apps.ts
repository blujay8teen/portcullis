/** Starting points for common apps. Login paths are listed only for apps that answer a failed sign-in with 401 or 403, which is what the ban counter looks for. */
export type App = { id: string; label: string; port: number; scheme?: 'https'; login?: string[]; ignore?: number[]; tip?: string; code?: string }

export const apps: App[] = [
  {
    id: 'jellyfin', label: 'Jellyfin', port: 8096, login: ['/Users/AuthenticateByName'], ignore: [930130], // its own config.json looks like a leaked file
    tip: 'In Jellyfin, open Dashboard, Networking and add the address of this container under Known proxies. Otherwise Jellyfin treats every visitor as if they were on your home network.',
  },
  { id: 'emby', label: 'Emby', port: 8096, login: ['/Users/AuthenticateByName', '/emby/Users/AuthenticateByName'] },
  { id: 'plex', label: 'Plex', port: 32400, tip: 'In Plex, add https://your-domain:443 under Settings, Network, Custom server access URLs. Turn Remote Access off, because this replaces it.' },
  { id: 'seerr', label: 'Jellyseerr or Overseerr', port: 5055, login: ['/api/v1/auth'], tip: 'In its settings, turn on Enable proxy support so that it sees real visitor addresses.' },
  { id: 'immich', label: 'Immich', port: 2283, login: ['/api/auth/login'] },
  {
    id: 'nextcloud', label: 'Nextcloud', port: 443, scheme: 'https',
    tip: 'Add these lines to config/config.php, with your own domain and the address of this container. Nextcloud slows down password guessing by itself.',
    code: "'trusted_proxies' => ['PORTCULLIS_IP'],\n'overwriteprotocol' => 'https',\n'overwritehost' => 'YOUR_DOMAIN',",
  },
  {
    id: 'homeassistant', label: 'Home Assistant', port: 8123,
    tip: 'Home Assistant refuses proxied requests until you add this to configuration.yaml. It also turns on its own ban for failed sign-ins.',
    code: 'http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - PORTCULLIS_IP\n  ip_ban_enabled: true\n  login_attempts_threshold: 5',
  },
  { id: 'vaultwarden', label: 'Vaultwarden', port: 80, tip: 'Set DOMAIN to your full https address. Add a private path for /admin on this page so that only your home network can open it.' },
  { id: 'audiobookshelf', label: 'Audiobookshelf', port: 13378, login: ['/login'] },
  { id: 'wordpress', label: 'WordPress', port: 80 },
  { id: 'other', label: 'Something else', port: 80 },
]
export const appOf = (id: string) => apps.find((a) => a.id === id) ?? apps[apps.length - 1]
