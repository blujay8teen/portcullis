const paths = {
  overview: 'M4 13h6V4H4zM14 20h6v-9h-6zM14 7h6V4h-6zM4 20h6v-3H4z',
  hosts: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 2.5 4 5.700 4 9s-1 6.500-4 9c-3-2.500-4-5.700-4-9s1-6.500 4-9',
  ports: 'M4 8h13l-3.500-3.500M20 16H7l3.500 3.500',
  geo: 'M12 21s7-6.200 7-11.500A7 7 0 0 0 5 9.500C5 14.800 12 21 12 21M12 12a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5',
  shield: 'M12 3l8 3v6c0 4.500-3.300 7.800-8 9-4.700-1.200-8-4.500-8-9V6zM9 12l2.200 2.200L15.500 10',
  ban: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M5.700 5.700l12.600 12.600',
  list: 'M9 6h11M9 12h11M9 18h11M4.500 6h.01M4.500 12h.01M4.500 18h.01',
  cert: 'M12 14a5 5 0 1 0 0-10 5 5 0 0 0 0 10M8.500 13L7 21l5-2.500L17 21l-1.500-8',
  log: 'M5 4h14v16H5zM8.500 8.500h7M8.500 12h7M8.500 15.500h4',
  bell: 'M6 10a6 6 0 1 1 12 0c0 5 2 6 2 7H4c0-1 2-2 2-7M10 20.500h4',
  settings: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 9.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5M9 19.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5',
  plus: 'M12 5v14M5 12h14',
  close: 'M6 6l12 12M18 6L6 18',
  back: 'M15 5l-7 7 7 7',
  next: 'M9 5l7 7-7 7',
  search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14M20 20l-4-4',
  refresh: 'M20 11a8 8 0 1 0-2.300 6.300M20 5v6h-6',
  alert: 'M12 4l9 16H3zM12 10v4M12 17h.01',
  tip: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 11v5M12 8h.01',
  check: 'M5 12.500l4.500 4.500L19 7.500',
  menu: 'M4 7h16M4 12h16M4 17h16',
  out: 'M10 5H5v14h5M14 8l4 4-4 4M18 12H9',
  trash: 'M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  external: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
}
export type IconName = keyof typeof paths
export const Icon = ({ name, size = 18 }: { name: IconName; size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={paths[name]} />
  </svg>
)

export const Logo = ({ size = 30 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="8 6 48 52" fill="none" strokeLinecap="round" aria-hidden="true">
    <path d="M12 54V30a20 20 0 0 1 40 0v24" stroke="#fff" strokeWidth="5" />
    <path d="M23 17v34M32 13v42M41 17v34M15 27h34M15 39h34" stroke="#ffc53d" strokeWidth="4" />
  </svg>
)
