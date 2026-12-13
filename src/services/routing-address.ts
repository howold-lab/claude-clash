import type { DomainRoute, MatchKind } from './routing-rules'

export type RouteInput = { domain: string; match_kind: MatchKind; local: boolean }

export function parseRouteInput(input: string, kind: 'exact' | 'suffix' = 'suffix'): RouteInput | null {
  const text = input.trim().toLowerCase()
  const ipv4 = /^(\d+(?:\.\d+){3})(?::(\d+))?$/.exec(text)
  const ipv6 = /^\[([\da-f:.]+)\](?::(\d+))?$/.exec(text)
  if (ipv4 || ipv6 || text.includes(':')) {
    const portText = (ipv4 ?? ipv6)?.[2]
    const port = portText === undefined ? undefined : Number(portText)
    if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) return null
    let ip: string
    let local: boolean
    if (ipv4) {
      ip = ipv4[1]
      const parts = ip.split('.')
      if (parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)) return null
      const [a, b] = parts.map(Number)
      local = a === 127 || a === 10 || (a === 0 || (a === 198 && b === 18)) || (a === 169 && b === 254)
        || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
    } else {
      const literal = ipv6?.[1] ?? text
      if (!/^[\da-f:.]+$/.test(literal) || !literal.includes(':')) return null
      try { ip = new URL(`http://[${literal}]/`).hostname.slice(1, -1) } catch { return null }
      if (!ip) return null
      const mapped = /^::ffff:([a-f\d]+):([a-f\d]+)$/.exec(ip)
      if (mapped) {
        const top = parseInt(mapped[1], 16), bottom = parseInt(mapped[2], 16)
        return parseRouteInput([top >> 8, top & 255, bottom >> 8, bottom & 255].join('.') + (port ? `:${port}` : ''), kind)
      }
      local = ip === '::' || ip === '::1' || /^(f[cd]|fe[89ab])/.test(ip)
    }
    return { domain: port ? `${ipv4 ? ip : `[${ip}]`}:${port}` : ip, match_kind: 'ip', local }
  }
  const suffix = text.startsWith('*.') || text.startsWith('+.')
  const domain = (suffix ? text.slice(2) : text).replace(/\.$/, '')
  if (domain.length > 253 || !domain.includes('.') || /^[\d.]+$/.test(domain) ||
      !domain.split('.').every(label => label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return null
  return { domain, match_kind: suffix ? 'suffix' : kind, local: domain.endsWith('.local') }
}

export function sameRoute(left: DomainRoute, right: Pick<DomainRoute, 'domain' | 'match_kind'>) {
  return left.domain === right.domain && (left.match_kind ?? 'suffix') === (right.match_kind ?? 'suffix')
}

export function upsertRoute(rules: DomainRoute[], next: DomainRoute): DomainRoute[] {
  return rules.some(rule => sameRoute(rule, next))
    ? rules.map(rule => sameRoute(rule, next) ? next : rule)
    : [...rules, next]
}
