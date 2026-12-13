import { parseRouteInput, upsertRoute } from './routing-address'
import { describe, expect, it, vi } from 'vitest'

vi.mock('./mutate', () => ({ mutate: vi.fn() }))

import { dnsReportCurrent, dnsSettingsError, type DnsCheckReport, type DnsSettings } from './routing-rules'

describe('automatic DNS configuration', () => {
  it('accepts encrypted addresses with blank lines and rejects route suffixes and local listeners', () => {
    expect(dnsSettingsError({ mode: 'custom', nameservers: [' https://1.1.1.1/dns-query ', '', 'tls://dns.google'] })).toBe('')
    for (const address of ['', '8.8.8.8', 'udp://1.1.1.1', 'https://dns.test/dns-query#DIRECT', 'https://user:pass@dns.test', 'https://localhost/query']) {
      expect(dnsSettingsError({ mode: 'custom', nameservers: [address] })).not.toBe('')
    }
    expect(dnsSettingsError({ mode: 'subscription' })).toBe('')
  })

  it('discards a successful check after the session, generation, or configured DNS changes', () => {
    const settings: DnsSettings = { mode: 'custom', nameservers: ['https://dns.test/query'] }
    const report: DnsCheckReport = { generation: 3, session_id: 'loaded-session', checked_at_ms: 10, settings,
      results: [{ host: 'claude.ai', configured_route: 'residential', answers: ['203.0.113.9'], elapsed_ms: 1, error: null }] }
    expect(dnsReportCurrent(report, 3, 'loaded-session', settings)).toBe(true)
    expect(dnsReportCurrent(report, 4, 'loaded-session', settings)).toBe(false)
    expect(dnsReportCurrent(report, 3, 'reconnected-session', settings)).toBe(false)
    expect(dnsReportCurrent(report, 3, null, settings)).toBe(false)
    expect(dnsReportCurrent(report, 3, 'loaded-session', { mode: 'cloudflare_google' })).toBe(false)
    expect(dnsReportCurrent(report, 3, 'loaded-session', { mode: 'custom', nameservers: ['https://other.test/query'] })).toBe(false)
  })
})


describe('priority rule selectors', () => {
  it('canonicalizes IPs and ports and updates only the matching selector', () => {
    expect(parseRouteInput('127.0.0.1:61383')).toEqual({ domain: '127.0.0.1:61383', match_kind: 'ip', local: true })
    expect(parseRouteInput('[2001:0db8::1]:80')?.domain).toBe('[2001:db8::1]:80')
    expect(parseRouteInput('*.Example.COM.')?.match_kind).toBe('suffix')
    for (const invalid of ['127.0.0.1:0', '127.0.0.1:65536', '999.0.0.1', 'http://example.com/path']) expect(parseRouteInput(invalid)).toBeNull()
    const rules = upsertRoute([{ domain: 'example.com', target: 'direct' }], { domain: 'example.com', target: 'residential', match_kind: 'suffix', priority: true })
    expect(rules).toHaveLength(1)
    expect(upsertRoute(rules, { domain: 'example.com', match_kind: 'exact', target: 'relay', priority: true })).toHaveLength(2)
  })
})
