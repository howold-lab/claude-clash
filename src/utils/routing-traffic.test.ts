import { describe, expect, it } from 'vitest'

import { summarizeRoutingTraffic } from './routing-traffic'

const connection = (
  chains: string[],
  bytes: number,
  host = 'example.com',
): IConnectionsItem => ({
  id: host,
  chains,
  upload: 0,
  download: bytes,
  start: '',
  rule: 'DomainRegex',
  rulePayload: '.+',
  metadata: {
    host,
    network: 'tcp',
    type: 'HTTP',
    sourceIP: '127.0.0.1',
    sourcePort: '1',
    destinationPort: '443',
  },
})

describe('routing connection samples', () => {
  it('counts actual routes without counting the residential dialer twice', () => {
    const result = summarizeRoutingTraffic([
      connection(['DIRECT'], 100),
      connection(['subscription-node', 'TS Clash Relay'], 200),
      connection(
        ['AI Residential Egress', 'AI Residential Claude'],
        300,
        'claude.ai',
      ),
      connection(['subscription-node', 'AI Residential Front 0'], 300),
      connection(['REJECT'], 0),
    ])
    expect(result.totals).toEqual({
      direct: { count: 1, bytes: 100 },
      relay: { count: 1, bytes: 200 },
      residential: { count: 1, bytes: 300 },
      blocked: { count: 1, bytes: 0 },
      other: { count: 0, bytes: 0 },
    })
  })

  it('keeps unrelated domains routed through a legacy residential fallback visible', () => {
    const result = summarizeRoutingTraffic([
      connection(
        ['AI Residential Egress', 'AI Residential Claude'],
        300,
        'claude.ai',
      ),
      connection(
        ['AI Residential Egress', 'AI Residential Claude'],
        900,
        'mtalk.google.com',
      ),
      connection(['DIRECT', 'TS Clash Relay'], 100),
    ])
    expect(result.residential.map((item) => item.metadata.host)).toEqual([
      'mtalk.google.com',
      'claude.ai',
    ])
    expect(result.totals.relay.count).toBe(0)
    expect(result.totals.direct.count).toBe(1)
  })

  it('counts only exact Google login hosts already using the residential route', () => {
    const result = summarizeRoutingTraffic([
      connection(['AI Residential Egress', 'AI Residential Claude'], 100, 'ACCOUNTS.GOOGLE.COM.'),
      connection(['AI Residential Egress', 'AI Residential Claude'], 200, 'oauth2.googleapis.com'),
      connection(['AI Residential Egress', 'AI Residential Claude'], 300, 'accounts.google.com.evil.test'),
      connection(['TS Clash Relay'], 400, 'accounts.google.com'),
      connection(['REJECT'], 0, 'oauth2.googleapis.com'),
      connection(['AI Residential Front 0'], 300, 'accounts.google.com'),
    ])
    expect(result.googleLogin).toEqual({ count: 2, bytes: 300 })
    expect(result.totals.residential).toEqual({ count: 3, bytes: 600 })
  })
})
