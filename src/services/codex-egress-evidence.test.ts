import { describe, expect, it } from 'vitest'

import { assessCodexEgress, codexProbePlan, type CodexEgressObservation } from './codex-egress-evidence'
const context = { session: 'session', generation: 2, fingerprint: 'config', capability: 'probe', startedAt: 10, expiresAt: 30 }
const fixture: CodexEgressObservation = { context, observedAt: 20, origin: 'chatgpt', host: 'chatgpt.com', port: 443, chain: ['AI Residential Egress'], httpStatus: 403, echoIp: '192.0.2.2', expectedIp: '192.0.2.2', echoRouteConfirmed: true, cleanupConfirmed: true, cancelled: false }
describe('offline Codex probe evidence', () => {
  it('plans only anonymous origins, without login or inferred business success', () => {
    expect(codexProbePlan('chatgpt')).toMatchObject({ url: 'https://chatgpt.com/', credentials: 'omit', redirects: false })
    expect(codexProbePlan('openai-api').url).toBe('https://api.openai.com/')
    expect(assessCodexEgress(context, fixture, 21)).toEqual({ routeConfirmed: true, echoMatches: true, httpStatus: 403, targetSeenIpConfirmed: false, codexBusinessConfirmed: false })
  })
  it('requires the same trusted session, generation, config and probe', () => {
    for (const patch of [{ session: 'other' }, { generation: 3 }, { fingerprint: 'other' }, { capability: 'other' }]) {
      expect(assessCodexEgress({ ...context, ...patch }, fixture, 21).routeConfirmed).toBe(false)
    }
  })
  it('rejects expired, future, cancelled or unclean observations', () => {
    expect(assessCodexEgress(context, fixture, 31).routeConfirmed).toBe(false)
    expect(assessCodexEgress(context, fixture, 19).routeConfirmed).toBe(false)
    for (const patch of [{ cancelled: true }, { cleanupConfirmed: false }]) {
      expect(assessCodexEgress(context, { ...fixture, ...patch }, 21).routeConfirmed).toBe(false)
    }
  })
  it('rejects wrong destination and any fallback or extra chain', () => {
    for (const patch of [{ host: 'other.example' }, { port: 80 }, { chain: ['DIRECT'] }, { chain: ['AI Residential Egress', 'other'] }]) {
      expect(assessCodexEgress(context, { ...fixture, ...patch }, 21).routeConfirmed).toBe(false)
    }
  })
  it('keeps expected-IP mismatch separate from a confirmed target route', () => {
    expect(assessCodexEgress(context, { ...fixture, expectedIp: '192.0.2.3' }, 21)).toMatchObject({ routeConfirmed: true, echoMatches: false, targetSeenIpConfirmed: false })
    expect(assessCodexEgress(context, { ...fixture, echoRouteConfirmed: false }, 21).echoMatches).toBe(false)
  })
})
