import { describe, expect, it } from 'vitest'

import type { ExitVerification, ProtectionStatus } from './ai-residential'
import { currentResidentialExit, verificationSummary, dnsStateText } from './ai-residential-results'
const result: ExitVerification = {
  session_id: 'fixture-session', probe_id: 'fixture-probe', configuration_unchanged: true,
  generation: 8, observed_at_ms: 1000, cleanup_confirmed: true, claude_seen_ip: null,
  echo: { target: 'https://api.ipify.org?format=json', http_status: 200, echo_ip: '192.0.2.1', residential_chain: true, error: null },
  claude: { target: 'https://claude.ai/', http_status: 403, echo_ip: null, residential_chain: true, error: null },
}
it('only displays an observed exit for the current verified session', () => {
  const status = {
    generation: 8, exit_verified: true, restored: false,
    evidence: { session_id: 'fixture-session' },
    exit_verification: { generation: 8, session_id: 'fixture-session', observed_at_ms: 1000, policy: 'fixed', expected_ip: '192.0.2.1', echo_ip: '192.0.2.1', is_residential: null, renewal_enabled: true },
  } as ProtectionStatus
  expect(currentResidentialExit(status)).toBe(status.exit_verification)
  expect(currentResidentialExit(status, true)).toBeNull()
  expect(currentResidentialExit({ ...status, generation: 9 })).toBeNull()
  expect(currentResidentialExit({ ...status, evidence: { ...status.evidence!, session_id: 'restarted-core' } })).toBeNull()
  expect(currentResidentialExit({ ...status, exit_verified: false })).toBeNull()
  expect(currentResidentialExit({ ...status, restored: true })).toBeNull()
  expect(currentResidentialExit({ ...status, exit_verification: { ...status.exit_verification!, echo_ip: null } })).toBeNull()
})
describe('residential evidence distinctions', () => {
  it('does not call a routed 403 successful or lose its echo evidence', () => {
    const view = verificationSummary(result, 8, 'fixture-session')
    expect(view.warning).toBe(true)
    expect(view.claude).toContain('403')
    expect(view.claude).toContain('原因未确认')
    expect(view.echo).toContain('192.0.2.1')
  })
  it('marks previous generation evidence historical and missing evidence unknown', () => {
    expect(verificationSummary(result, 9, 'fixture-session').current).toBe(false)
    expect(verificationSummary(null, 8, 'fixture-session').echo).toContain('未取得')
    expect(verificationSummary(null, 8, 'fixture-session').warning).toBe(true)
  })
  it('does not infer everyday Claude use from a 200 or claim unconfirmed cleanup', () => {
    const passed = { ...result, claude: { ...result.claude, http_status: 200 } }
    expect(verificationSummary(passed, 8, 'fixture-session').claude).toContain('不代表日常登录或对话可用')
    expect(verificationSummary({ ...passed, cleanup_confirmed: false }, 8, 'fixture-session').warning).toBe(true)
  })
  it('does not turn missing or failed listener queries into success', () => {
    expect(dnsStateText('unconfirmed')).toBe('监听未确认')
    expect(dnsStateText()).toBe('未知')
    expect(dnsStateText('listening')).toBe('已核对本实例监听')
  })
})

describe('target egress evidence is not inferred', () => {
  const flags = (value: ExitVerification | null, generation = 8) =>
    verificationSummary(value, generation, 'fixture-session').evidence.map(item => item.confirmed)
  it('separates routed 403, independent echo and target IP', () => {
    expect(flags(result)).toEqual([true, true, false])
    expect(verificationSummary(result, 8, 'fixture-session').warning).toBe(true)
  })
  it('never infers target IP even from an uncorroborated legacy field', () => {
    expect(flags({ ...result, claude_seen_ip: '192.0.2.1' })).toEqual([true, true, false])
  })
  it('rejects stale generation, missing data and failed cleanup', () => {
    expect(flags(result, 9)).toEqual([false, false, false])
    expect(flags(null)).toEqual([false, false, false])
    expect(flags({ ...result, cleanup_confirmed: false })).toEqual([false, false, false])
  })
  it('does not accept a 200 without the specific target route evidence', () => {
    expect(flags({ ...result, claude: { ...result.claude, http_status: 200, residential_chain: false } })[1]).toBe(false)
    expect(flags({ ...result, claude: { ...result.claude, target: 'https://other.example/' } })[1]).toBe(false)
    expect(flags({ ...result, claude: { ...result.claude, error: 'cancelled' } })[1]).toBe(false)
  })
  it('does not accept a bare echo after transport or routing failure', () => {
    expect(flags({ ...result, echo: { ...result.echo, residential_chain: false } })[0]).toBe(false)
    expect(flags({ ...result, echo: { ...result.echo, error: 'timeout' } })[0]).toBe(false)
    expect(flags({ ...result, echo: { ...result.echo, http_status: 403 } })[0]).toBe(false)
  })
})

it('excludes legacy ChatGPT probes from residential evidence', () => {
  const view = verificationSummary({ ...result, chatgpt: { ...result.claude, target: 'https://chatgpt.com/' } }, 8, 'fixture-session')
  expect(view.evidence.map(item => item.id)).toEqual(['echo', 'claude-route', 'target-ip'])
  expect(view.evidence[2].confirmed).toBe(false)
  expect(verificationSummary({ ...result, session_id: null }, 8, 'fixture-session').evidence.every(item => !item.confirmed)).toBe(true)
  expect(verificationSummary({ ...result, configuration_unchanged: false }, 8, 'fixture-session').evidence.every(item => !item.confirmed)).toBe(true)
})

it('rejects a changed or missing live session even at the same generation', () => {
  expect(verificationSummary(result, 8, 'restarted-core').evidence.every(item => !item.confirmed)).toBe(true)
  expect(verificationSummary(result, 8).current).toBe(false)
})

it('distinguishes retained renewal evidence from cleanup and target business requests', () => {
  const stable: ExitVerification = {
    ...result, cleanup_confirmed: false, channel_retained: true,
    route_basis: 'controlled_configuration', authorization_admitted: true,
    claude: { ...result.claude, http_status: null, residential_chain: false, error: 'not_requested' },
  }
  const view = verificationSummary(stable, 8, 'fixture-session')
  expect(view.evidence.map(item => item.confirmed)).toEqual([true, true, false])
  expect(view.claude).toContain('本次未检测 Claude')
  expect(view.evidence[1].label).toBe('Claude 配置路径')
  expect(verificationSummary({ ...stable, authorization_admitted: false }, 8, 'fixture-session').evidence.every(item => !item.confirmed)).toBe(true)
  expect(verificationSummary(stable, 9, 'fixture-session').evidence.every(item => !item.confirmed)).toBe(true)
})


it('keeps repeated current load snapshots usable and rejects a different load receipt', () => {
  const receipt = 'core:7:load:2:digest';
  const report = { ...result, session_id: receipt };
  for (let i = 0; i < 3; i++) expect(verificationSummary(report, 8, receipt).current).toBe(true);
  for (const changed of [undefined, 'core:7:load:3:digest', 'core:8:load:2:digest']) {
    expect(verificationSummary(report, 8, changed).current).toBe(false);
    expect(verificationSummary(report, 8, changed).evidence.every(item => !item.confirmed)).toBe(true);
  }
});
