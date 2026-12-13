import { describe, expect, it } from 'vitest'

import type { ProtectionStatus } from './ai-residential'
import { expectedExitIpError, listenerEvidenceText, savedResidentialText, probeDiagnosticText, systemProxyText, mayEnable, residentialPayload, parseResidentialLine, parseResidentialYaml, safeResidentialError } from './ai-residential-form'

describe('residential import and safety gating', () => {
  it('requires a valid IPv4 or IPv6 exit address before loading', () => {
    for (const ip of ['203.0.113.7', ' 203.0.113.7 ', '2001:db8::7']) expect(expectedExitIpError(ip)).toBe('')
    for (const ip of ['', 'proxy.example.test', '203.0.113.7:443', 'fe80::1%en0']) expect(expectedExitIpError(ip)).not.toBe('')
  })
  it('imports colon passwords and bracketed IPv6 without executing YAML scripts', () => {
    expect(parseResidentialLine('192.0.2.1:1080:test:fake:password', 'socks5').password).toBe('fake:password')
    expect(parseResidentialLine('[2001:db8::1]:8080:test:fake', 'http').server).toBe('2001:db8::1')
    expect(parseResidentialYaml('script: throw new Error()\nproxies: [{type: http, server: test.invalid, port: 1080}]')[0].type).toBe('http')
  })
  it('rejects unsafe fields and never includes source credentials in diagnostics', () => {
    expect(() => parseResidentialYaml('proxies: [{type: http, server: test.invalid, port: 1080, skip-cert-verify: true, password: test-secret}]')).toThrow()
    expect(() => parseResidentialLine('host:99999:u:test-secret', 'socks5')).toThrow()
    expect(safeResidentialError('raw request with test-secret')).not.toContain('test-secret')
    expect(safeResidentialError('Local controller permissions are unsafe')).toContain('权限')
    expect(safeResidentialError('Local core is unreachable or returned an invalid API response')).toContain('不是住宅账号认证失败')
  })
  it('does not enable merely because Blocked/configured is true', () => {
    const state: ProtectionStatus = {state: 'Blocked', configured: true, generation: 1, restored: false, last_probe: null, exit_verified: false, test_passed: false}
    expect(mayEnable(state, false)).toBe(false)
    expect(mayEnable({...state, test_passed: true}, false)).toBe(false)
    expect(mayEnable({...state, test_passed: true, exit_verified: true}, false)).toBe(true)
    expect(mayEnable({...state, test_passed: true}, true)).toBe(false)
    expect(mayEnable({...state, state: 'Unconfirmed', test_passed: true}, false)).toBe(false)
  })
})

it('distinguishes controller errors from target and credential errors', () => {
  expect(probeDiagnosticText('core_http_error')).toContain('不是目标网站 HTTP 状态')
  expect(probeDiagnosticText('controller_timeout')).toContain('不能据此判断住宅认证失败')
  expect(probeDiagnosticText('secret-in-untrusted-error')).not.toContain('secret-in-untrusted-error')
})

it('does not equate proxy settings with complete traffic coverage', () => {
  expect(systemProxyText('points_to_guard')).toContain('仍可能直连')
  expect(systemProxyText('disabled')).toContain('不会自动进入')
  expect(systemProxyText('pac')).toContain('不能确认')
  expect(systemProxyText(undefined)).toContain('未确认')
})

it('distinguishes saved intent from current permission and never echoes storage errors', () => {
  const saved = { saved: true, version: 1, resume: 'Running' as const, error: null }
  expect(savedResidentialText(saved)).toContain('检测成功')
  expect(savedResidentialText({ ...saved, resume: 'Fault' })).toContain('重启不会放行')
  expect(savedResidentialText({ ...saved, resume: 'Manual' })).toContain('不会自动放行')
  expect(savedResidentialText({ ...saved, error: 'untrusted-fake-secret' })).not.toContain('untrusted-fake-secret')
})

it('reports the current command error phase rather than the previous block phase', () => {
  expect(safeResidentialError({stage:'validate',code:'invalid_plan'}, 'block')).toContain('节点与链路校验')
  expect(safeResidentialError({stage:'save',code:'storage_unavailable'}, 'block')).toContain('保存住宅配置')
  expect(safeResidentialError('unknown fake-secret', 'block')).not.toContain('阻断回读与连接清理')
  expect(listenerEvidenceText(null)).toContain('未确认')
  expect(listenerEvidenceText({listener:'disabled',core_mixed_port:0} as never)).toContain('未启用')
})

it('reports DNS operation failures without claiming that the current connection is blocked', () => {
  for (const failure of [
    'Residential protection is incomplete: DNS upstream requires explicit migration',
    'DNS check session changed',
    'Domestic direct-nameserver is not configured',
  ]) {
    const message = safeResidentialError(failure)
    expect(message).toContain('当前连接状态以下方实时结果为准')
    expect(message).not.toContain('当前不会放行')
    expect(message).not.toContain('其余流量阻断')
  }
  expect(safeResidentialError('DNS upstream requires explicit migration')).toContain('迁移')
})

// Imported chained recipes must retain their declared group without selecting a candidate.
it('preserves the imported dialer group in the edit/save round trip', () => {
  const [node] = parseResidentialYaml('proxies: [{name: home, type: socks5, server: exit.test, port: 1080, dialer-proxy: chain-front}]')
  expect(node['dialer-proxy']).toBe('chain-front')
  expect(residentialPayload(node)).toContain('dialer-proxy: chain-front')
})
