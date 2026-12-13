import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { safeResidentialError } from '@/services/ai-residential-form'

const state = vi.hoisted(() => ({ value: {} as Record<string, unknown> }))
vi.mock('@/hooks/use-residential-context', () => ({ useResidential: () => state.value }))
vi.mock('./chrome-webrtc-guide', () => ({ ChromeWebRtcGuide: () => null }))
vi.mock('./kill-switch-panel', () => ({ KillSwitchPanel: () => null }))

import { ResidentialProtection } from './ai-residential-protection'

const evidence = {
  connections_read: true,
  claude: { observed: 3, residential: 2, rejected: 0, unexpected: 1 },
  business_routes: [],
}

beforeEach(() => {
  state.value = {
    status: { dns: { address: '127.0.0.1:1053', system_routing: 'owned' }, evidence },
    statusError: null,
    busy: null,
    allowed: false,
    canEnable: false,
    confirmed: false,
    restoreConfirmed: false,
  }
})

describe('residential protection evidence', () => {
  it('distinguishes idle automatic recovery consent and shows recovery timing', () => {
    state.value.autoTakeover = { phase: 'idle', failures: 0, detail: '', authorized: false }
    expect(renderToStaticMarkup(createElement(ResidentialProtection))).toContain('自动恢复未授权')
    state.value.autoTakeover = { phase: 'idle', failures: 0, detail: '', authorized: true, last_success_at_ms: 1700000000000 }
    const authorized = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(authorized).toContain('自动恢复已授权')
    expect(authorized).toContain('最近自动恢复成功')
    state.value.autoTakeover = { phase: 'retrying', failures: 1, detail: '', authorized: true, waiting_for: 'core', next_retry_at_ms: 1700000030000 }
    const retrying = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(retrying).toContain('等待内核操作完成')
    expect(retrying).toContain('下次重试')
  })

  it('does not present cached evidence after a status error', () => {
    state.value.statusError = 'unavailable'
    const html = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(html).toContain('连接快照未读取')
    expect(html).not.toContain('127.0.0.1:1053')
    expect(html).not.toContain('Claude 连接快照：3')
    expect(html).not.toContain('检测到旧版系统 DNS 租约')
  })

  it('disables the restore confirmation when the current status is unavailable', () => {
    state.value.statusError = 'unavailable'
    state.value.restoreConfirmed = true
    const html = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(html).toMatch(/<button[^>]*disabled[^>]*>恢复加载前的内核配置/)
  })

  it('does not show counts when the connection snapshot was not read', () => {
    state.value.status = { evidence: { ...evidence, connections_read: false } }
    const html = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(html).toContain('连接快照未读取')
    expect(html).not.toContain('住宅链：2')
  })

  it('distinguishes an earlier DNS operation failure from a recovered connection', () => {
    state.value.allowed = true
    state.value.status = { state: 'Ready', exit_verified: true, dns: { system_routing: 'inactive' } }
    state.value.issue = safeResidentialError('DNS upstream requires explicit migration')
    const html = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(html).toContain('上次操作未完成')
    expect(html).toContain('住宅链路已放行')
    expect(html).not.toContain('当前不会放行')
  })

  it('shows controller failure evidence while blocked and hides it after recovery', () => {
    state.value.status = {
      state: 'Blocked',
      control_diagnostic: {
        endpoint: '/configs',
        reason: 'http_error',
        http_status: 503,
        elapsed_ms: 42,
        recovered: false,
      },
    }
    const blocked = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(blocked).toContain('/configs')
    expect(blocked).toContain('HTTP 503')
    expect(blocked).toContain('42 ms')
    expect(blocked).toContain('住宅连接已阻断')
    state.value.allowed = true
    const ready = renderToStaticMarkup(createElement(ResidentialProtection))
    expect(ready).toContain('住宅链路已放行')
    expect(ready).not.toContain('HTTP 503')
    state.value.allowed = false
    state.value.statusError = 'unavailable'
    expect(
      renderToStaticMarkup(createElement(ResidentialProtection)),
    ).not.toContain('/configs')
  })
})
