import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({ value: {} as Record<string, unknown> }))
vi.mock('@/hooks/use-residential-context', () => ({ useResidential: () => state.value }))

import { ResidentialConnection } from './ai-residential-connection'

beforeEach(() => {
  state.value = {
    status: { state: 'Blocked', configured: true, saved: { saved: true }, generation: 1 },
    statusError: null,
    fronts: [], front: 'saved-relay', busy: null, dirty: false,
    frontsState: 'loading', exitPolicy: 'diagnostic', expectedIp: '',
    routingChoice: 'all', verification: null, autoTakeover: { phase: 'idle' },
    probeConsent: false,
  }
})
const render = () => renderToStaticMarkup(createElement(ResidentialConnection, { showProtection: () => {} }))

describe('residential relay loading states', () => {
  it('offers service installation before residential verification and proxy takeover', () => {
    Object.assign(state.value, { frontsState: 'ready', fronts: [{ name: 'saved-relay', kind: 'node' }],
      exitPolicy: 'fixed', expectedIp: '203.0.113.7', takeoverAvailable: true, needsService: true })
    const html = render()
    expect(html).toContain('安装或启动服务')
    expect(html).toContain('接管系统代理需要后台服务')
    expect(html).toMatch(/<button[^>]*disabled[^>]*>验证并连接/)
  })
  it('distinguishes the selected second profile from the residential connection still in use', () => {
    Object.assign(state.value, {
      profiles: { active: { id: 0, version: 1 }, items: [0, 1].map(id => ({ id, version: id + 1, saved: true, expected_ip: `203.0.113.${id + 1}` })) },
      profileId: 1, profileSaved: true, profileLoaded: false,
      status: { state: 'Ready', configured: true, exit_verified: true, system_proxy: 'points_to_guard' },
      frontsState: 'ready', fronts: [{ name: 'saved-relay', kind: 'node' }], exitPolicy: 'fixed', expectedIp: '203.0.113.2', takeoverAvailable: true,
    })
    const html = render()
    expect(html).toContain('住宅 1')
    expect(html).toContain('住宅 2')
    expect(html).toContain('当前仍加载住宅 1 的原配置')
    expect(html).toContain('切换并连接住宅 2')
    expect(html).not.toMatch(/<button[^>]*disabled[^>]*>切换并连接住宅 2/)
    expect(html).toContain('所选住宅尚未加载验证')
    state.value.dirty = true
    expect(render()).toMatch(/<button[^>]*disabled[^>]*>切换并连接住宅 2/)
    state.value.dirty = false
    state.value.profileSaved = false
    expect(render()).toMatch(/<button[^>]*disabled[^>]*>切换并连接住宅 2/)
    state.value.profiles = { active: { id: 1, version: 1 }, items: [{ id: 1, version: 2, saved: true, expected_ip: '203.0.113.3' }] }
    expect(render()).toContain('原配置使用中')
  })
  it('does not claim the saved relay is missing while the list is loading', () => {
    const html = render()
    expect(html).toContain('中转列表加载中')
    expect(html).not.toContain('当前配置中未找到')
    expect(html).not.toContain('需先导入中转配置')
  })
  it('distinguishes a failed read from a verified empty list', () => {
    state.value.frontsState = 'error'
    expect(render()).toContain('中转列表未就绪或读取失败')
    state.value.frontsState = 'ready'
    expect(render()).toContain('当前配置没有可用中转')
  })
  it('does not show a stale probe diagnosis after the status read fails', () => {
    state.value.statusError = 'unavailable'
    state.value.status = { ...state.value.status as object, probe_diagnostic: { code: 'healthy', elapsed_ms: 1 } }
    const html = render()
    expect(html).toContain('状态未确认')
    expect(html).not.toContain('链路检测详情')
  })
  it('explains why a malformed exit IP cannot connect before any reload', () => {
    Object.assign(state.value, { frontsState: 'ready', fronts: [{ name: 'saved-relay', kind: 'node' }], exitPolicy: 'fixed', expectedIp: 'proxy.example.test', takeoverAvailable: true })
    expect(render()).toContain('请输入有效的 IPv4 或 IPv6 地址')
    expect(render()).toMatch(/<button[^>]*disabled[^>]*>验证并连接/)
    state.value.expectedIp = '203.0.113.7'
    expect(render()).not.toMatch(/<button[^>]*disabled[^>]*>验证并连接/)
  })
})
