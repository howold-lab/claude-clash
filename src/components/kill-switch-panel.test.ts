import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({ data: undefined as unknown, error: undefined as unknown }))
vi.mock('swr', () => ({ default: () => ({ ...state, mutate: vi.fn() }) }))

import { killSwitchOutcomeMessage } from './kill-switch-outcome'
import { KillSwitchPanel } from './kill-switch-panel'

beforeEach(() => {
  state.data = {
    active: true,
    saved_pending: false,
    enabled_at_ms: 1700000000000,
    allowed_count: 1,
    settings: {
      lan: { enabled: true, items: [] },
      domestic: { enabled: true, items: [] },
      extra: { enabled: true, items: [] },
    },
  }
  state.error = undefined
})

describe('kill switch status', () => {
  it('only claims rollback when the privileged helper confirms it', () => {
    const failed = { kept: false, overseas_tested: true, checks: [] }
    expect(killSwitchOutcomeMessage({ ...failed, rollback_confirmed: true }).text).toContain('已确认撤销')
    expect(killSwitchOutcomeMessage({ ...failed, rollback_confirmed: false }).text).toContain('实际规则状态未核验')
  })
  it('does not claim a successful leak test when no overseas target was tested', () => {
    const result = killSwitchOutcomeMessage({ kept: true, overseas_tested: false, checks: [{ name: '国内网络可用', passed: true }] })
    expect(result.severity).toBe('warning')
    expect(result.text).toContain('规则已保留')
    expect(result.text).toContain('拦截效果未验证')
    expect(result.text).not.toContain('自检通过')
  })

  it('does not present the local marker as verified live rules', () => {
    const html = renderToStaticMarkup(createElement(KillSwitchPanel))
    expect(html).toContain('有开启记录 · 未核验')
    expect(html).toContain('实际规则未核验')
    expect(html).not.toContain('MuiChip-colorSuccess')
  })

  it('requires all live firewall checks before claiming that rules are loaded', () => {
    const firewall = { enabled: true, anchor_attached: true, block_rule_loaded: true, checked_at_ms: 1700000000000 }
    state.data = { ...(state.data as object), firewall }
    const loaded = renderToStaticMarkup(createElement(KillSwitchPanel))
    expect(loaded).toContain('规则已加载')
    expect(loaded).toContain('MuiChip-colorSuccess')
    expect(loaded).toContain('拦截效果需自检')
    for (const key of ['enabled', 'anchor_attached', 'block_rule_loaded']) {
      state.data = { ...(state.data as object), firewall: { ...firewall, [key]: false } }
      const missing = renderToStaticMarkup(createElement(KillSwitchPanel))
      expect(missing).toContain('规则未生效')
      expect(missing).not.toContain('MuiChip-colorSuccess')
    }
  })

  it('does not show stale protection status after a read error', () => {
    state.error = new Error('unavailable')
    const html = renderToStaticMarkup(createElement(KillSwitchPanel))
    expect(html).toContain('状态未确认')
    expect(html).toContain('尝试关闭断网保护')
    expect(html).not.toContain('开启记录：')
  })

  it('shows that a saved list is not yet applied to the current rules', () => {
    state.data = { ...(state.data as object), saved_pending: true }
    const html = renderToStaticMarkup(createElement(KillSwitchPanel))
    expect(html).toContain('当前规则未改变')
    expect(html).toContain('关闭并重新开启保护后生效')
  })

  it('requires completing a pending save before enabling without an active record', () => {
    state.data = { ...(state.data as object), active: false, saved_pending: true }
    const html = renderToStaticMarkup(createElement(KillSwitchPanel))
    expect(html).toContain('完成保存待应用名单')
    expect(html).toMatch(/<button[^>]*disabled[^>]*>开启断网保护/)
  })
})
