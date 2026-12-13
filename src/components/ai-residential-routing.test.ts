import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const snapshot = vi.hoisted(() => ({ applied: true, relay_available: true, googleLoginResidential: false }))

vi.mock('@/hooks/use-residential-context', () => ({
  useResidential: () => ({
    fronts: [],
    frontsState: 'ready',
    busy: null,
    status: null,
    statusError: null,
  }),
}))
vi.mock('swr', () => ({
  default: () => ({
    data: {
      settings: {
        relay: null,
        google_login_residential: snapshot.googleLoginResidential,
        dns: { mode: 'subscription' },
        rules: [
          { domain: 'company.test', target: 'direct' },
          { domain: 'github.com', target: 'relay' },
          { domain: 'registry.npmmirror.com', target: 'residential' },
        ],
      },
      ...snapshot,
    },
  }),
}))

import { ResidentialRouting } from './ai-residential-routing'

describe('whitelist route selection', () => {
  beforeEach(() => { snapshot.applied = true; snapshot.relay_available = true; snapshot.googleLoginResidential = false })
  const render = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ResidentialRouting)))

  it('shows the saved target in each domain selector', () => {
    const html = render()
    expect(html).toMatch(/aria-label="company\.test（域名后缀） 的线路"[^>]*>直连</)
    expect(html).toMatch(/aria-label="github\.com（域名后缀） 的线路"[^>]*>普通中转</)
    expect(html).toMatch(/aria-label="registry\.npmmirror\.com（域名后缀） 的线路"[^>]*>住宅代理</)
    expect(html).toContain('手动规则优先于订阅和内置网站分类')
  })

  it('distinguishes unapplied settings from an unavailable applied relay', () => {
    snapshot.applied = false
    snapshot.relay_available = false
    expect(render()).toContain('当前分流设置尚未应用')
    expect(render()).not.toContain('普通中转尚未就绪')
    snapshot.applied = true
    expect(render()).toContain('普通中转尚未就绪')
  })

  it('keeps Google login opt-in and displays the saved state with its exact scope', () => {
    const html = render()
    expect(html).toContain('Google 登录走住宅代理（测试）')
    expect(html).toContain('accounts.google.com 与 oauth2.googleapis.com')
    const input = html.match(/<input[^>]*aria-describedby="google-login-routing-help"[^>]*>/)?.[0]
    expect(input).toContain('type="checkbox"')
    expect(input).not.toContain('checked')
    snapshot.googleLoginResidential = true
    expect(render().match(/<input[^>]*aria-describedby="google-login-routing-help"[^>]*>/)?.[0]).toContain('checked')
  })
})
