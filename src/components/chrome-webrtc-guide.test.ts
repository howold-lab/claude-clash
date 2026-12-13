import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import { ChromeWebRtcGuide } from './chrome-webrtc-guide'

describe('Chrome WebRTC guided setup boundary', () => {
  it('does not present the installation guide as verified protection', () => {
    const html = renderToStaticMarkup(createElement(ChromeWebRtcGuide))
    expect(html).toContain('未验证')
    expect(html).not.toContain('role="switch"')
    expect(html).not.toContain('MuiChip-colorSuccess')
    expect(html.match(/id="chrome-webrtc-guide"/g)).toHaveLength(1)
    expect(html).toContain('不保证 WebRTC 使用住宅出口')
  })

  it('provides the official extension and the required proxy setting', () => {
    const html = renderToStaticMarkup(createElement(ChromeWebRtcGuide))
    expect(html).toContain('chromewebstore.google.com/detail/webrtc-network-limiter/npeicpdbkakmehahjeeohfdhnlpdklia')
    expect(html).toContain('Use my proxy server (if present)')
    expect(html).toContain('安装后请检查并选择此选项')
    expect(html).toContain('语音、视频和屏幕共享')
  })
})
