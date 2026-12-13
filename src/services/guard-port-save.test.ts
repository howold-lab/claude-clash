import { describe, expect, it } from 'vitest'

import { portSaveFailure } from './guard-port-save'
describe('port save failures', () => {
  it('keeps errors short and does not expose raw native details', () => {
    expect(portSaveFailure('ownership unconfirmed')).toContain('先关闭')
    expect(portSaveFailure('代理端口不能与 DNS 端口相同')).toContain('DNS')
    expect(portSaveFailure('rollback failed')).toContain('待确认')
    expect(portSaveFailure('configuration update is already running')).toContain('稍候')
    expect(portSaveFailure('private diagnostic')).not.toContain('private')
  })
})
