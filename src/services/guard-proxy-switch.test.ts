import { describe, expect, it, vi } from 'vitest'

import { GuardProxySwitch, leaseIndicator, leaseLabel, proxyFailure } from './guard-proxy-switch'

describe('original proxy switch uses the guarded backend', () => {
  it('one click enables and publishes the observed state without an extra acknowledgement', async () => {
    const api = vi.fn().mockResolvedValueOnce({state:'inactive'}).mockResolvedValueOnce({state:'owned'}).mockResolvedValueOnce({state:'owned'})
    const publish = vi.fn().mockResolvedValue(undefined)
    await new GuardProxySwitch().change(true, api, publish)
    expect(api.mock.calls.map(c=>c[0])).toEqual(['status','enable','status'])
    expect(publish).toHaveBeenLastCalledWith({state:'owned'})
  })
  it('deduplicates repeated clicks and rejects an opposite action while pending', async () => {
    let resolve!: (value:{state:string})=>void
    const api = vi.fn().mockImplementationOnce(()=>new Promise(r=>{resolve=r})).mockResolvedValue({state:'owned'})
    const control=new GuardProxySwitch(); const publish=vi.fn().mockResolvedValue(undefined)
    const first=control.change(true,api,publish)
    expect(control.change(true,api,publish)).toBe(first)
    await expect(control.change(false,api,publish)).rejects.toThrow('切换中')
    resolve({state:'inactive'}); await first
    expect(api.mock.calls.filter(c=>c[0]==='enable')).toHaveLength(1)
    expect(control.busy).toBe(false)
  })
  it('explicit ON after external change calls enable, never stale restore', async () => {
    const api=vi.fn().mockResolvedValueOnce({state:'external'}).mockResolvedValueOnce({state:'owned'}).mockResolvedValueOnce({state:'owned'})
    await new GuardProxySwitch().change(true,api,vi.fn().mockResolvedValue(undefined))
    expect(api.mock.calls.map(c=>c[0])).toEqual(['status','enable','status'])
  })
  it('reports the backend observation after failed restore instead of claiming off', async () => {
    const api=vi.fn().mockResolvedValueOnce({state:'owned'}).mockRejectedValueOnce(new Error('sensitive raw error')).mockResolvedValueOnce({state:'owned'})
    const publish=vi.fn().mockResolvedValue(undefined)
    await expect(new GuardProxySwitch().change(false,api,publish)).rejects.toThrow('切换未确认')
    expect(publish).toHaveBeenLastCalledWith({state:'owned'})
  })
  it('rejects a partial restore while publishing the remaining pending ownership', async () => {
    const api=vi.fn().mockResolvedValueOnce({state:'owned'}).mockResolvedValue({state:'recovery_pending'})
    const publish=vi.fn().mockResolvedValue(undefined)
    const control=new GuardProxySwitch()
    await expect(control.change(false,api,publish)).rejects.toThrow('恢复待确认')
    expect(control.error).toContain('恢复待确认')
    expect(api.mock.calls.map(c=>c[0])).toEqual(['status','restore','status'])
    expect(publish).toHaveBeenLastCalledWith({state:'recovery_pending'})
  })
  it('invalidates stale status when the final query fails', async () => {
    const api=vi.fn().mockResolvedValueOnce({state:'inactive'}).mockResolvedValueOnce({state:'owned'}).mockRejectedValueOnce(new Error('read failed'))
    const publish=vi.fn().mockResolvedValue(undefined)
    await new GuardProxySwitch().change(true,api,publish)
    expect(publish).toHaveBeenLastCalledWith(undefined)
    expect(leaseIndicator(undefined)).toBe(false)
  })
  it('does not write when initial observation fails', async () => {
    const api=vi.fn().mockRejectedValue(new Error('query failed'))
    await expect(new GuardProxySwitch().change(true,api,vi.fn().mockResolvedValue(undefined))).rejects.toThrow()
    expect(api.mock.calls.every(c=>c[0]==='status')).toBe(true)
  })
  it('OFF after external change never restores stale settings', async () => {
    const api=vi.fn().mockResolvedValue({state:'external'})
    await new GuardProxySwitch().change(false,api,vi.fn().mockResolvedValue(undefined))
    expect(api.mock.calls.map(c=>c[0])).toEqual(['status','status'])
  })
  it('refresh and missing status cannot keep an old owned indicator on', () => {
    expect(leaseIndicator({state:'owned'})).toBe(true)
    expect(leaseIndicator({state:'external'})).toBe(false)
    expect(leaseIndicator(undefined)).toBe(false)
    expect(leaseIndicator({state:'owned'},true)).toBe(false)
  })
  it('unknown state cannot map either click to a write', async () => {
    for (const enabled of [true,false]) {
      const api=vi.fn().mockResolvedValue({state:'unknown'})
      await expect(new GuardProxySwitch().change(enabled,api,vi.fn().mockResolvedValue(undefined))).rejects.toThrow()
      expect(api.mock.calls.every(c=>c[0]==='status')).toBe(true)
    }
  })
  it('does not present changed or failed observations as owned', () => {
    expect(leaseLabel({state:'external'})).toBe('未接管')
    expect(leaseLabel({state:'owned'},true)).toBe('状态未知')
    expect(leaseIndicator({state:'owned'},true)).toBe(false)
  })
})

it('ambiguous ownership is neither on nor labelled unacquired',()=>{
  expect(leaseIndicator({state:'changed'})).toBe(false)
  expect(leaseLabel({state:'changed'})).toBe('状态未知')
})

it('reports known preflight failures without leaking raw errors',()=>{expect(proxyFailure('Guard 17890 listener is not confirmed')).toContain('代理入口未确认');expect(proxyFailure('private-password')).not.toContain('private-password')})

it('reports prerequisite and rollback outcomes without claiming connectivity', () => {
  expect(proxyFailure('AI protection and DNS must be confirmed before proxy takeover')).toBe('AI 阻断待确认')
  expect(proxyFailure('Takeover not confirmed; no automatic proxy fallback')).toContain('未回退普通代理')
  expect(proxyFailure('Proxy rollback ownership unconfirmed')).toContain('恢复待确认')
})
