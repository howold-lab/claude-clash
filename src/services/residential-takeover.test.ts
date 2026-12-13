import { describe, expect, it, vi } from 'vitest'

import type { ProtectionStatus, ExitVerification } from './ai-residential'
import { ResidentialOperations } from './ai-residential-operations'
import { runResidentialTakeover, type TakeoverApi } from './residential-takeover'
function fixture(fail = '') {
  let status = { state: 'Blocked', generation: 8, mixed_port: 7890, configured: false, restored: false,
    last_probe: null, test_passed: false, exit_verified: false, saved: { saved: true, version: 2 },
    dns: { system_routing: 'external' } } as ProtectionStatus
  const calls: string[] = []
  const report = { generation: 9, session_id: 'new-core:load:2', authorization_admitted: true, configuration_unchanged: true } as ExitVerification
  const api: TakeoverApi = {
    status: async () => ({...status}),
    saved: async () => { calls.push('load'); if(fail==='load')throw Error(); status={...status,generation:9,configured:true,test_passed:true}; return {...status} },
    verify: async (...args) => { calls.push('verify'); expect(args).toHaveLength(4); if(fail==='verify')throw Error(); status={...status,exit_verified:true,evidence:{session_id:report.session_id} as ProtectionStatus['evidence']}; if(fail==='restart')status.generation++; return report },
    action: async action => { calls.push(action); if(action==='block'){status={...status,state:'Blocked',exit_verified:false};return {...status}} if(fail==='enable')throw Error(); status={...status,state:'Ready'}; return {...status} },
    takeover: async (g,receipt) => { calls.push('takeover'); expect(g).toBe(9); expect(receipt).toBe(report.session_id); if(fail==='takeover')throw Error(); status={...status,system_proxy:'points_to_guard'}; return {state:'owned'} },
  }
  return {api,calls}
}
const input={front:'Proxies',policy:'ippure' as const,expectedIp:null}
const profiles = {
  revision: 4, active: { id: 0, version: 2 },
  items: [0, 1].map(id => ({ id, version: id + 2, saved: true, front: 'Proxies', policy: 'fixed' as const, expected_ip: `203.0.113.${id + 1}` })),
}
describe('explicit residential takeover',()=>{
  it('keeps an unchanged selected revision and its expected IP through explicit switching', async () => {
    const { api, calls } = fixture()
    const status = api.status
    api.status = async () => { const value = await status(); return { ...value, saved: { ...value.saved!, profiles } } }
    api.saved = vi.fn(api.saved)
    api.verify = vi.fn(api.verify)
    await runResidentialTakeover(api, { ...input, policy: 'fixed', expectedIp: '203.0.113.2', profile: { id: 1, version: 3 } }, () => true, () => {})
    expect(api.saved).toHaveBeenCalledExactlyOnceWith('load', 'Proxies', 2, { id: 1, version: 3 })
    expect(api.verify).toHaveBeenCalledWith(9, true, 'fixed', '203.0.113.2')
    expect(calls).toEqual(['load', 'verify', 'enable', 'takeover'])
  })
  it('rejects a changed or missing target before touching the current connection', async () => {
    for (const profile of [{ id: 1, version: 2 }, { id: 2, version: 3 }]) {
      const { api, calls } = fixture()
      const status = api.status
      api.status = async () => { const value = await status(); return { ...value, saved: { ...value.saved!, profiles } } }
      await expect(runResidentialTakeover(api, { ...input, profile }, () => true, () => {})).rejects.toMatchObject({ code: 'profile_changed' })
      expect(calls).toEqual([])
    }
  })
  it('blocks a failed target exit without reconnecting the previously loaded profile', async () => {
    const { api, calls } = fixture()
    const status = api.status
    api.status = async () => { const value = await status(); return { ...value, saved: { ...value.saved!, profiles } } }
    api.verify = async () => { calls.push('verify'); throw 'exit_ip_mismatch' }
    await expect(runResidentialTakeover(api, { ...input, profile: { id: 1, version: 3 } }, () => true, () => {})).rejects.toMatchObject({ code: 'exit_ip_mismatch', blockConfirmed: true })
    expect(calls).toEqual(['load', 'verify', 'block'])
  })
  it('new port generation loads, verifies, enables, then takes ownership without repeat requests',async()=>{
    const {api,calls}=fixture(); const result=await runResidentialTakeover(api,input,()=>true,()=>{});
    expect(calls).toEqual(['load','verify','enable','takeover']); expect(result.status.state).toBe('Ready')
  })
  for(const fail of ['load','verify','enable','takeover','restart'])it(`blocks on ${fail} and never restores an ordinary proxy`,async()=>{
    const {api,calls}=fixture(fail);await expect(runResidentialTakeover(api,input,()=>true,()=>{})).rejects.toMatchObject({blockConfirmed:true});expect(calls.at(-1)).toBe('block');if(['load','verify','restart'].includes(fail))expect(calls).not.toContain('enable')
  })
  it('follows the generation the verification barriers advance to',async()=>{
    const {api}=fixture();const verify=api.verify;const status=api.status;let advanced=false;let taken=0
    api.verify=async(...args)=>{const report=await verify(...args);advanced=true;return {...report,generation:12}}
    api.status=async()=>({...await status(),...(advanced?{generation:12}:{})})
    const action=api.action;api.action=async(...args)=>({...await action(...args),generation:12})
    api.takeover=async g=>{taken=g;return {state:'owned'}}
    await runResidentialTakeover(api,input,()=>true,()=>{}).catch(()=>{});expect(taken).toBe(12)
  })
  it('cancel after sampling cannot enable or take over',async()=>{
    const {api,calls}=fixture();let current=true;const verify=api.verify;api.verify=async(...args)=>{const report=await verify(...args);current=false;return report};
    await expect(runResidentialTakeover(api,input,()=>current,()=>{})).rejects.toMatchObject({blockConfirmed:true});expect(calls).toEqual(['load','verify','block'])
  })
  it('block during automatic loading prevents the old flow from enabling', async () => {
    const {api,calls}=fixture(); const owner=new ResidentialOperations(); const automatic=owner.begin('auto-takeover')!
    const load=api.saved; api.saved=async(...args)=>{const result=await load(...args); owner.begin('block'); return result}
    await expect(runResidentialTakeover(api,input,()=>owner.isCurrent(automatic),()=>{})).rejects.toMatchObject({blockConfirmed:true})
    expect(calls).toEqual(['load','block'])
  })
  it('double submit is mutually exclusive through the page operation owner',async()=>{
    const owner=new ResidentialOperations(); const first=owner.begin('takeover')!;expect(owner.begin('takeover')).toBeNull();const {api,calls}=fixture();await runResidentialTakeover(api,input,()=>owner.isCurrent(first),()=>{});expect(calls.filter(x=>x==='verify')).toHaveLength(1)
  })
  it('missing preflight does not transmit or mutate',async()=>{
    const {api,calls}=fixture();await expect(runResidentialTakeover(api,{...input,front:''},()=>true,()=>{})).rejects.toThrow();expect(calls).toEqual([])
  })
  it('rejects malformed fixed exit IPs before loading and trims a valid address', async () => {
    for (const expectedIp of ['', 'not-an-ip', '203.0.113.7:443', 'fe80::1%en0']) {
      const { api, calls } = fixture()
      await expect(runResidentialTakeover(api, { ...input, policy: 'fixed', expectedIp }, () => true, () => {})).rejects.toMatchObject({ code: 'expected_ip_invalid' })
      expect(calls).toEqual([])
    }
    const { api } = fixture()
    const verify = vi.fn(api.verify)
    api.verify = verify
    await runResidentialTakeover(api, { ...input, policy: 'fixed', expectedIp: ' 203.0.113.7 ' }, () => true, () => {})
    expect(verify).toHaveBeenCalledWith(9, true, 'fixed', '203.0.113.7')
  })
  it('confirms blocking after preflight failure only with a fresh blocked or tripped status', async () => {
    for (const [state, confirmed] of [['Blocked', true], ['Tripped', true], ['Ready', false], ['Unconfirmed', false]] as const) {
      const { api, calls } = fixture()
      const previous = await api.status()
      api.status = async () => ({ ...previous, state })
      await expect(runResidentialTakeover(api, { ...input, front: '' }, () => true, () => {})).rejects.toMatchObject({ blockConfirmed: confirmed })
      expect(calls).toEqual([])
    }
    const changed = fixture()
    const initial = await changed.api.status()
    let reads = 0
    changed.api.status = async () => ({ ...initial, state: ++reads === 1 ? 'Blocked' : 'Ready' })
    await expect(runResidentialTakeover(changed.api, { ...input, front: '' }, () => true, () => {})).rejects.toMatchObject({ blockConfirmed: false })
  })
  it('does not claim blocking if the confirmation read fails or the operation was superseded', async () => {
    const first = fixture()
    first.api.status = async () => { throw new Error('password=secret') }
    await expect(runResidentialTakeover(first.api, input, () => true, () => {})).rejects.toMatchObject({ blockConfirmed: false, code: 'unclassified_failure' })
    expect(first.calls).toEqual([])

    const second = fixture()
    let current = true
    const status = second.api.status
    second.api.status = async () => { const value = await status(); current = false; return value }
    await expect(runResidentialTakeover(second.api, input, () => current, () => {})).rejects.toMatchObject({ blockConfirmed: false, code: 'cancelled' })
    expect(second.calls).toEqual([])
  })
  it('requests blocking before a slow diagnostic read and bounds the wait', async () => {
    vi.useFakeTimers()
    try {
      const { api, calls } = fixture()
      let failed = false
      const status = api.status
      api.takeover = async () => { calls.push('takeover'); failed = true; throw new Error('password=secret') }
      api.status = async () => {
        if (!failed) return status()
        calls.push('diagnostic')
        return new Promise<ProtectionStatus>(() => {})
      }
      const result = runResidentialTakeover(api, input, () => true, () => {}).catch(error => error)
      await vi.advanceTimersByTimeAsync(0)
      expect(calls.indexOf('block')).toBeGreaterThanOrEqual(0)
      expect(calls.indexOf('diagnostic')).toBeGreaterThan(calls.indexOf('block'))
      await vi.advanceTimersByTimeAsync(2000)
      const error = await result
      expect(error).toMatchObject({ blockConfirmed: true, code: 'unclassified_failure' })
      expect(String(error)).not.toContain('secret')
    } finally { vi.useRealTimers() }
  })
  it('bounds the confirmation read after an untouched preflight failure', async () => {
    vi.useFakeTimers()
    try {
      const { api } = fixture()
      const status = api.status
      let calls = 0
      api.status = () => ++calls === 1 ? status() : new Promise<ProtectionStatus>(() => {})
      const result = runResidentialTakeover(api, { ...input, front: '' }, () => true, () => {}).catch(error => error)
      await vi.advanceTimersByTimeAsync(2000)
      expect(await result).toMatchObject({ code: 'preflight', blockConfirmed: false })
    } finally { vi.useRealTimers() }
  })
  it('a legacy resolver lease blocks takeover before any request',async()=>{
    for(const system_routing of ['verified','configured_unverified','partial','unknown']){
      const {api,calls}=fixture();const status=await api.status();api.status=async()=>({...status,dns:{system_routing}} as ProtectionStatus)
      await expect(runResidentialTakeover(api,input,()=>true,()=>{})).rejects.toMatchObject({code:'preflight'});expect(calls).toEqual([])
    }
  })
})

it('retains returned report and identifies a stale generation without enabling', async () => {
  const {api,calls}=fixture('restart')
  await expect(runResidentialTakeover(api,input,()=>true,()=>{})).rejects.toMatchObject({
    phase:'verify',code:'generation_changed',report:{generation:9,authorization_admitted:true},blockConfirmed:true,
  })
  expect(calls).not.toContain('enable')
})
it('preserves safe backend classification while rejecting arbitrary error contents', async () => {
  for (const [error,code] of [['exit_ip_mismatch','exit_ip_mismatch'],['https://private.example/token?password=secret','unclassified_failure']]) {
    const {api,calls}=fixture();api.verify=async()=>{throw error}
    try { await runResidentialTakeover(api,input,()=>true,()=>{});expect.fail('must reject') }
    catch (failure) { expect(failure).toMatchObject({phase:'verify',code,blockConfirmed:true,report:null});expect(String(failure)).not.toContain('secret') }
    expect(calls).not.toContain('enable')
  }
})
it('distinguishes status receipt loss from rejected policy and preserves the completed report', async () => {
  const {api}=fixture();const verify=api.verify
  api.verify=async(...args)=>{const report=await verify(...args);api.status=async()=>({generation:9,mixed_port:7890,exit_verified:true,evidence:{session_id:'different'}} as ProtectionStatus);return report}
  await expect(runResidentialTakeover(api,input,()=>true,()=>{})).rejects.toMatchObject({code:'session_changed',report:{generation:9}})
})
it('shows the safe native takeover reason retained after blocking', async () => {
  const {api,calls}=fixture()
  const status=api.status
  let failed=false
  api.takeover=async()=>{calls.push('takeover');failed=true;throw new Error('private native error')}
  api.status=async()=>({...await status(),...(failed?{attempt_result:{outcome:'failed',code:'proxy_network_changed'}}:{})} as ProtectionStatus)
  await expect(runResidentialTakeover(api,input,()=>true,()=>{})).rejects.toMatchObject({
    phase:'takeover',code:'proxy_network_changed',blockConfirmed:true,
    message:'当前网络已切换，原代理归属与当前网络不一致',report:{authorization_admitted:true},
  })
  expect(calls.at(-1)).toBe('block')
})

it('explains a missing background service without exposing arbitrary native errors', async () => {
  const { api } = fixture()
  api.takeover = async () => { throw 'proxy_service_required' }
  await expect(runResidentialTakeover(api, input, () => true, () => {})).rejects.toMatchObject({
    phase: 'takeover', code: 'proxy_service_required', blockConfirmed: true,
    message: '后台服务未启动，请先安装或启动服务，再验证并连接',
  })
})
