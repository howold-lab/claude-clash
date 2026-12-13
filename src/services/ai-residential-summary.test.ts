import { expect, it } from 'vitest'

import type { ProtectionStatus } from './ai-residential'
import { residentialSummary } from './ai-residential-summary'
const fixture={state:'Blocked',configured:false,test_passed:false,restored:false,system_proxy:'other',saved:{saved:true}} as ProtectionStatus
it('keeps saving, validation, traffic scope and blocking independent',()=>{
  expect(residentialSummary(fixture,false,false).map(s=>s.label)).toEqual(['已保存','待验证','未接管','AI连接已阻断','待确认'])
})
it('never claims confirmed blocking while testing or unconfirmed',()=>{
  for(const state of ['Testing','Unconfirmed'] as const) expect(residentialSummary({...fixture,state},false,false)[3].label).toBe('阻断待确认')
})
it('does not reuse green status after a read failure',()=>{
  expect(residentialSummary({...fixture,test_passed:true},false,true).map(s=>s.label)).toEqual(['未读取','待验证','状态未知','阻断待确认','待确认'])
})
it('separates in-progress, verified, acquired and removed protection',()=>{
  expect(residentialSummary(fixture,true,false)[1].label).toBe('验证中…')
  const cards=residentialSummary({...fixture,test_passed:true,system_proxy:'points_to_guard',restored:true},false,false)
  expect(cards.map(s=>s.label)).toEqual(['已保存','待验证','普通已接管','保护已移除','待确认'])
  expect(cards[3].detail).toBe('请重新验证并启用保护')
})

it('distinguishes unreadable proxy settings and partial traffic acquisition',()=>{
  expect(residentialSummary({...fixture,system_proxy:'unknown'},false,false)[2].label).toBe('状态未知')
  expect(residentialSummary({...fixture,system_proxy:'partial'},false,false)[2].label).toBe('部分接入')
})

it('DNS refusal requires its own verified evidence, not a listening port or proxy REJECT',()=>{
  const listening={...fixture,dns:{address:'127.0.0.1:17874',enabled:true,tcp:'listening',udp:'listening'}}
  expect(residentialSummary(listening,false,false)[4].label).toBe('待确认')
  expect(residentialSummary({...listening,dns:{...listening.dns,blocking:'blocked'}},false,false)[4]).toMatchObject({label:'待确认',tone:'error'})
  expect(residentialSummary({...listening,dns:{...listening.dns,blocking:'allowed'}},false,false)[4]).toMatchObject({label:'待确认',tone:'error'})
})

it('system routing files never count as system DNS acceptance',()=>{
 const dns={address:'127.0.0.1:17874',enabled:true,tcp:'listening',udp:'listening',blocking:'blocked',system_routing:'configured_unverified'};
 expect(residentialSummary({...fixture,dns},false,false)[4].label).toBe('待确认');
 expect(residentialSummary({...fixture,dns:{...dns,system_routing:'verified'}},false,false)[4].label).toBe('待确认');
 expect(residentialSummary({...fixture,dns},false,false)[4].detail).toBe('等待住宅链路就绪');
 expect(residentialSummary({...fixture,dns:{...dns,system_routing:'inactive'}},false,false)[4].detail).toBe('等待住宅链路就绪');
})


it('colors each goal independently and never promotes local DNS to system protection', () => {
  const status = {...fixture, configured:true, test_passed:true, dns:{blocking:'blocked',system_routing:'inactive'}} as ProtectionStatus
  expect(residentialSummary(status,false,false).map(card=>card.tone)).toEqual(['success','success','error','success','error'])
  expect(residentialSummary({...status,dns:{...status.dns!,system_routing:'verified'}},false,false)[4].tone).toBe('error')
  expect(residentialSummary(status,true,false)[1].tone).toBe('pending')
  expect(residentialSummary(status,false,true).every(card=>card.tone==='error')).toBe(true)
  expect(residentialSummary(undefined,false,false).every(card=>card.tone==='pending')).toBe(true)
  expect(residentialSummary({...status,restored:true},false,false)[3].tone).toBe('error')
  expect(residentialSummary({...status,state:'Unconfirmed'},false,false)[3].tone).toBe('error')
  expect(residentialSummary({...status,test_passed:false},false,false)[1].tone).toBe('error')
})

it('ready DNS allowance requires both listeners and current residential evidence',()=>{
 const ready={...fixture,state:'Ready',exit_verified:true,dns:{enabled:true,tcp:'listening',udp:'listening',blocking:'allowed',system_routing:'inactive'}} as ProtectionStatus
 expect(residentialSummary(ready,false,false)[4]).toMatchObject({tone:'success',label:'随住宅链放行'})
 expect(residentialSummary({...ready,exit_verified:false},false,false)[4].tone).toBe('error')
 expect(residentialSummary({...ready,dns:{...ready.dns!,blocking:'blocked'}},false,false)[4].tone).toBe('error')
 expect(residentialSummary({...ready,dns:{...ready.dns!,udp:'unknown'}},false,false)[4]).toMatchObject({tone:'error',label:'待确认'})
})

it('ordinary ownership is never presented as residential readiness',()=>{
 const ordinary={...fixture,system_proxy:'points_to_guard'}
 expect(residentialSummary(ordinary,false,false)[2]).toMatchObject({label:'普通已接管',detail:'请先验证住宅出口',tone:'warning'})
 expect(residentialSummary({...ordinary,state:'Ready',configured:true,exit_verified:true},false,false)[2].label).toBe('住宅已接管')
})

it('does not claim traffic is allowed after exit authorization is lost', () => {
  const status = { ...fixture, state: 'Ready', exit_verified: false } as ProtectionStatus
  expect(residentialSummary(status, false, false)[3]).toMatchObject({ label: '阻断待确认', tone: 'error' })
})
