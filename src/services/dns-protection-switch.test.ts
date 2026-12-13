import {expect,it} from 'vitest'

import {dnsSwitchState,dnsOperationError,dnsOperationDetail} from './dns-protection-switch'
it('requires system evidence for protected state',()=>{
 expect(dnsSwitchState('verified',false)).toMatchObject({checked:true,label:'已保护',disabled:false})
 expect(dnsSwitchState('configured_unverified',false)).toMatchObject({checked:true,label:'异常',disabled:false})
 expect(dnsSwitchState('inactive',false)).toMatchObject({checked:false,label:'未启用',disabled:false})
})
it('partial state offers safe disable without claiming success',()=>{expect(dnsSwitchState('partial',false)).toMatchObject({checked:true,label:'异常',disabled:false})})
it('unknown and external state cannot trigger a misleading opposite action',()=>{for(const state of [undefined,'unknown','external'])expect(dnsSwitchState(state,false)).toMatchObject({checked:false,label:'异常',disabled:true})})
it('pending operations reject duplicate clicks and never show success',()=>{expect(dnsSwitchState('verified',true)).toMatchObject({disabled:true,label:'处理中…'})})
it('authorization cancellation stays distinct and raw errors never leak',()=>{expect(dnsOperationError('Authorization cancelled')).toBe('已取消管理员授权');expect(dnsOperationError('private path')).not.toContain('private path')})

it('classifies failed system verification and hides arbitrary diagnostics',()=>{expect(dnsOperationError('DNS_SYSTEM_VERIFY_FAILED')).toContain('回退');expect(dnsOperationDetail('DNS_SYSTEM_VERIFY_FAILED: System resolver path not confirmed secret-password')).toBe('DNS_SYSTEM_VERIFY_FAILED · System resolver path not confirmed');expect(dnsOperationDetail('socks://user:secret@example.com')).toBe('DNS_UNKNOWN_ERROR')})

it('reports service enrollment and timeout without exposing private error content',()=>{expect(dnsOperationError('Caller is not the enrolled Guard build')).toBe('系统服务需登记此版本');expect(dnsOperationError('Authorization timed out')).toBe('管理员授权已超时');expect(dnsOperationDetail('DNS_SERVICE_FAILED secret-value')).toBe('DNS_SERVICE_FAILED')})
