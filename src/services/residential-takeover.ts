import type { ProtectionStatus, ExitVerification, ResidentialProfileSelection } from './ai-residential'
import { expectedExitIpError } from './ai-residential-form'

export interface TakeoverApi {
  status(): Promise<ProtectionStatus>
  saved(action: 'load', front: string, version?: number, profile?: ResidentialProfileSelection): Promise<ProtectionStatus>
  verify(generation: number, consent: boolean, policy: 'fixed' | 'ippure', ip: string | null): Promise<ExitVerification>
  action(action: 'enable' | 'block', generation: number, confirms: boolean): Promise<ProtectionStatus>
  takeover(generation: number, receipt: string): Promise<{ state: string }>
}
export type TakeoverPhase = 'load' | 'verify' | 'enable' | 'takeover'
const failureMessages: Record<string, string> = {
  probe_failed: '链路连通性检查未通过', echo_or_identity_failed: 'IP 回显失败或链路身份变化',
  block_unconfirmed: '加载后阻断状态未确认', load_unconfirmed: '配置加载结果未确认',
  policy_unconfirmed: '保护策略未确认', dns_unconfirmed: 'DNS 保护未确认',
  exit_evidence_missing: '出口证据缺失或已过期', enable_probe_failed: '放行前需要最新的成功检测',
  saved_version_changed: '已保存配置已变化，请刷新', identity_changed: '住宅配置或链路身份未确认',
  cancelled: '操作已取消', preflight: '请先完成配置与 DNS 验证', load: '加载或连通性检查未通过',
  changed: '端口或内核代次已变化，请重新验证',
  receipt_missing: '未取得可信加载记录', policy_rejected: '出口政策未通过',
  configuration_changed: '验证期间配置已变化', generation_changed: '内核代次已变化',
  port_changed: '代理端口已变化', session_changed: '采证与当前会话不一致',
  evidence_not_current: '状态回读未确认当前证据', enable: '放行状态未确认', takeover: '代理接管状态未确认',
  proxy_takeover_unconfirmed: '系统代理接管结果未确认',
  proxy_service_required: '后台服务未启动，请先安装或启动服务，再验证并连接',
  proxy_service_update_required: '后台服务版本过旧，请重新安装服务后再连接',
  proxy_service_timeout: '后台服务响应超时，请检查服务状态后重试',
  proxy_network_changed: '当前网络已切换，原代理归属与当前网络不一致',
  proxy_settings_changed: '系统代理设置已变化，未覆盖当前设置，请重新验证',
  proxy_ownership_unconfirmed: '系统代理归属未确认，未覆盖当前设置',
  proxy_recovery_unconfirmed: '原代理恢复记录未确认，请查看阻断与保护',
  ippure_http_or_transport_failed: 'IPPure 请求未取得 HTTP 200',
  ippure_route_unconfirmed: 'IPPure 请求的住宅链未确认',
  ippure_response_invalid: 'IPPure 响应无法验证', ippure_ip_missing: 'IPPure 未返回有效出口 IP',
  exit_ip_mismatch: '两项检测的出口 IP 不一致', ippure_not_residential: 'IPPure 未将出口判为住宅',
  ippure_classification_missing: 'IPPure 缺少住宅分类',
  'Egress echo failed or chain changed': 'IP 回显失败或链路身份变化',
  'Renewal cancelled or changed configuration': '采证期间配置或会话发生变化',
  'Residential policy or renewal identity rejected': '住宅政策或证据身份未通过',
  'Verification requires the current blocked generation': '验证代次已失效',
  expected_ip_invalid: '请填写有效的住宅出口 IP',
  profile_changed: '住宅配置已变化，请刷新后重新选择',
  'Residential profile changed; refresh before connecting': '住宅配置已变化，请刷新后重新选择',
}
export class TakeoverFailure extends Error {
  constructor(public phase: TakeoverPhase, public blockConfirmed: boolean,
    public code: string, public report: ExitVerification | null) {
    super(failureMessages[code] ?? '未取得可分类的错误；请检查本机诊断')
  }
}
// Never forward arbitrary backend errors: they can contain URLs or credentials.
function failureCode(error: unknown): string {
  const value = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
  return Object.hasOwn(failureMessages, value) ? value : 'unclassified_failure'
}
async function readFailureStatus(api: TakeoverApi): Promise<ProtectionStatus | null> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      api.status(),
      new Promise<null>(resolve => { timer = setTimeout(() => resolve(null), 2000) }),
    ])
  } catch {
    return null
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}
let running = false
// A second run would fail its own checks and then block the first run's session.
export async function runResidentialTakeover(api: TakeoverApi, input: {
  front: string; policy: 'fixed' | 'ippure'; expectedIp: string | null
  profile?: ResidentialProfileSelection
}, current: () => boolean, progress: (phase: TakeoverPhase) => void) {
  if (running) throw new Error('takeover_in_progress')
  running = true
  try { return await takeover(api, input, current, progress) } finally { running = false }
}
async function takeover(api: TakeoverApi, input: {
  front: string; policy: 'fixed' | 'ippure'; expectedIp: string | null
  profile?: ResidentialProfileSelection
}, current: () => boolean, progress: (phase: TakeoverPhase) => void) {
  let phase: TakeoverPhase = 'load'
  let generation = 0
  let touched = false
  let report: ExitVerification | null = null
  const check = () => { if (!current()) throw new Error('cancelled') }
  try {
    check()
    if (input.policy === 'fixed' && expectedExitIpError(input.expectedIp ?? '')) throw new Error('expected_ip_invalid')
    const before = await api.status(); check()
    if (input.profile) {
      const profile = before.saved?.profiles?.items.find(item => item.id === input.profile?.id)
      if (!profile?.saved || profile.version !== input.profile.version) throw new Error('profile_changed')
    }
    // Native Mihomo DNS retired the system resolver lease; "verified" is unreachable and any remaining lease blocks core startup.
    const noLease = ['inactive', 'external'].includes(before.dns?.system_routing ?? '')
    if (!input.front || !before.saved?.saved || !before.mixed_port || !noLease) throw new Error('preflight')
    const port = before.mixed_port
    progress(phase); touched = true
    const loaded = await api.saved('load', input.front, before.saved.version, input.profile); check()
    generation = loaded.generation
    if (!loaded.configured || loaded.state !== 'Blocked' || !loaded.test_passed) throw new Error('load')
    const loadedStatus = await api.status(); check()
    if (loadedStatus.generation !== generation || loadedStatus.mixed_port !== port) throw new Error('changed')
    phase = 'verify'; progress(phase)
    report = await api.verify(generation, true, input.policy, input.expectedIp?.trim() ?? null); check()
    const verified = await api.status(); check()
    const receipt = report.session_id
    if (!receipt) throw new Error('receipt_missing')
    if (!report.authorization_admitted) throw new Error('policy_rejected')
    if (!report.configuration_unchanged) throw new Error('configuration_changed')
    // Verification cycles the guard barrier, so the generation advances; the report and the readback must still agree.
    if (report.generation !== verified.generation || verified.generation < generation) throw new Error('generation_changed')
    generation = verified.generation
    if (verified.mixed_port !== port) throw new Error('port_changed')
    if (verified.evidence?.session_id !== receipt) throw new Error('session_changed')
    if (!verified.exit_verified) throw new Error('evidence_not_current')
    phase = 'enable'; progress(phase)
    const ready = await api.action('enable', generation, false); check()
    if (ready.state !== 'Ready' || ready.generation !== generation || !ready.exit_verified) throw new Error('enable')
    phase = 'takeover'; progress(phase)
    // Native takeover rechecks Ready, generation and the receipt while owning the session lock.
    const lease = await api.takeover(generation, receipt); check()
    const final = await api.status(); check()
    if (lease.state !== 'owned' || final.state !== 'Ready' || !final.exit_verified
      || final.generation !== generation || final.mixed_port !== port
      || final.evidence?.session_id !== receipt || final.system_proxy !== 'points_to_guard') throw new Error('takeover')
    return { status: final, report }
  } catch (error) {
    let code = failureCode(error)
    let blocked = false
    if (touched) {
      try { const result = await api.action('block', generation, false); blocked = result.state === 'Blocked' || result.state === 'Tripped' } catch { blocked = false }
    }
    // Blocking must precede the optional diagnostic read, which can itself be slow.
    const status = current() && (code === 'unclassified_failure' || !touched) ? await readFailureStatus(api) : null
    if (!touched) blocked = current() && (status?.state === 'Blocked' || status?.state === 'Tripped')
    if (code === 'unclassified_failure' && status?.attempt_result?.outcome === 'failed') code = status.attempt_result.code
    // Do not silently restore an ordinary proxy after failure: that could route AI around the guard.
    throw new TakeoverFailure(phase, blocked, code, report)
  }
}
