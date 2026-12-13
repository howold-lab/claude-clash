export type LeaseStatus = { state: string }
export type LeaseApi = (action: 'status' | 'enable' | 'restore') => Promise<LeaseStatus>

export function proxyFailure(error: unknown) {
  const value = String(error)
  if (value.includes('no automatic proxy fallback')) return '接管未确认 · 未回退普通代理，请检查保护状态'
  if (value.includes('rollback')) return '恢复待确认 · 请勿继续切换'
  if (value.includes('AI protection and DNS') || value.includes('AI DNS blocking')) return 'AI 阻断待确认'
  if (value.includes('Residential readiness required')) return '请先在住宅页面验证并接管'
  if (value.includes('Residential')) return '住宅状态已变化 · 未确认接管'
  if (value.includes('listener')) return '代理入口未确认，请检查端口'
  if (value.includes('internal DNS')) return '内部 DNS 未就绪'
  if (value.includes('policy is not confirmed')) return '保护规则待确认'
  if (value.includes('protection groups')) return '保护组待确认'
  if (value.includes('preferences busy')) return '网络设置忙，请稍后重试'
  if (value.includes('refused proxy commit')) return 'macOS 拒绝代理修改'
  if (value.includes('所有权待确认') || value.includes('ownership') || value.includes('revision changed')) return '代理所有权待确认'
  return '切换未确认 · 请检查当前状态'
}

export class GuardProxySwitch {
  private pending: Promise<void> | null = null
  private target: boolean | null = null
  private listeners = new Set<() => void>()
  private revision = 0
  message = ''
  error = ''
  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener) } }
  snapshot = () => this.revision
  get busy() { return this.pending !== null }
  private notify() { this.revision++; this.listeners.forEach(listener => listener()) }
  change(enabled: boolean, api: LeaseApi, publish: (state: LeaseStatus | undefined) => Promise<unknown>): Promise<void> {
    if (this.pending) return this.target === enabled ? this.pending : Promise.reject(new Error('切换中，请稍候'))
    this.target = enabled
    this.message = ''
    this.error = ''
    this.pending = (async () => {
      try {
        const before = await api('status')
        if ((enabled && before.state === 'owned') || (!enabled && ['inactive', 'external'].includes(before.state))) return
        if (!['owned', 'inactive', 'external'].includes(before.state)) throw new Error('所有权待确认')
        const result = await api(enabled ? 'enable' : 'restore')
        if (enabled ? result.state !== 'owned' : !['inactive', 'restored', 'changed_untouched'].includes(result.state))
          throw new Error(enabled ? 'Proxy takeover ownership unconfirmed' : 'Proxy rollback ownership unconfirmed')
        this.message = result.state === 'changed_untouched' ? '外部设置未改动' : enabled ? '已接管 · AI 仍受保护规则控制' : '已退出接管'
      } catch (error) {
        this.message = proxyFailure(error)
        this.error = this.message
        // eslint-disable-next-line preserve-caught-error -- Do not expose raw native error data through UI notices.
        throw new Error(this.message)
      } finally {
        try { await publish(await api('status')) } catch { await publish(undefined); this.message = '状态读取失败 · 未确认'; this.error = this.message }
      }
    })().finally(() => { this.pending = null; this.target = null; this.notify() })
    this.notify()
    return this.pending
  }
}
export function leaseIndicator(status?: LeaseStatus, failed = false) {
  return !failed && status?.state === 'owned'
}
export function leaseLabel(status?: LeaseStatus, failed = false) {
  if (failed) return '状态未知'
  if (status?.state === 'owned') return '已接管'
  if (status?.state === 'external') return '未接管'
  if (status?.state === 'changed') return '状态未知'
  return status?.state === 'inactive' ? '未接管' : '状态未知'
}
export const guardProxySwitch = new GuardProxySwitch()
