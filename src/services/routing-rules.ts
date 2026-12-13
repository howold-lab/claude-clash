import { invoke } from '@tauri-apps/api/core'

import { mutate } from './mutate'

export const ROUTING_RULES_KEY = 'routing-rules'
export type RouteTarget = 'relay' | 'direct' | 'residential'
export type MatchKind = 'exact' | 'suffix' | 'ip'
export interface DomainRoute { domain: string; target: RouteTarget; match_kind?: MatchKind; priority?: boolean }
export type DnsSettings = { mode: 'subscription' } | { mode: 'cloudflare_google' } | { mode: 'custom'; nameservers: string[] }
export interface RoutingSettings { relay: string | null; rules: DomainRoute[]; dns: DnsSettings; google_login_residential: boolean }
export interface DnsCheckReport {
  generation: number
  session_id: string
  settings: DnsSettings
  checked_at_ms: number
  results: { host: string; configured_route: RouteTarget; answers: string[]; elapsed_ms: number; error: string | null }[]
}
export interface RoutingSnapshot {
  settings: RoutingSettings
  resolved_relay: string | null
  relay_available: boolean
  applied: boolean
}
export interface RoutingSaveOutcome { snapshot: RoutingSnapshot; applied: boolean; error: string | null }

export const getRoutingRules = () => invoke<RoutingSnapshot>('routing_rules_get')
export const saveRoutingRules = (settings: RoutingSettings, expected?: RoutingSettings) => mutate(
  () => invoke<RoutingSaveOutcome>('routing_rules_save', { settings, expected }),
  { id: ROUTING_RULES_KEY, errorNotice: false, revalidate: ['ai-residential-status', 'ai-residential-fronts'] },
)
export const checkRoutingDns = () => invoke<DnsCheckReport>('routing_dns_check')
export const routingApi = { get: getRoutingRules, save: saveRoutingRules, checkDns: checkRoutingDns }
export type RoutingApi = typeof routingApi

export function dnsSettingsError(settings: DnsSettings): string {
  if (settings.mode !== 'custom') return ''
  const nameservers = settings.nameservers.map(value => value.trim()).filter(Boolean)
  if (!nameservers.length || nameservers.length > 32 || nameservers.some(server => {
    if (!server || server.length > 2048 || /[#?@\s]/.test(server)) return true
    try {
      const url = new URL(server)
      return !['https:', 'tls:'].includes(url.protocol) || !url.hostname || /^localhost\.?$/i.test(url.hostname)
    } catch { return true }
  })) return '每行填写一个 HTTPS 或 TLS 地址，不添加代理组后缀。'
  return ''
}

export function dnsReportCurrent(report: DnsCheckReport | null, generation?: number, sessionId?: string | null, settings?: DnsSettings) {
  return !!report && !!settings && !!sessionId && report.generation === generation && report.session_id === sessionId
    && report.settings.mode === settings.mode && (report.settings.mode !== 'custom' || settings.mode === 'custom'
      && report.settings.nameservers.join('\n') === settings.nameservers.join('\n'))
}

export function dnsCheckError(error: unknown): string {
  const message = String(error)
  if (message.includes('session changed')) return '连接已变化，请重新检查。'
  if (message.includes('ready residential session')) return '请先验证并连接住宅链路。'
  if (message.includes('settings are not applied')) return '请先保存并应用 DNS 设置。'
  if (message.includes('already running')) return 'DNS 检查正在进行。'
  return 'DNS 检查未完成，请确认内核和住宅连接正常后重试。'
}

export function routingError(error: unknown): string {
  const message = String(error)
  if (message.includes('changed while editing')) return '规则已在另一处更新，请放弃草稿后重新编辑。'
  if (message.includes('Local IP rules')) return '本机和局域网 IP 请选择直连。'
  if (message.includes('Invalid IP or IP:port')) return '请输入有效的 IP 或 IP:端口。'
  if (message.includes('residential exit verification address')) return '出口验证使用 1.1.1.1 的 443 端口，请选择住宅代理或指定其他端口。'
  if (message.includes('Local domains cannot use residential routing')) return '局域网 .local 域名使用直连，请填写公网域名。'
  if (message.includes('protected AI or diagnostic domains')) return '此域名与固定住宅或出口检测范围重叠，请调整规则。'
  if (message.includes('selected ordinary relay is missing')) return '此中转不在当前订阅中，请重新选择。'
  if (message.includes('already running')) return '正在应用其他配置，请稍后重试。'
  if (message.includes('Custom DNS') || message.includes('DNS upstream') || message.includes('DNS self-reference')) return 'DNS 地址无效，请填写 HTTPS 或 TLS 地址，不添加代理组后缀。'
  return '分流设置未能保存，请重试。'
}
