import type { ExitVerification, ProtectionStatus } from './ai-residential'

export function currentResidentialExit(status: ProtectionStatus | undefined, failed = false) {
  const exit = status?.exit_verification
  return !failed && status?.exit_verified && !status.restored && exit?.echo_ip
    && exit.generation === status.generation && !!exit.session_id && exit.session_id === status.evidence?.session_id
    ? exit : null
}

export function verificationSummary(value: ExitVerification | null, generation?: number, sessionId?: string | null) {
  const current = !!value && value.generation === generation && !!sessionId && value.session_id === sessionId
  const echo = value?.echo.echo_ip
  const status = value?.claude.http_status
  const accepted = status != null && status >= 200 && status < 300
  const claude = status === 403
    ? 'HTTP 403：请求被拒绝，原因未确认；不能据此判断账号或出口有问题。'
    : value?.claude.error === 'not_requested'
      ? '本次未检测 Claude，不代表其可用或不可用。'
    : status == null
      ? '尚未取得 Claude HTTP 响应。'
      : accepted
        ? `HTTP ${status}：仅该次无登录请求取得成功响应，不代表日常登录或对话可用。`
        : `HTTP ${status}：该次请求未取得成功响应，原因未确认。`
  const retained = value?.channel_retained === true && value.route_basis === 'controlled_configuration' && value.authorization_admitted === true
  const usable = current && (value?.cleanup_confirmed === true || retained) && value.configuration_unchanged === true
    && !!value.session_id && !!value.probe_id
  const echoConfirmed = usable && value.echo.target === 'https://api.ipify.org?format=json'
    && value.echo.http_status === 200 && value.echo.residential_chain && !value.echo.error && !!echo
  const claudeRoute = usable && value.claude.target === 'https://claude.ai/'
    && value.claude.residential_chain && !value.claude.error && status != null
  const evidence = [
    { id: 'echo', label: '独立 IP 回显', confirmed: !!echoConfirmed },
    { id: 'claude-route', label: retained ? 'Claude 配置路径' : 'Claude 住宅路径', confirmed: retained ? !!usable : !!claudeRoute },
    { id: 'target-ip', label: '目标所见 IP', confirmed: false },
  ]
  return {
    current,
    evidence,
    echo: echo ? `该次 IP 回显：${echo}（仅 api.ipify.org 请求）` : 'IP 回显：未取得结果',
    claude,
    warning: evidence.some(item => !item.confirmed) || !accepted,
  }
}

export function dnsStateText(state?: string) {
  return ({ listening: '已核对本实例监听', disabled: '未启用', not_listening: '未找到本实例监听', unconfirmed: '监听未确认', unknown: '未知' } as Record<string, string>)[state ?? 'unknown'] ?? '未知'
}
