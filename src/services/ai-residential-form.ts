import { JSON_SCHEMA, dump, load } from 'js-yaml'
import isIP from 'validator/es/lib/isIP'

import type { ProtectionStatus } from './ai-residential'

export function expectedExitIpError(value: string): string {
  const ip = value.trim()
  if (!ip) return '请填写住宅出口 IP'
  return isIP(ip) && !ip.includes('%') ? '' : '请输入有效的 IPv4 或 IPv6 地址'
}

export interface ResidentialFields {
  type: 'socks5' | 'http'
  server: string
  port: number
  username: string
  password: string
  tls: boolean
  sni: string
  'dialer-proxy'?: string
}
export const emptyResidential: ResidentialFields = {
  type: 'socks5',
  server: '',
  port: 1080,
  username: '',
  password: '',
  tls: false,
  sni: '',
}
const invalid = () =>
  new Error('请检查入口地址、1–65535 端口及认证字段；仅支持 HTTP / SOCKS5。')
export function validateResidential(
  node: ResidentialFields,
): ResidentialFields {
  if (
    !node.server.trim() ||
    /[\s/@]/.test(node.server) ||
    !Number.isInteger(node.port) ||
    node.port < 1 ||
    node.port > 65535
  )
    throw invalid()
  return node
}
export function parseResidentialLine(
  text: string,
  type: ResidentialFields['type'],
): ResidentialFields {
  // A bracketed IPv6 address is unambiguous; passwords may contain colons.
  const match = /^(\[[^\]]+\]|[^:\s]+):(\d+):([^:]*):([\s\S]*)$/.exec(
    text.trim(),
  )
  if (!match)
    throw new Error('粘贴格式：IP:端口:账号:密码；IPv6 地址请加方括号。')
  return validateResidential({
    ...emptyResidential,
    type,
    server: match[1].replace(/^\[|\]$/g, ''),
    port: Number(match[2]),
    username: match[3],
    password: match[4],
  })
}
export function parseResidentialYaml(text: string): ResidentialFields[] {
  try {
    if (text.length > 262144) throw invalid()
    const doc = load(text, { schema: JSON_SCHEMA }) as { proxies?: unknown[] }
    if (!Array.isArray(doc?.proxies) || !doc.proxies.length) throw invalid()
    const residential = doc.proxies.filter((entry) => entry && typeof entry === 'object' && ['socks5', 'http'].includes(String((entry as Record<string, unknown>).type)))
    if (!residential.length) throw invalid()
    return residential.map((entry) => {
      if (!entry || typeof entry !== 'object') throw invalid()
      const value = entry as Record<string, unknown>
      const allowed = [
        'name',
        'type',
        'server',
        'port',
        'username',
        'password',
        'tls',
        'sni',
        'udp',
        'skip-cert-verify',
        'dialer-proxy',
      ]
      if (
        Object.keys(value).some((key) => !allowed.includes(key)) ||
        value['skip-cert-verify'] === true
      )
        throw invalid()
      if (value.type !== 'socks5' && value.type !== 'http') throw invalid()
      if (typeof value.server !== 'string' || typeof value.port !== 'number')
        throw invalid()
      for (const key of ['username', 'password', 'sni', 'dialer-proxy'])
        if (value[key] !== undefined && typeof value[key] !== 'string')
          throw invalid()
      for (const key of ['tls', 'udp', 'skip-cert-verify'])
        if (value[key] !== undefined && typeof value[key] !== 'boolean')
          throw invalid()
      return validateResidential({
        ...(typeof value['dialer-proxy'] === 'string' ? { 'dialer-proxy': value['dialer-proxy'] } : {}),
        type: value.type,
        server: value.server,
        port: value.port,
        username: String(value.username ?? ''),
        password: String(value.password ?? ''),
        sni: String(value.sni ?? ''),
        tls: value.tls === true,
      })
    })
  } catch {
    throw new Error(
      'YAML 导入失败：请提供 HTTP/SOCKS5 proxies 节点；不支持的字段和不安全 TLS 设置会被拒绝。',
    )
  }
}
export function residentialPayload(node: ResidentialFields) {
  return dump({
    proxies: [{ ...validateResidential(node), name: 'Residential' }],
  })
}
export function mayEnable(
  status: ProtectionStatus | undefined,
  dirty: boolean,
) {
  return (
    !!status &&
    status.state === 'Blocked' &&
    status.configured &&
    status.exit_verified &&
    !dirty
  )
}
export const stageNames: Record<string, string> = {
  controller: '本机内核连接',
  validate: '节点与链路校验',
  save: '保存住宅配置',
  block: '阻断回读与连接清理',
  apply: '内存配置加载',
  policy: '保护规则核验',
  probe: '住宅链路测试',
  verify_prepare: '准备临时检测入口',
  verify_echo: '查询住宅出口 IP',
  verify_claude: '检测 Claude 匿名路径',
  verify_chatgpt: '检测 ChatGPT 匿名路径',
  verify_restore: '恢复原配置与节点选择',
  verify_cleanup: '核对阻断与临时入口清理',
  enable: '保护放行确认',
  restore: '恢复原配置',
}
export function safeResidentialError(error: unknown, _stage = 'controller') {
  if (error === 'Residential profile changed; refresh before connecting')
    return '住宅配置已变化，请刷新后重新选择。'
  if (error && typeof error === 'object' && 'stage' in error && 'code' in error) {
    const stage = typeof error.stage === 'string' ? stageNames[error.stage] ?? '操作' : '操作'
    const reasons: Record<string, string> = {
      invalid_node: '住宅节点字段无效；尚未保存或加载，请检查配置。',
      invalid_plan: '配置预校验未通过，尚未保存或加载。请检查 DNS 已启用、nameserver 为 TCP/HTTPS/TLS 上游、direct-nameserver 与 IP 格式 default-nameserver 已配置；已有 DNS 或路由规则冲突须先明确迁移，原配置未覆盖。',
      no_runtime: '尚无运行配置，请检查内核启动状态。',
      storage_unavailable: '私有存储不可用或权限不安全；未继续加载。',
      transaction_failed: '本次内核事务未完成；保持阻断，不会自动放行。',
      worker_failed: '后台任务未完成，结果未确认。',
    }
    return `${stage}：${typeof error.code === 'string' ? reasons[error.code] ?? '结果未确认。' : '结果未确认。'}`
  }
  if (error === 'Saved residential operation unconfirmed')
    return '后台配置任务异常结束，结果未确认；不代表存储权限不足。'
  if (error === 'Protection state unconfirmed')
    return '保护会话不可用，操作已停止；不会自动放行或修改节点。'
  if (typeof error === 'string' && error.startsWith('Saved '))
    return '保存配置操作未完成或已取消，保持阻断。请检查私有存储权限与保存状态；不要通过重启尝试绕过。'
  // Only known static errors cross into visible diagnostics; never echo API bodies or pasted input.
  const text = typeof error === 'string' ? error : ''
  const verificationErrors: Record<string, string> = {
    'Verification configuration restore failed': '检测结束后的原配置或节点选择恢复未确认；保持阻断，请检查内核状态。',
    'Verification blocking readback or connection cleanup failed': '检测结束后的阻断回读或连接清理未确认；不会自动放行。',
    'Verification restored policy readback failed': '原配置已请求恢复，但保护规则回读未确认；不会自动放行。',
    'Verification temporary listener cleanup failed': '检测临时入口的清理未确认；不能视为检测成功。',
  }
  if (verificationErrors[text]) return verificationErrors[text]
  if (text.includes('Custom DIRECT or REJECT rule'))
    return '自定义直连/拒绝规则不被允许：不能覆盖 Claude 住宅规则、Codex 普通中转规则或排除列表，也不能是过宽的后缀。请删除该规则后重试；当前保持阻断。'
  if (text.includes('DNS upstream requires explicit migration'))
    return '订阅 DNS 含有尚不支持自动迁移的线路或传输参数，本次配置未应用。可在「网站分流与 DNS」选择加密 DNS 预设；当前连接状态以下方实时结果为准。'
  if (text.includes('direct-nameserver'))
    return '国内 DNS 尚未配置：请设置 direct-nameserver。本次操作未完成，当前连接状态以下方实时结果为准。'
  if (text.includes('DNS') || text.includes('nameserver'))
    return 'DNS 操作未完成：请检查业务 DNS、direct-nameserver 与 default-nameserver；当前连接状态以下方实时结果为准。'
  if (text.includes('socket is missing'))
    return '本机控制接口尚未建立。请确认独立测试应用的内核启动成功，再重试。'
  if (text.includes('permissions are unsafe'))
    return '本机 socket 或所属目录权限不符合安全要求。请检查独立应用安装与内核状态；不会自动放宽权限。'
  if (text.includes('unreachable') || text.includes('controller unavailable'))
    return '独立内核未响应或接口返回无效。请检查内核启动状态；这不是住宅账号认证失败。'
  if (text.includes('Blocking could not') || text.includes('blocking readback'))
    return '阻断尚未确认：保护组回读或已有连接清理未完成。请检查独立内核及初始保护组，重载后再试。'
  if (text.includes('load failed') || text.includes('Rearming'))
    return '内存配置加载失败或超时，不能假定已回滚。请先确认阻断，再检查内核状态并重新加载。'
  if (text.includes('policy') || text.includes('Policy'))
    return '保护规则或选择器回读不符合预期，已停止放行。请重新加载独立配置。'
  if (
    text.includes('manual') ||
    text.includes('generation') ||
    text.includes('Power transition')
  )
    return '本次测试许可已失效。请重新测试，并手动确认放行。'
  return '操作未完成，失败阶段未确认。当前阻断状态与本次操作结果分别显示；请检查后台状态。'
}

export function probeDiagnosticText(code: string): string {
  const reasons: Record<string, string> = {
    healthy: '本次延迟测试成功；不代表出口 IP 已验证',
    socket_validation: '本机 socket 安全校验失败',
    request_setup: '本机测试请求无法构造',
    controller_timeout: '等待本机控制接口响应超时；不能据此判断住宅认证失败',
    controller_transport: '本机控制接口连接或传输失败',
    core_http_error: '内核延迟 API 返回非成功状态；不是目标网站 HTTP 状态，无法确定认证或线路原因',
    invalid_response: '内核延迟 API 返回格式无效',
    zero_delay: '内核返回零延迟，未取得有效测试结果',
  }
  return reasons[code] ?? '未识别的测试结果；保持现有安全门禁'
}

export function systemProxyText(value?: string): string {
  const labels: Record<string, string> = {
    disabled: '系统代理未启用：未单独设置代理的应用不会自动进入 Guard',
    points_to_guard: '已启用的系统代理协议指向 Guard；绕过规则及不遵循系统代理的应用仍可能直连',
    partial: '系统代理仅部分协议指向 Guard；不能确认全部 AI 流量接入',
    other: '系统代理指向其他入口，未通过系统代理接入 Guard',
    pac: '系统正在使用 PAC/自动发现；未执行 PAC，不能确认是否接入 Guard',
  }
  return labels[value ?? ''] ?? '系统代理状态读取未确认；不能据此判断流量已接入'
}

export function savedResidentialText(saved: import('./ai-residential').SavedResidentialStatus | undefined) {
  if (!saved) return '正在读取保存状态'
  if (saved.error) return '保存配置不可用：文件缺失、损坏或权限不安全；不会自动恢复。'
  if (!saved.saved) return '尚未保存住宅配置'
  if (saved.resume === 'Running' || saved.resume === 'Clean') return '已保存 · 正常退出后，下次启动先阻断，检测成功再自动恢复。'
  if (saved.resume === 'Recovering') return '已保存 · 启动恢复检测中，仍需等待内核确认。'
  if (saved.resume === 'Fault') return '已保存 · 故障或异常退出已锁存，重启不会放行；请重新测试并人工确认。'
  if (saved.resume === 'Invalidated') return '已保存 · 重载或睡眠使保护失效，请加载保存配置、测试并人工确认。'
  return '已保存 · 尚未启用或已人工阻断；请测试并人工确认，不会自动放行。'
}

export function listenerEvidenceText(evidence: import('./ai-residential').ResidentialEvidence | null | undefined) {
  if (!evidence) return '实际监听未确认'
  if (evidence.listener === 'disabled') return '内核报告 mixed 端口为 0：入口未启用'
  if (evidence.listener === 'listening') return `已核对内核进程监听端口 ${evidence.core_mixed_port}；不证明所有应用已接入`
  if (evidence.listener === 'not_listening') return '未发现内核进程监听所报告端口'
  return '实际监听未确认；不能以配置值代替监听结果'
}
