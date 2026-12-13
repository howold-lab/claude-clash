import type { ProtectionStatus } from './ai-residential'
export function residentialSummary(status: ProtectionStatus | undefined, busy: boolean, failed: boolean) {
  const valid = !!status && !failed
  const blocked = valid && !status.restored && ['Blocked', 'Tripped'].includes(status.state)
  const ready = valid && !status.restored && status.state === 'Ready' && status.exit_verified
  // Enabling consumes the one-shot test ticket; a Ready guard with verified exit evidence has passed.
  const connected = valid && !status.restored && (status.test_passed || ready)
  const dnsConsistent = valid && !status.restored && status.dns?.enabled === true && status.dns.tcp === 'listening' && status.dns.udp === 'listening' && status.state === 'Ready' && status.exit_verified && status.dns.blocking === 'allowed'
  const tones = [
    valid && (status.configured || status.saved?.saved) ? 'success' : 'error',
    busy || status?.state === 'Testing' ? 'pending' : connected ? 'success' : 'error',
    valid && status.system_proxy === 'points_to_guard' ? ready ? 'success' : 'warning' : 'error',
    blocked || ready ? 'success' : status?.state === 'Testing' && !failed ? 'pending' : 'error',
    dnsConsistent ? 'success' : 'error',
  ] as const
  return [
    { title: '住宅配置', label: !valid ? '未读取' : status.configured ? '已加载' : status.saved?.saved ? '已保存' : '待配置', detail: !valid ? '请刷新后确认配置' : status.configured ? '中转与住宅节点已配置' : status.saved?.saved ? '加载后验证住宅链路' : '请先添加住宅节点', warning: !valid },
    { title: '住宅连接', label: busy ? '验证中…' : connected ? '已通过' : '待验证', detail: !valid ? '请刷新后重新验证' : busy || status.state === 'Testing' ? '正在检测住宅链路' : connected ? status.exit_verified ? '已通过出口验证' : '已通过链路连通检测' : '请先验证住宅链路', warning: !valid },
    { title: '系统代理', label: !valid ? '状态未知' : ({ points_to_guard: ready ? '住宅已接管' : '普通已接管', partial: '部分接入', other: '未接管', disabled: '未接管' } as Record<string, string>)[status.system_proxy ?? 'unknown'] ?? '状态未知', detail: !valid ? '请刷新后确认接管状态' : status.system_proxy === 'points_to_guard' ? ready ? '对使用系统代理的应用生效' : '请先验证住宅出口' : status.system_proxy === 'partial' ? '请检查系统代理设置' : '验证出口后接管系统代理', warning: !valid },
    { title: '流量保护', label: !valid ? '阻断待确认' : status.restored ? '保护已移除' : ready ? '住宅链路放行' : blocked ? 'AI连接已阻断' : '阻断待确认', detail: !valid ? '请刷新后确认保护状态' : status.restored ? '请重新验证并启用保护' : ready ? '住宅链路异常时自动阻断' : blocked ? '验证住宅出口后再放行' : '请检查内核与连接状态', warning: !valid || (!blocked && !ready) },
    { title: 'DNS 保护', label: !valid ? '待确认' : status.dns?.enabled === false ? '未就绪' : dnsConsistent ? '随住宅链放行' : '待确认', detail: !valid ? '请刷新后确认 DNS 状态' : dnsConsistent ? '海外解析经住宅链路转发' : status.dns?.enabled === false ? '请检查 DNS 配置' : blocked ? '等待住宅链路就绪' : '请检查 DNS 与住宅链路', warning: !dnsConsistent },
  ].map((item, index) => ({ ...item, tone: !status && !failed ? 'pending' as const : failed ? 'error' as const : tones[index] }))
}
