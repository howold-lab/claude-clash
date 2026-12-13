export function dnsSwitchState(state: string | undefined, busy: boolean) {
  const checked = ['verified', 'configured_unverified', 'partial'].includes(state ?? '')
  return {
    checked,
    disabled: busy || !['inactive', 'verified', 'configured_unverified', 'partial'].includes(state ?? ''),
    label: busy ? '处理中…' : state === 'verified' ? '已保护' : state === 'inactive' ? '未启用' : '异常',
    reason: state === 'configured_unverified' ? '系统路径待验证' : state === 'partial' ? '分流不完整，可关闭恢复' : state === 'external' ? '外部配置已保留' : !state || state === 'unknown' ? '状态未读取' : '',
  }
}
export function dnsOperationError(error: unknown) {
  const value = String(error)
  if (value.includes('Authorization timed out')) return '管理员授权已超时'
  if (value.includes('enrolled Guard build')) return '系统服务需登记此版本'
  if (value.includes('DNS_SERVICE_FAILED')) return '系统服务未完成，请查看诊断'
  if (value.includes('Authorization cancelled')) return '已取消管理员授权'
  if (value.includes('DNS_AUTH_FAILED')) return 'macOS 授权未完成'
  if (value.includes('DNS_SYSTEM_VERIFY_FAILED')) return '系统解析未验证，已请求回退'
  if (value.includes('DNS blocking is not ready')) return '本机 DNS 阻断未就绪'
  return '操作未完成，请展开诊断'
}
export function dnsOperationDetail(error: unknown) {
  const value = String(error)
  const allowed = ['DNS_SERVICE_FAILED', 'Caller is not the enrolled Guard build', 'DNS service identity mismatch', 'Caller requires hardened runtime and library validation', 'Authorization timed out', 'DNS_ENABLE_FAILED', 'DNS_AUTH_FAILED', 'DNS_SYSTEM_VERIFY_FAILED', 'System resolver path not confirmed', 'System resolver files not confirmed', 'System DNS verification timed out', 'DNS configuration changed', 'Unexpected transaction peer', 'DNS enable failed', 'failed to fill whole buffer', 'Application signature not verified', 'Use the installed Guard bundle', 'DNS blocking is not ready', 'Authorization cancelled']
  return allowed.filter(code => value.includes(code)).join(' · ') || 'DNS_UNKNOWN_ERROR'
}
