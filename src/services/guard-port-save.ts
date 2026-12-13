export function portSaveFailure(error: unknown): string {
  const value = String(error)
  if (value.includes('所有权') || value.includes('ownership')) return '请先关闭本应用系统代理，再修改端口'
  if (value.includes('DNS 端口')) return '代理端口不能与 DNS 端口相同'
  if (value.includes('rollback') || value.includes('恢复')) return '端口恢复待确认，请检查内核状态'
  if (value.includes('already running')) return '正在保存，请稍候'
  return '端口保存失败，请检查端口与内核状态'
}
