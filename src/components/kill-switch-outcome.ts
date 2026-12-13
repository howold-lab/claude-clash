import type { KillSwitchOutcome } from '@/services/kill-switch'

export function killSwitchOutcomeMessage(outcome: KillSwitchOutcome) {
  if (!outcome.kept && outcome.rollback_confirmed) return { severity: 'warning' as const, text: '自检未通过，已确认撤销断网保护规则。' }
  if (!outcome.kept) return { severity: 'warning' as const, text: '自检未通过，已请求自动撤销；实际规则状态未核验。' }
  if (!outcome.overseas_tested) return { severity: 'warning' as const, text: '规则已保留；未找到可用海外探测目标，拦截效果未验证。' }
  return { severity: 'info' as const, text: '本次网络自检通过；实时规则状态未核验。' }
}
