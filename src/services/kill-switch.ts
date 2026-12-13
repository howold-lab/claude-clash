import { invoke } from '@tauri-apps/api/core'

export interface KillSwitchEntry {
  addr: string
  enabled: boolean
  note: string
}
export interface KillSwitchGroup {
  enabled: boolean
  items: KillSwitchEntry[]
}
export interface KillSwitchSettings {
  lan: KillSwitchGroup
  domestic: KillSwitchGroup
  extra: KillSwitchGroup
}
export interface KillSwitchSnapshot {
  settings: KillSwitchSettings
  active: boolean
  saved_pending: boolean
  enabled_at_ms: number | null
  allowed_count: number
  firewall?: {
    checked_at_ms: number
    enabled: boolean
    anchor_attached: boolean
    block_rule_loaded: boolean
  } | null
}
export interface KillSwitchOutcome {
  kept: boolean
  rollback_confirmed?: boolean
  overseas_tested: boolean
  checks: { name: string; passed: boolean }[]
}

export const killSwitchGet = () => invoke<KillSwitchSnapshot>('kill_switch_get')
export const killSwitchSave = (settings: KillSwitchSettings) => invoke<KillSwitchSnapshot>('kill_switch_save', { settings })
export const killSwitchEnable = () => invoke<KillSwitchOutcome>('kill_switch_enable')
export const killSwitchDisable = () => invoke<KillSwitchSnapshot>('kill_switch_disable')
