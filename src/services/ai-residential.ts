import { invoke } from '@tauri-apps/api/core'

export type GuardState =
  | 'Blocked'
  | 'Testing'
  | 'Ready'
  | 'Tripped'
  | 'Unconfirmed'
export type GuardFault =
  | 'None'
  | 'Residential'
  | 'Front'
  | 'Authentication'
  | 'Service429'
  | 'Service503'
  | 'Api'
  | 'Select'
  | 'ReadBack'
  | 'Close'
  | 'ConnectionsRemain'
  | 'Reload'
  | 'SleepResume'
export interface GuardReport {
  preview: string
  states: GuardState[]
  trace: string[]
  claude: GuardState
  codex_route: 'ordinary_relay'
  exit_ip: string
  live_protection: boolean
}
export function rehearseResidential(input: {
  base: string
  yaml: string
  index: number
  front: string | null
  fault: GuardFault
}) {
  return invoke<GuardReport>('ai_residential_rehearse', input)
}

export interface SavedResidentialStatus {
  saved: boolean
  version: number
  resume: 'Manual' | 'Running' | 'Clean' | 'Recovering' | 'Fault' | 'Invalidated'
  error: string | null
  profiles?: ResidentialProfiles
}
export interface ResidentialProfileSelection {
  id: number
  version: number
}
export interface ResidentialProfileStatus extends ResidentialProfileSelection {
  saved: boolean
  front: string | null
  policy: 'diagnostic' | 'fixed' | 'ippure' | null
  expected_ip: string | null
}
export interface ResidentialProfiles {
  revision: number
  active: ResidentialProfileSelection | null
  items: ResidentialProfileStatus[]
}
export interface ResidentialEvidence {
  generation: number
  observed_at_ms: number
  core_mixed_port: number | null
  listener: string
  connections_read: boolean
  session_id?: string | null
  business_routes?: {scope: string; host: string; rule: string; chain: string[]; application_identified: boolean; residential_route: boolean; ordinary_route?: boolean}[]
  claude: { observed: number; residential: number; rejected: number; unexpected: number; samples: {target_scope: string; route: string}[] }
  echo_ip: string | null
  claude_seen_ip: string | null
}
export interface ProtectionStatus {
  exit_verification?: {
    generation: number
    session_id: string | null
    observed_at_ms: number
    policy: 'fixed' | 'ippure'
    expected_ip: string | null
    echo_ip: string | null
    is_residential: boolean | null
    renewal_enabled: boolean
  } | null
  dns?: { address: string; enabled: boolean | null; tcp: string; udp: string; blocking?: string; upstream_address?: string; system_routing?: string; system_verified_at_ms?: number | null; system_busy?: boolean } | null
  evidence?: ResidentialEvidence | null
  saved?: SavedResidentialStatus
  state: GuardState
  attempt_result?: { stage: string; outcome: string; code: string } | null
  generation: number
  configured: boolean
  restored: boolean
  last_probe: string | { ServiceError: number } | null
  exit_verified: boolean
  test_passed: boolean
  operation_stage?: string
  issue?: string | null
  control_diagnostic?: {
    endpoint: string
    reason: string
    http_status: number | null
    elapsed_ms: number
    observed_at_ms: number
    recovered: boolean
  } | null
  probe_diagnostic?: {
    code: string
    api_status: number | null
    elapsed_ms: number
    observed_at_ms?: number
    target: string
    timeout_ms: number
  } | null
  system_proxy?: string
  mixed_port?: number
}
export const residentialStatus = () =>
  invoke<ProtectionStatus>('ai_residential_status')
export const residentialFronts = () => invoke<Array<{ name: string; kind: 'node' | 'group' }>>('ai_residential_fronts')
export interface AllOverseasPolicy {
  domestic_domains: string[]
  domestic_cidrs: string[]
  lan_cidrs: string[]
  exclusions: string[]
}
export const stageResidential = (yaml: string, front: string | null, save: boolean, routing?: AllOverseasPolicy, allOverseas?: boolean) =>
  invoke<ProtectionStatus>('ai_residential_stage', { yaml, index: 0, front, save, ...(routing ? { routing } : {}), ...(allOverseas === undefined ? {} : { allOverseas }) })
export const savedResidential = (action: 'load' | 'clear', front?: string, expectedVersion?: number, allOverseas?: boolean, profile?: ResidentialProfileSelection) =>
  invoke<ProtectionStatus>('ai_residential_saved', { action, front: front || null, expectedVersion: expectedVersion ?? null, ...(allOverseas === undefined ? {} : { allOverseas }), ...(profile ? { profile } : {}) })
export const saveResidentialProfile = (input: {
  profile: ResidentialProfileSelection
  expectedRevision: number
  yaml: string | null
  front: string | null
  policy: 'diagnostic' | 'fixed' | 'ippure'
  expectedIp: string | null
  allOverseas?: boolean
}) => invoke<SavedResidentialStatus>('ai_residential_profile_save', input)
export const residentialAction = (
  action: string,
  generation: number,
  confirmsRemoval = false,
) =>
  invoke<ProtectionStatus>('ai_residential_action', {
    action,
    generation,
    confirmsRemoval,
  })
export const selectNodeForGroup = (groupName: string, node: string) =>
  invoke<void>('ai_select_node', { groupName, node })

export interface VerificationObservation {
  target: string
  http_status: number | null
  echo_ip: string | null
  residential_chain: boolean
  error: string | null
}
export interface ExitVerification {
  generation: number
  observed_at_ms: number
  echo: VerificationObservation
  claude: VerificationObservation
  chatgpt?: VerificationObservation
  ippure?: (VerificationObservation & {is_residential?: boolean | null}) | null
  authorization_admitted?: boolean
  channel_retained?: boolean
  route_basis?: string
  session_id?: string | null
  probe_id?: string | null
  configuration_unchanged?: boolean
  claude_seen_ip: string | null
  cleanup_confirmed: boolean
}
export const verifyResidential = (generation: number, confirmsProbe: boolean, policy: 'diagnostic' | 'fixed' | 'ippure' = 'diagnostic', expectedIp: string | null = null) =>
  invoke<ExitVerification>('ai_residential_verify', { generation, confirmsProbe, policy, expectedIp })

export const guardProxyLease = (action: 'status' | 'enable' | 'restore') =>
  invoke<{ state: string }>('ai_proxy_lease', { action })

export const takeoverResidential = (generation: number, receipt: string) =>
  invoke<{ state: string }>('ai_proxy_lease', { action: 'enable_residential', generation, receipt })
