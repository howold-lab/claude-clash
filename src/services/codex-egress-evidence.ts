export type CodexProbeOrigin = 'chatgpt' | 'openai-api'

export function codexProbePlan(origin: CodexProbeOrigin) {
  return {
    url: origin === 'chatgpt' ? 'https://chatgpt.com/' : 'https://api.openai.com/',
    method: 'GET' as const,
    redirects: false,
    credentials: 'omit' as const,
    scope: 'anonymous_origin_only' as const,
  }
}

export interface EgressContext {
  session: string
  generation: number
  fingerprint: string
  capability: string
  startedAt: number
  expiresAt: number
}
export interface CodexEgressObservation {
  context: EgressContext
  observedAt: number
  origin: CodexProbeOrigin
  host: string
  port: number
  chain: string[]
  httpStatus: number | null
  echoIp: string | null
  expectedIp: string | null
  echoRouteConfirmed: boolean
  cleanupConfirmed: boolean
  cancelled: boolean
}

// This reducer consumes sanitized, trusted collector output; it grants no network permission.
export function assessCodexEgress(current: EgressContext, observation: CodexEgressObservation, now: number) {
  const bound = [current.session, current.fingerprint, current.capability].every(value => value.length > 0)
    && current.session === observation.context.session
    && current.generation === observation.context.generation
    && current.fingerprint === observation.context.fingerprint
    && current.capability === observation.context.capability
    && current.startedAt === observation.context.startedAt
    && current.expiresAt === observation.context.expiresAt
    && Number.isFinite(now) && Number.isFinite(observation.observedAt)
    && current.startedAt <= observation.observedAt && observation.observedAt <= now
    && now <= current.expiresAt && !observation.cancelled && observation.cleanupConfirmed
  const host = new URL(codexProbePlan(observation.origin).url).hostname
  const routeConfirmed = bound && observation.host === host && observation.port === 443
    && observation.chain.length === 1 && observation.chain[0] === 'AI Residential Egress'
  const echoMatches = bound && observation.echoRouteConfirmed && !!observation.expectedIp
    && observation.echoIp === observation.expectedIp
  return {
    routeConfirmed,
    echoMatches,
    httpStatus: bound ? observation.httpStatus : null,
    targetSeenIpConfirmed: false,
    codexBusinessConfirmed: false,
  }
}
