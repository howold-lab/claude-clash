import { invoke } from '@tauri-apps/api/core'

export interface InternalNetworkProbe {
  state: 'responded' | 'connected' | 'proxy_accepted' | 'proxy_rejected' | 'refused' | 'unreachable' | 'timeout' | 'connection_failed' | 'listener_unconfirmed' | 'tls_failed' | 'http_error' | 'invalid_response'
  elapsed_ms: number
  http_status?: number
}

export interface InternalNetworkReport {
  address: string
  checked_at_ms: number
  direct: InternalNetworkProbe
  proxy: InternalNetworkProbe
  route: {
    interface: string | null
    gateway: string | null
    hops: string[]
    repeated_gateway: string | null
  }
}

export const checkInternalNetwork = (host: string, port: number) =>
  invoke<InternalNetworkReport>('check_internal_network', { host, port })
