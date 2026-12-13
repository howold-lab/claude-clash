import { useRef, useSyncExternalStore } from 'react'
import { closeAllConnections } from 'tauri-plugin-mihomo-api'

import { useDisplayedMixedPort } from '@/hooks/use-displayed-mixed-port'
import { useVerge } from '@/hooks/use-verge'
import { useSystemData } from '@/providers/app-data-context'
import { guardProxyLease } from '@/services/ai-residential'
import { isolatedGuard } from '@/services/app-capabilities'
import {
  getAutotemProxy,
  getEmbeddedServerPort,
  patchVergeConfig,
} from '@/services/cmds'
import { guardProxySwitch } from '@/services/guard-proxy-switch'
import { mutate } from '@/services/mutate'
import {
  removeCacheData,
  setCacheData,
  revalidateQueries,
  useQuery,
} from '@/services/query-client'

export const useSystemProxyState = () => {
  useSyncExternalStore(guardProxySwitch.subscribe, guardProxySwitch.snapshot)
  const lease = useQuery({ queryKey: ['guardProxyLease'], queryFn: async () => { const result = await guardProxyLease('status'); await revalidateQueries([['getSystemProxy'], ['getAutotemProxy']]); return result }, enabled: isolatedGuard, retry: false, refetchInterval: 5000 })
  const { verge, mutateVerge } = useVerge()
  const { sysproxy } = useSystemData()
  const displayedMixedPort = useDisplayedMixedPort()
  const { data: autoproxy } = useQuery({
    queryKey: ['getAutotemProxy'],
    queryFn: getAutotemProxy,
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
  })
  const { data: pacPort } = useQuery({
    queryKey: ['getEmbeddedServerPort'],
    queryFn: getEmbeddedServerPort,
  })

  const { proxy_auto_config, proxy_host } = verge ?? {}

  const indicator = (() => {
    const host = proxy_host || '127.0.0.1'
    if (proxy_auto_config) {
      if (!autoproxy?.enable) return false
      if (!pacPort) return false
      return autoproxy.url === `http://${host}:${pacPort}/commands/pac`
    } else {
      if (!sysproxy?.enable) return false
      return sysproxy.server === `${host}:${displayedMixedPort}`
    }
  })()

  // Coalesce rapid clicks so only the latest requested state is applied.
  const pendingRef = useRef<boolean | null>(null)
  const busyRef = useRef(false)

  const toggleSystemProxy = async (enabled: boolean) => {
    if (isolatedGuard) {
      try {
        await guardProxySwitch.change(enabled,
          action => action === 'status' ? guardProxyLease(action) : mutate(() => guardProxyLease(action), { id: 'guard-proxy-lease', errorNotice: false }).then(r => r.value),
          state => setCacheData(['guardProxyLease'], state),
        )
      } finally {
        try { await revalidateQueries([['getSystemProxy'], ['getAutotemProxy']]) }
        catch { await Promise.all([removeCacheData(['getSystemProxy']), removeCacheData(['getAutotemProxy'])]) }
      }
      return
    }
    // Roll failed optimistic writes back to the latest confirmed state.
    let confirmed = verge?.enable_system_proxy ?? false
    mutateVerge(
      (prev) => (prev ? { ...prev, enable_system_proxy: enabled } : prev),
      false,
    )
    pendingRef.current = enabled

    if (busyRef.current) return
    busyRef.current = true

    try {
      while (pendingRef.current !== null) {
        const target = pendingRef.current
        pendingRef.current = null
        await mutate(() => patchVergeConfig({ enable_system_proxy: target }), {
          id: 'toggle-system-proxy',
          errorNotice: false,
        })
        confirmed = target
        if (!target && verge?.auto_close_connection) {
          await mutate(() => closeAllConnections(), {
            id: 'close-all-connections',
            errorNotice: false,
          }).catch(() => {})
        }
      }
    } catch (error) {
      mutateVerge(
        (prev) => (prev ? { ...prev, enable_system_proxy: confirmed } : prev),
        false,
      )
      // Queued requests were based on a state that never landed.
      pendingRef.current = null
      throw error
    } finally {
      busyRef.current = false
      // Refreshing cached state is not part of the toggle's result: a failed read must not
      // turn a write that landed into a reported failure.
      try {
        await revalidateQueries([['getVergeConfig']])
      } catch (error) {
        console.warn(
          '[system-proxy] rereading the config after a toggle failed:',
          error,
        )
      }
      // Kept separate so an unreadable config cannot discard OS state that did read.
      try {
        await revalidateQueries([['getSystemProxy'], ['getAutotemProxy']])
      } catch (error) {
        console.warn(
          '[system-proxy] rereading the OS proxy after a toggle failed:',
          error,
        )
        // The indicator reports observed OS state, so an unreadable one must read as inactive
        // rather than stay live from a stale cache.
        await Promise.all([
          removeCacheData(['getSystemProxy']),
          removeCacheData(['getAutotemProxy']),
        ])
      }
    }
  }

  const invalidateProxyState = () =>
    revalidateQueries([['getSystemProxy'], ['getAutotemProxy']])

  return {
    indicator,
    proxyPending: isolatedGuard && guardProxySwitch.busy,
    proxyUnavailable: isolatedGuard && (!lease.data || !!lease.error || !['owned', 'inactive', 'external'].includes(lease.data.state)),
    proxyFeedback: isolatedGuard ? guardProxySwitch.busy ? '切换中…' : guardProxySwitch.error || ((!lease.data || !!lease.error || !['owned', 'inactive', 'external'].includes(lease.data.state)) ? '状态未知' : '') : '',
    proxyStatus: isolatedGuard ? !sysproxy ? '状态未知' : indicator ? '已接管 · AI 仍受保护规则控制' : '未接管' : '',

    toggleSystemProxy,
    invalidateProxyState,
  }
}
