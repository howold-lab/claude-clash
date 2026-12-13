import { Box, Link, Stack, Typography } from '@mui/material'
import { useMemo } from 'react'
import { Link as RouterLink } from 'react-router'

import { useConnectionData } from '@/hooks/use-connection-data'
import { useVisibility } from '@/hooks/use-visibility'
import parseTraffic from '@/utils/parse-traffic'
import { summarizeRoutingTraffic } from '@/utils/routing-traffic'

const LABELS = {
  direct: '直连',
  relay: '普通中转',
  residential: '住宅',
  blocked: '已阻断',
  other: '其他线路',
} as const

export function RoutingTraffic({ active, googleLoginEnabled = false }: { active: boolean; googleLoginEnabled?: boolean }) {
  const visible = useVisibility()
  const {
    response: { data },
  } = useConnectionData({ enabled: active && visible })
  const { totals, residential, googleLogin } = useMemo(
    () => summarizeRoutingTraffic(data.activeConnections),
    [data.activeConnections],
  )

  return (
    <Box sx={{ pt: 2, mt: 2, borderTop: 1, borderColor: 'divider' }}>
      <Stack
        direction="row"
        sx={{
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 1,
          mb: 1,
        }}
      >
        <Typography component="h3" variant="body2" sx={{ fontWeight: 700 }}>
          连接去向
        </Typography>
        <Link component={RouterLink} to="/connections" variant="body2">
          查看全部连接
        </Link>
      </Stack>
      <Typography
        variant="caption"
        color="text.secondary"
        component="p"
        sx={{ mb: 1.5 }}
      >
        {data.sampledAt
          ? `最近采样 ${new Date(data.sampledAt).toLocaleTimeString()}；当前连接累计流量，非套餐用量。`
          : '等待内核连接采样…'}
      </Typography>
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: {
            xs: 'repeat(2,minmax(0,1fr))',
            sm: 'repeat(4,minmax(0,1fr))',
          },
          gap: 1,
        }}
      >
        {(Object.keys(LABELS) as (keyof typeof LABELS)[])
          .filter((route) => route !== 'other' || totals.other.count > 0)
          .map((route) => (
            <Box
              key={route}
              sx={{ bgcolor: 'action.hover', p: 1.5, borderRadius: 2 }}
            >
              <Typography variant="body2" color="text.secondary">
                {LABELS[route]}
              </Typography>
              <Typography variant="body2">
                {data.sampledAt
                  ? `${totals[route].count} 条 · ${parseTraffic(totals[route].bytes).join(' ')}`
                  : '—'}
              </Typography>
            </Box>
          ))}
      </Box>
      {(googleLoginEnabled || googleLogin.count > 0) && <Typography variant="body2" color="text.secondary" sx={{ mt: 1.5 }}>
        Google 登录住宅连接：{data.sampledAt ? `${googleLogin.count} 条 · ${parseTraffic(googleLogin.bytes).join(' ')}` : '等待采样…'}；已包含在住宅统计中，非每月套餐用量。
      </Typography>}
      {residential.length > 0 && (
        <Box sx={{ mt: 2 }}>
          <Typography variant="body2" sx={{ fontWeight: 600, mb: 1 }}>
            住宅连接（含出口检测，按流量显示前 6 条）
          </Typography>
          {residential.slice(0, 6).map((connection) => (
            <Stack
              key={connection.id}
              direction="row"
              sx={{
                py: 1,
                gap: 1.5,
                justifyContent: 'space-between',
                borderBottom: 1,
                borderColor: 'divider',
              }}
            >
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
                  {connection.metadata.host ||
                    connection.metadata.destinationIP ||
                    '未知目标'}
                </Typography>
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ overflowWrap: 'anywhere' }}
                >
                  {connection.metadata.process || '未知进程'} ·{' '}
                  {connection.rule}
                  {connection.rulePayload && ` / ${connection.rulePayload}`}
                </Typography>
              </Box>
              <Typography
                variant="body2"
                sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
              >
                {parseTraffic(connection.upload + connection.download).join(
                  ' ',
                )}
              </Typography>
            </Stack>
          ))}
        </Box>
      )}
    </Box>
  )
}
