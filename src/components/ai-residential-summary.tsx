import CheckCircleRounded from '@mui/icons-material/CheckCircleRounded'
import ErrorRounded from '@mui/icons-material/ErrorRounded'
import ShieldRounded from '@mui/icons-material/ShieldRounded'
import { alpha, Box, Chip, CircularProgress, LinearProgress, Paper, Stack, Tooltip, Typography } from '@mui/material'

import type { ProtectionStatus } from '@/services/ai-residential'
import { currentResidentialExit } from '@/services/ai-residential-results'
import { residentialSummary } from '@/services/ai-residential-summary'

export function ResidentialSummary({ status, busy, failed, stageLabel, seconds }: {
  status?: ProtectionStatus
  busy: string | null
  failed: boolean
  stageLabel: string
  seconds: number
}) {
  const valid = !!status && !failed
  const exit = currentResidentialExit(status, failed)
  const connected = valid && !status.restored && status.state === 'Ready' && status.exit_verified
  const blocked = valid && !status.restored && ['Blocked', 'Tripped'].includes(status.state)
  const tone = busy ? 'primary.main' : failed ? 'error.main' : !valid || status.restored ? 'text.secondary' : connected ? 'success.main' : 'warning.main'
  const headline = busy ? stageLabel : !valid ? failed ? '状态未确认' : '正在读取状态'
    : status.restored ? '保护已移除' : connected ? status.system_proxy === 'points_to_guard' ? '住宅链路已连接' : '出口已验证'
    : blocked ? '连接已阻断' : '等待连接'
  const verifying = ['takeover', 'verify', 'stage'].includes(busy ?? '')

  return <Paper variant="outlined" aria-label="当前状态" sx={{ p: { xs: 2.5, sm: 3 }, mb: 2, borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)', overflow: 'hidden' }}>
    <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ justifyContent: 'space-between', alignItems: { sm: 'center' }, gap: 2.5 }}>
      <Box sx={{ minWidth: 0, flex: 1 }}>
        <Stack direction="row" sx={{ alignItems: 'center', gap: 1, color: tone }}>
          {busy || (!status && !failed) ? <CircularProgress size={24} aria-label={headline} /> : <ShieldRounded />}
          <Typography component="h2" variant="h6" sx={{ fontWeight: 650, fontSize: { xs: 21, sm: 24 }, letterSpacing: '-0.025em' }} role="status">{headline}</Typography>
          {busy && <Typography variant="body2" color="text.secondary">{seconds}s</Typography>}
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mt: .75 }}>
          Claude 默认使用住宅出口，住宅链路异常时阻断。Codex 默认使用普通中转。
        </Typography>
      </Box>
      <Box sx={{ minWidth: 0, px: 2, py: 1.5, borderRadius: '18px', bgcolor: theme => alpha(theme.palette.primary.main, 0.07), textAlign: { sm: 'right' } }}>
        <Tooltip title="通过住宅链向 ipify 查询的出口 IP；目标服务实际看到的 IP 需另行核实。">
          <Typography variant="body2" color="text.secondary" component="span" tabIndex={0}>当前验证出口</Typography>
        </Tooltip>
        <Typography sx={{ mt: .25, fontSize: exit ? 24 : 18, fontWeight: 650, fontVariantNumeric: 'tabular-nums', overflowWrap: 'anywhere' }}>
          {exit?.echo_ip ?? (connected ? '待读取出口 IP' : '等待出口验证')}
        </Typography>
        {exit && <Stack direction="row" sx={{ justifyContent: { sm: 'flex-end' }, flexWrap: 'wrap', columnGap: 1, rowGap: .5, mt: .5 }}>
          <Tooltip title={exit.policy === 'fixed' ? `与独立确认的预期住宅 IP ${exit.expected_ip ?? ''} 一致；此方式不自动判定 IP 类型。` : 'IPPure 的第三方 IP 分类结果，并与本次 IP 回显核对。'}>
            <Typography variant="body2" component="span" tabIndex={0}>{exit.policy === 'fixed' ? '已匹配预期 IP' : 'IPPure 住宅分类'}</Typography>
          </Tooltip>
          <Tooltip title={new Date(exit.observed_at_ms).toLocaleString()}>
            <Typography variant="body2" color="text.secondary" component="span" tabIndex={0}>{new Date(exit.observed_at_ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })} 验证</Typography>
          </Tooltip>
        </Stack>}
      </Box>
    </Stack>
    {busy && <LinearProgress sx={{ mt: 2 }} />}
    <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, mt: 2 }}>
      {residentialSummary(status, verifying, failed).map(item => <Tooltip key={item.title} title={`${item.label}：${item.detail}`}>
        <Chip tabIndex={0} variant="filled"
          icon={item.tone === 'pending' ? <CircularProgress size={14} aria-label="等待确认" /> : item.tone === 'success' ? <CheckCircleRounded /> : <ErrorRounded />}
          label={`${({ 住宅配置: '配置', 住宅连接: '链路', 流量保护: '流量', 'DNS 保护': 'DNS' } as Record<string, string>)[item.title] ?? item.title} · ${({ 已通过: '已验证', 住宅已接管: '已接管', 住宅链路放行: '已放行', AI连接已阻断: '已阻断', 随住宅链放行: '已就绪' } as Record<string, string>)[item.label] ?? item.label}`}
          sx={{ height: 28, bgcolor: theme => alpha(theme.palette.text.primary, 0.045), '& .MuiChip-icon': { fontSize: 17, color: item.tone === 'pending' ? 'text.secondary' : `${item.tone}.main` } }} />
      </Tooltip>)}
    </Stack>
  </Paper>
}
