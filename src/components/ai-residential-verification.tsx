import { ExpandMoreRounded } from '@mui/icons-material'
import { Accordion, AccordionDetails, AccordionSummary, Alert, Chip, Stack, Typography } from '@mui/material'

import type { ExitVerification } from '@/services/ai-residential'
import { verificationSummary } from '@/services/ai-residential-results'

export function ResidentialVerification({ value, generation, sessionId, enabled = false }: { value: ExitVerification | null; generation?: number; sessionId?: string | null; enabled?: boolean }) {
  const summary = verificationSummary(value, generation, sessionId)
  if (!value) return <Typography variant="caption" color="text.secondary" component="p" sx={{ mt: 2 }}>尚无本次出口验证记录。</Typography>
  const warning = !summary.current || !summary.evidence[0].confirmed || (!value.cleanup_confirmed && !value.channel_retained)
    || (value.claude.http_status != null && (value.claude.http_status < 200 || value.claude.http_status >= 300))
    || (!!value.claude.error && value.claude.error !== 'not_requested')
  return <Stack spacing={1} sx={{ mt: 2 }}>
    <Stack direction="row" useFlexGap sx={{ flexWrap: 'wrap', gap: 1 }}>
      {summary.evidence.map(item => <Chip key={item.id} size="small"
        color={item.confirmed ? 'success' : 'default'} variant={item.confirmed ? 'filled' : 'outlined'}
        label={`${item.label} · ${item.confirmed ? '已记录' : '未证实'}`} />)}
    </Stack>
    <Typography variant="caption" color="text.secondary">仅检查住宅出口和 Claude 路径；Codex 使用普通中转，不参与住宅验证。回显不代表目标所见 IP。</Typography>
    {value?.authorization_admitted && summary.current && <Chip size="small" color="success" label={enabled ? "出口政策已通过 · 住宅链已启用" : "出口政策已通过 · 仍需启用放行"}/>}
    {value?.ippure && <Typography variant="caption">IPPure：{value.ippure.is_residential === true ? '住宅（第三方判断）' : '未确认住宅'} · 回显 {value.ippure.echo_ip ?? '未取得'}</Typography>}
    <Accordion disableGutters elevation={0} sx={{ '&:before': { display: 'none' }, overflowWrap: 'anywhere' }}>
    <AccordionSummary expandIcon={<ExpandMoreRounded />}>
      <Stack spacing={0.5}>
        <Typography sx={{ fontWeight: 600 }}>{summary.current ? '本次记录' : '历史记录 · 已过期'} · Claude {value.claude.http_status ?? (value.claude.error === 'not_requested' ? '未检测' : '未取得响应')}</Typography>
        <Typography variant="caption" color={value.cleanup_confirmed || value.channel_retained ? 'text.secondary' : 'error.main'}>{value.channel_retained ? '会话采证入口保留 · 仅 IP 检测目标' : value.cleanup_confirmed ? '临时入口已清理' : '清理未确认'} · 登录 / 对话未测试</Typography>
      </Stack>
    </AccordionSummary>
    <AccordionDetails><Alert severity={warning ? 'warning' : 'info'}>
      <Typography variant="body2">{new Date(value.observed_at_ms).toLocaleString()} · generation {value.generation}</Typography>
      <Typography variant="body2">{summary.echo}。{value.echo.error ?? `HTTP ${value.echo.http_status ?? '未取得'}`}</Typography>
      <Typography variant="body2">{summary.claude}</Typography>
      <Typography variant="body2">住宅连接链：{value.claude.residential_chain ? '该次已观察' : '未确认'}。{value.claude.error}</Typography>
      <Typography variant="body2">Claude 服务端所见 IP：未验证。此检测不会放行保护组。</Typography>
    </Alert></AccordionDetails>
  </Accordion>
  </Stack>
}
