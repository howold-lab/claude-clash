import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Button, Checkbox,
  FormControlLabel, Paper, Stack, Typography,
} from '@mui/material'

import { useResidential } from '@/hooks/use-residential-context'
import { dnsStateText } from '@/services/ai-residential-results'

import { ChromeWebRtcGuide } from './chrome-webrtc-guide'
import { InternalNetworkPanel } from './internal-network-panel'
import { KillSwitchPanel } from './kill-switch-panel'
import { ResidentialAutoTakeoverAlert } from './residential-auto-takeover-alert'

export function ResidentialProtection() {
  const {
    status, statusError, mutate, busy, allowed, canEnable, confirmed, setConfirmed,
    restoreConfirmed, setRestoreConfirmed, issue, result, action,
  } = useResidential()
  const blocked = !statusError && ['Blocked', 'Tripped'].includes(status?.state ?? '')
  const dns = statusError ? undefined : status?.dns
  const evidence = statusError ? undefined : status?.evidence
  const control = statusError ? undefined : status?.control_diagnostic

  return (
    <Stack spacing={2}>
      <Paper variant="outlined" sx={{ p: 2.5, borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)', overflowWrap: 'anywhere' }}>
        <Typography component="h2" sx={{ fontWeight: 600, fontSize: 15, mb: 1.5 }}>连接保护</Typography>
        {issue && <Alert severity={allowed ? 'warning' : 'error'} sx={{ mb: 1.5 }} action={statusError
          ? <Button color="inherit" size="small" onClick={() => { void mutate() }}>重试</Button> : undefined}>{allowed ? `上次操作未完成：${issue}` : issue}</Alert>}
        <ResidentialAutoTakeoverAlert />
        {!allowed && control && !control.recovered && <Alert severity="warning" sx={{ mb: 1.5 }}>
          上次控制接口读取未确认：{control.endpoint} · {({ timeout: '响应超时', transport_error: '连接或传输失败',
            invalid_response: '响应格式无效', http_error: 'HTTP 请求失败', request_setup: '请求无法构造' } as Record<string, string>)[control.reason] ?? '读取失败'}
          {control.http_status !== null ? ` · HTTP ${control.http_status}` : ''} · {control.elapsed_ms} ms。
          读取失败不代表节点身份发生变化；请查看下方阻断状态和自动恢复结果。
        </Alert>}
        {!!result && !issue && !blocked && <Alert severity="info" sx={{ mb: 1.5 }}>{result}</Alert>}
        {canEnable ? <Stack spacing={1}>
          <FormControlLabel label="我确认启用本次已测试住宅链路，故障后保持阻断。"
            control={<Checkbox checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />} />
          <Button variant="contained" disabled={!!busy || !confirmed} onClick={() => action('enable')}>启用保护并放行</Button>
        </Stack> : <Alert severity={allowed ? 'success' : blocked ? 'info' : 'warning'}>
          {allowed ? '住宅链路已放行，检测异常时自动阻断。' : blocked ? '住宅连接已阻断，验证出口后可重新连接；Codex 继续使用普通中转。' : '保护状态未确认，请检查原因。'}
        </Alert>}
        {!statusError && status?.dns?.system_routing && !['inactive', 'external'].includes(status.dns.system_routing) && <Alert severity="warning" sx={{ mt: 1 }}>检测到旧版系统 DNS 租约，需要单独授权清理。</Alert>}
      </Paper>

      <KillSwitchPanel />
      <InternalNetworkPanel />
      <ChromeWebRtcGuide />
      <Accordion variant="outlined" sx={{ borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)' }}>
        <AccordionSummary expandIcon={<ExpandMoreRounded />}>连接与监听详情</AccordionSummary>
        <AccordionDetails>
          <Typography variant="body2">
            Mihomo DNS：{dns?.address ?? '配置未读取'}；TCP：{dnsStateText(dns?.tcp)}；UDP：{dnsStateText(dns?.udp)}。
          </Typography>
          <Typography variant="body2" color={evidence?.connections_read && evidence.claude.unexpected > 0 ? 'warning.main' : undefined} sx={{ mt: 1 }}>
            {!evidence?.connections_read ? '连接快照未读取。' : evidence.claude.observed === 0
              ? '当前未观察到 Claude 连接。'
              : `Claude 连接快照：${evidence.claude.observed}；住宅链：${evidence.claude.residential}；拒绝：${evidence.claude.rejected}；未匹配：${evidence.claude.unexpected}。`}
          </Typography>
          {evidence?.connections_read && evidence.business_routes?.map(sample => <Typography key={JSON.stringify(sample)} variant="caption" component="p">
            {sample.scope} · {sample.host} · {sample.rule} · {sample.chain.join(' → ')} · {sample.ordinary_route ? '已观察普通中转' : sample.residential_route ? '已观察住宅路径' : '路径未确认'} · {sample.application_identified ? '应用名匹配' : '应用身份未确认'}
          </Typography>)}
          <Typography variant="caption" color="text.secondary" component="p" sx={{ mt: 1 }}>
            监听检查不证明 DNS 解析成功；短连接或绕过内核的流量可能遗漏，未观察到连接不代表全部流量受保护。
          </Typography>
        </AccordionDetails>
      </Accordion>
      <Accordion variant="outlined" sx={{ borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)' }}>
        <AccordionSummary expandIcon={<ExpandMoreRounded />}>保护范围与恢复</AccordionSummary>
        <AccordionDetails>
          <Typography variant="body2">住宅保护涵盖配置中的 Claude 域名及相关进程；Codex 使用普通中转。仅对经过本应用内核的流量生效，未知端点仍需实际验证。</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>UDP/QUIC 受规则限制；应用或内核退出后的系统级防直连需开启断网保护。</Typography>
          <FormControlLabel label="恢复会移除住宅保护，原有规则可能允许直连；我确认此影响。"
            control={<Checkbox checked={restoreConfirmed} disabled={!!statusError || !status} onChange={event => setRestoreConfirmed(event.target.checked)} />} />
          <Button color="warning" disabled={!!busy || !!statusError || !status || !restoreConfirmed} onClick={() => action('restore')}>恢复加载前的内核配置</Button>
        </AccordionDetails>
      </Accordion>
    </Stack>
  )
}
