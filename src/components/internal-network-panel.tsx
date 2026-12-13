import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import { Accordion, AccordionDetails, AccordionSummary, Alert, Button, Stack, TextField, Typography } from '@mui/material'
import { useState } from 'react'

import { checkInternalNetwork, type InternalNetworkProbe, type InternalNetworkReport } from '@/services/internal-network'

const probeText: Record<InternalNetworkProbe['state'], string> = {
  responded: '收到服务响应',
  connected: 'TCP 已连接',
  proxy_accepted: '代理已接受，目标响应未确认',
  proxy_rejected: '代理拒绝连接',
  refused: '端口拒绝连接',
  unreachable: '网络或主机不可达',
  timeout: '连接超时',
  connection_failed: '连接失败',
  listener_unconfirmed: '本地代理监听未确认',
  tls_failed: 'TLS 握手或证书校验失败',
  http_error: '服务已响应，HTTP 请求未成功',
  invalid_response: '未收到有效 HTTP 响应',
}

export function InternalNetworkPanel() {
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [report, setReport] = useState<InternalNetworkReport | null>(null)
  const validPort = /^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535

  const check = async () => {
    setBusy(true)
    setError('')
    setReport(null)
    try {
      setReport(await checkInternalNetwork(host.trim(), Number(port)))
    } catch (error) {
      setError(typeof error === 'string' ? error : '内网诊断失败，请稍后再试')
    } finally {
      setBusy(false)
    }
  }

  return <Accordion variant="outlined" disableGutters sx={{ borderRadius: 2 }}>
    <AccordionSummary expandIcon={<ExpandMoreRounded />}>内网与 VPN 诊断</AccordionSummary>
    <AccordionDetails>
      <Stack spacing={1.5}>
        <Typography variant="body2" color="text.secondary">逐个检查内网目标的系统直连、本地代理和路由路径。诊断不修改网络设置，也不重启 VPN 或应用。</Typography>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <TextField size="small" label="内网 IP 或主机名" placeholder="172.19.79.15" value={host} disabled={busy} onChange={event => { setHost(event.target.value); setReport(null) }} sx={{ flex: 1 }} />
          <TextField size="small" label="端口" value={port} disabled={busy} onChange={event => { setPort(event.target.value); setReport(null) }} sx={{ width: 110 }} />
          <Button variant="outlined" disabled={busy || !host.trim() || !validPort} onClick={() => { void check() }}>{busy ? '诊断中…' : '检查内网连接'}</Button>
        </Stack>
        {error && <Alert severity="warning">{error}</Alert>}
        <Stack spacing={1.5} aria-live="polite">
          {report && <>
            <Typography variant="caption">{report.address} · {new Date(report.checked_at_ms).toLocaleString()}</Typography>
            {([['系统直连', report.direct], ['本地代理', report.proxy]] as const).map(([label, probe]) => <Typography key={label} variant="body2">{label}：{probeText[probe.state] ?? '结果未确认'}{probe.http_status !== undefined && `（HTTP ${probe.http_status}）`} · {probe.elapsed_ms} ms</Typography>)}
            <Typography variant="body2">网卡：{report.route.interface ?? '未读取'} · 网关：{report.route.gateway ?? '未读取'}</Typography>
            {report.route.repeated_gateway && <Alert severity="warning">路径中 {report.route.repeated_gateway} 重复出现，疑似路由循环。单个目标失败不能证明整个 VPN 已断开。</Alert>}
            {report.route.hops.length > 0 && <Typography component="pre" variant="caption" sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{report.route.hops.join('\n')}</Typography>}
            <Typography variant="caption" color="text.secondary">仅检测解析到的首个内网 IP。22/80 端口检查 SSH/HTTP 响应；443 端口保留原主机名校验证书并检查 HTTPS 响应，不跟随跳转。TCP 已连接、代理已接受或路径未回应均不能单独判断 VPN 状态。HTTP 401/403 表示服务要求认证或拒绝访问。</Typography>
          </>}
        </Stack>
      </Stack>
    </AccordionDetails>
  </Accordion>
}
