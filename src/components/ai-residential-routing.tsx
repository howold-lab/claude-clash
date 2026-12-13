import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip,
  FormControlLabel, MenuItem, Paper, Stack, Switch, TextField, Typography,
} from '@mui/material'
import { useRef, useState } from 'react'
import useSWR from 'swr'

import { useResidential } from '@/hooks/use-residential-context'
import {
  ROUTING_RULES_KEY, dnsCheckError, dnsReportCurrent, dnsSettingsError, routingApi, routingError,
  type DnsCheckReport, type RoutingApi, type RoutingSettings,
} from '@/services/routing-rules'

import { RoutingTraffic } from './ai-routing-traffic'
import { WebsiteRouteEditor, routeLabels } from './website-route-editor'

export function ResidentialRouting({ api = routingApi, active = true, rulesOnly = false }: { api?: RoutingApi; active?: boolean; rulesOnly?: boolean }) {
  const { fronts, frontsState, busy, status, statusError } = useResidential()
  const { data, error, mutate } = useSWR(ROUTING_RULES_KEY, api.get, {
    errorRetryCount: 3, errorRetryInterval: 1500, refreshInterval: 5000,
  })
  const original = useRef<RoutingSettings | undefined>(undefined)
  const [draft, setDraft] = useState<RoutingSettings | null>(null)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState('')
  const [saved, setSaved] = useState(false)
  const [checkingDns, setCheckingDns] = useState(false)
  const [dnsReport, setDnsReport] = useState<DnsCheckReport | null>(null)
  const [dnsError, setDnsError] = useState('')
  const settings = draft ?? data?.settings
  const disabled = saving || checkingDns || !!busy || !!error || !settings
  const dnsInputError = settings ? dnsSettingsError(settings.dns) : ''
  const change = (next: RoutingSettings) => { if (!draft) original.current = data?.settings; setDraft(next); setMessage(''); setSaved(false); setDnsReport(null); setDnsError('') }
  const save = async () => {
    if (!settings || dnsInputError) return
    setSaving(true)
    setMessage('')
    setSaved(false)
    setDnsReport(null)
    setDnsError('')
    try {
      const result = await api.save(settings, draft ? original.current : data?.settings)
      if (!result.ok) return
      await mutate(result.value.snapshot, { revalidate: false })
      setDraft(null)
      setMessage(result.value.error ?? '')
      setSaved(result.value.applied && !result.value.error)
    } catch (failure) { setMessage(routingError(failure)) }
    finally { setSaving(false) }
  }
  const relayMissing = settings?.relay && !fronts.some(option => option.name === settings.relay)
  const summary = error ? '读取失败' : !settings ? '加载中…' : `${settings.rules.length} 条分流规则`
  const dnsReady = !statusError && status?.state === 'Ready' && !!status.exit_verified && !!status.evidence?.session_id
  const currentReport = !draft && !error && !statusError && dnsReady && data?.applied
    && dnsReportCurrent(dnsReport, status?.generation, status?.evidence?.session_id, settings?.dns) ? dnsReport : null
  const checkDns = async () => {
    setCheckingDns(true)
    setDnsReport(null)
    setDnsError('')
    try { setDnsReport(await api.checkDns()) }
    catch (failure) { setDnsError(dnsCheckError(failure)) }
    finally { setCheckingDns(false) }
  }

  return (
    <Paper elevation={0} sx={{ boxShadow: 'var(--card-shadow)', borderRadius: 3, p: { xs: 2, sm: 2.5 } }}>
        <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1, mb: 2 }}>
          <Typography component="h2" sx={{ fontWeight: 600, fontSize: 16 }}>{rulesOnly ? '网站优先规则' : '网站分流与 DNS'}</Typography>
          <Typography variant="body2" color="text.secondary">{summary}</Typography>
          {draft && <Chip size="small" color="warning" variant="outlined" label="未保存" />}
        </Stack>
        {error && <Alert severity="warning" action={<Button color="inherit" size="small" onClick={() => { void mutate() }}>重试</Button>}>无法读取分流设置。</Alert>}
        {settings && <Stack spacing={1.5}>
          <Typography variant="body2" color="text.secondary">手动规则优先于订阅和内置网站分类。完整域名只匹配该主机，域名后缀同时匹配主域和子域。命中住宅代理的连接和域名解析使用当前已验证的住宅出口，出口不可用时阻断。</Typography>
          {!rulesOnly && <>
          <Typography variant="body2" color="text.secondary">订阅直连分类自动交给白名单分流，保留拒绝规则；订阅不能额外放行公网直连。</Typography>
          <Typography variant="body2" color="text.secondary">Claude 域名及进程默认使用住宅代理。普通海外网站使用订阅中转，国内网站默认直连。</Typography>
          <Typography variant="body2" color="text.secondary">普通中转自动选择时优先跟随订阅节点组，可在「代理」页切换节点；手动指定时使用所选中转。</Typography>
          <Typography variant="caption" color="text.secondary">进入代理的工具和浏览器请求按白名单分流；绕过系统代理的连接及 WebRTC 仍需单独核查。</Typography>
          <TextField select fullWidth size="small" label="普通中转" value={settings.relay ?? '__auto'} disabled={disabled || frontsState !== 'ready'}
            onChange={event => change({ ...settings, relay: event.target.value === '__auto' ? null : event.target.value })}
            helperText={!draft && data?.resolved_relay ? `当前：${data.resolved_relay}` : undefined}>
            <MenuItem value="__auto">自动选择</MenuItem>
            {relayMissing && <MenuItem value={settings.relay!}>{settings.relay}（当前订阅中未找到）</MenuItem>}
            {fronts.map(option => <MenuItem key={option.name} value={option.name}>{option.kind === 'group' ? '跟随中转组 · ' : ''}{option.name}</MenuItem>)}
          </TextField>
          {!draft && data && !data.applied && <Alert severity="info">当前分流设置尚未应用。点击「应用设置」后生效。</Alert>}
          {!draft && data?.applied && !data.relay_available && <Alert severity="warning">普通中转尚未就绪，请选择有效节点并重新应用；不可用时不会回落直连。</Alert>}
          <Box sx={{ p: 1.5, border: 1, borderColor: 'divider', borderRadius: 2 }}>
            <FormControlLabel sx={{ ml: 0 }} label="Google 登录走住宅代理（测试）" control={<Switch
              checked={!!settings.google_login_residential} disabled={disabled}
              onChange={(_, checked) => change({ ...settings, google_login_residential: checked })}
              slotProps={{ input: { 'aria-describedby': 'google-login-routing-help' } }}
            />} />
            <Typography id="google-login-routing-help" variant="body2" color="text.secondary">
              默认关闭，点击「保存并应用」后生效。开启后，accounts.google.com 与 oauth2.googleapis.com 默认走当前已验证的住宅出口，住宅不可用时阻断这两个域名。
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mt: .5 }}>
              同域名的后台登录请求也会使用住宅流量；搜索、视频和网盘文件沿用原规则。固定出口不能保证免验证，二步验证仍需正常完成。
            </Typography>
          </Box>
          </>}
          <WebsiteRouteEditor rules={settings.rules} disabled={disabled} onChange={rules => change({ ...settings, rules })} />
          {!rulesOnly && <Box sx={{ pb: 2, borderBottom: 1, borderColor: 'divider' }}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 1.5 }}>
              <Typography component="h3" variant="body2" sx={{ fontWeight: 700 }}>DNS 自动配置</Typography>
              <Chip size="small" variant="outlined" label={draft ? '待保存' : data?.applied ? '已配置' : '待应用'} />
            </Stack>
            <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ gap: 1 }}>
              <TextField select fullWidth size="small" label="海外 DNS" value={settings.dns.mode} disabled={disabled}
                onChange={event => change({ ...settings, dns: event.target.value === 'custom'
                  ? { mode: 'custom', nameservers: [''] } : { mode: event.target.value as 'subscription' | 'cloudflare_google' } })}>
                <MenuItem value="subscription">应用 DNS 设置</MenuItem>
                <MenuItem value="cloudflare_google">Cloudflare + Google</MenuItem>
                <MenuItem value="custom">自定义加密 DNS</MenuItem>
              </TextField>
              <Button variant="outlined" disabled={disabled || !!draft || !data?.applied || !dnsReady}
                onClick={() => { void checkDns() }} sx={{ flexShrink: 0 }}>{checkingDns ? '正在检查…' : '检查 DNS'}</Button>
            </Stack>
            {settings.dns.mode === 'custom' && <TextField fullWidth size="small" multiline minRows={2} maxRows={5} label="海外 DNS 地址"
              placeholder={'https://1.1.1.1/dns-query\ntls://dns.google'} value={settings.dns.nameservers.join('\n')} disabled={disabled}
              error={!!dnsInputError} helperText={dnsInputError || undefined} sx={{ mt: 1.5 }}
              onChange={event => change({ ...settings, dns: { mode: 'custom', nameservers: event.target.value.split('\n') } })} />}
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
              {draft ? '保存并应用后可检查。' : !dnsReady ? '连接住宅后可手动检查。' : '按网站线路解析，仅在点击时检查。'}
            </Typography>
            {dnsError && <Alert severity="warning" sx={{ mt: 1 }}>{dnsError}</Alert>}
            {currentReport && <Box sx={{ mt: 1.5 }}>
              {currentReport.results.map(result => <Stack key={result.host} direction="row" sx={{ justifyContent: 'space-between', gap: 1, py: .5 }}>
                <Typography variant="body2">{result.host}</Typography>
                <Typography variant="body2" color={result.error ? 'warning.main' : 'success.main'}>
                  {result.error ? '解析未完成' : '解析成功'} · 配置{routeLabels[result.configured_route]}
                </Typography>
              </Stack>)}
              <Typography variant="caption" color="text.secondary" component="p" sx={{ mt: .5 }}>当前内核解析结果可能来自缓存；不证明浏览器或全机无 DNS 泄漏。</Typography>
            </Box>}
            <Accordion disableGutters elevation={0} sx={{ mt: .5, '&:before': { display: 'none' } }}>
              <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 0 }}><Typography variant="body2" color="text.secondary">DNS 配置说明</Typography></AccordionSummary>
              <AccordionDetails sx={{ p: 0 }}>
                <Typography variant="body2" color="text.secondary">DNS 跟随网站线路。国内和直连域名独立直连解析，普通海外域名经订阅中转解析，选择住宅代理的域名、Claude 和住宅出口检测经住宅解析。内网和节点引导保留独立解析，缺少引导 DNS 时补充阿里／腾讯解析。</Typography>
              </AccordionDetails>
            </Accordion>
          </Box>}
          {message && <Alert severity="warning">{message}</Alert>}
          {saved && <Alert severity="success">分流与 DNS 设置已保存并应用。</Alert>}
          <Stack direction="row" spacing={1}>
            <Button variant="contained" disabled={disabled || !!dnsInputError || (!draft && data?.applied && data.relay_available)} onClick={() => { void save() }}>{saving ? '正在应用…' : draft ? '保存并应用' : '应用设置'}</Button>
            {draft && <Button disabled={saving} onClick={() => { setDraft(null); setMessage('') }}>放弃修改</Button>}
          </Stack>
          {status?.state === 'Ready' && <Typography variant="body2" color="text.secondary">应用规则会重新验证住宅连接。</Typography>}
        </Stack>}
        {!rulesOnly && <RoutingTraffic active={active} googleLoginEnabled={!!data?.settings.google_login_residential} />}
    </Paper>
  )
}
