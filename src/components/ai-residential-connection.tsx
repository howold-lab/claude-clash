import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Checkbox, Chip,
  FormControlLabel, MenuItem, Paper, Stack, TextField, Typography,
} from '@mui/material'
import { useState } from 'react'

import { useResidential } from '@/hooks/use-residential-context'
import { expectedExitIpError, probeDiagnosticText } from '@/services/ai-residential-form'

import { ResidentialProfiles } from './ai-residential-profiles'
import { ResidentialVerification } from './ai-residential-verification'
import { ResidentialAutoTakeoverAlert } from './residential-auto-takeover-alert'

export function ResidentialConnection({ showProtection }: { showProtection: () => void }) {
  const {
    status, statusError, mutate, fronts, frontsState, refreshFronts, front, setFront, nodeDirty, source, sessionOnly, dirty, setDirty,
    busy, issue, allowed, routingChoice, setRoutingChoice,
    exitPolicy, setExitPolicy, expectedIp, setExpectedIp, verification,
    takeOver, takeoverAvailable, needsService, requestProxyService,
    profiles, profileId, profileSaved, profileLoaded, profileSaveAvailable, canSaveProfile, action, discardDraft,
  } = useResidential()
  const [ipTouched, setIpTouched] = useState(false)
  const taken = allowed && !!status?.exit_verified && status.system_proxy === 'points_to_guard' && (!profiles || profileLoaded)
  const frontAvailable = fronts.some(entry => entry.name === front)
  const ipError = exitPolicy === 'fixed' ? expectedExitIpError(expectedIp) : ''
  const showIpError = !!ipError && (ipTouched || !!expectedIp.trim())
  const saved = profiles ? profileSaved : !!status?.saved?.saved
  const ready = !statusError && !needsService && frontsState === 'ready' && saved && frontAvailable && exitPolicy !== 'diagnostic'
    && !ipError && !nodeDirty && !source && (!profiles || !dirty) && (!sessionOnly || !!profiles)
  const prerequisite = statusError || !status ? '状态未确认，请刷新后重试。'
    : sessionOnly && !profiles ? '当前节点仅用于本次会话，请先保存住宅节点。'
    : !saved ? '先添加并保存下方的住宅节点。'
    : nodeDirty || source || (profiles && dirty) ? '住宅配置已修改，请先保存配置。'
    : frontsState !== 'ready' ? '正在确认中转列表。'
    : !frontAvailable ? '请选择中转节点。'
    : exitPolicy === 'diagnostic' ? '仅检测模式保持阻断，请选择出口验证方式以连接。'
    : ipError || (!takeoverAvailable ? '当前版本暂不支持接管，请更新应用。' : '')

  return (
    <Paper variant="outlined" sx={{ p: 2.5, borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)', overflowWrap: 'anywhere' }}>
      <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ justifyContent: 'space-between', gap: 0.5, mb: 1.5 }}>
        <Typography component="h2" sx={{ fontWeight: 600, fontSize: 15 }}>连接设置</Typography>
        {(dirty || source) && <Chip size="small" color="warning" variant="outlined" label="有未应用修改" />}
      </Stack>
      <ResidentialProfiles />
      {issue && <Alert severity="warning" sx={{ mb: 1.5 }} action={
        statusError
          ? <Button color="inherit" size="small" onClick={() => { void mutate() }}>重试</Button>
          : <Button color="inherit" size="small" onClick={showProtection}>查看保护</Button>
      }>{issue}</Alert>}
      <ResidentialAutoTakeoverAlert />
      {needsService && <Alert severity="warning" sx={{ mb: 1.5 }} action={<Button color="inherit" size="small" disabled={!!busy} onClick={requestProxyService}>安装或启动服务</Button>}>
        接管系统代理需要后台服务。完成安装或启动后，再验证并连接住宅。
      </Alert>}
      {frontsState === 'error' && <Alert severity="warning" sx={{ mb: 1.5 }} action={<Button color="inherit" size="small" onClick={() => { void refreshFronts().catch(() => {}) }}>重试</Button>}>
        中转列表未就绪或读取失败，请重试；未确认前不能接管。
      </Alert>}
      {frontsState === 'ready' && fronts.length === 0 && <Alert severity="info" sx={{ mb: 1.5 }}>当前配置没有可用中转，请导入中转配置。</Alert>}
      <Stack spacing={1.5}>
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: 'repeat(2,minmax(0,1fr))' }, gap: 1.5 }}>
        <TextField select fullWidth size="small" label="中转节点" value={front || '__none'} disabled={!!busy || frontsState !== 'ready'}
          onChange={event => setFront(event.target.value)}>
          <MenuItem value="__none" disabled>请选择中转节点</MenuItem>
          {front && !frontAvailable && <MenuItem value={front}>{front}（{frontsState === 'loading' ? '中转列表加载中' : frontsState === 'error' ? '中转列表未读取' : '当前配置中未找到'}）</MenuItem>}
          {fronts.map(({ name, kind }) => <MenuItem key={name} value={name}>{kind === 'group' ? '跟随中转组' : '固定中转'} · {name}</MenuItem>)}
        </TextField>
        <TextField select fullWidth size="small" label="国内规则" value={routingChoice} disabled={!!busy}
          onChange={event => { setRoutingChoice(event.target.value); setDirty(true) }}>
          <MenuItem value="saved">保留当前规则</MenuItem>
          <MenuItem value="all">使用内置国内规则</MenuItem>
        </TextField>
        <TextField select fullWidth size="small" label="出口验证方式" value={exitPolicy} disabled={!!busy}
          onChange={event => setExitPolicy(event.target.value as typeof exitPolicy)}>
          <MenuItem value="fixed">匹配预期住宅 IP</MenuItem>
          <MenuItem value="ippure">动态住宅 · IPPure</MenuItem>
          <MenuItem value="diagnostic">仅检测，保持阻断</MenuItem>
        </TextField>
        {exitPolicy === 'fixed' && <TextField fullWidth size="small" label="预期住宅 IP" placeholder="填写独立确认的住宅出口 IP" value={expectedIp} disabled={!!busy}
          error={showIpError} helperText={showIpError ? ipError : undefined}
          autoComplete="off" onBlur={() => setIpTouched(true)} onChange={event => setExpectedIp(event.target.value)} />}
        </Box>
        {!!prerequisite && !issue && !(prerequisite === ipError && showIpError) && <Typography variant="body2" color="text.secondary">{prerequisite}</Typography>}
        <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ gap: 1, alignItems: { sm: 'center' } }}>
          <Button variant={taken && !dirty ? 'outlined' : 'contained'} disabled={!!busy || !takeoverAvailable || !ready} onClick={() => { void takeOver() }}>
            {profiles && profiles.active && profiles.active.id !== profileId ? `切换并连接住宅 ${profileId + 1}`
              : taken && !dirty ? '重新验证并连接' : '验证并连接'}
          </Button>
          {profileSaveAvailable && dirty && <Button variant="outlined" disabled={!!busy || !canSaveProfile} onClick={() => action('stage')}>保存配置</Button>}
          {dirty && <Button disabled={!!busy} onClick={discardDraft}>放弃修改</Button>}
        </Stack>
      </Stack>
      <Accordion disableGutters elevation={0} sx={{ mt: 1.5, '&:before': { display: 'none' } }}>
        <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 0 }}><Typography variant="body2">检测详情与说明</Typography></AccordionSummary>
        <AccordionDetails sx={{ px: 0 }}>
          <Typography variant="body2" color="text.secondary">
            连接时经住宅链访问 gstatic、ipify；动态住宅方式另访问 IPPure。连接期间不自动复验，可手动重新验证。验证失败或链路异常时阻断。
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            预期 IP 需独立确认为住宅出口；匹配方式只校验 IP 一致性。IPPure 方式使用第三方住宅分类。IP 回显不证明 Claude 实际看到的 IP，服务可用性需单独检测。
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            路由范围决定进入内核后的流量去向；系统代理或 TUN 决定哪些应用进入内核。不遵循系统代理的应用需另行配置接入，退出后的防直连请在「阻断与保护」中开启断网保护。
          </Typography>
          {!statusError && status && <Box sx={{ mt: 2 }}>
            <Typography variant="body2" sx={{ fontWeight: 600, mb: 1 }}>链路检测详情</Typography>
            {status.probe_diagnostic && <Alert severity={status.probe_diagnostic.code === 'healthy' ? 'info' : 'warning'}>
              {probeDiagnosticText(status.probe_diagnostic.code)} · HTTP {status.probe_diagnostic.api_status ?? '未收到'} · {status.probe_diagnostic.elapsed_ms}ms
            </Alert>}
            {profiles && !profileLoaded
              ? <Typography variant="caption" color="text.secondary">所选住宅尚未加载验证。</Typography>
              : <ResidentialVerification value={verification} generation={status.generation} sessionId={status.evidence?.session_id} enabled={allowed && !!status.exit_verified} />}
          </Box>}
          <ResidentialSingleProbe />
        </AccordionDetails>
      </Accordion>
    </Paper>
  )
}

function ResidentialSingleProbe() {
  const { status, statusError, busy, configDirty, source, exitPolicy, probeConsent, setProbeConsent, verify, profiles, profileLoaded } = useResidential()
  return (
    <Accordion disableGutters elevation={0} sx={{ mt: 1, '&:before': { display: 'none' } }}>
      <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 0 }}>单项出口检测</AccordionSummary>
      <AccordionDetails sx={{ px: 0 }}>
        <FormControlLabel control={<Checkbox checked={probeConsent} disabled={!!busy} onChange={(_, checked) => setProbeConsent(checked)} />}
          label={`允许本次无登录 HTTPS 检测：${exitPolicy === 'diagnostic' ? 'ipify 和 Claude' : `ipify${exitPolicy === 'ippure' ? ' 和 IPPure' : ''}`}；检测后保持阻断。`} />
        <Button disabled={!!busy || !!statusError || configDirty || !!source || (!!profiles && !profileLoaded) || !probeConsent || !status?.configured || status.state !== 'Blocked'} onClick={() => { void verify() }}>检测出口与域名路径</Button>
        <Typography variant="caption" color="text.secondary" component="p">IP 回显只代表本次查询，不证明目标服务看到的 IP 或登录状态。</Typography>
      </AccordionDetails>
    </Accordion>
  )
}
