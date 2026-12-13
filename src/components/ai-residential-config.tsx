import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Checkbox,
  Chip, FormControlLabel, MenuItem, Paper, Stack, TextField, Typography,
} from '@mui/material'
import { useState } from 'react'

import { useResidential } from '@/hooks/use-residential-context'
import type { ResidentialFields } from '@/services/ai-residential-form'

export function ResidentialConfig() {
  const {
    status, statusError, busy, error, result, node, nodeDirty, source, setSource, importMode, setImportMode, imported, selected,
    front, fronts, frontsState, dirty, save, setSave, clearConfirmed, setClearConfirmed,
    change, importInput, selectImported, discardDraft, action,
    profiles, profileId, profileSaved, profileLoaded, profileSaveAvailable, canSaveProfile,
  } = useResidential()
  const currentStatus = statusError ? undefined : status
  const [expanded, setExpanded] = useState<boolean | null>(null)

  return (
    <Paper variant="outlined" sx={{ borderRadius: '24px', border: 0, boxShadow: 'var(--card-shadow)', overflow: 'hidden', overflowWrap: 'anywhere' }}>
      <Accordion disableGutters elevation={0} expanded={expanded ?? (!!currentStatus && !(profiles ? profileSaved : currentStatus.saved?.saved))} onChange={(_, value) => setExpanded(value)} sx={{ '&:before': { display: 'none' } }}>
        <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 2.5, minHeight: 64 }}>
          <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', gap: 1, width: '100%', pr: 1 }}>
            <Typography component="h2" sx={{ fontWeight: 600, fontSize: 15 }}>{profiles ? `住宅 ${profileId + 1} 节点` : '住宅节点'}</Typography>
            <Chip size="small" variant="outlined" color={nodeDirty ? 'warning' : 'default'} label={nodeDirty ? '待保存' : !currentStatus ? '未确认' : profiles ? profileLoaded && currentStatus.configured ? '已加载' : profileSaved ? '已保存' : '待配置' : currentStatus.configured ? '已加载' : currentStatus.saved?.saved ? '已保存' : '待配置'} />
          </Stack>
        </AccordionSummary>
        <AccordionDetails sx={{ px: 2, pb: 2 }}>
          <Box component="fieldset" disabled={!!busy} sx={{ border: 0, p: 0, m: 0, minWidth: 0 }}>
            <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ gap: 1, mb: 1.5 }}>
              <TextField size="small" select label="导入格式" value={importMode}
                onChange={(event) => { setImportMode(event.target.value); setSource('') }} sx={{ minWidth: 120 }}>
                <MenuItem value="line">入口串</MenuItem><MenuItem value="yaml">YAML</MenuItem>
              </TextField>
              <TextField size="small" fullWidth label={importMode === 'line' ? 'IP:端口:账号:密码' : '粘贴 YAML（内容掩码）'}
                type={importMode === 'line' ? 'password' : undefined} multiline={importMode === 'yaml'}
                minRows={importMode === 'yaml' ? 2 : undefined} maxRows={3} value={source}
                onChange={(event) => setSource(event.target.value)} autoComplete="off"
                sx={{ '& textarea': { WebkitTextSecurity: 'disc' } }} />
              <Button variant="outlined" disabled={!source || !!busy} onClick={() => { void importInput() }} sx={{ flexShrink: 0, minHeight: 40 }}>{profileSaveAvailable ? '导入并保存' : '导入'}</Button>
            </Stack>
            {imported.length > 1 && <TextField size="small" select fullWidth label="选择节点并保存" value={selected} sx={{ mb: 1.5 }}
              onChange={(event) => { void selectImported(event.target.value) }}>
              {imported.map((entry, index) => <MenuItem key={entry.id} value={entry.id}>节点 {index + 1} · {entry.node.type.toUpperCase()}</MenuItem>)}
            </TextField>}
            <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: 'repeat(2,minmax(0,1fr))' }, gap: 1.5 }}>
              <TextField size="small" label="住宅入口 IP / 域名" value={node.server} onChange={event => change({ ...node, server: event.target.value })} />
              <Stack direction="row" sx={{ gap: 1 }}>
                <TextField size="small" select label="协议" value={node.type} sx={{ minWidth: 110 }}
                  onChange={event => change({ ...node, type: event.target.value as ResidentialFields['type'] })}>
                  <MenuItem value="socks5">SOCKS5</MenuItem><MenuItem value="http">HTTP</MenuItem>
                </TextField>
                <TextField size="small" fullWidth label="端口" type="number" value={node.port} onChange={event => change({ ...node, port: Number(event.target.value) })} />
              </Stack>
              <TextField size="small" label="账号（可选）" type="password" autoComplete="off" value={node.username} onChange={event => change({ ...node, username: event.target.value })} />
              <TextField size="small" label={dirty ? '密码（可选）' : '密码已从表单清空'} type="password" autoComplete="new-password" value={node.password} onChange={event => change({ ...node, password: event.target.value })} />
            </Box>
            <Accordion disableGutters elevation={0} sx={{ mt: 1, '&:before': { display: 'none' } }}>
              <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 0 }}><Typography variant="body2" color="text.secondary">高级设置 · TLS / SNI</Typography></AccordionSummary>
              <AccordionDetails sx={{ p: 0 }}>
                <Stack direction="row" sx={{ alignItems: 'center', gap: 1 }}>
                  <FormControlLabel label="TLS" control={<Checkbox checked={node.tls} onChange={event => change({ ...node, tls: event.target.checked })} />} />
                  <TextField size="small" fullWidth label="TLS SNI（可选）" value={node.sni} onChange={event => change({ ...node, sni: event.target.value })} />
                </Stack>
              </AccordionDetails>
            </Accordion>
          </Box>
          {!profileSaveAvailable && <FormControlLabel label="保存到本机，允许重启恢复" control={<Checkbox checked={save} disabled={!!busy} onChange={event => setSave(event.target.checked)} />} />}
          <Typography variant="body2" color="text.secondary">
            {profileSaveAvailable ? '账号密码仅保存在此设备，保存后不回填；替换节点时请重新填写。' : save ? '账号密码以明文保存在此设备。' : '仅本次会话，退出后需重新配置。'}
          </Typography>
          {node.type === 'socks5' && !node.tls && <Typography variant="body2" color="warning.main" sx={{ mt: .5 }}>SOCKS5 未启用 TLS，认证信息可能明文传输。</Typography>}
          {!fronts.some(entry => entry.name === front) && <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>节点可以先保存，连接前请在连接设置中选择中转节点。</Typography>}
          {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
          {result && !error && <Alert severity="info" sx={{ mt: 1 }}>{result}</Alert>}
          <Button variant="outlined" disabled={!!busy || !currentStatus || (profileSaveAvailable ? !canSaveProfile : frontsState !== 'ready' || !nodeDirty || !fronts.some(entry => entry.name === front))} onClick={() => action('stage')} sx={{ mt: 1 }}>
            {profileSaveAvailable ? `保存住宅 ${profileId + 1}` : save ? '保存并测试配置' : '仅本次加载并测试'}
          </Button>
          {(nodeDirty || source) && <Button disabled={!!busy} onClick={discardDraft} sx={{ mt: 1, ml: 1 }}>放弃修改</Button>}
          {currentStatus?.saved?.saved && <Accordion disableGutters elevation={0} sx={{ '&:before': { display: 'none' } }}>
            <AccordionSummary expandIcon={<ExpandMoreRounded />} sx={{ px: 0 }}>{profiles ? '删除全部住宅配置' : '删除保存配置'}</AccordionSummary>
            <AccordionDetails sx={{ px: 0 }}>
              <FormControlLabel label={profiles ? '确认删除两套住宅配置并保持阻断' : '确认删除保存内容并保持阻断'} control={<Checkbox checked={clearConfirmed} onChange={event => setClearConfirmed(event.target.checked)} />} />
              <Button color="error" disabled={!!busy || !!statusError || !clearConfirmed} onClick={() => action('clear')}>删除并阻断</Button>
              <Typography variant="caption" component="p">系统备份可能保留历史副本。</Typography>
            </AccordionDetails>
          </Accordion>}
        </AccordionDetails>
      </Accordion>
      {currentStatus?.saved?.error && <Alert severity="error" sx={{ mx: 2, mb: 2 }}>保存状态未确认，请展开住宅节点后检查。</Alert>}
    </Paper>
  )
}
