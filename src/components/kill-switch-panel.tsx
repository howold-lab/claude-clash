import DeleteOutlineRounded from '@mui/icons-material/DeleteOutlineRounded'
import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import GppMaybeOutlined from '@mui/icons-material/GppMaybeOutlined'
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  Stack,
  Switch,
  TextField,
  Typography,
} from '@mui/material'
import { useRef, useState } from 'react'
import useSWR from 'swr'

import {
  killSwitchDisable,
  killSwitchEnable,
  killSwitchGet,
  killSwitchSave,
  type KillSwitchOutcome,
  type KillSwitchSnapshot,
  type KillSwitchSettings,
} from '@/services/kill-switch'

import { killSwitchOutcomeMessage } from './kill-switch-outcome'

type Busy = 'enable' | 'disable' | 'save' | null

export function KillSwitchPanel() {
  const [busy, setBusy] = useState<Busy>(null)
  const { data, error: readError, mutate } = useSWR('kill-switch', killSwitchGet)
  const [draft, setDraft] = useState<KillSwitchSettings | null>(null)
  const operationRef = useRef(0)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [outcome, setOutcome] = useState<KillSwitchOutcome | null>(null)
  const [newAddr, setNewAddr] = useState('')
  const [newNote, setNewNote] = useState('')
  const settings = draft ?? (readError ? undefined : data?.settings)
  const dirty = draft !== null
  const outcomeMessage = outcome && killSwitchOutcomeMessage(outcome)
  const firewall = readError ? undefined : data?.firewall
  const rulesLoaded = firewall?.enabled && firewall.anchor_attached && firewall.block_rule_loaded
  const firewallLabel = !data || readError ? '状态未确认' : firewall
    ? rulesLoaded ? '规则已加载' : '规则未生效'
    : data.active ? '有开启记录 · 未核验' : '无开启记录'

  const run = async (kind: Exclude<Busy, null>, task: () => Promise<unknown>) => {
    const current = ++operationRef.current
    setBusy(kind)
    setError('')
    setNotice('')
    setOutcome(null)
    try {
      const result = await task()
      if (operationRef.current !== current) return
      if (kind === 'enable') setOutcome(result as KillSwitchOutcome)
      if (kind === 'save') {
        setDraft(null)
        setNotice((result as KillSwitchSnapshot).saved_pending ? '' : '名单已保存。')
      }
    } catch (e) {
      if (operationRef.current !== current) return
      setError(typeof e === 'string' ? e : e instanceof Error ? e.message : '操作失败')
    } finally {
      if (operationRef.current === current) {
        setBusy(null)
        await mutate().catch(() => {})
      }
    }
  }
  const edit = (next: KillSwitchSettings) => setDraft(next)
  const toggleGroup = (key: keyof KillSwitchSettings) => settings && edit({ ...settings, [key]: { ...settings[key], enabled: !settings[key].enabled } })
  const toggleItem = (key: 'lan' | 'extra', addr: string) =>
    settings && edit({ ...settings, [key]: { ...settings[key], items: settings[key].items.map(i => (i.addr === addr ? { ...i, enabled: !i.enabled } : i)) } })
  const removeItem = (addr: string) =>
    settings && edit({ ...settings, extra: { ...settings.extra, items: settings.extra.items.filter(i => i.addr !== addr) } })
  const addItem = () => {
    if (!settings || !newAddr.trim()) return
    edit({ ...settings, extra: { ...settings.extra, items: [...settings.extra.items, { addr: newAddr.trim(), enabled: true, note: newNote.trim() }] } })
    setNewAddr('')
    setNewNote('')
  }

  const group = (key: 'lan' | 'extra', title: string, removable: boolean) =>
    settings && (
      <Box>
        <Stack direction="row" sx={{ alignItems: 'center' }}>
          <Switch size="small" checked={settings[key].enabled} disabled={!!busy} onChange={() => toggleGroup(key)} />
          <Typography variant="subtitle2">{title}</Typography>
        </Stack>
        {settings[key].items.map(item => (
          <Stack key={item.addr} direction="row" sx={{ alignItems: 'center', pl: 4 }}>
            <Switch size="small" checked={item.enabled} disabled={!!busy || !settings[key].enabled} onChange={() => toggleItem(key, item.addr)} />
            <Typography variant="body2" sx={{ fontFamily: 'monospace', minWidth: 170 }}>{item.addr}</Typography>
            <Typography variant="caption" color="text.secondary" sx={{ flex: 1 }}>{item.note}</Typography>
            {removable && <IconButton size="small" disabled={!!busy} aria-label="删除" onClick={() => removeItem(item.addr)}><DeleteOutlineRounded fontSize="small" /></IconButton>}
          </Stack>
        ))}
      </Box>
    )

  return (
    <Accordion variant="outlined" disableGutters sx={{ borderRadius: 2 }}>
      <AccordionSummary expandIcon={<ExpandMoreRounded />}>
        <Stack spacing={0.5} sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
            <GppMaybeOutlined fontSize="small" aria-hidden="true" />
            <Typography sx={{ fontWeight: 700 }}>断网保护</Typography>
            <Chip size="small" color={rulesLoaded ? 'success' : readError || data?.active ? 'warning' : 'default'} variant="outlined" label={firewallLabel} />
          </Stack>
          <Typography variant="caption" color="text.secondary">系统防火墙 · {firewall ? '实时规则已读取，拦截效果需自检' : '规则状态需验证'}</Typography>
        </Stack>
      </AccordionSummary>
      <AccordionDetails>
        <Stack spacing={1.5}>
          <Typography variant="body2" color="text.secondary">
            规则用于限制普通应用绕过代理直连。通过后台服务读取防火墙启用状态、规则入口和阻断规则；旧版服务或读取失败时只显示开启记录。规则加载状态不代表出口验证通过。开启或关闭保护需管理员授权，保存名单不需要。
          </Typography>
          {readError && <Alert severity="warning" action={<Button color="inherit" size="small" onClick={() => { void mutate().catch(() => {}) }}>重试</Button>}>读取保护状态或名单失败，原文件未覆盖；可尝试关闭保护。</Alert>}
          {!readError && data?.active && data.enabled_at_ms && <Typography variant="caption">开启记录：{new Date(data.enabled_at_ms).toLocaleString()} · 原名单 {data.allowed_count} 条{firewall ? '' : '；实际规则未核验'}</Typography>}
          {firewall && <Typography variant="caption">实时读取：{new Date(firewall.checked_at_ms).toLocaleString()} · 防火墙{firewall.enabled ? '已开启' : '未开启'} · 规则入口{firewall.anchor_attached ? '已挂载' : '未挂载'} · 阻断规则{firewall.block_rule_loaded ? '已加载' : '未加载'}</Typography>}
          {!firewall && !readError && <Typography variant="caption">后台服务未返回实时状态，可在更新服务后重新读取。</Typography>}
          <Stack direction="row" spacing={1}>
            <Button size="small" disabled={!!busy} onClick={() => { void mutate().catch(() => {}) }}>重新读取状态</Button>
            {data?.active || readError ? (
              <Button variant="outlined" color="error" disabled={!!busy} onClick={() => void run('disable', killSwitchDisable)}>
                {busy === 'disable' ? '关闭中…' : readError ? '尝试关闭断网保护' : '关闭断网保护'}
              </Button>
            ) : (
              <Button variant="contained" disabled={!data || !!busy || dirty || data.saved_pending} onClick={() => void run('enable', killSwitchEnable)}>
                {busy === 'enable' ? '开启并自检中…' : '开启断网保护'}
              </Button>
            )}
            {dirty && <Button variant="contained" disabled={!!busy || !!readError || !data} onClick={() => { if (draft) void run('save', () => killSwitchSave(draft)) }}>{busy === 'save' ? '保存中…' : data?.active ? '保存待应用名单' : '保存名单'}</Button>}
            {data?.saved_pending && !data.active && !dirty && <Button variant="outlined" disabled={!!busy || !!readError} onClick={() => void run('save', () => killSwitchSave(data.settings))}>完成保存待应用名单</Button>}
            {dirty && <Button disabled={!!busy} onClick={() => setDraft(null)}>放弃修改</Button>}
          </Stack>
          {busy === 'enable' && <Alert severity="info">正在自检。未通过时会尝试在约 60 秒内自动撤销规则。</Alert>}
          {outcome && outcomeMessage && (
            <Alert severity={outcomeMessage.severity}>
              {outcomeMessage.text}
              {outcome.checks.map(c => <div key={c.name}>{c.passed ? '✓' : '✗'} {c.name}</div>)}
            </Alert>
          )}
          {data?.saved_pending && !readError && <Alert severity="info">{data.active ? '已保存的名单尚未应用；当前规则未改变，关闭并重新开启保护后生效。' : '待应用名单尚未完成保存，请先完成保存。'}</Alert>}
          {notice && !error && <Alert severity="info">{notice}</Alert>}
          {error && <Alert severity="error">{error}</Alert>}
          {settings && (
            <>
              {group('lan', '局域网 / 本机 / 组播', false)}
              <Stack direction="row" sx={{ alignItems: 'center' }}>
                <Switch size="small" checked={settings.domestic.enabled} disabled={!!busy} onChange={() => toggleGroup('domestic')} />
                <Typography variant="subtitle2">国内 IP 段(内置列表,整组开关)</Typography>
              </Stack>
              {group('extra', '额外放行', true)}
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ pl: { xs: 0, sm: 4 } }}>
                <TextField size="small" label="地址或网段" placeholder="例如 1.2.3.4 或 17.0.0.0/8" value={newAddr} disabled={!!busy} onChange={e => setNewAddr(e.target.value)} />
                <TextField size="small" label="备注" value={newNote} disabled={!!busy} onChange={e => setNewNote(e.target.value)} />
                <Button disabled={!!busy || !newAddr.trim()} onClick={addItem}>添加</Button>
              </Stack>
              <Typography variant="caption" color="text.secondary">这里显示已保存的下次启用名单；当前防火墙规则未实时核验。只接受 IP 或网段。</Typography>
            </>
          )}
        </Stack>
      </AccordionDetails>
    </Accordion>
  )
}
