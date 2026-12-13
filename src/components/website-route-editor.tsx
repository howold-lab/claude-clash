import DeleteOutlineRounded from '@mui/icons-material/DeleteOutlineRounded'
import { Alert, Box, Button, IconButton, MenuItem, Select, Stack, TextField, Typography } from '@mui/material'
import { useState } from 'react'

import { parseRouteInput, sameRoute, upsertRoute } from '@/services/routing-address'
import type { DomainRoute, MatchKind, RouteTarget } from '@/services/routing-rules'

export const routeLabels: Record<RouteTarget, string> = { relay: '普通中转', direct: '直连', residential: '住宅代理' }
const targets = Object.entries(routeLabels).map(([key, label]) => <MenuItem key={key} value={key}>{label}</MenuItem>)
const kinds: Record<MatchKind, string> = { suffix: '域名后缀', exact: '完整域名', ip: '目标 IP' }

export function WebsiteRouteEditor({ rules, disabled, onChange }: {
  rules: DomainRoute[]
  disabled: boolean
  onChange: (rules: DomainRoute[]) => void
}) {
  const [input, setInput] = useState('')
  const [kind, setKind] = useState<'suffix' | 'exact'>('suffix')
  const [target, setTarget] = useState<RouteTarget>('relay')
  const [error, setError] = useState('')
  const parsed = parseRouteInput(input, kind)
  const existing = parsed && rules.some(rule => sameRoute(rule, parsed))
  const selected = parsed?.local ? 'direct' : target
  const add = () => {
    if (!parsed) { setError('请输入域名、IP 或 IP:端口，例如 example.com 或 127.0.0.1:61383。'); return }
    onChange(upsertRoute(rules, { domain: parsed.domain, match_kind: parsed.match_kind, target: selected, priority: true }))
    setInput('')
    setError('')
  }

  return <Stack spacing={1.5}>
    <Box>
      {rules.map(rule => {
        const match = rule.match_kind ?? 'suffix'
        const local = parseRouteInput(rule.domain)?.local
        const label = `${rule.domain}（${kinds[match]}）`
        return <Box key={`${match}:${rule.domain}`} sx={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) auto 36px', alignItems: 'center', gap: 1, py: .75, borderBottom: 1, borderColor: 'divider' }}>
          <Box><Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>{rule.domain}</Typography>
            <Typography variant="caption" color="text.secondary">{kinds[match]}{rule.priority && ' · 手动优先'}</Typography></Box>
          <Select size="small" value={rule.target} disabled={disabled || local} inputProps={{ 'aria-label': `${label} 的线路` }}
            onChange={event => onChange(upsertRoute(rules, { ...rule, target: event.target.value as RouteTarget, priority: true }))}>
            {targets}
          </Select>
          <IconButton size="small" disabled={disabled} aria-label={`移除 ${label}`} onClick={() => onChange(rules.filter(item => !sameRoute(item, rule)))}>
            <DeleteOutlineRounded/>
          </IconButton>
        </Box>
      })}
    </Box>
    <Box component="form" onSubmit={event => { event.preventDefault(); add() }} sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr 1fr', sm: 'minmax(140px,1fr) 130px 112px auto' }, gap: 1 }}>
      <TextField size="small" label="域名或 IP" placeholder="example.com 或 127.0.0.1:61383" value={input} disabled={disabled}
        onChange={event => { setInput(event.target.value); setError('') }} slotProps={{ htmlInput: { autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false } }}
        sx={{ gridColumn: { xs: '1 / -1', sm: 'auto' } }} />
      <TextField select size="small" label="匹配方式" value={parsed?.match_kind ?? kind} disabled={disabled || parsed?.match_kind === 'ip'}
        onChange={event => setKind(event.target.value as 'exact' | 'suffix')}>
        <MenuItem value="suffix">域名后缀</MenuItem><MenuItem value="exact">完整域名</MenuItem>
        {parsed?.match_kind === 'ip' && <MenuItem value="ip">目标 IP</MenuItem>}
      </TextField>
      <TextField select size="small" label="添加线路" value={selected} disabled={disabled || parsed?.local}
        onChange={event => setTarget(event.target.value as RouteTarget)}>{targets}</TextField>
      <Button variant="outlined" type="submit" disabled={disabled || !input.trim() || (!existing && rules.length >= 512)}>{existing ? '覆盖规则' : '添加规则'}</Button>
    </Box>
    {parsed?.local && <Typography variant="caption" color="text.secondary">本机和局域网地址使用直连。填写端口时只匹配该端口。</Typography>}
    {error && <Alert severity="warning">{error}</Alert>}
  </Stack>
}
