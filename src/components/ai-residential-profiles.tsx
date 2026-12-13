import { Box, ButtonBase, Chip, Stack, Typography } from '@mui/material'

import { useResidential } from '@/hooks/use-residential-context'

export function ResidentialProfiles() {
  const { profiles, profileId, selectProfile, busy, dirty, status, statusError, sessionOnly } = useResidential()
  if (!profiles) return null
  const active = !statusError && status?.configured && !status.restored && !sessionOnly ? profiles.active : null
  const pending = active && profiles.items.find(item => item.id === active.id)?.version !== active.version

  return (
    <Box sx={{ mb: 2 }}>
      <Box role="group" aria-label="选择住宅配置" sx={{ display: 'grid', gridTemplateColumns: 'repeat(2,minmax(0,1fr))', gap: 1 }}>
        {profiles.items.map(profile => {
          const selected = profileId === profile.id
          const current = active?.id === profile.id
          return (
            <ButtonBase key={profile.id} aria-pressed={selected}
              aria-label={`住宅 ${profile.id + 1}${profile.expected_ip ? `，${profile.expected_ip}` : ''}`}
              disabled={!!busy || !!statusError || (!selected && dirty)} onClick={() => selectProfile(profile.id)}
              sx={{ display: 'block', p: 1.5, textAlign: 'left', borderRadius: '16px', minWidth: 0,
                bgcolor: selected ? 'primary.opacity' : 'action.hover',
                boxShadow: selected ? 'inset 0 0 0 1px var(--primary-main)' : 'none',
                '&.Mui-disabled': { opacity: 0.65 }, '&.Mui-focusVisible': { outline: '2px solid var(--primary-main)', outlineOffset: 2 } }}>
              <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', gap: .5, mb: .5, flexWrap: 'wrap' }}>
                <Typography sx={{ fontWeight: 600, fontSize: 14 }}>住宅 {profile.id + 1}</Typography>
                {current && <Chip size="small" variant="outlined" color={status?.state === 'Ready' && status.exit_verified ? 'success' : 'default'}
                  label={status?.state === 'Ready' && status.exit_verified ? pending ? '原配置使用中' : '使用中' : pending ? '原配置已加载' : '已加载'} />}
              </Stack>
              <Typography variant="body2" color="text.secondary" sx={{ overflowWrap: 'anywhere' }}>
                {!profile.saved ? '待配置' : profile.expected_ip ?? (profile.policy === 'ippure' ? '动态住宅' : '已保存')}
              </Typography>
            </ButtonBase>
          )
        })}
      </Box>
      <Typography variant="caption" color="text.secondary" component="p" sx={{ mt: 1 }}>
        {dirty ? '请先保存或放弃当前修改，再选择另一套住宅。'
          : statusError ? '当前连接状态未确认。'
          : active && (active.id !== profileId || pending) ? `当前仍加载住宅 ${active.id + 1} 的原配置；点击连接后才更换出口。`
          : '两套配置独立保存，选择和保存不会切换当前出口。'}
      </Typography>
    </Box>
  )
}
