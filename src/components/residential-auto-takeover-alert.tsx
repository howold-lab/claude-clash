import { Alert, Button, Typography } from '@mui/material'

import { useResidential } from '@/hooks/use-residential-context'

export function ResidentialAutoTakeoverAlert() {
  const { autoTakeover, dirty, statusError, canRetryAutoTakeover, retryAutoTakeover } = useResidential()
  if (!autoTakeover || dirty || statusError || (autoTakeover.phase === 'idle' && autoTakeover.authorized === undefined)) return null

  const stopped = autoTakeover.phase === 'stopped'
  const revoked = autoTakeover.phase === 'revoked'
  const unauthorized = autoTakeover.authorized === false
  const waiting = autoTakeover.waiting_for && ({ configuration: '等待配置操作完成。', core: '等待内核操作完成。', wake: '等待系统唤醒和网络恢复。' })[autoTakeover.waiting_for]
  return <Alert severity={stopped || revoked || unauthorized ? 'warning' : 'info'} sx={{ mb: 1.5 }} action={stopped
    ? <Button color="inherit" size="small" disabled={!canRetryAutoTakeover} onClick={retryAutoTakeover}>重新尝试</Button>
    : undefined}>
    {revoked ? null : unauthorized ? '自动恢复未授权，完成「验证并连接」后启用。' : autoTakeover.phase === 'idle' ? '自动恢复已授权，连接中断后将验证出口并尝试恢复。' : autoTakeover.phase === 'waiting' ? '正在确认连接，验证通过后自动恢复。' : autoTakeover.phase === 'running' ? '正在自动接管。' : `自动接管未完成（${autoTakeover.failures}/3），${stopped ? '已停止重试' : '将自动重试'}。`}
    {autoTakeover.detail}
    {waiting && <Typography variant="body2">{waiting}</Typography>}
    {!!autoTakeover.next_retry_at_ms && <Typography variant="body2">下次重试：{new Date(autoTakeover.next_retry_at_ms).toLocaleTimeString()}。</Typography>}
    {!!autoTakeover.last_success_at_ms && <Typography variant="caption" component="div">最近自动恢复成功：{new Date(autoTakeover.last_success_at_ms).toLocaleString()}。</Typography>}
  </Alert>
}
