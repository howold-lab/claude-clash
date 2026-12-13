import BlockRounded from '@mui/icons-material/BlockRounded'
import { Box, Button, Stack, Tab, Tabs } from '@mui/material'
import { useRef, useState } from 'react'

import { ResidentialConfig } from '@/components/ai-residential-config'
import { ResidentialConnection } from '@/components/ai-residential-connection'
import { ResidentialProvider } from '@/components/ai-residential-context'
import { ResidentialProtection } from '@/components/ai-residential-protection'
import { ResidentialRouting } from '@/components/ai-residential-routing'
import { ResidentialSummary } from '@/components/ai-residential-summary'
import { BasePage } from '@/components/base/base-page'
import type { ResidentialApi } from '@/hooks/use-ai-residential'
import { useResidential } from '@/hooks/use-residential-context'
import type { RoutingApi } from '@/services/routing-rules'

export type { ResidentialApi } from '@/hooks/use-ai-residential'

export default function AiResidentialPage() {
  return <AiResidentialView />
}

export function AiResidentialView({ api, routingApi }: { api?: ResidentialApi; routingApi?: RoutingApi }) {
  return <ResidentialProvider api={api}><ResidentialPageContent routingApi={routingApi} /></ResidentialProvider>
}

function ResidentialPageContent({ routingApi }: { routingApi?: RoutingApi }) {
  const [tab, setTab] = useState<'residential' | 'protection' | 'routing'>('residential')
  const tabsRef = useRef<HTMLDivElement>(null)
  const { status, statusError, busy, stageLabel, seconds, action } = useResidential()
  const selectTab = (value: 'residential' | 'protection' | 'routing') => {
    setTab(value)
    tabsRef.current?.closest('section')?.scrollTo({ top: 0 })
  }

  return (
    <BasePage title="住宅代理" contentStyle={{ maxWidth: 1040, paddingBottom: 20 }} header={
      <Button color="error" variant="outlined" size="small" startIcon={<BlockRounded />} disabled={busy === 'block'} onClick={() => action('block')}>
        {busy === 'block' ? '正在阻断…' : '立即阻断'}
      </Button>
    }>
      <Box ref={tabsRef} sx={{ position: 'sticky', top: 0, zIndex: 2, width: '100%', bgcolor: 'background.default', pb: 1, mb: 1 }}>
        <Tabs value={tab} onChange={(_, value: 'residential' | 'protection' | 'routing') => selectTab(value)} aria-label="住宅代理设置" variant="fullWidth" sx={{ '& .MuiTab-root': { minWidth: 0, px: 1 } }}>
          <Tab id="residential-tab" aria-controls="residential-panel" value="residential" label="住宅代理" />
          <Tab id="protection-tab" aria-controls="protection-panel" value="protection" label="阻断与保护" />
          <Tab id="routing-tab" aria-controls="routing-panel" value="routing" label="网站分流与 DNS" />
        </Tabs>
      </Box>
      <Box sx={{ display: tab === 'routing' ? 'none' : 'block' }}>
        <ResidentialSummary status={status} busy={busy} failed={!!statusError} stageLabel={stageLabel} seconds={seconds} />
      </Box>
      <Box role="tabpanel" id="residential-panel" aria-labelledby="residential-tab" hidden={tab !== 'residential'} sx={{ display: tab === 'residential' ? 'block' : 'none' }}>
        <Stack spacing={2}>
          <ResidentialConnection showProtection={() => selectTab('protection')} />
          <ResidentialConfig />
        </Stack>
      </Box>
      <Box role="tabpanel" id="protection-panel" aria-labelledby="protection-tab" hidden={tab !== 'protection'} sx={{ display: tab === 'protection' ? 'block' : 'none' }}>
        <ResidentialProtection />
      </Box>
      <Box role="tabpanel" id="routing-panel" aria-labelledby="routing-tab" hidden={tab !== 'routing'} sx={{ display: tab === 'routing' ? 'block' : 'none' }}>
        <ResidentialRouting api={routingApi} active={tab === 'routing'} />
      </Box>
    </BasePage>
  )
}
