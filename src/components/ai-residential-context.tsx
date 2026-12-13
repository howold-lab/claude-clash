import type { ReactNode } from 'react'

import { useAiResidential, type ResidentialApi } from '@/hooks/use-ai-residential'
import { ResidentialContext } from '@/hooks/use-residential-context'

export function ResidentialProvider({ api, children }: { api?: ResidentialApi; children: ReactNode }) {
  const state = useAiResidential(api)
  return <ResidentialContext value={state}>{children}</ResidentialContext>
}
