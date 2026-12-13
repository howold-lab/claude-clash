import { createContext, use } from 'react'

import type { useAiResidential } from './use-ai-residential'

export const ResidentialContext = createContext<ReturnType<typeof useAiResidential> | null>(null)

export function useResidential() {
  const state = use(ResidentialContext)
  if (!state) throw new Error('ResidentialProvider is missing')
  return state
}
