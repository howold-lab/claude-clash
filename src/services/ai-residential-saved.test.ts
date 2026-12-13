import { beforeEach, expect, it, vi } from 'vitest'

const invoke = vi.hoisted(() => vi.fn().mockResolvedValue({ state: 'Blocked' }))
vi.mock('@tauri-apps/api/core', () => ({ invoke }))
import { savedResidential, saveResidentialProfile } from './ai-residential'
beforeEach(() => invoke.mockClear())
it('sends the chosen relay and observed version, never saved credentials', async () => {
  await savedResidential('load', 'Proxies', 7)
  expect(invoke).toHaveBeenCalledExactlyOnceWith('ai_residential_saved', { action: 'load', front: 'Proxies', expectedVersion: 7 })
})
it('does not infer a relay or a saved version for a missing selection', async () => {
  await savedResidential('load')
  expect(invoke).toHaveBeenCalledWith('ai_residential_saved', { action: 'load', front: null, expectedVersion: null })
})
it('loads only the explicitly selected residential profile revision', async () => {
  await savedResidential('load', 'Proxies', 7, undefined, { id: 1, version: 3 })
  expect(invoke).toHaveBeenCalledExactlyOnceWith('ai_residential_saved', {
    action: 'load', front: 'Proxies', expectedVersion: 7, profile: { id: 1, version: 3 },
  })
})
it('saves a policy-only profile edit without reading credentials or issuing a live action', async () => {
  await saveResidentialProfile({ profile: { id: 1, version: 3 }, expectedRevision: 4,
    yaml: null, front: 'Proxies', policy: 'fixed', expectedIp: '203.0.113.2' })
  expect(invoke).toHaveBeenCalledExactlyOnceWith('ai_residential_profile_save', {
    profile: { id: 1, version: 3 }, expectedRevision: 4, yaml: null,
    front: 'Proxies', policy: 'fixed', expectedIp: '203.0.113.2',
  })
})
