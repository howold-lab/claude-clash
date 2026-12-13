import { load } from 'js-yaml'
import { beforeEach, expect, it, vi } from 'vitest'

import type { ProtectionStatus, SavedResidentialStatus } from '@/services/ai-residential'
import type { RunState } from '@/services/cmds'
import { clearServiceRequest, getServiceRequest } from '@/services/service-request'

const state = vi.hoisted(() => ({
  slots: [] as unknown[], cursor: 0,
  status: {} as ProtectionStatus,
  runtime: null as RunState | null,
  fronts: [] as { name: string; kind: 'node' | 'group' }[],
}))
vi.mock('react', () => ({
  useEffect: () => {},
  useState: (initial: unknown) => {
    const index = state.cursor++
    if (!(index in state.slots)) state.slots[index] = typeof initial === 'function' ? initial() : initial
    return [state.slots[index], (next: unknown) => {
      state.slots[index] = typeof next === 'function' ? next(state.slots[index]) : next
    }]
  },
}))
vi.mock('swr', () => ({
  default: (key: string) => key === 'ai-residential-status' ? {
    data: state.status,
    mutate: async (update?: (value: ProtectionStatus) => ProtectionStatus) => {
      if (update) state.status = update(state.status)
      return state.status
    },
  } : { data: state.fronts, mutate: vi.fn() },
}))
vi.mock('@/store/app-store-context', () => ({
  useAppDispatch: () => vi.fn(),
  useResidentialAutoTakeover: () => ({ phase: 'idle' }),
  useRunState: () => state.runtime,
}))
vi.mock('@/services/residential-auto-takeover', () => ({
  AUTO_TAKEOVER_KEY: 'automatic', EXIT_POLICY_KEY: 'policy', EXPECTED_IP_KEY: 'ip', FRONT_KEY: 'front',
  lastAutoTakeoverReport: () => null,
  onAutoTakeoverReport: vi.fn(), enableAutoTakeover: vi.fn(),
  invalidateAutoTakeoverStatus: vi.fn(), retryAutoTakeover: vi.fn(),
}))

import { useAiResidential, type ResidentialApi } from './use-ai-residential'

let api: ResidentialApi
const render = () => {
  state.cursor = 0
  // eslint-disable-next-line @eslint-react/rules-of-hooks, react-hooks/rules-of-hooks -- The React mock owns these state slots.
  return useAiResidential(api)
}
beforeEach(() => {
  state.slots = []; state.fronts = []; state.runtime = null
  const storage = () => {
    const values = new Map<string, string>()
    return { getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => { values.set(key, value) },
      removeItem: (key: string) => { values.delete(key) } }
  }
  vi.stubGlobal('localStorage', storage()); vi.stubGlobal('sessionStorage', storage())
  clearServiceRequest()
  state.status = { state: 'Blocked', generation: 1, configured: false, restored: false,
    last_probe: null, exit_verified: false, test_passed: false,
    saved: { saved: false, version: 1, resume: 'Manual', error: null, profiles: {
      revision: 0, active: null, items: [0, 1].map(id => ({ id, version: 0, saved: false, front: null, policy: null, expected_ip: null })),
    } } }
  api = { status: vi.fn(), fronts: vi.fn(), stage: vi.fn(), action: vi.fn(),
    saved: vi.fn(), verify: vi.fn(), takeover: vi.fn(),
    profileSave: vi.fn(async input => ({ ...state.status.saved!, profiles: {
      ...state.status.saved!.profiles!, revision: 1,
      items: state.status.saved!.profiles!.items.map(profile => profile.id === input.profile.id
        ? { ...profile, version: 1, saved: true, front: input.front, policy: input.policy, expected_ip: input.expectedIp }
        : profile),
    } } as SavedResidentialStatus)),
  }
})

it('imports and saves the parsed credentials in the selected profile without requiring connection settings', async () => {
  localStorage.setItem('front', 'unrelated-legacy-relay')
  render().selectProfile(1)
  render().setSource('203.0.113.7:8022:fixture-user:fixture-password')
  await render().importInput()
  expect(api.profileSave).toHaveBeenCalledOnce()
  const input = vi.mocked(api.profileSave!).mock.calls[0][0]
  expect(input).toMatchObject({ profile: { id: 1, version: 0 }, expectedRevision: 0,
    front: null, policy: 'fixed', expectedIp: null })
  expect(load(input.yaml!)).toMatchObject({ proxies: [{ server: '203.0.113.7', port: 8022,
    username: 'fixture-user', password: 'fixture-password' }] })
  const saved = render()
  expect(saved.profileSaved).toBe(true)
  expect(saved.node.password).toBe('')
  expect(saved.dirty).toBe(false)
  expect(saved.result).toContain('住宅 2 已导入并自动保存')
  for (const command of [api.stage, api.saved, api.action, api.verify, api.takeover]) expect(command).not.toHaveBeenCalled()
})

it('retains the imported node for retry if saving fails and never reports it as saved', async () => {
  vi.mocked(api.profileSave!).mockRejectedValue('password=private')
  render().setSource('203.0.113.7:8022:fixture-user:fixture-password')
  await render().importInput()
  const pending = render()
  expect(pending.profileSaved).toBe(false)
  expect(pending.node.password).toBe('fixture-password')
  expect(pending.canSaveProfile).toBe(true)
  expect(pending.error).not.toContain('private')
  expect(pending.result).not.toContain('已保存')
})

it('waits for a choice in multi-node YAML and automatically saves the selected node and relay', async () => {
  state.fronts = [{ name: 'fixture-relay', kind: 'node' }]
  render().setImportMode('yaml')
  render().setSource('proxies:\n  - {name: first, type: socks5, server: 203.0.113.7, port: 8022}\n  - {name: second, type: http, server: 203.0.113.8, port: 8080, dialer-proxy: fixture-relay}')
  await render().importInput()
  expect(api.profileSave).not.toHaveBeenCalled()
  const choice = render()
  expect(choice.selected).toBe('')
  await choice.selectImported(choice.imported[1].id)
  const input = vi.mocked(api.profileSave!).mock.calls[0][0]
  expect(input.front).toBe('fixture-relay')
  expect(load(input.yaml!)).toMatchObject({ proxies: [{ type: 'http', server: '203.0.113.8', port: 8080 }] })
  expect(render().imported).toEqual([])
})

it('offers the existing service installer before sending residential probes in Sidecar mode', async () => {
  state.runtime = { mode: 'Sidecar', service: 'notInstalled' } as RunState
  await render().takeOver()
  expect(getServiceRequest()).toEqual({ reason: 'sysproxyRefused' })
  expect(render().error).toContain('后台服务')
  for (const command of [api.stage, api.saved, api.action, api.verify, api.takeover]) expect(command).not.toHaveBeenCalled()
})
