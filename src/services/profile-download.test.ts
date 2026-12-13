import { invoke } from '@tauri-apps/api/core'
import { afterEach, expect, test, vi } from 'vitest'

import { importProfile } from './cmds'

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
  Channel: vi.fn(),
}))
vi.mock('@/services/notice-service', () => ({ showNotice: {} }))

const url = 'https://subscription.example.test/profile.yaml'

afterEach(() => vi.resetAllMocks())

test('import explicitly uses the application route and enables automatic updates without overriding the interval', async () => {
  vi.mocked(invoke).mockResolvedValue(undefined)
  await importProfile(url, { self_proxy: true })
  expect(invoke).toHaveBeenCalledExactlyOnceWith('import_profile', {
    url,
    option: {
      self_proxy: true,
      with_proxy: false,
      allow_auto_update: true,
    },
  })
})

test('direct import preserves an explicit automatic update preference and custom interval', async () => {
  vi.mocked(invoke).mockResolvedValue(undefined)
  await importProfile(url, {
    self_proxy: false,
    with_proxy: true,
    allow_auto_update: false,
    update_interval: 720,
  })
  expect(invoke).toHaveBeenCalledExactlyOnceWith('import_profile', {
    url,
    option: {
      self_proxy: false,
      with_proxy: false,
      allow_auto_update: false,
      update_interval: 720,
    },
  })
})

test('import without an explicit route never invokes the backend', async () => {
  await expect(
    importProfile(url, {} as IProfileOption & { self_proxy: boolean }),
  ).rejects.toThrow('Choose a subscription download route before importing')
  expect(invoke).not.toHaveBeenCalled()
})

test('a download failure preserves the original error and never tries another route', async () => {
  const error = new Error('download refused')
  vi.mocked(invoke).mockRejectedValue(error)
  await expect(importProfile(url, { self_proxy: true })).rejects.toBe(error)
  expect(invoke).toHaveBeenCalledOnce()
})
