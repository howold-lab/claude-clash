import { invoke } from '@tauri-apps/api/core'
import { save } from '@tauri-apps/plugin-dialog'
import { afterEach, expect, test, vi } from 'vitest'

import { showNotice } from './notice-service'
import { exportProfile, getProfileExportInfo } from './profile-export'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ save: vi.fn() }))
vi.mock('@/services/notice-service', () => ({
  showNotice: { success: vi.fn(), error: vi.fn() },
}))
vi.mock('@/services/query-client', () => ({ revalidateQueries: vi.fn() }))

const options = {
  index: 'fixture-profile',
  name: '../fixture.yaml',
  residential: true,
  title: 'Export configuration',
}

afterEach(() => vi.resetAllMocks())

test('cancelling the save dialog never invokes export or reports success', async () => {
  vi.mocked(save).mockResolvedValue(null)
  expect(await exportProfile(options)).toBe('cancelled')
  expect(invoke).not.toHaveBeenCalled()
  expect(showNotice.success).not.toHaveBeenCalled()
  expect(showNotice.error).not.toHaveBeenCalled()
})

test('a failed backend write remains a failure without a success notice', async () => {
  vi.mocked(save).mockResolvedValue('/fixture/export.yaml')
  const error = new Error('write refused')
  vi.mocked(invoke).mockRejectedValue(error)
  await expect(exportProfile(options)).rejects.toBe(error)
  expect(showNotice.success).not.toHaveBeenCalled()
  expect(showNotice.error).not.toHaveBeenCalled()
})

test('only a completed backend write reports success and uses a safe YAML filename', async () => {
  vi.mocked(save).mockResolvedValue('/fixture/export.yml')
  vi.mocked(invoke).mockResolvedValue(undefined)
  expect(await exportProfile(options)).toBe('exported')
  expect(save).toHaveBeenCalledExactlyOnceWith({
    title: options.title,
    defaultPath: '-fixture-residential.yaml',
    filters: [{ name: 'YAML', extensions: ['yaml', 'yml'] }],
  })
  expect(invoke).toHaveBeenCalledExactlyOnceWith('export_profile', {
    index: options.index,
    destination: '/fixture/export.yml',
    residential: true,
  })
  expect(showNotice.success).toHaveBeenCalledExactlyOnceWith(
    'profiles.modals.export.success',
  )
})

test('residential availability requires the selected profile and a successful backend read', async () => {
  const available = { residential_available: true, residential_reason: null }
  vi.mocked(invoke).mockResolvedValue(available)
  expect(await getProfileExportInfo('selected', true)).toEqual(available)
  expect(await getProfileExportInfo('other', false)).toEqual({
    residential_available: false,
    residential_reason: 'profile_not_selected',
  })
  const error = new Error('read failed')
  vi.mocked(invoke).mockRejectedValueOnce(error)
  await expect(getProfileExportInfo('selected', true)).rejects.toBe(error)
  expect(save).not.toHaveBeenCalled()
})

test('save dialogs and backend exports for the same profile share one intent queue', async () => {
  let choose!: (destination: string | null) => void
  vi.mocked(save)
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          choose = resolve
        }),
    )
    .mockResolvedValueOnce(null)
  vi.mocked(invoke).mockResolvedValue(undefined)
  const first = exportProfile(options)
  const second = exportProfile(options)
  expect(save).toHaveBeenCalledOnce()
  choose('/fixture/export.yaml')
  expect(await first).toBe('exported')
  expect(await second).toBe('cancelled')
  expect(invoke).toHaveBeenCalledOnce()
  expect(showNotice.success).toHaveBeenCalledOnce()
})
