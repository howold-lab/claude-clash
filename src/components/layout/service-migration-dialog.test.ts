import { useState } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'

import {
  getRuntimeState,
  installService,
  reinstallService,
  restartCore,
  type RunState,
} from '@/services/cmds'
import { showNotice } from '@/services/notice-service'

import { ServiceMigrationDialog } from './service-migration-dialog'

const store = vi.hoisted(() => ({
  dispatch: vi.fn(),
  runState: null as RunState | null,
}))

vi.mock('react', () => ({ useState: vi.fn() }))
vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}))
vi.mock('@mui/material', () => ({ Alert: 'div' }))
vi.mock('@/components/base', () => ({ BaseDialog: 'dialog' }))
vi.mock('@/store/app-store-context', () => ({
  useAppReads: () => ({ readRunState: getRuntimeState }),
  useRunState: () => store.runState,
}))
vi.mock('@/services/cmds', () => ({
  getRuntimeState: vi.fn(),
  installService: vi.fn(),
  reinstallService: vi.fn(),
  restartCore: vi.fn(),
}))
vi.mock('@/services/notice-service', () => ({
  showNotice: { warning: vi.fn(), error: vi.fn(), success: vi.fn() },
}))

beforeEach(() => {
  vi.clearAllMocks()
  store.runState = null
  vi.mocked(useState)
    .mockReturnValueOnce([false, vi.fn()])
    .mockReturnValueOnce([false, vi.fn()])
    .mockReturnValueOnce([true, vi.fn()])
})

it.each([
  { service: 'ready', mode: 'NotRunning' },
  { service: 'unknown', mode: 'NotRunning' },
  { service: 'unavailable', mode: 'Service' },
  { service: 'unavailable', mode: 'NotRunning', opInFlight: true },
  { service: 'unavailable', mode: 'NotRunning', pendingAction: 'reinstall' },
] satisfies Partial<RunState>[])(
  'does not offer Sidecar continuation from %j',
  (state) => {
    store.runState = state as unknown as RunState
    const dialog = ServiceMigrationDialog()
    expect(dialog.props.open).toBe(true)
    expect(dialog.props.disableCancel).toBe(true)
  },
)

it('reports the permission refusal and finishes after installation falls back to Sidecar', async () => {
  store.runState = {
    service: 'notInstalled',
    mode: 'NotRunning',
  } as unknown as RunState
  const reason = 'core path C:\\ is writable by Everyone'
  vi.mocked(installService).mockResolvedValue({ status: 'sidecar', reason })
  vi.mocked(getRuntimeState).mockResolvedValue({
    service: 'unavailable',
    mode: 'Sidecar',
    sidecarAllowed: true,
    serviceNeedsAttention: false,
  } as RunState)

  const dialog = ServiceMigrationDialog()
  dialog.props.onOk()
  await vi.waitFor(() => {
    expect(showNotice.warning).toHaveBeenCalledWith(
      'settings.feedback.notifications.clashService.permissionFallback',
      { reason },
      0,
    )
  })

  expect(restartCore).not.toHaveBeenCalled()
  expect(showNotice.error).not.toHaveBeenCalled()
  expect(showNotice.success).not.toHaveBeenCalled()
  expect(vi.mocked(useState).mock.results[2].value[1]).toHaveBeenLastCalledWith(
    false,
  )
})

it('reinstalls an outdated service core and restarts it before reporting success', async () => {
  store.runState = {
    service: 'versionMismatch',
    mode: 'NotRunning',
    serviceNeedsAttention: true,
  } as RunState
  vi.mocked(reinstallService).mockResolvedValue({ status: 'installed' })
  let completeRestart!: () => void
  vi.mocked(restartCore).mockReturnValue(
    new Promise<void>((resolve) => {
      completeRestart = resolve
    }),
  )
  vi.mocked(getRuntimeState)
    .mockResolvedValueOnce({
      service: 'ready',
      mode: 'NotRunning',
    } as RunState)
    .mockResolvedValueOnce({
      service: 'ready',
      mode: 'Service',
      serviceUsable: true,
      serviceNeedsAttention: false,
    } as RunState)

  const dialog = ServiceMigrationDialog()
  expect(dialog.props.open).toBe(true)
  expect(dialog.props.okBtn).toBe(
    'layout.components.serviceMigration.reinstall',
  )
  dialog.props.onOk()
  await vi.waitFor(() => {
    expect(restartCore).toHaveBeenCalledTimes(1)
  })
  expect(showNotice.success).not.toHaveBeenCalled()
  completeRestart()
  await vi.waitFor(() => {
    expect(showNotice.success).toHaveBeenCalledWith(
      'layout.components.serviceMigration.success',
    )
  })

  expect(reinstallService).toHaveBeenCalledTimes(1)
  expect(restartCore).toHaveBeenCalledTimes(1)
  expect(getRuntimeState).toHaveBeenCalledTimes(2)
  expect(showNotice.error).not.toHaveBeenCalled()
  expect(vi.mocked(useState).mock.results[2].value[1]).toHaveBeenLastCalledWith(
    false,
  )
})

it.each([
  { service: 'notInstalled', mode: 'NotRunning' },
  { service: 'versionMismatch', mode: 'NotRunning' },
  { service: 'unavailable', mode: 'NotRunning' },
  { service: 'notInstalled', mode: 'Sidecar', pendingAction: 'install' },
] satisfies Partial<RunState>[])(
  'offers Sidecar continuation from %j',
  (state) => {
    store.runState = state as unknown as RunState
    expect(ServiceMigrationDialog().props.disableCancel).toBe(false)
  },
)
