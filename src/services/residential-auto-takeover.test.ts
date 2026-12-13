import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { appStoreReducer, initialAppStoreState } from '@/store/app-state'

const invoke = vi.hoisted(() => vi.fn())
vi.mock('@tauri-apps/api/core', () => ({ invoke }))
vi.mock('./mutate', () => ({
  mutate: async (operation: () => Promise<unknown>) => ({
    ok: true,
    value: await operation(),
  }),
}))

import {
  AUTO_TAKEOVER_KEY,
  EXIT_POLICY_KEY,
  EXPECTED_IP_KEY,
  FRONT_KEY,
  enableAutoTakeover,
  invalidateAutoTakeoverStatus,
  retryAutoTakeover,
  startAutoTakeover,
} from './residential-auto-takeover'

function storage(legacy = false) {
  const values = new Map<string, string>(
    legacy
      ? [
          [AUTO_TAKEOVER_KEY, '1'],
          [FRONT_KEY, 'relay'],
          [EXIT_POLICY_KEY, 'ippure'],
        ]
      : [],
  )
  return {
    getItem: (key: string) => values.get(key) ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    },
  } as Storage
}
const idle = { phase: 'idle', failures: 0, detail: '', report: null } as const
beforeEach(() => {
  vi.useFakeTimers()
  invoke.mockReset().mockResolvedValue(idle)
})
afterEach(() => {
  vi.useRealTimers()
})

describe('backend-owned automatic residential takeover', () => {
  it('publishes consent and timing changes even when the recovery phase is unchanged', () => {
    const unauthorized = appStoreReducer(initialAppStoreState, {
      type: 'residentialAutoTakeover/updated', status: { ...idle, authorized: false },
    })
    const status = { ...idle, authorized: true, last_success_at_ms: 1700000000000 }
    const authorized = appStoreReducer(unauthorized, {
      type: 'residentialAutoTakeover/updated', status,
    })
    expect(authorized.residentialAutoTakeover).toMatchObject(status)
    expect(authorized).not.toBe(unauthorized)
  })

  it('only observes status and leaves recovery running after the WebView observer is disposed', async () => {
    const update = vi.fn()
    const stop = startAutoTakeover(storage(), update)
    await vi.advanceTimersByTimeAsync(0)
    expect(update).toHaveBeenCalledWith({
      phase: 'idle',
      failures: 0,
      detail: '',
    })
    stop()
    await vi.advanceTimersByTimeAsync(60000)
    expect(invoke).toHaveBeenCalledTimes(1)
    expect(invoke.mock.calls[0]).toEqual([
      'ai_residential_auto_takeover',
      expect.objectContaining({ action: 'status' }),
    ])
  })

  it('migrates existing standing consent once without selecting a replacement routing scope', async () => {
    const saved = storage(true)
    const stop = startAutoTakeover(saved)
    await vi.advanceTimersByTimeAsync(0)
    expect(invoke).toHaveBeenNthCalledWith(1, 'ai_residential_auto_takeover', {
      action: 'migrate',
      front: 'relay',
      policy: 'ippure',
      expectedIp: null,
      generation: null,
      receipt: null,
    })
    expect(saved.getItem(AUTO_TAKEOVER_KEY)).toBeNull()
    stop()
    const stopAgain = startAutoTakeover(saved)
    await vi.advanceTimersByTimeAsync(0)
    expect(
      invoke.mock.calls.filter(([, input]) => input.action === 'migrate'),
    ).toHaveLength(1)
    expect(JSON.stringify(invoke.mock.calls)).not.toContain('allOverseas')
    expect(
      invoke.mock.calls.every(
        ([name]) => name === 'ai_residential_auto_takeover',
      ),
    ).toBe(true)
    stopAgain()
  })

  it('preserves the backend stopped budget when the WebView is recreated', async () => {
    invoke.mockResolvedValue({
      ...idle,
      phase: 'stopped',
      failures: 3,
      detail: 'blocked',
    })
    const update = vi.fn()
    const stop = startAutoTakeover(storage(), update)
    await vi.advanceTimersByTimeAsync(0)
    stop()
    const stopAgain = startAutoTakeover(storage(), update)
    await vi.advanceTimersByTimeAsync(0)
    expect(update).toHaveBeenLastCalledWith({
      phase: 'stopped',
      failures: 3,
      detail: 'blocked',
    })
    expect(
      invoke.mock.calls.every(([, input]) => input.action === 'status'),
    ).toBe(true)
    stopAgain()
  })

  it('keeps the last backend failure budget when a status read fails and reconciles on recovery', async () => {
    invoke
      .mockResolvedValueOnce({
        ...idle,
        phase: 'stopped',
        failures: 3,
        detail: 'blocked',
      })
      .mockRejectedValueOnce(new Error('password=private'))
      .mockResolvedValueOnce(idle)
    let state = initialAppStoreState
    const stop = startAutoTakeover(
      storage(),
      (status) => {
        state = appStoreReducer(state, {
          type: 'residentialAutoTakeover/updated',
          status,
        })
      },
      (detail) => {
        state = appStoreReducer(state, {
          type: 'residentialAutoTakeover/unavailable',
          detail,
        })
      },
    )
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(5000)
    expect(state.residentialAutoTakeover).toMatchObject({
      phase: 'stopped',
      failures: 3,
    })
    expect(state.residentialAutoTakeover.detail).toContain('状态读取失败')
    expect(state.residentialAutoTakeover.detail).not.toContain('private')
    await vi.advanceTimersByTimeAsync(5000)
    expect(state.residentialAutoTakeover).toEqual({
      phase: 'idle',
      failures: 0,
      detail: '',
    })
    stop()
  })

  it('discards an old snapshot after a manual operation supersedes the read', async () => {
    let resolve!: (value: unknown) => void
    invoke.mockImplementationOnce(
      () =>
        new Promise((done) => {
          resolve = done
        }),
    )
    const update = vi.fn()
    const stop = startAutoTakeover(storage(), update)
    invalidateAutoTakeoverStatus()
    resolve({ ...idle, phase: 'stopped', failures: 3 })
    await vi.advanceTimersByTimeAsync(0)
    expect(update).not.toHaveBeenCalled()
    stop()
  })

  it('retains legacy consent when migration fails without exposing arbitrary backend errors', async () => {
    const saved = storage(true)
    saved.setItem(EXIT_POLICY_KEY, 'fixed')
    saved.setItem(EXPECTED_IP_KEY, '203.0.113.7')
    invoke.mockRejectedValue(new Error('password=private'))
    const update = vi.fn()
    const stop = startAutoTakeover(saved, update)
    await vi.advanceTimersByTimeAsync(0)
    expect(invoke).toHaveBeenCalledWith(
      'ai_residential_auto_takeover',
      expect.objectContaining({ policy: 'fixed', expectedIp: '203.0.113.7' }),
    )
    expect(saved.getItem(AUTO_TAKEOVER_KEY)).toBe('1')
    expect(JSON.stringify(update.mock.calls)).not.toContain('private')
    stop()
  })

  it('binds new consent to the completed manual takeover and sends explicit retry to the backend', async () => {
    await enableAutoTakeover('relay', 'fixed', '203.0.113.7', 7, 'receipt-7')
    expect(invoke).toHaveBeenLastCalledWith('ai_residential_auto_takeover', {
      action: 'start',
      front: 'relay',
      policy: 'fixed',
      expectedIp: '203.0.113.7',
      generation: 7,
      receipt: 'receipt-7',
    })
    await retryAutoTakeover()
    expect(invoke).toHaveBeenLastCalledWith(
      'ai_residential_auto_takeover',
      expect.objectContaining({ action: 'retry' }),
    )
  })
})
