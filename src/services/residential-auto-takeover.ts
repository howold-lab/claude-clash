import { invoke } from '@tauri-apps/api/core'

import type { ResidentialAutoTakeoverStatus } from '@/store/app-state'

import type { ExitVerification } from './ai-residential'
import { mutate } from './mutate'

export const AUTO_TAKEOVER_KEY = 'ai-residential-auto-takeover'
export const FRONT_KEY = 'ai-residential-front'
export const EXIT_POLICY_KEY = 'ai-residential-exit-policy'
export const EXPECTED_IP_KEY = 'ai-residential-expected-ip'

interface AutoTakeoverSnapshot extends ResidentialAutoTakeoverStatus {
  report: ExitVerification | null
}
let lastReport: ExitVerification | null = null
let readEpoch = 0
const listeners = new Set<(report: ExitVerification) => void>()
export const lastAutoTakeoverReport = () => lastReport
export function onAutoTakeoverReport(
  listener: (report: ExitVerification) => void,
) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}
export function invalidateAutoTakeoverStatus() {
  readEpoch += 1
}

const command = (
  action: 'status' | 'start' | 'migrate' | 'retry',
  front?: string,
  policy?: string,
  expectedIp?: string | null,
  generation?: number,
  receipt?: string | null,
) =>
  invoke<AutoTakeoverSnapshot>('ai_residential_auto_takeover', {
    action,
    front: front ?? null,
    policy: policy ?? null,
    expectedIp: expectedIp ?? null,
    generation: generation ?? null,
    receipt: receipt ?? null,
  })

export async function enableAutoTakeover(
  front: string,
  policy: 'fixed' | 'ippure',
  expectedIp: string | null,
  generation: number,
  receipt: string | null,
) {
  invalidateAutoTakeoverStatus()
  return mutate(
    () => command('start', front, policy, expectedIp, generation, receipt),
    { id: 'residential-auto-takeover', errorNotice: false },
  )
}
export async function retryAutoTakeover() {
  invalidateAutoTakeoverStatus()
  const result = await mutate(() => command('retry'), {
    id: 'residential-auto-takeover',
    errorNotice: false,
  })
  return result.value
}

// Disposing the WebView stops observation only; recovery and its retry budget belong to Rust.
export function startAutoTakeover(
  storage: Storage = localStorage,
  update: (status: ResidentialAutoTakeoverStatus) => void = () => {},
  unavailable: (detail: string) => void = () => {},
): () => void {
  let live = true
  let timer: ReturnType<typeof setTimeout> | undefined
  const read = async () => {
    let epoch = readEpoch
    try {
      const front = storage.getItem(FRONT_KEY)
      const policy = storage.getItem(EXIT_POLICY_KEY)
      if (
        storage.getItem(AUTO_TAKEOVER_KEY) === '1' &&
        front &&
        (policy === 'fixed' || policy === 'ippure')
      ) {
        await mutate(
          () =>
            command(
              'migrate',
              front,
              policy,
              policy === 'fixed' ? storage.getItem(EXPECTED_IP_KEY) : null,
            ),
          { id: 'residential-auto-takeover', errorNotice: false },
        )
        storage.removeItem(AUTO_TAKEOVER_KEY)
        epoch = readEpoch
      }
      const snapshot = await command('status')
      if (!live || epoch !== readEpoch) return
      const { report, ...status } = snapshot
      update(status)
      if (report && report.probe_id !== lastReport?.probe_id) {
        lastReport = report
        listeners.forEach((listener) => listener(report))
      }
    } catch {
      if (live && epoch === readEpoch)
        unavailable(
          '自动接管状态读取失败，显示最近一次记录，请检查应用后台状态。',
        )
    } finally {
      if (live)
        timer = setTimeout(() => {
          void read()
        }, 5000)
    }
  }
  void read()
  return () => {
    live = false
    if (timer !== undefined) clearTimeout(timer)
  }
}
