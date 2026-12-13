import type {
  PendingFailure,
  RunState,
  SidecarFailureSnapshot,
} from '@/services/cmds'

/** Event-derived per-profile update tracking, shared by the profiles page and items. */
export interface ProfileUpdatesState {
  readonly loading: ReadonlySet<string>
  readonly updateRevisions: ReadonlyMap<string, number>
  readonly timerRevisions: ReadonlyMap<string, number>
}

export interface ResidentialAutoTakeoverStatus {
  readonly phase: 'idle' | 'waiting' | 'running' | 'retrying' | 'stopped' | 'revoked'
  readonly failures: number
  readonly detail: string
  readonly authorized?: boolean
  readonly last_success_at_ms?: number | null
  readonly next_retry_at_ms?: number | null
  readonly waiting_for?: 'configuration' | 'core' | 'wake' | null
}

const idleResidentialAutoTakeover: ResidentialAutoTakeoverStatus = {
  phase: 'idle', failures: 0, detail: '',
}

export interface AppStoreState {
  /** Written by `run-state-changed` events and the store's safety-net poll. */
  readonly runState: RunState | null
  /** Latest backend pending-failure snapshot; toasts/dialogs dedupe on sequence. */
  readonly pendingFailures: readonly PendingFailure[]
  readonly sidecarFailure: SidecarFailureSnapshot | null
  readonly profileUpdates: ProfileUpdatesState
  /** Bumped once per test-all request; test items run their delay test per bump. */
  readonly testAllCounter: number
  readonly residentialAutoTakeover: ResidentialAutoTakeoverStatus
  readonly residentialAutoTakeoverRetry: number
}

export const initialAppStoreState: AppStoreState = {
  runState: null,
  pendingFailures: [],
  sidecarFailure: null,
  profileUpdates: {
    loading: new Set(),
    updateRevisions: new Map(),
    timerRevisions: new Map(),
  },
  testAllCounter: 0,
  residentialAutoTakeover: idleResidentialAutoTakeover,
  residentialAutoTakeoverRetry: 0,
}

export type AppStoreAction =
  | { type: 'runState/loaded'; runState: RunState }
  | { type: 'pendingFailures/loaded'; failures: readonly PendingFailure[] }
  | { type: 'sidecarFailure/loaded'; snapshot: SidecarFailureSnapshot }
  | { type: 'profileUpdate/started'; uid: string }
  | { type: 'profileUpdate/completed'; uid: string }
  | { type: 'profileUpdate/timerTick'; uid: string }
  | { type: 'profileLoading/set'; uids: readonly string[]; loading: boolean }
  | { type: 'testAll/requested' }
  | { type: 'residentialAutoTakeover/updated'; status: ResidentialAutoTakeoverStatus }
  | { type: 'residentialAutoTakeover/unavailable'; detail: string }
  | { type: 'residentialAutoTakeover/reset' }
  | { type: 'residentialAutoTakeover/retry'; pending?: boolean }

const bumpRevision = (
  map: ReadonlyMap<string, number>,
  uid: string,
): ReadonlyMap<string, number> => {
  const next = new Map(map)
  next.set(uid, (next.get(uid) ?? 0) + 1)
  return next
}

const withLoading = (
  state: AppStoreState,
  uids: readonly string[],
  loading: boolean,
): AppStoreState => {
  const next = new Set(state.profileUpdates.loading)
  for (const uid of uids) {
    if (loading) {
      next.add(uid)
    } else {
      next.delete(uid)
    }
  }
  return {
    ...state,
    profileUpdates: { ...state.profileUpdates, loading: next },
  }
}

export function appStoreReducer(
  state: AppStoreState,
  action: AppStoreAction,
): AppStoreState {
  switch (action.type) {
    case 'runState/loaded':
      return { ...state, runState: action.runState }
    case 'pendingFailures/loaded':
      return { ...state, pendingFailures: action.failures }
    case 'sidecarFailure/loaded':
      if (
        state.sidecarFailure &&
        action.snapshot.revision <= state.sidecarFailure.revision
      ) {
        return state
      }
      return { ...state, sidecarFailure: action.snapshot }
    case 'profileUpdate/started':
      if (state.profileUpdates.loading.has(action.uid)) return state
      return withLoading(state, [action.uid], true)
    case 'profileUpdate/completed': {
      const cleared = withLoading(state, [action.uid], false)
      return {
        ...cleared,
        profileUpdates: {
          ...cleared.profileUpdates,
          updateRevisions: bumpRevision(
            state.profileUpdates.updateRevisions,
            action.uid,
          ),
        },
      }
    }
    case 'profileUpdate/timerTick':
      return {
        ...state,
        profileUpdates: {
          ...state.profileUpdates,
          timerRevisions: bumpRevision(
            state.profileUpdates.timerRevisions,
            action.uid,
          ),
        },
      }
    case 'profileLoading/set':
      return withLoading(state, action.uids, action.loading)
    case 'testAll/requested':
      return { ...state, testAllCounter: state.testAllCounter + 1 }
    case 'residentialAutoTakeover/updated': {
      const previous = state.residentialAutoTakeover
      if (previous.phase === action.status.phase && previous.failures === action.status.failures && previous.detail === action.status.detail
        && previous.authorized === action.status.authorized && previous.last_success_at_ms === action.status.last_success_at_ms
        && previous.next_retry_at_ms === action.status.next_retry_at_ms && previous.waiting_for === action.status.waiting_for) return state
      return { ...state, residentialAutoTakeover: action.status }
    }
    case 'residentialAutoTakeover/unavailable':
      return { ...state, residentialAutoTakeover: {
        ...state.residentialAutoTakeover,
        phase: state.residentialAutoTakeover.phase === 'idle' ? 'waiting' : state.residentialAutoTakeover.phase,
        detail: action.detail,
      } }
    case 'residentialAutoTakeover/reset':
      return { ...state, residentialAutoTakeover: idleResidentialAutoTakeover }
    case 'residentialAutoTakeover/retry':
      return { ...state, residentialAutoTakeover: action.pending
        ? { ...state.residentialAutoTakeover, phase: 'waiting', failures: 0, detail: '重试已安排，正在等待状态检查。', next_retry_at_ms: null, waiting_for: null }
        : idleResidentialAutoTakeover, residentialAutoTakeoverRetry: state.residentialAutoTakeoverRetry + 1 }
  }
}
