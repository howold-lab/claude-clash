import { useEffect, useState } from 'react'
import useSWR from 'swr'

import {
  residentialAction,
  residentialFronts,
  residentialStatus,
  saveResidentialProfile,
  savedResidential,
  stageResidential,
  takeoverResidential,
  verifyResidential,
  type ExitVerification,
} from '@/services/ai-residential'
import {
  mayEnable,
  expectedExitIpError,
  residentialPayload,
  safeResidentialError,
  stageNames,
  type ResidentialFields,
} from '@/services/ai-residential-form'
import { residentialOperations } from '@/services/ai-residential-operations'
import {
  AUTO_TAKEOVER_KEY,
  EXIT_POLICY_KEY,
  EXPECTED_IP_KEY,
  FRONT_KEY,
  enableAutoTakeover,
  invalidateAutoTakeoverStatus,
  lastAutoTakeoverReport,
  onAutoTakeoverReport,
  retryAutoTakeover as retryAutomaticTakeover,
} from '@/services/residential-auto-takeover'
import { runResidentialTakeover, TakeoverFailure } from '@/services/residential-takeover'
import { requestService } from '@/services/service-request'
import { useAppDispatch, useResidentialAutoTakeover, useRunState } from '@/store/app-store-context'

import { useResidentialForm } from './use-residential-form'

const productionApi = {
  status: residentialStatus,
  fronts: residentialFronts,
  stage: stageResidential,
  action: residentialAction,
  saved: savedResidential,
  profileSave: saveResidentialProfile,
  verify: verifyResidential,
  takeover: takeoverResidential,
}

export type ResidentialApi = Omit<typeof productionApi, 'takeover' | 'profileSave'> & {
  takeover?: typeof takeoverResidential
  profileSave?: typeof saveResidentialProfile
}

export function useAiResidential(api: ResidentialApi = productionApi) {
  const dispatch = useAppDispatch()
  const autoTakeover = useResidentialAutoTakeover()
  const runState = useRunState()
  const needsService = !!runState && runState.mode !== 'Service'
  const requestProxyService = () => requestService({
    reason: runState?.service === 'ready' ? 'sysproxySidecarReady' : 'sysproxyRefused',
  })
  const [routingOverride, setRoutingOverride] = useState<string | null>(null)
  const [profileOverride, setProfileOverride] = useState<number | null>(null)
  const [policyDirty, setPolicyDirty] = useState(false)
  const [clearConfirmed, setClearConfirmed] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const [restoreConfirmed, setRestoreConfirmed] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [seconds, setSeconds] = useState(0)
  const [takeoverPhase, setTakeoverPhase] = useState('')
  const [error, setError] = useState('')
  const [result, setResult] = useState('')
  const [probeConsent, setProbeConsent] = useState(false)
  const [legacyPolicy] = useState<'diagnostic' | 'fixed' | 'ippure'>(() => {
    const saved = localStorage.getItem(EXIT_POLICY_KEY)
    return saved === 'fixed' || saved === 'ippure' ? saved : 'fixed'
  })
  const [legacyExpectedIp] = useState(() => localStorage.getItem(EXPECTED_IP_KEY) ?? '')
  const [policyOverride, setPolicyOverride] = useState<'diagnostic' | 'fixed' | 'ippure' | null>(null)
  const [ipOverride, setIpOverride] = useState<string | null>(null)
  const [verification, setVerification] = useState<ExitVerification | null>(lastAutoTakeoverReport)
  useEffect(() => onAutoTakeoverReport(setVerification), [])

  const { data: status, error: statusError, mutate } = useSWR('ai-residential-status', api.status, {
    refreshInterval: 2000,
    shouldRetryOnError: false,
  })
  const profiles = status?.saved?.profiles
  const profileId = profileOverride ?? profiles?.active?.id ?? 0
  const profile = profiles?.items.find(item => item.id === profileId)
  const form = useResidentialForm(profile?.front)
  const { node, importMode, front, setDirty, save } = form
  const exitPolicy = policyOverride ?? profile?.policy ?? (profileId === 0 ? legacyPolicy : 'fixed')
  const expectedIp = ipOverride ?? profile?.expected_ip ?? (profileId === 0 && !profile?.policy ? legacyExpectedIp : '')
  const dirty = form.dirty || policyDirty || !!form.source
  const profileSaved = profiles ? !!profile?.saved : !!status?.saved?.saved
  const profileLoaded = !form.sessionOnly && (profiles
    ? profiles.active?.id === profileId && profiles.active.version === profile?.version
    : !!status?.configured)
  const profileSaveAvailable = !!profiles && !!api.profileSave
  const routingChoice = routingOverride ?? 'saved'
  const allOverseas = routingChoice === 'saved' ? undefined : routingChoice === 'all'
  useEffect(() => {
    // A confirmation cannot survive a changed generation or a lost status read.
    // eslint-disable-next-line @eslint-react/set-state-in-effect
    setRestoreConfirmed(false)
  }, [status?.generation, statusError])
  const { data: loadedFronts, error: frontsError, isLoading: frontsLoading, mutate: refreshFronts } = useSWR('ai-residential-fronts', api.fronts, {
    errorRetryCount: 5,
    errorRetryInterval: 1000,
  })
  const fronts = frontsError ? [] : loadedFronts ?? []
  const frontsState = frontsError ? 'error' : frontsLoading || !loadedFronts ? 'loading' : 'ready'
  const statusReady = !!status && !statusError
  useEffect(() => {
    if (statusReady) void refreshFronts().catch(() => {})
  }, [statusReady, status?.configured, status?.generation, status?.state, status?.mixed_port, refreshFronts])
  useEffect(() => {
    if (!busy) return
    const started = Date.now()
    const timer = setInterval(() => setSeconds(Math.floor((Date.now() - started) / 1000)), 1000)
    return () => clearInterval(timer)
  }, [busy])

  const changeExitPolicy = (value: typeof exitPolicy) => {
    setPolicyOverride(value)
    setProbeConsent(false)
    setPolicyDirty(true)
  }
  const changeExpectedIp = (value: string) => {
    setIpOverride(value)
    setProbeConsent(false)
    setPolicyDirty(true)
  }
  const importInput = async () => {
    if (busy) return
    let importedNode: ResidentialFields | null
    try {
      importedNode = form.importInput()
      setConfirmed(false)
      setError('')
    } catch {
      setError(importMode === 'yaml'
        ? 'YAML 导入失败，请检查 HTTP/SOCKS5 节点与字段类型；原始内容不会写入日志。'
        : '导入失败，请使用 IP:端口:账号:密码；IPv6 地址请加方括号。')
      return
    }
    if (!importedNode) { setResult('已解析多个节点，请选择要保存的节点；选择后自动保存。'); return }
    if (profileSaveAvailable) await saveProfile(importedNode)
    else setResult('已导入到本页，尚未发送到内核。')
  }
  const selectImported = async (id: string) => {
    if (busy) return
    const entry = form.imported.find(item => item.id === id)
    if (!entry) return
    form.setSelected(entry.id)
    form.change(entry.node)
    form.setSource('')
    setConfirmed(false)
    if (profileSaveAvailable) await saveProfile(entry.node)
  }
  const discardDraft = () => {
    form.discardDraft(); setPolicyOverride(null); setIpOverride(null); setPolicyDirty(false); setRoutingOverride(null)
    setError(''); setResult(''); setConfirmed(false); setProbeConsent(false)
  }
  const selectProfile = (id: number) => {
    if (busy || id === profileId || !profiles?.items.some(item => item.id === id)) return
    if (dirty) { setError('请先保存或放弃当前住宅的修改，再选择另一套配置。'); return }
    discardDraft()
    setProfileOverride(id)
  }
  const saveProfile = async (importedNode?: ResidentialFields) => {
    const selectedFront = importedNode?.['dialer-proxy'] ?? front
    if (!statusReady || !profiles || !api.profileSave || (selectedFront && (frontsState !== 'ready' || !fronts.some(entry => entry.name === selectedFront)))) {
      setError('保存未完成，请确认住宅状态和所选中转；导入内容仍保留在本页。'); return
    }
    if (exitPolicy === 'fixed' && expectedIp.trim() && expectedExitIpError(expectedIp)) {
      setError(expectedExitIpError(expectedIp)); return
    }
    let yaml: string | null = null
    try {
      if (importedNode || form.nodeDirty) yaml = residentialPayload(importedNode ?? node)
      else if (!profileSaved) throw new Error('missing node')
      if (form.source && !importedNode) throw new Error('pending import')
    } catch { setError('请填写住宅入口，或先完成导入；尚未保存。'); return }
    const operation = residentialOperations.begin('profile-save')
    if (operation === null) { setError('已有住宅操作进行中，请稍后保存。'); return }
    setBusy('profile-save'); setSeconds(0); setError(''); setResult('')
    try {
      const saved = await api.profileSave({
        profile: { id: profileId, version: profile?.version ?? 0 }, expectedRevision: profiles.revision,
        yaml, front: selectedFront || null, policy: exitPolicy, expectedIp: exitPolicy === 'fixed' ? expectedIp.trim() || null : null,
        ...(allOverseas === undefined ? {} : { allOverseas }),
      })
      if (!residentialOperations.isCurrent(operation)) return
      await mutate(current => !current || (current.saved?.version ?? 0) > saved.version
        || (current.saved?.profiles?.revision ?? 0) > (saved.profiles?.revision ?? 0)
        ? current : { ...current, saved }, false)
      if (!residentialOperations.isCurrent(operation)) return
      discardDraft()
      setResult(`住宅 ${profileId + 1} 已${importedNode ? '导入并自动' : ''}保存；${!selectedFront || (exitPolicy === 'fixed' && !expectedIp.trim()) ? '补全中转与出口验证设置后即可连接。' : '点击验证并连接后才会应用。'}`)
    } catch (failure) {
      if (residentialOperations.isCurrent(operation)) setError(safeResidentialError(failure))
      void mutate().catch(() => {})
    } finally {
      if (residentialOperations.finish(operation)) setBusy(null)
    }
  }
  const run = async (action: 'stage' | 'enable' | 'block' | 'restore' | 'clear') => {
    if (action === 'stage' && profileSaveAvailable) { await saveProfile(); return }
    invalidateAutoTakeoverStatus()
    localStorage.removeItem(AUTO_TAKEOVER_KEY)
    let payload = ''
    if (action === 'block' || action === 'clear') {
      dispatch({ type: 'residentialAutoTakeover/reset' })
    }
    if (action !== 'block' && !statusReady) { setError('状态读取失败，请刷新后重试。'); return }
    if (action === 'stage') {
      try {
        if (frontsState !== 'ready' || !fronts.some(entry => entry.name === front)) throw new Error('missing relay')
        payload = residentialPayload(node)
      } catch {
        setError('请填写住宅入口并选择中转；尚未发送到内核。')
        return
      }
    }
    const operation = residentialOperations.begin(action)
    if (operation === null) { setError('已有接管操作进行中，请稍后重试或立即阻断。'); return }
    if (action === 'stage' || action === 'restore') {
      dispatch({ type: 'residentialAutoTakeover/reset' })
    }
    if (action === 'restore') setRestoreConfirmed(false)
    setBusy(action); setSeconds(0); setError(''); setResult('')
    try {
      const next = action === 'stage'
        ? await api.stage(payload, front || null, save, undefined, allOverseas)
        : action === 'clear'
          ? await api.saved(action, front, status?.saved?.version, allOverseas)
          : await api.action(action, status?.generation ?? 0, restoreConfirmed)
      if (!residentialOperations.isCurrent(operation)) return
      await mutate((current) => current && current.generation > next.generation ? current : next, false)
      if (!residentialOperations.isCurrent(operation)) return
      if (action === 'stage' || action === 'clear') {
        form.discardDraft(action === 'clear')
        if (action === 'stage' && save) localStorage.setItem(FRONT_KEY, front)
        setDirty(action === 'clear' && !profiles); form.setSessionOnly(action === 'stage' && !save); setClearConfirmed(false)
      }
      void mutate().catch(() => setError('状态刷新失败；操作结果未确认，请重试。'))
      setConfirmed(false)
      if (action === 'clear') setResult('已删除保存配置并清理内核住宅配置；继续阻断。')
      else if (next.restored) setResult('已恢复原配置；住宅保护已移除。')
      else if (next.state === 'Ready') setResult('已回读确认：Claude 使用住宅链路，Codex 使用普通中转。')
      else if (action === 'block' && ['Blocked', 'Tripped'].includes(next.state)) setResult('住宅连接已阻断，Codex 继续使用普通中转。')
      else if (next.test_passed) setResult('住宅链路测试通过，仍保持阻断；请继续验证出口并接管。')
      else if (next.last_probe === 'Unknown') setError('住宅链路测试未取得有效结果，已请求阻断。请核对线路后重试。')
      else if (next.state === 'Unconfirmed') setError('阻断回读未确认。请检查内核和连接状态。')
      else setResult('已回读确认阻断；未自动放行。')
    } catch (failure) {
      if (!residentialOperations.isCurrent(operation)) return
      setError(safeResidentialError(failure, status?.operation_stage))
      void mutate().catch(() => setError('状态刷新失败；操作结果未确认，请重试。'))
    } finally {
      if (residentialOperations.finish(operation)) setBusy(null)
    }
  }
  const takeOver = async () => {
    if (needsService) {
      requestProxyService()
      setError('请先安装或启动后台服务，再验证并连接住宅。')
      return
    }
    if (profiles && dirty) { setError('住宅配置已修改，请先保存后再连接。'); return }
    if (!statusReady || frontsState !== 'ready' || !fronts.some(entry => entry.name === front) || !api.takeover || !front || exitPolicy === 'diagnostic') {
      setError('请选择中转与出口政策')
      return
    }
    const operation = residentialOperations.begin('takeover')
    if (operation === null) { setError('已有接管操作进行中，请稍后重试或立即阻断。'); return }
    dispatch({ type: 'residentialAutoTakeover/reset' })
    invalidateAutoTakeoverStatus()
    localStorage.removeItem(AUTO_TAKEOVER_KEY)
    setBusy('takeover'); setSeconds(0); setError(''); setResult(''); setVerification(null)
    try {
      const next = await runResidentialTakeover(
        { ...api, saved: async (action, selectedFront, version, selectedProfile) => {
          const loaded = await api.saved(action, selectedFront, version, allOverseas, selectedProfile)
          if (residentialOperations.isCurrent(operation)) form.setSessionOnly(false)
          return loaded
        }, takeover: api.takeover },
        { front, policy: exitPolicy, expectedIp: exitPolicy === 'fixed' ? expectedIp : null,
          ...(profiles && profile ? { profile: { id: profileId, version: profile.version } } : {}) },
        () => residentialOperations.isCurrent(operation),
        phase => setTakeoverPhase(({ load: '加载链路', verify: '验证出口', enable: '启用保护', takeover: '接管系统代理' })[phase]),
      )
      if (!residentialOperations.isCurrent(operation)) return
      setVerification(next.report); setDirty(false); setPolicyDirty(false); setConfirmed(false)
      localStorage.setItem(FRONT_KEY, front)
      if (!profiles || profileId === 0) {
        localStorage.setItem(EXIT_POLICY_KEY, exitPolicy); localStorage.setItem(EXPECTED_IP_KEY, expectedIp)
      }
      try {
        await enableAutoTakeover(front, exitPolicy, exitPolicy === 'fixed' ? expectedIp.trim() : null, next.report.generation, next.report.session_id ?? null)
        localStorage.removeItem(AUTO_TAKEOVER_KEY)
      } catch {
        if (!residentialOperations.isCurrent(operation)) return
        setResult('住宅链路已就绪，系统代理已接管。')
        setError('自动恢复授权保存失败，请重新验证并接管后再关闭界面。')
        return
      }
      if (!residentialOperations.isCurrent(operation)) return
      dispatch({ type: 'residentialAutoTakeover/retry' })
      setResult('住宅链路已就绪，系统代理已接管。')
    } catch (failure) {
      if (!residentialOperations.isCurrent(operation)) return
      if (failure instanceof TakeoverFailure && failure.report) setVerification(failure.report)
      setError(failure instanceof TakeoverFailure
        ? `${({ load: '加载', verify: '出口验证', enable: '放行', takeover: '接管' })[failure.phase]}未完成：${failure.message}（${failure.code}） · ${failure.blockConfirmed ? '住宅连接已阻断' : '阻断待确认'}；系统代理未自动回退。`
        : '接管未完成，请检查保护状态。')
    } finally {
      if (residentialOperations.finish(operation)) { setBusy(null); await mutate() }
    }
  }
  const verify = async () => {
    if (!statusReady) { setError('状态读取失败，请刷新后重试。'); return }
    const operation = residentialOperations.begin('verify')
    if (operation === null) { setError('已有接管操作进行中，请稍后重试或立即阻断。'); return }
    invalidateAutoTakeoverStatus()
    localStorage.removeItem(AUTO_TAKEOVER_KEY)
    setBusy('verify'); setSeconds(0); setError(''); setVerification(null)
    try {
      const report = await api.verify(status?.generation ?? 0, probeConsent, exitPolicy, exitPolicy === 'fixed' ? expectedIp.trim() : null)
      if (!residentialOperations.isCurrent(operation)) return
      setVerification(report)
      if (report.authorization_admitted) setPolicyDirty(false)
      await mutate()
    } catch (failure) {
      if (!residentialOperations.isCurrent(operation)) return
      setError(safeResidentialError(failure, status?.operation_stage)); await mutate()
    } finally {
      if (residentialOperations.finish(operation)) { setBusy(null); setProbeConsent(false) }
    }
  }

  const allowed = !statusError && status?.state === 'Ready' && status.exit_verified && !status.restored
  const issue = error || (statusError
    ? '状态读取失败，请检查应用和内核是否运行；不能沿用上次允许状态。'
    : status?.issue ? safeResidentialError(status.issue) : '')
  const stageLabel = busy === 'takeover'
    ? takeoverPhase || '正在确认连接条件'
    : ({ block: '正在阻断连接', restore: '正在恢复配置', clear: '正在删除配置', stage: '正在保存并检测', 'profile-save': '正在保存住宅配置', verify: '正在验证出口', enable: '正在启用保护' } as Record<string, string>)[busy ?? '']
      ?? stageNames[status?.operation_stage ?? 'controller'] ?? '等待内核结果'
  const canRetryAutoTakeover = autoTakeover.phase === 'stopped' && !dirty && !busy && statusReady && status?.state === 'Blocked'
    && !!status.saved?.saved && (!profiles || profileLoaded) && frontsState === 'ready' && fronts.some(entry => entry.name === front)
  const canSaveProfile = statusReady && (!front || (frontsState === 'ready' && fronts.some(entry => entry.name === front)))
    && (profileSaved || form.nodeDirty) && !form.source && dirty
    && (exitPolicy !== 'fixed' || !expectedIp.trim() || !expectedExitIpError(expectedIp))

  return {
    ...form, dirty, policyDirty, configDirty: form.dirty, status, statusError, mutate, fronts, frontsState, refreshFronts,
    profiles, profileId, profile, profileSaved, profileLoaded, profileSaveAvailable, canSaveProfile, selectProfile,
    clearConfirmed, setClearConfirmed, confirmed, setConfirmed, restoreConfirmed, setRestoreConfirmed,
    busy, seconds, error, result, probeConsent, setProbeConsent, exitPolicy, setExitPolicy: changeExitPolicy,
    expectedIp, setExpectedIp: changeExpectedIp, verification, routingChoice, setRoutingChoice: setRoutingOverride,
    importInput, selectImported, discardDraft, needsService, requestProxyService,
    action: (name: Parameters<typeof run>[0]) => { void run(name) },
    takeOver, verify, allowed, canEnable: !statusError && (!profiles || profileLoaded) && mayEnable(status, dirty), issue, stageLabel,
    autoTakeover, canRetryAutoTakeover,
    retryAutoTakeover: async () => {
      if (!canRetryAutoTakeover) return
      try {
        const next = await retryAutomaticTakeover()
        dispatch({ type: 'residentialAutoTakeover/updated', status: next })
        dispatch({ type: 'residentialAutoTakeover/retry', pending: true })
      } catch {
        setError('自动接管重试未安排，请刷新状态后重试。')
      }
    },
    takeoverAvailable: !!api.takeover,
  }
}
