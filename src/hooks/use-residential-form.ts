import { useState } from 'react'

import {
  emptyResidential,
  parseResidentialLine,
  parseResidentialYaml,
  type ResidentialFields,
} from '@/services/ai-residential-form'
import { FRONT_KEY } from '@/services/residential-auto-takeover'

export function useResidentialForm(profileFront?: string | null) {
  const [node, setNode] = useState<ResidentialFields>({ ...emptyResidential })
  const [source, setSource] = useState('')
  const [importMode, setImportMode] = useState('line')
  const [imported, setImported] = useState<{ id: string; node: ResidentialFields }[]>([])
  const [selected, setSelected] = useState('')
  const [legacyFront] = useState(() => localStorage.getItem(FRONT_KEY) ?? '')
  const [frontOverride, setFrontOverride] = useState<string | null>(null)
  const front = frontOverride ?? (profileFront === undefined ? legacyFront : profileFront ?? '')
  const [dirty, setDirty] = useState(false)
  const [nodeDirty, setNodeDirty] = useState(false)
  const [save, setSave] = useState(true)
  const [sessionOnly, setSessionOnly] = useState(() => sessionStorage.getItem('ai-residential-session-only') === '1')
  const changeSessionOnly = (value: boolean) => {
    if (value) sessionStorage.setItem('ai-residential-session-only', '1')
    else sessionStorage.removeItem('ai-residential-session-only')
    setSessionOnly(value)
  }

  const changeFront = (value: string) => {
    setFrontOverride(value)
    if (value !== front) setDirty(true)
  }
  const change = (next: ResidentialFields) => {
    setNode(next)
    if (next['dialer-proxy']) changeFront(next['dialer-proxy'])
    setNodeDirty(true)
  }
  const importInput = () => {
    const entries = (importMode === 'yaml'
      ? parseResidentialYaml(source)
      : [parseResidentialLine(source, node.type)]
    ).map((value) => ({ id: crypto.randomUUID(), node: value }))
    setImported(entries.length > 1 ? entries : [])
    setSelected(entries.length > 1 ? '' : entries[0].id)
    if (entries.length > 1) return null
    change(entries[0].node)
    setSource('')
    return entries[0].node
  }
  const discardDraft = (restoreFront = true) => {
    setNode({ ...emptyResidential }); setSource(''); setImported([]); setSelected(''); setNodeDirty(false)
    setDirty(false)
    if (restoreFront) setFrontOverride(null)
  }
  return {
    node, setNode, nodeDirty, setNodeDirty, source, setSource, importMode, setImportMode, imported, setImported,
    selected, setSelected, front, setFront: changeFront, dirty: dirty || nodeDirty, setDirty, save, setSave,
    sessionOnly, setSessionOnly: changeSessionOnly, change, importInput, discardDraft,
  }
}
