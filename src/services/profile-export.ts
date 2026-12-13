import { invoke } from '@tauri-apps/api/core'
import { save } from '@tauri-apps/plugin-dialog'

import { mutate } from './mutate'
import { showNotice } from './notice-service'

export interface ProfileExportInfo {
  residential_available: boolean
  residential_reason:
    | 'profile_not_selected'
    | 'residential_not_configured'
    | 'residential_unavailable'
    | 'profile_changed'
    | null
}

export async function getProfileExportInfo(
  index: string,
  selected: boolean,
): Promise<ProfileExportInfo> {
  const info = await invoke<ProfileExportInfo>('profile_export_info', { index })
  return selected
    ? info
    : {
        residential_available: false,
        residential_reason: 'profile_not_selected',
      }
}

interface ProfileExportOptions {
  index: string
  name: string
  residential: boolean
  title: string
}

function exportFilename(name: string, residential: boolean): string {
  const cleaned = name
    .normalize('NFC')
    .replace(/[<>:"/\\|?*\p{Cc}]/gu, '-')
    .trim()
    .replace(/\.ya?ml$/i, '')
    .replace(/^\.+|[. ]+$/g, '')
  const stem = Array.from(cleaned).slice(0, 48).join('') || 'profile'
  const safe = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(stem)
    ? `_${stem}`
    : stem
  return `${safe}${residential ? '-residential' : ''}.yaml`
}

export async function exportProfile(
  options: ProfileExportOptions,
): Promise<'exported' | 'cancelled'> {
  const result = await mutate(
    async () => {
      const destination = await save({
        title: options.title,
        defaultPath: exportFilename(options.name, options.residential),
        filters: [{ name: 'YAML', extensions: ['yaml', 'yml'] }],
      })
      if (!destination) return 'cancelled' as const
      await invoke<void>('export_profile', {
        index: options.index,
        destination,
        residential: options.residential,
      })
      return 'exported' as const
    },
    {
      id: `export-profile:${options.index}`,
      errorNotice: false,
      onFulfilled: (outcome) => {
        if (outcome === 'exported')
          showNotice.success('profiles.modals.export.success')
      },
    },
  )
  return result.value
}
