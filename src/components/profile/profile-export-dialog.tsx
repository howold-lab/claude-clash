import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Radio,
  RadioGroup,
  Stack,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { errorDetail } from '@/services/notice-service'
import {
  exportProfile,
  getProfileExportInfo,
  type ProfileExportInfo,
} from '@/services/profile-export'
import type { TranslationKey } from '@/types/generated/i18n-keys'

interface Props {
  uid: string
  name: string
  selected: boolean
  onClose: () => void
}

type ExportMode = 'ordinary' | 'residential'

interface InfoResult {
  key: string
  info: ProfileExportInfo | null
}

const reasonLabels: Record<
  Exclude<ProfileExportInfo['residential_reason'], null>,
  TranslationKey
> = {
  profile_not_selected: 'profiles.modals.export.notSelected',
  residential_not_configured: 'profiles.modals.export.notConfigured',
  residential_unavailable: 'profiles.modals.export.unavailable',
  profile_changed: 'profiles.modals.export.changed',
}

export const ProfileExportDialog = ({
  uid,
  name,
  selected,
  onClose,
}: Props) => {
  const { t } = useTranslation()
  const [readResult, setReadResult] = useState<InfoResult | null>(null)
  const [readRevision, setReadRevision] = useState(0)
  const [choice, setChoice] = useState<{
    key: string
    mode: ExportMode
  } | null>(null)
  const [exporting, setExporting] = useState(false)
  const [exportFailure, setExportFailure] = useState<string | null>(null)
  const readKey = JSON.stringify([uid, selected, readRevision])

  useEffect(() => {
    let live = true
    void getProfileExportInfo(uid, selected)
      .then((next) => {
        if (live) setReadResult({ key: readKey, info: next })
      })
      .catch(() => {
        if (live) setReadResult({ key: readKey, info: null })
      })
    return () => {
      live = false
    }
  }, [uid, selected, readKey])

  const checking = readResult?.key !== readKey
  const info = checking ? null : (readResult?.info ?? null)
  const infoFailed = !checking && info === null
  const available = selected && info?.residential_available === true
  const mode =
    choice?.key === readKey
      ? choice.mode
      : info
        ? available
          ? 'residential'
          : 'ordinary'
        : null
  const reason = !selected
    ? 'profile_not_selected'
    : (info?.residential_reason ?? 'residential_unavailable')
  const canExport = mode !== null && (mode === 'ordinary' || available)
  const close = () => {
    if (!exporting) onClose()
  }
  const submit = useLockFn(async () => {
    if (!canExport) return
    setExporting(true)
    setExportFailure(null)
    try {
      const outcome = await exportProfile({
        index: uid,
        name,
        residential: mode === 'residential',
        title: t('profiles.components.menu.export'),
      })
      if (outcome === 'exported') onClose()
    } catch (error) {
      setExportFailure(errorDetail(error))
    } finally {
      setExporting(false)
    }
  })

  return (
    <Dialog open onClose={close} maxWidth="sm" fullWidth>
      <DialogTitle>{t('profiles.components.menu.export')}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2}>
          <Typography sx={{ overflowWrap: 'anywhere', fontWeight: 600 }}>
            {name}
          </Typography>
          <Alert severity="warning">
            {t('profiles.modals.export.sensitive')}
          </Alert>
          <RadioGroup
            aria-label={t('profiles.components.menu.export')}
            value={mode ?? ''}
            onChange={(_event, value) => {
              setChoice({
                key: readKey,
                mode: value === 'residential' ? 'residential' : 'ordinary',
              })
              setExportFailure(null)
            }}
          >
            <FormControlLabel
              value="ordinary"
              control={<Radio />}
              disabled={exporting}
              sx={{ alignItems: 'flex-start', mx: 0 }}
              label={
                <Box sx={{ py: 1 }}>
                  <Typography>
                    {t('profiles.modals.export.ordinary')}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    {t('profiles.modals.export.ordinaryHint')}
                  </Typography>
                </Box>
              }
            />
            <FormControlLabel
              value="residential"
              control={<Radio />}
              disabled={checking || !available || exporting}
              sx={{ alignItems: 'flex-start', mx: 0 }}
              label={
                <Box sx={{ py: 1 }}>
                  <Typography>
                    {t('profiles.modals.export.residential')}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    {available
                      ? t('profiles.modals.export.residentialHint')
                      : checking
                        ? t('profiles.modals.export.checking')
                        : t(reasonLabels[reason])}
                  </Typography>
                </Box>
              }
            />
          </RadioGroup>
          {checking && (
            <Stack
              direction="row"
              spacing={1}
              sx={{ alignItems: 'center' }}
              role="status"
            >
              <CircularProgress size={16} />
              <Typography variant="body2">
                {t('profiles.modals.export.checking')}
              </Typography>
            </Stack>
          )}
          {infoFailed && (
            <Alert
              severity="error"
              action={
                <Button
                  color="inherit"
                  disabled={exporting}
                  onClick={() => setReadRevision((revision) => revision + 1)}
                >
                  {t('profiles.modals.export.retry')}
                </Button>
              }
            >
              {t('profiles.modals.export.infoFailed')}
            </Alert>
          )}
          {exportFailure !== null && (
            <Alert severity="error">
              {t('profiles.modals.export.exportFailed')}
              {exportFailure && (
                <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
                  {exportFailure}
                </Typography>
              )}
            </Alert>
          )}
          <Typography variant="body2" color="text.secondary">
            {t('profiles.modals.export.compatibility')}
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button variant="outlined" onClick={close} disabled={exporting}>
          {t('shared.actions.cancel')}
        </Button>
        <Button
          variant="contained"
          loading={exporting}
          disabled={!canExport}
          onClick={submit}
        >
          {t('profiles.modals.export.chooseFile')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
