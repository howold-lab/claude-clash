import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import ShieldOutlined from '@mui/icons-material/ShieldOutlined'
import { Accordion, AccordionDetails, AccordionSummary, Alert, Button, Chip, Stack, Typography } from '@mui/material'
import { openUrl } from '@tauri-apps/plugin-opener'
import { useState } from 'react'

import getSystem from '@/utils/get-system'

const STORE_URL = 'https://chromewebstore.google.com/detail/webrtc-network-limiter/npeicpdbkakmehahjeeohfdhnlpdklia'

export function ChromeWebRtcGuide() {
  const [openError, setOpenError] = useState(false)

  async function openStore() {
    setOpenError(false)
    try {
      await openUrl(STORE_URL, getSystem() === 'macos' ? 'Google Chrome' : undefined)
    } catch {
      setOpenError(true)
    }
  }

  return (
    <Accordion variant="outlined" disableGutters sx={{ borderRadius: 2 }}>
      <AccordionSummary expandIcon={<ExpandMoreRounded />} aria-controls="chrome-webrtc-guide" id="chrome-webrtc-heading">
        <Stack spacing={0.5} sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
            <ShieldOutlined fontSize="small" aria-hidden="true" />
            <Typography sx={{ fontWeight: 700 }}>Chrome WebRTC</Typography>
            <Chip size="small" variant="outlined" label="未验证" />
          </Stack>
          <Typography variant="caption" color="text.secondary">安装扩展 · 限制非代理 UDP</Typography>
        </Stack>
      </AccordionSummary>
      <AccordionDetails>
        <Stack spacing={1.5}>
          <Typography variant="body2">安装 Google 的 WebRTC Network Limiter，并在当前 Chrome 配置文件中完成设置。</Typography>
          <Button variant="outlined" sx={{ alignSelf: 'flex-start' }} onClick={() => { void openStore() }}>打开 Chrome 商店</Button>
          {openError && <Alert severity="warning">无法打开 Chrome，请复制下方地址到 Chrome 中访问。</Alert>}
          <Typography component="code" variant="caption" sx={{ overflowWrap: 'anywhere', userSelect: 'text' }}>{STORE_URL}</Typography>
          <Typography variant="body2" color="text.secondary">1. 在 Chrome 中添加扩展，并确认浏览器提示。其他浏览器打开时，请将上方地址复制到 Chrome。</Typography>
          <Typography variant="body2" color="text.secondary">2. 打开扩展选项，选择“Use my proxy server (if present)”。安装后请检查并选择此选项。</Typography>
          <Typography variant="body2" color="text.secondary">3. 在实际使用的 Chrome 配置文件中验证 WebRTC；安装或选择选项不代表已验证，也不保证 WebRTC 使用住宅出口。</Typography>
          <Typography variant="caption" color="text.secondary">可能影响语音、视频和屏幕共享；受组织策略管理时请先检查是否冲突。撤销时在 Chrome 扩展管理中移除该扩展；如曾按旧指引安装描述文件，请只移除自己安装的 Chrome WebRTC 描述文件。</Typography>
        </Stack>
      </AccordionDetails>
    </Accordion>
  )
}
