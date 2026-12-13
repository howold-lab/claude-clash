import { useCallback } from 'react'

import { forgetSelectedNode, recordSelectedNode } from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'

/**
 * Persists every group selection because core-local state is not durable across all run modes.
 * Send only the changed pair so concurrent selections merge against fresh backend state.
 */
export const useRecordSelection = () => {
  return useCallback(async (groupName: string, proxyName: string) => {
    try {
      await mutate(() => recordSelectedNode(groupName, proxyName), {
        id: `persist-selected-node:${groupName}`,
        errorNotice: false,
      })
    } catch (error) {
      showNotice.error('节点已切换，但保存失败；重启可能恢复旧选择')
      throw error
    }
  }, [])
}

export const useForgetSelection = () => {
  return useCallback(async (groupName: string) => {
    try {
      await mutate(() => forgetSelectedNode(groupName), {
        id: `persist-selected-node:${groupName}`,
        errorNotice: false,
      })
    } catch (error) {
      showNotice.error('取消固定未保存，请重试')
      throw error
    }
  }, [])
}
