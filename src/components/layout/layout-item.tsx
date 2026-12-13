import {
  alpha,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
} from '@mui/material'
import type { ReactNode } from 'react'
import { useMatch, useNavigate, useResolvedPath } from 'react-router'

import type { SortableItemRenderProps } from '@/components/base/sortable-item'
import { useVerge } from '@/hooks/use-verge'

interface Props {
  to: string
  children: string
  icon: ReactNode[]
  sortable?: SortableItemRenderProps
}
export const LayoutItem = (props: Props) => {
  const { to, children, icon, sortable } = props
  const { verge } = useVerge()
  const { menu_icon } = verge ?? {}
  const navCollapsed = verge?.collapse_navbar ?? false
  const resolved = useResolvedPath(to)
  const match = useMatch({ path: resolved.pathname, end: true })
  const navigate = useNavigate()

  const effectiveMenuIcon =
    navCollapsed && menu_icon === 'disable' ? 'monochrome' : menu_icon

  return (
    <ListItem
      ref={sortable?.ref}
      style={sortable?.style}
      sx={{ py: 0.25, px: 0, mx: 'auto' }}
    >
      <ListItemButton
        ref={sortable?.handleRef}
        selected={!!match}
        sx={[
          {
            position: 'relative',
            minHeight: 40,
            borderRadius: '12px',
            mx: 0.5,
            px: 1.5,
            py: 0.75,
            cursor: 'pointer',
            '& .MuiListItemText-primary': {
              color: match ? 'text.primary' : 'text.secondary',
              fontSize: 13,
              fontWeight: match ? 600 : 500,
            },
          },
          ({ palette: { primary, text } }) => {
            const bgcolor = alpha(text.primary, 0.075)
            return {
              '&:hover': { bgcolor: alpha(text.primary, 0.04) },
              '&.Mui-selected': { bgcolor },
              '&.Mui-selected:hover': { bgcolor },
              '&.Mui-selected::before': {
                content: '""',
                position: 'absolute',
                left: 0,
                top: 10,
                bottom: 10,
                width: 3,
                borderRadius: 3,
                bgcolor: primary.main,
              },
            }
          },
        ]}
        title={children}
        aria-label={children}
        onClick={() => navigate(to)}
      >
        {(effectiveMenuIcon === 'monochrome' ||
          effectiveMenuIcon === 'disable' ||
          !effectiveMenuIcon) && (
          <ListItemIcon
            sx={{
              display: effectiveMenuIcon === 'disable' ? 'none' : 'flex',
              color: match ? 'text.primary' : 'text.secondary',
              minWidth: 32,
              '& .MuiSvgIcon-root': { fontSize: 20 },
              cursor: 'inherit',
            }}
          >
            {icon[0]}
          </ListItemIcon>
        )}
        {effectiveMenuIcon === 'colorful' && (
          <ListItemIcon sx={{ cursor: 'inherit', minWidth: 32 }}>
            {icon[1]}
          </ListItemIcon>
        )}
        <ListItemText
          sx={{
            textAlign: 'left',
            my: 0,
          }}
          primary={children}
        />
      </ListItemButton>
    </ListItem>
  )
}
