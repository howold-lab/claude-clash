import { alpha, Box, styled } from '@mui/material'

export const ProfileBox = styled(Box)(
  ({ theme, 'aria-selected': selected }) => {
    const { primary, text, background } = theme.palette

    return {
      position: 'relative',
      display: 'block',
      cursor: 'pointer',
      textAlign: 'left',
      padding: '16px 20px',
      boxSizing: 'border-box',
      width: '100%',
      backgroundColor: background.paper,
      border: '1px solid',
      borderColor: selected ? alpha(primary.main, 0.45) : 'transparent',
      borderRadius: '24px',
      color: text.secondary,
      boxShadow: 'var(--card-shadow)',
      transition: 'border-color 160ms ease, background-color 160ms ease',
      '&:hover': { borderColor: alpha(primary.main, 0.3) },
      '& h2': { color: selected ? primary.main : text.primary },
    }
  },
)
