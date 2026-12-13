import { alpha, type Components, type Theme } from '@mui/material'

import getSystem from '@/utils/get-system'
const OS = getSystem()

// default theme setting
export const defaultTheme = {
  primary_color: '#007AFF',
  secondary_color: '#FC9B76',
  primary_text: '#202128',
  secondary_text: '#70717D',
  info_color: '#007AFF',
  error_color: '#FF3B30',
  warning_color: '#FF9500',
  success_color: '#06943D',
  background_color: '#F0EEF1',
  surface_color: '#FDFBFC',
  sidebar_color: '#E8E5E9',
  font_family: `-apple-system, BlinkMacSystemFont,"Microsoft YaHei UI", "Microsoft YaHei", Roboto, "Helvetica Neue", Arial, sans-serif, "Apple Color Emoji"${
    OS === 'windows' ? ', twemoji mozilla' : ''
  }`,
}

// dark mode
export const defaultDarkTheme = {
  ...defaultTheme,
  primary_color: '#FF9E45',
  secondary_color: '#D5BBA7',
  primary_text: '#F2ECE7',
  background_color: '#171411',
  surface_color: '#2A2521',
  sidebar_color: '#211D19',
  secondary_text: '#BFAFA3',
  info_color: '#88B7FF',
  error_color: '#FF453A',
  warning_color: '#FF9F0A',
  success_color: '#30D158',
}

export const appThemeComponents: Components<Theme> = {
  MuiPaper: {
    styleOverrides: {
      root: { backgroundImage: 'none' },
      rounded: { borderRadius: 20 },
      outlined: ({ theme }) => ({
        borderColor: alpha(theme.palette.text.primary, 0.08),
      }),
    },
  },
  MuiButtonBase: {
    styleOverrides: {
      root: ({ theme }) => ({
        '&.Mui-focusVisible': {
          outline: `2px solid ${theme.palette.primary.main}`,
          outlineOffset: 3,
        },
      }),
    },
  },
  MuiButton: {
    defaultProps: { disableElevation: true },
    styleOverrides: {
      root: {
        borderRadius: 18,
        textTransform: 'none',
        fontWeight: 600,
        padding: '8px 18px',
      },
      sizeSmall: { padding: '6px 14px', minHeight: 32 },
    },
  },
  MuiOutlinedInput: {
    styleOverrides: {
      root: ({ theme }) => ({
        borderRadius: 12,
        backgroundColor: alpha(theme.palette.text.primary, 0.035),
        '& .MuiOutlinedInput-notchedOutline': {
          borderColor: alpha(theme.palette.text.primary, 0.1),
        },
        '&:hover .MuiOutlinedInput-notchedOutline': {
          borderColor: alpha(theme.palette.text.primary, 0.24),
        },
      }),
    },
  },
  MuiChip: {
    defaultProps: { size: 'small' },
    styleOverrides: {
      root: { borderRadius: 8, fontSize: 12, fontWeight: 500 },
      outlined: ({ theme }) => ({
        borderColor: alpha(theme.palette.text.primary, 0.1),
        backgroundColor: alpha(theme.palette.text.primary, 0.025),
      }),
    },
  },
  MuiTabs: {
    styleOverrides: {
      root: ({ theme }) => ({
        minHeight: 40,
        padding: 4,
        borderRadius: 16,
        backgroundColor: alpha(theme.palette.text.primary, 0.045),
      }),
      indicator: { display: 'none' },
    },
  },
  MuiTab: {
    styleOverrides: {
      root: ({ theme }) => ({
        minHeight: 36,
        padding: '8px 18px',
        borderRadius: 12,
        textTransform: 'none',
        fontWeight: 600,
        '&.Mui-selected': {
          color: theme.palette.text.primary,
          backgroundColor: theme.palette.background.paper,
          boxShadow: '0 1px 4px rgba(0, 0, 0, 0.08)',
        },
      }),
    },
  },
  MuiAccordion: {
    styleOverrides: {
      root: { backgroundImage: 'none', '&::before': { display: 'none' } },
    },
  },
  MuiDialog: { styleOverrides: { paper: { borderRadius: 24 } } },
  MuiMenu: { styleOverrides: { paper: { borderRadius: 16, padding: 4 } } },
  MuiMenuItem: {
    styleOverrides: { root: { borderRadius: 10, margin: '2px 4px' } },
  },
  MuiLinearProgress: {
    styleOverrides: {
      root: { height: 5, borderRadius: 8 },
      bar: { borderRadius: 8 },
    },
  },
}
