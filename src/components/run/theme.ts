// Theme integration. The app decides the theme with html[data-appearance]
// = light | dark | system and html[data-theme] = light | dark (localStorage
// `kovo-appearance`, applied before first paint by __root.tsx).
// Tailwind v4 dark: variants and tokens.css both key off these attributes.
import { useCallback, useLayoutEffect, useReducer, useSyncExternalStore } from 'react'

export type Theme = 'light' | 'dark'
const KEY = 'kovo-appearance'

function resolve(): Theme {
  if (typeof document === 'undefined') return 'light'
  const a = document.documentElement.dataset.appearance
  if (a === 'dark' || a === 'light') return a
  const t = document.documentElement.dataset.theme
  if (t === 'dark' || t === 'light') return t
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

function syncTheme(mode?: Theme | 'system'): Theme {
  if (typeof document === 'undefined') return 'light'
  if (mode) document.documentElement.dataset.appearance = mode
  const resolved = resolve()
  if (document.documentElement.dataset.theme !== resolved) {
    document.documentElement.dataset.theme = resolved
  }
  return resolved
}

/**
 * Run `flip` with every CSS transition suspended for two frames, so a theme
 * change repaints all surfaces at once instead of rippling through dozens of
 * colour transitions with mixed durations (`.no-transitions` lives in app.css).
 * Also used for post-hydration restores (viewport width, saved pane prefs): a
 * correction of the server-rendered default is not a user action and must not
 * animate, even under reduced motion (A-137).
 */
export function withoutTransitions<T>(flip: () => T): T {
  const root = document.documentElement
  root.classList.add('no-transitions')
  try {
    return flip()
  } finally {
    requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('no-transitions')))
  }
}

/** Re-resolve on OS scheme changes (for `system`) and on any html[data-appearance|data-theme] write. */
function subscribe(onChange: () => void): () => void {
  const mq = window.matchMedia('(prefers-color-scheme: dark)')
  const onScheme = () => { syncTheme(); onChange() }
  mq.addEventListener('change', onScheme)
  const mo = new MutationObserver(onChange)
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-appearance', 'data-theme'] })
  syncTheme()
  return () => { mq.removeEventListener('change', onScheme); mo.disconnect() }
}

// The server cannot see localStorage, so SSR (and therefore the hydration pass) renders light.
const serverTheme = (): Theme => 'light'

/** Effective theme (resolved from `system`) and a toggle that persists an explicit choice. */
export function useTheme() {
  // Client-side mounts read the real theme on their first render (no light flash);
  // the hydration pass uses the server snapshot so markup matches the SSR HTML.
  const theme = useSyncExternalStore(subscribe, resolve, serverTheme)
  // After hydration, correct a dark reload before the first paint: a layout-effect
  // re-render is synchronous, and outside hydration useSyncExternalStore reads `resolve`.
  const [, rerender] = useReducer((n: number) => n + 1, 0)
  useLayoutEffect(() => {
    if (theme !== resolve()) rerender()
  }, []) // mount-only: hydration correction
  const toggle = useCallback(() => {
    const next: Theme = resolve() === 'dark' ? 'light' : 'dark'
    try { localStorage.setItem(KEY, next) } catch { /* private mode */ }
    withoutTransitions(() => syncTheme(next))
  }, [])
  return { theme, toggle }
}
