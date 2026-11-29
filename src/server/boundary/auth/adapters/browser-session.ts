/**
 * Built-in `browser_session` auth adapter (W1-A): refreshes a captured browser session in a hardened
 * Chromium context. Prefers the configured `verifyOrigin` only when it is exactly one of the
 * persona's allowlisted origins; otherwise falls back to the default target origin.
 */
import type { BrowserSessionAuthAdapter, BrowserSessionAuthRequest } from '../spi.ts'

function preferredVerifyOrigin(request: BrowserSessionAuthRequest): string | null {
  const verifyOrigin = request.config.verifyOrigin
  if (typeof verifyOrigin !== 'string' || !verifyOrigin.trim()) return null
  try {
    const normalizedVerify = new URL(verifyOrigin.trim()).origin
    for (const allowed of request.persona.originAllowlist) {
      try { if (new URL(allowed).origin === normalizedVerify) return normalizedVerify } catch { /* ignore malformed entry */ }
    }
  } catch { /* fallback to the default target origin */ }
  return null
}

export const browserSessionAuthAdapter: BrowserSessionAuthAdapter = Object.freeze({
  id: 'browser_session',
  description: 'Captured browser-session refresh in a hardened, scope-guarded Chromium context',
  requestKind: 'browser_session',
  authenticate: (request, context) =>
    context.host.authenticateBrowserSession(request, preferredVerifyOrigin(request) ?? request.defaultTargetOrigin),
} satisfies BrowserSessionAuthAdapter)
