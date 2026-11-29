/** Built-in `form` auth adapter (W1-A): Hardened headless-Chromium HTML form login (CAPTCHA/MFA fail-closed). */
import type { CredentialAuthAdapter } from '../spi.ts'

export const formAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'form',
  description: 'Hardened headless-Chromium HTML form login (CAPTCHA/MFA fail-closed)',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateForm(request),
} satisfies CredentialAuthAdapter)
