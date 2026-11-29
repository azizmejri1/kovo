/** Built-in `json` auth adapter (W1-A): JSON API email+password login returning a cookie or bearer session. */
import type { CredentialAuthAdapter } from '../spi.ts'

export const jsonAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'json',
  description: 'JSON API email+password login returning a cookie or bearer session',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateJson(request),
} satisfies CredentialAuthAdapter)
