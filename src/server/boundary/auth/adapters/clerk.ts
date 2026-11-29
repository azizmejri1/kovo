/** Built-in `clerk` auth adapter (W1-A): Clerk Frontend API sign-in with short-lived session refresh. */
import type { CredentialAuthAdapter } from '../spi.ts'

export const clerkAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'clerk',
  description: 'Clerk Frontend API sign-in with short-lived session refresh',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateClerk(request),
} satisfies CredentialAuthAdapter)
