/** Built-in `clerk_client` auth adapter (W1-A): Clerk __client cookie import with automatic session refresh. */
import type { CredentialAuthAdapter } from '../spi.ts'

export const clerkClientAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'clerk_client',
  description: 'Clerk __client cookie import with automatic session refresh',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateClerkClientCookie(request),
} satisfies CredentialAuthAdapter)
