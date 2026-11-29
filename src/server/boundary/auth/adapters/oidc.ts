/** Built-in `oidc` auth adapter (W1-A): Cross-origin OIDC / SSO browser login through the scoped loopback proxy. */
import type { CredentialAuthAdapter } from '../spi.ts'

export const oidcAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'oidc',
  description: 'Cross-origin OIDC / SSO browser login through the scoped loopback proxy',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateOidc(request),
} satisfies CredentialAuthAdapter)
