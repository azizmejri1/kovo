/** Built-in `supabase` auth adapter (W1-A): Supabase GoTrue password grant (hosted or self-hosted). */
import type { CredentialAuthAdapter } from '../spi.ts'

export const supabaseAuthAdapter: CredentialAuthAdapter = Object.freeze({
  id: 'supabase',
  description: 'Supabase GoTrue password grant (hosted or self-hosted)',
  requestKind: 'credential',
  authenticate: (request, context) => context.host.authenticateSupabase(request),
} satisfies CredentialAuthAdapter)
