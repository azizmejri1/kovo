/**
 * Auth adapter registry (W1-A, seam `auth`). Adding an adapter = `./adapters/<id>.ts` + a test +
 * one import line and one list entry below (<= 2 registry lines, `maxRegistryLines` in
 * `scripts/layer-map.json`).
 */
import type { AuthAdapter, AuthAdapterRegistry } from './spi.ts'
import { browserSessionAuthAdapter } from './adapters/browser-session.ts'
import { clerkClientAuthAdapter } from './adapters/clerk-client.ts'
import { clerkAuthAdapter } from './adapters/clerk.ts'
import { formAuthAdapter } from './adapters/form.ts'
import { jsonAuthAdapter } from './adapters/json.ts'
import { oidcAuthAdapter } from './adapters/oidc.ts'
import { supabaseAuthAdapter } from './adapters/supabase.ts'

/** Build an immutable registry; fails closed on empty/duplicate strategy ids. */
export function createAuthAdapterRegistry(adapters: readonly AuthAdapter[]): AuthAdapterRegistry {
  const byId = new Map<string, AuthAdapter>()
  for (const adapter of adapters) {
    if (typeof adapter.id !== 'string' || adapter.id.trim() === '' || adapter.id !== adapter.id.trim()) {
      throw new Error(`Auth adapter id must be a non-empty trimmed string (got ${JSON.stringify(adapter.id)}).`)
    }
    if (byId.has(adapter.id)) throw new Error(`Duplicate auth adapter id "${adapter.id}".`)
    byId.set(adapter.id, adapter)
  }
  const snapshot = [...byId.values()]
  return Object.freeze({
    get: (id: string) => byId.get(id),
    has: (id: string) => byId.has(id),
    ids: () => [...byId.keys()],
    with: (adapter: AuthAdapter) => createAuthAdapterRegistry([...snapshot, adapter]),
  })
}

/** Built-in persona auth strategies (one entry per adapter file). */
export const defaultAuthAdapterRegistry: AuthAdapterRegistry = createAuthAdapterRegistry([
  formAuthAdapter,
  jsonAuthAdapter,
  oidcAuthAdapter,
  clerkAuthAdapter,
  clerkClientAuthAdapter,
  supabaseAuthAdapter,
  browserSessionAuthAdapter,
])
