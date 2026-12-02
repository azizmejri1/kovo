/**
 * Test fixture: seed one enabled model profile into a Kovo data dir.
 *
 * Web-UI scans fail closed without an enabled model profile (`MODEL_REQUIRED`), so UI suites that
 * drive "Start run" / "Approve & start" seed an inert loopback profile first. The endpoint points at
 * the discard port on 127.0.0.1 (connection refused, zero external egress) and the connection check
 * is skipped, so no LLM is ever contacted at seed time.
 */
import { randomUUID } from 'node:crypto'
import { deleteModelProfile, saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'

export const INERT_MODEL_ENDPOINT = 'http://127.0.0.1:9/v1'

export async function seedEnabledModelProfile(
  target: string | Store,
  overrides: { name?: string; endpoint?: string; enabled?: boolean } = {},
): Promise<string> {
  const storage = typeof target === 'string' ? new Store(target) : target
  const previousAllowLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  try {
    const saved = await saveModelProfile({
      name: overrides.name ?? 'Test fixture model',
      endpoint: overrides.endpoint ?? INERT_MODEL_ENDPOINT,
      model: 'kovo-test-fixture',
      protocol: 'responses',
      key: `sk-fixture-${randomUUID().replace(/-/g, '')}`,
      priority: 100,
      enabled: overrides.enabled ?? true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'medium',
      roleAffinity: 'any',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    return saved.id
  } finally {
    if (previousAllowLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = previousAllowLocal
    if (typeof target === 'string') storage.close()
  }
}

/** Remove a seeded fixture profile (suites that later assert the no-model empty state). */
export function removeModelProfile(dataDir: string, profileId: string): void {
  const storage = new Store(dataDir)
  try {
    deleteModelProfile(profileId, storage)
  } finally {
    storage.close()
  }
}
