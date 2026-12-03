/**
 * Test fixture: a hermetic Kovo data dir holding a 4-profile failover chain, seeded through the real
 * `saveModelProfile` (so `kovo.sqlite` + `credentials/<credential_id>` match the product schema exactly):
 *
 *   OpenScale (350, enabled) -> Disabled (200, enabled = 0) -> Azure (250, enabled) -> OpenRouter (100, enabled)
 *
 * Every credential holds a clearly fake dummy secret (owner-only 0600); the OpenRouter one gets a trailing newline
 * on disk so readers must trim it. No connection check runs and no endpoint is ever contacted.
 */
import { appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'

export interface FailoverFixtureProfile {
  name: string
  endpoint: string
  model: string
  protocol: 'responses' | 'messages' | 'chat-completions'
  priority: number
  enabled: boolean
  contextWindow: number
  maxTokens: number
  thinkingLevel: 'off' | 'low' | 'medium' | 'high'
  roleAffinity: 'reasoning' | 'tactical' | 'fast' | 'any'
  inputCostPerMtok: number
  cachedInputCostPerMtok: number
  outputCostPerMtok: number
  secret: string
}

const dummySecret = (tag: string) => `kovo-dummy-${tag}-` + 'q'.repeat(12) + 'failoverfixture' + '7'.repeat(12)

export const FAILOVER_FIXTURE_PROFILES: readonly FailoverFixtureProfile[] = [
  { name: 'OpenScale', endpoint: 'https://api.openscale.example/v1', model: 'openscale/flash-1', protocol: 'chat-completions',
    priority: 350, enabled: true, contextWindow: 256_000, maxTokens: 8192, thinkingLevel: 'high', roleAffinity: 'reasoning',
    inputCostPerMtok: 0.2, cachedInputCostPerMtok: 0.02, outputCostPerMtok: 0.8, secret: dummySecret('openscale') },
  { name: 'Disabled', endpoint: 'https://api.disabled.example/v1', model: 'disabled/model-1', protocol: 'responses',
    priority: 200, enabled: false, contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
    inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 2, secret: dummySecret('disabled') },
  { name: 'Azure', endpoint: 'https://azure-fixture.example/openai/v1', model: 'azure/flash-2', protocol: 'responses',
    priority: 250, enabled: true, contextWindow: 200_000, maxTokens: 16_384, thinkingLevel: 'low', roleAffinity: 'tactical',
    inputCostPerMtok: 0.3, cachedInputCostPerMtok: 0.03, outputCostPerMtok: 1.2, secret: dummySecret('azure') },
  { name: 'OpenRouter', endpoint: 'https://openrouter.ai/api/v1', model: 'deepseek/deepseek-v4.1-flash-1017', protocol: 'responses',
    priority: 100, enabled: true, contextWindow: 1_048_576, maxTokens: 16_384, thinkingLevel: 'medium', roleAffinity: 'any',
    inputCostPerMtok: 0.15, cachedInputCostPerMtok: 0.003, outputCostPerMtok: 0.6, secret: dummySecret('openrouter') },
]

/** Enabled fixture profiles in the host failover order (priority DESC). */
export const FAILOVER_ENABLED_ORDER = FAILOVER_FIXTURE_PROFILES.filter(p => p.enabled).sort((a, b) => b.priority - a.priority)

export const FAILOVER_SECRETS: readonly string[] = FAILOVER_FIXTURE_PROFILES.map(p => p.secret)

/** Seeds the 4-profile chain into `dataDir`; returns name -> credential file path. */
export async function seedFailoverDataDir(dataDir: string): Promise<Record<string, string>> {
  const storage = new Store(dataDir, { autoRecover: false })
  const ids: Record<string, string> = {}
  try {
    for (const { secret, ...profile } of FAILOVER_FIXTURE_PROFILES) {
      const saved = await saveModelProfile({ ...profile, key: secret }, storage, { skipConnectionCheck: true })
      ids[profile.name] = saved.id
    }
  } finally {
    storage.close()
  }
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  const credPaths: Record<string, string> = {}
  try {
    for (const [name, id] of Object.entries(ids)) {
      const row = db.prepare('SELECT credential_id AS c FROM model_profiles WHERE id = ?').get(id) as { c: string }
      credPaths[name] = join(dataDir, 'credentials', row.c)
    }
  } finally {
    db.close()
  }
  appendFileSync(credPaths.OpenRouter, '\n')
  return credPaths
}
