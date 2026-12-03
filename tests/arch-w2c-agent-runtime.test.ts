/**
 * Wave 2 stream W2-C — runtime/tools + runtime/agent module moves.
 *
 *  1. Pure `export *` shim retirement parity for the 5 moved flat modules.
 *  2. Scoped W2-C move-ledger entries (`runtime/tools/**`, `runtime/agent/**` only).
 *
 * The tool-surface SPI (`runtime/tools/spi.ts`, `catalog.ts`, `agent-tool-registry.ts`,
 * `exploiter-tools.ts`, `ptc-exploiter.ts`) and the agent-session SPI (`runtime/agent/spi.ts`,
 * `session-middleware.ts`) were deleted with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A);
 * their projection/middleware/engine cases (and move-ledger entries) were retired with them.
 *
 * Hermetic: no network, Docker, LLM, or harness storage.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const MOVED = [
  ['ptc-rpc', 'tools'], ['skills', 'tools'], ['agent-session', 'agent'], ['agent-prompts', 'agent'], ['agent-trace', 'agent'],
] as const

describe('5. Shim retirement (W4-D) for the 5 moved flat modules', () => {
  for (const [name, dir] of MOVED) {
    test(`src/server/${name}.ts D3=A shim is retired and the canonical module carries the runtime exports`, async () => {
      assert.equal(existsSync(join(REPO_ROOT, 'src/server', `${name}.ts`)), false, `${name}: flat D3=A shim must be deleted after W4-D`)
      const canonicalText = readFileSync(join(REPO_ROOT, `src/server/runtime/${dir}/${name}.ts`), 'utf8')
      assert.equal(/^export \* from '[^']+'\n?$/.test(canonicalText), false, `${name}: canonical module must be the real module`)
      const canonical = await import(`../src/server/runtime/${dir}/${name}.ts`) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0)
    })
  }
})

describe('6. Scoped W2-C move-ledger entries', () => {
  test('exactly the 5 runtime/tools + runtime/agent W2 moves, all resolvable and shim-expiring at W4-D', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    const mine = ledger.moves.filter(m => m.wave === 'W2' && (m.to.startsWith('src/server/runtime/tools/') || m.to.startsWith('src/server/runtime/agent/')))
    assert.deepEqual(
      mine.map(m => `${m.from}->${m.to}`).sort(),
      MOVED.map(([name, dir]) => `src/server/${name}.ts->src/server/runtime/${dir}/${name}.ts`).sort(),
    )
    for (const m of mine) {
      assert.equal(m.kind, 'move')
      assert.equal(m.shimExpiresWave, 'W4-D')
      assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
    }
  })
})
