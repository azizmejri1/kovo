/**
 * ORG-SIM Tier 2 — opt-in Docker gate: runs `scripts/org-in-a-box/run-org-in-a-box.sh` end to end (production
 * `kovo` image + `docker-proxy` EXEC=0 + real `kovo-worker` siblings + synthetic AcmeCloud org + $0 mock LLM) and
 * asserts its structured scorecard. Skipped unless `KOVO_ORG_SIM_DOCKER=1` (needs a Docker daemon), so the fast
 * hermetic gates stay Docker-free; the hermetic fixture contract lives in `tests/org-in-a-box-harness.test.ts`.
 *
 *   KOVO_ORG_SIM_DOCKER=1 node --test tests/e2e-org-in-a-box-docker.test.ts
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ENABLED = process.env.KOVO_ORG_SIM_DOCKER === '1'

interface Scorecard { ok: boolean; runId?: string; e2eSec: number; knownGaps?: string[]; checks: Array<{ name: string; pass: boolean; detail: string }> }

test('org-in-a-box Docker twin: production topology + Web-RPC white-box/auth scan + UI atlas + clean teardown', { skip: ENABLED ? false : 'set KOVO_ORG_SIM_DOCKER=1 (requires Docker)', timeout: 900_000 }, async t => {
  const outDir = mkdtempSync(join(tmpdir(), 'kovo-org-sim-test-'))
  t.after(() => { if (!process.env.KOVO_ORG_SIM_KEEP_OUT) rmSync(outDir, { recursive: true, force: true }) })
  const code = await new Promise<number>((resolve, reject) => {
    const child = spawn('bash', [join(ROOT, 'scripts', 'org-in-a-box', 'run-org-in-a-box.sh')], { cwd: ROOT, env: { ...process.env, ORG_SIM_OUT_DIR: outDir }, stdio: ['ignore', 'ignore', 'pipe'] })
    child.stderr.on('data', (c: Buffer) => { for (const line of c.toString('utf8').split('\n')) if (/^\s*(PASS|FAIL|GAP)\s|\[org-sim\] (PASS|FAIL)/.test(line)) t.diagnostic(line.trim()) })
    child.on('error', reject)
    child.on('close', c => resolve(c ?? 1))
  })
  let score: Scorecard
  try {
    score = JSON.parse(readFileSync(join(outDir, 'scorecard.json'), 'utf8')) as Scorecard
  } catch (err) {
    assert.fail(`runner exited ${code} before writing a scorecard (${err instanceof Error ? err.message : String(err)}); artifacts: ${outDir}`)
  }
  const failed = score.checks.filter(c => !c.pass).map(c => `${c.name}: ${c.detail}`)
  assert.deepEqual(failed, [], 'every org-in-a-box invariant passes')
  assert.equal(code, 0)
  assert.equal(score.ok, true)
  assert.ok(score.e2eSec <= 120, `E2E wall ${score.e2eSec}s <= 120s`)
})
