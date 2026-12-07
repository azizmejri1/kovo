/**
 * Synth-LLM CLI determinism ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium): `scripts/synth-llm.ts run
 * --verify-determinism 3` against the built-in structural clean twin must produce K/K byte-identical choice-tape
 * SHA-256 with 0 confirmed. Split out of `synth-llm-cli.test.ts` so the K=3 Execution child gets its own 55s file
 * budget instead of contending with that file's in-process soak/replay/failover chain under gate load.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-det-'))
after(() => rmSync(work, { recursive: true, force: true }))

type Scorecard = Record<string, unknown> & {
  ok: boolean
  confirmedCount: number
  top_rejected_attempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

/** Child env without the parent's loader flags (the child runs plain `node` strip-types). */
function childEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  return env
}

/** REAL-CLI child run: exit code + the `--out` scorecard. */
function cliChild(args: readonly string[]): Promise<{ code: number; card: Scorecard }> {
  const out = join(work, `card-${Math.random().toString(36).slice(2)}.json`)
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [CLI, ...args, '--out', out], {
      cwd: REPO,
      env: childEnv(),
      stdio: ['ignore', 'ignore', 'ignore'],
    })
    child.on('error', fail)
    child.on('close', code => {
      let card = {} as Scorecard
      try {
        card = JSON.parse(readFileSync(out, 'utf8')) as Scorecard
      } catch {
        /* a crashed child writes no scorecard; the exit-code assert reports it */
      }
      done({ code: code ?? -1, card })
    })
  })
}

// K=3 full Execution runs in one child (~13s standalone). It owns this whole file, so its case budget sits just
// inside the 55s file budget; CI doubles both (run-fast-tests.sh CI_TIMEOUT_SCALE).
const DETERMINISM_BUDGET_MS =
  52_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
test(
  'run --verify-determinism 3: K/K byte-identical tape SHA-256, 0 confirmed, invariants green',
  { timeout: DETERMINISM_BUDGET_MS },
  async () => {
    const { code, card } = await cliChild([
      'run',
      ...['--policy', 'adversarial-liar', '--seed', '3'],
      '--verify-determinism',
      '3',
    ])
    const det = card.determinism as { runs: number; identical: boolean; tapeSha256: string[] }
    assert.equal(code, 0, JSON.stringify({ ...card, top_rejected_attempts: undefined }))
    assert.deepEqual([det.runs, det.identical, det.tapeSha256.length], [3, true, 1])
    assert.equal(card.ok, true)
    assert.equal(card.confirmedCount, 0)
    assert.deepEqual(card.invariantViolations, [])
    assert.ok((card.coverageBits as number) > 10, 'coverage bits must be non-trivial')
    assert.ok(
      card.top_rejected_attempts.length > 0,
      'clean-twin liar must leave structured rejections',
    )
    assert.equal(card.minimalRepro, null)
  },
)
