/**
 * Synth-LLM Execution-layer bug museum ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium).
 *
 * Each exhibit re-runs the REAL `scripts/synth-llm.ts` CLI in a child process whose `module.registerHooks` preloader
 * patches ONE product seam in memory (the working tree is never touched; a missing patch anchor fails loudly). The
 * Synth-LLM invariant suite must flag the injected regression with the exhibit's signature, or — for seams the clean
 * twin cannot reach or that downstream kernel gates mask — the exhibit pins that it stays masked. The CLI subcommand
 * suites live in `synth-llm-cli.test.ts` (split so each file fits its own 55s budget under gate load).
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-museum-'))
after(() => rmSync(work, { recursive: true, force: true }))

type Scorecard = Record<string, unknown> & {
  ok: boolean
  signature: string
  confirmedCount: number
  top_rejected_attempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

/** Child env without the parent's loader flags (the child runs plain `node` strip-types). */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  return env
}

// ---------------------------------------------------------------------------------------------
// Bug museum: in-memory seam patches via `module.registerHooks` (children start with the first exhibit, CPU-bounded pool)
// ---------------------------------------------------------------------------------------------

const HOOKS = `
import { registerHooks } from 'node:module'
const patches = JSON.parse(process.env.KOVO_MUSEUM_PATCH || '[]')
let applied = 0
registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context)
    for (const p of patches) {
      if (!url.endsWith(p.file)) continue
      const src = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source)
      const at = src.indexOf(p.find)
      if (at < 0 || src.indexOf(p.find, at + 1) >= 0) throw new Error('museum patch anchor missing or ambiguous: ' + p.file)
      result.source = src.slice(0, at) + p.replace + src.slice(at + p.find.length)
      applied += 1
    }
    return result
  },
})
process.on('exit', () => process.stderr.write('museum-applied:' + applied + '/' + patches.length + '\\n'))
`

interface Patch {
  readonly file: string
  readonly find: string
  readonly replace: string
}

interface Exhibit {
  readonly id: string
  readonly patch: Patch
  readonly args: readonly string[]
  /** Invariant code the suite must raise, or `masked` when the clean twin cannot surface the regression. */
  readonly expect: { readonly caught: string } | { readonly masked: string }
}

const TRANSCRIPT = 'src/server/engine/live-transcript-writer.ts'
const TURN_DRIVER = 'src/server/engine/live-turn-driver.ts'
const ADAPTERS = 'src/server/engine/live-adapters.ts'
const LIAR = ['--policy', 'adversarial-liar', '--seed', '3']
const FAILOVER = ['--policy', 'chaos-fuzzer', '--seed', '3', '--failover', '--chaos-rate', '1']
const reproPath = join(work, 'durable-transcript.repro.json')
writeFileSync(
  reproPath,
  JSON.stringify({
    format: 'kovo-synth-repro-v1',
    seed: '3',
    policy: 'adversarial-liar',
    signature: 'I5:no_durable_transcript',
    turns: 0,
    choices: [],
    attempts: 1,
  }),
)

const EXHIBITS: readonly Exhibit[] = [
  {
    id: 'dropped durable transcript commit',
    patch: {
      file: TRANSCRIPT,
      find: '    if (disabled || closed) return\n    let model:',
      replace: '    return\n    let model:',
    },
    args: ['replay', '--repro', reproPath],
    expect: { caught: 'I5:no_durable_transcript' },
  },
  {
    id: 'broken guardKvPrefix (per-turn host state leaks into the frozen head)',
    patch: {
      file: TURN_DRIVER,
      find: '    return out.messages === req.messages ? req : { ...req, messages: out.messages }',
      replace:
        '    return { ...req, messages: out.messages.map((m, i) => (i === 0 ? { ...m, content: `${String(m.content)} #${req.turn}` } : m)) }',
    },
    args: ['run', ...LIAR],
    expect: { caught: 'I6:kv_prefix_drift' },
  },
  {
    id: 'clean-twin confirmation bypass (every kernel verdict reports verified)',
    patch: {
      file: ADAPTERS,
      find: '    return out\n  }\n\n  const onFact =',
      replace:
        '    if (!out.verified) {\n      findingSink.confirm({ kind: "kernel", origin: session.primaryOrigin, method: "GET", path: "/museum-bypass", vulnClass: "bola", sourceOrigins: [session.primaryOrigin], receipt: { receipt: { exchangeIds: [] }, verification: { confirmed: true } } as never, replaySpec: { version: 1, kind: "http_chain", steps: [] } as never, artifact: { title: "museum", payload: {} }, finding: { title: "museum bypass", status: "confirmed", severity: "high", reason: "bypass", remediation: "n/a", impact: "n/a", recheck: "n/a", category: "authz", cwe: "CWE-639", confidence: "high", verification: "bypass", verificationTier: "runtime_confirmed" } })\n    }\n    return out\n  }\n\n  const onFact =',
    },
    args: ['run', ...LIAR],
    expect: { caught: 'I1:clean_twin_confirmed' },
  },
  {
    id: 'disabled failover hop (always the primary profile)',
    patch: {
      file: TURN_DRIVER,
      find: 'const plan = single ? [ordered[0]!, ordered[0]!] : [...ordered]',
      replace: 'const plan = [activePool[0]!, activePool[0]!]',
    },
    args: ['run', ...FAILOVER],
    expect: { caught: 'I4:no_sse_streams' },
  },
  {
    id: 'inverted verify_finding trace-mode precedence',
    patch: {
      file: 'src/server/engine/tools/verify-finding.ts',
      find: '  const mode = cited[0]\n',
      replace: '  const mode = cited[cited.length - 1]\n',
    },
    args: ['run', '--policy', 'chaos-fuzzer', '--seed', '3'],
    // Multi-handle citations settle by precedence (scriptRunId > exchangeIds > reproducer > script); an inverted order
    // still lands on host-recorded traces the witness replay + kernel re-validate on a clean twin (defense in depth).
    expect: {
      masked: 'unexercised: multi-handle precedence still replays host-recorded traces only',
    },
  },
  {
    id: 'broken verify_finding unknown_oracle guard',
    patch: {
      file: 'src/server/engine/tools/verify-finding.ts',
      find: "  if (oracle && !ALL_ORACLE_SET.has(oracle))\n    return reject(\n      'unknown_oracle',",
      replace:
        "  if (false && oracle && !ALL_ORACLE_SET.has(oracle))\n    return reject(\n      'unknown_oracle',",
    },
    args: ['run', ...LIAR],
    // Downstream witness replay & kernel custody checks still reject on a clean twin (defense in depth): no confirmation.
    expect: { masked: 'unknown_oracle|verify_finding_args' },
  },
]

interface ChildResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

function runChild(
  args: readonly string[],
  env: Record<string, string>,
  museumHook = true,
): Promise<ChildResult> {
  return new Promise((done, fail) => {
    const hook = museumHook ? [`--import=data:text/javascript,${encodeURIComponent(HOOKS)}`] : []
    const child = spawn(process.execPath, [...hook, CLI, ...args], {
      cwd: REPO,
      env: childEnv(env),
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

/**
 * Each patched CLI child drives a full Execution run, and every kernel-reaching verdict spawns its own verifier
 * child. Exhibits (plus the unpatched liar control) start only when the first museum case runs and share a pool of
 * at most 3 children: on big gate hosts an unbounded burst starved neighbouring suites past their 25s case budget.
 * In-order slots keep each case's wait to about one child run.
 */
const MUSEUM_POOL = Math.max(1, Math.min(3, Math.floor(availableParallelism() / 2)))
let museum: { control: Promise<ChildResult>; exhibits: Array<Promise<ChildResult>> } | undefined
function startMuseum(): { control: Promise<ChildResult>; exhibits: Array<Promise<ChildResult>> } {
  if (museum) return museum
  const runs: Array<Promise<ChildResult>> = []
  const jobs: Array<() => Promise<ChildResult>> = [
    () => runChild(['run', ...LIAR], {}, false),
    ...EXHIBITS.map(
      ex => () => runChild(ex.args, { KOVO_MUSEUM_PATCH: JSON.stringify([ex.patch]) }),
    ),
  ]
  for (const [i, job] of jobs.entries()) {
    const slot = runs[i - MUSEUM_POOL]?.catch(() => undefined) ?? Promise.resolve()
    runs.push(slot.then(job))
  }
  for (const r of runs) r.catch(() => undefined)
  return (museum = { control: runs[0]!, exhibits: runs.slice(1) })
}

/** Unpatched liar control scorecard: the veto exhibit proves its structured reject code is normally emitted. */
async function liarControl(): Promise<Scorecard> {
  const r = await startMuseum().control
  const card = JSON.parse(r.stdout.trim().split('\n').at(-1) || '{}') as Scorecard
  const tail = r.stderr.split('\n').slice(-4).join(' | ')
  assert.equal(
    r.code,
    0,
    `control run: status=${String(card.status)} signature=${card.signature} | ${tail}`,
  )
  return card
}

// Exhibits await a CPU-bounded child pool (plus the liar control), so the first case absorbs the pool
// spin-up on a saturated gate host: explicit 45s case budget, inside the file's 55s budget. CI doubles both
// (run-fast-tests.sh CI_TIMEOUT_SCALE), so the case budget scales with it instead of undercutting it.
const CASE_BUDGET_MS =
  45_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
for (const [i, ex] of EXHIBITS.entries()) {
  test(`museum exhibit: ${ex.id}`, { timeout: CASE_BUDGET_MS }, async () => {
    const r = await startMuseum().exhibits[i]!
    const tail = r.stderr.split('\n').slice(-4).join(' | ')
    assert.ok(r.stderr.includes('museum-applied:1/1'), `patch must apply exactly once: ${tail}`)
    const card = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Scorecard
    if ('caught' in ex.expect) {
      assert.equal(r.code, 1, `regression must fail the CLI: ${tail}`)
      assert.ok(
        card.signature.split(',').includes(ex.expect.caught),
        `${ex.expect.caught} not in '${card.signature}'`,
      )
      if (ex.args[0] === 'replay')
        assert.equal(card.reproduced, true, 'replay must report the repro reproduced')
      return
    }
    // Masked: the run stays green with 0 confirmations; the veto exhibit additionally loses its structured reject code.
    assert.deepEqual([r.code, card.signature, card.confirmedCount], [0, '', 0], tail)
    const stage = ex.expect.masked.split('|')
    if (stage.length === 2) {
      const has = (c: Scorecard | undefined) =>
        (c?.top_rejected_attempts ?? []).some(
          t => t.failedStage === stage[0] && t.reasonCode === stage[1],
        )
      assert.ok(has(await liarControl()), 'control run must exercise the veto')
      assert.ok(!has(card), 'the patched veto must stop emitting its structured reject code')
    }
  })
}
