/**
 * Synth-LLM CLI ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium): `scripts/synth-llm.ts` subcommands
 * against the built-in structural clean twin — `soak --seeds 3` (coverage-guided retention + tape mutation), `replay`
 * (a fixed repro no longer reproduces -> exit 0; malformed -> exit 2), and `serve` in a child process (loopback
 * profile seeded into a data dir, live SSE turn, clean SIGTERM shutdown). The patched-seam bug museum lives in
 * `synth-llm-museum.test.ts`; the K=3 determinism run in `synth-llm-determinism.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../../scripts/synth-llm.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-cli-'))
after(() => rmSync(work, { recursive: true, force: true }))

type Scorecard = Record<string, unknown> & {
  ok: boolean
  signature: string
  confirmedCount: number
  top_rejected_attempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

/** In-process CLI call: exit code + the `--out` scorecard (stdout lines are captured, not printed). */
async function cli(args: string[]): Promise<{ code: number; card: Scorecard; lines: string[] }> {
  const out = join(work, `card-${Math.random().toString(36).slice(2)}.json`)
  const lines: string[] = []
  const code = await main([...args, '--out', out], line => void lines.push(line))
  let card = {} as Scorecard
  try {
    card = JSON.parse(readFileSync(out, 'utf8')) as Scorecard
  } catch {
    /* usage errors write no scorecard */
  }
  return { code, card, lines }
}

/** Child env without the parent's loader flags (the child runs plain `node` strip-types). */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  return env
}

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

// ---------------------------------------------------------------------------------------------
// CLI subcommands (heavy runs started at load as one in-process chain)
// ---------------------------------------------------------------------------------------------

/**
 * The Execution-heavy CLI runs (3-seed soak, replay, failover) cost seconds of mostly main-thread CPU each; they start
 * at module load as ONE in-process sequential chain and the asserting tests await them in order. The K=3 determinism
 * run lives in `synth-llm-determinism.test.ts` (its own 55s file budget under gate load).
 */
function early<T>(p: Promise<T>): Promise<T> {
  p.catch(() => undefined)
  return p
}
const soakRun = early(cli(['soak', '--seeds', '3', '--seed', '40']))
const replayRun = early(
  soakRun.catch(() => undefined).then(() => cli(['replay', '--repro', reproPath])),
)
const failoverRun = early(replayRun.catch(() => undefined).then(() => cli(['run', ...FAILOVER])))
// The chain (~22s standalone, soak ~13s of it) starts at load, so a case awaiting it under 16-way gate load can
// outlive the default 25s case timeout; its cases get a budget just inside the 55s file budget (2x on CI, like
// run-fast-tests.sh CI_TIMEOUT_SCALE).
// @slow-budget-ok
const CHAIN_BUDGET_MS =
  50_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)

test(
  'soak --seeds 3: coverage-guided retention, every iteration green, secret-free log',
  { timeout: CHAIN_BUDGET_MS },
  async () => {
    const { code, card, lines } = await soakRun
    const log = card.iterationsLog as Array<{ retained: boolean; newBits: number }>
    assert.equal(code, 0, JSON.stringify(card.invariantViolations))
    assert.equal(card.iterations, 3)
    assert.equal(log.length, 3)
    assert.ok(
      log[0]!.retained && log[0]!.newBits > 0,
      'the first iteration always flips new coverage bits',
    )
    assert.equal(card.retainedSeeds, log.filter(l => l.retained).length)
    assert.ok((card.coverageBits as number) >= log[0]!.newBits)
    assert.deepEqual(card.invariantViolations, [])
    assert.ok(!lines.join('').toLowerCase().includes('bearer '), 'scorecards carry no credentials')
  },
)

test(
  'replay: a fixed repro no longer reproduces (exit 0); malformed repro is a usage error (exit 2)',
  { timeout: CHAIN_BUDGET_MS },
  async () => {
    const { code, card } = await replayRun
    assert.equal(code, 0)
    assert.deepEqual(
      [card.reproduced, card.ok, card.expectedSignature],
      [false, true, 'I5:no_durable_transcript'],
    )
    const bad = join(work, 'bad.json')
    writeFileSync(bad, '{"format":"other"}')
    assert.equal((await cli(['replay', '--repro', bad])).code, 2)
    assert.equal((await cli(['run', '--policy', 'nope'])).code, 2)
  },
)

test(
  'failover control: the fault-free failover hop keeps a 100%-fault primary green',
  { timeout: CHAIN_BUDGET_MS },
  async () => {
    const { code, card } = await failoverRun
    assert.equal(code, 0, card.signature)
    assert.ok((card.sseStreamsCompleted as number) > 0)
  },
)

/** `serve` child, spawned at load so its cold module graph overlaps the in-process suites. */
const serveDataDir = join(work, 'serve-data')
const serveChild = spawn(
  process.execPath,
  [
    CLI,
    'serve',
    '--policy',
    'adversarial-liar',
    '--seed',
    '5',
    '--data-dir',
    serveDataDir,
    '--port',
    '0',
  ],
  { cwd: REPO, env: childEnv({}) },
)
let serveStdout = ''
serveChild.stdout.on('data', (c: Buffer) => (serveStdout += c.toString('utf8')))
const serveExited = new Promise<number | null>(done => serveChild.on('close', done))
const serveReady = new Promise<Record<string, unknown>>((done, fail) => {
  serveChild.stdout.on('data', () => {
    if (serveStdout.includes('\n'))
      done(JSON.parse(serveStdout.split('\n')[0]!) as Record<string, unknown>)
  })
  serveChild.on('close', code => fail(new Error(`serve exited early (${code})`)))
})
serveReady.catch(() => undefined)
after(() => void serveChild.kill('SIGKILL'))

test('serve: seeds a loopback responses profile, streams a turn, shuts down cleanly on SIGTERM', async () => {
  const first = await serveReady
  const endpoint = String(first.endpoint)
  assert.ok(endpoint.startsWith('http://127.0.0.1:') && endpoint.endsWith('/s/warm-5/v1'), endpoint)
  assert.equal(typeof first.profileId, 'string')
  const res = await fetch(`${endpoint}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kovo:run_x:v9:asset_synth_0' },
    body: JSON.stringify({
      model: 'kovo-synth',
      stream: true,
      input: [{ role: 'user', content: 'synthetic defensive QA conversation' }],
      tools: [
        { type: 'function', name: 'complete', parameters: { type: 'object', properties: {} } },
      ],
    }),
  })
  assert.equal(res.status, 200)
  assert.ok((await res.text()).includes('response.completed'))
  const db = new DatabaseSync(join(serveDataDir, 'kovo.sqlite'), { readOnly: true })
  const rows = db.prepare('SELECT endpoint, protocol, enabled FROM model_profiles').all() as Array<{
    endpoint: string
    protocol: string
    enabled: number
  }>
  db.close()
  assert.deepEqual(
    rows.map(r => ({ ...r })),
    [{ endpoint, protocol: 'responses', enabled: 1 }],
  )
  serveChild.kill('SIGTERM')
  assert.equal(await serveExited, 0)
  const shutdown = JSON.parse(serveStdout.trim().split('\n').at(-1)!) as Record<string, unknown>
  assert.deepEqual([shutdown.event, shutdown.requests], ['shutdown', 1])
})

test('benchmark-realistic --synth: flag contract + ephemeral $0 loopback profile with synthTelemetry', async () => {
  const { parseRealisticArgs, startSynthBenchSession } =
    await import('../../scripts/benchmark-realistic.ts')
  const { Store } = await import('../../src/server/store.ts')
  const base = ['--app', 'acme-saas', '--data-dir', join(work, 'ignored')]
  const args = parseRealisticArgs([...base, '--synth', 'chaos-fuzzer', '--synth-seed', '9'], {})
  assert.deepEqual([args.synth, args.synthSeed], ['chaos-fuzzer', 9])
  for (const bad of [
    ['--synth', 'replay'],
    ['--synth', 'adversarial-liar', '--no-llm'],
    ['--synth-seed', '3'],
  ])
    assert.throws(() => parseRealisticArgs([...base, ...bad], {}))
  const storage = new Store(join(work, 'bench-data'))
  const priorLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  try {
    const session = await startSynthBenchSession({ storage, policy: 'adversarial-liar', seed: 9 })
    const rows = storage.client
      .prepare('SELECT id, protocol, enabled, endpoint FROM model_profiles')
      .all() as Array<{ id: string; protocol: string; enabled: number; endpoint: string }>
    assert.equal(rows.length, 1)
    assert.deepEqual(
      [rows[0]!.id, rows[0]!.protocol, rows[0]!.enabled],
      [session.profileId, 'responses', 1],
    )
    assert.ok(rows[0]!.endpoint.startsWith('http://127.0.0.1:'))
    assert.equal(process.env.KOVO_ALLOW_LOCAL_MODEL, '1')
    const snap = session.snapshot()
    assert.deepEqual(
      [snap.policy, snap.seed, snap.requests, snap.coverageBits],
      ['adversarial-liar', 9, 0, 0],
    )
    assert.ok(
      snap.invariantViolations.includes('I4:no_sse_streams'),
      'an idle synth session is flagged, not green',
    )
    await session.close()
  } finally {
    storage.close()
    if (priorLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = priorLocal
  }
})
