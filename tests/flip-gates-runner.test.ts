/**
 * Contract for `scripts/verify-flip-gates.sh`, the one-shot runner for the AGENTS.md
 * "Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)":
 *   - the script is executable and `bash -n` clean;
 *   - `--dry-run` prints one JSON verdict (kovo.flip-gates.v1) with the exact plan and null measured fields, runs nothing;
 *   - `--with-v10-flags` exports every gated flag into every leg, and the baseline explicitly UNSETS them (`env -u`)
 *     even when the caller's shell exports them;
 *   - the README `docker-compose.yml` still pins `EXEC: "0"` on docker-proxy and mounts no docker.sock on `kovo`;
 *   - `--rescore` turns saved TAP / org-sim artifacts into the per-invariant verdict, failing closed (ordered section
 *     attribution, missing Chromium, unforwarded v10 flags, missing Docker).
 *   - the kernel post-review backstop (`check-kernel-review.ts --fail-on-pending`) fails the verdict closed when the
 *     scanned repo has an open `Post-review: pending <review-id>`.
 * Hermetic: no suites, no Docker, no network; every case spawns the script in --dry-run or --rescore mode.
 * Git-hermetic: the backstop's history scan never reads the live checkout. Every spawn strips ambient `GIT_*` and
 * points standard `GIT_DIR`/`GIT_WORK_TREE` at a temp fixture repo (default: one clean commit), so an unrelated open
 * post-review on the developer's branch or `main` cannot flip these cases. The real, unmodified checker still runs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'verify-flip-gates.sh')
const E2E_SUITE = join(ROOT, 'tests', 'ui', 'e2e-v9-realistic-blackbox.test.ts')
const FLAGS = ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V9_BROWSER_DISCOVERY'] as const
const L1_INVARIANTS = ['durableTranscriptOk', 'phase0CompletedOk', 'multiOriginOk', 'tarpitQuarantineOk'] as const
const L2_INVARIANTS = ['dockerProxyExecZero', 'noDockerSockOnKovo', 'webRpcOk'] as const

type Json = Record<string, any>

const scratch: string[] = []
test.after(() => { for (const d of scratch) rmSync(d, { recursive: true, force: true }) })
const tempDir = (): string => { const d = mkdtempSync(join(tmpdir(), 'kovo-flip-gates-')); scratch.push(d); return d }

/** Temp git repo whose history is exactly `messages` (oldest first, empty commits); no hooks, signing, or user config. */
function gitFixture(messages: string[]): string {
  const dir = tempDir()
  const env: NodeJS.ProcessEnv = { ...hermeticGitEnv(), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
  const git = (args: string[]): void => {
    const r = spawnSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', '-c', 'user.name=fixture',
      '-c', 'user.email=fixture@example.invalid', ...args], { cwd: dir, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args[0]}: ${r.stderr}`)
  }
  git(['init', '-q'])
  for (const m of messages) git(['commit', '-q', '--allow-empty', '-m', m])
  return dir
}

/** process.env minus every ambient GIT_* (e.g. GIT_DIR exported by a hook running this suite). */
function hermeticGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of Object.keys(env)) if (k.startsWith('GIT_')) delete env[k]
  return env
}

let cleanRepo: string | null = null
/** One clean commit, zero post-reviews: the default history every spawn of the runner scans. */
const cleanGitRepo = (): string => (cleanRepo ??= gitFixture(['chore: flip-gates fixture root']))

function baseEnv(extra: Record<string, string> = {}, gitRepo: string = cleanGitRepo()): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...hermeticGitEnv(), GIT_DIR: join(gitRepo, '.git'), GIT_WORK_TREE: gitRepo, ...extra }
  for (const f of FLAGS) if (!(f in extra)) delete env[f]
  return env
}

function run(args: string[], env: NodeJS.ProcessEnv = baseEnv()): { status: number | null; json: Json | null; stdout: string; stderr: string; ms: number } {
  const start = Date.now()
  const r = spawnSync('bash', [SCRIPT, ...args], { cwd: ROOT, env, encoding: 'utf8', timeout: 30_000 })
  const lines = r.stdout.split('\n').filter(Boolean)
  let json: Json | null = null
  try { json = lines.length === 1 ? JSON.parse(lines[0]!) as Json : null } catch { json = null }
  return { status: r.status, json, stdout: r.stdout, stderr: r.stderr, ms: Date.now() - start }
}

/** Text slice of one top-level compose service block (independent of the runner's own YAML reader). */
function serviceBlock(compose: string, name: string): string {
  const lines = compose.split('\n')
  const start = lines.findIndex(l => l === `  ${name}:`)
  assert.ok(start >= 0, `service ${name} present`)
  const end = lines.findIndex((l, i) => i > start && /^ {0,2}\S/.test(l))
  return lines.slice(start, end < 0 ? undefined : end).filter(l => !l.trimStart().startsWith('#')).join('\n')
}

// ---- static script hygiene ----------------------------------------------------------------------------------

test('verify-flip-gates.sh is executable and bash -n clean', () => {
  accessSync(SCRIPT, constants.X_OK)
  const r = spawnSync('bash', ['-n', SCRIPT], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.ok(readFileSync(SCRIPT, 'utf8').includes('set -euo pipefail'))
})

test('bad arguments exit 2 without running anything', () => {
  assert.equal(run(['--bogus']).status, 2)
  assert.equal(run(['--out']).status, 2)
  assert.equal(run(['--dry-run', '--rescore', tempDir()]).status, 2)
  assert.equal(run(['--rescore', join(tempDir(), 'missing')]).status, 2, 'rescore of a non-artifact dir is refused')
})

// ---- --dry-run schema ---------------------------------------------------------------------------------------

test('--dry-run prints one kovo.flip-gates.v1 JSON plan with null measured fields and exits 0 fast', () => {
  const r = run(['--dry-run'])
  assert.equal(r.status, 0, r.stderr)
  assert.ok(r.ms < 10_000, `dry-run must stay fast, took ${r.ms}ms`)
  const j = r.json
  assert.ok(j, `stdout must be exactly one JSON line, got: ${r.stdout.slice(0, 200)}`)
  assert.equal(j.schema, 'kovo.flip-gates.v1')
  assert.equal(j.dryRun, true)
  assert.equal(j.passed, null)
  assert.deepEqual(j.layers, ['layer1', 'layer2'], 'no layer flag = both layers')
  assert.equal(j.withV10Flags, false)
  assert.deepEqual(Object.keys(j.flags).sort(), [...FLAGS].sort())
  for (const f of FLAGS) assert.equal(typeof j.flagsReadBySrc[f], 'boolean')
  assert.ok(Array.isArray(j.unwiredFlags))
  assert.ok(!existsSync(j.artifacts), 'dry-run never creates an artifact dir')

  for (const k of ['passed', ...L1_INVARIANTS]) assert.ok(k in j.layer1 && j.layer1[k] === null, `layer1.${k} present and null`)
  for (const k of ['passed', ...L2_INVARIANTS]) assert.ok(k in j.layer2 && j.layer2[k] === null, `layer2.${k} present and null`)

  const l1 = j.plan.layer1.commands as string[]
  assert.equal(l1[0], 'npm run build', 'the Workflow UI leg needs a fresh production bundle')
  for (const suite of ['tests/v9-phase0-and-multi-origin.test.ts', 'tests/v9-durable-transcript.test.ts', 'tests/ui/e2e-v9-realistic-blackbox.test.ts']) {
    assert.ok(l1.some(c => c.includes(`node --test --test-reporter=tap`) && c.endsWith(suite)), `layer1 runs ${suite}`)
    assert.ok(existsSync(join(ROOT, suite)), `${suite} exists`)
  }
  const l2 = j.plan.layer2.commands as string[]
  assert.ok(l2.some(c => c.endsWith('bash scripts/org-in-a-box/run-org-in-a-box.sh')), 'layer2 drives the org-sim Web-RPC twin')
  assert.ok(existsSync(join(ROOT, 'scripts/org-in-a-box/run-org-in-a-box.sh')))
  assert.ok((j.plan.layer1.invariants as string[]).includes('turnsUsed > 0 => durableTranscriptTurns > 0'))
  assert.ok((j.plan.layer2.invariants as string[]).includes('docker-proxy EXEC: "0"'))
})

test('layer selection and leg options shape the plan', () => {
  const l1 = run(['--dry-run', '--layer1', '--skip-build']).json!
  assert.deepEqual(l1.layers, ['layer1'])
  assert.ok(!('layer2' in l1) && !('layer2' in l1.plan), 'layer2 omitted when only --layer1 is selected')
  assert.ok(!(l1.plan.layer1.commands as string[]).includes('npm run build'), '--skip-build reuses the existing bundle')
  const l2 = run(['--dry-run', '--layer2', '--skip-org-ui']).json!
  assert.deepEqual(l2.layers, ['layer2'])
  assert.ok(!('layer1' in l2))
  assert.ok((l2.plan.layer2.commands as string[]).some(c => c.endsWith('run-org-in-a-box.sh --skip-ui')))
})

// ---- --with-v10-flags env propagation -----------------------------------------------------------------------

test('--with-v10-flags exports every gated flag into every executed leg', () => {
  const j = run(['--dry-run', '--with-v10-flags']).json!
  assert.equal(j.withV10Flags, true)
  for (const f of FLAGS) assert.equal(j.flags[f], '1')
  const legs = [...j.plan.layer1.commands, ...j.plan.layer2.commands].filter((c: string) => c.startsWith('env '))
  assert.equal(legs.length, 4, '2 unit suites + E2E + org-sim run under the flag env')
  for (const c of legs) for (const f of FLAGS) {
    assert.ok(c.includes(` ${f}=1 `), `${f}=1 propagated into: ${c}`)
    assert.ok(!c.includes(`-u ${f}`), `${f} not unset when flipped`)
  }
  assert.equal(j.layer2.v10FlagsForwarded, j.staticTopology.orgSimForwardsV10Flags,
    'dry-run already reports whether the org-sim compose file forwards the flags into the kovo container')
})

test('the default-path baseline unsets ambient flags instead of inheriting them', () => {
  const ambient = Object.fromEntries(FLAGS.map(f => [f, '1']))
  const j = run(['--dry-run'], baseEnv(ambient)).json!
  assert.equal(j.withV10Flags, false)
  for (const f of FLAGS) assert.equal(j.flags[f], null)
  const legs = [...j.plan.layer1.commands, ...j.plan.layer2.commands].filter((c: string) => c.startsWith('env '))
  assert.equal(legs.length, 4)
  for (const c of legs) for (const f of FLAGS) {
    assert.ok(c.includes(`-u ${f}`), `${f} explicitly unset in: ${c}`)
    assert.ok(!c.includes(`${f}=1`), `${f}=1 must not leak into the baseline: ${c}`)
  }
  assert.equal(j.layer2.v10FlagsForwarded, null, 'flag forwarding is not a baseline requirement')
})

// ---- README compose topology --------------------------------------------------------------------------------

test('README docker-compose.yml keeps EXEC "0" on docker-proxy and no docker.sock on kovo', () => {
  const compose = readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8')
  const proxy = serviceBlock(compose, 'docker-proxy')
  const kovo = serviceBlock(compose, 'kovo')
  assert.ok(proxy.includes('      EXEC: "0"'), 'docker-proxy must deny the exec API')
  assert.ok(proxy.includes('/var/run/docker.sock:/var/run/docker.sock:ro'), 'only the proxy holds the (read-only) socket')
  assert.ok(!kovo.includes('docker.sock'), 'kovo must never mount docker.sock')
  assert.ok(kovo.includes('DOCKER_HOST: tcp://docker-proxy:2375'), 'kovo reaches Docker only through docker-proxy')

  const s = run(['--dry-run', '--layer2']).json!.staticTopology
  assert.equal(s.readme.ok, true, `runner's static README topology check: ${JSON.stringify(s.readme)}`)
  for (const k of ['execZero', 'noDockerSockOnKovo', 'dockerSockOnlyOnProxy', 'dockerHostIsProxy', 'socketNetInternal']) assert.equal(s.readme[k], true, k)
  assert.equal(s.orgSim.ok, true, 'the org-sim twin keeps the same proxy topology')
  assert.equal(s.proxyEnvParity, true, 'org-sim docker-proxy env must equal the README docker-proxy env')
})

test('a compose file that mounts docker.sock on kovo or enables EXEC fails the static check', () => {
  const dir = tempDir()
  mkdirSync(join(dir, 'scripts', 'org-in-a-box'), { recursive: true })
  // Re-root a copy of the runner on a tampered README compose (and the real org-sim compose) via --rescore of an empty run.
  const tampered = readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8')
    .replace('      EXEC: "0"', '      EXEC: "1"')
    .replace('      - kovo_data:/data\n', '      - kovo_data:/data\n      - /var/run/docker.sock:/var/run/docker.sock\n')
  writeFileSync(join(dir, 'docker-compose.yml'), tampered)
  writeFileSync(join(dir, 'scripts', 'org-in-a-box', 'compose.org-in-a-box.yml'), readFileSync(join(ROOT, 'scripts/org-in-a-box/compose.org-in-a-box.yml')))
  mkdirSync(join(dir, 'src', 'server'), { recursive: true })
  writeFileSync(join(dir, 'scripts', 'verify-flip-gates.sh'), readFileSync(SCRIPT), { mode: 0o755 })
  const r = spawnSync('bash', [join(dir, 'scripts', 'verify-flip-gates.sh'), '--dry-run', '--layer2'], { cwd: dir, env: baseEnv(), encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const s = JSON.parse(r.stdout).staticTopology
  assert.equal(s.readme.execZero, false)
  assert.equal(s.readme.noDockerSockOnKovo, false)
  assert.equal(s.readme.dockerSockOnlyOnProxy, false)
  assert.equal(s.readme.ok, false)
  assert.equal(s.proxyEnvParity, false)
})

// ---- --rescore: Layer 1 verdict attribution -----------------------------------------------------------------

const passTap = (pass: number) => `TAP version 13\nok 1 - suite\n1..1\n# tests ${pass}\n# pass ${pass}\n# fail 0\n# cancelled 0\n`
const failTap = (msg: string) => `TAP version 13\nnot ok 1 - suite\n  ---\n  error: '${msg}'\n  ...\n1..1\n# tests 1\n# pass 0\n# fail 1\n# cancelled 0\n`
const E2E_NAME = 'Layer 1: hostile multi-origin black-box v9 run -> durable transcript -> Workflow UI'

function e2eTap(opts: { ok: boolean; diags: string[]; error?: string; failLine?: number }): string {
  const head = `TAP version 13\n# Subtest: ${E2E_NAME}\n${opts.ok ? 'ok' : 'not ok'} 1 - ${E2E_NAME}\n  ---\n  duration_ms: 1\n  location: '${E2E_SUITE}:254:1'\n`
  const err = opts.ok ? '' : `  failureType: 'testCodeFailure'\n  error: '${opts.error}'\n  code: 'ERR_ASSERTION'\n  stack: |-\n    TestContext.<anonymous> (file://${E2E_SUITE}:${opts.failLine}:10)\n    async Test.run (node:internal/test_runner/test:1409:7)\n`
  return `${head}${err}  ...\n${opts.diags.map(d => `# ${d}`).join('\n')}\n1..1\n# tests 1\n# pass ${opts.ok ? 1 : 0}\n# fail ${opts.ok ? 0 : 1}\n# cancelled 0\n`
}

function layer1Artifacts(e2e: string, rcs: { unit1?: number; e2e: number }): string {
  const dir = tempDir()
  mkdirSync(join(dir, 'layer1'))
  writeFileSync(join(dir, 'layer1', 'unit0.tap'), passTap(10))
  writeFileSync(join(dir, 'layer1', 'unit1.tap'), rcs.unit1 ? failTap('expected >= 3 onTurn records, got 0') : passTap(4))
  writeFileSync(join(dir, 'layer1', 'e2e.tap'), e2e)
  writeFileSync(join(dir, 'exit-codes'), `L1_RCS=build=0 unit0=0 unit1=${rcs.unit1 ?? 0} e2e=${rcs.e2e}\nL2_RC=\nL2_PREREQ=\n`)
  return dir
}

/** First assertion line inside the E2E's `// <n>.` section, so attribution tracks the live suite layout. */
function lineInSection(n: number): number {
  const idx = readFileSync(E2E_SUITE, 'utf8').split('\n').findIndex(l => l.trimStart().startsWith(`// ${n}. `))
  assert.ok(idx >= 0, `E2E suite still numbers section ${n}`)
  return idx + 2
}

test('rescore: a fully passing Layer 1 run reports every invariant true and exits 0', () => {
  const dir = layer1Artifacts(e2eTap({ ok: true, diags: ['engine phase done in 7000ms', 'total wall 9000ms; screenshot x.png'] }), { e2e: 0 })
  const r = run(['--rescore', dir, '--layer1'])
  assert.equal(r.status, 0, r.stderr)
  const l1 = r.json!.layer1
  assert.equal(r.json!.rescore, true)
  assert.equal(l1.passed, true)
  for (const k of L1_INVARIANTS) assert.equal(l1[k], true, k)
  assert.equal(l1.uiLegRan, true)
  assert.ok(existsSync(join(dir, 'flip-gates.json')), 'verdict is persisted next to the artifacts')
})

test('rescore: a tarpit-section failure keeps earlier invariants and fails the rest closed', () => {
  const tap = e2eTap({ ok: false, diags: ['run complete in 9000ms'], error: 'Expected values to be strictly equal', failLine: lineInSection(3) })
  const r = run(['--rescore', layer1Artifacts(tap, { e2e: 1 }), '--layer1'])
  assert.equal(r.status, 1)
  const l1 = r.json!.layer1
  assert.equal(l1.e2e.failedSection, 'tarpit', 'attributed by stack line, not by message keywords')
  assert.equal(l1.phase0CompletedOk, true)
  assert.equal(l1.multiOriginOk, true)
  assert.equal(l1.tarpitQuarantineOk, false)
  assert.equal(l1.durableTranscriptOk, false, 'unreached sections are never reported ok')
  assert.equal(l1.passed, false)
  assert.equal(r.json!.passed, false)
})

test('rescore: a skipped Chromium UI leg or failing transcript unit suite fails durableTranscriptOk', () => {
  const skipped = e2eTap({ ok: true, diags: ['engine phase done in 7000ms', 'Playwright/Chromium unavailable: UI leg skipped'] })
  const a = run(['--rescore', layer1Artifacts(skipped, { e2e: 0 }), '--layer1'])
  assert.equal(a.status, 1)
  assert.equal(a.json!.layer1.uiLegRan, false)
  assert.equal(a.json!.layer1.durableTranscriptOk, false)
  assert.equal(a.json!.layer1.tarpitQuarantineOk, true)

  const ok = e2eTap({ ok: true, diags: ['engine phase done in 7000ms', 'total wall 9000ms; screenshot x.png'] })
  const b = run(['--rescore', layer1Artifacts(ok, { unit1: 1, e2e: 0 }), '--layer1'])
  assert.equal(b.status, 1)
  assert.equal(b.json!.layer1.durableTranscriptOk, false)
  assert.equal(b.json!.layer1.units[1].firstError, 'expected >= 3 onTurn records, got 0')
})

// ---- --rescore: Layer 2 verdict -----------------------------------------------------------------------------

const ORG_SIM_CHECKS = [
  'docker-proxy EXEC=0, NO docker.sock on kovo, DOCKER_HOST=docker-proxy, exec denied',
  'run reaches terminal complete',
  'phase0CompletedAt != null',
  'real kovo-worker containers spawned through docker-proxy (incl. swarm sandbox REPL)',
  'tarpit origin quarantined without stalling the run',
  'turnsUsed > 0 => durableTranscriptTurns > 0 (on disk)',
  '0 "no durable transcript was recorded" (events + Workflow UI)',
  'multi-origin coverage: every approved origin reached or quarantined',
]

function layer2Artifacts(opts: { execDenied?: boolean; prereq?: string } = {}): string {
  const dir = tempDir()
  mkdirSync(join(dir, 'layer2'))
  writeFileSync(join(dir, 'exit-codes'), `L1_RCS=\nL2_RC=${opts.prereq ? '' : 0}\nL2_PREREQ=${opts.prereq ?? ''}\n`)
  if (opts.prereq) return dir
  writeFileSync(join(dir, 'layer2', 'topology.json'), JSON.stringify({ noDockerSockOnKovo: true, dockerHostIsProxy: true, proxyExecDisabled: true, execDeniedThroughProxy: opts.execDenied ?? true }))
  writeFileSync(join(dir, 'layer2', 'scorecard.json'), JSON.stringify({ ok: true, checks: ORG_SIM_CHECKS.map(name => ({ name, pass: true, detail: '' })) }))
  writeFileSync(join(dir, 'layer2', 'setup.json'), '{}')
  writeFileSync(join(dir, 'layer2', 'start.json'), '{}')
  return dir
}

test('rescore: a passing org-sim Web-RPC run yields layer2 passed; an allowed exec through the proxy fails it', () => {
  const r = run(['--rescore', layer2Artifacts(), '--layer2'])
  assert.equal(r.status, 0, r.stderr)
  for (const k of ['passed', ...L2_INVARIANTS, 'workerSpawnViaProxyOk']) assert.equal(r.json!.layer2[k], true, k)

  const bad = run(['--rescore', layer2Artifacts({ execDenied: false }), '--layer2'])
  assert.equal(bad.status, 1)
  assert.equal(bad.json!.layer2.dockerProxyExecZero, false)
  assert.equal(bad.json!.layer2.passed, false)
})

test('rescore: flipped Layer 2 requires the org-sim compose file to forward every v10 flag into kovo', () => {
  const r = run(['--rescore', layer2Artifacts(), '--layer2', '--with-v10-flags'])
  const forwards = r.json!.staticTopology.orgSimForwardsV10Flags as boolean
  assert.equal(r.json!.layer2.v10FlagsForwarded, forwards)
  assert.equal(r.json!.layer2.passed, forwards, 'compose only passes host env through interpolation: unforwarded flags fail closed')
  assert.equal(r.status, forwards ? 0 : 1)
  if (!forwards) assert.ok((r.json!.staticTopology.orgSimMissingFlagForwards as string[]).length > 0)
})

test('rescore: missing Docker reports the prerequisite and exits 3', () => {
  const r = run(['--rescore', layer2Artifacts({ prereq: 'docker_daemon_unreachable' }), '--layer2'])
  assert.equal(r.status, 3)
  assert.equal(r.json!.layer2.passed, false)
  assert.equal(r.json!.layer2.prerequisiteMissing, 'docker_daemon_unreachable')
  for (const k of L2_INVARIANTS) assert.equal(r.json!.layer2[k], null, `${k} unmeasured`)
})

test('rescore: the flag state recorded with the artifacts wins over the rescore command line', () => {
  const dir = layer2Artifacts()
  writeFileSync(join(dir, 'exit-codes'), `${readFileSync(join(dir, 'exit-codes'), 'utf8')}WITH_V10=1\n`)
  const j = run(['--rescore', dir, '--layer2']).json!
  assert.equal(j.withV10Flags, true, 'artifacts produced under --with-v10-flags are scored as flipped')
  assert.equal(j.layer2.v10FlagsForwarded, j.staticTopology.orgSimForwardsV10Flags)
  for (const c of j.plan.layer2.commands.filter((x: string) => x.startsWith('env '))) for (const f of FLAGS) assert.ok(c.includes(`${f}=1`))
})

// ---- kernel post-review backstop (fail-closed) --------------------------------------------------------------

const passingLayer1 = (): string =>
  layer1Artifacts(e2eTap({ ok: true, diags: ['engine phase done in 7000ms', 'total wall 9000ms; screenshot x.png'] }), { e2e: 0 })

test('kernel backstop: a clean history passes and is actually scanned (not skipped)', () => {
  const r = run(['--rescore', passingLayer1(), '--layer1'])
  assert.equal(r.status, 0, r.stderr)
  const kr = r.json!.kernelPostReview
  assert.equal(kr.checked, true, 'the real checker ran and produced a scan')
  assert.equal(kr.passed, true)
  assert.equal(kr.openCount, 0)
  assert.equal(r.json!.passed, true)
})

test('kernel backstop: an open "Post-review: pending" in the scanned repo fails every passing layer closed', () => {
  const pending = gitFixture([
    'chore: flip-gates fixture root',
    'feat(kernel): optimistic fixture merge\n\nPost-review: pending flip-gates-fixture-open',
  ])
  const env = baseEnv({}, pending)
  for (const [args, label] of [
    [['--rescore', passingLayer1(), '--layer1'], 'layer1'],
    [['--rescore', layer2Artifacts(), '--layer2'], 'layer2'],
  ] as const) {
    const r = run([...args], env)
    assert.equal(r.status, 1, `${label}: an open post-review blocks the flip verdict`)
    assert.equal(r.json![label].passed, true, `${label} itself passed; only the backstop fails it`)
    const kr = r.json!.kernelPostReview
    assert.equal(kr.checked, true)
    assert.equal(kr.passed, false)
    assert.equal(kr.openCount, 1)
    assert.equal(kr.open[0].reviewId, 'flip-gates-fixture-open', 'the fixture history (not the live checkout) was scanned')
    assert.equal(r.json!.passed, false)
  }
})

test('kernel backstop: a history that is not a git repo fails closed', () => {
  const r = run(['--rescore', passingLayer1(), '--layer1'], baseEnv({}, tempDir()))
  assert.equal(r.status, 1)
  assert.equal(r.json!.layer1.passed, true)
  assert.equal(r.json!.kernelPostReview.passed, false)
  assert.equal(r.json!.passed, false)
})
