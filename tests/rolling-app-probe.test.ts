/**
 * rolling-app-probe.mjs: one-line single-app warm-farm micro-probe (cassette replay | short live scan).
 * Hermetic: `--dry-run` plans run with no child process, and the execution paths use an injected `exec`
 * that writes the structured artifacts a real replay / farm scan would leave behind (no farm, Docker, LLM).
 *  1. `--dry-run --json` plans for cassette (`--cassette` file and `--runs-dir`) and live, local and `--host`.
 *  2. usage errors for missing / conflicting / out-of-range flags (exit 2).
 *  3. no `/tmp` anywhere: plans, out dirs, and the remote prelude stay on the Kovo tmp dir.
 *  4. execution: verdict table from `replay-delta.json` / `scorecard.json`; clean-twin confirm fails closed;
 *     the remote lane relays the remote JSON report and maps an unreachable host to exit 3.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
// @ts-expect-error -- untyped ESM script
import * as probe from '../scripts/rolling-app-probe.mjs'

interface ExecResult {
  code: number
  timedOut: boolean
  stdout: string
  stderr: string
}
type Exec = (
  cmd: string,
  args: string[],
  opts: { cwd: string; timeoutMs: number },
) => Promise<ExecResult>

const scratch = mkdtempSync(join(resolveKovoTmpDir(), 'rolling-app-probe-test-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const NOW = () => new Date('2026-12-06T12:00:00.000Z')
const ok = (stdout = ''): ExecResult => ({ code: 0, timedOut: false, stdout, stderr: '' })

async function run(argv: string[], extra: Record<string, unknown> = {}) {
  const out: string[] = []
  const err: string[] = []
  const code: number = await probe.main(argv, {
    write: (s: string) => out.push(s),
    stderr: (s: string) => err.push(s),
    now: NOW,
    readSha: () => 'abc123def456',
    exists: () => false,
    env: { ...process.env, KOVO_TMPDIR: scratch, KOVO_SSH_BIN: 'ssh' },
    exec: async () => {
      throw new Error('exec must not run')
    },
    ...extra,
  })
  return { code, out: out.join(''), err: err.join('') }
}

const json = (s: string) => JSON.parse(s.trim())
/** Plans print `~`-relative paths. */
const rp = (p: string) => (p.startsWith(`${homedir()}/`) ? `~${p.slice(homedir().length)}` : p)
const noTmp = (s: string) =>
  assert.ok(!/(^|[\s"'=:])\/tmp(\/|\b)/.test(s), 'output must never reference /tmp')

function fixtureCassette(name: string): string {
  const file = join(scratch, 'fixtures', name, 'rec.jsonl')
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, '{"kind":"kovo-v9-cassette-v1"}\n')
  return file
}

/** A warm-farm checkout (`<dir>/scripts/warm-oss-farm.sh`); replay and live both need it. */
function fixtureFoundry(): string {
  const foundry = join(scratch, 'foundry')
  mkdirSync(join(foundry, 'scripts'), { recursive: true })
  writeFileSync(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\n')
  return foundry
}

function fixtureRunsDir(app: string): string {
  const dir = join(scratch, 'runs')
  mkdirSync(join(dir, app, 'cassettes'), { recursive: true })
  writeFileSync(join(dir, app, 'cassettes', `${app}.jsonl`), '{"kind":"kovo-v9-cassette-v1"}\n')
  return dir
}

describe('rolling-app-probe --dry-run --json plans', () => {
  it('cassette mode from --cassette stages the file, then promote + replay one target', async () => {
    const cassette = fixtureCassette('chatwoot-clean')
    const r = await run([
      '--app',
      'chatwoot-clean',
      '--mode',
      'cassette',
      '--cassette',
      cassette,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.equal(plan.schema, 'kovo.rolling-app-probe/v1')
    assert.equal(plan.dryRun, true)
    assert.equal(plan.kind, 'clean_twin')
    assert.equal(plan.host, 'local')
    assert.deepEqual(
      plan.steps.map((s: { id: string }) => s.id),
      ['stage', 'promote', 'replay'],
    )
    const outDir = join(
      scratch,
      'rolling-probes',
      'chatwoot-clean-abc123def456-2026-12-06T12-00-00-000Z',
    )
    assert.equal(plan.outDir, rp(outDir))
    assert.equal(
      plan.steps[0].to,
      rp(join(outDir, 'stage', 'chatwoot-clean', 'cassettes', 'chatwoot.jsonl')),
    )
    assert.deepEqual(plan.steps[1].argv, [
      'node',
      'scripts/warm-farm-cassette-replay.mjs',
      'promote',
      '--runs-dir',
      rp(join(outDir, 'stage')),
      '--pack-dir',
      rp(join(outDir, 'pack')),
      '--targets',
      'chatwoot-clean',
    ])
    const replay: string[] = plan.steps[2].argv
    assert.deepEqual(replay.slice(0, 3), [
      'node',
      'scripts/warm-farm-cassette-replay.mjs',
      'replay',
    ])
    for (const [flag, value] of [
      ['--targets', 'chatwoot-clean'],
      ['--concurrency', '1'],
      ['--out', rp(join(outDir, 'replay-delta.json'))],
    ])
      assert.equal(replay[replay.indexOf(flag) + 1], value)
    assert.equal(plan.forensics.found, false)
    assert.equal(plan.forensics.fallback, rp(join(outDir, 'replay-delta.json')))
  })

  it('cassette mode from --runs-dir promotes <runs-dir> directly (no stage step)', async () => {
    const runsDir = fixtureRunsDir('twenty')
    const r = await run([
      '--app',
      'twenty',
      '--mode',
      'cassette',
      '--runs-dir',
      runsDir,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const plan = json(r.out)
    assert.deepEqual(
      plan.steps.map((s: { id: string }) => s.id),
      ['promote', 'replay'],
    )
    assert.equal(plan.steps[0].argv[plan.steps[0].argv.indexOf('--runs-dir') + 1], rp(runsDir))
    assert.equal(plan.kind, 'vuln')
  })

  it('live mode records cassettes on one short farm scan with the rolling defaults', async () => {
    const outDir = join(scratch, 'live-out')
    const r = await run([
      '--app',
      'grafana-clean',
      '--mode',
      'live',
      '--out-dir',
      outDir,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.deepEqual(plan.budgets, { wallClockSec: 360, durationMin: 6, budgetUsd: 1.5 })
    const [scan] = plan.steps
    assert.equal(scan.id, 'scan')
    assert.equal(scan.argv[0], 'bash')
    assert.ok(scan.argv[1].endsWith('scripts/warm-oss-farm.sh'))
    const argv: string[] = scan.argv.slice(2)
    assert.deepEqual(argv.slice(0, 5), ['scan', '--target', 'grafana', '--variant', 'clean'])
    assert.ok(argv.includes('--record-cassettes'))
    assert.ok(!argv.includes('--playback-cassettes'))
    assert.equal(argv[argv.indexOf('--budget-usd') + 1], '1.5')
    assert.equal(argv[argv.indexOf('--duration-min') + 1], '6')
    assert.equal(argv[argv.indexOf('--out-dir') + 1], rp(join(outDir, 'scan')))
    assert.equal(scan.timeoutMs, 360_000 + probe.LIVE_GRACE_MS)
    assert.equal(plan.forensics.fallback, rp(join(outDir, 'scan', 'scorecard.json')))
  })

  it('live mode honours --wall-clock-sec / --budget-usd (minutes rounded up)', async () => {
    const r = await run([
      '--app',
      'xwiki',
      '--mode',
      'live',
      '--wall-clock-sec',
      '125',
      '--budget-usd',
      '0.75',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const plan = json(r.out)
    assert.deepEqual(plan.budgets, { wallClockSec: 125, durationMin: 3, budgetUsd: 0.75 })
    assert.ok(!plan.steps[0].argv.includes('--variant'))
  })

  it('--host kovo-worker-1 plans one BatchMode ssh call re-running the probe remotely with --json', async () => {
    const r = await run([
      '--app',
      'label-studio',
      '--mode',
      'live',
      '--host',
      'kovo-worker-1',
      '--out-dir',
      '~/rolling/ls',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.equal(plan.host, 'kovo-worker-1')
    assert.equal(plan.steps.length, 1)
    const argv: string[] = plan.steps[0].argv
    assert.deepEqual(argv.slice(0, 7), [
      'ssh',
      '-o',
      'BatchMode=yes',
      '-o',
      'ConnectTimeout=5',
      'kovo-worker-1',
      argv[6],
    ])
    const remote = argv[6]
    assert.ok(remote.startsWith(`cd "$HOME"/'guardian-lab/repo' || exit 3; `))
    assert.ok(remote.includes('KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"'))
    assert.ok(
      remote.includes(`node scripts/rolling-app-probe.mjs '--app' 'label-studio' '--mode' 'live'`),
    )
    assert.ok(remote.includes(`'--out-dir' "$HOME"/'rolling/ls'`))
    assert.ok(remote.includes(`'--wall-clock-sec' '360' '--budget-usd' '1.5' '--json'`))
    assert.ok(!remote.includes('--host'))
    assert.ok(!remote.includes('--dry-run'))
  })

  it('--host cassette mode forwards remote paths verbatim without local existence checks', async () => {
    const r = await run([
      '--app',
      'documenso',
      '--mode',
      'cassette',
      '--host',
      'kovo-worker-1',
      '--runs-dir',
      '~/warm-farm/runs-pack',
      '--remote-repo',
      '/srv/kovo',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const remote: string = json(r.out).steps[0].argv[6]
    assert.ok(remote.startsWith(`cd '/srv/kovo' || exit 3; `))
    assert.ok(remote.includes(`'--runs-dir' "$HOME"/'warm-farm/runs-pack'`))
    assert.ok(!remote.includes('--wall-clock-sec'))
  })

  it('the real CLI prints the same plan as a subprocess (exit 0, no /tmp)', () => {
    const r = spawnSync(
      process.execPath,
      [
        'scripts/rolling-app-probe.mjs',
        '--app',
        'formbricks',
        '--mode',
        'live',
        '--dry-run',
        '--json',
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_TMPDIR: scratch }, timeout: 60_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    noTmp(r.stdout)
    const plan = json(r.stdout)
    assert.equal(plan.app, 'formbricks')
    assert.ok(plan.outDir.startsWith(rp(scratch)))
  })
})

describe('rolling-app-probe usage errors (exit 2)', () => {
  const cases: [string, string[], RegExp][] = [
    ['missing --app', ['--mode', 'live'], /--app <name> is required/],
    ['bad --app', ['--app', '../etc', '--mode', 'live'], /invalid --app/],
    ['missing --mode', ['--app', 'twenty'], /--mode must be cassette \| live/],
    ['bad --mode', ['--app', 'twenty', '--mode', 'full'], /--mode must be cassette \| live/],
    [
      'cassette without source',
      ['--app', 'twenty', '--mode', 'cassette'],
      /needs --cassette <file> or --runs-dir/,
    ],
    [
      'cassette + runs-dir',
      ['--app', 'twenty', '--mode', 'cassette', '--cassette', 'a', '--runs-dir', 'b'],
      /only one of/,
    ],
    [
      'live with --cassette',
      ['--app', 'twenty', '--mode', 'live', '--cassette', 'a'],
      /only applies to --mode cassette/,
    ],
    [
      'cassette with budget',
      ['--app', 'twenty', '--mode', 'cassette', '--runs-dir', 'b', '--budget-usd', '1'],
      /only applies to --mode live/,
    ],
    [
      'wall clock too low',
      ['--app', 'twenty', '--mode', 'live', '--wall-clock-sec', '5'],
      /--wall-clock-sec must be an integer/,
    ],
    [
      'wall clock non-int',
      ['--app', 'twenty', '--mode', 'live', '--wall-clock-sec', '90.5'],
      /--wall-clock-sec must be an integer/,
    ],
    [
      'budget zero',
      ['--app', 'twenty', '--mode', 'live', '--budget-usd', '0'],
      /--budget-usd must be a number/,
    ],
    [
      'budget too high',
      ['--app', 'twenty', '--mode', 'live', '--budget-usd', '99'],
      /--budget-usd must be a number/,
    ],
    [
      'ssh option injection',
      ['--app', 'twenty', '--mode', 'live', '--host=-oProxyCommand=x'],
      /invalid --host/,
    ],
    [
      'remote-repo without host',
      ['--app', 'twenty', '--mode', 'live', '--remote-repo', '/srv'],
      /only applies with --host/,
    ],
    ['unknown flag', ['--app', 'twenty', '--mode', 'live', '--nope'], /Unknown option/],
    [
      'out dir under /tmp',
      ['--app', 'twenty', '--mode', 'live', '--out-dir', '/tmp/x'],
      /must not live under \/tmp/,
    ],
    [
      'cassette under /tmp',
      ['--app', 'twenty', '--mode', 'cassette', '--cassette', '/tmp/c.jsonl'],
      /must not live under \/tmp/,
    ],
    [
      'missing cassette file',
      ['--app', 'twenty', '--mode', 'cassette', '--cassette', join(homedir(), 'no-such-x.jsonl')],
      /cassette_not_found/,
    ],
    [
      'missing runs-dir cassettes',
      ['--app', 'nope-app', '--mode', 'cassette', '--runs-dir', join(homedir(), 'no-such-runs')],
      /cassette_dir_not_found/,
    ],
  ]
  for (const [name, argv, re] of cases)
    it(name, async () => {
      const r = await run([...argv, '--dry-run', '--json'])
      assert.equal(r.code, 2)
      assert.ok(re.test(r.err), r.err)
      assert.equal(r.out, '')
    })

  it('a KOVO_TMPDIR under /tmp is refused for the default out dir', async () => {
    const r = await run(['--app', 'twenty', '--mode', 'live', '--dry-run', '--json'], {
      env: { ...process.env, KOVO_TMPDIR: '/tmp/kovo-x' },
    })
    assert.equal(r.code, 2)
    assert.ok(/must not live under \/tmp/.test(r.err), r.err)
  })
})

describe('rolling-app-probe execution (injected exec)', () => {
  it('cassette mode: stages, promotes, replays, then tabulates replay-delta.json', async () => {
    const outDir = join(scratch, 'exec-cassette')
    const cassette = fixtureCassette('twenty-exec')
    const calls: string[][] = []
    const exec: Exec = async (cmd, args) => {
      calls.push([cmd, ...args])
      if (args.includes('replay')) {
        writeFileSync(
          args[args.indexOf('--out') + 1],
          JSON.stringify({
            verdict: 'PASS',
            targets: [
              {
                target: 'twenty',
                kind: 'vuln',
                status: 'lift',
                confirmedAfter: 3,
                confirmedDelta: 1,
                rejectedDelta: -2,
                rejectionDeltas: [{ reasonCode: 'missing_role_restriction_premise', delta: -2 }],
                body: 'raw-body-must-not-leak',
              },
            ],
          }),
        )
      }
      return ok()
    }
    const r = await run(
      [
        '--app',
        'twenty',
        '--mode',
        'cassette',
        '--cassette',
        cassette,
        '--foundry-dir',
        fixtureFoundry(),
        '--out-dir',
        outDir,
      ],
      { exec },
    )
    assert.equal(r.code, 0, r.err)
    assert.equal(calls.length, 2)
    assert.equal(calls[0][0], process.execPath)
    assert.ok(r.out.includes('ROLLING_PROBE: PASS app=twenty mode=cassette host=local exit=0'))
    assert.ok(r.out.includes('| twenty | vuln | lift | 3 | 1 |'))
    assert.ok(r.out.includes('missing_role_restriction_premise×-2'))
    assert.ok(!r.out.includes('raw-body-must-not-leak'))
  })

  it('cassette mode: a scored replay regression (exit 1 + delta JSON) yields the row status verdict', async () => {
    const outDir = join(scratch, 'exec-cassette-regress')
    const runsDir = fixtureRunsDir('chatwoot-clean')
    const exec: Exec = async (_cmd, args) => {
      if (!args.includes('replay')) return ok()
      writeFileSync(
        args[args.indexOf('--out') + 1],
        JSON.stringify({
          verdict: 'REGRESSION',
          targets: [
            { target: 'chatwoot-clean', kind: 'clean_twin', status: 'twin_fp', confirmedAfter: 1 },
          ],
        }),
      )
      return { code: 1, timedOut: false, stdout: '', stderr: '' }
    }
    const r = await run(
      [
        '--app',
        'chatwoot-clean',
        '--mode',
        'cassette',
        '--runs-dir',
        runsDir,
        '--foundry-dir',
        fixtureFoundry(),
        '--out-dir',
        outDir,
        '--json',
      ],
      { exec },
    )
    assert.equal(r.code, 1)
    const report = json(r.out)
    assert.equal(report.verdict, 'twin_fp')
    assert.deepEqual(report.failures, [])
  })

  it('live mode: scorecard rows are count-only, and a clean twin with confirms fails closed', async () => {
    const outDir = join(scratch, 'exec-live')
    const foundry = join(scratch, 'foundry')
    mkdirSync(join(foundry, 'scripts'), { recursive: true })
    writeFileSync(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\n')
    const exec: Exec = async (cmd, args) => {
      assert.equal(cmd, 'bash')
      const scanOut = args[args.indexOf('--out-dir') + 1]
      mkdirSync(scanOut, { recursive: true })
      writeFileSync(
        join(scanOut, 'scorecard.json'),
        JSON.stringify({
          status: 'completed',
          confirmed: 2,
          costUsd: 1.12,
          turnsUsed: 40,
          durableTranscriptTurns: 40,
          phase0_completed: true,
          confirmed_findings: [{ title: 'finding-title-must-not-leak' }],
          top_rejected_attempts: [
            {
              reasonCode: 'ownership_unproven',
              failedStage: 'oracle',
              count: 4,
              pathTemplate: '/api/x',
            },
          ],
        }),
      )
      return ok()
    }
    const argv = ['--mode', 'live', '--foundry-dir', foundry, '--out-dir', outDir, '--json']
    const vuln = await run(['--app', 'grafana', ...argv], { exec })
    assert.equal(vuln.code, 0, vuln.err)
    const report = json(vuln.out)
    assert.equal(report.verdict, 'pass')
    assert.equal(report.table.source, 'scorecard.json')
    assert.deepEqual(report.table.rows[0].topRejections, [
      { reasonCode: 'ownership_unproven', count: 4, failedStage: 'oracle' },
    ])
    assert.ok(!vuln.out.includes('finding-title-must-not-leak'))
    assert.ok(!vuln.out.includes('/api/x'))
    const twin = await run(['--app', 'grafana-clean', ...argv], { exec })
    assert.equal(twin.code, 1)
    assert.equal(json(twin.out).verdict, 'twin_fp')
  })

  it('live mode: a timed-out scan is reported as probe_failed with the step code', async () => {
    const foundry = join(scratch, 'foundry')
    const exec: Exec = async () => ({ code: 1, timedOut: true, stdout: '', stderr: 'killed' })
    const r = await run(
      [
        '--app',
        'twenty',
        '--mode',
        'live',
        '--foundry-dir',
        foundry,
        '--out-dir',
        join(scratch, 'exec-timeout'),
      ],
      { exec },
    )
    assert.equal(r.code, 1)
    assert.ok(r.out.includes('ROLLING_PROBE: PROBE_FAILED'))
    assert.ok(r.out.includes('failures: scan:timeout'))
  })

  it('wave-forensics-summary runs when present and its JSON is embedded', async () => {
    const outDir = join(scratch, 'exec-forensics')
    const foundry = join(scratch, 'foundry')
    const exec: Exec = async (_cmd, args) => {
      if (args[0] === 'scripts/wave-forensics-summary.mjs') {
        assert.equal(args[args.indexOf('--runs-dir') + 1], outDir)
        return ok(JSON.stringify({ cliff: 'S4' }))
      }
      const scanOut = args[args.indexOf('--out-dir') + 1]
      mkdirSync(scanOut, { recursive: true })
      writeFileSync(
        join(scanOut, 'scorecard.json'),
        JSON.stringify({ status: 'completed', confirmed: 1 }),
      )
      return ok()
    }
    const r = await run(
      [
        '--app',
        'twenty',
        '--mode',
        'live',
        '--foundry-dir',
        foundry,
        '--out-dir',
        outDir,
        '--json',
      ],
      {
        exec,
        exists: () => true,
      },
    )
    assert.equal(r.code, 0, r.err)
    const report = json(r.out)
    assert.equal(report.forensics.ran, true)
    assert.deepEqual(report.forensics.summary, { cliff: 'S4' })
  })

  it('cassette mode runs wave-forensics-summary on <out>/replay (where replay copies kovo.sqlite)', async () => {
    const outDir = join(scratch, 'exec-cassette-forensics')
    const runsDir = fixtureRunsDir('twenty')
    let forensicsRunsDir: string | null = null
    const exec: Exec = async (_cmd, args) => {
      if (args[0] === 'scripts/wave-forensics-summary.mjs') {
        forensicsRunsDir = args[args.indexOf('--runs-dir') + 1]
        return ok(JSON.stringify({ runs: [] }))
      }
      if (args.includes('replay'))
        writeFileSync(
          args[args.indexOf('--out') + 1],
          JSON.stringify({
            verdict: 'PASS',
            targets: [{ target: 'twenty', kind: 'vuln', status: 'flat' }],
          }),
        )
      return ok()
    }
    const argv = ['--app', 'twenty', '--mode', 'cassette', '--runs-dir', runsDir]
    const r = await run(
      [...argv, '--foundry-dir', fixtureFoundry(), '--out-dir', outDir, '--json'],
      { exec, exists: () => true },
    )
    assert.equal(r.code, 0, r.err)
    assert.equal(forensicsRunsDir, join(outDir, 'replay'))
    assert.equal(json(r.out).forensics.ran, true)
  })

  it('cassette mode: a missing warm-farm script is infra (exit 3) before any step runs', async () => {
    const r = await run([
      '--app',
      'twenty',
      '--mode',
      'cassette',
      '--runs-dir',
      fixtureRunsDir('twenty'),
      '--foundry-dir',
      join(scratch, 'no-such-foundry'),
      '--out-dir',
      join(scratch, 'exec-cassette-no-farm'),
    ])
    assert.equal(r.code, 3)
    assert.ok(/warm_farm_script_missing/.test(r.err), r.err)
  })

  it('resolveFoundry pins --foundry-dir for a non-env hit even when $KOVO_WARM_FARM_SCRIPT is stale', () => {
    const env = { KOVO_WARM_FARM_SCRIPT: join(scratch, 'stale', 'warm-oss-farm.sh') }
    const sibling = join(homedir(), 'guardian-lab', 'foundry', 'scripts', 'warm-oss-farm.sh')
    const r = probe.resolveFoundry({}, env, (p: string) => p === sibling)
    assert.equal(r.found, true)
    assert.equal(r.foundryDir, dirname(dirname(r.script)))
    const viaEnv = probe.resolveFoundry(
      {},
      { KOVO_WARM_FARM_SCRIPT: fixtureFoundry() + '/scripts/warm-oss-farm.sh' },
    )
    assert.equal(viaEnv.found, true)
    assert.equal(viaEnv.foundryDir, null)
  })

  it('remote lane relays the remote JSON report; an unreachable host exits 3', async () => {
    const remoteReport = {
      schema: 'kovo.rolling-app-probe/v1',
      app: 'twenty',
      mode: 'live',
      host: 'local',
      verdict: 'pass',
      exitCode: 0,
      table: { source: 'scorecard.json', rows: [] },
    }
    const good = await run(
      ['--app', 'twenty', '--mode', 'live', '--host', 'kovo-worker-1', '--json'],
      {
        exec: async (cmd: string) => {
          assert.equal(cmd, 'ssh')
          return ok(JSON.stringify(remoteReport))
        },
      },
    )
    assert.equal(good.code, 0, good.err)
    assert.equal(json(good.out).host, 'kovo-worker-1')
    const down = await run(['--app', 'twenty', '--mode', 'live', '--host', 'kovo-worker-1'], {
      exec: async () => ({
        code: 255,
        timedOut: false,
        stdout: '',
        stderr: 'ssh: connect refused',
      }),
    })
    assert.equal(down.code, 3)
    assert.ok(/ssh_unreachable/.test(down.err))
  })
})
