/**
 * warm-farm-cassette-replay.mjs: `$0` multi-app cassette pack promoter + parallel replay harness.
 * Hermetic via the injectable `exec` / `deathMap` / `readSha` hooks (no farm, no Docker, no LLM):
 *  1. promote allowlists only V9 cassette `.jsonl` files (never sqlite / logs / credentials / cookies)
 *     and writes a clean manifest; a secret-bearing cassette aborts the promotion.
 *  2. promote fails fast on a requested target with zero cassettes and on a non-empty pack dir.
 *  3. replay --dry-run emits the exact `--playback-cassettes` + `--reset` argv per pinned target.
 *  4. replay runs the bounded-parallel scans and writes the scored delta JSON.
 *  5. the pure delta scorer: confirmed lift, rejection drop, fail-closed clean-twin FP (exit 1).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
// @ts-expect-error -- untyped ESM script
import * as harness from '../scripts/warm-farm-cassette-replay.mjs'

interface Metrics {
  confirmed: number
  rejectedTop: number
  rejections: { reasonCode: string; count: number }[]
  sqliteCount: number
}
interface Row {
  target: string
  status: string
  confirmedDelta: number | null
  rejectedDelta: number | null
  rejectionDeltas: { reasonCode: string; delta: number }[]
}
interface Score {
  targets: Row[]
  failures: string[]
  verdict: string
  exitCode: number
  totals: { confirmedLift: number; rejectedDelta: number; cleanTwinFp: number }
}

const scratchRoot = mkdtempSync(join(resolveKovoTmpDir(), 'warm-farm-cassette-replay-test-'))
after(() => rmSync(scratchRoot, { recursive: true, force: true }))
let seq = 0
const scratch = () => {
  const d = join(scratchRoot, `case-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

const CASSETTE = [
  JSON.stringify({ format: 'kovo-v9-cassette-v1', app: 'demo', mode: 'black-box', seed: 7 }),
  JSON.stringify({
    seq: 1,
    callKind: 'turn',
    assetKey: 'asset_swarm',
    turnIndex: 1,
    text: '',
    toolCalls: [
      { name: 'http_send', arguments: { origin: '<origin:0>', method: 'GET', path: '/health' } },
    ],
    stopReason: 'toolUse',
  }),
].join('\n')

const put = (path: string, body: string) => {
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, body)
}
const metrics = (confirmed: number, rej: Record<string, number> = {}): Metrics => {
  const rejections = Object.entries(rej).map(([reasonCode, count]) => ({ reasonCode, count }))
  return {
    confirmed,
    rejectedTop: rejections.reduce((a, r) => a + r.count, 0),
    rejections,
    sqliteCount: 1,
  }
}
const capture = () => {
  const out: string[] = []
  const err: string[] = []
  return {
    out,
    err,
    deps: { write: (s: string) => out.push(s), stderr: (s: string) => err.push(s) },
  }
}
const SHA = 'a'.repeat(40)
const NOW = () => new Date('2026-12-05T00:00:00.000Z')

/** A realistic recorded run tree: cassettes beside sqlite, logs, credentials, cookies, and an event log. */
function seedRuns(root: string) {
  put(join(root, 'appa', 'cassettes', 'turns.jsonl'), CASSETTE)
  put(join(root, 'appa', 'kovo.sqlite'), 'SQLite format 3\u0000')
  put(join(root, 'appa', 'scan.log'), 'progress noise\n')
  put(join(root, 'appa', 'credentials', 'profile-1'), 'placeholder-credential\n')
  put(join(root, 'appa', 'cookies.json'), '{"jar":[]}\n')
  put(join(root, 'appa', 'events.jsonl'), '{"kind":"run_started"}\n{"kind":"run_completed"}\n')
  put(join(root, 'appa-twin', 'clean.cassette.jsonl'), CASSETTE)
}

describe('warm-farm cassette pack promote', () => {
  it('allowlists only cassette .jsonl files and writes a clean manifest', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    const pack = join(dir, 'pack')
    seedRuns(runs)
    const deathMapDirs: string[] = []
    const io = capture()
    const code = await harness.main(['promote', '--runs-dir', runs, '--pack-dir', pack], {
      ...io.deps,
      readSha: () => SHA,
      now: NOW,
      deathMap: async (d: string) => {
        deathMapDirs.push(d)
        return d.endsWith('twin') ? metrics(0) : metrics(2, { missing_role_premise: 5 })
      },
    })
    assert.equal(code, 0, io.err.join(''))
    assert.deepEqual(readdirSync(pack).sort(), ['appa', 'appa-twin', 'manifest.json'])
    assert.deepEqual(readdirSync(join(pack, 'appa')), ['cassettes__turns.jsonl'])
    assert.deepEqual(readdirSync(join(pack, 'appa-twin')), ['clean.cassette.jsonl'])
    assert.equal(readFileSync(join(pack, 'appa', 'cassettes__turns.jsonl'), 'utf8'), CASSETTE)
    const manifest = JSON.parse(readFileSync(join(pack, 'manifest.json'), 'utf8'))
    assert.equal(manifest.schema, harness.PACK_SCHEMA)
    assert.equal(manifest.promotedAt, '2026-12-05T00:00:00.000Z')
    assert.equal(manifest.sourceSha, SHA)
    assert.deepEqual(Object.keys(manifest).sort(), ['promotedAt', 'schema', 'sourceSha', 'targets'])
    const a = manifest.targets.appa
    assert.equal(a.kind, 'vuln')
    assert.equal(a.cassetteFiles, 1)
    assert.equal(a.bytes, Buffer.byteLength(CASSETTE))
    assert.equal(a.turns, 1)
    assert.deepEqual(a.baseline, metrics(2, { missing_role_premise: 5 }))
    assert.equal(manifest.targets['appa-twin'].kind, 'clean_twin')
    const raw = readFileSync(join(pack, 'manifest.json'), 'utf8')
    for (const leak of [
      'placeholder-credential',
      'cookies',
      'kovo.sqlite',
      'scan.log',
      'events',
      dir,
    ])
      assert.ok(!raw.includes(leak), `manifest must not mention ${leak}`)
    assert.deepEqual(deathMapDirs.sort(), [join(runs, 'appa'), join(runs, 'appa-twin')])
  })

  it('reads cassettes/ directly and never walks a deep sibling data/ tree', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    const pack = join(dir, 'pack')
    put(join(runs, 'app', 'cassettes', 'app.jsonl'), CASSETTE)
    put(join(runs, 'app', 'data', 'a', 'b', 'c', 'd', 'e', 'f', 'blob.json'), '{}\n')
    put(join(runs, 'app', 'data', 'a', 'b', 'c', 'd', 'e', 'f', 'stray.jsonl'), CASSETTE)
    put(join(runs, 'app-twin', 'data', 'a', 'b', 'c', 'd', 'e', 'f', 'blob.json'), '{}\n')
    put(join(runs, 'app-twin', 'twin.jsonl'), CASSETTE)
    const io = capture()
    const code = await harness.main(['promote', '--runs-dir', runs, '--pack-dir', pack], {
      ...io.deps,
      readSha: () => SHA,
      now: NOW,
      deathMap: async () => metrics(0),
    })
    assert.equal(code, 0, io.err.join(''))
    assert.deepEqual(readdirSync(join(pack, 'app')), ['cassettes__app.jsonl'])
    assert.deepEqual(readdirSync(join(pack, 'app-twin')), ['twin.jsonl'])
    assert.equal(io.err.join('').includes('cassette_walk_depth_exceeded'), false)
  })

  it('aborts fail-closed when a cassette carries a secret', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    put(
      join(runs, 'appa', 'leaky.jsonl'),
      `${CASSETTE}\n${CASSETTE.split('\n')[1].replace('/health', `/x?k=sk-or-v1-${'q'.repeat(24)}`)}`,
    )
    const io = capture()
    const code = await harness.main(
      ['promote', '--runs-dir', runs, '--pack-dir', join(dir, 'pack')],
      {
        ...io.deps,
        readSha: () => SHA,
        deathMap: async () => null,
      },
    )
    assert.equal(code, 2)
    assert.match(io.err.join(''), /cassette_secret_leak: appa\/leaky\.jsonl/)
    assert.ok(!io.err.join('').includes('sk-or-v1'))
    assert.equal(existsSync(join(dir, 'pack')), false)
  })

  it('fails fast when a requested target has zero cassettes', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    seedRuns(runs)
    put(join(runs, 'appb', 'kovo.sqlite'), 'SQLite format 3\u0000')
    put(join(runs, 'appb', 'events.jsonl'), '{"kind":"run_started"}\n')
    const io = capture()
    const code = await harness.main(
      ['promote', '--runs-dir', runs, '--pack-dir', join(dir, 'pack'), '--targets', 'appa,appb'],
      { ...io.deps, readSha: () => SHA, deathMap: async () => null },
    )
    assert.equal(code, 2)
    assert.match(io.err.join(''), /no_cassettes_for_target: appb/)
    assert.equal(existsSync(join(dir, 'pack')), false)
  })

  it('refuses to overwrite a non-empty pack dir without --force', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    const pack = join(dir, 'pack')
    seedRuns(runs)
    put(join(pack, 'notes.txt'), 'keep me\n')
    const deps = { readSha: () => SHA, deathMap: async () => null }
    const io = capture()
    assert.equal(
      await harness.main(['promote', '--runs-dir', runs, '--pack-dir', pack], {
        ...io.deps,
        ...deps,
      }),
      2,
    )
    assert.match(io.err.join(''), /pack_dir_not_empty/)
    const io2 = capture()
    const forced = ['promote', '--runs-dir', runs, '--pack-dir', pack, '--force']
    assert.equal(await harness.main(forced, { ...io2.deps, ...deps }), 2)
    assert.match(io2.err.join(''), /pack_dir_not_a_pack/)
    assert.equal(readFileSync(join(pack, 'notes.txt'), 'utf8'), 'keep me\n')
  })
})

async function promotedPack(dir: string) {
  const runs = join(dir, 'runs')
  const pack = join(dir, 'pack')
  seedRuns(runs)
  put(join(runs, 'appc', 'c.jsonl'), CASSETTE)
  const baselines: Record<string, Metrics> = {
    appa: metrics(2, { missing_role_premise: 5 }),
    'appa-twin': metrics(0),
    appc: metrics(1, { no_victim_canary: 3 }),
  }
  const code = await harness.main(['promote', '--runs-dir', runs, '--pack-dir', pack], {
    ...capture().deps,
    readSha: () => SHA,
    deathMap: async (d: string) => baselines[d.split('/').pop() as string],
  })
  assert.equal(code, 0)
  return pack
}

describe('warm-farm cassette replay', () => {
  it('--dry-run emits exact --playback-cassettes and --reset argv for every pinned target', async () => {
    const dir = scratch()
    const pack = await promotedPack(dir)
    const foundry = join(dir, 'foundry')
    const farmScript = join(foundry, 'scripts', 'warm-oss-farm.sh')
    put(farmScript, '#!/usr/bin/env bash\nexit 0\n')
    const outDir = join(dir, 'out')
    const io = capture()
    const argv = [
      'replay',
      '--pack-dir',
      pack,
      '--farm-dir',
      join(dir, 'farm'),
      '--foundry-dir',
      foundry,
    ]
    const code = await harness.main(
      [...argv, '--out-dir', outDir, '--dry-run', '--concurrency', '2'],
      io.deps,
    )
    assert.equal(code, 0, io.err.join(''))
    const plan = JSON.parse(io.out.join(''))
    assert.equal(plan.dryRun, true)
    assert.equal(plan.reset, true)
    assert.equal(plan.farmScriptFound, true)
    assert.equal(plan.concurrency, 2)
    const home = (argv: string[]) => argv.map(a => harness.redactPath(a))
    assert.deepEqual(
      plan.steps.map((s: { argv: string[] }) => s.argv),
      [
        ['appa', [], 'cassettes__turns.jsonl'],
        ['appa', ['--variant', 'clean'], 'clean.cassette.jsonl'],
        ['appc', [], 'c.jsonl'],
      ]
        .map(([app, variant, file], i) => {
          const target = ['appa', 'appa-twin', 'appc'][i]
          return [
            'bash',
            farmScript,
            'scan',
            '--reset',
            '--target',
            app as string,
            ...(variant as string[]),
            '--farm-dir',
            join(dir, 'farm'),
            '--out-dir',
            join(outDir, 'scans', target),
            '--playback-cassettes',
            join(pack, target, file as string),
          ]
        })
        .map(home),
    )
    for (const s of plan.steps as { argv: string[] }[]) {
      assert.ok(!s.argv.includes('--json'), 'warm-oss-farm scan rejects --json (status-only)')
      assert.ok(!s.argv.includes('--twin'), 'warm-oss-farm has no --twin flag')
    }
    assert.ok(
      !JSON.stringify(plan).includes(process.env.HOME as string),
      'plan paths are ~-relative',
    )
    assert.deepEqual(
      plan.steps.map((s: { baselineConfirmed: number }) => s.baselineConfirmed),
      [2, 0, 1],
    )
    assert.equal(existsSync(outDir), false, 'dry-run must not write')
    const io2 = capture()
    await harness.main(
      [...argv, '--out-dir', outDir, '--dry-run', '--no-reset', '--targets', 'appc'],
      io2.deps,
    )
    const plan2 = JSON.parse(io2.out.join(''))
    assert.deepEqual(
      plan2.steps.map((s: { target: string }) => s.target),
      ['appc'],
    )
    assert.ok(!plan2.steps[0].argv.includes('--reset'))
  })

  it('replays in parallel, scores against the manifest baseline, and writes the delta JSON', async () => {
    const dir = scratch()
    const pack = await promotedPack(dir)
    const foundry = join(dir, 'foundry')
    put(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\nexit 0\n')
    const farm = join(dir, 'farm')
    const outDir = join(dir, 'out')
    const out = join(dir, 'delta.json')
    const calls: { args: string[]; env: Record<string, string> }[] = []
    let inFlight = 0
    let peak = 0
    const exec = async (_cmd: string, args: string[], o: { env: Record<string, string> }) => {
      calls.push({ args, env: o.env })
      peak = Math.max(peak, ++inFlight)
      await new Promise(r => setTimeout(r, 10))
      inFlight--
      const scanOut = args[args.indexOf('--out-dir') + 1]
      put(join(scanOut, 'data', 'kovo.sqlite'), `db-${scanOut.split('/').pop()}`)
      const line = JSON.stringify({ target: 'x', cliExit: 0, out_dir: scanOut })
      return { code: 0, timedOut: false, stdout: `progress\nWARM_FARM_SCAN ${line}\n` }
    }
    const after: Record<string, Metrics> = {
      appa: metrics(3, { missing_role_premise: 1 }),
      'appa-twin': metrics(0),
      appc: metrics(1, { no_victim_canary: 3 }),
    }
    const io = capture()
    const code = await harness.main(
      [
        'replay',
        '--pack-dir',
        pack,
        '--farm-dir',
        farm,
        '--foundry-dir',
        foundry,
        '--data-dir',
        join(dir, 'data'),
      ].concat(['--out-dir', outDir, '--out', out, '--concurrency', '2']),
      { ...io.deps, exec, deathMap: async (d: string) => after[d.split('/').pop() as string] },
    )
    assert.equal(code, 0, io.err.join('') + io.out.join(''))
    assert.equal(calls.length, 3)
    assert.ok(peak <= 2, `concurrency bound violated: ${peak}`)
    assert.ok(
      calls.every(c => {
        const flag = (f: string) => c.args[c.args.indexOf(f) + 1]
        return (
          c.args.includes('--reset') &&
          flag('--data-dir') === join(dir, 'data') &&
          flag('--farm-dir') === farm
        )
      }),
    )
    assert.ok(
      calls.every(c => !('KOVO_WARM_FARM_DIR' in c.env)),
      'farm dir travels on argv, not env',
    )
    assert.equal(readFileSync(join(outDir, 'appa-twin', 'kovo.sqlite'), 'utf8'), 'db-appa-twin')
    const report = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(report.schema, harness.REPLAY_SCHEMA)
    assert.equal(report.verdict, 'PASS')
    assert.equal(report.totals.confirmedLift, 1)
    assert.equal(report.totals.rejectedDelta, -4)
    assert.match(
      io.out.join(''),
      /\| appa \| vuln \| 2→3 \| \+1 \| 5→1 \| -4 \| missing_role_premise:-4 \| lift \|/,
    )
  })

  it('expands a leading ~/ in every path flag before building the farm argv', () => {
    const opts = harness.parseCli([
      'replay',
      '--pack-dir',
      '~/pack',
      '--farm-dir',
      '~/warm-farm',
      '--data-dir',
      '~/guardian-data',
      '--out',
      '~/delta.json',
    ])
    const home = homedir()
    assert.equal(opts.packDir, join(home, 'pack'))
    assert.equal(opts.farmDir, join(home, 'warm-farm'))
    assert.equal(opts.dataDir, join(home, 'guardian-data'))
    assert.equal(opts.out, join(home, 'delta.json'))
    const argv = harness.buildScanArgv({
      ...opts,
      farmScript: '/f/warm-oss-farm.sh',
      scanOutDir: '/o/scans/appb-clean',
      cassette: '/p/appb-clean/cassettes__appb.jsonl',
      target: 'appb-clean',
    })
    assert.ok(
      argv.every((a: string) => !a.startsWith('~')),
      'no unexpanded ~ reaches the farm',
    )
    assert.deepEqual(argv.slice(3, 9), [
      '--reset',
      '--target',
      'appb',
      '--variant',
      'clean',
      '--farm-dir',
    ])
  })

  it('resolves the exact per-app cassettes__<app>.jsonl file, never the target dir', () => {
    const pack = scratch()
    for (const f of ['cassettes__appb.jsonl', 'appb.jsonl', 'extra.jsonl'])
      put(join(pack, 'appb', f), CASSETTE)
    put(join(pack, 'appb-twin', 'cassettes__appb.jsonl'), CASSETTE)
    put(join(pack, 'appd', 'appd.jsonl'), CASSETTE)
    const files = ['appb.jsonl', 'cassettes__appb.jsonl', 'extra.jsonl']
    assert.equal(
      harness.resolvePackCassette(pack, 'appb', files),
      join(pack, 'appb', 'cassettes__appb.jsonl'),
    )
    assert.equal(
      harness.resolvePackCassette(pack, 'appb-twin', ['cassettes__appb.jsonl']),
      join(pack, 'appb-twin', 'cassettes__appb.jsonl'),
    )
    assert.equal(
      harness.resolvePackCassette(pack, 'appd', ['x.jsonl', 'appd.jsonl']),
      join(pack, 'appd', 'appd.jsonl'),
    )
    assert.throws(
      () => harness.resolvePackCassette(pack, 'appb', ['extra.jsonl', 'y.jsonl']),
      /pack_cassette_ambiguous/,
    )
    assert.throws(
      () => harness.resolvePackCassette(pack, 'appd', ['gone.jsonl']),
      /pack_cassette_missing/,
    )
  })

  it('parses the WARM_FARM_SCAN line out_dir into the replay DB path', () => {
    const line = JSON.stringify({ target: 'appa', out_dir: '/runs/appa/ts' })
    assert.equal(
      harness.parseScanDb(`noise\nWARM_FARM_SCAN ${line}\n`),
      '/runs/appa/ts/data/kovo.sqlite',
    )
    assert.equal(harness.parseScanDb(JSON.stringify({ db: '/x/kovo.sqlite' })), '/x/kovo.sqlite')
    assert.equal(harness.parseScanDb(JSON.stringify({ out_dir: '/a/../b' })), null)
  })

  it('surfaces the farm stderr line on a non-zero scan exit (real spawn, strict flag parser)', async () => {
    const dir = scratch()
    const pack = await promotedPack(dir)
    const foundry = join(dir, 'foundry')
    // Mirrors warm-oss-farm.sh scan's strict parser: unknown flags -> stderr line + exit 2.
    const strictFarm = [
      '#!/usr/bin/env bash',
      'shift',
      'while [[ $# -gt 0 ]]; do case "$1" in',
      '  --reset) shift ;;',
      '  --target|--variant|--farm-dir|--kovo-repo|--data-dir|--out-dir|--playback-cassettes) shift 2 ;;',
      '  *) echo "[warm-oss-farm] Unknown argument for scan: $1" >&2; exit 2 ;;',
      'esac; done',
      'echo "[warm-oss-farm] no playback cassette at $HOME/fake.jsonl" >&2; exit 3',
    ].join('\n')
    put(join(foundry, 'scripts', 'warm-oss-farm.sh'), `${strictFarm}\n`)
    const io = capture()
    const out = join(dir, 'delta.json')
    const code = await harness.main(
      [
        'replay',
        '--pack-dir',
        pack,
        '--farm-dir',
        join(dir, 'farm'),
        '--foundry-dir',
        foundry,
      ].concat(['--out-dir', join(dir, 'out'), '--out', out, '--targets', 'appa']),
      io.deps,
    )
    assert.equal(code, 1)
    const report = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(
      report.targets[0].failure,
      'scan_exit_3',
      'argv passes the strict parser (never exit 2)',
    )
    assert.equal(report.targets[0].stderr, '[warm-oss-farm] no playback cassette at ~/fake.jsonl')
    assert.match(
      io.out.join(''),
      /- appa: scan_exit_3 — stderr: \[warm-oss-farm\] no playback cassette/,
    )
  })

  it('fails with exit 3 when the warm-farm script is missing (never an inert run)', async () => {
    const dir = scratch()
    const pack = await promotedPack(dir)
    const io = capture()
    const code = await harness.main(
      [
        'replay',
        '--pack-dir',
        pack,
        '--farm-dir',
        join(dir, 'farm'),
        '--foundry-dir',
        join(dir, 'nope'),
      ],
      { ...io.deps, exec: async () => assert.fail('must not scan') },
    )
    assert.equal(code, 3)
    assert.match(io.err.join(''), /warm_farm_script_missing/)
  })
})

describe('warm-farm cassette replay delta scorer', () => {
  const manifest = {
    schema: harness.PACK_SCHEMA,
    targets: {
      appa: { baseline: metrics(2, { missing_role_premise: 5, no_victim_canary: 2 }) },
      'appa-twin': { baseline: metrics(0) },
      appc: { baseline: metrics(4) },
    },
  }

  it('reports confirmed lift and rejection drop as PASS', () => {
    const s: Score = harness.scoreDelta(manifest, {
      appa: metrics(3, { missing_role_premise: 1, no_victim_canary: 2 }),
      'appa-twin': metrics(0),
    })
    assert.equal(s.exitCode, 0)
    assert.equal(s.verdict, 'PASS')
    const a = s.targets.find(r => r.target === 'appa') as Row
    assert.equal(a.status, 'lift')
    assert.equal(a.confirmedDelta, 1)
    assert.equal(a.rejectedDelta, -4)
    assert.deepEqual(a.rejectionDeltas, [
      { reasonCode: 'missing_role_premise', before: 5, after: 1, delta: -4 },
    ])
    assert.deepEqual(s.totals, {
      confirmedBefore: 2,
      confirmedAfter: 3,
      confirmedLift: 1,
      rejectedDelta: -4,
      cleanTwinFp: 0,
    })
  })

  it('fails closed (exit 1) on any clean-twin confirm, unknown twin count, or confirmed drop', () => {
    const fp: Score = harness.scoreDelta(manifest, { appa: metrics(5), 'appa-twin': metrics(1) })
    assert.equal(fp.exitCode, 1)
    assert.equal(fp.verdict, 'REGRESSION')
    assert.deepEqual(fp.failures, ['appa-twin:twin_fp'])
    assert.equal(fp.totals.cleanTwinFp, 1)
    const unknown: Score = harness.scoreDelta(manifest, {
      'appa-twin': { ...metrics(0), confirmed: null as unknown as number },
    })
    assert.deepEqual(unknown.failures, ['appa-twin:twin_fp'])
    const drop: Score = harness.scoreDelta(manifest, { appc: metrics(3) })
    assert.deepEqual(drop.failures, ['appc:regression'])
    assert.equal(drop.exitCode, 1)
  })

  it('treats scan failures and missing replay DBs as failures', () => {
    const s: Score = harness.scoreDelta(
      manifest,
      { appa: null, appc: null },
      { appa: 'scan_exit_2' },
    )
    assert.deepEqual(s.failures, ['appa:scan_failed', 'appc:replay_missing'])
    assert.equal(s.exitCode, 1)
    assert.match(harness.renderDeltaMarkdown(s), /REGRESSION/)
  })
})
