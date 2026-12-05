/**
 * bug-hunt-gate.mjs: `$0` diff-gate for the recurring bug-hunt factory skill. Hermetic: every case
 * builds its own temp git repo, temp ledger, and temp red-lock path; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'bug-hunt-gate.mjs',
)
type Fn = (...args: any[]) => any
const gateMod = (await import(pathToFileURL(SCRIPT).href)) as { markAudited: Fn; LENSES: string[] }
const LENSES = [
  'storage-ui-mcp',
  'kernel-replay-narrative',
  'c16-protocol-floor',
  'real-cve-circularity',
  'lifecycle-concurrency',
  'accel-vel-infra',
]

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const cleanEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  return {
    ...env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Gate Test',
    GIT_AUTHOR_EMAIL: 'gate@test.invalid',
    GIT_COMMITTER_NAME: 'Gate Test',
    GIT_COMMITTER_EMAIL: 'gate@test.invalid',
  }
}

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'bug-hunt-gate-'))
  tmpRoots.push(dir)
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env = cleanEnv()
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const commit = (files: Record<string, number>, msg = 'change') => {
    for (const [file, lines] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      const body = Array.from({ length: lines }, (_, i) => `line ${i} ${msg}`).join('\n')
      writeFileSync(join(repo, file), `${body}\n`)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const ledger = join(dir, 'state', 'bug-hunt-ledger.json')
  const redLock = join(dir, 'state', 'main-red.lock')
  const run = (...args: string[]) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--json', '--repo', repo, '--ledger', ledger, '--red-lock', redLock, ...args],
      { encoding: 'utf8', env },
    )
    return { status: r.status, stderr: r.stderr, json: r.stdout ? JSON.parse(r.stdout) : null }
  }
  const gate = (...args: string[]) => {
    const r = run(...args)
    assert.equal(r.status, 0, r.stderr)
    return r.json
  }
  return { dir, repo, git, commit, ledger, redLock, run, gate }
}

describe('bug-hunt diff gate', () => {
  it('yields silently when main-red.lock is present', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.redLock), { recursive: true })
    writeFileSync(s.redLock, 'verify.yml red on abc123\n')
    const out = s.gate()
    assert.equal(out.action, 'YIELD_RED_MAIN')
    assert.equal(out.reason, 'verify.yml red on abc123')
    assert.equal(existsSync(s.ledger), false, 'yield must not create the ledger')
  })

  it('treats a missing ledger as the initial full run with the first lens pair', () => {
    const s = sandbox()
    const head = s.commit({ 'src/a.ts': 3 })
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.initialRun, true)
    assert.equal(out.headSha, head)
    assert.deepEqual(out.lenses, [
      { lens: 'storage-ui-mcp', model: 'opus' },
      { lens: 'kernel-replay-narrative', model: 'fable' },
    ])
    assert.deepEqual(out.knownOpenFingerprints, [])
    assert.deepEqual(out.knownFixedFingerprints, [])
  })

  it('treats an unreachable lastAuditedSha as an initial run', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.ledger), { recursive: true })
    const ghost = 'f'.repeat(40)
    writeFileSync(
      s.ledger,
      JSON.stringify({ lastAuditedSha: ghost, rotationCursor: 4, runs: [], findings: {} }),
    )
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.initialRun, true)
    assert.equal(out.lastAuditedSha, ghost)
    assert.deepEqual(
      out.lenses.map((l: { lens: string }) => l.lens),
      ['lifecycle-concurrency', 'accel-vel-infra'],
    )
  })

  it('soaks only below both thresholds even when tests churn 500 lines', () => {
    const s = sandbox()
    const base = s.commit({ 'src/a.ts': 3 })
    s.gate('--mark-audited', base)
    s.commit({ 'src/a.ts': 40 }, 'small prod fix')
    s.commit({ 'tests/big.test.ts': 250, 'src/lib/x.test.ts': 250 }, 'test churn')
    s.commit({ 'tests/more.test.ts': 30 }, 'more tests')
    s.commit({ 'scripts/tool.mjs': 20 }, 'script tweak')
    s.commit({ 'docs/notes.md': 400 }, 'docs only')
    const out = s.gate()
    assert.equal(out.action, 'SOAK_ONLY')
    assert.equal(out.initialRun, false)
    assert.equal(out.nonTestCommits, 2)
    assert.ok(out.nonTestChangedLoc < 250, `loc=${out.nonTestChangedLoc}`)
    assert.equal(out.range, `${base}..HEAD`)
  })

  it('runs full at >= 3 non-test commits', () => {
    const s = sandbox()
    s.gate('--mark-audited', s.commit({ 'src/a.ts': 3 }))
    s.commit({ 'src/a.ts': 4 }, 'one')
    s.commit({ 'worker/w.ts': 2 }, 'two')
    s.commit({ 'packages/p/index.ts': 2 }, 'three')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.nonTestCommits, 3)
    assert.ok(out.nonTestChangedLoc < 250)
  })

  it('runs full at >= 250 non-test LOC in a single commit', () => {
    const s = sandbox()
    s.gate('--mark-audited', s.commit({ 'src/a.ts': 3 }))
    s.commit({ 'src/big.ts': 260 }, 'big feature')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.nonTestCommits, 1)
    assert.ok(out.nonTestChangedLoc >= 250)
  })

  it('cycles --mark-audited --advance-rotation 2 through all six lenses and wraps modulo 6', () => {
    const s = sandbox()
    const seen: string[] = []
    let last = ''
    for (let i = 0; i < 4; i++) {
      last = s.commit({ 'src/a.ts': i + 2 }, `round ${i}`)
      const out = s.gate()
      seen.push(...out.lenses.map((l: { lens: string }) => l.lens))
      assert.deepEqual(
        out.lenses.map((l: { model: string }) => l.model),
        ['opus', 'fable'],
      )
      const mark = s.gate(
        '--mark-audited',
        'HEAD',
        '--advance-rotation',
        '2',
        '--summary',
        '{"newBugs":0}',
      )
      assert.equal(mark.lastAuditedSha, last)
      assert.equal(mark.rotationCursor, ((i + 1) * 2) % 6)
    }
    assert.deepEqual(seen, [...LENSES, LENSES[0], LENSES[1]])
    assert.deepEqual(gateMod.LENSES, LENSES)
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.equal(ledger.lastAuditedSha, last)
    assert.equal(ledger.runs.length, 4)
    assert.deepEqual(ledger.runs[0].summary, { newBugs: 0 })
    assert.equal(ledger.runs[1].previousSha, ledger.runs[0].sha)
    assert.deepEqual(
      readdirSync(dirname(s.ledger)).filter(f => f.includes('.tmp-')),
      [],
    )
  })

  it('keeps only the last 50 runs and rejects unresolvable shas', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const head = s.git('rev-parse', 'HEAD')
    for (let i = 0; i < 52; i++) {
      gateMod.markAudited({ repo: s.repo, ledgerPath: s.ledger, sha: head, advance: 1 })
    }
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.equal(ledger.runs.length, 50)
    assert.equal(ledger.rotationCursor, 52 % 6)
    const bad = s.run('--mark-audited', 'deadbeefdeadbeef')
    assert.equal(bad.status, 1)
  })

  it('records findings atomically by fingerprint and exposes open/fixed sets', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const base = {
      file: 'src/server/x.ts',
      symbol: 'doThing',
      class: 'race',
      severity: 'P1',
      line: 10,
    }
    const first = s.gate('--record-finding', JSON.stringify({ ...base, summary: 'lost update' }))
    assert.equal(first.fingerprint, 'src/server/x.ts:doThing:race')
    assert.equal(first.created, true)
    s.gate(
      '--record-finding',
      JSON.stringify({ id: 'BH-7', file: 'src/y.ts', status: 'in_flight' }),
    )
    s.gate('--record-finding', JSON.stringify({ id: 'BH-8', file: 'src/z.ts', status: 'wont_fix' }))
    const upd = s.gate(
      '--record-finding',
      JSON.stringify({ ...base, status: 'fixed', fixBranch: 'agents/fix-x' }),
    )
    assert.equal(upd.created, false)
    assert.equal(upd.finding.summary, 'lost update', 'upsert preserves prior fields')
    assert.equal(upd.finding.fixBranch, 'agents/fix-x')

    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.deepEqual(Object.keys(ledger.findings).sort(), [
      'BH-7',
      'BH-8',
      'src/server/x.ts:doThing:race',
    ])
    assert.equal(ledger.findings['src/server/x.ts:doThing:race'].status, 'fixed')
    assert.deepEqual(
      readdirSync(dirname(s.ledger)).filter(f => f.includes('.tmp-')),
      [],
    )

    const out = s.gate()
    assert.deepEqual(out.knownOpenFingerprints, ['BH-7'])
    assert.deepEqual(out.knownFixedFingerprints, ['BH-8', 'src/server/x.ts:doThing:race'])

    assert.equal(s.run('--record-finding', '{"file":"only-file.ts"}').status, 1)
    assert.equal(s.run('--record-finding', '{"id":"BH-9","status":"maybe"}').status, 1)
    assert.equal(s.run('--record-finding', 'not json').status, 1)
  })

  it('fails closed on a corrupt ledger instead of overwriting it', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.ledger), { recursive: true })
    writeFileSync(s.ledger, '{ truncated')
    const r = s.run()
    assert.equal(r.status, 2)
    assert.match(r.stderr, /corrupt ledger/)
    assert.equal(readFileSync(s.ledger, 'utf8'), '{ truncated')
  })

  it('lists dirty files from non-main worktrees as active leases', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const wt = join(s.dir, 'wt-stream')
    s.git('worktree', 'add', '-q', '-b', 'agents/stream', wt)
    writeFileSync(join(wt, 'src', 'a.ts'), 'edited\n')
    writeFileSync(join(wt, 'src', 'new.ts'), 'new\n')
    writeFileSync(join(s.repo, 'src', 'main-only.ts'), 'main dirt is not a lease\n')
    const out = s.gate()
    assert.deepEqual(out.activeLeaseFiles, ['src/a.ts', 'src/new.ts'])
    assert.equal(out.activeLeaseFilesTruncated, false)
    assert.equal(out.worktrees[0].branch, 'agents/stream')
  })
})
