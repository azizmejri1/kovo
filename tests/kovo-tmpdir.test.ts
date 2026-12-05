/**
 * Kovo scratch dirs stay off the inode-capped `/tmp` tmpfs: `scripts/lib/kovo-tmpdir.mjs` resolves
 * `~/.cache/kovo/tmp` (or `$KOVO_TMPDIR`), never `$TMPDIR=/tmp`, and dispatch / merge / gate scripts use it.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-tmpdir.mjs')).href)) as {
  resolveKovoTmpDir: (
    env?: Record<string, string | undefined>,
    deps?: { home?: string; mkdir?: (d: string) => void },
  ) => string
  ensureKovoTmpEnv: (
    env?: Record<string, string | undefined>,
    deps?: { home?: string; mkdir?: (d: string) => void },
  ) => Record<string, string | undefined>
  KOVO_TMPDIR_SHELL_PRELUDE: string
}
const dispatch = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')).href
)) as Record<string, any>

const sandbox = mkdtempSync(join(tmpdir(), 'kovo-tmpdir-test-'))
after(() => rmSync(sandbox, { recursive: true, force: true }))

describe('kovo-tmpdir resolver', () => {
  it('defaults to ~/.cache/kovo/tmp (never /tmp) even when TMPDIR=/tmp, and creates it', () => {
    const made: string[] = []
    const dir = lib.resolveKovoTmpDir({ TMPDIR: '/tmp' }, { mkdir: d => made.push(d) })
    assert.equal(dir, join(homedir(), '.cache', 'kovo', 'tmp'))
    assert.ok(!dir.startsWith('/tmp/') && dir !== '/tmp')
    assert.deepEqual(made, [dir])
    const fakeHome = join(sandbox, 'home')
    const real = lib.resolveKovoTmpDir({}, { home: fakeHome })
    assert.equal(real, join(fakeHome, '.cache', 'kovo', 'tmp'))
    assert.ok(statSync(real).isDirectory(), 'directory is created with mkdir -p')
  })

  it('honors a trimmed KOVO_TMPDIR; blank falls back to the home default', () => {
    const custom = join(sandbox, 'custom scratch')
    assert.equal(lib.resolveKovoTmpDir({ KOVO_TMPDIR: `  ${custom}  `, TMPDIR: '/tmp' }), custom)
    assert.ok(existsSync(custom))
    const noop = { mkdir: () => {} }
    assert.equal(
      lib.resolveKovoTmpDir({ KOVO_TMPDIR: '   ' }, noop),
      join(homedir(), '.cache', 'kovo', 'tmp'),
    )
  })

  it('ensureKovoTmpEnv overrides TMPDIR=/tmp, sets KOVO_TMPDIR, and never mutates its input', () => {
    const input = { TMPDIR: '/tmp', PATH: '/usr/bin' }
    const out = lib.ensureKovoTmpEnv(input, { home: join(sandbox, 'h2') })
    const want = join(sandbox, 'h2', '.cache', 'kovo', 'tmp')
    assert.equal(out.TMPDIR, want)
    assert.equal(out.KOVO_TMPDIR, want)
    assert.equal(out.PATH, '/usr/bin')
    assert.equal(input.TMPDIR, '/tmp')
    const pinned = join(sandbox, 'pinned')
    assert.equal(lib.ensureKovoTmpEnv({ KOVO_TMPDIR: pinned, TMPDIR: '/tmp' }).TMPDIR, pinned)
  })

  it('shell prelude resolves $HOME/.cache/kovo/tmp on the executing node, overriding TMPDIR=/tmp', () => {
    const home = join(sandbox, 'remote-home')
    const r = spawnSync(
      'bash',
      ['-c', `${lib.KOVO_TMPDIR_SHELL_PRELUDE}; printf '%s|%s' "$TMPDIR" "$KOVO_TMPDIR"`],
      {
        env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, TMPDIR: '/tmp' },
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const want = join(home, '.cache', 'kovo', 'tmp')
    assert.equal(r.stdout, `${want}|${want}`)
    assert.ok(statSync(want).isDirectory())
  })
})

describe('dispatch / merge / gate scripts stay off /tmp', () => {
  it('the dispatched job command exports the scratch prelude before running worker-exec', () => {
    const cmd: string = dispatch.buildJobCommand({
      stream: 's',
      mode: 'implement',
      model: 'opus',
      baseSha: 'a'.repeat(40),
      localWorktree: null,
      promptB64: 'eA==',
    })
    const lines = cmd.split('\n')
    assert.equal(lines[0], lib.KOVO_TMPDIR_SHELL_PRELUDE)
    assert.ok(lines.at(-1)!.startsWith('exec node '))
  })

  it('no lease script creates temp dirs via os.tmpdir() or a /tmp mktemp default', () => {
    const files = [
      'scripts/kovo-dispatch.mjs',
      'scripts/merge-batch.mjs',
      'scripts/lib/kovo-dispatch-dag.mjs',
      'scripts/lib/kovo-dispatch-kernel-review.mjs',
      'scripts/lib/kovo-dispatch-results.mjs',
      'scripts/pool-scheduler.mjs',
    ]
    for (const f of files) {
      const src = readFileSync(join(REPO_ROOT, f), 'utf8')
      assert.ok(!/\btmpdir\(\)/.test(src), `${f} must use resolveKovoTmpDir(), not os.tmpdir()`)
    }
    const gate = readFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), 'utf8')
    assert.ok(!gate.includes('${TMPDIR:-/tmp}'), 'worker-gate.sh must not default scratch to /tmp')
    assert.match(gate, /KOVO_TMPDIR="\$\{KOVO_TMPDIR:-\$HOME\/\.cache\/kovo\/tmp\}"/)
    assert.match(gate, /export KOVO_TMPDIR TMPDIR/)
  })

  it('the remote pool preflight allocates its worktree root under KOVO_TMPDIR, never ${TMPDIR:-/tmp}', async () => {
    const pool = (await import(
      pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href
    )) as Record<string, any>
    const script: string = pool.buildRemotePreflightScript({
      sha: 'a'.repeat(40),
      baseSha: 'b'.repeat(40),
    })
    assert.ok(
      !script.includes('${TMPDIR:-/tmp}'),
      'remote preflight must not default scratch to /tmp',
    )
    assert.ok(!script.includes('/tmp/'), 'remote preflight must not hardcode /tmp')
    const kt = script.indexOf('kt="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"; mkdir -p "$kt"')
    const td = script.indexOf('mktemp -d "$kt/kovo-remote-XXXXXX"')
    assert.ok(
      kt >= 0 && td > kt,
      'remote preflight must mkdir -p the KOVO_TMPDIR root before mktemp',
    )
  })
})
