/**
 * Changed-files-only oxfmt gate (`scripts/check-oxfmt-changed.mjs`) in synthetic git repos: new files must be
 * oxfmt-canonical (and `--write` fixes them), kernel files are skipped, legacy (non-canonical on base) files
 * only fail on NEW long packed lines, already-canonical files ratchet, and the real repo diff passes.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts/check-oxfmt-changed.mjs')
const skip = existsSync(join(REPO_ROOT, 'node_modules/.bin/oxfmt'))
  ? false
  : 'oxfmt is not installed'

const CLEAN = 'export function add(a: number, b: number): number {\n  return a + b\n}\n'
const PACKED_ARGS = Array.from({ length: 24 }, (_, i) => `argumentNumber${i}`).join(', ')
const PACKED = `export function packed(${PACKED_ARGS}) { return [${PACKED_ARGS}] }\n`
const LONG_STRING = `export const message = '${'x'.repeat(180)}'\n`

type Ctx = { after: (fn: () => void) => void }

function write(repo: string, rel: string, text: string) {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

/** Temp repo: `main` holds `base`, then a `topic` branch commits `head` (both rel -> text maps). */
function repoWith(t: Ctx, base: Record<string, string>, head: Record<string, string>) {
  const repo = mkdtempSync(join(tmpdir(), 'oxfmt-changed-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'pipe' })
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'oxfmt-test@example.invalid')
  git('config', 'user.name', 'Oxfmt Tester')
  git('config', 'commit.gpgsign', 'false')
  for (const [rel, text] of Object.entries({ 'README.md': 'x\n', ...base })) write(repo, rel, text)
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'topic')
  for (const [rel, text] of Object.entries(head)) write(repo, rel, text)
  git('add', '.')
  git('commit', '-q', '-m', 'head')
  return repo
}

function run(cwd: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8' })
  return { code: r.status, out: `${r.stdout}${r.stderr}` }
}

test('a cleanly formatted new TS file passes', { skip }, t => {
  const repo = repoWith(t, {}, { 'src/server/clean.ts': CLEAN })
  const r = run(repo, '--base', 'main')
  assert.equal(r.code, 0, r.out)
  assert.match(r.out, /1 canonical \+ 0 legacy file\(s\): OK/)
})

test('a packed new TS file fails, --write fixes it, then the check passes', { skip }, t => {
  const packedRepo = repoWith(t, {}, { 'scripts/packed.ts': PACKED })
  const first = run(packedRepo, '--base', 'main')
  assert.equal(first.code, 1, first.out)
  assert.match(first.out, /FAIL scripts\/packed\.ts: not oxfmt-canonical/)
  assert.equal(run(packedRepo, '--base', 'main', '--write').code, 0)
  const fixed = readFileSync(join(packedRepo, 'scripts/packed.ts'), 'utf8')
  assert.ok(
    fixed.split('\n').every(line => line.length <= 100),
    'oxfmt wrapped the packed line',
  )
  assert.equal(run(packedRepo, '--working', '--base', 'main').code, 0)
})

test('kernel-manifest and src/server/kernel files are skipped', { skip }, t => {
  const manifest = JSON.stringify({ files: ['src/server/composite-receipt.ts'] })
  const repo = repoWith(
    t,
    { 'scripts/kernel-manifest.json': manifest },
    {
      'src/server/composite-receipt.ts': PACKED,
      'src/server/kernel/verdict.ts': PACKED,
      'docs/notes.ts': PACKED,
    },
  )
  const r = run(repo, '--base', 'main', '--json')
  assert.equal(r.code, 0, r.out)
  assert.match(JSON.parse(r.out).note, /0 eligible changed files/)
})

test(
  'legacy files fail only on new packed lines (strings, moves and untouched lines are exempt)',
  { skip },
  t => {
    const packed2 = PACKED.replace('packed', 'packedTwo')
    const ok = repoWith(
      t,
      { 'src/legacy.ts': `${PACKED}${CLEAN}${packed2}` },
      {
        'src/legacy.ts': `${PACKED}${packed2}${CLEAN}${LONG_STRING}export const added = 1\n`,
      },
    )
    const okRun = run(ok, '--base', 'main', '--json')
    assert.equal(okRun.code, 0, okRun.out)
    assert.deepEqual(JSON.parse(okRun.out).legacy, ['src/legacy.ts'])

    const bad = repoWith(
      t,
      { 'src/legacy.ts': `${PACKED}${CLEAN}` },
      {
        'src/legacy.ts': `${PACKED}${CLEAN}${PACKED}${PACKED.replace('packed', 'packedAgain')}`,
      },
    )
    const badRun = run(bad, '--base', 'main', '--json')
    assert.equal(badRun.code, 1, badRun.out)
    const failures = JSON.parse(badRun.out).failures as { path: string; line: number }[]
    assert.deepEqual(
      failures.map(f => [f.path, f.line]),
      [
        ['src/legacy.ts', 5],
        ['src/legacy.ts', 6],
      ],
    )
  },
)

test('files already canonical on base stay canonical (whole-file ratchet)', { skip }, t => {
  const repo = repoWith(
    t,
    { 'tests/fixture-clean.ts': CLEAN },
    {
      'tests/fixture-clean.ts': `${CLEAN}export const  spaced = {a:1}\n`,
    },
  )
  const r = run(repo, '--base', 'main')
  assert.equal(r.code, 1, r.out)
  assert.match(r.out, /FAIL tests\/fixture-clean\.ts: not oxfmt-canonical/)
})

test('real repo branch diff passes and worker-gate registers the check', { skip }, () => {
  const r = run(REPO_ROOT)
  assert.equal(r.code, 0, r.out)
  const specs = execFileSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  assert.match(specs, /^oxfmt changed-files format gate\tnode\tscripts\/check-oxfmt-changed\.mjs/m)
})
