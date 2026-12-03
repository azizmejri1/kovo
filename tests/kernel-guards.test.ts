/**
 * Cut C0 — unit tests for the structural kernel ratchet guards (`scripts/check-kernel-guards.ts`).
 * Every case runs against a synthetic temp repo (manifest + sources + baseline); the real kernel is never touched.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  MAX_FILE_BYTES,
  MAX_LINE_LENGTH,
  buildKernelGuardsBaseline,
  loosenedRatchets,
  measureKernel,
  measureKernelSource,
  runKernelGuards,
  type KernelGuardsBaseline,
} from '../scripts/check-kernel-guards.ts'

const SMALL_SRC = [
  'export function statusIsOk(s: number): boolean {',
  '  return s >= 200 && s < 300',
  '}',
  '',
].join('\n')

const FILLER_LINE = `// ${'y'.repeat(96)}\n`

const LEGACY_SRC = [
  `export const legacyTable = '${'x'.repeat(200)}'`,
  'const is2xx = (s: number) => s >= 200 && s < 300',
  'export const denied = (s: number) => s === 401 || s === 403',
  FILLER_LINE.repeat(Math.ceil(MAX_FILE_BYTES / FILLER_LINE.length)),
  '',
].join('\n')

interface Fixture {
  root: string
  write: (rel: string, text: string) => void
  setManifest: (files: string[]) => void
  baseline: () => KernelGuardsBaseline
}

function makeFixture(t: TestContext, files: Record<string, string>): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mk-c0-guards-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const setManifest = (list: string[]): void => write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: list }))
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  setManifest(Object.keys(files))
  const baseline = (): KernelGuardsBaseline => {
    const m = measureKernel(root, Object.keys(files).sort())
    return buildKernelGuardsBaseline(m.files, m.totals)
  }
  return { root, write, setManifest, baseline }
}

const BASE_FILES = { 'src/server/verify/a.ts': SMALL_SRC, 'src/server/verify/legacy.ts': LEGACY_SRC }

test('measureKernelSource: counts long lines, max length, is2xx definitions and denied-status sets', () => {
  const m = measureKernelSource(LEGACY_SRC)
  assert.equal(m.longLines, 1)
  assert.ok(m.maxLineLength > MAX_LINE_LENGTH)
  assert.equal(m.is2xxCopies, 1)
  assert.equal(m.deniedStatusCopies, 1)
  assert.ok(m.bytes > MAX_FILE_BYTES, 'legacy fixture must start above the 35 KB target')
  const variants = measureKernelSource([
    'function is2xxStatus(s: number) { return s >= 200 && s < 300 }',
    'const helpers = { is2xx: (s: number) => s < 300 }',
    'const DENIED = new Set([401, 403])',
    'if (ctlStatus === 403 || ctlStatus === 401) return',
    'const isAllowed = is2xx(status)', // a call site, not a definition
  ].join('\n'))
  assert.equal(variants.is2xxCopies, 2)
  assert.equal(variants.deniedStatusCopies, 2)
})

test('runKernelGuards: PASSES on an unchanged tree against its own baseline', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const res = runKernelGuards({ repoRoot: fx.root, baseline: fx.baseline() })
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.match(res.summary, /^check-kernel-guards: PASS \(manifestFiles=2, totalBytes=\d+, over35KB=1, over160CharLines=1, is2xxCopies=1,/)
})

test('runKernelGuards: FAILS when a new >160-char code-golf line lands in a clean manifest file', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}export const shortHelper = 1\n`)
  fx.write('src/server/verify/legacy.ts', LEGACY_SRC.replace(FILLER_LINE, ''))
  assert.equal(runKernelGuards({ repoRoot: fx.root, baseline }).ok, true, 'short edits offset by kernel shrinkage stay green')
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}export const golf = [${Array.from({ length: 40 }, (_, i) => i).join(', ')}]\n`)
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('a.ts') && v.includes(`>${MAX_LINE_LENGTH}-char lines grew 0 -> 1`)), res.violations.join('\n'))
})

test('runKernelGuards: FAILS when a legacy long line grows longer even if the count is unchanged', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/legacy.ts', LEGACY_SRC.replace('x'.repeat(200), 'x'.repeat(260)).replace(FILLER_LINE, ''))
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('max line length grew')), res.violations.join('\n'))
})

test('runKernelGuards: FAILS when a >35 KB file grows, when a small file crosses 35 KB, and on total-byte growth', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/legacy.ts', `${LEGACY_SRC}// extra\n`)
  let res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('legacy.ts') && v.includes('file grew')), res.violations.join('\n'))
  assert.ok(res.violations.some(v => v.startsWith('total manifest bytes grew')))

  fx.write('src/server/verify/legacy.ts', LEGACY_SRC)
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}${'// pad\n'.repeat(Math.ceil(MAX_FILE_BYTES / 7) + 1)}`)
  res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('a.ts') && v.includes(`grew past ${MAX_FILE_BYTES} bytes`)), res.violations.join('\n'))
  assert.ok(res.violations.some(v => v.startsWith('files over')))
})

test('runKernelGuards: FAILS when a new duplicate is2xx helper or a new hard-coded 401/403 set is added', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}const is2xx = (s: number) => s >= 200 && s < 300\n`)
  let res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.startsWith('duplicate is2xx helper definitions grew 1 -> 2')), res.violations.join('\n'))

  fx.write('src/server/verify/a.ts', `${SMALL_SRC}export const refused = (s: number) => [401, 403].includes(s)\n`)
  res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.startsWith('hard-coded 401/403 denied-status checks grew 1 -> 2')), res.violations.join('\n'))
})

test('runKernelGuards: new manifest files must meet the targets outright; missing manifest files fail closed', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/new-oracle.ts', `export const wide = '${'z'.repeat(MAX_LINE_LENGTH)}'\n`)
  fx.setManifest([...Object.keys(BASE_FILES), 'src/server/verify/new-oracle.ts'])
  let res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('new-oracle.ts: new manifest file has 1 line(s)')), res.violations.join('\n'))

  fx.setManifest([...Object.keys(BASE_FILES), 'src/server/verify/ghost.ts'])
  res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('ghost.ts: listed in kernel manifest but missing on disk')))
})

test('runKernelGuards: PASSES (and reports tightenable ratchets) when bytes, long lines and duplicates shrink', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  const shrunk = LEGACY_SRC
    .replace(`export const legacyTable = '${'x'.repeat(200)}'`, "export const legacyTable = 'x'")
    .replace('const is2xx = (s: number) => s >= 200 && s < 300\n', '')
    .replace(FILLER_LINE.repeat(10), '')
  fx.write('src/server/verify/legacy.ts', shrunk)
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.equal(res.totals.over160CharLines, 0)
  assert.equal(res.totals.is2xxCopies, 0)
  assert.ok(res.totals.totalBytes < baseline.totals.totalBytes)
  assert.deepEqual(res.tightenable, ['src/server/verify/legacy.ts'])
})

test('loosenedRatchets: tighten-only baseline rewrite detects any loosening', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const current = fx.baseline()
  assert.deepEqual(loosenedRatchets(current, current), [])
  const looser: KernelGuardsBaseline = structuredClone(current)
  looser.totals.is2xxCopies += 1
  looser.files['src/server/verify/legacy.ts']!.longLines += 1
  const out = loosenedRatchets(current, looser)
  assert.ok(out.some(l => l.startsWith('totals.is2xxCopies')))
  assert.ok(out.some(l => l.includes('legacy.ts.longLines')))
})

test('real kernel manifest: committed baseline PASSES and matches the 52-file C0 starting point or a tighter one', () => {
  const res = runKernelGuards()
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.ok(res.totals.manifestFiles > 0)
  assert.match(res.summary, /^check-kernel-guards: PASS /)
})
