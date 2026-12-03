/**
 * AGENTS.md hard 22 KB cap (`scripts/check-agents-md-size.ts`): the real AGENTS.md fits, a synthetic file at
 * exactly 22528 bytes passes, 22529 bytes fails with an actionable message, and worker-gate registers the
 * check as an in-process static check.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { MAX_AGENTS_MD_BYTES, checkAgentsMdSize, main } from '../scripts/check-agents-md-size.ts'
import { parseStaticCheckSpecs, specId, supportsInProcess } from '../scripts/run-static-checks.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function tempFile(t: { after: (fn: () => void) => void }, bytes: number): string {
  const dir = mkdtempSync(join(tmpdir(), 'agents-md-size-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'AGENTS.md')
  writeFileSync(file, Buffer.alloc(bytes, 'a'))
  assert.equal(statSync(file).size, bytes)
  return file
}

test('cap is exactly 22 KB (22528 bytes)', () => {
  assert.equal(MAX_AGENTS_MD_BYTES, 22528)
})

test('the real repo AGENTS.md is within the cap', () => {
  const report = checkAgentsMdSize()
  assert.equal(report.ok, true, report.error ?? 'expected PASS')
  assert.equal(report.file, join(REPO_ROOT, 'AGENTS.md'))
  assert.ok(report.bytes !== null && report.bytes <= 22528, `AGENTS.md is ${report.bytes} bytes`)
})

test('a file of exactly 22528 bytes passes', (t) => {
  const report = checkAgentsMdSize(tempFile(t, 22528))
  assert.deepEqual({ ok: report.ok, bytes: report.bytes, error: report.error }, { ok: true, bytes: 22528, error: undefined })
})

test('a file of 22529 bytes fails with an actionable message', (t) => {
  const report = checkAgentsMdSize(tempFile(t, 22529))
  assert.equal(report.ok, false)
  assert.equal(report.bytes, 22529)
  assert.match(report.error ?? '', /22529 bytes/)
  assert.match(report.error ?? '', /22528 bytes \(22 KB\)/)
  assert.match(report.error ?? '', /by 1 bytes/)
  assert.match(report.error ?? '', /agy truncates AGENTS\.md near ~24 KB/)
  assert.match(report.error ?? '', /\.agents\/skills\/room-manager\/SKILL\.md/)
})

test('a missing file fails closed instead of throwing', () => {
  const report = checkAgentsMdSize(join(tmpdir(), 'no-such-dir-agents-md-size', 'AGENTS.md'))
  assert.equal(report.ok, false)
  assert.equal(report.bytes, null)
  assert.match(report.error ?? '', /cannot read/)
})

test('main() returns 0/1 and honours --file and --max-bytes', async (t) => {
  const file = tempFile(t, 100)
  const origLog = console.log
  const origErr = console.error
  console.log = () => {}
  console.error = () => {}
  try {
    assert.equal(await main(['--file', file]), 0)
    assert.equal(await main(['--file', file, '--max-bytes', '99']), 1)
    assert.equal(await main(['--file', file, '--max-bytes', '100']), 0)
    assert.equal(await main(['--file', file, '--max-bytes', 'nope']), 1)
  } finally {
    console.log = origLog
    console.error = origErr
  }
})

test('worker-gate registers the AGENTS.md size cap as an in-process static check', () => {
  const res = spawnSync('bash', [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 })
  assert.equal(res.status, 0, res.stderr)
  const spec = parseStaticCheckSpecs(res.stdout).find(s => specId(s) === 'check-agents-md-size')
  assert.ok(spec, 'check-agents-md-size must be registered in worker-gate.sh')
  assert.ok(supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')))
})
