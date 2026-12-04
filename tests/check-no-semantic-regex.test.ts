/**
 * `scripts/check-no-semantic-regex.ts`: semantic-regex ban, anti-laundering word-list ban, `@syntactic-regex`
 * allowlist, monotonic per-file ratchet, and identifier tombstones.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  DEFAULT_BASELINE_REL,
  loadRatchet,
  nextRatchet,
  regexSemanticStems,
  runSemanticRegexCheck,
  scanSemanticSource,
  type SemanticRatchet,
} from '../scripts/check-no-semantic-regex.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-no-semantic-regex.ts')

const rules = (source: string, rel = 'engine/x.ts'): string[] => scanSemanticSource(source, { rel }).hits.map(h => h.invariant)

function scratchRepo(t: { after: (fn: () => void) => void }, files: Record<string, string>, ratchet?: SemanticRatchet): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-semantic-regex-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  if (ratchet) {
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(join(root, DEFAULT_BASELINE_REL), JSON.stringify(ratchet))
  }
  return root
}

function cli(root: string, ...args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    return { code: 0, out }
  } catch (err) {
    const e = err as { status: number; stdout: string; stderr: string }
    return { code: e.status, out: `${e.stdout}${e.stderr}` }
  }
}

const ratchetOf = (files: SemanticRatchet['files'], tombstones: SemanticRatchet['tombstones'] = []): SemanticRatchet => ({ version: 1, tombstones, files })

test('semantic regex literal and RegExp construction are caught (>= 2 lexicon stems)', () => {
  assert.deepEqual(rules('export const R = /\\b(?:admin|owner)\\b/i\n'), ['NO-SEMANTIC-REGEX'])
  assert.deepEqual(rules("export const R = new RegExp('tenant_id|workspace_id')\n"), ['NO-SEMANTIC-REGEX'])
  assert.deepEqual(rules("const PARTS = ['billing', 'invoice'].join('|')\nexport const R = RegExp(PARTS)\n"), ['NO-SEMANTIC-REGEX'], 'pattern built from a same-file const')
  assert.deepEqual(rules('export const R = /^[Aa]dm(?:in)|own(?:er)$/\n'), ['NO-SEMANTIC-REGEX'], 'class / group syntax cannot split a stem')
  assert.deepEqual(rules('export const R = /sessionCookie/\n'), ['NO-SEMANTIC-REGEX'], 'camelCase compounds count each stem')
  assert.deepEqual(rules('export const R = /\\badmin\\b/i\nexport const S = /remember|availability/\n'), [], 'single stem / incidental words are not semantic')
  assert.deepEqual(regexSemanticStems('x-(?:tenant|org)-id|organization'), ['organization', 'tenant'])
})

test('laundered word lists (string[], new Set([...]), Map keys, split strings) are caught', () => {
  assert.deepEqual(rules("export const CATEGORY_TOKENS = ['admin', 'owner', 'staff', 'misc']\n"), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  assert.deepEqual(rules("export const AUTH_CHECK_TOKENS = new Set(['authorize', 'permission', 'policy', 'can'])\n"), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  assert.deepEqual(rules("export const M = new Map([['admin', 3], ['owner', 2], ['member', 1], ['x', 0]])\n"), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  assert.deepEqual(rules("export const W = 'tenant workspace organization team'.split(' ')\n"), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  assert.deepEqual(rules("export const A = ['admin', 'owner', 'staff']\n"), [], 'fewer than 4 strings')
  assert.deepEqual(rules("export const B = ['admin', 'owner', 'alpha', 'beta']\n"), [], 'fewer than 3 stems')
})

test('@syntactic-regex tag exempts only inside allowlisted codec / redaction / lexer files', () => {
  const tagged = '// @syntactic-regex: redaction\nexport const R = /cookie|session/i\n'
  const above = '/**\n * @syntactic-regex: wire-grammar\n */\nexport const R = /cookie|session/i\n'
  assert.deepEqual(rules(tagged, 'redact.ts'), [])
  assert.deepEqual(rules(above, 'protocol/codecs/rest.ts'), [])
  assert.deepEqual(rules(tagged, 'core/http/headers.ts'), [])
  assert.deepEqual(rules("export const R = /cookie|session/i // @syntactic-regex: lexer\n", 'discovery/audit/guard-body-liveness.ts'), [])
  const outside = scanSemanticSource(tagged, { rel: 'engine/x.ts' }).hits
  assert.equal(outside.length, 1, 'tag ignored outside the allowlist')
  assert.match(outside[0]!.reason, /honoured only in allowlisted/)
  assert.deepEqual(rules(tagged, 'engine/redact.ts'), ['NO-SEMANTIC-REGEX'], 'basename look-alike is not allowlisted')
  assert.deepEqual(rules('// @syntactic-regex: semantic\nexport const R = /cookie|session/i\n', 'redact.ts'), ['NO-SEMANTIC-REGEX'], 'unknown tag kind')
  assert.deepEqual(rules('export const R = /cookie|session/i\n', 'redact.ts'), ['NO-SEMANTIC-REGEX'], 'allowlisted file still needs the tag')
})

test('ratchet blocks a count increase and any violation in a file absent from the ratchet', t => {
  const twoHits = 'export const A = /admin|owner/\nexport const B = /tenant|workspace/\n'
  const root = scratchRepo(t, { 'engine/old.ts': twoHits, 'engine/new.ts': 'export const C = /billing|invoice/\n', 'engine/clean.ts': 'export const D = /^\\d+$/\n' })
  const report = runSemanticRegexCheck(root, ratchetOf({ 'engine/old.ts': { 'NO-SEMANTIC-REGEX': 1 } }))
  assert.equal(report.ok, false)
  const ratchetMsgs = report.violations.filter(v => v.invariant === 'MONOTONIC-RATCHET').map(v => v.reason)
  assert.equal(ratchetMsgs.length, 2)
  assert.ok(ratchetMsgs.some(m => m.includes('engine/old.ts NO-SEMANTIC-REGEX count rose 1 -> 2')))
  assert.ok(ratchetMsgs.some(m => m.startsWith('new file engine/new.ts')))
  assert.equal(report.counts['engine/clean.ts'], undefined)
})

test('ratchet allows decreases and reports the file as lowerable; per-rule counts cannot be traded', t => {
  const root = scratchRepo(t, { 'engine/old.ts': 'export const A = /admin|owner/\n' })
  const down = runSemanticRegexCheck(root, ratchetOf({ 'engine/old.ts': { 'NO-SEMANTIC-REGEX': 3 }, 'engine/deleted.ts': { 'NO-SEMANTIC-REGEX': 1 } }))
  assert.equal(down.ok, true)
  assert.deepEqual(down.lowerable, ['engine/deleted.ts', 'engine/old.ts'])
  const traded = runSemanticRegexCheck(root, ratchetOf({ 'engine/old.ts': { 'NO-SEMANTIC-WORDLIST-MATCHER': 5 } }))
  assert.equal(traded.ok, false, 'word-list allowance does not cover a regex hit')
})

test('--update-baseline ratchets down, refuses increases / new files unless --force-init, and keeps tombstones', t => {
  const tombstones = [{ identifier: 'retiredThing', reason: 'gone' }]
  const root = scratchRepo(t, { 'engine/old.ts': 'export const A = /admin|owner/\n' }, ratchetOf({ 'engine/old.ts': { 'NO-SEMANTIC-REGEX': 2 }, 'engine/gone.ts': { 'NO-SEMANTIC-REGEX': 4 } }, tombstones))
  assert.equal(cli(root, '--update-baseline').code, 0)
  const lowered = loadRatchet(join(root, DEFAULT_BASELINE_REL))!
  assert.deepEqual(lowered.files, { 'engine/old.ts': { 'NO-SEMANTIC-REGEX': 1 } })
  assert.deepEqual(lowered.tombstones, tombstones)

  writeFileSync(join(root, 'src', 'server', 'engine', 'old.ts'), 'export const A = /admin|owner/\nexport const B = /tenant|role/\n')
  writeFileSync(join(root, 'src', 'server', 'engine', 'fresh.ts'), 'export const C = /billing|wallet/\n')
  const refused = cli(root, '--update-baseline')
  assert.equal(refused.code, 1)
  assert.match(refused.out, /refusing to raise engine\/fresh\.ts NO-SEMANTIC-REGEX 0 -> 1/)
  assert.match(refused.out, /refusing to raise engine\/old\.ts NO-SEMANTIC-REGEX 1 -> 2/)
  assert.deepEqual(loadRatchet(join(root, DEFAULT_BASELINE_REL))!.files, lowered.files, 'refused update leaves the ratchet untouched')
  assert.equal(cli(root).code, 1)

  assert.equal(cli(root, '--update-baseline', '--force-init').code, 0)
  assert.equal(cli(root).code, 0)
  const { refused: none } = nextRatchet(loadRatchet(join(root, DEFAULT_BASELINE_REL))!, { 'engine/old.ts': { 'NO-SEMANTIC-REGEX': 1 } }, false)
  assert.deepEqual(none, [])
})

test('missing ratchet fails closed unless bootstrapping with --update-baseline --force-init', t => {
  const root = scratchRepo(t, { 'engine/a.ts': 'export const A = /admin|owner/\n' })
  assert.equal(cli(root).code, 2)
  assert.equal(cli(root, '--update-baseline').code, 2)
  assert.equal(cli(root, '--update-baseline', '--force-init').code, 0)
  assert.equal(cli(root).code, 0)
})

test('tombstoned identifiers fail as identifiers, property names, and string keys; test files are not scanned', t => {
  const tombstones = [{ identifier: 'sessionCookieNameRegex', reason: 'retired name shortcut' }]
  const root = scratchRepo(t, {
    'boundary/a.ts': 'const sessionCookieNameRegex = 1\nexport default sessionCookieNameRegex\n',
    'boundary/b.ts': "export const o = { sessionCookieNameRegex: 1 }\nexport const k = o['sessionCookieNameRegex']\n",
    'boundary/c.test.ts': 'export const sessionCookieNameRegex = /admin|owner/\n',
    'boundary/d.ts': '// sessionCookieNameRegex was retired\nexport const ok = 1\n',
  })
  const report = runSemanticRegexCheck(root, ratchetOf({}, tombstones))
  const tomb = report.violations.filter(v => v.invariant === 'TOMBSTONE').map(v => `${v.file}:${v.line}`)
  assert.deepEqual(tomb, ['boundary/a.ts:1', 'boundary/a.ts:2', 'boundary/b.ts:1', 'boundary/b.ts:2'])
  assert.equal(report.filesScanned, 3)
})

test('committed ratchet passes on the current tree and tombstones sessionCookieNameRegex', () => {
  const ratchet = loadRatchet(join(REPO_ROOT, DEFAULT_BASELINE_REL))
  assert.ok(ratchet)
  assert.ok(ratchet.tombstones.some(ts => ts.identifier === 'sessionCookieNameRegex'))
  const report = runSemanticRegexCheck(REPO_ROOT, ratchet)
  assert.deepEqual(report.violations.map(v => `${v.file}:${v.line} ${v.invariant}`), [])
  assert.ok(report.filesScanned > 100)
  assert.equal(readFileSync(join(REPO_ROOT, DEFAULT_BASELINE_REL), 'utf8').endsWith('}\n'), true)
})
