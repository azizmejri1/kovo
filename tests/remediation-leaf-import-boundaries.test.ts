/**
 * Remediation leaf-import boundary guard (Council #38 W0 leaf extract).
 *
 * `src/server/remediation/**` and `src/server/app/compose/compose-run.ts` must reach their leaf helpers through
 * clean permanent homes (`safety-primitives.ts`, `core/dedup`, `verify/replay`, `boundary/custody`) so the final
 * cutover can delete legacy `verify/{inline,script,compiler}` without breaking patch generation or the Gate-6
 * patch retest. `verify/replay/` stays and is allowed.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, posix, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SERVER_ROOT = 'src/server'

function listTsFiles(relDir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(REPO_ROOT, relDir), { withFileTypes: true })) {
    const rel = posix.join(relDir, entry.name)
    if (entry.isDirectory()) out.push(...listTsFiles(rel))
    else if (entry.isFile() && /\.tsx?$/.test(entry.name)) out.push(rel)
  }
  return out
}

const SPECIFIER_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"]([^'"]+)['"]/g

/** Every relative module specifier in `rel`, resolved to a repo-relative `src/server/...` path. */
function resolvedImports(rel: string): string[] {
  const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
  const out: string[] = []
  for (const m of src.matchAll(SPECIFIER_RE)) {
    const spec = m[1]!
    if (!spec.startsWith('.')) continue
    out.push(
      relative(REPO_ROOT, resolve(REPO_ROOT, dirname(rel), spec))
        .split('\\')
        .join('/'),
    )
  }
  return out
}

const SCANNED = [
  ...listTsFiles(`${SERVER_ROOT}/remediation`),
  `${SERVER_ROOT}/app/compose/compose-run.ts`,
]

function offenders(prefixes: readonly string[]): string[] {
  const hits: string[] = []
  for (const rel of SCANNED) {
    for (const target of resolvedImports(rel)) {
      if (prefixes.some(p => target.startsWith(`${SERVER_ROOT}/${p}/`)))
        hits.push(`${rel} -> ${target}`)
    }
  }
  return hits
}

describe('remediation leaf import boundaries', () => {
  test('scanner sees remediation files and compose-run', () => {
    assert.ok(SCANNED.length > 5, 'expected remediation sources to be scanned')
    assert.ok(SCANNED.includes(`${SERVER_ROOT}/remediation/patch-workflow.ts`))
  })

  test('remediation/** and compose-run.ts import nothing from legacy verify/{inline,script,compiler}', () => {
    assert.deepEqual(offenders(['verify/inline', 'verify/script', 'verify/compiler']), [])
  })

  test('verify/replay stays an allowed home for patch-retest helpers', () => {
    const replay = SCANNED.flatMap(rel => resolvedImports(rel)).filter(t =>
      t.startsWith(`${SERVER_ROOT}/verify/replay/`),
    )
    assert.ok(replay.includes(`${SERVER_ROOT}/verify/replay/patch-retest-kernel.ts`))
    assert.ok(replay.includes(`${SERVER_ROOT}/verify/replay/composite-grant-helpers.ts`))
  })

  // Commit-diff mining is also consumed inside discovery (`program-graph-analysis.ts`, `phase0/repo-graph.ts`), so it
  // cannot move up into `remediation/` without inverting layers; it needs a discovery-layer home outside `graph/`.
  test(
    'remediation/** imports nothing from legacy discovery/graph',
    {
      todo: 'commit-diff mining needs a discovery-layer home outside discovery/graph (follow-up lease)',
    },
    () => {
      assert.deepEqual(offenders(['discovery/graph']), [])
    },
  )
})
