import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  formatContaminationReport,
  scanSourceTreeForContamination,
  scanSourceTreeForInternalProviders,
  scanTextForContamination,
  INTERNAL_PROVIDER_RULES,
  TEMPORARY_STRUCTURAL_ALLOWLIST,
} from '../scripts/check-v8-contamination.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function makeTempTree(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-contam-'))
  mkdirSync(join(dir, 'src', 'server'), { recursive: true })
  mkdirSync(join(dir, 'src', 'skills'), { recursive: true })
  return dir
}

interface CliRun { status: number; stdout: string; stderr: string }

function runNodeScript(args: string[]): Promise<CliRun> {
  return new Promise((resolveRun) => {
    execFile(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = (err as { code?: unknown } | null)?.code
      resolveRun({ status: err ? (typeof code === 'number' ? code : -1) : 0, stdout: String(stdout), stderr: String(stderr) })
    })
  })
}

// Every real-CLI smoke spawn in this file is independent (read-only real repo, or its own temp root), so they
// are launched together on first use and awaited by each CLI test, instead of paying ~4 serial node startups.
// They start only after the in-process real-repo scan above has run, so its `durationMs` bound is unaffected.
const cliTempDirs: string[] = []
after(() => {
  for (const dir of cliTempDirs) rmSync(dir, { recursive: true, force: true })
})
let cliRuns: { clean: Promise<CliRun>; serverLeak: Promise<CliRun>; uiLeak: Promise<CliRun> } | undefined
function startCliRuns(): NonNullable<typeof cliRuns> {
  if (cliRuns) return cliRuns
  const serverLeakDir = makeTempTree()
  cliTempDirs.push(serverLeakDir)
  writeFileSync(join(serverLeakDir, 'src', 'server', 'bad.ts'), 'export const host = "billing.internal"\n', 'utf8')
  const uiLeakDir = makeTempTree()
  cliTempDirs.push(uiLeakDir)
  mkdirSync(join(uiLeakDir, 'src', 'components', 'settings'), { recursive: true })
  writeFileSync(join(uiLeakDir, 'src', 'components', 'settings', 'Sheet.tsx'), 'export const label = "OpenScale"\n', 'utf8')
  cliRuns = {
    clean: runNodeScript(['scripts/check-v8-contamination.ts']),
    serverLeak: runNodeScript(['scripts/check-v8-contamination.ts', '--root', serverLeakDir]),
    uiLeak: runNodeScript(['scripts/check-v8-contamination.ts', '--root', uiLeakDir]),
  }
  return cliRuns
}

// Wall-clock ceiling for in-process real-repo scans. Contention-tolerant (10-worker merge-gate host load inflates
// a ~0.5-1s scan past 2s) while still catching catastrophic/super-linear regressions.
const REAL_REPO_SCAN_BUDGET_MS = 6000

describe('v8 anti-contamination lint (scripts/check-v8-contamination.ts)', () => {
  it('passes cleanly on the real repository src/server and src/skills trees', () => {
    const result = scanSourceTreeForContamination(REPO_ROOT)
    assert.equal(result.ok, true, formatContaminationReport(result))
    assert.equal(result.hits.length, 0)
    assert.ok(result.filesScanned > 10, `expected >10 scanned files, got ${result.filesScanned}`)
    assert.ok(result.durationMs < REAL_REPO_SCAN_BUDGET_MS, `expected fast scan (<${REAL_REPO_SCAN_BUDGET_MS}ms), took ${result.durationMs}ms`)
  })

  it('detects synthetic leaks across all 4 forbidden token families with exact file, line, and token', () => {
    const dir = makeTempTree()
    try {
      writeFileSync(
        join(dir, 'src', 'server', 'engine-leak.ts'),
        [
          'export const ok = true',
          'const archetype = "paygrid"',
          'const other = "ShipForge" + "nexusiam" + "connecthub"',
          'const ids = ["PG-C1", "PG-D2", "SF-C3", "SF-D1", "NX-C4", "NX-D3", "CH-C2", "CH-D1"]',
          'const hosts = ["https://vault.internal/api", "registry.internal", "billing.internal"]',
          'const canary = "mh_fake_secret_99"',
        ].join('\n'),
        'utf8',
      )
      writeFileSync(
        join(dir, 'src', 'skills', 'leaked-skill.md'),
        '# Guide\nNever target vault.internal or PG-C2 directly.\n',
        'utf8',
      )

      const result = scanSourceTreeForContamination(dir)
      assert.equal(result.ok, false)
      assert.equal(result.filesScanned, 2)

      // Exact file/line/token assertions across categories
      const hitKey = (file: string, line: number, token: string, category: string) =>
        result.hits.some(h => h.file === file && h.line === line && h.token === token && h.category === category)

      assert.ok(hitKey('src/server/engine-leak.ts', 2, 'paygrid', 'archetype_name'))
      assert.ok(hitKey('src/server/engine-leak.ts', 3, 'ShipForge', 'archetype_name'))
      assert.ok(hitKey('src/server/engine-leak.ts', 3, 'nexusiam', 'archetype_name'))
      assert.ok(hitKey('src/server/engine-leak.ts', 3, 'connecthub', 'archetype_name'))

      for (const id of ['PG-C1', 'PG-D2', 'SF-C3', 'SF-D1', 'NX-C4', 'NX-D3', 'CH-C2', 'CH-D1']) {
        assert.ok(hitKey('src/server/engine-leak.ts', 4, id, 'chain_or_twin_id'), `missing ${id}`)
      }
      for (const host of ['vault.internal', 'registry.internal', 'billing.internal']) {
        assert.ok(hitKey('src/server/engine-leak.ts', 5, host, 'internal_hostname'), `missing ${host}`)
      }
      assert.ok(hitKey('src/server/engine-leak.ts', 6, 'mh_fake_', 'synthetic_canary'))

      assert.ok(hitKey('src/skills/leaked-skill.md', 2, 'vault.internal', 'internal_hostname'))
      assert.ok(hitKey('src/skills/leaked-skill.md', 2, 'PG-C2', 'chain_or_twin_id'))

      const report = formatContaminationReport(result)
      assert.match(report, /FAIL/)
      assert.match(report, /src\/server\/engine-leak\.ts:2:/)
      assert.match(report, /src\/skills\/leaked-skill\.md:2:/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('excludes test files and benchmark directories from contamination failure', () => {
    const dir = makeTempTree()
    try {
      mkdirSync(join(dir, 'src', 'server', '__tests__'), { recursive: true })
      mkdirSync(join(dir, 'benchmarks', 'multihop-saas'), { recursive: true })
      writeFileSync(join(dir, 'src', 'server', 'clean.ts'), 'export const value = 42\n', 'utf8')
      writeFileSync(join(dir, 'src', 'server', 'clean.test.ts'), 'const x = "paygrid PG-C1 vault.internal mh_fake_1"\n', 'utf8')
      writeFileSync(join(dir, 'src', 'server', '__tests__', 'fixture.ts'), 'const y = "shipforge"\n', 'utf8')
      writeFileSync(join(dir, 'benchmarks', 'multihop-saas', 'app.ts'), 'const z = "connecthub"\n', 'utf8')

      const result = scanSourceTreeForContamination(dir)
      assert.equal(result.ok, true)
      assert.equal(result.filesScanned, 1)
      assert.equal(result.hits.length, 0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('CLI exits 0 on clean repo and exits 1 on a contaminated temp root', async () => {
    const runs = startCliRuns()
    // Settle every parallel CLI smoke here so none overlaps the later in-process `durationMs` scan bound.
    await Promise.all(Object.values(runs))
    const clean = await runs.clean
    assert.equal(clean.status, 0, clean.stderr)
    assert.match(clean.stdout, /v8-contamination: PASS/)

    const { status: exitStatus, stderr } = await runs.serverLeak
    assert.equal(exitStatus, 1)
    assert.match(stderr, /src\/server\/bad\.ts:1:/)
    assert.match(stderr, /billing\.internal/)
  })
})

describe('zero-allowlist internal-provider contamination pass (all of src/**)', () => {
  it('passes cleanly on the real repository src/** tree (UI, shared, and server)', () => {
    const result = scanSourceTreeForInternalProviders(REPO_ROOT)
    assert.equal(result.ok, true, formatContaminationReport(result, 'internal-provider-contamination'))
    assert.deepEqual(result.scannedDirs, ['src'])
    assert.ok(result.filesScanned > 500, `expected the whole src/** tree, got ${result.filesScanned}`)
    assert.ok(result.durationMs < REAL_REPO_SCAN_BUDGET_MS, `expected fast scan (<${REAL_REPO_SCAN_BUDGET_MS}ms), took ${result.durationMs}ms`)
  })

  it('fails closed on synthetic leaks in UI, shared, server, and nested test/benchmark dirs', () => {
    const dir = makeTempTree()
    try {
      mkdirSync(join(dir, 'src', 'components'), { recursive: true })
      mkdirSync(join(dir, 'src', 'server', 'benchmarks'), { recursive: true })
      writeFileSync(join(dir, 'src', 'components', 'Foo.tsx'), 'export const a = "Morph Ultra"\nexport const b = "OpenCode Go"\n', 'utf8')
      writeFileSync(join(dir, 'src', 'server', 'foo.ts'), 'const e = "https://api.morphllm.com/v1"\nconst h = "x-morph-ultra-output-remaining"\nconst o = "openscale"\n', 'utf8')
      writeFileSync(join(dir, 'src', 'shared.ts'), 'const k = "~/.config/guardian-fixtures/key"\nconst s = "x-opencode-session"\n', 'utf8')
      writeFileSync(join(dir, 'src', 'server', 'benchmarks', 'tier.ts'), 'const m = "morph_ultra"\n', 'utf8')

      const result = scanSourceTreeForInternalProviders(dir)
      assert.equal(result.ok, false)
      const has = (file: string, line: number, token: string) =>
        result.hits.some(h => h.file === file && h.line === line && h.token === token && h.category === 'internal_provider')
      assert.ok(has('src/components/Foo.tsx', 1, 'Morph Ultra'))
      assert.ok(has('src/components/Foo.tsx', 2, 'OpenCode'))
      assert.ok(has('src/server/foo.ts', 1, 'morphllm'))
      assert.ok(has('src/server/foo.ts', 2, 'x-morph-ultra'))
      assert.ok(has('src/server/foo.ts', 3, 'openscale'))
      assert.ok(has('src/shared.ts', 1, 'guardian-fixtures'))
      assert.ok(has('src/shared.ts', 2, 'x-opencode-session'))
      assert.ok(has('src/server/benchmarks/tier.ts', 1, 'morph_ultra'), 'strict pass must not skip benchmark-named dirs')
      assert.match(formatContaminationReport(result, 'internal-provider-contamination'), /internal-provider-contamination: FAIL/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('does not false-positive on unrelated morph words and still excludes *.test.* / *.spec.* files', () => {
    const dir = makeTempTree()
    try {
      mkdirSync(join(dir, 'src', 'components'), { recursive: true })
      writeFileSync(
        join(dir, 'src', 'components', 'glyphs.tsx'),
        'export function CopyMorphIcon() { return "copy-morph" }\n// isomorphic + polymorphic helpers; morphs between states\n',
        'utf8',
      )
      writeFileSync(join(dir, 'src', 'components', 'Foo.test.tsx'), 'const t = "Morph Ultra OpenCode Go openscale"\n', 'utf8')
      writeFileSync(join(dir, 'src', 'components', 'Foo.spec.ts'), 'const t = "guardian-fixtures"\n', 'utf8')
      const result = scanSourceTreeForInternalProviders(dir)
      assert.equal(result.ok, true, formatContaminationReport(result, 'internal-provider-contamination'))
      assert.equal(result.filesScanned, 1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('ignores the structural allowlist for internal-provider rules (zero allowlist, even if one is added)', () => {
    const allowlisted = Object.keys(TEMPORARY_STRUCTURAL_ALLOWLIST)[0]!
    const hits = scanTextForContamination(allowlisted, 'const p = "OpenCode Go"\n', INTERNAL_PROVIDER_RULES)
    assert.equal(hits.length, 1)
    for (const rule of INTERNAL_PROVIDER_RULES) {
      for (const set of Object.values(TEMPORARY_STRUCTURAL_ALLOWLIST)) {
        assert.equal(set.has(rule.id), false, `${rule.id} must never be allowlisted`)
      }
    }
  })

  it('CLI exits 1 when only a UI file leaks an internal provider', async () => {
    const { status: exitStatus, stderr } = await startCliRuns().uiLeak
    assert.equal(exitStatus, 1)
    assert.match(stderr, /internal-provider-contamination: FAIL/)
    assert.match(stderr, /src\/components\/settings\/Sheet\.tsx:1:/)
  })
})
