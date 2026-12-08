import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  buildStrictScopeBaseline,
  evaluateStrictScope,
  isWorkerAnalyzersPath,
  runStrictScope,
} from '../scripts/check-strict-scope.ts'
import { diffResponse as hostDiffResponse } from '../src/server/core/text/response-diff.ts'
import { RESPONSE_DIFF_MAX_TOKENS } from '../src/server/run-safety-budgets.ts'
import * as workerAnalyzers from '../worker/analyzers.ts'
import * as workerInspectors from '../worker/analyzers/inspectors.ts'

function withFixtureRepo(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-strict-scope-'))
  try {
    writeFileSync(
      join(dir, 'tsconfig.strict.json'),
      JSON.stringify({
        compilerOptions: {
          target: 'ES2022',
          module: 'ESNext',
          moduleResolution: 'bundler',
          lib: ['ES2022'],
          types: [],
          strict: true,
          noUncheckedIndexedAccess: true,
          exactOptionalPropertyTypes: true,
          incremental: true,
          tsBuildInfoFile: '.kovo/tsc-strict.tsbuildinfo',
          noEmit: true,
        },
        include: ['src/**/*.ts'],
      }),
    )
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function writeSource(dir: string, indexedReads: number): void {
  const lines = ['const xs: number[] = [1, 2, 3]']
  for (let i = 0; i < indexedReads; i += 1) lines.push(`export const v${i}: number = xs[${i}]`)
  const srcDir = join(dir, 'src')
  mkdirSync(srcDir, { recursive: true })
  writeFileSync(join(srcDir, 'a.ts'), `${lines.join('\n')}\n`)
}

describe('strict scope leak guard', () => {
  test('repo strict scope loads zero worker/analyzers/** files and stays within baseline', () => {
    const report = runStrictScope()
    assert.deepEqual(report.leakedFiles, [])
    assert.equal(report.regressions.length, 0, JSON.stringify(report.regressions.slice(0, 5)))
    assert.ok(report.roots > 0)
    assert.equal(Object.keys(report.counts).some(isWorkerAnalyzersPath), false)
  })

  test('worker analyzer path matcher covers facade + submodules only', () => {
    assert.equal(isWorkerAnalyzersPath('worker/analyzers.ts'), true)
    assert.equal(isWorkerAnalyzersPath('worker/analyzers/inspectors.ts'), true)
    assert.equal(isWorkerAnalyzersPath('worker/protocol.ts'), false)
    assert.equal(isWorkerAnalyzersPath('src/server/worker/analyzers.ts'), false)
  })

  test('leaked analyzer source fails even with zero diagnostics', () => {
    const r = evaluateStrictScope({
      sourceFiles: ['src/server/verify/a.ts', 'worker/analyzers/inspectors.ts'],
      rootFiles: new Set(['src/server/verify/a.ts']),
      counts: {},
      baseline: {},
    })
    assert.equal(r.ok, false)
    assert.deepEqual(r.leakedFiles, ['worker/analyzers/inspectors.ts'])
  })
})

describe('strict scope down-only ratchet', () => {
  test('rejects a count above baseline and a new unbaselined file; reports improvements', () => {
    const r = evaluateStrictScope({
      sourceFiles: ['a.ts', 'b.ts', 'c.ts'],
      rootFiles: new Set(['a.ts', 'b.ts']),
      counts: { 'a.ts': 3, 'b.ts': 1, 'c.ts': 2 },
      baseline: { 'a.ts': 2, 'b.ts': 4 },
    })
    assert.equal(r.ok, false)
    assert.deepEqual(r.regressions, [
      { file: 'a.ts', baseline: 2, current: 3 },
      { file: 'c.ts', baseline: 0, current: 2 },
    ])
    assert.deepEqual(r.improved, [{ file: 'b.ts', baseline: 4, current: 1 }])
    assert.equal(r.rootsDiags, 4)
    assert.equal(r.transitiveDiags, 2)
  })

  test('baseline serialization drops zero-count files and sorts keys', () => {
    assert.deepEqual(buildStrictScopeBaseline({ 'z.ts': 1, 'a.ts': 0, 'm.ts': 2 }).files, {
      'm.ts': 2,
      'z.ts': 1,
    })
  })

  test('--update-baseline lowers counts but refuses to raise them (fixture program)', () => {
    withFixtureRepo(dir => {
      const baselinePath = join(dir, 'baseline.json')
      writeSource(dir, 2)
      const bootstrap = runStrictScope({ rootDir: dir, baselinePath, updateBaseline: true })
      assert.equal(bootstrap.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 2 })

      writeSource(dir, 3)
      const regressed = runStrictScope({ rootDir: dir, baselinePath, updateBaseline: true })
      assert.equal(regressed.ok, false)
      assert.deepEqual(regressed.regressions, [{ file: 'src/a.ts', baseline: 2, current: 3 }])
      assert.equal(regressed.wroteBaseline, undefined)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 2 })

      writeSource(dir, 1)
      const lowered = runStrictScope({ rootDir: dir, baselinePath, updateBaseline: true })
      assert.equal(lowered.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 1 })
    })
  })
})

describe('host response-diff is the single control-vs-variant diff primitive', () => {
  test('the worker image does not regrow a diff-response analyzer copy', () => {
    assert.equal('diffResponse' in workerAnalyzers, false)
    assert.equal('diffResponse' in workerInspectors, false)
    assert.equal(Object.hasOwn(workerAnalyzers.ANALYZERS, 'diff-response'), false)
  })

  const cases: Array<
    [string, Parameters<typeof hostDiffResponse>[0], Parameters<typeof hostDiffResponse>[1]]
  > = [
    ['empty sides', {}, {}],
    [
      'spa shell twins',
      {
        status: 200,
        body: '<html><div id="root">App shell loading</div></html>',
        mediaType: 'text/html',
      },
      {
        status: 200,
        body: '<html><div id="root">App shell loading</div></html>',
        mediaType: 'text/html; charset=utf-8',
      },
    ],
    [
      'status + media change',
      { status: 404, body: 'not found here', mediaType: 'text/plain' },
      { status: 200, body: '{"items":[{"name":"widget"}]}', mediaType: 'application/json' },
    ],
    [
      'partial overlap',
      { status: 200, body: 'alpha beta gamma delta', mediaType: 'text/html' },
      { status: 200, body: 'alpha beta epsilon zeta theta', mediaType: 'text/html' },
    ],
  ]
  const expected: Record<string, Partial<ReturnType<typeof hostDiffResponse>>> = {
    'empty sides': {
      statusChanged: false,
      tokenSimilarity: 1,
      likelySpaCatchall: false,
      lengthDelta: 0,
    },
    'spa shell twins': {
      statusChanged: false,
      mediaTypeChanged: true,
      tokenSimilarity: 1,
      likelySpaCatchall: true,
    },
    'status + media change': {
      statusChanged: true,
      controlStatus: 404,
      probeStatus: 200,
      likelySpaCatchall: false,
    },
    'partial overlap': { tokenSimilarity: 0.2857, likelySpaCatchall: false },
  }
  for (const [name, control, probe] of cases) {
    test(name, () => {
      const host = hostDiffResponse(control, probe)
      assert.deepEqual({ ...host, ...expected[name] }, host)
      assert.equal(host.truncated, false)
    })
  }

  test('token ceiling is registered and over-ceiling sides report truncated (never silent)', () => {
    const words = (count: number, prefix: string) =>
      Array.from({ length: count }, (_, index) => `${prefix}${index}`).join(' ')
    const atCeiling = {
      status: 200,
      body: words(RESPONSE_DIFF_MAX_TOKENS, 'tok'),
      mediaType: 'text/html',
    }
    const overCeiling = {
      status: 200,
      body: `${atCeiling.body} ${words(50, 'tail')}`,
      mediaType: 'text/html',
    }
    for (const [control, probe, truncated] of [
      [atCeiling, atCeiling, false],
      [atCeiling, overCeiling, true],
      [overCeiling, atCeiling, true],
    ] as const) {
      const host = hostDiffResponse(control, probe)
      assert.equal(host.truncated, truncated)
    }
    assert.equal(hostDiffResponse(atCeiling, overCeiling).tokenSimilarity, 1)
  })
})
