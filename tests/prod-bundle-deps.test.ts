import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  checkProdDeps,
  classifyPackage,
  collectProdImports,
  collectScanSources,
  extractBundleStaticImports,
  packageNameOf,
} from '../scripts/check-prod-deps.ts'
import type { PackageJsonLike, PackageLockLike } from '../scripts/check-prod-deps.ts'

const ROOT = resolve(import.meta.dirname, '..')

const PKG: PackageJsonLike = {
  name: 'kovo',
  dependencies: { 'drizzle-orm': '1.0.0', zod: '4.0.0', '@scope/runtime': '1.0.0' },
  devDependencies: { typescript: '^5.9.3', vite: '8.0.0' },
}
const LOCK: PackageLockLike = {
  packages: {
    '': {},
    'node_modules/drizzle-orm': { version: '1.0.0' },
    'node_modules/zod': { version: '4.0.0' },
    'node_modules/@scope/runtime': { version: '1.0.0' },
    'node_modules/seroval': { version: '1.0.0' },
    'node_modules/typescript': { version: '5.9.3', dev: true },
    'node_modules/vite': { version: '8.0.0', dev: true },
    'node_modules/devopt': { version: '1.0.0', devOptional: true },
    'node_modules/opt-only': { version: '1.0.0', optional: true },
  },
}

test('packageNameOf strips sub-paths and ignores builtins, relative, alias, and protocol specifiers', () => {
  assert.equal(packageNameOf('drizzle-orm/sqlite-core'), 'drizzle-orm')
  assert.equal(packageNameOf('@earendil-works/pi-ai/models'), '@earendil-works/pi-ai')
  assert.equal(packageNameOf('ipaddr.js'), 'ipaddr.js')
  for (const spec of ['node:fs', './local.ts', '../up.js', '/abs/x.js', '#internal', '~/alias', 'virtual:entry', 'data:text/javascript,1']) {
    assert.equal(packageNameOf(spec), null, spec)
  }
  assert.equal(packageNameOf('fs', { isNodeBuiltin: true }), null)
})

test('passes on clean production dependencies (direct and transitive non-dev lock entries)', () => {
  const report = checkProdDeps({
    packageJson: PKG,
    lock: LOCK,
    sources: [{
      rel: 'src/server/a.ts',
      text: [
        "import { eq } from 'drizzle-orm'",
        "import { sqliteTable } from 'drizzle-orm/sqlite-core'",
        "import * as z from 'zod'",
        "export { thing } from '@scope/runtime/sub'",
        "import { serialize } from 'seroval'",
        "import kovo from 'kovo'",
      ].join('\n'),
    }],
  })
  assert.deepEqual(report.violations, [])
  assert.deepEqual(report.packages, ['@scope/runtime', 'drizzle-orm', 'kovo', 'seroval', 'zod'])
  assert.deepEqual(report.transitivePackages, ['seroval'])
})

test('fails closed on a static import of a devDependency (the v0.0.3 typescript boot crash)', () => {
  const report = checkProdDeps({
    packageJson: PKG,
    lock: LOCK,
    sources: [
      { rel: 'src/server/verify/policy-loader.ts', text: "import ts from 'typescript'\nexport const k = ts.SyntaxKind" },
      { rel: 'build/server/server.js', text: "import ts from 'typescript';\nexport * from 'vite';\nconsole.log(ts)" },
    ],
  })
  assert.deepEqual(
    report.violations.map(v => [v.pkg, v.file, v.line, v.reason]),
    [
      ['typescript', 'build/server/server.js', 1, 'dev-dependency'],
      ['typescript', 'src/server/verify/policy-loader.ts', 1, 'dev-dependency'],
      ['vite', 'build/server/server.js', 2, 'dev-dependency'],
    ],
  )
})

test('fails closed on lock drift: direct dependency still marked dev, devOptional, optional, or missing in package-lock.json', () => {
  const pkg: PackageJsonLike = { dependencies: { typescript: '^5.9.3', devopt: '1', 'opt-only': '1', ghost: '1' } }
  assert.equal(classifyPackage('typescript', pkg, LOCK).reason, 'lock-dev-only')
  assert.equal(classifyPackage('devopt', pkg, LOCK).reason, 'lock-dev-only')
  assert.equal(classifyPackage('opt-only', pkg, LOCK).reason, 'lock-optional')
  assert.equal(classifyPackage('ghost', pkg, LOCK).reason, 'missing-from-lock')
  assert.equal(classifyPackage('undeclared', { dependencies: {} }, LOCK).reason, 'missing-from-lock')
  assert.equal(classifyPackage('zod', PKG, LOCK).reason, null)
})

test('ignores import type, type-only bindings, node:* and bare builtins, and relative paths', () => {
  const { staticImports, dynamicImports } = collectProdImports({
    rel: 'src/server/types.ts',
    text: [
      "import type ts from 'typescript'",
      "import { type Plugin } from 'vite'",
      "export type { UserConfig } from 'vite'",
      "import { readFileSync } from 'node:fs'",
      "import path from 'path'",
      "import { helper } from './helper.ts'",
      "export * from '../shared/x.ts'",
    ].join('\n'),
  })
  assert.deepEqual(staticImports, [])
  assert.deepEqual(dynamicImports, [])
})

test('dynamic import()/require() are reported as optional, never as static violations', () => {
  const report = checkProdDeps({
    packageJson: PKG,
    lock: LOCK,
    sources: [{
      rel: 'src/server/optional.ts',
      text: "export async function f() { try { return await import('typescript') } catch { return null } }",
    }],
  })
  assert.deepEqual(report.violations, [])
  assert.deepEqual(report.optionalDynamic.map(d => d.pkg), ['typescript'])
})

test('bundle extractor reads only top-level static import/export-from statements via the TS AST', () => {
  const edges = extractBundleStaticImports(
    [
      "import a from 'pkg-a';",
      "import 'side-effect';",
      "export { b } from 'pkg-b/sub';",
      "export * from '@s/pkg-c';",
      "import { x } from './chunk-1.js';",
      "const s = \"import nope from 'not-real'\";",
      "async function lazy() { return import('lazy-only') }",
    ].join('\n'),
    'build/server/server.js',
  )
  assert.deepEqual(edges.map(e => [e.specifier, e.syntax, e.line]), [
    ['pkg-a', 'import', 1],
    ['side-effect', 'import', 2],
    ['pkg-b/sub', 'export-from', 3],
    ['@s/pkg-c', 'export-star', 4],
    ['./chunk-1.js', 'import', 5],
  ])
})

test('scan set: serve.ts closure + src/server/** (tests excluded) + build/server/** when present', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-prod-deps-'))
  try {
    const write = (rel: string, text: string): void => {
      mkdirSync(join(dir, rel, '..'), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
    write('package.json', JSON.stringify({ name: 'fixture', dependencies: { zod: '4' }, devDependencies: { typescript: '5' } }))
    write('package-lock.json', JSON.stringify({ packages: { 'node_modules/zod': {}, 'node_modules/typescript': { dev: true } } }))
    write('scripts/serve.ts', "import { d } from '../src/domain.ts'\nexport const s = d")
    write('src/domain.ts', "import * as z from 'zod'\nexport const d = z")
    write('src/unreached.ts', "import ts from 'typescript'\nexport const u = ts")
    write('src/server/runtime.ts', "import ts from 'typescript'\nexport const r = ts")
    write('src/server/test-helpers.ts', "import ts from 'typescript'\nexport const t = ts")
    write('src/server/x.test.ts', "import ts from 'typescript'\nexport const t = ts")
    write('build/server/server.js', "import ts from 'typescript';\nexport default ts;")

    const withBuild = collectScanSources(dir)
    assert.equal(withBuild.buildScanned, true)
    assert.deepEqual(withBuild.sources.map(s => s.rel), [
      'build/server/server.js',
      'scripts/serve.ts',
      'src/domain.ts',
      'src/server/runtime.ts',
    ])
    const noBuild = collectScanSources(dir, { includeBuild: false })
    assert.equal(noBuild.buildScanned, false)
    assert.equal(noBuild.sources.some(s => s.rel.startsWith('build/')), false)

    const cli = spawnSync(process.execPath, [join(ROOT, 'scripts', 'check-prod-deps.ts'), '--root', dir, '--json'], { encoding: 'utf8' })
    assert.equal(cli.status, 1, cli.stderr)
    const parsed = JSON.parse(cli.stdout) as { violations: Array<{ file: string; pkg: string; reason: string }> }
    assert.deepEqual(parsed.violations.map(v => [v.file, v.pkg, v.reason]), [
      ['build/server/server.js', 'typescript', 'dev-dependency'],
      ['src/server/runtime.ts', 'typescript', 'dev-dependency'],
    ])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('real repo: every static runtime package import is reachable under npm ci --omit=dev', () => {
  const packageJson = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as PackageJsonLike
  const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8')) as PackageLockLike
  const { sources } = collectScanSources(ROOT, { includeBuild: false })
  assert.ok(sources.some(s => s.rel === 'scripts/serve.ts'), 'scan set must include scripts/serve.ts')
  assert.ok(sources.some(s => s.rel === 'src/server/verify/policy-loader.ts'), 'scan set must include src/server/**')
  assert.equal(sources.some(s => /\.test\.ts$/.test(s.rel)), false, 'tests must be excluded')
  const report = checkProdDeps({ sources, packageJson, lock })
  assert.deepEqual(report.violations.map(v => `${v.file}:${v.line} ${v.pkg} ${v.reason}`), [])
  assert.ok(report.packages.includes('typescript'), 'runtime typescript import must be scanned')
  assert.equal(Object.hasOwn(packageJson.dependencies ?? {}, 'typescript'), true, 'typescript must be a production dependency')
  assert.equal(Object.hasOwn(packageJson.devDependencies ?? {}, 'typescript'), false)
  assert.equal(lock.packages?.['node_modules/typescript']?.dev, undefined, 'package-lock must not mark typescript dev:true')
})

function sanitizeBootLog(logs: string): { status: number | null; out: string; stderr: string } {
  const res = spawnSync('bash', ['-c', 'source "$1" && sanitize_boot_log', 'sanitize', join(ROOT, 'scripts', 'release-smoke-vm.sh')], {
    input: logs,
    encoding: 'utf8',
  })
  // Mirror the driver's `$(...)` capture, which strips trailing newlines.
  return { status: res.status, out: res.stdout.replace(/\n+$/, ''), stderr: res.stderr }
}

test('release smoke scorecard: sanitize_boot_log surfaces the Node boot crash as one compact line', () => {
  const logs = [
    'node:internal/modules/package_json_reader:268',
    '  throw new ERR_MODULE_NOT_FOUND(packageName, fileURLToPath(base), null);',
    '        ^',
    '',
    "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'typescript' imported from /app/build/server/server.js",
    '    at Object.getPackageJSONURL (node:internal/modules/package_json_reader:268:9)',
    '{',
    "  code: 'ERR_MODULE_NOT_FOUND'",
    '}',
    '',
    'Node.js v24.13.1',
  ].join('\n')
  const res = sanitizeBootLog(logs)
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.out, "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'typescript' imported from /app/build/server/server.js")
})

test('release smoke scorecard: sanitize_boot_log redacts URLs, credentials, and token-like runs; empty when no error', () => {
  const token = 'Z'.repeat(40)
  const res = sanitizeBootLog(`TypeError: fetch failed https://user:pw@example.test/p?q=1 api_key=abc123 Authorization: Bearer abcdef ${token}\n`)
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.out.startsWith('TypeError: fetch failed <url> api_key=<redacted>'), res.out)
  for (const leaked of ['example.test', 'user:pw', 'abc123', 'abcdef', token]) {
    assert.equal(res.out.includes(leaked), false, `must not leak ${leaked}`)
  }
  assert.equal(res.out.includes('\n'), false)
  assert.ok(res.out.length <= 240)

  const fallback = sanitizeBootLog('booting\n<--- Last few GCs --->\nFATAL ERROR: Reached heap limit Allocation failed\n')
  assert.equal(fallback.out, 'FATAL ERROR: Reached heap limit Allocation failed')
  assert.equal(sanitizeBootLog('listening on :8000\nok\n').out, '')
  assert.equal(sanitizeBootLog(`Error: ${'x'.repeat(31)} ${'y '.repeat(300)}`).out.length, 240)
})
