import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  checkDockerfileCopies,
  checkProdDeps,
  checkRepoDockerfileCopies,
  classifyPackage,
  collectProdImports,
  collectScanSources,
  dockerignoreMatcher,
  extractBundleStaticImports,
  extractRuntimeImports,
  imagePathsOf,
  packageNameOf,
  parseDockerfileStages,
  runtimeClosure,
} from '../scripts/check-prod-deps.ts'
import { loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import type { PackageJsonLike, PackageLockLike } from '../scripts/check-prod-deps.ts'

const ROOT = resolve(import.meta.dirname, '..')

// The real-repo scan (serve.ts closure + src/server/** AST walk, ~1.3s) is read-only and identical for both
// real-repo tests below; compute it once per file instead of once per test.
let realRepoScan: ReturnType<typeof collectScanSources> | undefined
const realRepoScanSources = (): ReturnType<typeof collectScanSources> =>
  (realRepoScan ??= collectScanSources(ROOT, { includeBuild: false }))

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

test('ignores statement-level import type / export type, node:* and bare builtins, and relative paths', () => {
  const { staticImports, dynamicImports } = collectProdImports({
    rel: 'src/server/types.ts',
    text: [
      "import type ts from 'typescript'",
      "import type { Plugin } from 'vite'",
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

test('inline-only `{ type A }` import/export clauses still load the module under Node type stripping', () => {
  const text = [
    "import type { A } from 'erased-a'",
    "import { type B } from 'kept-b'",
    "import { type C, type D as E } from './kept-local.ts'",
    "export type { F } from 'erased-f'",
    "export { type G } from 'kept-g'",
    "import { type H, value } from 'mixed-h'",
  ].join('\n')
  const kinds = extractRuntimeImports(text, 'src/server/x.ts').map(e => [e.specifier, e.kind])
  assert.deepEqual(kinds, [
    ['erased-a', 'typeOnly'],
    ['kept-b', 'value'],
    ['./kept-local.ts', 'value'],
    ['erased-f', 'typeOnly'],
    ['kept-g', 'value'],
    ['mixed-h', 'value'],
  ])
  const report = checkProdDeps({ packageJson: PKG, lock: LOCK, sources: [{ rel: 'src/server/p.ts', text: "import { type Plugin } from 'vite'" }] })
  assert.deepEqual(report.violations.map(v => [v.pkg, v.reason]), [['vite', 'dev-dependency']])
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
    write('scripts/cli.ts', "import { w } from '../worker/helper.ts'\nexport const c = w")
    write('worker/helper.ts', "import type { T } from './types-only.ts'\nexport const w: T = 1")
    write('worker/types-only.ts', 'export type T = number')
    write('worker/uncopied.ts', 'export const u = 1')
    write('src/server/worker-user.ts', "import { u } from '../../worker/uncopied.ts'\nexport const x = u")
    write('Dockerfile', [
      'FROM node:24 AS builder',
      'WORKDIR /app',
      'COPY . .',
      'FROM node:24 AS runtime',
      'WORKDIR /app',
      'COPY --from=builder /app/scripts ./scripts',
      'COPY --from=builder /app/src ./src',
      'COPY --from=builder /app/worker/helper.ts ./worker/helper.ts',
    ].join('\n'))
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
      'scripts/cli.ts',
      'scripts/serve.ts',
      'src/domain.ts',
      'src/server/runtime.ts',
      'src/server/worker-user.ts',
      'worker/helper.ts',
      'worker/uncopied.ts',
    ])
    const noBuild = collectScanSources(dir, { includeBuild: false })
    assert.equal(noBuild.buildScanned, false)
    assert.equal(noBuild.sources.some(s => s.rel.startsWith('build/')), false)

    const cli = spawnSync(process.execPath, [join(ROOT, 'scripts', 'check-prod-deps.ts'), '--root', dir, '--json'], { encoding: 'utf8' })
    assert.equal(cli.status, 1, cli.stderr)
    const parsed = JSON.parse(cli.stdout) as {
      violations: Array<{ file: string; pkg: string; reason: string }>
      dockerfile: { stage: string; violations: Array<{ file: string; importedBy: string; line: number; reason: string }> }
    }
    assert.deepEqual(parsed.violations.map(v => [v.file, v.pkg, v.reason]), [
      ['build/server/server.js', 'typescript', 'dev-dependency'],
      ['src/server/runtime.ts', 'typescript', 'dev-dependency'],
    ])
    assert.equal(parsed.dockerfile.stage, 'runtime')
    // worker/types-only.ts is reached only via `import type` (erased) -> not required in the image.
    assert.deepEqual(parsed.dockerfile.violations.map(v => [v.file, v.importedBy, v.line, v.reason]), [
      ['worker/uncopied.ts', 'src/server/worker-user.ts', 1, 'not-copied'],
    ])

    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { zod: '4', typescript: '5' } }))
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ packages: { 'node_modules/zod': {}, 'node_modules/typescript': {} } }))
    writeFileSync(join(dir, 'Dockerfile'), `${readFileSync(join(dir, 'Dockerfile'), 'utf8')}\nCOPY --from=builder /app/worker ./worker\n`)
    const fixed = spawnSync(process.execPath, [join(ROOT, 'scripts', 'check-prod-deps.ts'), '--root', dir], { encoding: 'utf8' })
    assert.equal(fixed.status, 0, fixed.stdout + fixed.stderr)
    assert.match(fixed.stdout, /check-prod-deps: PASS/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('real repo: every static runtime package import is reachable under npm ci --omit=dev', () => {
  const packageJson = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as PackageJsonLike
  const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8')) as PackageLockLike
  const { sources } = realRepoScanSources()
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

test('Dockerfile model: stages, WORKDIR, COPY . ., --from chains, file vs dir dests, external images, unmodelled globs', () => {
  const dirs = new Set(['src', 'worker', 'worker/kovo_verify', 'scripts'])
  const stages = parseDockerfileStages([
    '# syntax=docker/dockerfile:1',
    'FROM docker:27-cli AS docker-cli',
    'FROM node:24 AS builder',
    'WORKDIR /app',
    'COPY package.json package-lock.json ./',
    'COPY . .',
    'FROM builder AS mid',
    'FROM node:24 AS runtime',
    'WORKDIR /srv',
    'WORKDIR app',
    'COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker',
    'COPY --from=mid /app/src ./src',
    'COPY --from=builder /app/worker/analyzers.ts ./worker/analyzers.ts',
    'COPY --from=builder /app/worker/kovo_verify \\',
    '     ./worker/kovo_verify',
    'COPY --from=builder ["/app/LICENSE", "/app/README.md", "./docs/"]',
    'COPY --from=builder /app/scripts/*.ts ./scripts/',
    'COPY --from=builder / /full',
  ].join('\n'), rel => dirs.has(rel))
  assert.deepEqual(stages.map(s => [s.name, s.workdir]), [['docker-cli', '/'], ['builder', '/app'], ['mid', '/app'], ['runtime', '/srv/app']])
  const runtime = stages[3]
  assert.deepEqual(imagePathsOf(runtime, 'src/server/x.ts'), ['/srv/app/src/server/x.ts', '/full/app/src/server/x.ts'])
  assert.deepEqual(imagePathsOf(runtime, 'worker/analyzers.ts'), ['/srv/app/worker/analyzers.ts', '/full/app/worker/analyzers.ts'])
  assert.deepEqual(imagePathsOf(runtime, 'worker/kovo_verify/a.py'), ['/srv/app/worker/kovo_verify/a.py', '/full/app/worker/kovo_verify/a.py'])
  assert.deepEqual(imagePathsOf(runtime, 'LICENSE'), ['/srv/app/docs/LICENSE', '/full/app/LICENSE'])
  assert.deepEqual(imagePathsOf(runtime, 'worker/bridge.ts'), ['/full/app/worker/bridge.ts'])
  assert.deepEqual(imagePathsOf(runtime, 'package.json'), ['/full/app/package.json', '/full/app/package.json'])
  assert.deepEqual(runtime.unmodelled.map(u => [u.source, u.line]), [['/app/scripts/*.ts', 17]])
  // An unmodelled glob covers nothing (fail closed) — scripts/serve.ts is not placed under /srv/app.
  assert.equal(imagePathsOf(runtime, 'scripts/serve.ts').includes('/srv/app/scripts/serve.ts'), false)
})

test('.dockerignore matcher follows Docker semantics (root-anchored, dir exclusion, **, ! re-include, last rule wins)', () => {
  const ignored = dockerignoreMatcher(['# comment', 'tests', '*.log', '**/fixtures', 'docs/', '!docs/keep.md', '/build'].join('\n'))
  assert.equal(ignored('tests/a.test.ts'), 'tests')
  assert.equal(ignored('src/tests/a.ts'), null, 'non-** patterns are root-anchored')
  assert.equal(ignored('boot.log'), '*.log')
  assert.equal(ignored('logs/boot.log'), null, '`*` never crosses a directory separator')
  assert.equal(ignored('src/server/fixtures/x.ts'), '**/fixtures')
  assert.equal(ignored('docs/a.md'), 'docs/')
  assert.equal(ignored('docs/keep.md'), null)
  assert.equal(ignored('build/server/server.js'), '/build')
  assert.equal(ignored('worker/analyzers.ts'), null)
})

test('Dockerfile COPY guard: fails closed on a dockerignored runtime file and on a missing runtime stage', () => {
  const imp = { target: 'worker/analyzers.ts', from: 'src/server/a.ts', line: 3, specifier: '../../worker/analyzers.ts', syntax: 'import' as const }
  const dockerfile = 'FROM node:24 AS builder\nWORKDIR /app\nCOPY . .\nFROM node:24 AS runtime\nWORKDIR /app\nCOPY --from=builder /app/worker ./worker\nCOPY --from=builder /app/src ./src\n'
  const base = { dockerfile, roots: ['src/server/a.ts'], localImports: [imp], isDirectory: (rel: string) => rel === 'worker' || rel === 'src' }
  assert.deepEqual(checkDockerfileCopies(base).violations, [])
  const ignoredReport = checkDockerfileCopies({ ...base, dockerignore: 'worker/analyzers.ts\n' })
  assert.deepEqual(ignoredReport.violations.map(v => [v.file, v.reason]), [['worker/analyzers.ts', 'dockerignored']])
  const empty = checkDockerfileCopies({ ...base, dockerfile: '# no stages\n' })
  assert.equal(empty.violations.length, 1)
  assert.equal(empty.stage, '(none)')
})

test('real repo Dockerfile: the runtime stage carries every repo-local runtime file (and the guard catches a dropped COPY like worker/analyzers.ts)', () => {
  const scan = realRepoScanSources()
  assert.ok(scan.sources.some(s => s.rel === 'scripts/cli.ts'), 'scan set must include scripts/cli.ts')
  // worker/analyzers.ts is reached only via parser-worker-entry.ts's lazy `import()` (the control-vs-variant
  // diff lives host-side in core/text/response-diff.ts), so it is a recorded local import rather than a traversed source.
  assert.ok(
    scan.localImports.some(i => i.target === 'worker/analyzers.ts' && i.from === 'src/server/parser-worker-entry.ts'),
    'scan must record the src/server/** import of worker/analyzers.ts',
  )
  const fixed = checkRepoDockerfileCopies(ROOT, scan)
  assert.ok(fixed, 'repo root must have a Dockerfile')
  assert.equal(fixed.stage, 'runtime')
  assert.equal(fixed.appRoot, '/app')
  assert.deepEqual(fixed.violations.map(v => v.detail), [])
  assert.deepEqual(fixed.unmodelled, [])

  const dockerfile = readFileSync(join(ROOT, 'Dockerfile'), 'utf8')
  const copyLine = /^COPY --from=builder \/app\/worker\/analyzers\.ts \.\/worker\/analyzers\.ts\n/m
  assert.match(dockerfile, copyLine)
  const broken = checkDockerfileCopies({
    dockerfile: dockerfile.replace(copyLine, ''),
    dockerignore: readFileSync(join(ROOT, '.dockerignore'), 'utf8'),
    roots: scan.sources.map(s => s.rel),
    localImports: scan.localImports,
    isDirectory: rel => ['src', 'scripts', 'build', 'public', 'drizzle', 'worker', 'worker/kovo_verify'].includes(rel),
  })
  assert.deepEqual(broken.violations.map(v => [v.file, v.reason, v.importedBy]), [
    ['worker/analyzers.ts', 'not-copied', 'src/server/parser-worker-entry.ts'],
  ])
  assert.match(broken.violations[0].detail, /COPY --from=builder \/app\/worker\/analyzers\.ts \.\/worker\/analyzers\.ts/)
})

test('real repo worker/Dockerfile: the worker image carries bridge.ts and its local import closure through worker/.dockerignore', () => {
  // The worker image builds from the `worker/` context behind an allowlist `.dockerignore` (`*` + `!file`),
  // so a new local module must be both COPYed and un-ignored or buildx fails with "not found".
  const workerRoot = join(ROOT, 'worker')
  const closure = runtimeClosure(loadResolverConfig(workerRoot), ['bridge.ts'])
  assert.ok(closure.sources.some(s => s.rel === 'analyzers.ts'), 'closure must follow bridge.ts into analyzers.ts')
  const dockerfile = readFileSync(join(workerRoot, 'Dockerfile'), 'utf8')
  const dockerignore = readFileSync(join(workerRoot, '.dockerignore'), 'utf8')
  const input = {
    dockerfile,
    roots: closure.sources.map(s => s.rel),
    localImports: closure.localImports,
    isDirectory: (rel: string) => ['rules'].includes(rel),
  }
  const report = checkDockerfileCopies({ ...input, dockerignore })
  assert.equal(report.appRoot, '/opt/kovo-worker')
  assert.deepEqual(report.violations.map(v => v.detail), [])
  assert.deepEqual(report.unmodelled, [])

  // Guard sanity: dropping an allowlist entry for an imported module fails closed as `dockerignored`.
  const reIncludeLine = /^!js-ast-api-explorer\.ts\n/m
  assert.match(dockerignore, reIncludeLine)
  const broken = checkDockerfileCopies({ ...input, dockerignore: dockerignore.replace(reIncludeLine, '') })
  assert.deepEqual(broken.violations.map(v => [v.file, v.reason, v.importedBy]), [
    ['js-ast-api-explorer.ts', 'dockerignored', 'analyzers/js-harvest.ts'],
  ])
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
