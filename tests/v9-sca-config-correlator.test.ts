import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { scanAndCorrelateAppSca } from '../src/server/v9/sca-config-correlator.ts'
import type { ScaAdvisoryEntry, ScaCorrelationResult, TrivyRunner, TrivyRunOutcome } from '../src/server/v9/sca-config-correlator.ts'
import { serializeTrivyRunner } from '../src/server/v9/sca-lockfile-scanner.ts'

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}

function withRepo(fn: (root: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-sca-'))
    mkdirSync(join(root, '.git'))
    try { await fn(root) } finally { rmSync(root, { recursive: true, force: true }) }
  }
}

const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
const depsOnly = { catalog: [], trivy: 'off' } as const
const versionsOf = (r: ScaCorrelationResult, name: string): string[] => r.scan.dependencies.filter(d => d.name === name).map(d => d.version).sort()
const dep = (r: ScaCorrelationResult, name: string) => {
  const d = r.scan.dependencies.find(x => x.name === name)
  assert.ok(d, `dependency ${name} parsed`)
  return d
}

// Synthetic advisories (test-only IDs) for a CMS whose exploitability depends on app configuration.
const CMS_CATALOG: readonly ScaAdvisoryEntry[] = [
  {
    id: 'test-cms-password-recovery', ecosystem: 'npm', packageName: 'payload', cveIds: ['CVE-2099-0001'], severity: 'high',
    vulnClass: 'password_recovery', title: 'Synthetic CMS password-recovery token handling flaw',
    affected: [{ introduced: '2.0.0', fixed: '2.4.1' }], requiredSurfaces: ['password_recovery'],
  },
  {
    id: 'test-cms-json-filter', ecosystem: 'npm', packageName: 'payload', cveIds: ['CVE-2099-0002'], severity: 'critical',
    vulnClass: 'sqli', title: 'Synthetic CMS JSON where-filter query injection on PostgreSQL',
    affected: [{ fixed: '2.4.1' }], requiredSurfaces: ['json_where_filter'],
  },
  {
    id: 'test-build-tool', ecosystem: 'npm', packageName: 'synthetic-bundler', cveIds: ['CVE-2099-0003'], severity: 'high',
    vulnClass: 'path_traversal', title: 'Synthetic dev-server path traversal', affected: [{ fixed: '5.0.0' }], requiredSurfaces: [],
  },
  {
    id: 'test-transitive-lib', ecosystem: 'npm', packageName: 'synthetic-parser', cveIds: ['CVE-2099-0004'], severity: 'medium',
    vulnClass: 'prototype_pollution', title: 'Synthetic parser prototype pollution', affected: [{ fixed: '1.2.0' }], requiredSurfaces: [],
  },
]

// ---------------------------------------------------------------------------------------------------------
// Lockfile extraction
// ---------------------------------------------------------------------------------------------------------
test('package-lock v3: pins, dev flags, nested + link entries, lockfile lines', withRepo(async root => {
  put(root, 'package.json', json({ name: 'app', dependencies: { next: '^14.1.0' }, devDependencies: { typescript: '5.4.0' } }))
  put(root, 'package-lock.json', json({
    name: 'app', lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { next: '^14.1.0' } },
      'node_modules/next': { version: '14.1.0' },
      'node_modules/typescript': { version: '5.4.0', dev: true },
      'node_modules/a': { version: '1.0.0' },
      'node_modules/a/node_modules/b': { version: '2.0.0' },
      'node_modules/linked': { resolved: 'packages/linked', link: true },
      'packages/linked': { name: 'linked', version: '0.0.1' },
    },
  }))
  const r = await scanAndCorrelateAppSca(root, depsOnly)
  assert.deepEqual(r.scan.lockfiles, ['package-lock.json'])
  assert.deepEqual(versionsOf(r, 'next'), ['14.1.0'])
  assert.equal(dep(r, 'next').direct, true)
  assert.equal(dep(r, 'next').dev, false)
  assert.equal(dep(r, 'typescript').dev, true)
  assert.deepEqual(versionsOf(r, 'b'), ['2.0.0'])
  assert.equal(dep(r, 'a').direct, false)
  assert.equal(r.scan.dependencies.some(d => d.name === 'linked'), false)
  assert.equal(dep(r, 'next').line, 11)
  assert.equal(r.leads.length, 0)
}))

test('package-lock v1 legacy dependencies tree is walked recursively', withRepo(async root => {
  put(root, 'package-lock.json', json({
    lockfileVersion: 1,
    dependencies: { express: { version: '4.18.0', dependencies: { qs: { version: '6.10.0' } } }, mocha: { version: '10.0.0', dev: true } },
  }))
  const r = await scanAndCorrelateAppSca(root, depsOnly)
  assert.deepEqual(versionsOf(r, 'express'), ['4.18.0'])
  assert.deepEqual(versionsOf(r, 'qs'), ['6.10.0'])
  assert.equal(dep(r, 'mocha').dev, true)
}))

test('monorepo: app without its own lockfile falls back to the root pnpm v9 lockfile and its importer', withRepo(async root => {
  put(root, 'pnpm-lock.yaml', [
    "lockfileVersion: '9.0'",
    '',
    'importers:',
    '  .:',
    '    devDependencies:',
    '      turbo:',
    '        specifier: 2.0.0',
    '        version: 2.0.0',
    '  apps/web:',
    '    dependencies:',
    "      '@scope/ui':",
    '        specifier: 1.2.3',
    '        version: 1.2.3(react@18.2.0)',
    '      next:',
    '        specifier: 14.1.0',
    '        version: 14.1.0(react@18.2.0)',
    '    devDependencies:',
    '      vitest:',
    '        specifier: 1.0.0',
    '        version: 1.0.0',
    '',
    'packages:',
    '',
    "  '@scope/ui@1.2.3':",
    '    resolution: {integrity: sha512-x}',
    '  next@14.1.0:',
    '    resolution: {integrity: sha512-y}',
    '  vitest@1.0.0:',
    '    resolution: {integrity: sha512-z}',
    '  turbo@2.0.0:',
    '    resolution: {integrity: sha512-w}',
    '',
    'snapshots:',
    '',
    "  '@scope/ui@1.2.3(react@18.2.0)': {}",
    '  next@14.1.0(react@18.2.0):',
    '    dependencies:',
    '      react: 18.2.0',
    '',
  ].join('\n'))
  put(root, 'apps/web/src/index.ts', 'export const x = 1\n')
  const r = await scanAndCorrelateAppSca(join(root, 'apps/web'), depsOnly)
  assert.equal(r.appRelPath, 'apps/web')
  assert.deepEqual(r.scan.lockfiles, ['pnpm-lock.yaml'])
  assert.deepEqual(versionsOf(r, '@scope/ui'), ['1.2.3'])
  assert.deepEqual(versionsOf(r, 'next'), ['14.1.0'])
  assert.equal(dep(r, 'next').line, 26)
  assert.equal(dep(r, 'next').direct, true)
  assert.equal(dep(r, 'vitest').dev, true)
  assert.equal(dep(r, 'turbo').direct, false, 'root importer deps are not this app\'s direct deps')
}))

test('pnpm v6 (dev flags) and v5 (slash keys with peer suffix) lockfiles', withRepo(async root => {
  put(root, 'v6/pnpm-lock.yaml', [
    "lockfileVersion: '6.0'",
    'dependencies:',
    '  express:',
    '    specifier: 4.18.0',
    '    version: 4.18.0',
    'packages:',
    '  /express@4.18.0:',
    '    resolution: {integrity: sha512-a}',
    '    dev: false',
    '  /@types/node@20.0.0:',
    '    resolution: {integrity: sha512-b}',
    '    dev: true',
    '',
  ].join('\n'))
  put(root, 'v5/pnpm-lock.yaml', [
    'lockfileVersion: 5.4',
    'packages:',
    '  /@babel/core/7.20.0_supports-color@5.5.0:',
    '    resolution: {integrity: sha512-c}',
    '    dev: true',
    '  /koa/2.14.0:',
    '    resolution: {integrity: sha512-d}',
    '    dev: false',
    '',
  ].join('\n'))
  const v6 = await scanAndCorrelateAppSca(join(root, 'v6'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(v6, 'express'), ['4.18.0'])
  assert.equal(dep(v6, 'express').direct, true)
  assert.equal(dep(v6, '@types/node').dev, true)
  const v5 = await scanAndCorrelateAppSca(join(root, 'v5'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(v5, '@babel/core'), ['7.20.0'])
  assert.equal(dep(v5, '@babel/core').dev, true)
  assert.deepEqual(versionsOf(v5, 'koa'), ['2.14.0'])
}))

test('yarn.lock v1 and berry formats; workspace entries skipped', withRepo(async root => {
  put(root, 'classic/yarn.lock', [
    '# yarn lockfile v1',
    '',
    '"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":',
    '  version "1.1.4"',
    '  resolved "https://registry.example.invalid/@scope/pkg/-/pkg-1.1.4.tgz"',
    '',
    'express@^4.17.0:',
    '  version "4.17.3"',
    '',
  ].join('\n'))
  put(root, 'berry/yarn.lock', [
    '__metadata:',
    '  version: 8',
    '',
    '"next@npm:^14.0.0":',
    '  version: 14.0.4',
    '  resolution: "next@npm:14.0.4"',
    '',
    '"web@workspace:apps/web":',
    '  version: 0.0.0-use.local',
    '',
  ].join('\n'))
  const classic = await scanAndCorrelateAppSca(join(root, 'classic'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(classic, '@scope/pkg'), ['1.1.4'])
  assert.equal(dep(classic, '@scope/pkg').line, 3)
  assert.deepEqual(versionsOf(classic, 'express'), ['4.17.3'])
  const berry = await scanAndCorrelateAppSca(join(root, 'berry'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(berry, 'next'), ['14.0.4'])
  assert.equal(berry.scan.dependencies.some(d => d.name === 'web'), false)
}))

test('go.mod require block + single require, indirect marked non-direct', withRepo(async root => {
  put(root, 'svc/go.mod', [
    'module example.invalid/svc',
    '',
    'go 1.22',
    '',
    'require github.com/gin-gonic/gin v1.9.0',
    '',
    'require (',
    '\tgithub.com/golang-jwt/jwt/v5 v5.0.0',
    '\tgolang.org/x/net v0.17.0 // indirect',
    ')',
    '',
  ].join('\n'))
  const r = await scanAndCorrelateAppSca(join(root, 'svc'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(r.scan.lockfiles, ['svc/go.mod'])
  assert.deepEqual(versionsOf(r, 'github.com/gin-gonic/gin'), ['v1.9.0'])
  assert.equal(dep(r, 'github.com/gin-gonic/gin').line, 5)
  assert.equal(dep(r, 'golang.org/x/net').direct, false)
  assert.equal(dep(r, 'github.com/golang-jwt/jwt/v5').direct, true)
}))

test('requirements.txt / pyproject.toml / poetry.lock: exact pins only, extras + markers, dev groups', withRepo(async root => {
  put(root, 'py/requirements.txt', [
    '# web deps',
    'Django==4.2.0  # pinned',
    'requests[socks]==2.31.0 ; python_version >= "3.8"',
    'flask>=2.0',
    '-r other.txt',
    'Some_Pkg==1.0.post1',
    '',
  ].join('\n'))
  put(root, 'py/requirements-dev.txt', 'pytest==7.4.0\n')
  put(root, 'py/pyproject.toml', [
    '[project]',
    'name = "svc"',
    'dependencies = [',
    '  "fastapi==0.100.0",',
    '  "uvicorn>=0.20",',
    ']',
    '',
    '[tool.poetry.group.dev.dependencies]',
    'black = "23.1.0"',
    '',
  ].join('\n'))
  const r = await scanAndCorrelateAppSca(join(root, 'py'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(r, 'django'), ['4.2.0'])
  assert.equal(dep(r, 'django').line, 2)
  assert.deepEqual(versionsOf(r, 'requests'), ['2.31.0'])
  assert.deepEqual(versionsOf(r, 'some-pkg'), ['1.0.post1'])
  assert.equal(r.scan.dependencies.some(d => d.name === 'flask' || d.name === 'uvicorn'), false)
  assert.equal(dep(r, 'pytest').dev, true)
  assert.deepEqual(versionsOf(r, 'fastapi'), ['0.100.0'])
  assert.equal(dep(r, 'black').dev, true)

  put(root, 'poetry/poetry.lock', [
    '[[package]]', 'name = "Werkzeug"', 'version = "2.3.0"', 'category = "main"', '',
    '[package.dependencies]', 'markupsafe = ">=2.1.1"', '',
    '[[package]]', 'name = "pytest"', 'version = "7.0.0"', 'category = "dev"', '',
  ].join('\n'))
  const p = await scanAndCorrelateAppSca(join(root, 'poetry'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(versionsOf(p, 'werkzeug'), ['2.3.0'])
  assert.equal(dep(p, 'pytest').dev, true)
}))

test('package.json exact pins are used only when no npm lockfile exists; invalid lockfile surfaces a warning', withRepo(async root => {
  put(root, 'a/package.json', json({ dependencies: { express: '4.18.0', koa: '^2.0.0' } }))
  const a = await scanAndCorrelateAppSca(join(root, 'a'), { ...depsOnly, repoRoot: root })
  assert.deepEqual(a.scan.lockfiles, ['a/package.json'])
  assert.deepEqual(versionsOf(a, 'express'), ['4.18.0'])
  assert.equal(a.scan.dependencies.some(d => d.name === 'koa'), false)
  put(root, 'b/package-lock.json', '{ not json')
  const b = await scanAndCorrelateAppSca(join(root, 'b'), { ...depsOnly, repoRoot: root })
  assert.equal(b.scan.dependencies.length, 0)
  assert.equal(b.scan.warnings.length, 1)
}))

test('repoRoot jail: appDir outside repoRoot fails fast', withRepo(async root => {
  const other = mkdtempSync(join(tmpdir(), 'kovo-sca-other-'))
  try {
    await assert.rejects(scanAndCorrelateAppSca(other, { ...depsOnly, repoRoot: root }), /inside repoRoot/)
  } finally {
    rmSync(other, { recursive: true, force: true })
  }
}))

// ---------------------------------------------------------------------------------------------------------
// Trivy integration (mocked runner; argv-array only)
// ---------------------------------------------------------------------------------------------------------
function trivyReport(): string {
  const v = (id: string, pkg: string, installed: string, extra: Record<string, unknown> = {}) => ({
    VulnerabilityID: id, PkgName: pkg, InstalledVersion: installed, Severity: 'HIGH', Title: `${pkg} advisory`, ...extra,
  })
  return JSON.stringify({
    SchemaVersion: 2,
    Results: [
      {
        Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm',
        Vulnerabilities: [
          v('CVE-2025-29927', 'next', '14.1.0', { Severity: 'CRITICAL', FixedVersion: '14.2.25, 15.2.3', CweIDs: ['CWE-285'] }),
          v('CVE-2025-29927', 'next', '14.1.0', { Severity: 'MEDIUM', FixedVersion: '14.2.25' }),
          v('GHSA-xxxx-yyyy-zzzz', 'synthetic-fetcher', '1.0.0', { FixedVersion: '1.0.1', CweIDs: ['CWE-918'] }),
        ],
      },
      { Target: 'other-app/package-lock.json', Class: 'lang-pkgs', Type: 'npm', Vulnerabilities: [v('CVE-2099-9999', 'leftpad', '0.0.1')] },
      { Target: 'Dockerfile', Class: 'config', Type: 'dockerfile' },
    ],
  })
}

function nextLockRepo(root: string): void {
  put(root, 'package.json', json({ dependencies: { next: '14.1.0', 'synthetic-fetcher': '1.0.0' } }))
  put(root, 'package-lock.json', json({
    lockfileVersion: 3,
    packages: { '': {}, 'node_modules/next': { version: '14.1.0' }, 'node_modules/synthetic-fetcher': { version: '1.0.0' } },
  }))
}

function recordingRunner(outcomes: TrivyRunOutcome[]): { runner: TrivyRunner; calls: string[][] } {
  const calls: string[][] = []
  const runner: TrivyRunner = async args => {
    calls.push([...args])
    return outcomes[Math.min(calls.length - 1, outcomes.length - 1)]
  }
  return { runner, calls }
}

test('trivy: offline argv, Target filtering, CWE class mapping, dedupe by (package, CVE) + catalog enrichment', withRepo(async root => {
  nextLockRepo(root)
  const { runner, calls } = recordingRunner([{ ok: true, stdout: trivyReport() }])
  const r = await scanAndCorrelateAppSca(root, { trivyRunner: runner })
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0].slice(0, -1), ['fs', '--scanners', 'vuln', '--format', 'json', '--quiet', '--skip-db-update', '--offline-scan'])
  assert.equal(calls[0][calls[0].length - 1], r.scan.repoRoot)
  assert.equal(r.scan.trivy.status, 'ok')
  assert.equal(r.scan.trivy.runs[0].mode, 'offline')

  const mw = r.scan.vulnerabilities.filter(v => v.cveIds.includes('CVE-2025-29927'))
  assert.equal(mw.length, 1, 'deduplicated by (package, CVE)')
  assert.equal(mw[0].source, 'trivy+catalog')
  assert.equal(mw[0].severity, 'critical')
  assert.equal(mw[0].fixedVersion, '14.2.25, 15.2.3')
  assert.equal(mw[0].vulnClass, 'access_control', 'Trivy CWE class retained over catalog class')
  assert.deepEqual(mw[0].requiredSurfaces, ['middleware'])

  const ghsa = r.scan.vulnerabilities.find(v => v.advisoryId === 'GHSA-xxxx-yyyy-zzzz')
  assert.ok(ghsa)
  assert.deepEqual(ghsa.cveIds, [])
  assert.equal(ghsa.vulnClass, 'ssrf')
  assert.equal(ghsa.direct, true)
  assert.equal(r.scan.vulnerabilities.some(v => v.packageName === 'leftpad'), false, 'other app targets filtered out')
  assert.ok(r.scan.vulnerabilities.some(v => v.cveIds.includes('CVE-2024-34351') && v.source === 'catalog'), 'catalog-only match kept')
}))

test('trivy: offline failure falls back to online argv; timeout does not retry; ENOENT -> unavailable; bad JSON -> error', withRepo(async root => {
  nextLockRepo(root)
  const fallback = recordingRunner([{ ok: false, reason: 'failed', detail: 'db missing' }, { ok: true, stdout: trivyReport() }])
  const a = await scanAndCorrelateAppSca(root, { trivyRunner: fallback.runner })
  assert.equal(fallback.calls.length, 2)
  assert.equal(fallback.calls[1].includes('--offline-scan'), false)
  assert.equal(fallback.calls[1].includes('--skip-db-update'), false)
  assert.equal(a.scan.trivy.status, 'ok')
  assert.equal(a.scan.trivy.runs[0].mode, 'online')

  const timeout = recordingRunner([{ ok: false, reason: 'timeout' }])
  const b = await scanAndCorrelateAppSca(root, { trivyRunner: timeout.runner, trivyTimeoutMs: 5 })
  assert.equal(timeout.calls.length, 1)
  assert.equal(b.scan.trivy.status, 'timeout')
  assert.ok(b.scan.vulnerabilities.some(v => v.cveIds.includes('CVE-2025-29927') && v.source === 'catalog'), 'catalog still applies')

  const missing = recordingRunner([{ ok: false, reason: 'not_found' }])
  const c = await scanAndCorrelateAppSca(root, { trivyRunner: missing.runner })
  assert.equal(c.scan.trivy.status, 'unavailable')
  assert.ok(c.scan.vulnerabilities.length > 0)

  const garbage = recordingRunner([{ ok: true, stdout: 'not json' }])
  const d = await scanAndCorrelateAppSca(root, { trivyRunner: garbage.runner })
  assert.equal(d.scan.trivy.status, 'error')

  const off = recordingRunner([{ ok: true, stdout: trivyReport() }])
  const e = await scanAndCorrelateAppSca(root, { trivyRunner: off.runner, env: { KOVO_SCA_TRIVY: '0' } })
  assert.equal(off.calls.length, 0)
  assert.equal(e.scan.trivy.status, 'disabled')
}))

// ---------------------------------------------------------------------------------------------------------
// End-to-end correlation
// ---------------------------------------------------------------------------------------------------------
function cmsMonorepo(root: string, cmsVersion: string): string {
  put(root, 'package.json', json({ name: 'mono', private: true, workspaces: ['apps/*'] }))
  put(root, 'package-lock.json', json({
    lockfileVersion: 3,
    packages: {
      '': { name: 'mono' },
      'apps/portal': { name: 'portal' },
      'node_modules/portal': { resolved: 'apps/portal', link: true },
      'node_modules/payload': { version: cmsVersion },
      'node_modules/@payloadcms/db-postgres': { version: cmsVersion },
      'node_modules/next': { version: '15.5.0' },
      'node_modules/synthetic-bundler': { version: '4.0.0', dev: true },
      'node_modules/synthetic-parser': { version: '1.0.0' },
    },
  }))
  put(root, 'apps/portal/package.json', json({
    name: 'portal',
    dependencies: { payload: cmsVersion, '@payloadcms/db-postgres': cmsVersion, next: '15.5.0' },
    devDependencies: { 'synthetic-bundler': '4.0.0' },
  }))
  put(root, 'apps/portal/next.config.mjs', [
    'const nextConfig = {',
    "  basePath: '/portal',",
    '}',
    'export default nextConfig',
    '',
  ].join('\n'))
  put(root, 'apps/portal/src/payload.config.ts', [
    "import { buildConfig } from 'payload'",
    "import { postgresAdapter } from '@payloadcms/db-postgres'",
    "import { Users } from './collections/Users'",
    "import { Posts } from './collections/Posts'",
    'export default buildConfig({',
    '  collections: [Users, Posts],',
    '  db: postgresAdapter({ pool: { connectionString: process.env.DATABASE_URI } }),',
    '})',
    '',
  ].join('\n'))
  put(root, 'apps/portal/src/collections/Users.ts', [
    'export const Users = {',
    "  slug: 'users',",
    '  auth: {',
    '    forgotPassword: { expiration: 3600000 },',
    '  },',
    '  access: {',
    '    create: () => true,',
    '    read: ({ req }) => Boolean(req.user),',
    '  },',
    "  fields: [{ name: 'preferences', type: 'json' }],",
    '}',
    '',
  ].join('\n'))
  put(root, 'apps/portal/src/collections/Posts.ts', [
    'export const Posts = {',
    "  slug: 'posts',",
    "  fields: [{ name: 'title', type: 'text' }],",
    '}',
    '',
  ].join('\n'))
  put(root, 'apps/portal/src/migrations/20240101_init.sql', [
    'CREATE TABLE "users" (',
    '  "id" serial PRIMARY KEY,',
    '  "preferences" jsonb',
    ');',
    '',
  ].join('\n'))
  return join(root, 'apps/portal')
}

test('E2E: vulnerable CMS + basePath + auth collection (forgotPassword, public create) + Postgres jsonb -> confirmed leads', withRepo(async root => {
  const app = cmsMonorepo(root, '2.3.0')
  const r = await scanAndCorrelateAppSca(app, { catalog: CMS_CATALOG, trivy: 'off' })
  assert.equal(r.appRelPath, 'apps/portal')
  assert.equal(r.basePath, '/portal')
  assert.deepEqual(r.scan.lockfiles, ['package-lock.json'], 'monorepo root lockfile fallback')
  const kinds = r.surfaces.map(s => s.kind)
  for (const k of ['auth_collection', 'password_recovery', 'self_registration', 'json_where_filter'] as const) assert.ok(kinds.includes(k), `surface ${k}`)

  const recovery = r.leads.find(l => l.cveIds.includes('CVE-2099-0001'))
  const filter = r.leads.find(l => l.cveIds.includes('CVE-2099-0002'))
  assert.ok(recovery && filter)
  assert.equal(recovery.matchStrength, 'confirmed_config_match')
  assert.equal(filter.matchStrength, 'confirmed_config_match')
  assert.equal(recovery.requiredAuthState, 'anon')
  assert.equal(filter.requiredAuthState, 'self_register')
  assert.equal(recovery.installedVersion, '2.3.0')
  assert.equal(recovery.fixedVersion, '2.4.1')
  assert.equal(recovery.vulnClass, 'password_recovery')

  const recoveryPaths = recovery.candidateRoutes.map(c => `${c.method} ${c.path}`)
  assert.ok(recoveryPaths.includes('POST /portal/api/users/forgot-password'), recoveryPaths.join(' | '))
  const filterPaths = filter.candidateRoutes.map(c => `${c.method} ${c.path}`)
  assert.ok(filterPaths.includes('POST /portal/api/graphql'), filterPaths.join(' | '))
  assert.ok(filterPaths.includes('GET /portal/api/users'), 'REST where-filter on the jsonb-bearing collection')
  assert.ok(filterPaths.includes('POST /portal/api/users'), 'self-registration route for the canary account')
  assert.equal(filter.candidateRoutes.every(c => c.path.startsWith('/portal/')), true)

  const files = filter.configEvidence.map(e => e.file)
  assert.ok(files.includes('package-lock.json'))
  assert.ok(files.includes('apps/portal/src/migrations/20240101_init.sql'))
  assert.ok(files.includes('apps/portal/src/payload.config.ts'))
  assert.ok(files.includes('apps/portal/next.config.mjs'))
  assert.ok(recovery.configEvidence.some(e => e.file === 'apps/portal/src/collections/Users.ts' && e.line === 4))
  assert.ok(filter.configEvidence.some(e => e.file === 'apps/portal/src/collections/Users.ts' && e.line === 7), 'self-registration evidence')
  for (const l of [recovery, filter]) {
    assert.ok(l.verificationHint.length > 40)
    assert.ok(l.priority > 30)
  }
  assert.equal(r.leads[0].matchStrength, 'confirmed_config_match', 'confirmed leads sort first')

  const bundler = r.leads.find(l => l.packageName === 'synthetic-bundler')
  assert.equal(bundler?.matchStrength, 'dependency_only')
  assert.equal(bundler?.candidateRoutes.length, 0)
  const parser = r.leads.find(l => l.packageName === 'synthetic-parser')
  assert.equal(parser?.matchStrength, 'dependency_only', 'non-web transitive library is not promoted')
  assert.deepEqual(r.counts, { confirmed: 2, plausible: 0, dependencyOnly: 2 })
}))

test('E2E: patched CMS version produces zero leads', withRepo(async root => {
  const app = cmsMonorepo(root, '2.4.1')
  const catalog = CMS_CATALOG.filter(e => e.packageName === 'payload')
  const r = await scanAndCorrelateAppSca(app, { catalog, trivy: 'off' })
  assert.equal(r.leads.length, 0)
  assert.equal(r.scan.vulnerabilities.length, 0)
}))

test('E2E: dev-only CMS install and config without the surface -> dependency_only / plausible, never confirmed', withRepo(async root => {
  const app = cmsMonorepo(root, '2.3.0')
  put(root, 'apps/portal/package.json', json({ name: 'portal', dependencies: { next: '15.5.0' }, devDependencies: { payload: '2.3.0' } }))
  const devOnly = await scanAndCorrelateAppSca(app, { catalog: CMS_CATALOG, trivy: 'off' })
  const cms = devOnly.leads.filter(l => l.packageName === 'payload')
  assert.equal(cms.length, 2)
  assert.ok(cms.every(l => l.matchStrength === 'dependency_only' && l.candidateRoutes.length === 0))

  // Prod install but no jsonb migration and no Postgres adapter: the filter advisory stays plausible.
  const app2 = cmsMonorepo(join(root, 'second'), '2.3.0')
  rmSync(join(app2, 'src/migrations'), { recursive: true })
  put(app2, 'src/payload.config.ts', "export default { collections: [] }\n")
  put(app2, 'src/collections/Users.ts', "export const Users = { slug: 'users', fields: [] }\n")
  const plain = await scanAndCorrelateAppSca(app2, { catalog: CMS_CATALOG, trivy: 'off', repoRoot: join(root, 'second') })
  const filter = plain.leads.find(l => l.cveIds.includes('CVE-2099-0002'))
  assert.equal(filter?.matchStrength, 'plausible_surface_match')
  assert.deepEqual(filter?.missingSurfaces, ['json_where_filter'])
  assert.ok(filter?.candidateRoutes.some(c => c.path === '/portal/api/graphql'), 'framework default GraphQL path inferred under basePath')
  const recovery = plain.leads.find(l => l.cveIds.includes('CVE-2099-0001'))
  assert.equal(recovery?.matchStrength, 'plausible_surface_match', 'no auth collection -> recovery not proven')
}))

test('E2E built-in catalog: Next.js middleware advisory confirmed with matcher paths under basePath; patched -> zero leads', withRepo(async root => {
  const lock = (v: string): string => json({ lockfileVersion: 3, packages: { '': {}, 'node_modules/next': { version: v } } })
  put(root, 'package.json', json({ dependencies: { next: '14.2.10' } }))
  put(root, 'package-lock.json', lock('14.2.10'))
  put(root, 'next.config.js', "module.exports = { basePath: '/app' }\n")
  put(root, 'src/middleware.ts', [
    "import { NextResponse } from 'next/server'",
    'export function middleware() { return NextResponse.next() }',
    'export const config = {',
    "  matcher: ['/admin/:path*', '/dashboard'],",
    '}',
    '',
  ].join('\n'))
  const r = await scanAndCorrelateAppSca(root, { trivy: 'off' })
  const mw = r.leads.find(l => l.cveIds.includes('CVE-2025-29927'))
  assert.ok(mw)
  assert.equal(mw.matchStrength, 'confirmed_config_match')
  assert.equal(mw.requiredAuthState, 'anon')
  assert.deepEqual(mw.candidateRoutes.map(c => c.path), ['/app/admin', '/app/dashboard'])
  assert.ok(mw.configEvidence.some(e => e.file === 'src/middleware.ts'))
  assert.equal(r.leads.some(l => l.cveIds.includes('CVE-2024-46982')), false, '14.2.10 is the fixed boundary (exclusive)')

  put(root, 'package-lock.json', lock('15.2.3-canary.1'))
  const pre = await scanAndCorrelateAppSca(root, { trivy: 'off' })
  assert.ok(pre.leads.some(l => l.cveIds.includes('CVE-2025-29927')), 'prerelease of the fixed version is still vulnerable')

  put(root, 'package-lock.json', lock('14.2.25'))
  const patched = await scanAndCorrelateAppSca(root, { trivy: 'off' })
  assert.equal(patched.leads.length, 0)
}))

test('symlinked lockfile pointing outside the repo jail is not read', withRepo(async root => {
  const outside = mkdtempSync(join(tmpdir(), 'kovo-sca-outside-'))
  try {
    writeFileSync(join(outside, 'package-lock.json'), json({ lockfileVersion: 3, packages: { 'node_modules/next': { version: '14.1.0' } } }))
    symlinkSync(join(outside, 'package-lock.json'), join(root, 'package-lock.json'))
    const r = await scanAndCorrelateAppSca(root, depsOnly)
    assert.equal(r.scan.dependencies.length, 0)
    assert.equal(r.scan.warnings.length, 1)
  } finally {
    rmSync(outside, { recursive: true, force: true })
  }
}))

test('trivy single-flight: serialized runner never overlaps calls, keeps FIFO order, and a rejected call frees the slot', async () => {
  let inFlight = 0, maxInFlight = 0
  const order: string[] = []
  const base: TrivyRunner = async (args, opts) => {
    inFlight += 1; maxInFlight = Math.max(maxInFlight, inFlight)
    try {
      await new Promise(r => setTimeout(r, 5))
      order.push(opts.cwd)
      if (opts.cwd === 'b') throw new Error('runner crashed')
      return { ok: true, stdout: JSON.stringify({ Results: [] }) }
    } finally { inFlight -= 1 }
  }
  const runner = serializeTrivyRunner(base)
  const calls = ['a', 'b', 'c', 'd'].map(cwd => runner(['fs', cwd], { cwd, timeoutMs: 1_000 }).then(o => o.ok, () => 'rejected' as const))
  assert.deepEqual(await Promise.all(calls), [true, 'rejected', true, true])
  assert.equal(maxInFlight, 1)
  assert.deepEqual(order, ['a', 'b', 'c', 'd'])
})
