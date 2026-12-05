/**
 * White-box route discovery and SCA correlation suite.
 *
 * Consolidates former per-ticket v9 white-box files (SCA x config correlator, static route matrix, sharded
 * auditor, SPA discovery). Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { crawlStateGraph, resolveSpaCrawlMaxPages } from '../src/server/discovery/providers/phase0-recon.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { buildWorkspaceAuditMatrix, correlateRepoOrigins, detectRepoLayout } from '../src/server/engine/multirepo-layout.ts'
import type { SiblingGuardAnomaly, StaticRouteEntry, StaticRouteMatrix } from '../src/server/engine/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { scanAndCorrelateAppSca } from '../src/server/engine/sca-config-correlator.ts'
import type {
  ScaAdvisoryEntry,
  ScaCorrelationResult,
  TrivyRunner,
  TrivyRunOutcome,
} from '../src/server/engine/sca-config-correlator.ts'
import { serializeTrivyRunner } from '../src/server/engine/sca-lockfile-scanner.ts'
import { diffSiblingGuards } from '../src/server/engine/sibling-guard-diff.ts'
import {
  MAX_SOURCE_CALLS_PER_ASSET,
} from '../src/server/engine/source-call-budgets.ts'
import { executeReadSource, extractAuthXRayCodeSlices } from '../src/server/engine/source-tools.ts'
import { buildStaticRouteMatrix } from '../src/server/engine/static-route-matrix.ts'
import {
  discoverAppAuditUnits,
  hasWorkspaceMonorepoApps,
  promoteDeterministicHypotheses,
  READ_APP_FILES_TOOL_NAME,
  resolveShardedAuditBudgets,
  runShardedAppAudit,
} from '../src/server/engine/whitebox-app-auditor.ts'
import type {
  AppAuditUnit,
  CodeGuidedHypothesis,
  GuardAnomalySummary,
  ScaLeadSummary,
  StaticRouteSummary,
} from '../src/server/engine/whitebox-app-auditor.ts'
import {
  AUDITOR_FOLLOWUP_TOOL_NAMES,
  extractFollowUpRequests,
  fulfillFollowUps,
} from '../src/server/engine/whitebox-auditor-followups.ts'
import { resolveShardedHypothesisCap } from '../src/server/engine/whitebox-hypothesis-selection.ts'
import { runWhiteBoxPipeline, shouldShard } from '../src/server/engine/whitebox-pipeline.ts'
import type { WhiteBoxStaticMatrixStats } from '../src/server/engine/whitebox-pipeline.ts'
import { PLANNER_TOOL_NAME } from '../src/server/engine/whitebox-plan-json.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/engine/whitebox-planner.ts'
import { resolveShardFilePath } from '../src/server/engine/whitebox-shard-paths.ts'
import { collectAppUnitSourceFiles, hasServerActionDirective } from '../src/server/engine/whitebox-source-walk.ts'
import { detectWorkspaceApps } from '../src/server/engine/workspace-apps.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

// Consolidated from tests/v9-sca-config-correlator.test.ts.
describe('SCA advisory x app-config correlator', () => {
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
})

// Consolidated from tests/v9-static-route-matrix.test.ts.
describe('static route matrix over a synthetic monorepo', () => {
  function put(root: string, rel: string, content: string): void {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }
  const json = (v: unknown): string => JSON.stringify(v, null, 2)
  const lines = (...l: string[]): string => `${l.join('\n')}\n`

  /** Generic synthetic pnpm/turbo monorepo: express API, Next.js app, CMS, CF worker, Electron, UI lib, FastAPI, Go. */
  function writeMonorepo(root: string): void {
    put(root, 'package.json', json({ name: 'platform', private: true }))
    put(root, 'pnpm-workspace.yaml', lines('packages:', "  - 'apps/*'", "  - 'packages/*'", "  - 'services/*'"))
    put(root, 'turbo.json', json({ pipeline: {} }))
    put(root, 'pnpm-lock.yaml', 'lockfileVersion: 9\n')

    // ---- apps/api (express) ----
    put(root, 'apps/api/package.json', json({ name: '@platform/api', dependencies: { express: '4', 'express-rate-limit': '7', '@mendable/firecrawl-js': '1', stripe: '14', nodemailer: '6', multer: '1', '@google-cloud/storage': '7', jsonwebtoken: '9' } }))
    put(root, 'apps/api/Dockerfile', lines('FROM node:22', 'EXPOSE 8080', 'CMD ["node", "dist/index.js"]'))
    put(root, 'apps/api/.env.example', lines('PUBLIC_API_URL=https://api.example.test', 'API_SECRET_KEY=placeholder-not-a-secret', 'DATABASE_URL=postgres://u:p@db.example.test/app'))
    put(root, 'apps/api/src/index.ts', lines(
      `import express from 'express'`,
      `import { requireAuth } from './middleware/requireAuth'`,
      `import { verifyGatewayToken } from './middleware/gateway'`,
      `import toolsRouter from './routes/tools'`,
      `import billingRouter from './routes/billing'`,
      `import filesRouter from './routes/files'`,
      `import publicRouter from './routes/public'`,
      `const app = express()`,
      `app.set('trust proxy', true)`,
      `app.use(express.json())`,
      `app.get('/health', (req, res) => res.json({ ok: true }))`,
      `app.use('/v1/public', publicRouter)`,
      `app.use('/v1/tools', requireAuth, toolsRouter)`,
      `app.use('/v1/billing', verifyGatewayToken, billingRouter)`,
      `app.use('/v1/files', verifyGatewayToken, filesRouter)`,
      `app.listen(8080)`,
    ))
    put(root, 'apps/api/src/middleware/requireAuth.ts', lines(
      `export function requireAuth(req: any, res: any, next: any) {`,
      `  const userId = req.headers['x-user-id']`,
      `  if (!userId) return res.status(401).json({ error: 'unauthorized' })`,
      `  req.user = { id: userId }`,
      `  next()`,
      `}`,
    ))
    put(root, 'apps/api/src/middleware/gateway.ts', lines(
      `import jwt from 'jsonwebtoken'`,
      `export function verifyGatewayToken(req: any, res: any, next: any) {`,
      `  const token = String(req.headers.authorization ?? '').slice(7)`,
      `  try { req.user = jwt.verify(token, process.env.GATEWAY_PUBLIC_KEY as string); next() } catch { res.status(401).end() }`,
      `}`,
    ))
    put(root, 'apps/api/src/middleware/limits.ts', lines(
      `import rateLimit from 'express-rate-limit'`,
      `export const limiter = rateLimit({ windowMs: 60_000, max: 10 })`,
    ))
    put(root, 'apps/api/src/lib/firecrawl.ts', lines(
      `import FirecrawlApp from '@mendable/firecrawl-js'`,
      `const client = new FirecrawlApp({ apiKey: process.env.FIRECRAWL_KEY })`,
      `export async function scrapePage(url: string) { return client.scrapeUrl(url) }`,
    ))
    put(root, 'apps/api/src/lib/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
    put(root, 'apps/api/src/routes/tools.ts', lines(
      `import { Router } from 'express'`,
      `import { scrapePage } from '../lib/firecrawl'`,
      `const router = Router()`,
      `router.post('/scrape', async (req, res) => { res.json(await scrapePage(req.body.url)) })`,
      `router.post('/crawl', async (req, res) => { res.json(await scrapePage(req.body.url)) })`,
      `export default router`,
    ))
    put(root, 'apps/api/src/routes/billing.ts', lines(
      `import { Router } from 'express'`,
      `import Stripe from 'stripe'`,
      `import { db } from '../lib/db'`,
      `const stripe = new Stripe(process.env.STRIPE_KEY as string)`,
      `const router = Router()`,
      `router.post('/checkout', async (req, res) => { res.json(await stripe.checkout.sessions.create({ mode: 'payment' })) })`,
      `router.get('/invoices', async (req, res) => { res.json(await db.invoice.findMany()) })`,
      `export default router`,
    ))
    put(root, 'apps/api/src/routes/files.ts', lines(
      `import { Router } from 'express'`,
      `import multer from 'multer'`,
      `import { Storage } from '@google-cloud/storage'`,
      `const upload = multer({ dest: '/tmp/uploads' })`,
      `const storage = new Storage()`,
      `const bucket = storage.bucket('uploads')`,
      `const router = Router()`,
      `router.post('/upload', upload.single('file'), async (req: any, res) => { await bucket.upload(req.file.path); res.json({}) })`,
      `router.post('/signed-url', async (req, res) => {`,
      `  const [url] = await bucket.file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60_000 })`,
      `  res.json({ url })`,
      `})`,
      `export default router`,
    ))
    put(root, 'apps/api/src/routes/public.ts', lines(
      `import { Router } from 'express'`,
      `import nodemailer from 'nodemailer'`,
      `import { limiter } from '../middleware/limits'`,
      `const transporter = nodemailer.createTransport({})`,
      `const router = Router()`,
      `router.post('/contact', limiter, async (req, res) => { await transporter.sendMail({ to: 'ops' }); res.json({}) })`,
      `router.post('/newsletter', limiter, async (req, res) => { await transporter.sendMail({ to: 'news' }); res.json({}) })`,
      `router.post('/feedback', async (req, res) => { await transporter.sendMail({ to: 'feedback' }); res.json({}) })`,
      `export default router`,
    ))
    put(root, 'apps/api/src/routes/public.test.ts', `import router from './public'\nrouter.get('/should-not-appear', (q: any, s: any) => s.end())\n`)
    put(root, 'apps/api/skills/deploy/SKILL.md', lines('---', 'name: deploy', 'allowed-tools: Bash, WebFetch', '---', 'Deploys the service.'))

    // ---- apps/web (Next.js App Router) ----
    put(root, 'apps/web/package.json', json({ name: '@platform/web', dependencies: { next: '15', openai: '4', '@clerk/nextjs': '5' } }))
    put(root, 'apps/web/vercel.json', json({ alias: ['app.example.test'] }))
    put(root, 'apps/web/next.config.mjs', `export default { basePath: '/app', reactStrictMode: true }\n`)
    put(root, 'apps/web/middleware.ts', lines(
      `import { clerkMiddleware } from '@clerk/nextjs/server'`,
      `export default clerkMiddleware()`,
      `export const config = { matcher: ['/dashboard/:path*'] }`,
    ))
    put(root, 'apps/web/lib/auth.ts', lines(
      `import { db } from './db'`,
      `export async function auth() { return db.session.findUnique({ where: { id: 'x' } }) }`,
    ))
    put(root, 'apps/web/lib/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
    put(root, 'apps/web/app/actions.ts', lines(
      `'use server'`,
      `import OpenAI from 'openai'`,
      `import { auth } from '@/lib/auth'`,
      `import { db } from '@/lib/db'`,
      `const openai = new OpenAI()`,
      `export async function updateProfile(name: string) { const s = await auth(); if (!s) throw new Error('no'); await db.user.update({ where: { id: s.id }, data: { name } }) }`,
      `export async function deleteProject(id: string) { const s = await auth(); if (!s) throw new Error('no'); await db.project.delete({ where: { id } }) }`,
      `export async function generateReport(topic: string) { return openai.chat.completions.create({ model: 'm', messages: [{ role: 'user', content: topic }] }) }`,
    ))
    put(root, 'apps/web/app/api/v1/projects/route.ts', lines(
      `import { auth } from '@/lib/auth'`,
      `import { db } from '@/lib/db'`,
      `export async function GET() { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return Response.json(await db.project.findMany()) }`,
      `export async function POST(req: Request) { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return Response.json(await db.project.create({ data: await req.json() })) }`,
    ))
    put(root, 'apps/web/app/(marketing)/api/health/route.ts', `export function GET() { return Response.json({ ok: true }) }\n`)
    put(root, 'apps/web/app/api/webhooks/billing/route.ts', lines(
      `import { db } from '@/lib/db'`,
      `export async function POST(req: Request) { const evt = await req.json(); await db.payment.update({ where: { id: evt.id }, data: { paid: true } }); return Response.json({}) }`,
    ))
    put(root, 'apps/web/app/api/webhooks/repo/route.ts', lines(
      `import crypto from 'node:crypto'`,
      `import { db } from '@/lib/db'`,
      `export async function POST(req: Request) {`,
      `  const body = await req.text()`,
      `  const mac = crypto.createHmac('sha256', process.env.HOOK_SECRET as string).update(body).digest('hex')`,
      `  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(req.headers.get('x-signature') ?? ''))) return new Response(null, { status: 401 })`,
      `  await db.event.create({ data: { body } })`,
      `  return Response.json({})`,
      `}`,
    ))

    // ---- apps/cms (Payload) ----
    put(root, 'apps/cms/package.json', json({ name: '@platform/cms', dependencies: { payload: '3', next: '15' } }))
    put(root, 'apps/cms/src/collections/Users.ts', lines(
      `export const Users = {`,
      `  slug: 'users',`,
      `  auth: { forgotPassword: { expiration: 3600 } },`,
      `  access: { create: () => true, read: ({ req }: any) => !!req.user },`,
      `  fields: [{ name: 'role', type: 'text' }],`,
      `}`,
    ))
    put(root, 'apps/cms/src/collections/Posts.ts', lines(
      `import { isAdmin } from '../access/isAdmin'`,
      `export const Posts = { slug: 'posts', access: { create: isAdmin }, fields: [] }`,
    ))
    put(root, 'apps/cms/src/access/isAdmin.ts', `export const isAdmin = ({ req }: any) => req.user?.role === 'admin'\n`)
    put(root, 'apps/cms/src/migrations/001_prefs.sql', lines('ALTER TABLE users ADD COLUMN prefs jsonb;'))

    // ---- apps/edge-worker (Cloudflare Worker) ----
    put(root, 'apps/edge-worker/package.json', json({ name: '@platform/edge', devDependencies: { wrangler: '3' } }))
    put(root, 'apps/edge-worker/wrangler.toml', lines('name = "edge"', 'main = "src/index.ts"', 'routes = [', '  { pattern = "edge.example.test/*", zone_name = "example.test" }', ']'))
    put(root, 'apps/edge-worker/src/index.ts', `export default { async fetch(req: Request) { return new Response('ok') } }\n`)

    // ---- apps/desktop (Electron) + packages/ui (library) ----
    put(root, 'apps/desktop/package.json', json({ name: '@platform/desktop', dependencies: { electron: '30' } }))
    put(root, 'apps/desktop/main.ts', `export const win = 1\n`)
    put(root, 'packages/ui/package.json', json({ name: '@platform/ui', dependencies: { react: '19', 'react-dom': '19' } }))
    put(root, 'packages/ui/src/button.tsx', `export const Button = () => null\n`)

    // ---- services/py (FastAPI) ----
    put(root, 'services/py/requirements.txt', 'fastapi==0.110\nrequests\n')
    put(root, 'services/py/app/main.py', lines(
      'from fastapi import FastAPI, APIRouter, Depends',
      'import requests',
      'app = FastAPI()',
      'router = APIRouter(prefix="/v1/admin", dependencies=[Depends(require_admin)])',
      '',
      '@router.get("/users")',
      'def list_users(db = Depends(get_db)):',
      '    return db.query(User).all()',
      '',
      '@app.post("/v1/notes")',
      'async def create_note(note: dict, user = Depends(get_current_user)):',
      '    db.execute(insert_note(note))',
      '',
      '@app.post("/v1/fetch")',
      'async def fetch_url(body: dict, user = Depends(get_current_user)):',
      '    return requests.get(body["url"]).text',
      '',
      '@app.post("/v1/export")',
      'async def export_all(body: dict):',
      '    return requests.post(EXPORT_URL, json=body).json()',
      '',
      '@app.get("/health")',
      'def health():',
      '    return {"ok": True}',
    ))

    // ---- services/gosvc (net/http) ----
    put(root, 'services/gosvc/go.mod', 'module example.test/gosvc\n\ngo 1.22\n')
    put(root, 'services/gosvc/main.go', lines(
      'package main',
      '',
      'func main() {',
      '\tmux := http.NewServeMux()',
      '\tmux.HandleFunc("/healthz", health)',
      '\tmux.Handle("/api/orders", authMiddleware(http.HandlerFunc(listOrders)))',
      '\tmux.Handle("/api/refunds", authMiddleware(http.HandlerFunc(createRefund)))',
      '\tmux.HandleFunc("/api/exports", runExport)',
      '}',
      '',
      'func listOrders(w http.ResponseWriter, r *http.Request) {',
      '\trows, _ := db.Query("select id from orders")',
      '\t_ = rows',
      '}',
      '',
      'func createRefund(w http.ResponseWriter, r *http.Request) {',
      '\tdb.Exec("update orders set refunded = true")',
      '}',
      '',
      'func runExport(w http.ResponseWriter, r *http.Request) {',
      '\tout, _ := exec.Command("report-gen", r.URL.Query().Get("name")).Output()',
      '\tw.Write(out)',
      '}',
    ))
  }

  function withRepo<T>(fn: (root: string) => T): T {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-route-matrix-'))
    try { writeMonorepo(root); return fn(root) } finally { rmSync(root, { recursive: true, force: true }) }
  }

  const anomaliesOf = (m: StaticRouteMatrix, type: SiblingGuardAnomaly['type']): SiblingGuardAnomaly[] => m.anomalies.filter(a => a.type === type)
  const route = (m: StaticRouteMatrix, method: string, path: string): StaticRouteEntry => {
    const r = m.routes.find(x => x.method === method && x.path === path)
    assert.ok(r, `route ${method} ${path} missing; have ${m.routes.map(x => `${x.method} ${x.path}`).join(', ')}`)
    return r
  }
  const matrixFor = (root: string, appId: string): StaticRouteMatrix => {
    const app = detectWorkspaceApps(root, 'platform').apps.find(a => a.appId === appId)
    assert.ok(app, `app ${appId} missing`)
    return buildStaticRouteMatrix(app)
  }

  test('workspace splitter: pnpm/turbo monorepo -> independent app units with surface kinds, frameworks and origin hints', () => withRepo(root => {
    const ws = detectWorkspaceApps(root, 'platform')
    assert.equal(ws.isMonorepo, true)
    assert.equal(ws.tool, 'pnpm')
    const byId = new Map(ws.apps.map(a => [a.appId, a]))
    assert.deepEqual([...byId.keys()].sort(), [
      'platform/api', 'platform/cms', 'platform/desktop', 'platform/edge-worker', 'platform/gosvc', 'platform/py', 'platform/ui', 'platform/web',
    ])
    assert.equal(byId.get('platform/api')!.surfaceKind, 'web_api')
    assert.equal(byId.get('platform/web')!.surfaceKind, 'web_fullstack')
    assert.equal(byId.get('platform/cms')!.surfaceKind, 'web_fullstack')
    assert.equal(byId.get('platform/edge-worker')!.surfaceKind, 'worker_service')
    assert.equal(byId.get('platform/desktop')!.surfaceKind, 'desktop_or_cli')
    assert.equal(byId.get('platform/ui')!.surfaceKind, 'library')
    assert.equal(byId.get('platform/py')!.surfaceKind, 'web_api')
    assert.equal(byId.get('platform/gosvc')!.surfaceKind, 'web_api')
    assert.ok(byId.get('platform/api')!.frameworks.includes('express'))
    assert.ok(byId.get('platform/web')!.frameworks.includes('nextjs-app'))
    assert.ok(byId.get('platform/cms')!.frameworks.includes('payload-cms'))
    assert.ok(byId.get('platform/py')!.frameworks.includes('python-fastapi'))
    assert.ok(byId.get('platform/gosvc')!.frameworks.includes('go-net-http'))
    // Web / API / worker units are ordered before desktop / library units.
    const kinds = ws.apps.map(a => a.surfaceKind)
    assert.ok(kinds.indexOf('library') > kinds.lastIndexOf('worker_service'))
    // Origin hints from deploy config; example env secrets / DSNs never surface.
    assert.ok(byId.get('platform/api')!.inferredOrigins.includes('https://api.example.test'))
    assert.ok(byId.get('platform/api')!.inferredOrigins.includes(':8080'))
    assert.ok(!byId.get('platform/api')!.inferredOrigins.some(o => o.includes('placeholder') || o.includes('db.example.test')))
    assert.ok(byId.get('platform/web')!.inferredOrigins.includes('/app'))
    assert.ok(byId.get('platform/web')!.inferredOrigins.includes('app.example.test'))
    assert.ok(byId.get('platform/edge-worker')!.inferredOrigins.includes('edge.example.test'))
    // A plain single-app repo stays one unit keyed by the repo name.
    const single = mkdtempSync(join(tmpdir(), 'kovo-v9-single-'))
    try {
      put(single, 'package.json', json({ name: 'solo', dependencies: { hono: '4' } }))
      put(single, 'src/index.ts', `export default {}\n`)
      const det = detectWorkspaceApps(single, 'solo')
      assert.equal(det.isMonorepo, false)
      assert.deepEqual(det.apps.map(a => [a.appId, a.relRoot, a.surfaceKind]), [['solo', '', 'web_api']])
    } finally { rmSync(single, { recursive: true, force: true }) }
  }))

  test('workspace splitter: deployable services with no manifest-declared framework are never classified as library', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-svc-kind-'))
    const kindOf = (dir: string): { kind: string; frameworks: readonly string[] } => {
      const app = detectWorkspaceApps(join(root, dir), dir).apps[0]!
      return { kind: app.surfaceKind, frameworks: app.frameworks }
    }
    try {
      // Python API: requirements live in a nested dir the manifest probe never reads; framework import in source.
      put(root, 'pysvc/requirements/base.txt', 'uvicorn==0.30.0\n')
      put(root, 'pysvc/app/main.py', lines('from fastapi import FastAPI', 'app = FastAPI()', '@app.post("/hooks/billing")', 'def hook(): return {}'))
      // Express service with no root package.json (server code only).
      put(root, 'nodesvc/server/index.js', lines("const express = require('express')", 'const app = express()', "app.post('/webhooks/inbound', (req, res) => res.end())", 'app.listen(8080)'))
      // Go net/http server with no go.mod at the unit root.
      put(root, 'gosvc/cmd/api/main.go', lines('package main', 'import "net/http"', 'func main() { http.HandleFunc("/ok", nil); http.ListenAndServe(":8080", nil) }'))
      // Container that exposes a port (HTTP service) vs. one that does not (long-running worker).
      put(root, 'dockerweb/Dockerfile', lines('FROM node:22', 'EXPOSE 3000', 'CMD ["node", "main.js"]'))
      put(root, 'dockerweb/main.js', 'console.log(1)\n')
      put(root, 'dockerjob/Dockerfile', lines('FROM python:3.12', 'CMD ["python", "job.py"]'))
      put(root, 'dockerjob/job.py', 'print(1)\n')
      // A real library stays a library.
      put(root, 'purelib/package.json', json({ name: 'purelib', main: 'index.js' }))
      put(root, 'purelib/src/index.ts', 'export const add = (a: number, b: number) => a + b\n')

      assert.deepEqual(kindOf('pysvc'), { kind: 'web_api', frameworks: ['python-fastapi'] })
      assert.deepEqual(kindOf('nodesvc'), { kind: 'web_api', frameworks: ['express'] })
      assert.deepEqual(kindOf('gosvc'), { kind: 'web_api', frameworks: ['go-net-http'] })
      assert.equal(kindOf('dockerweb').kind, 'web_api')
      assert.equal(kindOf('dockerjob').kind, 'worker_service')
      assert.equal(kindOf('purelib').kind, 'library')
    } finally { rmSync(root, { recursive: true, force: true }) }
  })

  test('express matrix: cross-file mounts, header-only guard, helper-hidden paid API sink, related files', () => withRepo(root => {
    const m = matrixFor(root, 'platform/api')
    const scrape = route(m, 'POST', '/v1/tools/scrape')
    assert.equal(scrape.kind, 'http_route')
    assert.ok(scrape.middlewares.includes('requireAuth'))
    assert.equal(scrape.authStrength, 'header_presence_only')
    assert.equal(scrape.guards.find(g => g.name === 'requireAuth')?.scope, 'mount')
    const sink = scrape.sinks.find(s => s.tag === 'external_fetch_or_paid_api')
    assert.ok(sink, 'paid API sink attributed through the helper import')
    assert.equal(sink.file, 'apps/api/src/lib/firecrawl.ts')
    for (const f of ['apps/api/src/middleware/requireAuth.ts', 'apps/api/src/lib/firecrawl.ts', 'apps/api/src/index.ts']) assert.ok(scrape.relatedFiles.includes(f), f)
    const checkout = route(m, 'POST', '/v1/billing/checkout')
    assert.ok(checkout.sinks.some(s => s.tag === 'stripe_or_billing'))
    assert.equal(checkout.authStrength, 'validated')
    assert.equal(checkout.guards.find(g => g.name === 'verifyGatewayToken')?.role, 'gateway')
    assert.ok(route(m, 'GET', '/v1/billing/invoices').sinks.some(s => s.tag === 'db_query_or_orm' && s.file === 'apps/api/src/routes/billing.ts'))
    assert.ok(route(m, 'POST', '/v1/files/signed-url').sinks.some(s => s.tag === 'signed_url_mint'))
    assert.ok(route(m, 'POST', '/v1/files/upload').sinks.some(s => s.tag === 'file_write'))
    assert.equal(route(m, 'GET', '/health').authStrength, 'none')
    assert.ok(!m.routes.some(r => r.path.includes('should-not-appear')), 'test files are not part of the deployed surface')
    assert.ok(m.routes.some(r => r.kind === 'agent_skill' && r.sinks.some(s => s.tag === 'shell_or_sandbox_exec')))
    assert.ok(m.appSignals.some(s => s.code === 'trust_proxy_all' && s.file === 'apps/api/src/index.ts' && s.line === 9))
    assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter'))
    assert.equal(m.telemetry.truncated, false)
  }))

  test('sibling-guard diff: gateway hop, rate limit, trust proxy, unbounded uploads; zero noise on public infra', () => withRepo(root => {
    const m = matrixFor(root, 'platform/api')
    const gw = anomaliesOf(m, 'missing_gateway_vs_siblings')
    assert.deepEqual(gw.map(a => a.path).sort(), ['/v1/tools/crawl', '/v1/tools/scrape'])
    assert.ok(gw.every(a => a.suggestedAuthState === 'forged_header_only' && a.severity === 'high'))
    assert.ok(gw[0]!.missingGuards.includes('verifyGatewayToken'))
    assert.ok(gw[0]!.siblingExamples.length > 0 && gw[0]!.siblingExamples.every(e => e.guards.includes('verifyGatewayToken')))
    assert.ok(gw[0]!.relatedFiles.includes('apps/api/src/lib/firecrawl.ts'))
    const rl = anomaliesOf(m, 'missing_rate_limit_vs_siblings')
    assert.deepEqual(rl.map(a => a.path), ['/v1/public/feedback'])
    // The public contact router is intentionally anonymous: never escalated as missing auth vs other routers.
    assert.equal(anomaliesOf(m, 'missing_auth_vs_siblings').length, 0)
    assert.equal(anomaliesOf(m, 'trust_proxy_rate_limit_bypass').length, 1)
    const up = anomaliesOf(m, 'unbounded_upload')
    assert.deepEqual(up.map(a => a.path).sort(), ['/v1/files/signed-url', '/v1/files/upload'])
    assert.ok(!m.anomalies.some(a => a.path === '/health'))
    // Stable ids: a second build yields identical anomalies.
    assert.deepEqual(matrixFor(root, 'platform/api').anomalies.map(a => a.id), m.anomalies.map(a => a.id))
  }))

  test('next.js matrix: route handlers, server actions, webhooks, middleware matcher scope', () => withRepo(root => {
    const m = matrixFor(root, 'platform/web')
    const actions = m.routes.filter(r => r.kind === 'nextjs_server_action').map(r => r.path).sort()
    assert.deepEqual(actions, ['action:deleteProject', 'action:generateReport', 'action:updateProfile'])
    const gen = route(m, 'POST', 'action:generateReport')
    assert.ok(gen.configSignals.some(s => s.code === 'server_action_missing_auth'))
    assert.ok(gen.sinks.some(s => s.tag === 'external_fetch_or_paid_api'))
    assert.ok(route(m, 'POST', 'action:updateProfile').authCalls.some(a => a.name === 'auth'))
    const projects = route(m, 'GET', '/api/v1/projects')
    assert.equal(projects.kind, 'nextjs_route_handler')
    assert.ok(projects.relatedFiles.includes('apps/web/lib/auth.ts'))
    assert.ok(!projects.middlewares.some(n => n.startsWith('middleware:')), 'matcher /dashboard/* does not cover /api')
    assert.equal(route(m, 'GET', '/api/health').kind, 'nextjs_route_handler')
    assert.equal(route(m, 'POST', '/api/webhooks/billing').kind, 'webhook_handler')
    const missingAuth = anomaliesOf(m, 'missing_auth_vs_siblings')
    assert.deepEqual(missingAuth.map(a => a.path), ['action:generateReport'])
    assert.deepEqual(anomaliesOf(m, 'missing_webhook_signature').map(a => a.path), ['/api/webhooks/billing'])
    assert.ok(route(m, 'POST', '/api/webhooks/repo').configSignals.some(s => s.code === 'webhook_signature_verified'))
    assert.ok(!m.anomalies.some(a => a.path === '/api/health'))
  }))

  test('cms / python / go / sql matrices', () => withRepo(root => {
    const cms = matrixFor(root, 'platform/cms')
    const users = route(cms, 'CRUD', '/api/users')
    assert.equal(users.kind, 'cms_collection')
    assert.ok(users.configSignals.some(s => s.code === 'cms_forgot_password_enabled'))
    assert.deepEqual(anomaliesOf(cms, 'public_cms_self_registration').map(a => a.path), ['/api/users'])
    assert.ok(!cms.anomalies.some(a => a.path === '/api/posts'))
    assert.ok(cms.appSignals.some(s => s.code === 'sql_jsonb_column' && s.file === 'apps/cms/src/migrations/001_prefs.sql'))

    const py = matrixFor(root, 'platform/py')
    assert.ok(route(py, 'GET', '/v1/admin/users').middlewares.includes('require_admin'))
    assert.ok(route(py, 'POST', '/v1/fetch').authCalls.some(a => a.name === 'get_current_user'))
    assert.deepEqual(anomaliesOf(py, 'missing_auth_vs_siblings').map(a => a.path), ['/v1/export'])

    const go = matrixFor(root, 'platform/gosvc')
    assert.ok(route(go, 'ALL', '/api/orders').middlewares.includes('authMiddleware'))
    assert.ok(route(go, 'ALL', '/api/exports').sinks.some(s => s.tag === 'shell_or_sandbox_exec'))
    assert.deepEqual(anomaliesOf(go, 'missing_auth_vs_siblings').map(a => a.path), ['/api/exports'])
    assert.ok(!go.anomalies.some(a => a.path === '/healthz'))
  }))

  test('per-app safety ceiling emits structured truncation telemetry instead of silently dropping files', () => withRepo(root => {
    const app = detectWorkspaceApps(root, 'platform').apps.find(a => a.appId === 'platform/api')!
    const m = buildStaticRouteMatrix(app, { maxFiles: 3 })
    assert.equal(m.telemetry.truncated, true)
    assert.equal(m.telemetry.truncatedReason, 'max_files')
    assert.equal(m.telemetry.filesScanned, 3)
    const b = buildStaticRouteMatrix(app, { maxBytes: 200 })
    assert.equal(b.telemetry.truncatedReason, 'max_bytes')
  }))

  test('workspace audit matrix over a repo_parent org + app-config origin binding + static route fallback', () => {
    const ws = mkdtempSync(join(tmpdir(), 'kovo-v9-org-'))
    try {
      writeMonorepo(join(ws, 'acme-org', 'platform'))
      put(ws, 'acme-org/marketing-site/package.json', json({ name: 'marketing-site', dependencies: { express: '4' } }))
      put(ws, 'acme-org/marketing-site/src/server.ts', `import express from 'express'\nconst app = express()\napp.get('/pricing', (q, s) => s.end())\n`)
      const layout = detectRepoLayout(ws)
      assert.equal(layout.kind, 'repo_parent')
      const audit = buildWorkspaceAuditMatrix(ws, { layout })
      assert.ok(audit.apps.some(a => a.relRoot === 'acme-org/platform/apps/api' && a.repoKey === 'platform'))
      assert.ok(audit.apps.some(a => a.relRoot === 'acme-org/marketing-site' && a.unit.appId === 'marketing-site'))
      assert.ok(audit.routes.some(r => r.file === 'acme-org/platform/apps/api/src/routes/tools.ts' && r.path === '/v1/tools/scrape'))
      assert.ok(audit.anomalies.some(a => a.type === 'missing_gateway_vs_siblings' && a.file.startsWith('acme-org/platform/apps/api/')))
      assert.equal(audit.workspaceTruncated, false)

      const bindings = correlateRepoOrigins({
        rootDir: ws, layout, allowedOrigins: ['https://edge.example.test', 'https://www.example.test'],
      })
      const platform = bindings.find(b => b.repoKey === 'platform')
      assert.ok(platform, 'nested app wrangler.toml binds the monorepo to its worker origin')
      assert.deepEqual(platform.origins, ['https://edge.example.test'])
      assert.ok(platform.signals.some(s => s.startsWith('app-config:apps/edge-worker/')))

      const viaRoutes = correlateRepoOrigins({
        rootDir: ws, layout, allowedOrigins: ['https://svc-a.example.test', 'https://svc-b.example.test'],
        liveRoutes: [
          { origin: 'https://svc-b.example.test', pathTemplate: '/v1/tools/scrape' }, { origin: 'https://svc-b.example.test', pathTemplate: '/v1/billing/checkout' },
          { origin: 'https://svc-a.example.test', pathTemplate: '/pricing' },
        ],
      })
      assert.deepEqual(viaRoutes.find(b => b.repoKey === 'platform')?.origins, ['https://svc-b.example.test'])
    } finally { rmSync(ws, { recursive: true, force: true }) }
  })

  test('hand-rolled request dispatch (worker fetch / node:http if-chains) -> routes with preamble auth', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-dispatch-'))
    try {
      put(root, 'package.json', json({ name: 'edge-api', devDependencies: { wrangler: '3' } }))
      put(root, 'wrangler.toml', 'name = "edge-api"\n')
      put(root, 'src/index.ts', lines(
        `import { verifySession } from './session'`,
        `export default {`,
        `  async fetch(request: Request, env: any) {`,
        `    const url = new URL(request.url)`,
        `    if (url.pathname === '/health') return new Response('ok')`,
        `    if (url.pathname === '/preview') return fetch(url.searchParams.get('target') ?? '')`,
        `    const user = await verifySession(request)`,
        `    if (!user) return new Response(null, { status: 401 })`,
        `    if (request.method === 'POST' && url.pathname === '/notes') { await env.DB.prepare('insert').run(); return new Response('ok') }`,
        `    if (request.method === 'GET' && url.pathname === '/notes') { return Response.json(await env.DB.prepare('select').all()) }`,
        `    if (url.pathname.startsWith('/files/')) { return Response.json(await env.DB.prepare('select').all()) }`,
        `    return new Response(null, { status: 404 })`,
        `  },`,
        `}`,
      ))
      put(root, 'src/session.ts', `export async function verifySession(req: Request) { return req.headers.get('cookie') }\n`)
      const app = detectWorkspaceApps(root, 'edge-api').apps[0]!
      assert.equal(app.surfaceKind, 'worker_service')
      const m = buildStaticRouteMatrix(app)
      const paths = m.routes.map(r => `${r.method} ${r.path}`).sort()
      assert.deepEqual(paths, ['ALL /files/*', 'ALL /health', 'ALL /preview', 'GET /notes', 'POST /notes'])
      assert.ok(route(m, 'POST', '/notes').authCalls.some(a => a.name === 'verifySession'), 'preamble auth applies to later branches')
      assert.equal(route(m, 'ALL', '/preview').authCalls.length, 0, 'preamble auth never applies to earlier branches')
      assert.ok(route(m, 'POST', '/notes').sinks.some(s => s.tag === 'db_query_or_orm'))
      const missing = anomaliesOf(m, 'missing_auth_vs_siblings')
      assert.deepEqual(missing.map(a => a.path), ['/preview'])
      assert.ok(missing[0]!.siblingExamples.every(e => e.guards.includes('verifySession()')))
    } finally { rmSync(root, { recursive: true, force: true }) }
  })

  test('sibling diff is precise on homogeneous public routers and stable on empty input', () => {
    assert.deepEqual(diffSiblingGuards([]), [])
    const base = {
      appId: 'x', endLine: 1, kind: 'http_route' as const, routerGroup: 'x:routes/public.ts#router', guards: [], authCalls: [], authStrength: 'none' as const,
      configSignals: [], relatedFiles: [], middlewares: [],
    }
    const sink = [{ tag: 'db_query_or_orm' as const, callee: 'db.find', file: 'routes/public.ts', line: 1 }]
    const routes: StaticRouteEntry[] = ['/a', '/b', '/c'].map((p, i) => ({ ...base, file: 'routes/public.ts', line: i + 1, method: 'GET', path: p, sinks: sink }))
    assert.deepEqual(diffSiblingGuards(routes), [])
  })

  test('sibling diff stays sub-second on a 4k-route shared cohort (run-scale event-loop guard)', () => {
    // Layer-2 org-in-a-box regression: per-sibling credential-path rescans made this O(routes x cohort) with a costly
    // predicate, blocking the host event loop for seconds (keep-alive resets -> Web-RPC `fetch failed`).
    // Cohort votes now read precomputed tallies (~20ms here); the budget leaves headroom for gate CPU contention.
    const file = 'src/routes/api.ts', group = 'big:src/routes/api.ts#router'
    const sink = [{ tag: 'db_query_or_orm' as const, callee: 'db.find', file, line: 1 }]
    const auth = { name: 'requireAuth', role: 'auth' as const, strength: 'validated' as const, scope: 'router' as const, file, line: 1 }
    const routes: StaticRouteEntry[] = Array.from({ length: 4000 }, (_, i) => ({
      appId: 'big', file, line: i + 1, endLine: i + 1, kind: 'http_route' as const, routerGroup: group, method: 'GET',
      path: i % 50 === 7 ? `/api/items/session-${i}` : `/api/items/r${i}`, middlewares: i === 0 ? [] : ['requireAuth'],
      guards: i === 0 ? [] : [auth], authCalls: [], authStrength: i === 0 ? 'none' as const : 'validated' as const,
      sinks: sink, configSignals: [], relatedFiles: [],
    }))
    const t0 = performance.now()
    const out = diffSiblingGuards(routes)
    const ms = performance.now() - t0
    assert.deepEqual(out.filter(a => a.type === 'missing_auth_vs_siblings').map(a => a.path), ['/api/items/r0'])
    assert.ok(ms < 500, `diffSiblingGuards took ${Math.round(ms)}ms for 4000 routes`)
  })
})

// Consolidated from tests/v9-sharded-whitebox-auditor.test.ts.
describe('sharded white-box auditor', () => {
  function put(root: string, rel: string, content: string): void {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }

  function buildTurborepoMonorepo(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-mono-'))
    put(root, 'package.json', JSON.stringify({ name: 'acme-monorepo', private: true, workspaces: ['apps/*'] }))

    // App 1: Next.js web app with "use server" action + auth middleware + 26 noisy UI files
    put(root, 'apps/web/package.json', JSON.stringify({ name: '@acme/web', private: true }))
    put(root, 'apps/web/src/middleware.ts', [
      `export function middleware(req: { nextUrl: { pathname: string }; headers: Headers }) {`,
      `  if (req.nextUrl.pathname.startsWith('/admin') && !req.headers.get('authorization')) return { status: 401 }`,
      `  return { status: 200 }`,
      `}`,
    ].join('\n'))
    put(root, 'apps/web/src/actions/inviteMember.ts', [
      `'use server'`,
      `export async function inviteMember(orgId: string, email: string, role: string) {`,
      `  // Server action updates organization membership without verifying caller role`,
      `  return { invited: true, orgId, email, role }`,
      `}`,
    ].join('\n'))
    for (let i = 0; i < 26; i += 1) {
      put(root, `apps/web/src/components/Button${String(i).padStart(2, '0')}.tsx`, `export function Button${i}() { return null }\n`)
    }

    // App 2: API app with handler importing unread middleware + sink helper
    put(root, 'apps/api/package.json', JSON.stringify({ name: '@acme/api', private: true }))
    put(root, 'apps/api/src/routes/toolsRouter.ts', [
      `import { requireAuth } from '../middleware/requireAuth'`,
      `import { fetchRemoteDoc } from '../lib/fetchHelper'`,
      `export function registerTools(app: any) {`,
      `  app.post('/api/tools/preview', requireAuth, async (req: any, res: any) => {`,
      `    const data = await fetchRemoteDoc(req.body.sourceUrl)`,
      `    return res.json({ preview: data })`,
      `  })`,
      `}`,
    ].join('\n'))
    put(root, 'apps/api/src/middleware/requireAuth.ts', [
      `export function requireAuth(req: any, res: any, next: any) {`,
      `  const auth = String(req.headers.authorization ?? '')`,
      `  // Accepts any non-empty Bearer prefix without verifying signature`,
      `  if (auth.startsWith('Bearer ')) return next()`,
      `  return res.status(401).json({ error: 'unauthorized' })`,
      `}`,
    ].join('\n'))
    put(root, 'apps/api/src/lib/fetchHelper.ts', [
      `export async function fetchRemoteDoc(url: string) {`,
      `  return { target: url, status: 'fetched' }`,
      `}`,
    ].join('\n'))
    for (let i = 0; i < 20; i += 1) {
      put(root, `apps/api/src/routes/item${String(i).padStart(2, '0')}.ts`, `export const route_${i} = '/api/items/${i}'\n`)
    }

    // App 3: CMS app with collections, SQL RLS migrations, and security rules
    put(root, 'apps/cms/package.json', JSON.stringify({ name: '@acme/cms', private: true }))
    put(root, 'apps/cms/src/collections/Invoices.ts', [
      `export const Invoices = {`,
      `  slug: 'invoices',`,
      `  access: { read: () => true, update: () => true },`,
      `}`,
    ].join('\n'))
    put(root, 'apps/cms/migrations/001_rls.sql', `ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\nCREATE POLICY open_read ON invoices FOR SELECT USING (true);\n`)
    put(root, 'apps/cms/firestore.rules', `rules_version = '2';\nservice cloud.firestore { match /invoices/{id} { allow read, write: if true; } }\n`)
    for (let i = 0; i < 20; i += 1) {
      put(root, `apps/cms/src/routes/doc${String(i).padStart(2, '0')}.ts`, `export const cmsRoute${i} = '/api/cms/${i}'\n`)
    }

    // App 4: Agent app with skill markdown files + runner
    put(root, 'apps/agent/package.json', JSON.stringify({ name: '@acme/agent', private: true }))
    put(root, 'apps/agent/skills/deploy-agent.md', `# Deploy Agent Skill\nInvoke POST /api/agent/run with workspaceId.\n`)
    put(root, 'apps/agent/SKILL.md', `# Agent Root Skill\nUses internal runner endpoint.\n`)
    put(root, 'apps/agent/src/runner.ts', `export function runAgent(task: string) { return { task } }\n`)
    for (let i = 0; i < 18; i += 1) {
      put(root, `apps/agent/src/handlers/h${String(i).padStart(2, '0')}.ts`, `export const agentHandler${i} = true\n`)
    }

    return root
  }

  test('WB-3 monorepo auto-discovery, generous per-app packing (>60 org files), smart priority, and truncation telemetry', async () => {
    const root = buildTurborepoMonorepo()
    try {
      assert.equal(hasWorkspaceMonorepoApps(root), true)
      assert.equal(hasServerActionDirective(join(root, 'apps/web/src/actions/inviteMember.ts')), true)
      assert.equal(hasServerActionDirective(join(root, 'apps/web/src/middleware.ts')), false)

      const units = discoverAppAuditUnits({
        repoDir: root,
        allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
      })
      assert.deepEqual(units.map(u => u.appId), ['agent', 'api', 'cms', 'web'])
      assert.deepEqual(units.find(u => u.appId === 'api')?.origins, ['https://api.example.test'])

      // Smart priority walk inside apps/cms and apps/agent ranks migrations, rules, collections, and skill .md files high
      const cmsWalk = collectAppUnitSourceFiles(root, 'apps/cms')
      const topCms = cmsWalk.files.slice(0, 5).map(f => f.relPath)
      assert.ok(topCms.includes('apps/cms/src/collections/Invoices.ts'), `expected collections in top CMS files: ${topCms.join(', ')}`)
      assert.ok(topCms.includes('apps/cms/migrations/001_rls.sql'), `expected SQL migration in top CMS files: ${topCms.join(', ')}`)
      assert.ok(topCms.includes('apps/cms/firestore.rules'), `expected firestore.rules in top CMS files: ${topCms.join(', ')}`)

      const agentWalk = collectAppUnitSourceFiles(root, 'apps/agent')
      const topAgent = agentWalk.files.slice(0, 5).map(f => f.relPath)
      assert.ok(topAgent.includes('apps/agent/skills/deploy-agent.md'), `expected skill md in top agent files: ${topAgent.join(', ')}`)
      assert.ok(topAgent.includes('apps/agent/SKILL.md'), `expected SKILL.md in top agent files: ${topAgent.join(', ')}`)

      // Full sharded audit via planWhiteBoxHypothesesDetailed (auto-enabled by monorepo detection) packs > 60 files across 4 apps!
      const promptsByApp = new Map<string, string>()
      let inFlight = 0, maxInFlight = 0
      const turnDriver: Option7TurnDriver = async req => {
        inFlight += 1; maxInFlight = Math.max(maxInFlight, inFlight)
        await new Promise(r => setTimeout(r, 20))
        inFlight -= 1
        const user = req.messages.find(m => m.role === 'user')?.content ?? ''
        const appId = req.branchId.replace('wb_audit_', '')
        promptsByApp.set(appId, user)
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: [{
            title: `${appId} authorization check gap`,
            assetKey: 'identity_access',
            priority: 92,
            routes: [`POST /api/${appId}/action`],
            steps: [`1. Compare control vs variant on /api/${appId}/action`],
            invariant: 'privilege_boundary',
            sourceFiles: [`apps/${appId}/src/index.ts:1`],
            evidenceSource: 'llm_audit',
            authState: 'user',
            verificationHint: {
              requiredHeaders: ['Authorization'],
              controlVsVariant: `Compare denied anon control vs active member on /api/${appId}/action`,
            },
          }],
        } as unknown as InvestigatorAction]
      }

      const res = await planWhiteBoxHypothesesDetailed({
        repoDir: root,
        allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
        allowedPersonas: ['anon', 'member_a', 'member_b'],
        turnDriver,
        maxParallelChunks: 4,
      })

      assert.equal(res.auditMode, 'sharded_app')
      assert.equal(res.appShardsTotal, 4)
      assert.equal(res.appShardsSucceeded, 4)
      assert.equal(res.followUpTurnsTotal, 0, 'single-turn mock LLM completes in 1 turn per shard')
      assert.ok(maxInFlight >= 2, `shards must run in parallel (maxInFlight=${maxInFlight})`)
      assert.ok(res.filesPacked > 60, `per-app sharding must break the flat 60-file org cap (packed ${res.filesPacked} files)`)
      assert.ok(promptsByApp.get('web')?.includes("'use server'"), 'full server action file must be packed intact')
      assert.ok(promptsByApp.get('cms')?.includes('CREATE POLICY open_read'), 'SQL migration must be packed intact')
      assert.ok(promptsByApp.get('agent')?.includes('Deploy Agent Skill'), 'agent skill .md must be packed intact')
      // v11: guard-level recall dossiers (weakly guarded sensitive handlers, no role premise) ride alongside the shard dossiers.
      const recall = res.hypotheses.filter(h => h.authCheck?.startsWith('guard strength'))
      assert.ok(recall.every(h => h.evidenceSource === 'static_matrix' && h.rolePremise === undefined))
      assert.equal(res.hypotheses.length - recall.length, 4)
      assert.ok(res.hypotheses.filter(h => !recall.includes(h)).every(h => h.evidenceSource === 'llm_audit' && h.verificationHint?.controlVsVariant))

      // Tight org budget & maxAppShards emit explicit truncation telemetry while fair-sharing remaining apps
      const tight = await runShardedAppAudit({
        repoDir: root,
        allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
        allowedPersonas: ['anon', 'member_a'],
        turnDriver,
        maxAppShards: 3,
        env: { KOVO_WB_ORG_MAX_FILES: '12' },
      })
      assert.equal(tight.budgetTelemetry.orgBudgetTruncated, true)
      assert.equal(tight.budgetTelemetry.droppedAppIds.length, 1)
      assert.ok(tight.budgetTelemetry.appBudgetsTruncated >= 1)
      assert.ok(tight.filesPacked <= 12)
      for (const r of tight.shardResults) {
        assert.ok(r.filesPacked >= 3 && r.filesPacked <= 4, `fair share across 3 apps for 12 files: ${r.appId}=${r.filesPacked}`)
      }
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-3 iterative read_app_files follow-up turns (up to 2 turns, max 6 files/turn, strictly app-root jailed)', async () => {
    const root = buildTurborepoMonorepo()
    const outsideDir = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-outside-'))
    try {
      const outsideSecret = join(outsideDir, 'secret.txt')
      writeFileSync(outsideSecret, 'OUTSIDE_CANARY_NEVER_READ\n', 'utf8')
      symlinkSync(outsideSecret, join(root, 'apps/api/src/escape-link.ts'))

      const apiUnit: AppAuditUnit = {
        appId: 'api',
        relRoot: 'apps/api',
        framework: 'express',
        origins: ['https://api.example.test'],
        entryFiles: ['apps/api/src/routes/toolsRouter.ts'],
      }

      const seenToolNamesPerStep: Array<readonly string[]> = []
      const seenMessagesPerStep: string[] = []
      let turnCount = 0

      const turnDriver: Option7TurnDriver = async req => {
        turnCount += 1
        seenToolNamesPerStep.push(req.toolNames)
        // Follow-up source now arrives as paired tool-call / tool-result messages (no orphaned tool calls).
        seenMessagesPerStep.push(req.messages.filter(m => m.role === 'user' || m.role === 'tool').map(m => m.content).join('\n'))
        if (turnCount === 1) {
          // Turn 1: request 1 valid imported middleware + 3 hostile escapes + >6 total entries
          return [{
            tool: READ_APP_FILES_TOOL_NAME,
            files: [
              'src/middleware/requireAuth.ts',
              '../cms/src/collections/Invoices.ts',
              outsideSecret,
              'src/escape-link.ts',
              'src/routes/item00.ts',
              'src/routes/item01.ts',
              'src/routes/item02.ts', // 7th entry: must be dropped by 6-file/turn cap
            ],
          } as unknown as InvestigatorAction]
        }
        if (turnCount === 2) {
          // Turn 2: JSON-text follow-up request for the imported sink helper
          return [{
            tool: 'complete',
            summary: JSON.stringify({ read_app_files: ['apps/api/src/lib/fetchHelper.ts'] }),
          }]
        }
        // Turn 3 (final turn): emit rich CodeGuidedHypothesis citing full chain
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: [{
            title: 'Dummy Bearer bypasses toolsRouter middleware into fetchRemoteDoc',
            assetKey: 'compute_deploy',
            priority: 97,
            routes: ['POST /api/tools/preview'],
            steps: ['1. Send control without Authorization (expect 401)', '2. Send variant with benign dummy Bearer token and inspect preview response'],
            invariant: 'privilege_boundary',
            sourceFiles: ['src/routes/toolsRouter.ts:4', 'src/middleware/requireAuth.ts:4', 'src/lib/fetchHelper.ts:1'],
            relatedFiles: ['apps/api/src/middleware/requireAuth.ts', 'apps/api/src/lib/fetchHelper.ts'],
            evidenceSource: 'llm_audit',
            authState: 'anon',
            verificationHint: {
              requiredHeaders: ['Authorization'],
              controlVsVariant: 'Compare missing Authorization (401) against unverified dummy Bearer prefix on POST /api/tools/preview',
              inspectSignal: 'HTTP 200 preview response without valid session',
            },
          }],
        } as unknown as InvestigatorAction]
      }

      const res = await runShardedAppAudit({
        repoDir: root,
        appUnits: [apiUnit],
        allowedOrigins: ['https://api.example.test'],
        allowedPersonas: ['anon', 'member_a'],
        turnDriver,
        maxFilesPerApp: 1, // Pack only toolsRouter.ts initially so middleware & sink require follow-up reads!
        maxFollowUpTurns: 2,
      })

      assert.equal(turnCount, 3, 'shard must execute initial turn + 2 bounded follow-up turns')
      assert.deepEqual(seenToolNamesPerStep[0], ['submit_whitebox_hypotheses', 'read_app_files', 'read_source', 'grep_source'])
      assert.deepEqual(seenToolNamesPerStep[1], ['submit_whitebox_hypotheses', 'read_app_files', 'read_source', 'grep_source'])
      assert.deepEqual(seenToolNamesPerStep[2], ['submit_whitebox_hypotheses'], 'final turn must lock to submit_whitebox_hypotheses')

      const shard = res.shardResults[0]!
      assert.equal(shard.status, 'ok')
      assert.equal(shard.followUpTurns, 2)
      assert.ok(shard.followUpFilesRead.includes('apps/api/src/middleware/requireAuth.ts'))
      assert.ok(shard.followUpFilesRead.includes('apps/api/src/lib/fetchHelper.ts'))
      assert.ok(!shard.followUpFilesRead.includes('apps/api/src/routes/item02.ts'), '7th file in one turn must be capped at 6')
      assert.ok(shard.followUpDeniedPaths.includes('../cms/src/collections/Invoices.ts'), 'sibling app traversal must be denied')
      assert.ok(shard.followUpDeniedPaths.includes(outsideSecret), 'absolute path outside app root must be denied')
      assert.ok(shard.followUpDeniedPaths.includes('src/escape-link.ts'), 'escaping symlink must be denied')

      // Verify full follow-up source reached the LLM and zero outside secrets leaked
      assert.ok(seenMessagesPerStep[1]!.includes("auth.startsWith('Bearer ')"), 'middleware source delivered on follow-up turn 1')
      assert.ok(seenMessagesPerStep[2]!.includes('fetchRemoteDoc'), 'sink helper source delivered on follow-up turn 2')
      assert.ok(!seenMessagesPerStep.join('\n').includes('OUTSIDE_CANARY_NEVER_READ'), 'outside canary must never leak')
      assert.ok(!seenMessagesPerStep.join('\n').includes("slug: 'invoices'"), 'sibling app source contents must never leak')

      const hyp = res.hypotheses[0]!
      assert.equal(hyp.appId, 'api')
      assert.equal(hyp.file, 'apps/api/src/routes/toolsRouter.ts')
      assert.equal(hyp.line, 4)
      assert.equal(hyp.authState, 'anon')
      assert.equal(hyp.evidenceSource, 'llm_audit')
      assert.ok(hyp.relatedFiles?.includes('apps/api/src/middleware/requireAuth.ts'))
      assert.ok(hyp.verificationHint?.requiredHeaders?.includes('Authorization'))
    } finally {
      rmSync(root, { recursive: true, force: true })
      rmSync(outsideDir, { recursive: true, force: true })
    }
  })

  test('WB-3 deterministic promotion preserves high-confidence sibling_diff & confirmed_config_match SCA leads even when LLM shards fail', async () => {
    const root = buildTurborepoMonorepo()
    try {
      const units: AppAuditUnit[] = [
        { appId: 'web', relRoot: 'apps/web', framework: 'nextjs', origins: ['https://web.example.test'] },
        { appId: 'cms', relRoot: 'apps/cms', framework: 'payload', origins: ['https://cms.example.test'] },
      ]
      const staticRoutes: StaticRouteSummary[] = [
        { appId: 'web', method: 'POST', path: '/api/invite', file: 'apps/web/src/actions/inviteMember.ts', line: 2, isServerAction: true, guards: [] },
      ]
      const guardAnomalies: GuardAnomalySummary[] = [
        {
          appId: 'web', kind: 'missing_role_guard', severity: 'high', confidence: 'high',
          method: 'POST', path: '/api/invite', file: 'apps/web/src/actions/inviteMember.ts', line: 2,
          missingGuards: ['requireAdmin'], peerRoutes: ['POST /api/members/remove'],
          relatedFiles: ['apps/web/src/middleware.ts'],
          verificationHint: {
            requiredHeaders: ['Next-Action'],
            actionId: 'inviteMember',
            controlVsVariant: 'Compare denied non-admin call on POST /api/members/remove vs non-admin Next-Action call to inviteMember',
          },
        },
        {
          // Low-severity / low-confidence: must NOT be deterministically promoted on its own
          appId: 'web', kind: 'optional_logging_diff', severity: 'low', confidence: 'low',
          method: 'GET', path: '/api/health', file: 'apps/web/src/middleware.ts', line: 1,
          missingGuards: ['auditLog'],
        },
      ]
      const scaLeads: ScaLeadSummary[] = [
        {
          appId: 'cms', packageName: 'cms-core', version: '2.1.0', advisoryId: 'GHSA-test-0001',
          severity: 'critical', matchKind: 'confirmed_config_match',
          file: 'apps/cms/src/collections/Invoices.ts', line: 3,
          relatedFiles: ['apps/cms/migrations/001_rls.sql'],
          routes: ['GET /api/invoices/:id'],
          authState: 'anon',
          summary: 'Open collection access rule matches advisory config condition',
        },
        {
          // dependency_present only: must NOT be deterministically promoted without config match
          appId: 'cms', packageName: 'unused-pkg', version: '1.0.0', severity: 'medium',
          matchKind: 'dependency_present', file: 'apps/cms/package.json', summary: 'Package listed in manifest only',
        },
      ]

      // Direct unit check on promoteDeterministicHypotheses
      const directPromoted = promoteDeterministicHypotheses({
        units, guardAnomalies, scaLeads, allowedOrigins: ['https://web.example.test', 'https://cms.example.test'],
      })
      assert.equal(directPromoted.length, 2)
      assert.deepEqual(directPromoted.map(h => h.evidenceSource), ['sibling_diff', 'sca_config'])

      // Full sharded run where BOTH LLM shards fail (driver_error on web, parse_error on cms): promoted dossiers MUST survive!
      const seenPrompts: string[] = []
      const failingDriver: Option7TurnDriver = async req => {
        seenPrompts.push(req.messages.find(m => m.role === 'user')?.content ?? '')
        if (req.branchId.includes('web')) throw new Error('upstream 504 timeout')
        return [{ tool: 'complete', summary: 'Not valid JSON prose response from shard' }]
      }

      const res = await runShardedAppAudit({
        repoDir: root, appUnits: units, staticRoutes, guardAnomalies, scaLeads,
        allowedOrigins: ['https://web.example.test', 'https://cms.example.test'],
        allowedPersonas: ['anon', 'member_a'],
        turnDriver: failingDriver,
      })

      // Structured static context reached the shards before they failed
      const allPromptText = seenPrompts.join('\n')
      assert.ok(allPromptText.includes('## Sibling Guard Anomalies'), 'guard anomalies injected into shard prompt')
      assert.ok(allPromptText.includes('## SCA x Config Correlated Leads'), 'SCA leads injected into shard prompt')
      assert.ok(allPromptText.includes('## Static Route Matrix'), 'static routes injected into shard prompt')

      // Failures are surfaced in telemetry, AND both deterministic leads survive cleanly
      assert.equal(res.appShardsSucceeded, 0)
      assert.equal(res.deterministicPromotedCount, 2)
      assert.equal(res.hypotheses.filter(h => !h.authCheck?.startsWith('guard strength')).length, 2, 'v11 guard-level recall dossiers excluded')
      const diffHyp = res.hypotheses.find(h => h.evidenceSource === 'sibling_diff')!
      const scaHyp = res.hypotheses.find(h => h.evidenceSource === 'sca_config')!
      assert.equal(diffHyp.origin, 'https://web.example.test')
      assert.equal(diffHyp.verificationHint?.actionId, 'inviteMember')
      assert.deepEqual(diffHyp.verificationHint?.requiredHeaders, ['Next-Action'])
      assert.equal(scaHyp.origin, 'https://cms.example.test')
      assert.equal(scaHyp.authState, 'anon')
      assert.ok(scaHyp.relatedFiles?.includes('apps/cms/migrations/001_rls.sql'))

      // Budget resolution helper respects env overrides & clamps safely
      const envBudget = resolveShardedAuditBudgets({
        appCount: 10, budgetUsd: 5,
        env: { KOVO_WB_PER_APP_FILES: '18', KOVO_WB_PER_APP_CHARS: '36000', KOVO_WB_AUDITOR_FOLLOWUP_TURNS: '0' },
      })
      assert.equal(envBudget.maxFilesPerApp, 18)
      assert.equal(envBudget.maxCharsPerApp, 36_000)
      assert.equal(envBudget.maxFollowUpTurns, 0)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-3 prompt-views renders origin-matched Code-Guided Verification Dossiers at the top of the white-box brief', () => {
    const asset: CrownJewelAsset = {
      assetId: 'asset_web_actions',
      category: 'identity_access',
      title: 'Web actions',
      origins: ['https://web.example.test'],
      routes: [
        {
          routeKey: 'https://web.example.test POST /api/invite',
          origin: 'https://web.example.test', method: 'POST', pathTemplate: '/api/invite',
          authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true,
        },
      ],
      principals: [],
      invariants: [],
      crossServiceSecretFlows: [],
      asymmetryCount: 1,
      score: 90,
    }
    const matchingDossier: CodeGuidedHypothesis = {
      id: 'wb_plan_1',
      appId: 'web',
      origin: 'https://web.example.test',
      method: 'POST',
      pathTemplate: '/api/invite',
      routeOrAction: 'POST /api/invite',
      file: 'apps/web/src/actions/inviteMember.ts',
      line: 2,
      relatedFiles: ['apps/web/src/middleware.ts'],
      evidenceSource: 'sibling_diff',
      authState: 'self_register',
      priority: 96,
      summary: 'Server action inviteMember omits admin role verification',
      verificationHint: {
        requiredHeaders: ['Next-Action'],
        actionId: 'inviteMember',
        selfRegisterEndpoint: 'POST /api/auth/register',
        controlVsVariant: 'Compare denied admin route against Next-Action inviteMember as newly registered user',
        inspectSignal: '200 JSON containing invited=true',
      },
    }
    const otherOriginDossier: CodeGuidedHypothesis = {
      id: 'wb_plan_2',
      appId: 'cms',
      origin: 'https://cms.example.test',
      method: 'GET',
      pathTemplate: '/api/invoices/:id',
      file: 'apps/cms/src/collections/Invoices.ts',
      line: 3,
      evidenceSource: 'sca_config',
      authState: 'anon',
      priority: 98,
      summary: 'CMS invoice read rule is open on another origin',
    }

    const prompt = renderAssetOwnerSystemPrompt({
      asset,
      allowedOrigins: ['https://web.example.test'],
      principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
      hasSourceTools: true,
      codeAuditHypotheses: [otherOriginDossier, matchingDossier],
    })

    const hypIdx = prompt.indexOf('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)')
    const routeIdx = prompt.indexOf('## Route surface (discovered)')
    assert.ok(hypIdx > 0 && routeIdx > hypIdx, 'Code-Guided Verification Dossiers must appear at the top of the brief before Route surface')
    assert.ok(prompt.includes('apps/web/src/actions/inviteMember.ts:2'))
    assert.ok(prompt.includes('app=web; source=sibling_diff; authState=self_register'))
    assert.ok(prompt.includes('related_files: apps/web/src/middleware.ts'))
    assert.ok(prompt.includes('headers=[Next-Action]'))
    assert.ok(prompt.includes('action=inviteMember'))
    assert.ok(prompt.includes('self_register=POST /api/auth/register'))
    assert.ok(!prompt.includes('CMS invoice read rule is open on another origin'), 'dossiers bound to another origin must be filtered out')
  })

  test('WB-3 source-tools supports 250-line maxLines, brace-block auto-extension, appRoot directory listing, and dossier-backed slices without authXRay', () => {
    const root = buildTurborepoMonorepo()
    try {
      // 200-line handler file to verify default 120 vs opt-in maxLines=250 + enclosing brace auto-extension
      const longHandler = [
        `export function bigHandler(req: any, res: any) {`,
        ...Array.from({ length: 165 }, (_, i) => `  const step_${i + 1} = req.body?.field_${i + 1}`),
        `  return res.json({ ok: true })`,
        `}`,
        `export const trailing = 1`,
      ].join('\n')
      put(root, 'apps/api/src/routes/bigHandler.ts', `${longHandler}\n`)

      const defRead = JSON.parse(executeReadSource(root, { path: 'apps/api/src/routes/bigHandler.ts', startLine: 1, endLine: 200 })) as Record<string, unknown>
      assert.equal(defRead.ok, true)
      assert.equal(defRead.endLine, 120, 'default window stays 120 lines when maxLines is omitted')
      assert.equal(defRead.appRoot, 'apps/api')

      const expanded = JSON.parse(executeReadSource(root, { path: 'apps/api/src/routes/bigHandler.ts', startLine: 1, maxLines: 250 })) as Record<string, unknown>
      assert.equal(expanded.ok, true)
      assert.equal(expanded.endLine, 170, 'opt-in maxLines=250 reads the complete handler file cleanly')
      assert.equal(expanded.truncated, false)

      // Directory path returns bounded sibling-file listing jailed to repoDir
      const listing = JSON.parse(executeReadSource(root, { path: 'apps/api/src' })) as { ok: boolean; kind: string; appRoot: string; entries: string[] }
      assert.equal(listing.ok, true)
      assert.equal(listing.kind, 'directory')
      assert.equal(listing.appRoot, 'apps/api')
      assert.ok(listing.entries.includes('apps/api/src/middleware/requireAuth.ts'))
      assert.ok(listing.entries.includes('apps/api/src/lib/fetchHelper.ts'))

      // extractAuthXRayCodeSlices works from code-guided dossiers even when authXRayReport is null
      const dossier: CodeGuidedHypothesis = {
        id: 'wb_plan_1',
        appId: 'api',
        origin: 'https://api.example.test',
        method: 'POST',
        pathTemplate: '/api/tools/preview',
        file: 'apps/api/src/routes/toolsRouter.ts',
        line: 4,
        relatedFiles: ['apps/api/src/middleware/requireAuth.ts'],
        evidenceSource: 'sibling_diff',
        authState: 'anon',
        summary: 'Tools preview route uses weak Bearer prefix check',
      }
      const slices = extractAuthXRayCodeSlices(
        root,
        { assetId: 'a1', category: 'compute_deploy', routes: [], crossServiceSecretFlows: [], codeAuditHypotheses: [dossier] },
        null,
        3,
        40,
      )
      assert.ok(slices.length >= 2, `expected handler + related middleware slice, got ${slices.length}`)
      assert.equal(slices[0]!.file, 'apps/api/src/routes/toolsRouter.ts')
      assert.equal(slices[1]!.file, 'apps/api/src/middleware/requireAuth.ts')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-3 origin binding: generic name tokens / front-door apex / basePath beat the seed-origin fallback; shared org prefixes are ignored', () => {
    const SEED = 'https://auth.example.test', ENGINE = 'https://engine.example.test', WWW = 'https://www.example.test'
    const UPLOAD = 'https://upload-logs.example.test', HUB = 'https://hub.example.test', ORG = 'https://orgx.example.test'
    const allowed = [SEED, ENGINE, WWW, UPLOAD, HUB, ORG]
    const units = discoverAppAuditUnits({
      repoDir: tmpdir(), allowedOrigins: allowed,
      appUnits: [
        { appId: 'mono/orgx-llm-engine', relRoot: 'apps/orgx-llm-engine', name: 'orgx-llm-engine' },
        { appId: 'mono/orgx-landing', relRoot: 'apps/orgx-landing', name: 'orgx-landing' },
        { appId: 'mono/orgx-chat-uploader', relRoot: 'apps/orgx-chat-uploader', name: 'orgx-chat-uploader' },
        { appId: 'mono/orgx-hub', relRoot: 'apps/orgx-hub', name: 'orgx-hub' },
        { appId: 'mono/orgx-console', relRoot: 'apps/orgx-console', name: 'orgx-console', basePaths: ['/console'] },
        { appId: 'mono/orgx-edge', relRoot: 'apps/orgx-edge', name: 'orgx-edge', hostHints: ['upload-logs.example.test'] },
        { appId: 'mono/orgx-billing-core', relRoot: 'apps/orgx-billing-core', name: 'orgx-billing-core' },
      ],
      liveRoutes: [{ origin: WWW, pathTemplate: '/console/settings' }],
    })
    const originsOf = (id: string): readonly string[] => units.find(u => u.appId === id)!.origins ?? []
    assert.deepEqual(originsOf('mono/orgx-llm-engine'), [ENGINE], 'subdomain token match')
    assert.deepEqual(originsOf('mono/orgx-landing'), [WWW], 'front-door app binds the www / apex host')
    assert.deepEqual(originsOf('mono/orgx-chat-uploader'), [UPLOAD], 'stem match uploader -> upload-*')
    assert.deepEqual(originsOf('mono/orgx-hub'), [HUB], 'shared org prefix token never ties the org-named host')
    assert.deepEqual(originsOf('mono/orgx-console'), [WWW], 'basePath served by a live route')
    assert.deepEqual(originsOf('mono/orgx-edge'), [UPLOAD], 'config-declared hostname is explicit')
    assert.deepEqual(originsOf('mono/orgx-billing-core'), allowed, 'zero evidence keeps the unbound all-origin set (no silent seed binding)')

    // A monorepo member prefers its own app-level evidence over its repo-wide binding; others inherit the repo binding.
    const bound = discoverAppAuditUnits({
      repoDir: tmpdir(), allowedOrigins: allowed,
      bindings: [{ repoKey: 'platform', relRoot: 'org/platform', origins: [SEED], score: 5, signals: ['readme:README.md'] }],
      appUnits: [
        { appId: 'platform/llm-engine', relRoot: 'org/platform/apps/llm-engine', name: 'llm-engine' },
        { appId: 'platform/misc', relRoot: 'org/platform/apps/misc', name: 'misc' },
      ],
    })
    assert.deepEqual(bound.find(u => u.appId === 'platform/llm-engine')!.origins, [ENGINE])
    assert.deepEqual(bound.find(u => u.appId === 'platform/misc')!.origins, [SEED])
  })

  test('WB-3 deterministic leads are reserved ahead of LLM speculation under the cap, survive stalled shards, and org caps scale with app count', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-reserve-'))
    try {
      const appIds = Array.from({ length: 12 }, (_, i) => `svc${String(i).padStart(2, '0')}`)
      for (const id of appIds) put(root, `apps/${id}/src/index.ts`, `export function handler(req: any) { return req.body }\n`)
      const units: AppAuditUnit[] = appIds.map(id => ({ appId: id, relRoot: `apps/${id}`, name: id }))
      const guardAnomalies: GuardAnomalySummary[] = [
        { appId: 'svc03', kind: 'missing_gateway_vs_siblings', severity: 'high', method: 'POST', path: '/internal/jobs', file: 'apps/svc03/src/index.ts', line: 1, missingGuards: ['gatewayGuard'] },
        { appId: 'svc07', kind: 'unbounded_upload', severity: 'medium', method: 'POST', path: '/uploads', file: 'apps/svc07/src/index.ts', line: 1, missingGuards: ['upload_limits'] },
        { appId: 'svc08', kind: 'missing_rate_limit_vs_siblings', severity: 'medium', method: 'POST', path: '/login', file: 'apps/svc08/src/index.ts', line: 1, missingGuards: ['rate_limit'] },
      ]
      const scaLeads: ScaLeadSummary[] = [{
        appId: 'svc09', packageName: 'synthetic-cms', version: '1.0.0', advisoryId: 'GHSA-0000-0000-0002', severity: 'medium',
        matchKind: 'confirmed_config_match', file: 'apps/svc09/src/index.ts', summary: 'Synthetic advisory surface enabled by app config',
      }]
      let retried = 0
      const turnDriver: Option7TurnDriver = async req => {
        const appId = req.branchId.replace('wb_audit_', '').split('_')[0]!
        if (appId === 'svc03') throw new Error('The v9 model turn timed out.') // stalls on every attempt
        if (appId === 'svc05' && !req.branchId.includes('_retry')) { retried += 1; throw new Error('stream dropped') }
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: Array.from({ length: 5 }, (_, k) => ({
            title: `${appId} speculative gap ${k}`, assetKey: 'identity_access', priority: 100,
            routes: [`POST /api/${appId}/op${k}`], steps: [`Compare control vs variant on /api/${appId}/op${k}`],
            sourceFiles: [`apps/${appId}/src/index.ts:1`], evidenceSource: 'llm_audit', authState: 'user',
          })),
        } as unknown as InvestigatorAction]
      }
      const run = (maxHypotheses?: number) => runShardedAppAudit({
        repoDir: root, appUnits: units, guardAnomalies, scaLeads, allowedOrigins: ['https://app.example.test'], allowedPersonas: ['member_a'],
        turnDriver, env: {}, maxFollowUpTurns: 0, ...(maxHypotheses !== undefined ? { maxHypotheses } : {}),
      })
      const isDet = (h: CodeGuidedHypothesis): boolean => h.evidenceSource === 'sibling_diff' || h.evidenceSource === 'sca_config'

      const res = await run()
      assert.equal(res.hypothesisCap, 36, 'org cap = min(60, 12 apps * 3) when no explicit / env cap')
      assert.equal(res.hypotheses.length, 36)
      assert.equal(res.deterministicPromotedCount, 3, 'gateway + upload anomalies and the confirmed SCA lead (medium rate-limit diff stays LLM-only)')
      assert.deepEqual(res.hypotheses.slice(0, 3).map(isDet), [true, true, true], 'deterministic leads lead the selection')
      assert.ok(res.hypotheses.some(h => h.appId === 'svc03' && h.evidenceSource === 'sibling_diff'), 'stalled shard keeps its deterministic lead')
      const stalled = res.shardResults.find(r => r.appId === 'svc03')!
      assert.equal(stalled.status, 'driver_error')
      assert.equal(stalled.driverRetries, 1, 'one bounded re-issue, then driver_error')
      assert.equal(res.shardResults.find(r => r.appId === 'svc05')!.status, 'ok', 'a transient drop recovers on the retry')
      assert.equal(retried, 1)

      const tight = await run(4)
      assert.equal(tight.hypothesisCap, 4, 'explicit cap is honored exactly')
      assert.equal(tight.hypotheses.filter(isDet).length, 3, 'all-LLM priority-100 speculation never displaces deterministic leads')

      assert.equal(resolveShardedHypothesisCap({ appCount: 8, env: {} }), 16, 'small workspaces keep the repo-scaled default')
      assert.equal(resolveShardedHypothesisCap({ appCount: 27, env: {} }), 60, 'org cap is hard-bounded at 60')
      assert.equal(resolveShardedHypothesisCap({ appCount: 27, env: { KOVO_WB_MAX_HYPOTHESES: '12' } }), 12, 'env override wins')
      assert.equal(resolveShardedHypothesisCap({ appCount: 27, budgetUsd: 2, env: {} }), 10, 'budget-bound caps are never raised')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v9-wb-spa-discovery.test.ts.
describe('white-box exploration mode and authenticated SPA capture', () => {
  /**
   * Stream 13 — framework-agnostic white-box LLM exploration + authenticated SPA capture wiring guards.
   *
   *  1. A `packages/*` monorepo with ONE NestJS/GraphQL server unit (0 static routes) enters multi-turn `sharded_app`
   *     mode instead of the 1-turn, tool-less `chunked` planner; a single-root app with > 20 code files shards too, while
   *     a tiny single-dir repo stays chunked.
   *  2. The per-app auditor exposes `grep_source` + `read_source` + `read_app_files` (all registered in `OPTION7_PI_TOOLS`
   *     so `models.stream` actually ships them), executes real `grep_source` calls jailed to the app root (path traversal,
   *     absolute paths, and sibling packages are denied / invisible), and replays follow-ups as paired tool call + result.
   *  3. Phase-0's authenticated SPA crawl honors the wider per-origin page ceiling on small-org runs (more than the old
   *     10-page total, so anon + two personas each reach several screens) and stays bounded on wide multi-origin runs.
   *
   * Hermetic: temp dirs + scripted turn drivers + a stub browser; zero network, zero LLM, zero Docker.
   */

  const API = 'https://api.example.test'

  function put(root: string, rel: string, body: string): void {
    const abs = join(root, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, body, 'utf8')
  }

  /** npm-workspaces monorepo: one NestJS + GraphQL server under `packages/`, one UI library, a sibling secret package. */
  function buildPackagesMonorepo(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-pkgs-'))
    put(root, 'package.json', JSON.stringify({ name: 'acme', private: true, workspaces: ['packages/*'] }))
    put(root, 'packages/acme-server/package.json', JSON.stringify({
      name: 'acme-server', dependencies: { '@nestjs/core': '10.3.0', '@nestjs/graphql': '12.0.0', graphql: '16.8.1' },
    }))
    put(root, 'packages/acme-server/src/main.ts', `import { NestFactory } from '@nestjs/core'\nimport { AppModule } from './app.module'\nexport async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000) }\n`)
    put(root, 'packages/acme-server/src/app.module.ts', `import { WorkspaceModule } from './workspace/workspace.module'\nexport class AppModule { static imports = [WorkspaceModule] }\n`)
    put(root, 'packages/acme-server/src/workspace/workspace.module.ts', `import { WorkspaceResolver } from './workspace.resolver'\nexport class WorkspaceModule { static providers = [WorkspaceResolver] }\n`)
    put(root, 'packages/acme-server/src/workspace/workspace.resolver.ts', [
      `import { WorkspaceAuthGuard } from '../guards/workspace-auth.guard'`,
      `// @Resolver() — GraphQL entrypoints are not REST routes, so static extraction finds none.`,
      `export class WorkspaceResolver {`,
      `  // @UseGuards(WorkspaceAuthGuard)`,
      `  async workspaceMembers(workspaceId: string) { return { workspaceId } }`,
      `  async exportWorkspace(workspaceId: string) { return { workspaceId } } // no guard: tenant scoping missing`,
      `}`,
    ].join('\n'))
    put(root, 'packages/acme-server/src/guards/workspace-auth.guard.ts', `export class WorkspaceAuthGuard { canActivate(ctx: { user?: { workspaceId?: string } }) { return Boolean(ctx.user?.workspaceId) } }\n`)
    put(root, 'packages/acme-ui/package.json', JSON.stringify({ name: 'acme-ui', dependencies: { react: '18.2.0' } }))
    put(root, 'packages/acme-ui/src/Button.tsx', `export const Button = () => null\n`)
    // Sibling package secret: must never be reachable from the server unit's jailed grep.
    put(root, 'packages/acme-billing/package.json', JSON.stringify({ name: 'acme-billing' }))
    put(root, 'packages/acme-billing/src/keys.ts', `export const SIBLING_CANARY_NEVER_GREPPED = 'UseGuards'\n`)
    return root
  }

  const hypothesisAction = (file: string): InvestigatorAction => ({
    tool: PLANNER_TOOL_NAME,
    hypotheses: [{
      title: 'exportWorkspace resolver lacks the workspace auth guard used by sibling resolvers',
      assetKey: 'tenant_isolation', priority: 90, routes: ['POST /graphql'], invariant: 'tenant_isolation',
      steps: ['1. Control: workspaceMembers as member_a of another workspace (expect denial)', '2. Variant: exportWorkspace with the same principal and compare'],
      sourceFiles: [`${file}:6`], evidenceSource: 'llm_audit', authState: 'user',
    }],
  } as unknown as InvestigatorAction)

  test('Bug #1: a packages/* monorepo with ONE NestJS/GraphQL unit and 0 static routes runs the multi-turn sharded auditor with source tools', async () => {
    const root = buildPackagesMonorepo()
    const outside = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-outside-'))
    try {
      writeFileSync(join(outside, 'secret.ts'), 'export const OUTSIDE_CANARY = "UseGuards"\n', 'utf8')
      const requests: Option7TurnRequest[] = []
      const turnDriver: Option7TurnDriver = async req => {
        requests.push(req)
        if (!req.branchId.startsWith('wb_audit_')) return [hypothesisAction('packages/acme-server/src/main.ts')]
        if (requests.filter(r => r.branchId.startsWith('wb_audit_')).length === 1) {
          return [
            { tool: 'grep_source', query: 'UseGuards', callId: 'call_g1' },
            { tool: 'grep_source', query: 'OUTSIDE_CANARY', pathPrefix: '../../..', callId: 'call_g2' },
            { tool: 'grep_source', query: 'canActivate', pathPrefix: outside, callId: 'call_g3' },
            { tool: 'read_source', path: 'src/guards/workspace-auth.guard.ts', callId: 'call_r1' },
          ] as unknown as InvestigatorAction[]
        }
        return [hypothesisAction('src/workspace/workspace.resolver.ts')]
      }
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a', 'member_b'], turnDriver, trivy: 'off', env: {},
        onMatrixStats: m => { matrix = m },
      })
      assert.equal(matrix?.mode, 'sharded_app', 'a single packages/* web/API unit must not fall back to the 1-turn chunked planner')
      assert.equal(matrix?.webApps, 1)
      assert.ok((matrix?.staticRoutes ?? 0) <= 4, `GraphQL resolvers yield few/no static routes (got ${matrix?.staticRoutes})`)
      const audits = requests.filter(r => r.branchId.startsWith('wb_audit_'))
      assert.equal(requests.length, audits.length, 'every planner turn is a sharded per-app audit turn (no chunked wb_plan_* turn)')
      assert.ok(audits.length >= 2, 'the shard took a follow-up source turn before submitting')
      for (const name of ['grep_source', 'read_source', 'read_app_files', PLANNER_TOOL_NAME]) {
        assert.ok(audits[0]!.toolNames.includes(name), `turn 1 must expose ${name}: ${audits[0]!.toolNames.join(',')}`)
      }
      const prompt = audits[0]!.messages.map(m => m.content).join('\n')
      assert.ok(prompt.includes('Static route extraction only acts as a seed hint'), 'sparse static routes tell the LLM to map entrypoints from source')
      assert.ok(prompt.includes('"grep_source"'), 'system prompt documents grep_source')

      const followUp = audits[1]!.messages
      const toolResults = followUp.filter(m => m.role === 'tool')
      assert.equal(toolResults.length, 4, 'one read pair + three grep pairs')
      for (const t of toolResults) {
        assert.ok(followUp.some(m => m.role === 'assistant' && m.name === t.name), `tool result ${t.name} is paired with its tool call`)
      }
      const transcript = followUp.map(m => m.content).join('\n')
      assert.ok(transcript.includes('packages/acme-server/src/workspace/workspace.resolver.ts:4'), 'grep matches are re-rooted to workspace-relative paths')
      assert.ok(transcript.includes('canActivate(ctx'), 'read_source window delivered')
      assert.ok(transcript.includes('PATH_TRAVERSAL') || transcript.includes('PATH_OUTSIDE_REPO'), 'traversal grep is rejected with a jail error')
      assert.ok(!transcript.includes('OUTSIDE_CANARY = '), 'files outside the repo never leak')
      assert.ok(!transcript.includes('SIBLING_CANARY_NEVER_GREPPED'), 'sibling packages are outside the app jail')

      const stats = res.planStats
      const shard = stats.shardResults?.[0]
      assert.equal(shard?.followUpTurns, 1)
      assert.equal(shard?.followUpGreps, 3)
      assert.ok(shard?.followUpDeniedPaths.includes('../../..') && shard.followUpDeniedPaths.includes(outside), `denied: ${JSON.stringify(shard?.followUpDeniedPaths)}`)
      assert.ok(res.hypotheses.some(h => h.file === 'packages/acme-server/src/workspace/workspace.resolver.ts'), 'app-relative citations re-root to the workspace')
    } finally {
      rmSync(root, { recursive: true, force: true })
      rmSync(outside, { recursive: true, force: true })
    }
  })

  test('Bug #1: a single-root API with > 20 code files shards; a tiny single-dir repo stays chunked; the env flag still wins', () => {
    const big = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-big-'))
    const tiny = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-tiny-'))
    try {
      for (const root of [big, tiny]) put(root, 'package.json', JSON.stringify({ name: 'svc', dependencies: { fastify: '4.26.0' } }))
      for (let i = 0; i < 24; i += 1) put(big, `src/modules/m${i}.ts`, `export const handler${i} = (req: unknown) => req\n`)
      for (let i = 0; i < 3; i += 1) put(tiny, `src/m${i}.ts`, `export const handler${i} = (req: unknown) => req\n`)
      const decide = (root: string, env: NodeJS.ProcessEnv = {}): boolean => {
        const layout = detectRepoLayout(root)
        return shouldShard(root, layout, buildWorkspaceAuditMatrix(root, { layout }), env)
      }
      assert.equal(decide(big), true, 'substantial single-root service gets multi-turn sharded exploration')
      assert.equal(decide(tiny), false, 'tiny toy repo keeps the chunked planner')
      assert.equal(decide(big, { KOVO_WB_SHARDED_AUDITOR: '0' }), false)
      assert.equal(decide(tiny, { KOVO_WB_SHARDED_AUDITOR: '1' }), true)
    } finally {
      rmSync(big, { recursive: true, force: true })
      rmSync(tiny, { recursive: true, force: true })
    }
  })

  test('Bug #2: every auditor follow-up tool is registered in OPTION7_PI_TOOLS and budgets are bounded', () => {
    const registered = new Set(OPTION7_PI_TOOLS.map(t => t.name))
    for (const name of [...AUDITOR_FOLLOWUP_TOOL_NAMES, PLANNER_TOOL_NAME]) {
      assert.ok(registered.has(name), `${name} must be in OPTION7_PI_TOOLS or models.stream silently drops it`)
    }
    assert.deepEqual([...AUDITOR_FOLLOWUP_TOOL_NAMES].sort(), ['grep_source', 'read_app_files', 'read_source'])
    assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: {} }).maxFollowUpTurns, 64, 'v11: stall-governed follow-ups; 64 is the transcript OOM backstop only')
    assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: {}, maxFollowUpTurns: 500 }).maxFollowUpTurns, 64, 'OOM backstop')
    assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: {}, maxFollowUpTurns: 3 }).maxFollowUpTurns, 3, 'operator override wins')
    assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: { KOVO_WB_AUDITOR_FOLLOWUP_TURNS: '0' } }).maxFollowUpTurns, 0)
    assert.equal(MAX_SOURCE_CALLS_PER_ASSET, 12)
  })

  test('Bug #2: grep_source follow-ups are jailed to the app root (traversal, absolute, symlink escape) and parse from JSON text', () => {
    const root = buildPackagesMonorepo()
    const outside = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-escape-'))
    try {
      writeFileSync(join(outside, 'leak.ts'), 'export const ESCAPE_CANARY = 1\n', 'utf8')
      symlinkSync(outside, join(root, 'packages/acme-server/src/escape-dir'))
      const appAbs = join(root, 'packages/acme-server')
      const reqs = extractFollowUpRequests([
        { tool: 'complete', summary: JSON.stringify({ grep_source: [{ query: 'ESCAPE_CANARY' }, { query: 'canActivate', pathPrefix: 'packages/acme-server/src/guards' }] }) },
        { tool: 'grep_source', query: 'x', pathPrefix: '../acme-billing' },
      ] as unknown as InvestigatorAction[])
      assert.equal(reqs.greps.length, 3)
      const out = fulfillFollowUps(appAbs, 'packages/acme-server', reqs, 't1')
      const results = out.messages.filter(m => m.role === 'tool').map(m => JSON.parse(m.content) as Record<string, unknown>)
      assert.equal(results[0]!.ok, true)
      assert.equal(results[0]!.matchCount, 0, 'symlinked dir escaping the app root is never traversed')
      assert.equal(results[1]!.ok, true)
      assert.deepEqual(results[1]!.matches, ['packages/acme-server/src/guards/workspace-auth.guard.ts:1: export class WorkspaceAuthGuard { canActivate(ctx: { user?: { workspaceId?: string } }) { return Boolean(ctx.user?.workspaceId) } }'])
      assert.equal(results[2]!.ok, false)
      assert.deepEqual(out.deniedPaths, ['../acme-billing'])
      assert.ok(!out.messages.some(m => m.content.includes('ESCAPE_CANARY = 1')))
    } finally {
      rmSync(root, { recursive: true, force: true })
      rmSync(outside, { recursive: true, force: true })
    }
  })

  test('Bug #3: SPA crawl page ceiling is wide on small orgs, bounded on wide multi-origin runs, and budget-capped', () => {
    assert.equal(resolveSpaCrawlMaxPages(200, 1), 24)
    assert.equal(resolveSpaCrawlMaxPages(200, 3), 24)
    assert.equal(resolveSpaCrawlMaxPages(200, 6), 16)
    assert.equal(resolveSpaCrawlMaxPages(200, 40), 10, 'wide multi-origin runs keep the legacy 10-page bound')
    assert.equal(resolveSpaCrawlMaxPages(12, 1), 6, 'never more than half the remaining origin budget')
    assert.equal(resolveSpaCrawlMaxPages(2, 1), 1)
  })

  const ORIGIN = 'https://spa.fixture.test'
  const SCREENS = ['dashboard', 'settings', 'billing', 'members', 'invoices', 'reports', 'projects', 'tasks', 'files', 'audit', 'webhooks', 'tokens',
    'profile', 'teams', 'roles', 'exports', 'imports', 'integrations', 'notifications', 'analytics', 'calendar', 'inbox', 'contacts', 'pipeline']

  /** Stub broker-proxied browser: `/` links every authenticated screen; records each (persona, path) visit. */
  function makeSpaBrowser(visits: Array<{ persona: string; path: string }>): ScopedBrowser {
    const page = (pathAndQuery: string) => ({
      origin: ORIGIN, finalUrl: `${ORIGIN}${pathAndQuery}`, title: 'fixture', status: 200,
      domSnippet: '<html><body><div id="app"></div></body></html>',
      links: pathAndQuery === '/' ? SCREENS.map(s => `/${s}`) : [], forms: [], xhrRequests: [], allRequests: [], blockedOrigins: [], consoleMessages: [],
      postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
      cookieNames: [], localStorageKeys: [], sessionStorageKeys: [], canaryCheck: { token: null, triggered: false, detail: null },
      domSinkTraces: [], exchangeIds: [], exchanges: [] as BrokerExchangeResult[], durationMs: 1,
    })
    return {
      visitPage: async (req: { pathAndQuery: string; persona?: string }) => {
        visits.push({ persona: req.persona ?? 'anonymous', path: req.pathAndQuery })
        return page(req.pathAndQuery)
      },
    } as unknown as ScopedBrowser
  }

  test('Bug #3: authenticated SPA crawl with anon + two personas visits more than the old 10-page total on a single-origin run', async t => {
    const { storage } = makeStore(t, 'kovo-wb-spa-crawl-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 900 })
    const visits: Array<{ persona: string; path: string }> = []
    const crawlBudget = 200
    const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => crawlStateGraph({
      storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, origin: ORIGIN,
      personas: ['user-a', 'user-b'], maxPages: resolveSpaCrawlMaxPages(crawlBudget, 1), maxDepth: 3, budgetRemaining: crawlBudget,
      browser: makeSpaBrowser(visits), grant: makeLabGrant(ORIGIN), signal: AbortSignal.timeout(30_000),
    }))
    assert.ok(result.pagesVisited > 10 && result.pagesVisited <= 24, `pagesVisited=${result.pagesVisited}`)
    assert.equal(visits.length, result.pagesVisited)
    for (const persona of ['user-a', 'user-b']) {
      const n = visits.filter(v => v.persona === persona).length
      assert.ok(n > 3, `${persona} must reach more than 3 authenticated screens (got ${n})`)
    }
    assert.ok(visits.filter(v => v.persona === 'anonymous').length <= Math.floor(24 * 0.4), 'anonymous pass stays within its 40% share')
  })
})
