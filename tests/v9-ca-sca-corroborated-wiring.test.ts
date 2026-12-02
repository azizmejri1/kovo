/**
 * CA-W1 — end-to-end SCA × config corroborated-verification wiring guards (hermetic, <5s):
 *   1. precomputed white-box (Trivy-only) SCA results injected AFTER verifier construction resolve instead of
 *      `host_sca_lead_not_found` (`setPrecomputedScaResults` + the seam's `injectWhiteBoxScaResults`);
 *   2. fallback `discoverScaAppDirs` reaches depth-4 `<owner>/<repo>/apps/<app>` multi-repo monorepos;
 *   3. leads resolve by ANY advisory alias (secondary CVE, GHSA), keep `{...}` template-only routes, and match
 *      basePath-prefixed / gateway-mounted live paths without loosening unrelated paths;
 *   4. `host_sca_lead_not_found` echoes a capped list of host-available `(advisoryId, packageName, sampleRoute)` pairs.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  createV9CorroboratedVerifier,
  discoverScaAppDirs,
  executeVerifyCorroborated,
  normalizeScaLeadRoutePattern,
  type HostExchangeCustodyMeta,
} from '../src/server/v9/corroborated-verify.ts'
import { injectWhiteBoxScaResults } from '../src/server/v9/index.ts'
import { createV9CoverageLedger } from '../src/server/v9/live-seam-helpers.ts'
import type { ScaCandidateRoute, ScaCorrelationResult } from '../src/server/v9/sca-config-correlator.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:48123'
const NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)

interface LeadFixture {
  readonly advisoryId: string
  readonly cveIds: readonly string[]
  readonly packageName?: string
  readonly routes: readonly ScaCandidateRoute[]
  readonly basePath?: string
}

/** Synthetic Trivy-only SCA × config result (never present in any built-in advisory catalog). */
function scaResult(leads: readonly LeadFixture[], appRelPath = 'owner/repo/apps/web'): ScaCorrelationResult {
  const lockfile = `${appRelPath}/package-lock.json`
  const configFile = `${appRelPath}/src/feature-config.ts`
  return {
    appRelPath,
    basePath: leads[0]?.basePath ?? '',
    surfaces: [],
    counts: { confirmed: leads.length, plausible: 0, dependencyOnly: 0 },
    filesInspected: 2,
    truncated: false,
    scan: {
      appRelPath, repoRoot: '/tmp', lockfiles: [lockfile], appManifests: [`${appRelPath}/package.json`], dependencies: [],
      vulnerabilities: leads.map(l => ({
        ecosystem: 'npm' as const, packageName: l.packageName ?? 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0',
        matchedRange: { introduced: '1.0.0', fixed: '1.5.0' }, advisoryId: l.advisoryId, cveIds: [...l.cveIds],
        severity: 'high' as const, vulnClass: 'auth_bypass' as const, title: 'Synthetic widget-kit advisory (test fixture)',
        lockfile, dev: false, direct: true, source: 'trivy' as const,
      })),
      trivy: { status: 'ok', runs: [] },
      warnings: [],
    } as unknown as ScaCorrelationResult['scan'],
    leads: leads.map((l, i) => ({
      id: `lead-${i}`, advisoryId: l.advisoryId, cveIds: [...l.cveIds], ecosystem: 'npm' as const, packageName: l.packageName ?? 'widget-kit',
      installedVersion: '1.4.0', fixedVersion: '1.5.0', severity: 'high' as const, vulnClass: 'auth_bypass' as const,
      advisoryTitle: 'Synthetic widget-kit advisory (test fixture)', source: 'trivy' as const, matchStrength: 'confirmed_config_match' as const,
      requiredSurfaces: [], missingSurfaces: [],
      configEvidence: [
        { file: lockfile, line: 1, detail: 'pins widget-kit@1.4.0' },
        { file: configFile, line: 3, detail: 'widget feature enabled' },
      ],
      candidateRoutes: [...l.routes],
      requiredAuthState: 'anon' as const,
      verificationHint: 'control vs. variant differential',
      priority: 100,
    })),
  }
}

function harness(opts: { repoDir?: string | null; precomputed?: readonly ScaCorrelationResult[] } = {}) {
  const workDir = mkdtempSync(join(tmpdir(), 'kovo-ca-sca-wiring-'))
  const repoDir = opts.repoDir === undefined ? join(workDir, 'repos') : opts.repoDir
  if (repoDir) mkdirSync(repoDir, { recursive: true })
  const store = new Store(join(workDir, 'data'))
  const project = store.createProject({ requestId: randomUUID(), name: 'ca-sca-wiring', seeds: [ORIGIN], environment: 'local-lab' })
  const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'SCA corroborated wiring', capabilityTier: 2 }))
  const run = store.run(created.id)
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'ca-sca-wiring', 'test')
  const coverage = createV9CoverageLedger(
    { storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id,
  )
  const recordedExchanges: RecordedRequestExchange[] = []
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  let ts = NOW_MS
  const exchange = (pathAndQuery: string, status: number, body: string, mediaType: string): string => {
    const saved = store.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
      origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: 'POST', pathAndQuery, personaHandle: null,
      status, mediaType, reqHeaders: {}, respHeaders: { 'content-type': mediaType }, body, durationMs: 1, secrets: [],
    })
    ts += 500
    recordedExchanges.push({
      exchangeId: saved.id, origin: ORIGIN, method: 'POST', pathAndQuery, status, mediaType,
      responseHeaders: { 'content-type': mediaType }, responseBody: body, timestampMs: ts,
    })
    return saved.id
  }
  /** Live JSON handler response + sibling 404 negative control (benign differential pair). */
  const pair = (livePath: string, negPath: string): { live: string; neg: string } => ({
    live: exchange(livePath, 200, '{"ok":true}', 'application/json'),
    neg: exchange(negPath, 404, 'Not Found', 'text/plain'),
  })
  const verifier = createV9CorroboratedVerifier({
    storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: [ORIGIN], recordedExchanges, exchangeMeta,
    repoDir, now: () => NOW_MS, ...(opts.precomputed ? { precomputedScaResults: opts.precomputed } : {}),
  })
  const cleanup = (): void => { store.close(); rmSync(workDir, { recursive: true, force: true }) }
  return { store, run, verifier, pair, cleanup }
}

const scaReq = (advisoryId: string, ids: { live: string; neg: string }, extra: { expectedRoutePattern?: string; packageName?: string } = {}) => ({
  kind: 'sca_corroborated_cve' as const, advisoryId, packageName: extra.packageName ?? 'widget-kit',
  liveExchangeId: ids.live, negativeControlExchangeId: ids.neg,
  ...(extra.expectedRoutePattern ? { expectedRoutePattern: extra.expectedRoutePattern } : {}),
})

describe('CA-W1: SCA × config corroborated verification wiring', () => {
  it('resolves a Trivy-only CVE after late setPrecomputedScaResults injection instead of host_sca_lead_not_found', async () => {
    const h = harness()
    try {
      const ids = h.pair('/api/widgets/export', '/api/widgets/zz-missing')
      const before = await h.verifier(scaReq('CVE-2026-91001', ids))
      assert.equal(before.verified, false)
      assert.equal(before.rejectedBy, 'host_sca_lead_not_found')
      assert.deepEqual(before.availableScaLeads, [])
      assert.match(before.reason, /No host-verified SCA × config leads exist/)

      h.verifier.setPrecomputedScaResults([scaResult([{ advisoryId: 'CVE-2026-91001', cveIds: ['CVE-2026-91001'], routes: [{ method: 'POST', path: '/api/widgets/export', purpose: 'export' }] }])])
      const after = await h.verifier(scaReq('CVE-2026-91001', ids))
      assert.equal(after.verified, true, `expected confirmation, got ${after.rejectedBy}: ${after.reason}`)
      assert.ok(after.findingId)
    } finally { h.cleanup() }
  })

  it('injectWhiteBoxScaResults forwards structurally-present pipeline scaResults through the seam setter only when non-empty', () => {
    const received: Array<readonly ScaCorrelationResult[]> = []
    const events: string[] = []
    const seam = {
      storage: { event: (_r: string | null, kind: string) => { events.push(kind) } } as never,
      v9SetPrecomputedScaResults: (r: readonly ScaCorrelationResult[]) => { received.push(r) },
    }
    const result = scaResult([{ advisoryId: 'CVE-2026-91001', cveIds: [], routes: [{ method: 'GET', path: '/api/a', purpose: 'a' }] }])
    assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [] }), 0)
    assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [], scaResults: [] }), 0)
    assert.equal(injectWhiteBoxScaResults({ ...seam, v9SetPrecomputedScaResults: null }, 'run-1', { scaResults: [result] }), 0)
    assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [], scaResults: [result] }), 1)
    assert.equal(received.length, 1)
    assert.equal(received[0]![0], result)
    assert.deepEqual(events, ['v9.option7.sca_injected'])
  })

  it('discoverScaAppDirs reaches depth-4 <owner>/<repo>/apps/<app> multi-repo monorepo apps', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-ca-sca-discover-'))
    try {
      const deep = join(root, 'owner-a', 'repo-b', 'apps', 'web')
      mkdirSync(deep, { recursive: true })
      writeFileSync(join(deep, 'package.json'), '{"name":"web"}')
      const skipped = join(root, 'owner-a', 'repo-b', 'node_modules', 'dep')
      mkdirSync(skipped, { recursive: true })
      writeFileSync(join(skipped, 'package.json'), '{"name":"dep"}')
      const dirs = discoverScaAppDirs(root).map(d => d.slice(d.indexOf('owner-a')))
      assert.deepEqual(dirs, [join('owner-a', 'repo-b', 'apps', 'web')])
    } finally { rmSync(root, { recursive: true, force: true }) }
  })

  it('resolves leads by secondary cveIds and GHSA advisoryId (case-insensitive)', async () => {
    const h = harness({
      precomputed: [scaResult([{ advisoryId: 'GHSA-abcd-2345-wxyz', cveIds: ['CVE-2026-91002', 'CVE-2026-91003'], routes: [{ method: 'POST', path: '/api/widgets/export', purpose: 'export' }] }])],
    })
    try {
      const ids = h.pair('/api/widgets/export', '/api/widgets/zz-missing')
      const secondary = await h.verifier(scaReq('cve-2026-91003', ids))
      assert.equal(secondary.verified, true, `${secondary.rejectedBy}: ${secondary.reason}`)
      const ghsa = await h.verifier(scaReq('GHSA-abcd-2345-wxyz', ids))
      assert.equal(ghsa.verified, true, `${ghsa.rejectedBy}: ${ghsa.reason}`)
      const unknown = await h.verifier(scaReq('CVE-2026-99999', ids))
      assert.equal(unknown.rejectedBy, 'host_sca_lead_not_found')
    } finally { h.cleanup() }
  })

  it('matches basePath-prefixed routes: worker pattern without basePath selects the right lead', async () => {
    const h = harness({
      precomputed: [scaResult([
        { advisoryId: 'CVE-2026-91004', cveIds: [], basePath: '/hub', routes: [{ method: 'POST', path: '/hub/api/alpha', purpose: 'a' }, { method: 'POST', path: '/hub/api/users/login', purpose: 'b' }] },
      ])],
    })
    try {
      const good = h.pair('/hub/api/users/login', '/hub/api/users/zz-missing')
      const ok = await h.verifier(scaReq('CVE-2026-91004', good, { expectedRoutePattern: '/api/users/login' }))
      assert.equal(ok.verified, true, `${ok.rejectedBy}: ${ok.reason}`)
      // Unrelated live path never matches: the worker's basePath-less pattern selects the `/hub/api/users/login` lead.
      const off = h.pair('/hub/api/other', '/hub/api/zz-missing')
      const rejected = await h.verifier(scaReq('CVE-2026-91004', off, { expectedRoutePattern: '/api/users/login' }))
      assert.equal(rejected.verified, false)
      assert.equal(rejected.rejectedBy, 'sca_live_path_mismatch')
      assert.match(rejected.reason, /\/hub\/api\/users\/login/)
    } finally { h.cleanup() }
  })

  it('rebases a basePath-less lead onto a short gateway mount prefix of the live path, never onto unrelated paths', async () => {
    const h = harness({
      precomputed: [scaResult([{ advisoryId: 'CVE-2026-91005', cveIds: [], routes: [{ method: 'POST', path: '/api/users/login', purpose: 'login' }] }])],
    })
    try {
      const mounted = h.pair('/hub/api/users/login', '/hub/api/users/zz-missing')
      const ok = await h.verifier(scaReq('CVE-2026-91005', mounted))
      assert.equal(ok.verified, true, `${ok.rejectedBy}: ${ok.reason}`)
      const unrelated = h.pair('/hub/api/users/logout', '/hub/api/users/zz-missing2')
      const bad = await h.verifier(scaReq('CVE-2026-91005', unrelated))
      assert.equal(bad.rejectedBy, 'sca_live_path_mismatch')
      const tooDeep = h.pair('/a/b/c/api/users/login', '/a/b/c/api/users/zz-missing')
      const deep = await h.verifier(scaReq('CVE-2026-91005', tooDeep))
      assert.equal(deep.rejectedBy, 'sca_live_path_mismatch')
    } finally { h.cleanup() }
  })

  it('keeps leads whose candidateRoutes are all {placeholder} templates (normalized to kernel param segments)', async () => {
    assert.equal(normalizeScaLeadRoutePattern('/api/{collection}/login', ''), '/api/{collection}/login')
    assert.equal(normalizeScaLeadRoutePattern('/api/x-{collection}', ''), '/api/{collection}')
    assert.equal(normalizeScaLeadRoutePattern('{middlewarePath}', ''), '/')
    assert.equal(normalizeScaLeadRoutePattern('{middlewarePath}', '/hub'), '/hub/*')
    assert.equal(normalizeScaLeadRoutePattern('/api/plain', ''), '/api/plain')
    const h = harness({
      precomputed: [scaResult([{ advisoryId: 'CVE-2026-91006', cveIds: [], routes: [{ method: 'POST', path: '/api/{collection}/login', purpose: 'login' }] }])],
    })
    try {
      const ids = h.pair('/api/members/login', '/api/members/zz-missing')
      const res = await h.verifier(scaReq('CVE-2026-91006', ids))
      assert.notEqual(res.rejectedBy, 'host_sca_lead_not_found')
      assert.equal(res.verified, true, `${res.rejectedBy}: ${res.reason}`)
    } finally { h.cleanup() }
  })

  it('host_sca_lead_not_found returns capped available (advisoryId, packageName, sampleRoute) hints through the tool executor', async () => {
    const many = Array.from({ length: 11 }, (_, i) => ({
      advisoryId: `GHSA-aaaa-bbbb-${String(i).padStart(4, '0')}`, cveIds: [`CVE-2026-9200${i}`], packageName: `widget-kit-${i}`,
      routes: [{ method: 'POST' as const, path: `/api/w${i}`, purpose: 'w' }],
    }))
    const h = harness({ precomputed: [scaResult(many)] })
    try {
      const ids = h.pair('/api/w0', '/api/zz-missing')
      const ctx = {
        deps: { corroboratedVerifier: h.verifier },
        resolveHostExchangeId: (raw: string) => raw,
        confirmed: [], allowedOrigins: [ORIGIN], bus: { publish: () => {} },
      } as unknown as Parameters<typeof executeVerifyCorroborated>[0]
      const asset = { assetId: 'asset-1', invariants: [] } as unknown as Parameters<typeof executeVerifyCorroborated>[1]
      const out = JSON.parse(await executeVerifyCorroborated(ctx, asset, {
        tool: 'verify_corroborated', kind: 'sca_corroborated_cve', advisoryId: 'H1', packageName: 'widget-kit-0',
        liveExchangeId: ids.live, negativeControlExchangeId: ids.neg,
      } as unknown as Parameters<typeof executeVerifyCorroborated>[2])) as {
        verified: boolean; rejectedBy: string; reason: string
        availableScaLeads: Array<{ advisoryId: string; aliases: string[]; packageName: string; sampleRoute: string }>
      }
      assert.equal(out.verified, false)
      assert.equal(out.rejectedBy, 'host_sca_lead_not_found')
      assert.equal(out.availableScaLeads.length, 8)
      assert.deepEqual(out.availableScaLeads[0], { advisoryId: 'CVE-2026-92000', aliases: ['GHSA-aaaa-bbbb-0000'], packageName: 'widget-kit-0', sampleRoute: '/api/w0', method: 'POST' })
      assert.match(out.reason, /\(CVE-2026-92000, widget-kit-0, POST \/api\/w0\)/)
    } finally { h.cleanup() }
  })
})
