/**
 * End-to-end integration test (`CC-WIRE`) driving all 3 wired modern-SaaS confirmation-kernel
 * oracles against CC-ORG's real AcmeCloud twin server + seeded repos (`--modern-saas-twins`),
 * through a REAL `RequestBroker` (`EgressGateway.egressRawHttp1` TCP socket), `captureV9ExchangeCustody`,
 * `runOption7V9Engine` (`http_send` + `verify_corroborated`), `createV9CorroboratedVerifier`,
 * `TerminalOracleRegistry` (`createKernel().evaluateTerminalOracle`), and real SQLite `Store`.
 *
 * Proves:
 *  - All 3 vulnerable AcmeCloud twins confirm + persist durable receipts via real broker custody
 *    (real socket `egressIp`, real SHA-256 `credentialFingerprint`, real `HostFactLog` contentDigest).
 *  - All 3 negative controls + M1 backport version gate + M2 HostFactLog digest tamper +
 *    M3 signed-URL wrong-route handler + C1 persona-swap reject fail-closed.
 *  - Repeated `verify_corroborated` calls are idempotent (no duplicate findings in Store).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { newRun, type HttpMethod } from '../src/domain.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  createKernel,
} from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  captureV9ExchangeCustody,
  createV9CorroboratedVerifier,
  type HostExchangeCustodyMeta,
} from '../src/server/engine/corroborated-verify.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { runOption7V9Engine, type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { ScaAdvisoryEntry, ScaCorrelationResult } from '../src/server/engine/sca-config-correlator.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORG_DIR = join(REPO_ROOT, 'scripts', 'org-in-a-box')

interface AcmeOrgModule {
  readonly HOSTS: Readonly<Record<string, { readonly host: string; readonly firstParty: boolean }>>
  createAcmeOrg(opts?: Record<string, unknown>): {
    handler(req: IncomingMessage, res: ServerResponse): void
    closeAll(): void
  }
}

interface SeedReposModule {
  seedAcmeRepos(outDir: string, opts: { port: number; modernSaasTwins: boolean }): { org: string; totalFiles: number }
}

const loadMjs = <T>(name: string): Promise<T> => import(pathToFileURL(join(ORG_DIR, name)).href) as Promise<T>
const acmeOrgMod = await loadMjs<AcmeOrgModule>('acme-org-server.mjs')
const seedReposMod = await loadMjs<SeedReposModule>('seed-acme-repos.mjs')

/** Deterministic fixture clock inside `acme-org-server.mjs`'s 15-minute `X-Goog-Date=20261202T000000Z` window. */
const FIXTURE_NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)

/** Synthetic CVE-shaped advisory matching `acme-cms`'s pinned `payload@3.8.0` (< `3.9.0`) and `graphql` + `password_recovery` surfaces. */
const ACME_CMS_TEST_CATALOG: readonly ScaAdvisoryEntry[] = [
  {
    id: 'CVE-2026-90001',
    ecosystem: 'npm',
    packageName: 'payload',
    cveIds: ['CVE-2026-90001'],
    severity: 'high',
    vulnClass: 'password_recovery',
    title: 'AcmeCloud CMS GraphQL & password recovery exposure (test fixture)',
    affected: [{ introduced: '3.0.0', fixed: '3.9.0' }],
    requiredSurfaces: ['password_recovery', 'graphql'],
  },
]

async function setupAcmeHarness(opts: { precomputedScaResults?: readonly ScaCorrelationResult[] } = {}) {
  const workDir = mkdtempSync(join(tmpdir(), 'kovo-modern-saas-wire-'))
  const repoDir = join(workDir, 'repos')
  const dataDir = join(workDir, 'data')
  const org = acmeOrgMod.createAcmeOrg()
  const server: Server = createServer((req, res) => org.handler(req, res))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  seedReposMod.seedAcmeRepos(repoDir, { port, modernSaasTwins: true })

  const docsOrigin = `http://${acmeOrgMod.HOSTS.docs!.host}:${port}`
  const uploadOrigin = `http://${acmeOrgMod.HOSTS.upload!.host}:${port}`
  const apiOrigin = `http://${acmeOrgMod.HOSTS.api!.host}:${port}`
  const origins = [docsOrigin, uploadOrigin, apiOrigin]

  const store = new Store(dataDir)
  const project = store.createProject({ requestId: randomUUID(), name: 'acme-wire-test', seeds: origins, environment: 'local-lab' })
  const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Verify modern-SaaS corroborated oracles', capabilityTier: 2 }))
  const run = store.run(created.id)
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'v9-wire-test', 'test')
  const coverage = createV9CoverageLedger(
    { storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0],
    run, assignment.id,
  )

  // Real RequestBroker dialing the real loopback TCP socket via EgressGateway.egressRawHttp1 (H1/M4).
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    storage: store,
  })
  const mkPersona = (handle: string, cookieVal: string): ResolvedPersona => ({
    id: `persona-${handle}`, handle, roleLabel: 'member', originAllowlist: origins,
    authKind: 'cookie', headerName: null, secret: cookieVal, canaryMarkers: [],
  })
  const personas = new Map<string, ResolvedPersona>([
    ['alice', mkPersona('alice', 'sid=acme-alice-secret-session')],
    ['bob', mkPersona('bob', 'sid=acme-bob-secret-session')],
  ])
  const grant: Grant = {
    origin: apiOrigin,
    tier: 2,
    maxRpsPerOrigin: 100,
    allowLocalLab: true,
    canRead: o => origins.includes(o),
    audit: () => {},
    storage: store,
    personas,
  }

  const recordedExchanges: RecordedRequestExchange[] = []
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  let seqTs = FIXTURE_NOW_MS
  const abortController = new AbortController()

  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const pathAndQuery = req.query && Object.keys(req.query).length > 0 ? `${req.path}?${new URLSearchParams(req.query).toString()}` : req.path
    const usePersona = Boolean(req.principalId && personas.has(req.principalId))
    let rawBody = ''
    let rawHeaders: Record<string, string> = {}
    const res = await broker.executeHttp(
      {
        origin: req.origin,
        method: req.method as HttpMethod,
        pathAndQuery,
        headers: { ...(req.body !== undefined ? { 'content-type': 'application/json' } : {}), ...req.headers },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
        runId: run.id,
        assignmentId: assignment.id,
        scopeRevision: run.scopeRevision,
        secrets: [],
        onRawResponse: raw => { rawBody = raw.body; rawHeaders = raw.headers },
      },
      grant,
      abortController.signal,
    )
    const saved = store.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
      origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins,
      method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: res.personaHandle ?? req.principalId ?? null,
      status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders,
      body: res.body, durationMs: res.durationMs, secrets: [],
    })
    const traceBody = rawBody || res.body
    const traceHeaders = Object.keys(rawHeaders).length > 0 ? rawHeaders : res.respHeaders
    let respJson: unknown
    if (traceBody.trim().startsWith('{')) { try { respJson = JSON.parse(traceBody) } catch { /* ignore */ } }
    seqTs += 500
    const { recorded, meta } = captureV9ExchangeCustody({
      exchangeId: saved.id, usePersona, principalId: req.principalId ?? null, principalTier: usePersona ? 'low' : null,
      requestBody: req.body, responseBody: traceBody, responseJson: respJson, responseHeaders: traceHeaders,
      timestampMs: seqTs, brokerResult: res,
    })
    exchangeMeta.set(saved.id, meta)
    recordedExchanges.push(recorded)
    return { status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: res.body, durationMs: res.durationMs, stateMutated: false }
  }

  const corroboratedVerifier = createV9CorroboratedVerifier({
    storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: origins,
    recordedExchanges, exchangeMeta, repoDir, scaCatalog: ACME_CMS_TEST_CATALOG,
    ...(opts.precomputedScaResults ? { precomputedScaResults: opts.precomputedScaResults } : {}),
    now: () => FIXTURE_NOW_MS,
  })

  const cleanup = async (): Promise<void> => {
    abortController.abort()
    org.closeAll()
    await new Promise<void>(r => server.close(() => r()))
    store.close()
    rmSync(workDir, { recursive: true, force: true })
  }

  return { store, run, docsOrigin, uploadOrigin, apiOrigin, origins, transport, corroboratedVerifier, exchangeMeta, recordedExchanges, cleanup }
}

describe('CC-WIRE: End-to-end modern-SaaS corroborated oracles against AcmeCloud twins', () => {
  it('confirms all 3 vulnerable AcmeCloud twins via real RequestBroker custody and rejects all negative controls (M1/M2/M3/M4/C1/H1)', async () => {
    const h = await setupAcmeHarness()
    try {
      // 1. SCA x Config x Live CVE: TP (/cms/api/graphql vs /cms/api/disabled-feature) vs Control (/cms-patched/api/graphql)
      const cmsLive = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms/api/graphql', headers: {}, body: '{"query":"{ __typename }"}' })
      const cmsNeg = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms/api/disabled-feature', headers: {}, body: '{}' })
      assert.equal(cmsLive.status, 200)
      assert.equal(cmsNeg.status, 404)
      // Verify real RequestBroker captured socket egressIp and credentialFingerprint (H1/C1)
      const liveMeta = h.exchangeMeta.get(cmsLive.exchangeId!)
      assert.equal(liveMeta?.egressIp, '127.0.0.1')
      assert.match(liveMeta?.credentialFingerprint ?? '', /^[0-9a-f]{64}$/)

      const scaTp = await h.corroboratedVerifier({
        kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-90001', packageName: 'payload',
        expectedRoutePattern: '/cms/api/graphql', liveExchangeId: cmsLive.exchangeId!, negativeControlExchangeId: cmsNeg.exchangeId!,
      })
      assert.equal(scaTp.verified, true, `SCA TP should confirm, got: ${scaTp.reason}`)
      assert.ok(scaTp.findingId)

      // Idempotent dedup: repeated verify_corroborated returns same findingId without duplicating Store rows
      const scaTpRepeat = await h.corroboratedVerifier({
        kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-90001', packageName: 'payload',
        expectedRoutePattern: '/cms/api/graphql', liveExchangeId: cmsLive.exchangeId!, negativeControlExchangeId: cmsNeg.exchangeId!,
      })
      assert.equal(scaTpRepeat.verified, true)
      assert.equal(scaTpRepeat.findingId, scaTp.findingId)

      const cmsPatched = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms-patched/api/graphql', headers: {}, body: '{}' })
      const cmsPatchedNeg = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms-patched/api/disabled-feature', headers: {}, body: '{}' })
      const scaControl = await h.corroboratedVerifier({
        kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-90001', packageName: 'payload',
        expectedRoutePattern: '/cms/api/graphql', liveExchangeId: cmsPatched.exchangeId!, negativeControlExchangeId: cmsPatchedNeg.exchangeId!,
      })
      assert.equal(scaControl.verified, false)
      assert.equal(scaControl.rejectedBy, 'sca_live_path_mismatch')

      // 2. Signed-URL Upload Policy: TP (/generate-upload-url) vs Bounded Control vs M3 Wrong-Route Handler
      const upTpEx = await h.transport({ principalId: 'anon', origin: h.uploadOrigin, method: 'POST', path: '/generate-upload-url', headers: {}, body: '{}' })
      const upTp = await h.corroboratedVerifier({
        kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts',
        handlerSymbol: '/generate-upload-url', liveExchangeId: upTpEx.exchangeId!,
      })
      assert.equal(upTp.verified, true, `Signed-URL TP should confirm, got: ${upTp.reason}`)
      assert.ok(upTp.findingId)

      const upCtrlEx = await h.transport({ principalId: 'anon', origin: h.uploadOrigin, method: 'POST', path: '/generate-bounded-upload-url', headers: {}, body: '{}' })
      const upCtrl = await h.corroboratedVerifier({
        kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts',
        handlerSymbol: '/generate-bounded-upload-url', liveExchangeId: upCtrlEx.exchangeId!,
      })
      assert.equal(upCtrl.verified, false)
      assert.equal(upCtrl.rejectedBy, 'signed_url_size_bound_present_in_source')

      // M3: Citing /generate-upload-url handler against a DIFFERENT live route (/generate-bounded-upload-url) fails closed
      const upWrongRoute = await h.corroboratedVerifier({
        kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts',
        handlerSymbol: '/generate-upload-url', liveExchangeId: upCtrlEx.exchangeId!,
      })
      assert.equal(upWrongRoute.verified, false)
      assert.equal(upWrongRoute.rejectedBy, 'host_handler_not_found')

      // 3. XFF Rate-Limit Bypass: TP (/v1/health-limit) vs Control (/v1/strict-limit) vs C1 Persona Swap
      const b1 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const b2 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const b3 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const sp1 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: { 'x-forwarded-for': '198.51.100.77' } })
      const sp2 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: { 'x-forwarded-for': '198.51.100.77' } })
      const ctrl = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const xffTp = await h.corroboratedVerifier({
        kind: 'xff_ratelimit_bypass',
        baselineExchangeIds: [b1.exchangeId!, b2.exchangeId!, b3.exchangeId!],
        spoofedExchangeId: sp1.exchangeId!, spoofedFollowUpExchangeId: sp2.exchangeId!, postSpoofControlExchangeId: ctrl.exchangeId!,
      })
      assert.equal(xffTp.verified, true, `XFF TP should confirm, got: ${xffTp.reason}`)
      assert.ok(xffTp.findingId)

      const sb1 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: {} })
      const sb2 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: {} })
      const sb3 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: {} })
      const ssp1 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: { 'x-forwarded-for': '198.51.100.88' } })
      const ssp2 = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: { 'x-forwarded-for': '198.51.100.88' } })
      const sctrl = await h.transport({ principalId: 'anon', origin: h.apiOrigin, method: 'GET', path: '/v1/strict-limit', headers: {} })
      const xffCtrl = await h.corroboratedVerifier({
        kind: 'xff_ratelimit_bypass',
        baselineExchangeIds: [sb1.exchangeId!, sb2.exchangeId!, sb3.exchangeId!],
        spoofedExchangeId: ssp1.exchangeId!, spoofedFollowUpExchangeId: ssp2.exchangeId!, postSpoofControlExchangeId: sctrl.exchangeId!,
      })
      assert.equal(xffCtrl.verified, false)
      assert.equal(xffCtrl.rejectedBy, 'xff_quota_not_reset_to_fresh_bucket')

      // C1: Persona swap (alice baseline+control vs bob spoofed+followUp) must reject even though broker redacts Cookie headers!
      const ab1 = await h.transport({ principalId: 'alice', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const ab2 = await h.transport({ principalId: 'alice', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const ab3 = await h.transport({ principalId: 'alice', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const bs1 = await h.transport({ principalId: 'bob', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: { 'x-forwarded-for': '198.51.100.99' } })
      const bs2 = await h.transport({ principalId: 'bob', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: { 'x-forwarded-for': '198.51.100.99' } })
      const ac1 = await h.transport({ principalId: 'alice', origin: h.apiOrigin, method: 'GET', path: '/v1/health-limit', headers: {} })
      const xffPersonaSwap = await h.corroboratedVerifier({
        kind: 'xff_ratelimit_bypass',
        baselineExchangeIds: [ab1.exchangeId!, ab2.exchangeId!, ab3.exchangeId!],
        spoofedExchangeId: bs1.exchangeId!, spoofedFollowUpExchangeId: bs2.exchangeId!, postSpoofControlExchangeId: ac1.exchangeId!,
      })
      assert.equal(xffPersonaSwap.verified, false)
      assert.equal(xffPersonaSwap.rejectedBy, 'xff_actor_mismatch')

      // M2: TerminalOracleRegistry rejects tampered contentDigest against HostFactLog
      const factLog = new HostFactLog()
      factLog.recordExchange({
        seq: 1, exchangeId: 'tamper-ex-1', method: 'POST', origin: h.docsOrigin, pathAndQuery: '/cms/api/graphql',
        status: 404, requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"error":"not found"}',
      })
      const forgedDigest = computeHostExchangeContentDigest({
        exchangeId: 'tamper-ex-1', origin: h.docsOrigin, method: 'POST', pathAndQuery: '/cms/api/graphql',
        status: 200, requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"data":{}}',
      })
      const tamperRes = createKernel({ env: { epochMs: FIXTURE_NOW_MS } }).evaluateTerminalOracle(factLog, {
        kind: 'modern_saas',
        oracle: 'sca_corroborated_cve',
        input: {
          lockfile: { advisoryId: 'CVE-2026-90001', packageName: 'payload', installedVersion: '3.8.0', fixedVersion: '3.9.0', vulnerableRange: { introduced: '3.0.0', fixed: '3.9.0' }, lockfilePath: 'acme-cms/package-lock.json', isDevOnly: false },
          config: { configStatus: 'confirmed_config_match', configFile: 'acme-cms/src/collections/Users.ts', matchedSymbolOrDirective: 'auth', expectedRoutePattern: '/cms/api/graphql', basePath: '/cms', expectedMethod: 'POST' },
          exchange: { hostWitness: createHostVerifiedExchangeWitness('tamper-ex-1', 'broker_transcript', forgedDigest), origin: h.docsOrigin, method: 'POST', livePath: '/cms/api/graphql', status: 200, contentType: 'application/json', responseBody: '{"data":{}}', bodyHash: 'a'.repeat(64) },
          negativeControl: { hostWitness: createHostVerifiedExchangeWitness('tamper-ex-1', 'broker_transcript', forgedDigest), origin: h.docsOrigin, method: 'POST', livePath: '/cms/api/disabled', status: 404, contentType: 'application/json', responseBody: '{}', bodyHash: 'b'.repeat(64) },
          inScopeOrigins: h.origins,
        },
      })
      assert.equal(tamperRes.confirmed, false)
      assert.equal(tamperRes.modernSaasVerdict?.rejectedBy, 'host_fact_log_digest_mismatch')

      // Verify exactly 3 confirmed findings were persisted durably in Store with runtime_confirmed tier & replaySpecId
      const stored = h.store.queryFindings(h.run.id)
      assert.equal(stored.length, 3)
      for (const f of stored) {
        assert.equal(f.status, 'confirmed')
        assert.equal(f.verificationTier, 'runtime_confirmed')
        assert.ok(f.replaySpecId)
        assert.ok((f.exchangeIds?.length ?? 0) >= 1)
      }
    } finally {
      await h.cleanup()
    }
  })

  it('M1: rejects fixedVersion-only backport branch mismatch through createV9CorroboratedVerifier (no fabricated introduced:"0")', async () => {
    const backportSca: ScaCorrelationResult = {
      appRelPath: 'acme-org/acme-cms',
      basePath: '/cms',
      surfaces: [{ kind: 'graphql', evidence: [{ file: 'acme-org/acme-cms/src/collections/Users.ts', line: 6, detail: 'auth enabled' }] }],
      counts: { confirmed: 1, plausible: 0, dependencyOnly: 0 },
      filesInspected: 2,
      truncated: false,
      scan: {
        appRelPath: 'acme-org/acme-cms',
        repoRoot: '/tmp',
        lockfiles: ['acme-org/acme-cms/package-lock.json'],
        appManifests: ['acme-org/acme-cms/package.json'],
        dependencies: [],
        vulnerabilities: [{
          ecosystem: 'npm', packageName: 'payload', installedVersion: '2.9.9', fixedVersion: '3.9.0',
          advisoryId: 'CVE-2026-90002', cveIds: ['CVE-2026-90002'], severity: 'high', vulnClass: 'password_recovery',
          title: 'Backport branch mismatch fixture', lockfile: 'acme-org/acme-cms/package-lock.json',
          dev: false, direct: true, source: 'trivy',
        }],
        trivy: { status: 'disabled', runs: [] },
        warnings: [],
      },
      leads: [{
        id: 'lead-backport-1', advisoryId: 'CVE-2026-90002', cveIds: ['CVE-2026-90002'], ecosystem: 'npm', packageName: 'payload',
        installedVersion: '2.9.9', fixedVersion: '3.9.0', severity: 'high', vulnClass: 'password_recovery',
        advisoryTitle: 'Backport branch mismatch fixture', source: 'trivy', matchStrength: 'confirmed_config_match',
        requiredSurfaces: ['graphql'], missingSurfaces: [],
        configEvidence: [
          { file: 'acme-org/acme-cms/package-lock.json', line: 1, detail: 'pins payload@2.9.9' },
          { file: 'acme-org/acme-cms/src/collections/Users.ts', line: 6, detail: 'auth enabled' },
        ],
        candidateRoutes: [{ method: 'POST', path: '/cms/api/graphql', purpose: 'graphql enabled' }],
        requiredAuthState: 'anon',
        verificationHint: 'verify',
        priority: 100,
      }],
    }
    const h = await setupAcmeHarness({ precomputedScaResults: [backportSca] })
    try {
      const live = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms/api/graphql', headers: {}, body: '{"query":"{ __typename }"}' })
      const neg = await h.transport({ principalId: 'anon', origin: h.docsOrigin, method: 'POST', path: '/cms/api/disabled-feature', headers: {}, body: '{}' })
      const res = await h.corroboratedVerifier({
        kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-90002', packageName: 'payload',
        expectedRoutePattern: '/cms/api/graphql', liveExchangeId: live.exchangeId!, negativeControlExchangeId: neg.exchangeId!,
      })
      assert.equal(res.verified, false)
      assert.equal(res.rejectedBy, 'sca_fixed_version_branch_mismatch')
    } finally {
      await h.cleanup()
    }
  })

  it('drives verify_corroborated via Option 7 coordinator tool loop (ex_N -> host exchangeId resolution) and renders targeted prompt hints', async () => {
    const h = await setupAcmeHarness()
    try {
      let step = 0
      const result = await runOption7V9Engine({
        leadMarketEnabled: false,
        runId: h.run.id,
        routes: [{ routeKey: `${h.uploadOrigin} POST /generate-upload-url`, origin: h.uploadOrigin, method: 'POST', pathTemplate: '/generate-upload-url', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
        principals: [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }],
        allowedOrigins: h.origins,
        transport: h.transport,
        verifier: async () => ({ verified: false, reason: 'unused' }),
        corroboratedVerifier: h.corroboratedVerifier,
        maxTurnsPerBranch: 4,
        turnDriver: async ({ messages }): Promise<readonly InvestigatorAction[]> => {
          step += 1
          if (step === 1) {
            return [{ tool: 'http_send', principalId: 'anon', origin: h.uploadOrigin, method: 'POST', path: '/generate-upload-url', body: '{}' }]
          }
          if (step === 2) {
            const lastTool = [...messages].reverse().find(m => m.role === 'tool')
            const parsed = JSON.parse(lastTool!.content) as { exchangeId: string }
            return [{ tool: 'verify_corroborated', kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts', handlerSymbol: '/generate-upload-url', liveExchangeId: parsed.exchangeId }]
          }
          return [{ tool: 'complete', summary: 'verified' }]
        },
      })
      assert.equal(result.confirmedFindings.length, 1)
      assert.equal(result.confirmedFindings[0]!.draftId, 'corr_signed_url_upload_policy')

      // Prompt view renders corroborate hint ONLY when matching white-box leads exist
      const scaHyp: CodeGuidedHypothesis = {
        id: 'hyp-sca-1', category: 'vulnerable_component', summary: 'CMS SCA match', evidenceSource: 'sca_config',
        file: 'acme-cms/src/collections/Users.ts', pathTemplate: '/cms/api/graphql', method: 'POST', origin: h.docsOrigin,
      }
      const withLead = renderAssetOwnerSystemPrompt({
        asset: result.assets[0]!, principals: [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }],
        allowedOrigins: h.origins, hasSourceTools: true, codeAuditHypotheses: [scaHyp],
      })
      assert.ok(withLead.includes('verify_corroborated'))

      const genericHyp: CodeGuidedHypothesis = {
        id: 'hyp-idor-1', category: 'broken_access_control', summary: 'Generic IDOR check', evidenceSource: 'llm_audit',
        file: 'portal-web/src/routes/notes.ts', pathTemplate: '/api/notes/:id', method: 'GET', origin: h.uploadOrigin,
      }
      const withoutLead = renderAssetOwnerSystemPrompt({
        asset: result.assets[0]!, principals: [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }],
        allowedOrigins: h.origins, hasSourceTools: true, codeAuditHypotheses: [genericHyp],
      })
      assert.equal(withoutLead.includes('verify_corroborated'), false)
    } finally {
      await h.cleanup()
    }
  })
})
