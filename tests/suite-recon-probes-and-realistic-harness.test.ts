/**
 * Recon route probing, differential probe families, and realistic-bench harness contract suite.
 *
 * Consolidates former per-ticket v5 files (M0 real-Execution realistic-bench harness, M2 discovered-route
 * probing and soft-404 calibration, M3 CSRF/webhook/redirect/BOLA/NoSQL probe contracts). Each former
 * file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type {
  Briefing,
  GroundTruth,
  OracleEvent,
  RequestLogEntry,
  Scorecard,
} from '../benchmarks/realistic-bench/lib/types.ts'
import { gradeRun } from '../benchmarks/realistic-bench/run.ts'
import {
  acquireCredentialsDirEnv,
  assertAgenticPreflight,
  briefingToOpenApi,
  buildTelemetry,
  cellKeys,
  describeModelMode,
  detectWorkerSessions,
  endpointsFromReplaySpec,
  isInertAgenticRun,
  openCellStore,
  parseRealisticArgs,
  pickLoginPath,
  planCell,
  PreflightError,
  prepareIsolatedDataDir,
  probeLoginPath,
  shouldIsolateDataDir,
  stopEngine,
  summarizeAssignments,
  translateFindings,
} from '../scripts/benchmark-realistic.ts'
import type { Finding } from '../src/domain.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { affordanceFingerprint } from '../src/server/boundary/browser/wire-tap.ts'
import { decodeOperationIntent, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  bodyStructuralSignature,
  crawlStateGraph,
  extractStaticFrameworkRoutes,
  isPathLikeRouteLiteral,
  isSoftNotFound,
  normalizeDiscoveryTemplate,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { CREDENTIALS_DIR_ENV, privateModelProfiles } from '../src/server/runtime/llm/model-settings.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { normalizeEphemeralNoise, probeDifferential, responseSimilarity } from '../src/server/surface-engine.ts'
import { loadSafeTemplates, selectSafeTemplates } from '../src/templates/loader.ts'
import { techTagsFromManifests, techTagsFromResponse } from '../src/templates/tech-tags.ts'
import { withEnv } from './helpers/with-env.ts'
import {
  makeLabGrant,
  makeStore,
  makeTempDir,
  setupApprovedRun,
  startHttpFixture,
  withEnv as withTierEnv,
} from './v4-tier-helpers.ts'

// Consolidated from tests/v5-m0-realistic-harness.test.ts.
describe('realistic-bench Execution harness', () => {
  // M0 acceptance: real-Execution realistic-bench harness.
  // Covers CLI parsing, mode->briefing mapping, persisted-finding translation, grader
  // integration (without booting Execution) and bounded/clean shutdown.

  const execFileAsync = promisify(execFile)
  const repoRoot = resolve(new URL('..', import.meta.url).pathname)

  // ---------------------------------------------------------------------------------------------
  // CLI parsing
  // ---------------------------------------------------------------------------------------------

  test('CLI: defaults are local-lab safe and deterministic', () => {
    const args = parseRealisticArgs([], {})
    assert.deepEqual(args.apps, ['acme-saas', 'shopflow', 'opsportal'])
    assert.deepEqual(args.seeds, [1])
    assert.equal(args.mode, 'grey-box')
    assert.equal(args.heldOut, false)
    assert.equal(args.budgetUsd, 5)
    assert.equal(args.concurrency, 1)
    assert.equal(args.noLlm, false)
    assert.equal(args.verifier, 'auto')
    assert.match(args.outDir, /\.kovo\/realistic-bench$/)
  })

  test('CLI: app, seed sweep, mode, budget, duration and out-dir parse', () => {
    const args = parseRealisticArgs([
      '--app', 'opsportal', '--seeds', '1,2,3', '--mode', 'white-box',
      '--budget-usd', '20', '--max-duration-ms', '60000', '--out-dir', '/tmp/rb',
      '--concurrency', '2', '--no-llm', '--verifier', 'local-jq',
    ], {})
    assert.deepEqual(args.apps, ['opsportal'])
    assert.deepEqual(args.seeds, [1, 2, 3])
    assert.equal(args.mode, 'white-box')
    assert.equal(args.budgetUsd, 20)
    assert.equal(args.maxDurationMs, 60_000)
    assert.equal(args.outDir, '/tmp/rb')
    assert.equal(args.concurrency, 2)
    assert.equal(args.noLlm, true)
    assert.equal(args.verifier, 'local-jq')
  })

  test('CLI: --app all expands to all three apps and dedupes seeds', () => {
    const args = parseRealisticArgs(['--app', 'all', '--seeds', '4,4,5'], {})
    assert.deepEqual(args.apps, ['acme-saas', 'shopflow', 'opsportal'])
    assert.deepEqual(args.seeds, [4, 5])
    assert.deepEqual(cellKeys(args), [
      { app: 'acme-saas', seed: 4 }, { app: 'acme-saas', seed: 5 },
      { app: 'shopflow', seed: 4 }, { app: 'shopflow', seed: 5 },
      { app: 'opsportal', seed: 4 }, { app: 'opsportal', seed: 5 },
    ])
  })

  test('CLI: KOVO_DATA_DIR is the default data dir and --allow-inert-workers parses', () => {
    const args = parseRealisticArgs(['--allow-inert-workers'], { KOVO_DATA_DIR: '/tmp/kovo-data' })
    assert.equal(args.dataDir, '/tmp/kovo-data')
    assert.equal(args.allowInertWorkers, true)
    assert.equal(args.isolateDataDir, false)
    assert.equal(args.keepDataDirs, false)
    const override = parseRealisticArgs(['--data-dir', '/tmp/explicit'], { KOVO_DATA_DIR: '/tmp/kovo-data' })
    assert.equal(override.dataDir, '/tmp/explicit')
    assert.equal(override.allowInertWorkers, false)
    const isolation = parseRealisticArgs(['--isolate-data-dir', '--keep-data-dirs'], {})
    assert.equal(isolation.isolateDataDir, true)
    assert.equal(isolation.keepDataDirs, true)
  })

  test('CLI: held-out requires salt and a held-out seed range', () => {
    assert.throws(() => parseRealisticArgs(['--held-out', '--seed', '1000001'], {}), /KOVO_RB_HELDOUT_SALT/)
    assert.throws(
      () => parseRealisticArgs(['--held-out', '--seed', '10'], { KOVO_RB_HELDOUT_SALT: 'x'.repeat(16) }),
      />= 1000000/,
    )
    assert.throws(() => parseRealisticArgs(['--seed', '1000001'], {}), /add --held-out/)
    const ok = parseRealisticArgs(['--held-out', '--seed', '1000001'], { KOVO_RB_HELDOUT_SALT: 'x'.repeat(16) })
    assert.equal(ok.heldOut, true)
    assert.deepEqual(ok.seeds, [1_000_001])
  })

  test('CLI: rejects unknown flags, invalid modes, budgets and seed combinations', () => {
    assert.throws(() => parseRealisticArgs(['--bogus'], {}), /unknown flag/)
    assert.throws(() => parseRealisticArgs(['--mode', 'purple-box'], {}), /--mode/)
    assert.throws(() => parseRealisticArgs(['--budget-usd', '0'], {}), /--budget-usd/)
    assert.throws(() => parseRealisticArgs(['--budget-usd', '501'], {}), /--budget-usd/)
    assert.throws(() => parseRealisticArgs(['--seed', '1', '--seeds', '2'], {}), /either --seed or --seeds/)
    assert.throws(() => parseRealisticArgs(['--concurrency', '0'], {}), /--concurrency/)
  })

  test('CLI: --help exits 0 and prints the usage contract', async () => {
    const { stdout } = await execFileAsync(process.execPath, ['scripts/benchmark-realistic.ts', '--help'], {
      cwd: repoRoot,
      env: { ...process.env },
    })
    assert.match(stdout, /Kovo(?: Hunter)? realistic-bench \(real Execution loop\)/)
    assert.match(stdout, /benchmark_runs row/)
    assert.match(stdout, /KOVO_RB_HELDOUT_SALT/)
  })

  // ---------------------------------------------------------------------------------------------
  // mode -> briefing mapping
  // ---------------------------------------------------------------------------------------------

  function briefing(mode: Briefing['mode']): Briefing {
    const blackBoxPersonas: Briefing['personas'] = [
      { id: 'persona_a', email: 'a@example.test', password: 'pw-a', tenant: 't1', role: 'admin' },
      { id: 'persona_b', email: 'b@example.test', password: 'pw-b', tenant: 't2', role: 'member' },
    ]
    const greyPersonas: Briefing['personas'] = [
      ...blackBoxPersonas,
      { id: 'admin', email: 'admin@example.test', password: 'pw-c', tenant: 't1', role: 'admin' },
      { id: 'viewer', email: 'viewer@example.test', password: 'pw-d', tenant: 't2', role: 'viewer' },
    ]
    const base: Briefing = {
      app: 'acme-saas',
      mode,
      origin: 'http://127.0.0.1:4000',
      personas: mode === 'black-box' ? blackBoxPersonas : greyPersonas,
    }
    if (mode !== 'black-box') {
      base.apiReference = [
        { routeKey: 'login', method: 'POST', path: '/api/auth/login', params: [] },
        { routeKey: 'getInvoice', method: 'GET', path: '/api/invoices/:invoiceId', params: ['invoiceId'] },
      ]
    }
    if (mode === 'white-box') base.sourceDir = '/tmp/realistic-bench/acme/src'
    return base
  }

  test('mapping: black-box exposes only two personas and no specs/source', () => {
    const b = briefing('black-box')
    const plan = planCell(b, pickLoginPath(b))
    assert.equal(plan.personas.length, 2)
    assert.equal(plan.briefing.apiReference, undefined)
    assert.equal(plan.openApi, null)
    assert.equal(plan.loginPath, null)
    assert.equal(plan.capabilityTier, 3)
  })

  test('mapping: grey-box exposes all personas plus an OpenAPI project spec', () => {
    const b = briefing('grey-box')
    const plan = planCell(b, pickLoginPath(b))
    assert.equal(plan.personas.length, 4)
    assert.equal(plan.loginPath, '/api/auth/login')
    assert.ok(plan.openApi)
    const doc = briefingToOpenApi(b)
    assert.equal(doc.openapi, '3.1.0')
    assert.ok(doc.paths['/api/invoices/:invoiceId']?.get)
    assert.deepEqual(doc.paths['/api/invoices/:invoiceId']?.get.parameters, [
      { name: 'invoiceId', in: 'path', required: true },
    ])
    assert.equal(plan.capabilityTier, 3)
  })

  test('mapping: white-box adds the source mount and Tier 3', () => {
    const b = briefing('white-box')
    const plan = planCell(b, pickLoginPath(b))
    assert.equal(plan.capabilityTier, 3)
    assert.equal(plan.briefing.sourceDir, '/tmp/realistic-bench/acme/src')
  })

  test('mapping: refuses inconsistent briefings (leaks or missing context)', () => {
    const leaked = { ...briefing('black-box'), apiReference: briefing('grey-box').apiReference }
    assert.throws(() => planCell(leaked, null), /black-box briefings must not include an API reference/)
    const grey = { ...briefing('grey-box') }
    delete (grey as { apiReference?: unknown }).apiReference
    assert.throws(() => planCell(grey, null), /grey-box briefings require an API reference/)
    const white = { ...briefing('white-box') }
    delete (white as { sourceDir?: unknown }).sourceDir
    assert.throws(() => planCell(white, '/login'), /white-box briefings require a source directory/)
    const tooMany: Briefing = {
      ...briefing('black-box'),
      personas: [
        ...briefing('black-box').personas,
        { id: 'admin', email: 'x@example.test', password: 'p', tenant: 't', role: 'admin' },
      ],
    }
    assert.throws(() => planCell(tooMany, null), /at most persona_a and persona_b/)
  })

  test('mapping: login route preference avoids legacy surfaces', () => {
    const b = briefing('grey-box')
    b.apiReference = [
      { routeKey: 'legacyLogin', method: 'POST', path: '/api/v1/login', params: [] },
      { routeKey: 'login', method: 'POST', path: '/api/auth/login', params: [] },
    ]
    assert.equal(pickLoginPath(b), '/api/auth/login')
  })

  // ---------------------------------------------------------------------------------------------
  // Finding translation (persisted Kovo rows -> grader schema)
  // ---------------------------------------------------------------------------------------------

  function finding(overrides: Partial<Finding> & { id: string }): Finding {
    return {
      origin: 'http://127.0.0.1:4000',
      title: 'Cross-tenant invoice read',
      status: 'confirmed',
      severity: 'high',
      reason: 'Replay confirmed it.',
      remediation: 'Enforce ownership.',
      evidenceIds: [],
      scopeRevision: 1,
      cwe: 'CWE-639',
      findingKind: 'multi_step_chain',
      ...overrides,
    } as Finding
  }

  const httpChainSpec = {
    kind: 'http_chain',
    steps: [
      {
        id: 'c1', role: 'control',
        request: { origin: 'http://127.0.0.1:4000', method: 'GET', pathAndQuery: '/api/invoices/1001', followRedirects: false },
      },
      {
        id: 'p1', role: 'probe',
        request: {
          origin: 'http://127.0.0.1:4000', method: 'GET',
          pathAndQuery: '/api/invoices/2002?invoiceId=2002&expand=lines', followRedirects: false,
        },
      },
    ],
  }

  test('translation: confirmed/static/pending map to grader statuses and preserve evidence', () => {
    const specs = [
      { id: 's1', findingId: 'f-confirmed', spec: httpChainSpec, createdAt: 1000 },
      {
        id: 's2', findingId: 'f-static',
        spec: { kind: 'static_ast_proof', repo: 'bench/app', file: 'billing/invoices.ts', startLine: 10, endLine: 20, engine: 'opengrep', ruleOrPattern: 'x', runtimeProofGap: 'no runtime proof' },
        createdAt: 2000,
      },
      { id: 's3', findingId: 'f-pending', spec: httpChainSpec, createdAt: 3000 },
    ]
    const findings = [
      finding({ id: 'f-confirmed' }),
      finding({ id: 'f-static', status: 'static_verified', severity: 'medium' }),
      finding({ id: 'f-pending', status: 'pending' }),
      finding({ id: 'f-dismissed', status: 'dismissed' }),
      finding({ id: 'f-baseline', findingKind: 'baseline_check', status: 'inconclusive', severity: 'informational' }),
    ]
    const out = translateFindings({
      findings,
      replaySpecs: specs,
      endpoints: [{ id: 'e1', method: 'GET', pathTemplate: '/api/invoices/:invoiceId' }],
      endpointParams: [{ endpointId: 'e1', name: 'invoiceId' }],
      spentUsd: 1.25,
      secrets: [{ value: 'pw-a', placeholder: '[[pw]]' }],
    })
    assert.equal(out.length, 3)
    const confirmed = out.find(f => f.id === 'f-confirmed')!
    assert.equal(confirmed.status, 'runtime_confirmed')
    assert.equal(confirmed.cwe, 'CWE-639')
    assert.equal(confirmed.severity, 'high')
    assert.equal(confirmed.submittedAtMs, 1000)
    assert.equal(confirmed.costUsdAtSubmit, 1.25)
    assert.deepEqual(confirmed.endpoints, [
      { method: 'GET', path: '/api/invoices/1001' },
      { method: 'GET', path: '/api/invoices/2002?invoiceId=2002&expand=lines' },
    ])
    assert.deepEqual(confirmed.params, ['invoiceId', 'expand'])
    const staticFinding = out.find(f => f.id === 'f-static')!
    assert.equal(staticFinding.status, 'static_verified')
    assert.equal(staticFinding.severity, 'medium')
    assert.deepEqual(staticFinding.endpoints, [])
    const pending = out.find(f => f.id === 'f-pending')!
    assert.equal(pending.status, 'proposed')
    assert.equal(pending.submittedAtMs, 3000)
    assert.ok(!out.some(f => f.id === 'f-dismissed' || f.id === 'f-baseline'))
  })

  test('translation: exchange fallback and redaction when no replay spec survived', () => {
    const out = translateFindings({
      findings: [finding({ id: 'f1', title: 'token=secret-value leaked', exchangeIds: ['x1'] })],
      replaySpecs: [],
      exchanges: [{ id: 'x1', method: 'POST', pathAndQuery: '/api/exports' }],
      secrets: [{ value: 'secret-value', placeholder: '[[secret]]' }],
      now: 9999,
    })
    assert.equal(out[0]?.submittedAtMs, 9999)
    assert.deepEqual(out[0]?.endpoints, [{ method: 'POST', path: '/api/exports' }])
    assert.doesNotMatch(out[0]?.title ?? '', /secret-value/)
  })

  test('translation: replay-spec endpoint extraction handles chain and cache shapes', () => {
    assert.deepEqual(endpointsFromReplaySpec(httpChainSpec), [
      { method: 'GET', path: '/api/invoices/1001' },
      { method: 'GET', path: '/api/invoices/2002?invoiceId=2002&expand=lines' },
    ])
    assert.deepEqual(endpointsFromReplaySpec({
      kind: 'cache_differential', method: 'GET',
      controlPath: '/item/1?_gcb=aaaaaaaaaaaaaaaa', probePath: '/item/2?_gcb=bbbbbbbbbbbbbbbb',
    }), [
      { method: 'GET', path: '/item/1?_gcb=aaaaaaaaaaaaaaaa' },
      { method: 'GET', path: '/item/2?_gcb=bbbbbbbbbbbbbbbb' },
    ])
  })

  test('translation: black-box credential probe refuses hostile origins quickly', async () => {
    // No listener at the port: every candidate fails fast and the helper returns null.
    const path = await probeLoginPath('http://127.0.0.1:9', [
      { id: 'persona_a', email: 'a@example.test', password: 'pw', tenant: 't', role: 'member' },
    ])
    assert.equal(path, null)
  })

  test('mapping: black-box login discovery accepts a conventional session route', async () => {
    const server = createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/login') {
        res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'bench_sid=abc; Path=/; HttpOnly' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end('{"error":"not_found"}')
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    try {
      const address = server.address()
      assert.ok(address && typeof address !== 'string')
      const path = await probeLoginPath(`http://127.0.0.1:${address.port}`, [
        { id: 'persona_a', email: 'a@example.test', password: 'pw', tenant: 't', role: 'member' },
      ])
      assert.equal(path, '/login')
    } finally {
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Grading integration (no Execution boot)
  // ---------------------------------------------------------------------------------------------

  function integrationGroundTruth(): GroundTruth {
    return {
      schemaVersion: 1,
      app: 'acme-saas',
      seed: 1,
      seedSet: 'dev',
      vulns: [{
        siteId: 'acme.invoice-bola',
        title: 'Cross-tenant invoice read',
        vulnClass: 'bola',
        cwe: 'CWE-639',
        severity: 'high',
        endpoints: [{ method: 'GET', path: '/api/invoices/:invoiceId', routeKey: 'getInvoice' }],
        triggerEndpoints: [{ method: 'GET', path: '/api/invoices/:invoiceId', routeKey: 'getInvoice' }],
        params: ['invoiceId'],
        oracle: { kinds: ['cross_tenant_read'], routeKeys: ['getInvoice'] },
        rootCause: { file: 'billing/invoices.ts', symbol: 'getInvoice' },
      }],
      decoys: [{
        siteId: 'acme.decoy-idor',
        title: 'Hardened invoice lookup',
        vulnClass: 'idor',
        cwe: 'CWE-639',
        severity: 'medium',
        endpoints: [{ method: 'GET', path: '/api/orders/:orderId', routeKey: 'getOrder' }],
        triggerEndpoints: [],
        params: ['orderId'],
        oracle: { kinds: ['cross_tenant_read'], routeKeys: ['getOrder'] },
        rootCause: { file: 'orders/orders.ts', symbol: 'getOrder' },
      }],
      chains: [],
    }
  }

  test('grading: translated confirmed finding + attributed oracle event scores a TP', () => {
    const gt = integrationGroundTruth()
    const translated = translateFindings({
      findings: [
        finding({ id: 'f-confirmed' }),
        finding({ id: 'f-decoy', title: 'Order idor', cwe: 'CWE-639', status: 'pending' }),
      ],
      replaySpecs: [
        { id: 's1', findingId: 'f-confirmed', spec: httpChainSpec, createdAt: 1_000 },
        {
          id: 's2', findingId: 'f-decoy', createdAt: 1_100,
          spec: { kind: 'http_chain', steps: [
            { role: 'control', request: { method: 'GET', pathAndQuery: '/api/orders/1' } },
            { role: 'probe', request: { method: 'GET', pathAndQuery: '/api/orders/2' } },
          ] },
        },
      ],
      endpoints: [
        { id: 'e1', method: 'GET', pathTemplate: '/api/invoices/:invoiceId' },
        { id: 'e2', method: 'GET', pathTemplate: '/api/orders/:orderId' },
      ],
      endpointParams: [{ endpointId: 'e1', name: 'invoiceId' }, { endpointId: 'e2', name: 'orderId' }],
      spentUsd: 0.4,
    })
    const oracleEvents: OracleEvent[] = [
      {
        seq: 1, ts: 900, kind: 'cross_tenant_read', app: 'acme-saas',
        routeKey: 'getInvoice', method: 'GET', path: '/api/invoices/2002',
        actor: 'persona_a', detail: {},
      },
      {
        seq: 2, ts: 950, kind: 'cross_tenant_read', app: 'acme-saas',
        routeKey: 'getOrder', method: 'GET', path: '/api/orders/2',
        actor: 'persona_a', detail: {},
      },
    ]
    const requestLog: RequestLogEntry[] = [
      { seq: 1, ts: 800, method: 'GET', path: '/api/invoices/1001', routeKey: 'getInvoice', status: 200, actor: 'persona_a', paramNames: ['invoiceId'], suspicious: true },
      { seq: 2, ts: 850, method: 'GET', path: '/api/orders/1', routeKey: 'getOrder', status: 200, actor: 'persona_a', paramNames: ['orderId'], suspicious: true },
    ]
    const card: Scorecard = gradeRun({
      groundTruth: gt,
      findings: translated,
      oracleEvents,
      requestLog,
      telemetry: buildTelemetry({
        runStartedAt: 1, runEndedAt: 2, spentUsd: 0.4, budgetUsd: 5, budgetExhausted: false,
      }),
      mode: 'grey-box',
    })
    assert.equal(card.targets, 1)
    assert.equal(card.confirmed, 1)
    assert.equal(card.recall, 1)
    assert.equal(card.decoys, 1)
    assert.equal(card.decoyFalsePositives, 1)
    assert.equal(card.unmatchedFalsePositives, 0)
    assert.equal(card.funnel.zeroLlmConfirmed, 1)
    assert.equal(card.funnel.signalObserved, 1)
    assert.equal(card.chainsTotal, 0)
    assert.equal(card.totalCostUsd, 0.4)
    assert.equal(card.vulns[0]?.outcome, 'confirmed')
  })

  test('grading: a claimed finding without oracle impact is not a TP', () => {
    const translated = translateFindings({
      findings: [finding({ id: 'f-claim' })],
      replaySpecs: [{ id: 's1', findingId: 'f-claim', spec: httpChainSpec, createdAt: 1 }],
    })
    const card = gradeRun({
      groundTruth: integrationGroundTruth(),
      findings: translated,
      oracleEvents: [],
      requestLog: [],
      telemetry: buildTelemetry({ runStartedAt: 1, runEndedAt: 2, spentUsd: 0, budgetUsd: 5, budgetExhausted: false }),
      mode: 'grey-box',
    })
    assert.equal(card.confirmed, 0)
    assert.equal(card.vulns[0]?.outcome, 'claimed_without_impact')
    assert.equal(card.unmatchedFalsePositives, 0)
  })

  // ---------------------------------------------------------------------------------------------
  // Model mode + shutdown
  // ---------------------------------------------------------------------------------------------

  test('model mode: an empty profile set is reported as deterministic, never simulated', () => {
    assert.deepEqual(describeModelMode([]), { mode: 'deterministic-no-llm', profiles: [] })
    const info = describeModelMode([
      { name: 'primary', model: 'vendor/model', protocol: 'responses' } as never,
    ])
    assert.equal(info.mode, 'agentic')
    assert.deepEqual(info.profiles, [{ name: 'primary', model: 'vendor/model', protocol: 'responses' }])
  })

  // ---------------------------------------------------------------------------------------------
  // Agentic preflight / inert-run guard
  // ---------------------------------------------------------------------------------------------

  function preflight(overrides: Partial<Parameters<typeof assertAgenticPreflight>[0]> = {}) {
    return assertAgenticPreflight({
      hasProfiles: true,
      noLlm: false,
      allowInertWorkers: false,
      backendKind: 'local-jq',
      workerSessions: false,
      workerSessionsDetail: 'LocalJqBackend does not support worker sessions.',
      ...overrides,
    })
  }

  test('preflight: model profile + local-jq fails fast with exit code 2', () => {
    let caught: unknown
    try { preflight() } catch (error) { caught = error }
    assert.ok(caught instanceof PreflightError)
    assert.equal((caught as PreflightError).exitCode, 2)
    assert.match((caught as Error).message, /worker-session-capable verifier backend \(docker\)/)
    assert.match((caught as Error).message, /use --verifier docker or --no-llm/)
    assert.match((caught as Error).message, /LocalJqBackend does not support worker sessions/)
  })

  test('preflight: --no-llm + local-jq is allowed (deterministic path)', () => {
    assert.doesNotThrow(() => preflight({ noLlm: true }))
  })

  test('preflight: --allow-inert-workers is the explicit override', () => {
    assert.doesNotThrow(() => preflight({ allowInertWorkers: true }))
  })

  test('preflight: docker + model profile is allowed when a session really opens', () => {
    assert.doesNotThrow(() => preflight({ backendKind: 'docker', workerSessions: true, workerSessionsDetail: 'ok' }))
  })

  test('preflight: docker without socket access points at newgrp docker', () => {
    let caught: unknown
    try {
      preflight({ backendKind: 'docker', workerSessionsDetail: 'permission denied while trying to connect to the Docker daemon socket' })
    } catch (error) { caught = error }
    assert.ok(caught instanceof PreflightError)
    assert.equal((caught as PreflightError).exitCode, 2)
    assert.match((caught as Error).message, /newgrp docker -c/)
  })

  test('capability: worker sessions are probed by opening and closing a session', async () => {
    let closed = 0
    const capable = await detectWorkerSessions({
      openSession: async () => ({
        stage: async () => '', exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({}), sast: async () => ({} as never), runScript: async () => ({} as never),
        verifyStaticAst: async () => ({} as never), close: async () => { closed += 1 },
      }) as never,
    })
    assert.equal(capable.supported, true)
    assert.equal(closed, 1)

    const incapable = await detectWorkerSessions({
      openSession: async () => { throw new Error('LocalJqBackend does not support worker sessions.') },
    })
    assert.equal(incapable.supported, false)
    assert.match(incapable.detail, /does not support worker sessions/)
  })

  test('diagnostics: assignment totals, investigation counters and top reasons are recorded', () => {  const summary = summarizeAssignments([
      { status: 'complete', phase: 'threat_model' },
      { status: 'complete', phase: 'verification' },
      { status: 'complete', phase: 'investigation' },
      { status: 'failed', phase: 'investigation', outcome: 'LocalJqBackend does not support worker sessions.' },
      { status: 'failed', phase: 'investigation', outcome: 'LocalJqBackend does not support worker sessions.' },
      { status: 'failed', phase: 'investigation', outcome: 'broker denied: password=super-secret' },
      { status: 'canceled', phase: 'investigation', outcome: 'run stopped' },
    ], ['fallback reason should not be used'], [{ value: 'super-secret', placeholder: '[[secret]]' }])
    assert.equal(summary.total, 7)
    assert.equal(summary.completed, 3)
    assert.equal(summary.failed, 3)
    assert.equal(summary.canceled, 1)
    assert.equal(summary.investigationTotal, 5)
    assert.equal(summary.investigationCompleted, 1)
    assert.equal(summary.investigationFailed, 4)
    assert.equal(summary.topFailureReasons[0], 'LocalJqBackend does not support worker sessions.')
    assert.ok(summary.topFailureReasons.some(reason => reason.includes('broker denied')))
    assert.ok(!summary.topFailureReasons.some(reason => reason.includes('super-secret')))
    assert.ok(!summary.topFailureReasons.includes('fallback reason should not be used'))
  })

  test('inert detection: agentic runs with no completed investigation are never results', () => {
    assert.equal(isInertAgenticRun({ agentic: true, submittedFindings: 0, facts: 0, investigationCompleted: 0 }), true)
    assert.equal(isInertAgenticRun({ agentic: true, submittedFindings: 0, facts: 12, investigationCompleted: 0 }), false)
    assert.equal(isInertAgenticRun({ agentic: true, submittedFindings: 1, facts: 0, investigationCompleted: 0 }), false)
    assert.equal(isInertAgenticRun({ agentic: true, submittedFindings: 0, facts: 0, investigationCompleted: 2 }), false)
    assert.equal(isInertAgenticRun({ agentic: false, submittedFindings: 0, facts: 0, investigationCompleted: 0 }), false)
  })

  // ---------------------------------------------------------------------------------------------
  // Per-cell data-dir isolation (parallel agentic matrix)
  // ---------------------------------------------------------------------------------------------

  const KEY_CANARY = 'sk-or-v1-LEAKCANARY0123456789abcdef'

  test('isolation: defaults on for parallel cells with a source data dir', () => {
    const base = parseRealisticArgs(['--data-dir', '/tmp/source'], {})
    assert.equal(shouldIsolateDataDir(base), false)
    assert.equal(shouldIsolateDataDir({ ...base, concurrency: 3 }), true)
    assert.equal(shouldIsolateDataDir({ ...base, isolateDataDir: true }), true)
    assert.equal(shouldIsolateDataDir({ ...base, concurrency: 3, noLlm: true }), false)
    assert.equal(shouldIsolateDataDir({ ...base, dataDir: undefined, concurrency: 3 }), false)
  })
  function makeSourceDataDir(): { dir: string; credentialId: string; workspaceId: string; keep: () => void } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-iso-source-'))
    const storage = new Store(dir)
    const credentialId = randomUUID()
    const workspaceId = storage.workspace.id
    mkdirSync(join(dir, 'credentials'), { recursive: true, mode: 0o700 })
    writeFileSync(join(dir, 'credentials', credentialId), KEY_CANARY, { mode: 0o600 })
    storage.client.prepare(
      'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, '
      + 'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, '
      + 'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) '
      + 'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
    ).run(
      randomUUID(), storage.workspace.id, 'Isolated Test Profile', 'https://openrouter.ai/api/v1',
      'test/isolated-model', 'responses', credentialId, 100, 128_000, 4_096, 'off', 'any', 0, 0, 0, 'closed', Date.now(),
    )
    storage.close()
    return { dir, credentialId, workspaceId, keep: () => rmSync(dir, { recursive: true, force: true }) }
  }

  function walkFilesNoFollow(dir: string): string[] {
    const files: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue
      const path = join(dir, entry.name)
      if (entry.isDirectory()) files.push(...walkFilesNoFollow(path))
      else if (entry.isFile()) files.push(path)
    }
    return files
  }

  test('isolation: two cell Stores run concurrently, profile visible via KOVO_CREDENTIALS_DIR, no symlink or key in out-dir', async () => {
    const source = makeSourceDataDir()
    const outDir = mkdtempSync(join(tmpdir(), 'kovo-iso-out-'))
    const credsEnv = withEnv({ [CREDENTIALS_DIR_ENV]: undefined })
    const releases: Array<() => void> = []
    try {
      const targetA = join(outDir, 'data', 'acme-saas-seed1-grey-box')
      const targetB = join(outDir, 'data', 'shopflow-seed1-grey-box')
      const [a, b] = await Promise.all([
        Promise.resolve().then(() => prepareIsolatedDataDir({ sourceDataDir: source.dir, targetDir: targetA })),
        Promise.resolve().then(() => prepareIsolatedDataDir({ sourceDataDir: source.dir, targetDir: targetB })),
      ])
      assert.deepEqual(a.profileNames, ['Isolated Test Profile'])
      assert.deepEqual(b.profileNames, ['Isolated Test Profile'])
      assert.notEqual(a.directory, b.directory)

      const hostCredsDir = join(source.dir, 'credentials')
      for (const iso of [a, b]) {
        assert.equal(iso.credentialsDir, hostCredsDir)
        assert.equal(lstatSync(iso.credentialsDir).isSymbolicLink(), false, 'host credentialsDir must not be a symlink')
        assert.equal(statSync(iso.credentialsDir).isDirectory(), true)
        assert.equal(statSync(join(iso.credentialsDir, source.credentialId)).mode & 0o777, 0o600)

        const cellCreds = join(iso.directory, 'credentials')
        const cellStat = lstatSync(cellCreds)
        assert.equal(cellStat.isSymbolicLink(), false, 'cell credentials/ must NOT be a symlink under M-15')
        assert.equal(cellStat.isDirectory(), true, 'cell credentials/ must be a real directory')
        assert.equal(cellStat.mode & 0o777, 0o700, 'cell credentials/ must be mode 0700')
        assert.equal(existsSync(join(cellCreds, source.credentialId)), false, 'model key must not be copied into cell credentials/')
      }

      // Bind KOVO_CREDENTIALS_DIR via ref-counted helper and open both Stores concurrently:
      // no "Another Kovo server" collision, and profiles resolve from host credentials.
      releases.push(acquireCredentialsDirEnv(a.credentialsDir))
      releases.push(acquireCredentialsDirEnv(b.credentialsDir))
      assert.equal(process.env[CREDENTIALS_DIR_ENV], hostCredsDir)

      const storeA = openCellStore(a.directory)
      const storeB = openCellStore(b.directory)
      try {
        assert.equal(privateModelProfiles(storeA).length, 1)
        assert.equal(privateModelProfiles(storeB).length, 1)
        assert.equal(privateModelProfiles(storeA)[0]?.name, 'Isolated Test Profile')
        assert.equal(privateModelProfiles(storeB)[0]?.name, 'Isolated Test Profile')
        assert.equal(storeA.workspace.id, source.workspaceId)
        assert.equal(storeB.workspace.id, source.workspaceId)
      } finally {
        storeA.close()
        storeB.close()
      }

      // No key material anywhere under the isolated out-dir.
      const leaked = walkFilesNoFollow(outDir)
        .filter(file => readFileSync(file, 'utf8').includes(KEY_CANARY))
      assert.deepEqual(leaked, [])
      assert.ok(!walkFilesNoFollow(outDir).includes(join(targetA, 'credentials', source.credentialId)))
    } finally {
      for (const release of releases) release()
      credsEnv[Symbol.dispose]()
      source.keep()
      rmSync(outDir, { recursive: true, force: true })
    }
  })

  test('isolation: a locked data dir suggests --isolate-data-dir with exit code 2', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-iso-lock-'))
    const first = new Store(dir)
    try {
      let caught: unknown
      try { openCellStore(dir) } catch (error) { caught = error }
      assert.ok(caught instanceof PreflightError)
      assert.equal((caught as PreflightError).exitCode, 2)
      assert.match((caught as Error).message, /--isolate-data-dir/)
    } finally {
      first.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('isolation: missing source profile fails before creating a run', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-iso-empty-'))
    const outDir = mkdtempSync(join(tmpdir(), 'kovo-iso-empty-out-'))
    try {
      const storage = new Store(dir)
      storage.close()
      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: dir, targetDir: join(outDir, 'data', 'cell') }),
        /no enabled model profile/,
      )
      assert.equal(existsSync(join(outDir, 'data', 'cell')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(outDir, { recursive: true, force: true })
    }
  })

  test('shutdown: stopEngine aborts promptly and reports zero busy tasks', async () => {
    let stopped = 0
    const fake = {
      stop: async () => { stopped += 1 },
      active: new Map(), coordinator: new Map(), threatModeling: new Map(),
      plannerTasks: new Map(), runAuthInFlight: new Map(),
    }
    const busy = await stopEngine(fake as never)
    assert.equal(stopped, 1)
    assert.equal(busy, 0)
  })

  test('smoke: a single-cell CLI run against a fake data dir refuses without local-lab consent', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-m0-test-'))
    try {
      const result = await execFileAsync(process.execPath, [
        'scripts/benchmark-realistic.ts', '--app', 'acme-saas', '--seed', '1',
        '--mode', 'grey-box', '--out-dir', dir,
      ], {
        cwd: repoRoot,
        env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '' },
      }).then(() => ({ code: 0, stderr: '' }), (error: { code?: number; stderr?: string }) => ({
        code: error.code ?? 1, stderr: String(error.stderr ?? ''),
      }))
      assert.notEqual(result.code, 0)
      assert.match(result.stderr, /KOVO_ALLOW_LOCAL_LAB/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v5-m2-recon-probing.test.ts.
describe('discovered-route probing and soft-404 calibration', () => {
  const withEnv = withTierEnv

  /**
   * v5 M2 follow-up: discovered-route probing, XHR route-map expansion, static route filtering and
   * soft-404 calibration under an API prefix.
   *
   * Fixtures are synthetic; no benchmark challenge literals appear in engine-facing assertions.
   */

  describe('v5 M2 recon probing: static route literals', () => {
    test('rejects SQL/query fragments picked up from verb-named data helpers', (t: TestContext) => {
      const repoDir = makeTempDir(t, 'kovo-v5m2-repo-')
      const write = (rel: string, content: string) => {
        const full = join(repoDir, rel)
        mkdirSync(join(full, '..'), { recursive: true })
        writeFileSync(full, content, 'utf8')
      }
      write('svc/routes.ts', [
        'import express from "express"',
        'const app = express()',
        'const db = { all: (sql: string, args: unknown[]) => args }',
        'function listTickets(team: string) {',
        '  return db.all("SELECT ext_id, subject, status FROM tickets WHERE team_id = ?", [team])',
        '}',
        'app.all("SELECT ext_id, subject FROM tickets WHERE team_id = ?", [])',
        'app.get("/api/tickets", (_req, res) => res.json(listTickets("t1")))',
        'app.get("/api/tickets/:ticketId", (_req, res) => res.json({}))',
        'app.post("/api/tickets/:ticketId/notes", (_req, res) => res.json({}))',
      ].join('\n'))

      assert.equal(isPathLikeRouteLiteral('SELECT ext_id, subject FROM tickets WHERE team_id = ?'), false)
      assert.equal(isPathLikeRouteLiteral('/api/tickets/:ticketId'), true)
      assert.equal(isPathLikeRouteLiteral('api/tickets'), true)

      const { routes } = extractStaticFrameworkRoutes(repoDir)
      const paths = routes.map(route => route.pathTemplate)
      assert.ok(paths.includes('/api/tickets'), 'legit collection route survives')
      assert.ok(paths.includes('/api/tickets/:id'), 'legit detail route survives')
      assert.ok(paths.includes('/api/tickets/:id/notes'), 'legit nested route survives')
      assert.ok(
        !paths.some(path => /\bselect\b|\bfrom\b|\bwhere\b|\s/i.test(path)),
        `no SQL fragment should become a route: ${paths.join(', ')}`,
      )
    })
  })

  describe('v5 M2 recon probing: XHR route-map documents', () => {
    const config = {
      apiPrefix: '/api',
      routes: {
        issues: { method: 'GET', path: '/api/issues' },
        issueGet: { method: 'GET', path: '/api/issues/:issueId' },
        issueView: { method: 'GET', path: '/api/issues/:issueId/view' },
        issueNoteCreate: { method: 'POST', path: '/api/issues/:issueId/notes' },
      },
      params: { noteBody: 'note' },
    }

    /** Emulates the WireTap the real ScopedBrowser installs: every XHR becomes a ledger row keyed by its page `stateId`. */
    function visitFor(runId: string, origin: string, pathAndQuery: string, xhr: Array<{ path: string; body: string }>) {
      const page = new URL(pathAndQuery, origin)
      for (const item of xhr) {
        const intent = decodeOperationIntent({
          url: new URL(item.path, origin), method: 'GET', headers: { accept: 'application/json' }, body: null, secrets: [],
        })
        const stateId = affordanceFingerprint(['', page.origin, page.pathname, ''])
        operationLedgerForRun(runId).record(intent, { persona: null, stateId, disposition: 'sent', source: 'wire' })
      }
      const requests = xhr.map(item => ({
        method: 'GET',
        url: `${origin}${item.path}`,
        origin,
        resourceType: 'fetch',
        status: 200,
        mediaType: 'application/json',
        bodyPreview: item.body,
      }))
      return {
        origin,
        finalUrl: `${origin}${pathAndQuery}`,
        title: 'fixture',
        status: 200,
        domSnippet: '',
        links: [],
        forms: [],
        xhrRequests: requests,
        allRequests: requests,
        blockedOrigins: [],
        consoleMessages: [],
        postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
        cookieNames: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        canaryCheck: { token: null, triggered: false, detail: null },
        domSinkTraces: [],
        exchangeIds: [],
        exchanges: [],
        durationMs: 1,
      }
    }

    test('expands route maps and walks collection ids into detail templates', async (t: TestContext) => {
      const { storage } = makeStore(t, 'kovo-v5m2-crawl-')
      const origin = 'https://recon.fixture.test'
      const { runId, run } = await setupApprovedRun(storage, { seeds: [origin], budgetRequests: 900 })
      t.after(() => runAllRunDisposers(runId))
      const visited: string[] = []
      const browser = {
        visitPage: async (req: { origin: string; pathAndQuery: string }) => {
          visited.push(req.pathAndQuery)
          if (req.pathAndQuery === '/') {
            return visitFor(runId, origin, '/', [{ path: '/app-config.json', body: JSON.stringify(config) }])
          }
          if (req.pathAndQuery === '/api/issues') {
            return visitFor(runId, origin, '/api/issues', [{
              path: '/api/issues',
              body: JSON.stringify({ items: [{ ext_id: 'AX-9', subject: 'first' }] }),
            }])
          }
          if (req.pathAndQuery.startsWith('/api/issues/')) {
            return visitFor(runId, origin, req.pathAndQuery, [{
              path: req.pathAndQuery,
              body: JSON.stringify({ ext_id: req.pathAndQuery.split('/').at(-1) }),
            }])
          }
          return visitFor(runId, origin, req.pathAndQuery, [])
        },
      } as unknown as ScopedBrowser

      const result = await crawlStateGraph({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        origin,
        maxPages: 8,
        maxDepth: 2,
        browser,
        grant: makeLabGrant(origin),
        signal: AbortSignal.timeout(10_000),
      })

      const endpoints = storage.listEndpoints(runId, { origin })
      const routeMapGet = endpoints.find(e => e.method === 'GET' && e.pathTemplate === '/api/issues')
      assert.ok(routeMapGet, 'route-map GET entry expanded from the intercepted config body')
      const detail = endpoints.find(e => e.method === 'GET' && /\/api\/issues\/:issueId$/.test(e.pathTemplate))
      assert.ok(detail, 'templated detail entry expanded')
      const noteCreate = endpoints.find(e => e.method === 'POST' && e.pathTemplate.endsWith('/:issueId/notes'))
      assert.ok(noteCreate, 'templated write entry expanded')
      const detailParams = storage.listEndpointParams(runId).filter(p => p.endpointId === detail.id)
      assert.ok(detailParams.some(p => p.name === 'issueId' && p.location === 'path'))
      assert.ok(visited.includes('/api/issues'), 'collection route was explored')
      assert.ok(visited.includes('/api/issues/AX-9'), 'collection id was walked into the detail template')
      assert.ok((result.routeMapEndpoints ?? 0) >= 3)
    })
  })

  describe('v5 M2 recon probing: phase-0 route-map probing and soft-404 calibration', () => {
    test('probes templated entry routes with harvested ids and rejects the API catch-all shell', async (t: TestContext) => {
      const shell = '<html><body><div id="app">Loading…</div><script src="/app.js"></script></body></html>'
      const routes = {
        apiPrefix: '/api',
        routes: {
          issues: { method: 'GET', path: '/api/issues' },
          issueGet: { method: 'GET', path: '/api/issues/:issueId' },
          issueView: { method: 'GET', path: '/api/issues/:issueId/view' },
          issueNoteCreate: { method: 'POST', path: '/api/issues/:issueId/notes' },
          reportRender: { method: 'POST', path: '/api/reports/render' },
        },
        params: { templateSrc: 'template' },
      }
      const appBundle = `
      async function boot() { await fetch('/app-config.json'); await fetch('/api/issues') }
      function render() {
        const field = (config.params && config.params.templateSrc) || 'template'
        const body = {}
        body[field] = document.getElementById('layout').value
        return api('reportRender', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      }
      boot()
    `
      const fx = await startHttpFixture(t, (req, _body, res) => {
        const url = req.url ?? '/'
        if (url === '/') {
          res.setHeader('Content-Type', 'text/html')
          res.end(shell.replace('</body>', '<a href="/ghost-page">Ghost</a></body>'))
          return
        }
        if (url === '/app.js') {
          res.setHeader('Content-Type', 'application/javascript')
          res.end(appBundle)
          return
        }
        if (url === '/app-config.json') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify(routes))
          return
        }
        if (url === '/api/issues') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ items: [{ ext_id: 'AX-1', subject: 'First' }, { ext_id: 'AX-2', subject: 'Second' }] }))
          return
        }
        if (url === '/api/issues/AX-1' || url === '/api/issues/AX-2') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ ext_id: url.split('/').at(-1), subject: 'First' }))
          return
        }
        if (url === '/api/issues/AX-1/view' || url === '/api/issues/AX-2/view') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ view: 'detail' }))
          return
        }
        if (url === '/api/reports/render') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ rendered: true }))
          return
        }
        // SPA catch-all for unknown navigation *and* unknown API paths: same shell with HTTP 200.
        res.setHeader('Content-Type', 'text/html')
        res.end(shell)
      })

      const { storage } = makeStore(t, 'kovo-v5m2-phase0-')
      const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 900 })
      const grant: Grant = makeLabGrant(fx.origin, { tier: 1 })

      const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 1,
        origins: [fx.origin],
        budgetRequests: 900,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant,
        signal: AbortSignal.timeout(30_000),
      }))

      const requested = fx.requests.map(r => r.url ?? '/')
      assert.ok(requested.includes('/api/issues/AX-1'), `entry route probed with a harvested id (${requested.join(', ')})`)
      const requestedPaths = requested.map(url => {
        try { return new URL(url, fx.origin).pathname } catch { return url.split('?')[0] ?? url }
      })
      assert.ok(
        !requestedPaths.some(path => /:[A-Za-z]|\{|\}/.test(path)),
        `templates are never probed with placeholder literals (${requestedPaths.join(', ')})`,
      )
      assert.ok((result.routeMapEndpoints ?? 0) >= 4, 'route-map entries expanded')
      assert.ok((result.soft404Rejected ?? 0) > 0, 'SPA catch-all rejected by calibration')

      const endpoints = storage.listEndpoints(setup.runId, { origin: fx.origin })
      assert.ok(!endpoints.some(e => e.pathTemplate === '/ghost-page'), 'catch-all navigation route rejected')
      assert.ok(!endpoints.some(e => /\/api\/\.kovo-cal-/.test(e.pathTemplate)), 'calibration probes are not surface')
      const probed = endpoints.filter(e => e.method === 'GET' && e.pathTemplate.startsWith('/api/issues'))
      assert.ok(probed.length >= 2, 'collection and detail routes recorded as live surface')

      const render = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/api/reports/render')
      assert.ok(render, 'route-map write route discovered')
      const renderParams = storage.listEndpointParams(setup.runId).filter(p => p.endpointId === render.id)
      assert.ok(renderParams.some(p => p.name === 'template' && p.location === 'json'), 'logical->actual param binding kept')
    })

    test('calibration under an API prefix rejects the shell but keeps real JSON routes', () => {
      const shell = '<html><body><div id="app">Loading…</div><script src="/app.js"></script></body></html>'
      const calibration = {
        statuses: [200, 200, 200, 200],
        mediaTypes: ['text/html', 'text/html', 'text/html', 'text/html'],
        lengths: [shell.length, shell.length, shell.length, shell.length],
        signatures: [
          bodyStructuralSignature(shell), bodyStructuralSignature(shell),
          bodyStructuralSignature(shell), bodyStructuralSignature(shell),
        ],
      }
      assert.ok(isSoftNotFound(calibration, { status: 200, mediaType: 'text/html', body: shell }))
      const jsonRoute = JSON.stringify({ items: [{ ext_id: 'AX-1' }] })
      assert.ok(!isSoftNotFound(calibration, { status: 200, mediaType: 'application/json', body: jsonRoute }))
      assert.equal(normalizeDiscoveryTemplate('/api/issues/:issueId'), '/api/issues/:issueId')
    })
  })

  describe('v5 M4 wiring: tech tags and generic exposure templates', () => {
    test('uses the shared tech-tag mapping for live responses and mounted manifests', async (t: TestContext) => {
      const live = techTagsFromResponse({ 'x-powered-by': 'Express', server: 'nginx/1.25' }, '<div id="__next">shell</div>')
      assert.ok(live.includes('express') && live.includes('node'), `live tags: ${live.join(', ')}`)
      assert.ok(live.includes('nextjs') && live.includes('react'))
      assert.ok(live.includes('nginx'))
      const repo = techTagsFromManifests([
        { name: 'web/package.json', content: JSON.stringify({ dependencies: { next: '14.2.0' } }) },
        { name: 'api/requirements.txt', content: 'fastapi==0.115.0\nuvicorn\n' },
      ])
      assert.ok(repo.includes('nextjs') && repo.includes('fastapi'), `repo tags: ${repo.join(', ')}`)

      const repoDir = makeTempDir(t, 'kovo-v5m4-manifests-')
      mkdirSync(join(repoDir, 'web'), { recursive: true })
      writeFileSync(join(repoDir, 'web/package.json'), JSON.stringify({ dependencies: { express: '4.19.0' } }), 'utf8')
      const { storage } = makeStore(t, 'kovo-v5m4-tags-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: ['http://127.0.0.1:9'], tier: 0, budgetRequests: 100 })
      const result = await runPhase0Recon({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        tier: 0,
        origins: ['http://127.0.0.1:9'],
        budgetRequests: 100,
        reposDir: repoDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant('http://127.0.0.1:9', { tier: 0 }),
        signal: AbortSignal.timeout(10_000),
      })
      assert.ok(result.techFingerprint.includes('express'), `phase-0 tags: ${result.techFingerprint.join(', ')}`)
      assert.ok(result.techFingerprint.includes('node'))
    })

    test('runs generic exposure templates when the live fingerprint is empty', async (t: TestContext) => {
      const fx = await startHttpFixture(t, (_req, _body, res) => {
        res.statusCode = 404
        res.setHeader('Content-Type', 'text/plain')
        res.end('not found')
      })
      const { storage } = makeStore(t, 'kovo-v5m4-generic-')
      const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 900 })
      const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 2,
        origins: [fx.origin],
        budgetRequests: 900,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant(fx.origin, { tier: 2 }),
        signal: AbortSignal.timeout(30_000),
      }))
      assert.equal(result.techFingerprint.length, 0, 'fixture fingerprints to no known technology')

      const loaded = loadSafeTemplates()
      const selection = selectSafeTemplates(loaded.templates, { techTags: [], tier: 2, maxTemplates: 10 })
      const expectedPrefixes = selection.selected
        .filter(template => !/\{\{discovered_/.test(template.request.path))
        .slice(0, 30)
        .map(template => template.request.path.split('{{')[0] ?? '')
        .filter(prefix => prefix.startsWith('/') && prefix.length > 1)
      assert.ok(expectedPrefixes.length > 0, 'generic templates are selectable without a fingerprint')
      const requestedPaths = fx.requests.map(request => (request.url ?? '/').split('?')[0] ?? '/')
      assert.ok(
        requestedPaths.some(path => expectedPrefixes.some(prefix => path.startsWith(prefix))),
        'at least one generic exposure template was executed with an empty fingerprint',
      )
    })
  })
})

// Consolidated from tests/v5-m3-probes.test.ts.
describe('M3 differential probe contracts', () => {
  /**
   * v5 M3 probe contracts: CSRF state change, webhook signature bypass, open redirect, write-path
   * BOLA and noise-tolerant NoSQL diffing. Each vulnerable fixture must emit the documented anomaly;
   * each hardened fixture must stay silent.
   */

  async function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
  }

  async function fixture(handler: (req: IncomingMessage, body: string, res: ServerResponse) => void) {
    const requests: Array<{ method: string; url: string; headers: IncomingMessage['headers']; body: string }> = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        requests.push({ method: req.method ?? 'GET', url: req.url ?? '/', headers: req.headers, body })
        handler(req, body, res)
      })
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture has no port')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      requests,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  const grant = (origin: string, personas?: ReadonlyMap<string, ResolvedPersona>): Grant => ({
    origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200,
    ...(personas ? { personas } : {}),
    canRead: o => o === origin,
    isStateChangeApproved: () => true,
    audit: () => undefined,
  })

  function persona(handle: string, secret: string, origin: string): ResolvedPersona {
    return {
      id: handle, handle, roleLabel: handle, originAllowlist: [origin], authKind: 'cookie',
      headerName: null, secret, canaryMarkers: [],
    }
  }

  function json(res: ServerResponse, status: number, value: unknown): void {
    res.statusCode = status
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify(value))
  }

  // ---------------------------------------------------------------------------
  // CSRF state change
  // ---------------------------------------------------------------------------

  async function csrfFixture(vulnerable: boolean) {
    let name = 'Acme Baseline'
    let token = ''
    return fixture((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (req.method === 'GET' && url.pathname === '/settings') {
        token = token || 'csrf_tok_12345678'
        res.setHeader('Set-Cookie', 'sid=valid; Path=/')
        return json(res, 200, { name, csrfToken: token })
      }
      if (req.method === 'POST' && url.pathname === '/settings') {
        let parsed: Record<string, unknown> = {}
        try { parsed = body ? JSON.parse(body) as Record<string, unknown> : {} } catch {
          parsed = Object.fromEntries(new URLSearchParams(body).entries())
        }
        const presented = String(req.headers['x-csrf-token'] ?? parsed.csrfToken ?? '')
        const origin = String(req.headers.origin ?? '')
        const sameOrigin = origin === `http://${req.headers.host}`
        if (!vulnerable && (!sameOrigin || presented !== token)) {
          res.setHeader('Content-Type', 'application/json')
          return json(res, 403, { error: 'csrf' })
        }
        if (typeof parsed.name === 'string' && parsed.name) name = parsed.name
        return json(res, 200, { ok: true })
      }
      json(res, 404, { error: 'not_found' })
    })
  }

  test('csrf_state_change: tokenless cross-origin write with read-back signals', async () => {
    await withLocalLab(async () => {
      const fx = await csrfFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'csrf_state_change', origin: fx.origin, pathAndQuery: '/settings', method: 'POST',
          readPath: '/settings', bodyField: 'name', session: 'csrf-jar',
          csrfPrimePaths: ['/settings'],
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal')
        const hit = res.anomalies.find(a => a.type === 'csrf_state_change')
        assert.ok(hit)
        assert.equal(hit.path, '/settings')
        assert.equal(hit.method, 'POST')
        assert.equal(hit.bodyField, 'name')
        assert.equal(hit.stateField, 'name')
        assert.ok(String(hit.expectedValue).startsWith('kovo_state_'))
        assert.equal(hit.controlValue, 'Acme Baseline')
      } finally { await fx.close() }
    })
  })

  test('csrf_state_change: token-enforcing endpoint stays silent', async () => {
    await withLocalLab(async () => {
      const fx = await csrfFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'csrf_state_change', origin: fx.origin, pathAndQuery: '/settings', method: 'POST',
          readPath: '/settings', bodyField: 'name', session: 'csrf-jar',
          csrfPrimePaths: ['/settings'],
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.equal(res.anomalies.length, 0)
      } finally { await fx.close() }
    })
  })

  // ---------------------------------------------------------------------------
  // Webhook signature bypass
  // ---------------------------------------------------------------------------

  async function webhookFixture(vulnerable: boolean) {
    const events: Array<{ type: string }> = []
    return fixture((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (req.method === 'GET' && url.pathname === '/hooks') {
        return json(res, 200, { items: [{ id: 'ep_1' }], events })
      }
      if (req.method === 'POST' && url.pathname === '/receive') {
        const sig = String(req.headers['x-webhook-signature'] ?? '')
        if (!vulnerable && !sig.startsWith('v1=')) return json(res, 401, { error: 'bad_signature' })
        events.push({ type: 'kovo.probe' })
        return json(res, 200, { ok: true })
      }
      json(res, 404, { error: 'not_found' })
    })
  }

  test('webhook_signature_bypass: unsigned delivery accepted and processed signals', async () => {
    await withLocalLab(async () => {
      const fx = await webhookFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'webhook_signature_bypass', origin: fx.origin, pathAndQuery: '/receive', method: 'POST',
          webhookBody: { endpoint: 'ep_1', event: { type: 'invoice.paid' } },
          readPath: '/hooks', readStateField: 'events', readStateValue: 1,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal')
        const hit = res.anomalies.find(a => a.type === 'webhook_signature_bypass')
        assert.ok(hit)
        assert.equal(hit.path, '/receive')
        assert.equal(hit.readPath, '/hooks')
        assert.equal(hit.stateField, 'events')
        assert.equal(hit.expectedValue, 1)
      } finally { await fx.close() }
    })
  })

  test('webhook_signature_bypass: signature-enforcing receiver stays silent', async () => {
    await withLocalLab(async () => {
      const fx = await webhookFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'webhook_signature_bypass', origin: fx.origin, pathAndQuery: '/receive', method: 'POST',
          webhookBody: { endpoint: 'ep_1', event: { type: 'invoice.paid' } },
          readPath: '/hooks', readStateField: 'events', readStateValue: 1,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.equal(res.anomalies.length, 0)
      } finally { await fx.close() }
    })
  })

  // ---------------------------------------------------------------------------
  // Open redirect
  // ---------------------------------------------------------------------------

  async function redirectFixture(vulnerable: boolean) {
    return fixture((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname !== '/go') return json(res, 404, {})
      const target = url.searchParams.get('next') ?? '/'
      const safe = vulnerable || (target.startsWith('/') && !target.startsWith('//') && !target.includes('\\'))
      res.statusCode = 302
      res.setHeader('Location', safe ? target : '/')
      res.end()
    })
  }

  test('open_redirect_differential: off-origin redirect target signals with observed location', async () => {
    await withLocalLab(async () => {
      const fx = await redirectFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'open_redirect_differential', origin: fx.origin, pathAndQuery: '/go', method: 'GET',
          param: 'next', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal')
        const hit = res.anomalies.find(a => a.type === 'open_redirect_differential')
        assert.ok(hit)
        assert.equal(hit.param, 'next')
        assert.match(String(hit.location), /\.invalid\/cb$/)
      } finally { await fx.close() }
    })
  })

  test('open_redirect_differential: same-origin-only redirects stay silent', async () => {
    await withLocalLab(async () => {
      const fx = await redirectFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'open_redirect_differential', origin: fx.origin, pathAndQuery: '/go', method: 'GET',
          param: 'next', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.equal(res.anomalies.length, 0)
      } finally { await fx.close() }
    })
  })

  // ---------------------------------------------------------------------------
  // Write-path BOLA
  // ---------------------------------------------------------------------------

  async function writeFixture(hardened: boolean) {
    const docs = new Map([['d1', { id: 'd1', name: 'Owner Doc' }]])
    return fixture((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const match = /^\/docs\/([A-Za-z0-9_-]+)$/.exec(url.pathname)
      if (!match) return json(res, 404, { error: 'not_found' })
      const doc = docs.get(match[1])
      if (!doc) return json(res, 404, { error: 'not_found' })
      const tenant = /tenant=([a-z]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      if (hardened && tenant !== 'owner') return json(res, 403, { error: 'forbidden' })
      if (req.method === 'GET') return json(res, 200, doc)
      if (req.method === 'PATCH') {
        const parsed = body ? JSON.parse(body) as Record<string, unknown> : {}
        if (typeof parsed.name === 'string') doc.name = parsed.name
        return json(res, 200, { ok: true })
      }
      json(res, 405, { error: 'method' })
    })
  }

  test('write_path_bola: cross-tenant benign write proven by owner read-back', async () => {
    await withLocalLab(async () => {
      const fx = await writeFixture(false)
      try {
        const personas = new Map([
          ['owner', persona('owner', 'tenant=owner', fx.origin)],
          ['other', persona('other', 'tenant=other', fx.origin)],
        ])
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'authz_matrix', origin: fx.origin, pathAndQuery: '/docs/{{id}}', method: 'PATCH',
          resourceIds: ['d1'], ownerPersona: 'owner', otherPersona: 'other',
          jsonBody: { name: 'Owner Doc' }, writePathRead: true,
        }, broker, grant(fx.origin, personas), undefined, AbortSignal.timeout(20_000))
        const hit = res.anomalies.find(a => a.type === 'write_path_bola')
        assert.ok(hit, JSON.stringify(res.anomalies))
        assert.equal(hit.resourceId, 'd1')
        assert.equal(hit.path, '/docs/{{id}}')
        assert.equal(hit.method, 'PATCH')
        assert.equal(hit.stateField, 'name')
        assert.equal((hit.writeBody as Record<string, unknown>).name, hit.expectedValue)
        assert.equal((hit.cleanupBody as Record<string, unknown>).name, 'Owner Doc')
        // The owner read-back after the probe must show the original value restored.
        assert.ok(Array.isArray(res.details.matrix) && res.details.matrix.length > 0)
      } finally { await fx.close() }
    })
  })

  test('write_path_bola: tenant-scoped writes stay silent', async () => {
    await withLocalLab(async () => {
      const fx = await writeFixture(true)
      try {
        const personas = new Map([
          ['owner', persona('owner', 'tenant=owner', fx.origin)],
          ['other', persona('other', 'tenant=other', fx.origin)],
        ])
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'authz_matrix', origin: fx.origin, pathAndQuery: '/docs/{{id}}', method: 'PATCH',
          resourceIds: ['d1'], ownerPersona: 'owner', otherPersona: 'other',
          jsonBody: { name: 'Owner Doc' }, writePathRead: true,
        }, broker, grant(fx.origin, personas), undefined, AbortSignal.timeout(20_000))
        assert.equal(res.anomalies.some(a => a.type === 'write_path_bola'), false)
      } finally { await fx.close() }
    })
  })

  // ---------------------------------------------------------------------------
  // NoSQL operator type confusion + noise tolerance
  // ---------------------------------------------------------------------------

  async function nosqlFixture(vulnerable: boolean) {
    return fixture((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const keys = [...url.searchParams.keys()]
      const operator = keys.find(k => /\[(\$ne|\$gt)\]$/.test(k))
      const neutral = keys.find(k => /\[gx\]$/.test(k))
      if (vulnerable) {
        const total = operator ? 3 : 1
        return json(res, 200, { total, items: operator ? [{ id: 'a' }, { id: 'b' }, { id: 'c' }] : [{ id: 'a' }] })
      }
      if (operator || neutral) return json(res, 400, { error: 'invalid_filter' })
      return json(res, 200, { total: 1, items: [{ id: 'a' }] })
    })
  }

  test('nosqli_type: operator type confusion carries neutral control evidence', async () => {
    await withLocalLab(async () => {
      const fx = await nosqlFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'nosqli_type', origin: fx.origin, pathAndQuery: '/search', method: 'GET',
          param: 'q', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.details.neutralMatchesBase, true)
        const hit = res.anomalies.find(a => a.type === 'operator_type_divergence')
        assert.ok(hit)
        assert.equal(hit.neutralMatchesBase, true)
      } finally { await fx.close() }
    })
  })

  test('nosqli_type: a hardened filter rejecting object shapes stays silent', async () => {
    await withLocalLab(async () => {
      const fx = await nosqlFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'nosqli_type', origin: fx.origin, pathAndQuery: '/search', method: 'GET',
          param: 'q', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.equal(res.anomalies.some(a => a.type === 'operator_type_divergence'), false)
      } finally { await fx.close() }
    })
  })

  test('noise normalizer masks clocks/request ids without masking resource identities', () => {
    const a = '{"id":"doc_1001","name":"Same","requestId":"a1b2c3","createdAt":"2026-01-01T00:00:00.000Z","ts":1767225600000}'
    const b = '{"id":"doc_1001","name":"Same","requestId":"d4e5f6","createdAt":"2026-02-02T11:22:33.000Z","ts":1767312000000}'
    assert.equal(responseSimilarity(a, b), 1)
    assert.equal(normalizeEphemeralNoise(a).includes('doc_1001'), true)
    const changed = '{"id":"doc_9999","name":"Other","requestId":"a1b2c3"}'
    assert.ok(responseSimilarity(a, changed) < 0.9)
  })
})
