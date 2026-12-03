/**
 * Stream 5A — Findings UX backend: plain-English oracle-specific copy, structured `codeLocations`, structured proof
 * fields (no truncated/double-encoded JSON), human-readable composite/BOLA narratives, and `gx-*` replay exchange linkage.
 *
 * Hermetic: pure helpers + one loopback AcmeCloud twin run through the real `RequestBroker` → `createV9CorroboratedVerifier`
 * → `Store` path (signed-URL upload policy + XFF rate-limit bypass).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { newRun, type HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { corroboratedFindingCopy, corroboratedProofFields, handlerCodeLocation } from '../src/server/v9/corroborated-finding-copy.ts'
import { captureV9ExchangeCustody, createV9CorroboratedVerifier, resolveSignedUrlHandlerFromRepo, type HostExchangeCustodyMeta } from '../src/server/v9/corroborated-verify.ts'
import {
  brokerExchangeRowInput, clampAtBoundary, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds,
  replayTranscriptExchangesOf, sentenceCase, type ReplayTranscriptExchange,
} from '../src/server/v9/finding-narrative.ts'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { persistConfirmedKernelFinding } from '../src/server/v9/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/v9/live-seam-helpers.ts'
import type { EngineHttpRequest } from '../src/server/v9/option7-coordinator.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const JARGON_RE = /confirmation[- ]kernel oracle|CompositeProofReceipt|hop\(s\)|mode=|version\/config hardening/i

// ---------------------------------------------------------------------------------------------- corroborated copy

describe('5A corroborated finding copy (pure)', () => {
  const signedEv = {
    handlerFile: 'dyad-sh/dyad-chat-uploader/index.js', handlerSymbol: '/generate-upload-url', unauthenticatedMint: true,
    status: 200, persona: 'anon', personaPrivilege: 'anon', provider: 'gcs', authScheme: 'v4', host: 'storage.googleapis.com',
    bucket: 'dyad-uploads', objectKey: 'u/abc.bin', signatureParam: 'X-Goog-Signature', expiresAtMs: Date.UTC(2026, 11, 2, 0, 15), policyInspectedCount: 1,
  }

  it('signed_url_upload_policy: specific impact/remediation/recheck, never repeats the title, no engine jargon', () => {
    const title = 'Unbounded presigned upload policy on POST /generate-upload-url'
    const c = corroboratedFindingCopy({ oracleId: 'signed_url_upload_policy', title, method: 'post', path: '/generate-upload-url?x=1', evidence: signedEv })
    assert.notEqual(c.impact, title)
    assert.match(c.impact, /unauthenticated caller/i)
    assert.match(c.impact, /no server-enforced file size limit/)
    assert.match(c.impact, /Google Cloud Storage bucket "dyad-uploads"/)
    assert.match(c.impact, /denial of wallet|billing|bills/)
    assert.match(c.remediation, /Require authentication and authorization on POST \/generate-upload-url/)
    assert.match(c.remediation, /content-length-range/)
    assert.match(c.remediation, /Content-Type/)
    assert.match(c.remediation, /expiration/)
    assert.match(c.recheck, /signed upload URL/)
    assert.match(c.recheck, /Content-Length bound/)
    assert.match(c.observed, /2026-12-02T00:15:00\.000Z/)
    for (const t of [c.impact, c.remediation, c.recheck, c.summary, c.verification]) assert.doesNotMatch(t, JARGON_RE)
    // Authenticated mint: no "require authentication" clause.
    const authed = corroboratedFindingCopy({ oracleId: 'signed_url_upload_policy', title, method: 'POST', path: '/u', evidence: { ...signedEv, unauthenticatedMint: false, personaPrivilege: 'user' } })
    assert.doesNotMatch(authed.remediation, /Require authentication/)
    assert.match(authed.impact, /Any caller allowed/)
  })

  it('xff_ratelimit_bypass: quota-bucket impact, trusted-proxy remediation, structured quota proof fields', () => {
    const ev = {
      origin: 'http://api.test', method: 'GET', normalizedPath: '/v1/health-limit', limitPolicy: 'remaining', egressIp: '127.0.0.1',
      baselineExchangeIds: ['a', 'b', 'c'], spoofedExchangeId: 'd', spoofedFollowUpExchangeId: 'e', postSpoofControlExchangeId: 'f',
      baselineClientIp: null, spoofedClientIp: '198.51.100.77', step: 1, baselineRemaining: [9, 8, 7], spoofedRemaining: 9,
      spoofedFollowUpRemaining: 8, postSpoofControlRemaining: 6, spoofDeltaMs: 10, totalSpanMs: 50,
    }
    const title = 'X-Forwarded-For rate-limit bypass on GET /v1/health-limit'
    const c = corroboratedFindingCopy({ oracleId: 'xff_ratelimit_bypass', title, method: 'GET', path: '/v1/health-limit', evidence: ev })
    assert.notEqual(c.impact, title)
    assert.match(c.impact, /fresh quota bucket/)
    assert.match(c.impact, /brute-force/)
    assert.match(c.remediation, /Do not trust client-supplied X-Forwarded-For/)
    assert.match(c.remediation, /per-account limits/)
    assert.equal(c.recheck, 'Replay consecutive requests to GET /v1/health-limit with and without a spoofed X-Forwarded-For header and confirm all requests decrement the same rate-limit quota bucket.')
    assert.match(c.observed, /9 → 8 → 7/)
    assert.match(c.observed, /still saw 6 remaining/)
    for (const t of [c.impact, c.remediation, c.recheck, c.verification]) assert.doesNotMatch(t, JARGON_RE)
    const proof = corroboratedProofFields('xff_ratelimit_bypass', ev)
    assert.deepEqual(proof.baselineRemaining, [9, 8, 7])
    assert.equal(proof.spoofedRemaining, 9)
    assert.equal(proof.controlRemaining, 6)
    assert.equal(proof.spoofedIp, '198.51.100.77')
    assert.equal(proof.headerName, 'X-Forwarded-For')
    assert.equal(proof.egressIp, undefined, 'only allowlisted proof fields')
  })

  it('sca / version CVE and unknown families get specific plain-English copy', () => {
    const sca = corroboratedFindingCopy({
      oracleId: 'sca_corroborated_cve', title: 'Vulnerable payload', method: 'POST', path: '/cms/api/graphql',
      evidence: { advisoryId: 'CVE-2026-90001', packageName: 'payload', installedVersion: '3.8.0', fixedVersion: '3.9.0', lockfilePath: 'cms/package-lock.json', configFile: 'cms/payload.config.ts', matchedSymbolOrDirective: 'graphql', status: 200, negativeControlStatus: 404 },
    })
    assert.match(sca.impact, /payload@3\.8\.0 is affected by CVE-2026-90001/)
    assert.match(sca.remediation, /Upgrade payload to 3\.9\.0 or later/)
    assert.match(sca.recheck, /3\.9\.0 or later/)
    const unknown = corroboratedFindingCopy({ oracleId: 'future_oracle', title: 'Something on GET /x', method: 'GET', path: '/x', evidence: {} })
    assert.notEqual(unknown.impact, 'Something on GET /x')
    for (const t of [sca.impact, sca.recheck, unknown.impact, unknown.remediation, unknown.recheck]) assert.doesNotMatch(t, JARGON_RE)
  })

  it('handlerCodeLocation maps a multi-repo root path onto repo + file; single-mount repoDir names the repo', () => {
    assert.deepEqual(
      handlerCodeLocation({ repoDir: '/data/repos/p1', multiRepoRoot: true, handlerFile: 'dyad-sh/dyad-chat-uploader/index.js', handlerSymbol: '/generate-upload-url', startLine: 12, endLine: 30 }),
      { repo: 'dyad-sh/dyad-chat-uploader', file: 'index.js', startLine: 12, endLine: 30, label: 'Handler /generate-upload-url' },
    )
    assert.deepEqual(
      handlerCodeLocation({ repoDir: '/data/repos/p1/dyad-sh/dyad-chat-uploader', multiRepoRoot: false, handlerFile: 'src/index.js' }),
      { repo: 'dyad-sh/dyad-chat-uploader', file: 'src/index.js', startLine: 1, endLine: 1 },
    )
    assert.equal(handlerCodeLocation({ repoDir: '/r', multiRepoRoot: true, handlerFile: '../etc/passwd' }), null)
  })

  it('resolveSignedUrlHandlerFromRepo reports the handler line span', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-5a-handler-'))
    try {
      mkdirSync(join(dir, 'svc'), { recursive: true })
      writeFileSync(join(dir, 'svc', 'index.js'), [
        "const app = require('express')()",
        "const bucket = storage.bucket('uploads')",
        '',
        "app.post('/generate-upload-url', async (req, res) => {",
        "  const [url] = await bucket.file('x').getSignedUrl({ action: 'write' })",
        '  res.json({ url })',
        '})',
      ].join('\n'))
      const rec = resolveSignedUrlHandlerFromRepo(dir, 'svc/index.js', '/generate-upload-url', 'POST', '/generate-upload-url')
      assert.ok(rec)
      assert.equal(rec.startLine, 4)
      assert.equal(rec.endLine, 7)
      assert.equal(rec.missingSizeBoundInSource, true)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('clampAtBoundary never cuts mid-token', () => {
    const s = clampAtBoundary('handler dyad-sh/dyad-chat-uploader/index.js matched quota 9->8->7 ok', 40)
    assert.ok(s.length <= 40)
    assert.ok(s.endsWith('…'))
    assert.doesNotMatch(s, /dyad-…|9->…/)
    assert.equal(clampAtBoundary('short', 40), 'short')
  })
})

// ---------------------------------------------------------------------------------------------- composite narrative

const ex = (over: Partial<ReplayTranscriptExchange> & Pick<ReplayTranscriptExchange, 'exchangeId'>): ReplayTranscriptExchange => ({
  origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', status: 200, ...over,
})

describe('5A composite / BOLA narrative (pure)', () => {
  const bola = agentProofAttribution('bola')

  it('1-hop anon terminal → "Missing authentication", accurate unauthenticated impact, no receipt jargon', () => {
    const n = composeKernelFindingNarrative({
      vulnClass: 'bola', attribution: bola, method: 'POST', path: '/v1/tools/web-search', hopActors: ['anon'], hopCount: 1, verifiedEdgeCount: 0, replayMode: 'fresh_clean_replay',
      exchanges: [ex({ exchangeId: 'gx-c', status: 401, sessionRole: 'control', personaHandle: 'anon' }), ex({ exchangeId: 'gx-p', status: 200, sessionRole: 'probe', personaHandle: 'anon' })],
    })
    assert.equal(n.actorMode, 'unauthenticated')
    assert.equal(n.title, 'Missing authentication on POST /v1/tools/web-search')
    assert.match(n.reason, /^Kovo sent POST \/v1\/tools\/web-search with no session or credentials, and the server answered HTTP 200 \(the control request received HTTP 401\)/)
    assert.match(n.reason, /401 or 403/)
    assert.doesNotMatch(n.impact, /authenticated actor read or changed a resource owned by another tenant/)
    assert.match(n.impact, /without logging in/)
    assert.match(n.recheck, /without any session cookie or Authorization header/)
    for (const t of [n.title, n.reason, n.impact, n.recheck, n.verification]) assert.doesNotMatch(t, JARGON_RE)
  })

  it('2-persona victim→attacker IDOR → sentence-cased BOLA title and cross-account impact', () => {
    const n = composeKernelFindingNarrative({
      vulnClass: 'bola', attribution: bola, method: 'GET', path: '/api/docs/42', hopActors: ['alice', 'bob'], hopCount: 2, verifiedEdgeCount: 1,
      exchanges: [ex({ exchangeId: 'gx-1', method: 'POST', pathAndQuery: '/api/docs', personaHandle: 'alice', sessionRole: 'setup' }), ex({ exchangeId: 'gx-2', method: 'GET', pathAndQuery: '/api/docs/42', personaHandle: 'bob', sessionRole: 'probe' })],
    })
    assert.equal(n.actorMode, 'cross_account')
    assert.equal(n.title, 'Broken object-level authorization on GET /api/docs/42')
    assert.match(n.reason, /signed in as bob, targeting an object that belongs to alice, and the server answered HTTP 200/)
    assert.match(n.reason, /^As the final step of a 2-step request chain/)
    assert.match(n.impact, /signed-in user \(bob\) can read or change an object that belongs to a different account \(alice\)/)
    assert.match(n.recheck, /Sign in as bob/)
    assert.match(n.verification, /1 verified causal link between steps/)
    for (const t of [n.title, n.reason, n.impact, n.recheck, n.verification]) assert.doesNotMatch(t, JARGON_RE)
  })

  it('kernelReceiptShape prefers host hopActors in composite hop order; sentenceCase keeps acronyms', () => {
    const shape = kernelReceiptShape({ hopActors: { h1: 'alice', h2: null }, compositeReceipt: { hops: [{ hopId: 'h1' }, { hopId: 'h2' }] }, compositeVerification: { verifiedEdges: [{}], replayMode: 'fresh_clean_replay' } }, ['x', 'y'])
    assert.deepEqual(shape, { hopActors: ['alice', null], hopCount: 2, verifiedEdgeCount: 1, replayMode: 'fresh_clean_replay' })
    // Owner set-up then anonymous read of the owner's object = missing authentication against another user's object.
    const n = composeKernelFindingNarrative({ vulnClass: 'bola', attribution: bola, method: 'GET', path: '/o/1', ...shape })
    assert.equal(n.actorMode, 'unauthenticated')
    assert.match(n.impact, /objects that belong to other users such as alice/)
    assert.equal(sentenceCase('SQL injection'), 'SQL injection')
  })

  it('non-authz class with no named actor keeps its own label (never relabelled as missing auth)', () => {
    const n = composeKernelFindingNarrative({ vulnClass: 'sqli', attribution: agentProofAttribution('sqli'), method: 'GET', path: '/q', hopActors: [undefined], hopCount: 1 })
    assert.equal(n.actorMode, 'single_actor')
    assert.equal(n.title, 'SQL injection on GET /q')
  })
})

// ---------------------------------------------------------------------------------------------- anon vs. BOLA class

describe('Stream 11/12: all-anonymous kernel proofs are missing authentication (CWE-306), never BOLA (CWE-639)', () => {
  const route = { method: 'POST', path: '/v1/tools/web-search' }
  const cls = (vulnClass: string, hopActors: (string | null | undefined)[], exchanges: ReplayTranscriptExchange[] = []) => kernelFindingVulnClass({ vulnClass, hopActors, exchanges, ...route })

  it('1-hop null / anon / unauthenticated-marker actor on a generic object-level authz class → missing_authentication (CWE-306, auth-identity)', () => {
    for (const actors of [[null], [undefined], ['anon'], ['unauthenticated'], [null, 'anonymous']]) {
      for (const vulnClass of ['broken_access_control', 'bola', 'idor']) {
        const c = cls(vulnClass, actors)
        assert.equal(c, 'missing_authentication', `${vulnClass} ${JSON.stringify(actors)}`)
        const a = agentProofAttribution(c)
        assert.deepEqual([a.cwe, a.category, a.unclassified], ['CWE-306', 'auth-identity', false])
      }
    }
  })

  it('authenticated actors, owner objects, and non-authz classes keep their class', () => {
    assert.equal(cls('bola', ['user-a', 'user-b']), 'bola', '2-persona user-a -> user-b stays BOLA')
    assert.equal(agentProofAttribution(cls('bola', ['user-a', 'user-b'])).cwe, 'CWE-639')
    assert.equal(cls('bola', ['user-a', null]), 'bola', 'anonymous read of a named owner object stays object-level')
    assert.equal(cls('broken_access_control', ['user-b']), 'broken_access_control', 'single authenticated actor')
    assert.equal(cls('cross_tenant_data_access', [null]), 'cross_tenant_data_access')
    assert.equal(cls('privilege_escalation', [null]), 'privilege_escalation')
    assert.equal(cls('sqli', [null]), 'sqli')
    // Host-recorded terminal probe ran as a named persona even though the hop actor was not captured.
    assert.equal(cls('bola', [null], [ex({ exchangeId: 'gx-p', sessionRole: 'probe', personaHandle: 'user-b' })]), 'bola')
    assert.equal(cls('bola', [null], [ex({ exchangeId: 'gx-p', sessionRole: 'probe', personaHandle: 'anon' })]), 'missing_authentication')
  })

  it('persistConfirmedKernelFinding stores 1-hop { step_1: null } as CWE-306 / auth-identity and 2-persona (incl. cross-tenant) as CWE-639', () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-s11-anon-'))
    const store = new Store(dataDir)
    try {
      const origin = 'http://app.test'
      const project = store.createProject({ requestId: randomUUID(), name: 's11', seeds: [origin], environment: 'local-lab' })
      const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 's11', capabilityTier: 2 }))
      store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
      const disc = store.run(created.id)
      store.command({ requestId: randomUUID(), runId: created.id, action: 'scope', assetIds: disc.candidates.map(c => c.id), expectedScopeRevision: disc.scopeRevision, consent: true, saveProject: false, capabilityTier: 2 })
      const run = store.run(created.id)
      const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 's11', 'test')
      const coverage = createV9CoverageLedger({ storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
      const persist = (hops: Array<{ hopId: string; personaId?: string; method: string; path: string }>, hopActors: Record<string, string | null>, vulnClass: string) => {
        const terminal = hops[hops.length - 1]!
        const draft = {
          causalEdges: [], hops: hops.map((h, i) => ({ seq: i + 1, origin, consumedCapabilities: [], mintedCapabilities: [], derivations: [], ...h })),
          terminal: { origin, method: terminal.method, path: terminal.path, impactTier: 'read_disclosure', exchangeId: 'x-term' },
          replaySpec: {
            version: 1, kind: 'http_chain', origin, title: 'kernel replay', category: 'broken-access-control', cwe: 'CWE-862', severity: 'medium', severityRationale: 'replay',
            impact: 'replay', remediation: 'replay', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
            steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin, method: terminal.method, pathAndQuery: terminal.path, followRedirects: false } }],
          },
        } as unknown as CompiledReplayDraft
        const receiptRow = {
          receipt: { vulnClass, target: { origin, method: terminal.method, pathAndQuery: terminal.path }, exchangeIds: [], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal returned 200' },
          verification: { confirmed: true, vulnClass, rule: 'composite', reason: 'confirmed', observed: '200', expected: '401' },
          hopActors, compositeReceipt: { hops: hops.map(h => ({ hopId: h.hopId })), causalEdges: [] },
        } as unknown as Parameters<typeof persistConfirmedKernelFinding>[0]['receiptRow']
        const id = persistConfirmedKernelFinding({ storage: store, run, assignment, draft, vulnClass, reason: 'confirmed', script: '// replay', receiptRow, exchangeIds: [], secrets: [], coverage })
        return store.queryFindings(run.id).find(f => f.id === id)!
      }
      const anon = persist([{ hopId: 'step_1', method: 'POST', path: '/v1/tools/web-search' }], { step_1: null }, 'broken_access_control')
      assert.equal(anon.cwe, 'CWE-306')
      assert.equal(anon.category, 'auth-identity')
      assert.equal(anon.title, 'Missing authentication on POST /v1/tools/web-search')
      assert.doesNotMatch(`${anon.impact} ${anon.remediation}`, /authenticated actor read or changed|object-level authorization check/)
      assert.match(anon.impact ?? '', /without logging in/)
      const idor = persist([{ hopId: 'step_1', personaId: 'user-a', method: 'POST', path: '/api/docs' }, { hopId: 'step_2', personaId: 'user-b', method: 'GET', path: '/api/docs/42' }], { step_1: 'user-a', step_2: 'user-b' }, 'bola')
      assert.equal(idor.cwe, 'CWE-639')
      assert.equal(idor.category, 'broken-access-control')
      assert.equal(idor.title, 'Broken object-level authorization on GET /api/docs/42')
      // Stream 12: 2-persona cross-tenant victim-setup IDOR is first-class (never `unclassified`).
      const xt = persist([{ hopId: 'step_1', personaId: 'user-a', method: 'POST', path: '/api/docs' }, { hopId: 'step_2', personaId: 'user-b', method: 'GET', path: '/api/docs/43' }], { step_1: 'user-a', step_2: 'user-b' }, 'cross_tenant_data_access')
      assert.deepEqual([xt.cwe, xt.category], ['CWE-639', 'broken-access-control'])
      assert.equal(xt.title, 'Cross-tenant data access on GET /api/docs/43')
      assert.match(xt.impact ?? '', /different account \(user-a\)/)
    } finally { store.close(); rmSync(dataDir, { recursive: true, force: true }) }
  })
})

// ---------------------------------------------------------------------------------------------- gx-* linkage

describe('5A replay exchange linkage (gx-* → broker_exchanges)', () => {
  it('persists cited transcript exchanges, rewrites receipt display IDs (control first) and keeps the original IDs', () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-5a-link-'))
    const store = new Store(dataDir)
    try {
      const project = store.createProject({ requestId: randomUUID(), name: '5a-link', seeds: ['http://app.test'], environment: 'local-lab' })
      const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'link', capabilityTier: 2 }))
      const run = store.run(created.id)
      const assignment = store.makeWorker(run, 'investigation', run.candidates[0], '5a', 'test')
      const transcript = replayTranscriptExchangesOf({
        transcriptRecords: [
          { exchangeId: 'gx-probe', durationMs: 12, request: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', headers: { 'content-type': 'application/json' }, personaHandle: null, sessionRole: 'probe' }, response: { status: 200, headers: { 'content-type': 'application/json' }, mediaType: 'application/json' } },
          { exchangeId: 'gx-control', durationMs: 9, request: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', headers: {}, sessionRole: 'control' }, response: { status: 401, headers: {}, mediaType: 'application/json' } },
          { exchangeId: 'gx-oob' },
        ],
        hostTranscript: { entries: [{ exchangeId: 'gx-probe', step: { body: '{"results":[]}' } }] },
      })
      assert.equal(transcript.length, 2, 'artifact-only records are skipped')
      const row = { receipt: { vulnClass: 'bola', exchangeIds: ['gx-probe', 'gx-control', 'real-uuid-kept'] }, compositeReceipt: { hops: [{ hopId: 'h1', exchangeIds: ['gx-probe'] }] } }
      const linked = linkReceiptExchangeIds(row, transcript, e => store.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(e), secrets: [] }).id)
      assert.equal(linked.persistedIds.length, 2)
      const [controlId, probeId, kept] = linked.row.receipt.exchangeIds
      assert.equal(kept, 'real-uuid-kept')
      assert.doesNotMatch(controlId!, /^gx-/)
      assert.doesNotMatch(probeId!, /^gx-/)
      assert.equal(store.getExchange(run.id, controlId!).status, 401, 'control arm first → UI pairs [control, variant]')
      const probe = store.getExchange(run.id, probeId!)
      assert.equal(probe.status, 200)
      assert.equal(probe.body, '{"results":[]}')
      assert.deepEqual(linked.row.transcriptExchangeIds, ['gx-probe', 'gx-control', 'real-uuid-kept'])
      assert.equal(linked.row.exchangeIdMap?.['gx-probe'], probeId)
      assert.deepEqual(linked.row.compositeReceipt.hops[0]!.exchangeIds, ['gx-probe'], 'kernel composite record untouched')
      // No transcript → row returned unchanged.
      const same = linkReceiptExchangeIds(row, [], () => 'never')
      assert.equal(same.row, row)
    } finally { store.close(); rmSync(dataDir, { recursive: true, force: true }) }
  })
})

// ---------------------------------------------------------------------------------------------- end-to-end persistence

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORG_DIR = join(REPO_ROOT, 'scripts', 'org-in-a-box')
interface AcmeOrgModule { readonly HOSTS: Readonly<Record<string, { readonly host: string }>>; createAcmeOrg(opts?: Record<string, unknown>): { handler(req: IncomingMessage, res: ServerResponse): void; closeAll(): void } }
interface SeedReposModule { seedAcmeRepos(outDir: string, opts: { port: number; modernSaasTwins: boolean }): unknown }
const FIXTURE_NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)

describe('5A persisted corroborated findings (real broker → verifier → Store)', () => {
  it('signed-URL + XFF findings persist tailored copy, codeLocations, untruncated verification, and structured proof fields', async () => {
    const acme = await import(pathToFileURL(join(ORG_DIR, 'acme-org-server.mjs')).href) as AcmeOrgModule
    const seed = await import(pathToFileURL(join(ORG_DIR, 'seed-acme-repos.mjs')).href) as SeedReposModule
    const workDir = mkdtempSync(join(tmpdir(), 'kovo-5a-e2e-'))
    const repoDir = join(workDir, 'repos')
    const org = acme.createAcmeOrg()
    const server: Server = createServer((req, res) => org.handler(req, res))
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as AddressInfo).port
    seed.seedAcmeRepos(repoDir, { port, modernSaasTwins: true })
    const uploadOrigin = `http://${acme.HOSTS.upload!.host}:${port}`
    const apiOrigin = `http://${acme.HOSTS.api!.host}:${port}`
    const origins = [uploadOrigin, apiOrigin]
    const store = new Store(join(workDir, 'data'))
    const abort = new AbortController()
    try {
      const project = store.createProject({ requestId: randomUUID(), name: '5a-e2e', seeds: origins, environment: 'local-lab' })
      const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: '5a', capabilityTier: 2 }))
      const run = store.run(created.id)
      const assignment = store.makeWorker(run, 'investigation', run.candidates[0], '5a', 'test')
      const coverage = createV9CoverageLedger({ storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
      const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }], storage: store })
      const grant: Grant = { origin: apiOrigin, tier: 2, maxRpsPerOrigin: 100, allowLocalLab: true, canRead: o => origins.includes(o), audit: () => {}, storage: store, personas: new Map<string, ResolvedPersona>() }
      const recordedExchanges: RecordedRequestExchange[] = []
      const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
      let ts = FIXTURE_NOW_MS
      const send = async (req: EngineHttpRequest): Promise<string> => {
        let rawBody = '', rawHeaders: Record<string, string> = {}
        const res = await broker.executeHttp({
          origin: req.origin, method: req.method as HttpMethod, pathAndQuery: req.path,
          headers: { ...(req.body !== undefined ? { 'content-type': 'application/json' } : {}), ...req.headers }, ...(req.body !== undefined ? { body: req.body } : {}),
          runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets: [], onRawResponse: raw => { rawBody = raw.body; rawHeaders = raw.headers },
        }, grant, abort.signal)
        const saved = store.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: null, status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets: [] })
        const body = rawBody || res.body
        let json: unknown
        if (body.trim().startsWith('{')) { try { json = JSON.parse(body) } catch { /* not JSON */ } }
        ts += 500
        const { recorded, meta } = captureV9ExchangeCustody({ exchangeId: saved.id, usePersona: false, principalId: 'anon', principalTier: null, requestBody: req.body, responseBody: body, responseJson: json, responseHeaders: Object.keys(rawHeaders).length ? rawHeaders : res.respHeaders, timestampMs: ts, brokerResult: res })
        exchangeMeta.set(saved.id, meta)
        recordedExchanges.push(recorded)
        return saved.id
      }
      const verifier = createV9CorroboratedVerifier({ storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: origins, recordedExchanges, exchangeMeta, repoDir, now: () => FIXTURE_NOW_MS })

      const mintId = await send({ principalId: 'anon', origin: uploadOrigin, method: 'POST', path: '/generate-upload-url', headers: {}, body: '{}' })
      const up = await verifier({ kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts', handlerSymbol: '/generate-upload-url', liveExchangeId: mintId })
      assert.equal(up.verified, true, up.reason)
      const upF = store.queryFindings(run.id).find(f => f.id === up.findingId)!
      assert.notEqual(upF.impact, upF.title)
      assert.match(upF.remediation, /content-length-range/)
      assert.doesNotMatch(`${upF.impact} ${upF.remediation} ${upF.recheck} ${upF.verification}`, JARGON_RE)
      assert.equal(upF.codeLocations?.length, 1)
      const loc = upF.codeLocations![0]!
      assert.equal(loc.repo, 'acme-org/upload-svc')
      assert.equal(loc.file, 'src/routes/upload-url.ts')
      assert.ok(loc.startLine >= 1 && loc.endLine >= loc.startLine)
      assert.doesNotMatch(upF.verification ?? '', /…$/, 'verification is not truncated')
      const upProof = store.getReplaySpec(run.id, upF.replaySpecId!).proofReceipt as unknown as { oracleEvidence: Record<string, unknown>; verification: { observed: string } }
      assert.equal(upProof.oracleEvidence.handlerFile, 'acme-org/upload-svc/src/routes/upload-url.ts')
      assert.equal(typeof upProof.oracleEvidence.provider, 'string')
      assert.equal(upProof.oracleEvidence.unauthenticatedMint, true)
      assert.doesNotMatch(upProof.verification.observed, /^\{/, 'observed is plain text, not a sliced JSON string')
      const upSpec = store.getReplaySpec(run.id, upF.replaySpecId!).spec as { impact: string; recheckInstructions: string }
      assert.equal(upSpec.impact, upF.impact)
      assert.equal(upSpec.recheckInstructions, upF.recheck)

      const ids: string[] = []
      for (const xff of [null, null, null, '198.51.100.77', '198.51.100.77', null]) {
        ids.push(await send({ principalId: 'anon', origin: apiOrigin, method: 'GET', path: '/v1/health-limit', headers: xff ? { 'x-forwarded-for': xff } : {} }))
      }
      const x = await verifier({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ids.slice(0, 3), spoofedExchangeId: ids[3]!, spoofedFollowUpExchangeId: ids[4]!, postSpoofControlExchangeId: ids[5]! })
      assert.equal(x.verified, true, x.reason)
      const xF = store.queryFindings(run.id).find(f => f.id === x.findingId)!
      assert.match(xF.impact ?? "", /fresh quota bucket/)
      assert.match(xF.recheck ?? "", /same rate-limit quota bucket/)
      assert.equal(xF.codeLocations, undefined)
      const xProof = store.getReplaySpec(run.id, xF.replaySpecId!).proofReceipt as unknown as { oracleEvidence: Record<string, unknown> }
      assert.ok(Array.isArray(xProof.oracleEvidence.baselineRemaining))
      assert.equal(typeof xProof.oracleEvidence.spoofedRemaining, 'number')
      assert.equal(typeof xProof.oracleEvidence.controlRemaining, 'number')
      assert.equal(xProof.oracleEvidence.spoofedIp, '198.51.100.77')
      assert.equal(xProof.oracleEvidence.headerName, 'X-Forwarded-For')
    } finally {
      abort.abort(); org.closeAll()
      await new Promise<void>(r => server.close(() => r()))
      store.close(); rmSync(workDir, { recursive: true, force: true })
    }
  })
})
