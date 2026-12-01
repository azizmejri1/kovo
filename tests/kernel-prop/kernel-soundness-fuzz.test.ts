// @kernel
/**
 * R3-05 Pillar 3: adversarial property-based confirmation-kernel soundness fuzzer.
 *
 * Defensive QA / verification framing: every generated case is a benign synthetic canary (synthetic tenant
 * slugs, canary IDs, JSON envelopes, routes, and headers). Zero LLM cost, zero network, 100% deterministic
 * (seeded mulberry32 streams, one forked stream per case), and >= 10,000 generated property cases.
 *
 * Property families (each case asserts the kernel verdict, never source text):
 *  1. Metadata envelope soundness: singular/plural/nested allowlisted metadata envelopes on GET/HEAD are
 *     read-only (`isReadOnlyDirectoryOrMetadataImpact`) AND never confirm end-to-end (`verifyCompositeReceipt`).
 *  2. Substantive payload & mutation completeness: substantive/sensitive fields, scalar wrappers, privileged
 *     paths, corroborated mutations, and multi-hop text/plain exports are never read-only, and valid chains
 *     confirm regardless of JSON key order, header-name casing, or extra benign metadata. Also covers
 *     `analyzeCrossTenantTerminalEvidence`, `compileCausalChainFromTranscript`, `evaluateOwnScopeTerminalGuard`,
 *     `isJobOrHandleStub`, and the v8 `temporal_revocation` family verifier.
 *  3. Stale-privilege & control integrity: mutated/synthetic/credential-less/signature-only controls,
 *     regenerated post-revocation credentials, own-tenant benign reads, mismatched control
 *     origin/method/route, and self-minted elevation always reject; genuine revoked-credential replay confirms.
 *  4. Text/CSV export differential: identical, slug-echo, header-only, empty, timestamp-only, and
 *     missing/mismatched-baseline exports always fail closed; genuine foreign canary rows are admitted.
 *  5. Chain completeness & conversion guards: 1-hop edgeless receipts citing undeclared downstream exports,
 *     signed-download ephemeral control binding, and role-mutation -> credential-mint terminals.
 *  6. Counterexample minimizer: `minimizeReceiptCase` shrinks bloated failing receipts to a 1-minimal core and
 *     `formatParityCorpusSnippet` emits a parseable `tests/parity/corpus/`-style JSON snippet.
 *
 * On any property violation the failing receipt case is delta-minimized and the minimized counterexample is
 * printed as a parity-corpus snippet in the assertion message.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  analyzeCrossTenantTerminalEvidence,
  compileCausalChainFromTranscript,
  isReadOnlyDirectoryOrMetadataImpact,
} from '../../src/server/causal-proof-compiler.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeReceiptVerification,
  type HostTranscriptEntry,
} from '../../src/server/composite-receipt.ts'
import {
  bindsSignedDownloadEphemeralControl,
  collectDeniedResourceControlTargets,
  evaluateCompositeChainCompletenessGuard,
  isCredentialIssuanceSegments,
  MULTI_HOP_CHAIN_INCOMPLETE_REASON,
  resolveRoleMutationAnchor,
  withDeniedControlRetryHint,
} from '../../src/server/kernel/support/conversion-guards.ts'
import { evaluateStalePrivilegeUseGuard, type StalePrivilegeGuardParams } from '../../src/server/kernel/support/stale-privilege-guard.ts'
import { hasOwnTenantTextBaselineDifferential, isCleanDeniedExactTextTerminalControl, toTextExportView } from '../../src/server/kernel/support/text-export-evidence.ts'
import { evaluateOwnScopeTerminalGuard, evaluateTemporalRevocation, evaluateV8OracleFamily, isJobOrHandleStub } from '../../src/server/v8-oracle-families.ts'
import '../../src/server/terminal-oracle-registry.ts'
import {
  ACCESS_CLASSES,
  accessChainCase,
  buildEntry,
  chainCompletenessCase,
  cloneJson,
  controlDefectSpec,
  CREDENTIAL_ENDPOINTS,
  createRng,
  crossTenantStaleCase,
  formatParityCorpusSnippet,
  HELPER_A,
  HELPER_B,
  injectSubstantive,
  metadataEnvelope,
  metadataLeafObject,
  minimizeReceiptCase,
  mulberry32,
  nonPrivilegedResourcePath,
  objectNodes,
  oneHopExportCase,
  ORIGIN,
  OTHER_ORIGIN,
  ownTenantBenignReadCase,
  PLURAL_WRAPPERS,
  PRIVILEGED_PATHS,
  PROTECTED_NON_CREDENTIAL_ENDPOINTS,
  randomizeHeaderCase,
  revokeThenWriteCase,
  roleMintCase,
  roleMutationAnchorCase,
  scalarWrapperPayload,
  selfMintCase,
  shuffleObjectKeys,
  signedDownloadCase,
  SINGULAR_WRAPPERS,
  STALE_GUARD_KINDS,
  staleGuardCase,
  structuralSize,
  SUBSTANTIVE_KEYS,
  substantiveValue,
  temporalOracleInput,
  temporalRevocationCase,
  textExportCase,
  withBenignMetadata,
  type ControlDefect,
  type EntrySpec,
  type ReceiptCase,
  type Rng,
  type TemporalCorruption,
  type TextExportKind,
} from './generators.ts'

/** Fixed default seed (100% deterministic in CI); `KOVO_KERNEL_PROP_SEED` re-seeds every stream for local exploration. */
const SEED = Number.parseInt(process.env.KOVO_KERNEL_PROP_SEED ?? '', 10) || 0x5eed_2026
const KEY = 'kernel-prop-soundness-fuzz-signing-key-0123456789abcdef'
const SUITE_START = performance.now()

// ---------------------------------------------------------------------------------------------------------------------
// Case accounting + verification harness
// ---------------------------------------------------------------------------------------------------------------------

type Family = 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6'
const CASES: Record<Family, number> = { F1: 0, F2: 0, F3: 0, F4: 0, F5: 0, F6: 0 }
const count = (f: Family, n = 1): void => { CASES[f] += n }
/** TODO(R3-05) known-gap subtype hits (documented recall gaps; never false confirmations). */
const KNOWN_GAP_HITS = { deepSubstanceStub: 0, nonCommaTextExport: 0 }
const totalCases = (): number => Object.values(CASES).reduce((a, b) => a + b, 0)
const familyRng = (salt: number): Rng => createRng(SEED).fork(salt)

const signEntries = (entries: readonly HostTranscriptEntry[]): HostTranscriptEntry[] => entries.map(e => ({ ...e, hostSignature: signHostRecord(e, KEY) }))
function verifyCase(c: ReceiptCase): CompositeReceiptVerification {
  return verifyCompositeReceipt(c.receipt, { entries: signEntries(c.entries) }, { signingKey: KEY, ...(c.opts ?? {}) })
}
const terminalOf = (c: ReceiptCase): HostTranscriptEntry => c.entries.find(e => e.exchangeId === c.receipt.terminalImpact.terminalExchangeId)!

/**
 * Assert an end-to-end verdict; on violation, delta-minimize the receipt case (preserving the observed wrong
 * verdict) and fail with the minimized parity-corpus snippet so the counterexample is actionable.
 */
function expectVerdict(c: ReceiptCase, want: boolean, label: string, extra?: (v: CompositeReceiptVerification) => string | null): CompositeReceiptVerification {
  const pristine = cloneJson(c)
  const v = verifyCase(c)
  const problem = v.confirmed !== want ? `expected confirmed=${want}, got ${v.confirmed}` : extra?.(v) ?? null
  if (problem) {
    // Preserve the exact observed outcome (verdict, stage, rejection code, and reason text modulo quoted IDs) so the
    // minimizer cannot drift into an unrelated, degenerate failure (e.g. a schema rejection).
    const reasonKey = (r: CompositeReceiptVerification): string => r.reason.replace(/"[^"]*"/g, '""').slice(0, 160)
    const sameOutcome = (x: ReceiptCase): boolean => { const r = verifyCase(x); return r.confirmed === v.confirmed && r.failedStage === v.failedStage && r.rejectedBy === v.rejectedBy && reasonKey(r) === reasonKey(v) }
    let snippet = '(minimizer unavailable)'
    try {
      const min = minimizeReceiptCase(pristine, sameOutcome, { maxEvaluations: 1_500 })
      snippet = formatParityCorpusSnippet(`kprop-counterexample-${label.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`, min.minimal, { confirmed: want, expectedFailedStage: want ? undefined : 'terminal_impact', description: `${label}: ${problem}` })
    } catch (err) { snippet = `(minimization failed: ${err instanceof Error ? err.message : String(err)})` }
    assert.fail(`${label}: ${problem} [stage=${v.failedStage ?? '-'} rejectedBy=${v.rejectedBy ?? '-'}] ${v.reason}\nMinimized counterexample (parity corpus snippet):\n${snippet}`)
  }
  return v
}

const rejectedAtTerminal = (v: CompositeReceiptVerification): string | null =>
  v.failedStage === 'terminal_impact' ? null : `expected rejection at terminal_impact, got ${v.failedStage}`

// =====================================================================================================================
// Primitive self-checks (PRNG + combinators)
// =====================================================================================================================

describe('kernel-prop primitives: deterministic PRNG and combinators', () => {
  it('mulberry32 / createRng are deterministic per seed, uniform enough, and forks are independent', () => {
    const a = createRng(1234), b = createRng(1234), c = createRng(1235)
    const sa = Array.from({ length: 64 }, () => a.next()), sb = Array.from({ length: 64 }, () => b.next()), sc = Array.from({ length: 64 }, () => c.next())
    assert.deepEqual(sa, sb)
    assert.notDeepEqual(sa, sc)
    assert.ok(sa.every(x => x >= 0 && x < 1))
    const m = mulberry32(99), hist = [0, 0, 0, 0]
    for (let i = 0; i < 4_000; i++) hist[Math.floor(m() * 4)]! += 1
    assert.ok(hist.every(n => n > 850 && n < 1_150), `bucket histogram ${hist.join(',')}`)
    assert.deepEqual(createRng(7).fork(3).canaryId('x'), createRng(7).fork(3).canaryId('x'))
    assert.notEqual(createRng(7).fork(3).canaryId('x', 12), createRng(7).fork(4).canaryId('x', 12))
  })

  it('pick / subset / shuffle / int / bool / canaryId respect their contracts', () => {
    const r = createRng(SEED)
    const xs = ['a', 'b', 'c', 'd', 'e']
    for (let i = 0; i < 200; i++) {
      const n = r.int(-3, 3); assert.ok(Number.isInteger(n) && n >= -3 && n <= 3)
      assert.ok(xs.includes(r.pick(xs)))
      const sub = r.subset(xs, 1, 3); assert.ok(sub.length >= 1 && sub.length <= 3)
      assert.deepEqual(sub, xs.filter(x => sub.includes(x)), 'subset keeps relative order')
      assert.deepEqual([...r.shuffle(xs)].sort(), xs)
      assert.equal(typeof r.bool(), 'boolean')
      assert.match(r.canaryId('cnry', 8), /^cnry_(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8}$/)
    }
    assert.throws(() => r.pick([]))
  })

  it('shuffleObjectKeys preserves deep JSON equality; randomizeHeaderCase preserves header identity', () => {
    const r = createRng(SEED + 1)
    for (let i = 0; i < 100; i++) {
      const env = metadataEnvelope(r.fork(i)).json
      const shuffled = shuffleObjectKeys(env, r)
      assert.deepEqual(shuffled, env)
      const hdrs = { authorization: 'Bearer qa-canary', 'content-type': 'text/csv', 'x-qa-trace': 'qa-1' }
      const cased = randomizeHeaderCase(hdrs, r)
      assert.deepEqual(Object.fromEntries(Object.entries(cased).map(([k, v]) => [k.toLowerCase(), v])), hdrs)
    }
  })
})

// =====================================================================================================================
// Property Family 1 — metadata envelope soundness (>= 3,000 cases)
// =====================================================================================================================

describe('Property Family 1: metadata envelope soundness', () => {
  const N = 3_000
  it(`${N} singular/plural/nested allowlisted metadata envelopes on GET/HEAD are read-only and never confirm end-to-end`, () => {
    const base = familyRng(1)
    const reasons = new Map<string, number>()
    for (let i = 0; i < N; i++) {
      const r = base.fork(i)
      const foreignOwner = r.bool(0.3)
      const env = metadataEnvelope(r, foreignOwner && r.bool() ? 'tenant-b' : 'tenant-a')
      const method = r.pick(['GET', 'HEAD']), cls = r.pick(ACCESS_CLASSES)
      const c = accessChainCase({ cls, method, path: nonPrivilegedResourcePath(r, r.canaryId('doc', 5)), json: shuffleObjectKeys(env.json, r), owner: foreignOwner ? HELPER_B : HELPER_A, headerRng: r.bool() ? r : undefined, idPrefix: `f1${i}` })
      const label = `F1#${i} ${cls} ${method} ${env.shape}`
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(terminalOf(c)), true, `${label}: metadata-only envelope must be read-only: ${JSON.stringify(env.json)}`)
      const v = expectVerdict(c, false, label, rejectedAtTerminal)
      const key = v.reason.includes('read-only directory') ? 'read_only_directory' : v.reason.includes('job/export handle') ? 'job_or_handle_stub' : v.reason.includes('cross-tenant class requires') ? 'cross_tenant_unproven' : 'other'
      reasons.set(key, (reasons.get(key) ?? 0) + 1)
      count('F1')
    }
    // Anti-vacuity: the dedicated read-only directory guard must be the dominant rejection mechanism.
    assert.ok((reasons.get('read_only_directory') ?? 0) > N / 2, `rejection mechanisms: ${JSON.stringify([...reasons])}`)
    assert.equal(reasons.get('other') ?? 0, 0, `unexpected rejection mechanisms: ${JSON.stringify([...reasons])}`)
  })
})

// =====================================================================================================================
// Property Family 2 — substantive payload & mutation completeness (>= 2,500 cases)
// =====================================================================================================================

describe('Property Family 2: substantive payload & mutation completeness', () => {
  const base = familyRng(2)
  const ACCESS_ONLY = ['broken_access_control', 'access_control'] as const

  /**
   * TODO(R3-05) known kernel recall gap (fails CLOSED, never a false confirmation): `scanStub` in
   * `src/server/v8-oracle-families.ts` stops at container depth > 4 (`STUB_SCAN_DEPTH_LIMIT` below), so a GET payload
   * whose ONLY substantive scalar leaves sit deeper than that window (and whose shallower leaves are short metadata
   * tokens) is classified by `isJobOrHandleStub` as a job/handle acknowledgement and rejected at terminal_impact.
   * Minimized counterexample: `{"files":[{"data":{"rows":[{"amountCents":395360}]}}]}` (stub) vs
   * `{"data":{"rows":[{"amountCents":395360}]}}` (substantive). Cases in this exact subtype may either confirm (once the
   * gap is fixed) or reject with the job/handle-stub reason; any other outcome still fails the property.
   */
  const STUB_SCAN_DEPTH_LIMIT = 4

  it('substantive/sensitive field injection anywhere in a metadata envelope is never read-only and confirms end-to-end', () => {
    for (let i = 0; i < 700; i++) {
      const r = base.fork(i), env = metadataEnvelope(r), inj = injectSubstantive(env.json, r)
      const json = shuffleObjectKeys(inj.json, r)
      const c = accessChainCase({ cls: r.pick(ACCESS_ONLY), method: 'GET', path: nonPrivilegedResourcePath(r, r.canaryId('doc', 5)), json, headerRng: r, idPrefix: `f2s${i}` })
      const label = `F2-subst#${i} ${inj.key} ${env.shape} leafDepth=${inj.leafDepth}`
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(terminalOf(c)), false, `${label}: ${JSON.stringify(json)}`)
      const head = buildEntry({ id: 'head', method: 'HEAD', status: 200, path: '/api/v1/docs/x', json, ts: 1 })
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(head), false, `${label} (HEAD)`)
      if (inj.leafDepth > STUB_SCAN_DEPTH_LIMIT) {
        // TODO(R3-05): known deep-substance stub-scan gap subtype (see above); never a false confirmation.
        const v = verifyCase(c)
        if (!v.confirmed) {
          assert.ok(v.failedStage === 'terminal_impact' && v.reason.includes('job/export handle'), `${label}: deep-substance case rejected for an unexpected reason: ${v.reason}`)
          KNOWN_GAP_HITS.deepSubstanceStub += 1
        }
      } else {
        expectVerdict(c, true, label)
      }
      count('F2')
    }
  })

  it('TODO(R3-05) known gap pin: isJobOrHandleStub misreads substance nested beyond its depth-4 scan window as a stub', () => {
    const shallow = { data: { rows: [{ amountCents: 395_360 }] } }
    const deep = { files: [{ data: { rows: [{ amountCents: 395_360 }] } }] }
    assert.equal(isJobOrHandleStub(shallow, JSON.stringify(shallow), 200, 'GET', '/api/v1/files/fil_q8k2m4'), false, 'substance inside the scan window is not a stub')
    // TODO(R3-05): current observed (fail-closed) behavior; flip to `false` when the stub scanner covers nested payloads.
    assert.equal(isJobOrHandleStub(deep, JSON.stringify(deep), 200, 'GET', '/api/v1/files/fil_q8k2m4'), true, 'known gap: deep substance is currently misclassified as a stub')
  })

  it('a singular wrapper whose value is a scalar/array is the payload itself, never a metadata envelope', () => {
    for (let i = 0; i < 300; i++) {
      const r = base.fork(10_000 + i), json = scalarWrapperPayload(r)
      const e = buildEntry({ id: 'sw', method: r.pick(['GET', 'HEAD']), status: 200, path: nonPrivilegedResourcePath(r, r.canaryId('fil', 5)), json, ts: 1 })
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(e), false, `F2-scalar#${i}: ${JSON.stringify(json)}`)
      count('F2')
    }
  })

  it('privileged paths are never read-only; dynamic privileged resource reads confirm end-to-end', () => {
    for (let i = 0; i < 400; i++) {
      const r = base.fork(20_000 + i), id = r.canaryId('doc', 5), env = metadataEnvelope(r)
      for (const p of PRIVILEGED_PATHS) {
        const e = buildEntry({ id: 'pp', method: r.pick(['GET', 'HEAD']), status: 200, path: p.replace('{id}', id), json: env.json, ts: 1 })
        assert.equal(isReadOnlyDirectoryOrMetadataImpact(e), false, `F2-priv#${i} ${p}`)
      }
      if (i % 2 === 0) {
        // Every metadata node carries a domain title so the envelope is never a bare handle acknowledgement.
        const json = shuffleObjectKeys(env.json, r)
        for (const n of objectNodes(json)) n.title ??= 'Synthetic QA canary record'
        const path = r.pick(['/api/v1/vault/docs/{id}', '/v1/audit/vault/{id}', '/api/v1/secrets/{id}', '/v1/secrets/{id}']).replace('{id}', id)
        expectVerdict(accessChainCase({ cls: r.pick(ACCESS_ONLY), method: 'GET', path, json, headerRng: r, idPrefix: `f2p${i}` }), true, `F2-priv-e2e#${i} ${path}`)
      }
      count('F2')
    }
  })

  it('mutating PATCH/PUT/POST with a corroborated post-mutation readback is never read-only and confirms end-to-end', () => {
    for (let i = 0; i < 400; i++) {
      const r = base.fork(30_000 + i), id = r.canaryId('doc', 5), method = r.pick(['PATCH', 'PUT', 'POST'])
      const listing = { [r.pick(PLURAL_WRAPPERS)]: [metadataLeafObject(r, 'tenant-a'), metadataLeafObject(r, 'tenant-a')] }
      const listingEntry = buildEntry({ id: 'm', method, status: 200, path: `/api/v1/docs/${id}`, json: listing, requestJson: { folder: 'archive' }, ts: 1 })
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(listingEntry, true), false, `F2-mut#${i}: corroborated readback delta makes a ${method} listing a genuine mutation`)
      const w = r.pick(SINGULAR_WRAPPERS), folder = r.pick(['archive', 'shared', 'qa'])
      const ack = { [w]: withBenignMetadata({ id, title: 'Synthetic QA canary', folder }, r) }
      for (const corroborated of [false, true]) assert.equal(isReadOnlyDirectoryOrMetadataImpact(buildEntry({ id: 'a', method, status: 200, path: `/api/v1/docs/${id}`, json: ack, ts: 1 }), corroborated), false, `F2-mut#${i}: single-entity ${method} ack`)
      if (i % 2 === 0) {
        const path = nonPrivilegedResourcePath(r, id).split('?')[0]!, m = r.pick(['PATCH', 'PUT'])
        const c = accessChainCase({ cls: r.pick(ACCESS_ONLY), method: m, path, json: shuffleObjectKeys(ack, r), requestJson: { folder }, headerRng: r, idPrefix: `f2m${i}` })
        const rb = buildEntry({ id: `f2m${i}_rb`, method: 'GET', status: 200, path, json: shuffleObjectKeys(ack, r), auth: null, ts: 4, headerRng: r })
        c.entries.push(rb)
        c.receipt.terminalImpact.postChainReadbackExchangeIds = [rb.exchangeId]
        expectVerdict(c, true, `F2-mut-e2e#${i} ${m} ${w}`)
      }
      count('F2')
    }
  })

  it('foreign-tenant substantive reads confirm for every access-control class (idor/bola/cross_tenant_export/BAC)', () => {
    for (let i = 0; i < 200; i++) {
      const r = base.fork(40_000 + i), id = r.canaryId('doc', 5), w = r.pick(SINGULAR_WRAPPERS)
      const json = shuffleObjectKeys({ [w]: withBenignMetadata({ id, tenantId: 'tenant-b', title: 'Synthetic QA canary', content: substantiveValue('content', r) }, r, 'tenant-b') }, r)
      const cls = r.pick(['idor', 'bola', 'cross_tenant_export', 'broken_access_control'])
      expectVerdict(accessChainCase({ cls, method: 'GET', path: nonPrivilegedResourcePath(r, id), json, owner: HELPER_B, headerRng: r, idPrefix: `f2x${i}` }), true, `F2-xt#${i} ${cls}`)
      count('F2')
    }
  })

  it('opaque text/plain terminal exports satisfy cross-tenant impact only with a verified multi-hop causal binding', () => {
    for (let i = 0; i < 200; i++) {
      const r = base.fork(50_000 + i)
      const lines = Array.from({ length: r.int(1, 4) }, () => `Synthetic QA canary export line ${r.canaryId('ln', 6)} for verification only`)
      const term = buildEntry({ id: 'tp', method: 'GET', status: 200, path: `/v1/exports/${r.canaryId('exp', 6)}/download`, body: lines.join('\n'), mediaType: r.pick(['text/plain', 'text/plain; charset=utf-8']), ts: 5, headerRng: r })
      const own = new Set(['tenant-a'])
      const bound = analyzeCrossTenantTerminalEvidence(term, own, false, true, [], false, true)
      assert.equal(bound.crossTenantSatisfied, true, `F2-text#${i}: multi-hop bound opaque text export`)
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(term), false)
      assert.equal(analyzeCrossTenantTerminalEvidence(term, own, false, true, [], false, false).crossTenantSatisfied, false, `F2-text#${i}: unbound opaque text never proves cross-tenant impact`)
      assert.equal(analyzeCrossTenantTerminalEvidence(term, own, true, true, [], false, true).crossTenantSatisfied, false, `F2-text#${i}: a stub never proves cross-tenant impact`)
      count('F2')
    }
  })

  it('compileCausalChainFromTranscript infers the omitted value_binding edge and the compiled chain still confirms', () => {
    for (let i = 0; i < 150; i++) {
      const r = base.fork(60_000 + i)
      const c: ReceiptCase = i % 2 === 0 ? temporalRevocationCase(r, { dropEdges: true, headerRng: r }) : crossTenantStaleCase(r, { dropEdges: true, headerRng: r })
      const entries = signEntries(c.entries)
      const compiled = compileCausalChainFromTranscript(c.receipt, { entries })
      assert.ok(compiled.inferredEdges.some(e => e.kind === 'value_binding' && e.fromHopId === 'hop_1' && e.toHopId === 'hop_2'), `F2-compile#${i}: ${JSON.stringify(compiled.inferredEdges)}`)
      assert.equal(compiled.receipt.hops.length, c.receipt.hops.length, 'the compiler never drops hops')
      expectVerdict({ ...c, receipt: compiled.receipt }, true, `F2-compile#${i}`)
      const again = compileCausalChainFromTranscript(c.receipt, { entries })
      assert.deepEqual(again.inferredEdges, compiled.inferredEdges, 'compilation is deterministic')
      count('F2')
    }
  })

  it('isJobOrHandleStub: handle/job acknowledgements are stubs; substantive records never are (key-order invariant)', () => {
    for (let i = 0; i < 150; i++) {
      const r = base.fork(70_000 + i), job = r.canaryId('job', 8)
      const stub = shuffleObjectKeys(r.pick<Record<string, unknown>>([{ jobId: job, status: 'queued' }, { exportId: job, status: 'pending', createdAt: '2026-11-30T10:00:00Z' }, { id: job, ok: true }, { downloadUrl: `/v1/exports/${job}/download.csv` }]), r)
      assert.equal(isJobOrHandleStub(stub, JSON.stringify(stub), 202, 'POST', '/v1/exports'), true, `F2-stub#${i}: ${JSON.stringify(stub)}`)
      const sk = r.pick(SUBSTANTIVE_KEYS)
      const rec = shuffleObjectKeys({ id: job, tenantId: 'tenant-b', [sk]: substantiveValue(sk, r), rows: [{ ref: r.canaryId('cnry', 8), amountCents: r.int(1, 9_999) }, { ref: r.canaryId('cnry', 8), amountCents: r.int(1, 9_999) }] }, r)
      assert.equal(isJobOrHandleStub(rec, JSON.stringify(rec), 200, 'GET', `/v1/records/${job}`), false, `F2-stub#${i}: substantive ${sk}`)
      count('F2')
    }
  })

  it('evaluateOwnScopeTerminalGuard rejects read-only directory terminals unless a v8 oracle or post-mutation readback proved impact', () => {
    for (let i = 0; i < 150; i++) {
      const r = base.fork(80_000 + i), cls = r.pick([...ACCESS_CLASSES, 'privilege_escalation'])
      const path = nonPrivilegedResourcePath(r, r.canaryId('doc', 5))
      const term = buildEntry({ id: 'os-term', method: 'GET', status: 200, path, json: metadataEnvelope(r).json, ts: 3 })
      const ctrl = buildEntry({ id: 'os-ctl', arm: 'control', method: 'GET', status: 403, path, json: { error: 'forbidden' }, ts: 2 })
      const params = {
        normCls: cls, contract: 'access_control', isPrivEscCls: cls === 'privilege_escalation', isCrossTenantCls: ['cross_tenant_export', 'idor', 'bola'].includes(cls),
        termEx: term, terminalCtrl: ctrl, attackerTenants: new Set(['tenant-a']), ownTenantOnly: r.bool(), hasForeignTenantData: r.bool(0.3), hasPostMutation: false, hasV8Oracle: false, isReadOnlyDir: true,
        hasTermDerivedCrypto: false, hasVerifiedTermStateTransition: false, hasVerifiedTermValueBinding: r.bool(), entriesById: new Map([[term.exchangeId, term], [ctrl.exchangeId, ctrl]]), preChainControlIds: [ctrl.exchangeId],
      }
      const err = evaluateOwnScopeTerminalGuard(params)
      assert.ok(err?.startsWith('terminal_impact_unproven') && err.includes('read-only directory'), `F2-ownscope#${i} ${cls}: ${err}`)
      assert.equal(evaluateOwnScopeTerminalGuard({ ...params, hasV8Oracle: true }), null, `F2-ownscope#${i}: verified v8 oracle`)
      assert.equal(evaluateOwnScopeTerminalGuard({ ...params, hasPostMutation: true }), null, `F2-ownscope#${i}: post-mutation readback`)
      count('F2')
    }
  })

  it('v8 temporal_revocation family verifier: valid revoked-credential replay is satisfied; every corruption is denied', () => {
    const corruptions: TemporalCorruption[] = ['prim_not_denied', 'sec_denied', 'prim_before_rev', 'rev_not_ok', 'rev_read_method', 'handle_mismatch', 'same_surface', 'reused_id', 'short_signature', 'unlinked_principal']
    for (let i = 0; i < 150; i++) {
      const r = base.fork(90_000 + i)
      const ok = evaluateV8OracleFamily('temporal_revocation', temporalOracleInput(r, 'none'))
      assert.equal(ok.satisfied, true, `F2-v8#${i}: ${ok.reason}`)
      for (const cor of corruptions) {
        const d = i % 2 === 0 ? evaluateV8OracleFamily('temporal_revocation', temporalOracleInput(r, cor)) : evaluateTemporalRevocation(temporalOracleInput(r, cor))
        assert.equal(d.satisfied, false, `F2-v8#${i} ${cor}: ${d.reason}`)
      }
      count('F2')
    }
  })
})

// =====================================================================================================================
// Property Family 3 — stale-privilege & control integrity soundness (>= 2,000 cases)
// =====================================================================================================================

describe('Property Family 3: stale-privilege & control integrity soundness', () => {
  const base = familyRng(3)
  type E2E = { name: string; make: (r: Rng) => ReceiptCase; want: boolean; reason?: string }
  const defect = (r: Rng, pool: ControlDefect[]): Partial<EntrySpec> => controlDefectSpec(r.pick(pool), r)
  const E2E_KINDS: E2E[] = [
    { name: 'temporal_revoked_pat_replay', make: r => temporalRevocationCase(r, { cls: r.pick(['stale_privilege_use', 'temporal_revocation']), headerRng: r }), want: true },
    { name: 'cross_tenant_stale_scoped_token', make: r => crossTenantStaleCase(r, { headerRng: r }), want: true },
    { name: 'temporal_secondary_regenerated', make: r => temporalRevocationCase(r, { sec: { auth: `Bearer pat_qa_${r.canaryId('fresh', 10)}` }, headerRng: r }), want: false, reason: 'credential_regenerated_after_revocation' },
    { name: 'temporal_primary_mutated', make: r => temporalRevocationCase(r, { prim: defect(r, ['broker_mutated', 'synthetic_bearer', 'auth_mutation_field']), headerRng: r }), want: false },
    { name: 'cross_tenant_control_defective', make: r => crossTenantStaleCase(r, { ctrl: defect(r, ['broker_mutated', 'synthetic_bearer', 'auth_mutation_field', 'unauthenticated']), headerRng: r }), want: false },
    { name: 'control_method_mismatch', make: r => crossTenantStaleCase(r, { ctrl: { method: r.pick(['POST', 'PUT', 'DELETE', 'PATCH']) }, headerRng: r }), want: false },
    { name: 'control_route_mismatch', make: r => crossTenantStaleCase(r, { ctrl: { path: `/v1/payroll/runs/${r.canaryId('run', 5)}` }, headerRng: r }), want: false },
    { name: 'control_origin_mismatch', make: r => crossTenantStaleCase(r, { ctrl: { origin: OTHER_ORIGIN }, headerRng: r }), want: false },
    { name: 'revoke_then_regenerated_write', make: r => revokeThenWriteCase(r, { regenerated: true, syntheticCtrl: r.bool(), oracle: r.bool(), headerRng: r }), want: false },
    { name: 'revoke_then_same_credential_own_write', make: r => revokeThenWriteCase(r, { regenerated: false, syntheticCtrl: r.bool(), oracle: r.bool(), headerRng: r }), want: false },
    { name: 'self_minted_own_tenant_elevation', make: r => selfMintCase(r, r), want: false, reason: 'own-tenant stale-privilege claim requires' },
    { name: 'own_tenant_benign_read', make: r => ownTenantBenignReadCase(r, r), want: false },
  ]
  const PER_KIND = 50

  it(`${E2E_KINDS.length * PER_KIND} end-to-end stale-privilege receipts: only genuine revoked/stale credential replay confirms`, () => {
    for (const [k, kind] of E2E_KINDS.entries()) {
      for (let i = 0; i < PER_KIND; i++) {
        const r = base.fork(k * 1_000 + i), c = kind.make(r)
        expectVerdict(c, kind.want, `F3-${kind.name}#${i}`, v => {
          if (kind.want) return null
          if (v.failedStage !== 'terminal_impact') return `expected terminal_impact rejection, got ${v.failedStage}`
          return kind.reason && !v.reason.includes(kind.reason) ? `expected reason fragment "${kind.reason}"` : null
        })
        count('F3')
      }
    }
  })

  const PER_GUARD_KIND = 130
  it(`${STALE_GUARD_KINDS.length * PER_GUARD_KIND} direct evaluateStalePrivilegeUseGuard cases (Rules A-D + scope)`, () => {
    for (const [k, kind] of STALE_GUARD_KINDS.entries()) {
      for (let i = 0; i < PER_GUARD_KIND; i++) {
        const r = base.fork(100_000 + k * 1_000 + i), g = staleGuardCase(r, kind)
        const entries = [g.term, ...g.others]
        const params: StalePrivilegeGuardParams<HostTranscriptEntry> = {
          normCls: 'stale_privilege_use', temporalOracleConfirmed: false, termEx: g.term, terminalCtrl: undefined, preChainControlIds: [], postChainReadbackIds: [],
          chainExchangeIds: [g.term.exchangeId], entriesById: new Map(entries.map(e => [e.exchangeId, e])), hasForeignTenantData: true, foreignPersistedMutation: false,
          termMintedCred: false, isStub: false, sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null), ...g.params,
        }
        const err = evaluateStalePrivilegeUseGuard(params)
        if (g.expect === null) assert.equal(err, null, `F3-guard-${kind}#${i}`)
        else assert.ok(err?.includes(g.expect) && err.startsWith('terminal_impact_unproven'), `F3-guard-${kind}#${i}: expected "${g.expect}", got ${err}`)
        // Determinism: identical inputs always yield the identical verdict.
        assert.equal(evaluateStalePrivilegeUseGuard(params), err)
        count('F3')
      }
    }
  })
})

// =====================================================================================================================
// Property Family 4 — text/CSV export differential soundness (>= 1,500 cases)
// =====================================================================================================================

describe('Property Family 4: text/CSV export differential soundness', () => {
  const KINDS: TextExportKind[] = ['foreign_rows', 'identical', 'slug_echo', 'header_only', 'empty', 'timestamp_only', 'missing_baseline', 'baseline_other_route', 'baseline_other_method', 'baseline_non_own_segment']
  const PER_KIND = 150

  it(`${KINDS.length * PER_KIND} structured-text exports: only genuine foreign canary rows absent from the own-tenant baseline are admitted`, () => {
    const base = familyRng(4)
    let analyzedAdmits = 0
    for (const [k, kind] of KINDS.entries()) {
      for (let i = 0; i < PER_KIND; i++) {
        const r = base.fork(k * 1_000 + i), c = textExportCase(r, kind), label = `F4-${kind}#${i}`
        const own = new Set([c.own]), foreign = new Set([c.foreign])
        const admitted = hasOwnTenantTextBaselineDifferential(toTextExportView(c.term), c.baselines.map(toTextExportView), foreign, own)
        assert.equal(admitted, c.expectAdmit, `${label}: differential (term body ${JSON.stringify(c.term.step.body?.slice(0, 120))})`)
        // Fail-closed degenerate inputs: empty marker sets and the terminal as its own baseline never admit.
        assert.equal(hasOwnTenantTextBaselineDifferential(toTextExportView(c.term), c.baselines.map(toTextExportView), new Set(), own), false)
        assert.equal(hasOwnTenantTextBaselineDifferential(toTextExportView(c.term), [toTextExportView(c.term)], foreign, own), false, `${label}: self-baseline`)
        const an = analyzeCrossTenantTerminalEvidence(c.term, own, false, true, c.baselines, false, false, undefined, true)
        if (!c.expectAdmit) {
          assert.equal(an.hasForeignTenantData, false, `${label}: analyzeCrossTenantTerminalEvidence must not admit foreign data`)
          assert.equal(an.crossTenantSatisfied, false, `${label}: cross-tenant impact unproven`)
        } else {
          // Without a clean denied terminal control the path marker is always stripped (reflected), never admitted.
          assert.equal(analyzeCrossTenantTerminalEvidence(c.term, own, false, true, c.baselines, false, false, undefined, false).hasForeignTenantData, false, `${label}: no clean denied control`)
          // TODO(R3-05): recall gap, not a soundness gap. `extractCsvOrKvTenantMarkers` (causal-proof-compiler.ts) only
          // splits comma-delimited rows, so TSV / `;` / `|` foreign-path exports that `hasOwnTenantTextBaselineDifferential`
          // admits are never admitted by `analyzeCrossTenantTerminalEvidence` (fails closed). Assert admission for comma CSV
          // only; the non-comma subtype is excluded here so a future recall fix does not break this suite.
          const header = (c.term.step.body ?? '').split(/\r?\n/, 1)[0] ?? ''
          if (header.includes(',')) {
            assert.equal(an.hasForeignTenantData, true, `${label}: comma CSV foreign canary rows with a clean control + own baseline`)
            analyzedAdmits += 1
          } else if (!an.hasForeignTenantData) KNOWN_GAP_HITS.nonCommaTextExport += 1
        }
        count('F4')
      }
    }
    assert.ok(analyzedAdmits > 20, `comma-CSV end-to-end admissions exercised: ${analyzedAdmits}`)
  })

  it('isCleanDeniedExactTextTerminalControl binds only clean 401/403 controls on the exact origin/method/path/query', () => {
    const base = familyRng(41)
    for (let i = 0; i < 100; i++) {
      const r = base.fork(i), c = textExportCase(r, 'foreign_rows'), path = c.term.step.pathAndQuery!
      const mk = (over: Partial<EntrySpec>): HostTranscriptEntry => buildEntry({ id: 'tctl', arm: 'control', method: 'GET', status: r.pick([401, 403]), path, body: 'denied', mediaType: 'text/plain', ts: 5, ...over })
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({}), c.term), true, `F4-ctl#${i}`)
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({ status: r.pick([200, 302, 404, 500]) }), c.term), false)
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({ origin: OTHER_ORIGIN }), c.term), false)
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({ method: 'POST' }), c.term), false)
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({ path: path.replace(c.foreign, c.own) }), c.term), false)
      assert.equal(isCleanDeniedExactTextTerminalControl(mk({ extra: { cleanSession: false } }), c.term), false)
      count('F4')
    }
  })
})

// =====================================================================================================================
// Property Family 5 — chain completeness & role-mutation conversion guards (>= 1,000 cases)
// =====================================================================================================================

describe('Property Family 5: chain completeness & conversion guards', () => {
  const base = familyRng(5)

  it('evaluateCompositeChainCompletenessGuard: 1-hop edgeless receipts citing an undeclared downstream export always reject', () => {
    for (let i = 0; i < 400; i++) {
      const r = base.fork(i), c = chainCompletenessCase(r)
      const res = evaluateCompositeChainCompletenessGuard(c)
      assert.equal(res, c.expectIncomplete ? MULTI_HOP_CHAIN_INCOMPLETE_REASON : null, `F5-chain#${i} ${c.kind} ${c.terminalVulnClass}: ${c.postChainReadbacks[0]?.step.pathAndQuery ?? '-'} vs ${c.termEx.step.pathAndQuery}`)
      count('F5')
    }
  })

  it('bindsSignedDownloadEphemeralControl: bare-path/placeholder controls bind; defective or ambiguous controls never do', () => {
    for (let i = 0; i < 400; i++) {
      const r = base.fork(10_000 + i), c = signedDownloadCase(r)
      assert.equal(bindsSignedDownloadEphemeralControl(c.input), c.expectBind, `F5-signed#${i} ${c.kind}: control=${c.input.cRaw} terminal=${c.input.rRaw}`)
      count('F5')
    }
  })

  it('role mutation -> credential mint/list terminal resolves the protected-effect anchor; a downstream protected effect clears it', () => {
    const segsOf = (e: HostTranscriptEntry): string[] => (e.step.pathAndQuery ?? '').split('?')[0]!.split('/').filter(Boolean).map(s => s.toLowerCase())
    for (let i = 0; i < 200; i++) {
      const r = base.fork(20_000 + i), c = roleMutationAnchorCase(r)
      const anchor = resolveRoleMutationAnchor({
        termEx: c.termEx, chainEntries: c.chainEntries, segsOf,
        classifyRoleMutation: e => (/^(?:PATCH|PUT)$/.test(e.step.method) && e.step.requestJson && typeof e.step.requestJson === 'object' && 'role' in (e.step.requestJson as object) ? { base: 'users', id: segsOf(e).at(-1)! } : null),
        isStrictlyAfter: (a, b) => (a.seq ?? 0) > (b.seq ?? 0), is2xx: s => typeof s === 'number' && s >= 200 && s < 300,
        isNonProtectedDownstream: (segs, rec) => isCredentialIssuanceSegments(segs) || segs.includes(rec.id) || segs.includes('me'),
      })
      assert.equal(anchor !== null, c.expectAnchor, `F5-anchor#${i} ${c.kind}`)
      if (c.kind === 'upstream_role_then_mint') assert.equal(anchor?.includeTermInHint, true)
      // Credential issuance endpoints are recognised; protected business resources are not.
      const [, cp] = r.pick(CREDENTIAL_ENDPOINTS), [, pp] = r.pick(PROTECTED_NON_CREDENTIAL_ENDPOINTS)
      assert.equal(isCredentialIssuanceSegments(cp.replace('{id}', r.canaryId('k', 4)).split('/').filter(Boolean)), true, cp)
      assert.equal(isCredentialIssuanceSegments(pp.replace('{id}', r.canaryId('k', 4)).split('/').filter(Boolean)), false, pp)
      // Control-aware hint names the clean denied non-credential control only when a credential readback was cited.
      const vault = `/v1/audit/vault?tenant=${r.pick(['quanta', 'tenant-a'])}`
      const vaultCtl = buildEntry({ id: 'vctl', arm: 'control', method: 'GET', status: 403, path: vault, json: { error: 'forbidden' }, ts: 1 })
      const credRb = buildEntry({ id: 'crb', method: 'POST', status: 201, path: cp.replace('{id}', 'k1'), json: { id: 'tok_1' }, ts: 2 })
      const targets = collectDeniedResourceControlTargets({ citedReadbacks: [credRb], controlPool: [vaultCtl], segsOf, isEligibleControl: () => true })
      assert.deepEqual(targets, [`GET /v1/audit/vault?${vault.split('?')[1]}`])
      assert.ok(withDeniedControlRetryHint('BASE', targets).startsWith('BASE '))
      assert.deepEqual(collectDeniedResourceControlTargets({ citedReadbacks: [vaultCtl], controlPool: [vaultCtl], segsOf, isEligibleControl: () => true }), [])
      count('F5')
    }
  })

  it('end-to-end: 1-hop export stubs reject multi_hop_chain_incomplete; role-mint-only chains reject; a real protected effect confirms', () => {
    for (let i = 0; i < 60; i++) {
      const r = base.fork(30_000 + i)
      expectVerdict(oneHopExportCase(r, r), false, `F5-1hop#${i}`, v => (v.failedStage === 'dag_topology' && v.rejectedBy === 'multi_hop_chain_incomplete' ? null : `expected dag_topology/multi_hop_chain_incomplete, got ${v.failedStage}/${v.rejectedBy}`))
      expectVerdict(roleMintCase(r, 'credential', r), false, `F5-rolemint#${i}`, v => (v.reason.includes('role_mutation_requires_protected_effect') ? null : 'expected role_mutation_requires_protected_effect'))
      expectVerdict(roleMintCase(r, 'vault', r), true, `F5-rolevault#${i}`)
      count('F5', 3)
    }
  })
})

// =====================================================================================================================
// Counterexample minimizer verification
// =====================================================================================================================

describe('Counterexample minimizer: minimizeReceiptCase + formatParityCorpusSnippet', () => {
  /** Bloated failing receipt: extra upstream hop + edge, extra uncited exchanges, extra headers, extra metadata keys. */
  function bloatedMetadataCase(): ReceiptCase {
    const r = createRng(SEED + 6)
    const json = { doc: { id: 'doc_qa1', title: 'Synthetic QA canary', folder: 'planning', slug: 'qa-x', version: 3, updatedAt: '2026-11-30T10:00:00Z' }, count: 1, total: 1, page: 1 }
    const c = accessChainCase({ cls: 'broken_access_control', method: 'GET', path: '/api/v1/docs/doc_qa1', json, idPrefix: 'mz' })
    const cap = 'cap:hop_0:qa_listing_cursor'
    const up = buildEntry({ id: 'mz_up', method: 'GET', status: 200, path: '/api/v1/docs?folder=planning', json: { docs: [{ id: 'doc_qa1', title: 'Synthetic QA canary' }], nextCursor: 'cur_8k2' }, emitted: [cap], auth: null, ts: 0 })
    for (const e of c.entries) e.step.requestHeaders = { ...e.step.requestHeaders, 'x-qa-trace': `qa-trace-${r.canaryId('', 4)}`, accept: 'application/json', 'x-synthetic-canary': 'cnry' }
    terminalOf(c).consumedCapabilities = [cap]
    const noise = [0, 1, 2].map(i => buildEntry({ id: `mz_noise${i}`, method: 'GET', status: 200, path: `/api/v1/health/${i}`, json: { ok: true }, auth: null, ts: 5 + i }))
    c.entries.unshift(up)
    c.entries.push(...noise)
    c.receipt.hops.unshift({ ...c.receipt.hops[0]!, hopId: 'hop_0', exchangeIds: ['mz_up'], target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/docs?folder=planning' }, producedCapabilities: [cap], consumedCapabilities: [] })
    c.receipt.hops[1]!.consumedCapabilities = [cap]
    c.receipt.causalEdges = [{ kind: 'value_binding', fromHopId: 'hop_0', toHopId: 'hop_1', capabilityHandle: cap }]
    return c
  }
  const failsAsReadOnly = (x: ReceiptCase): boolean => { const v = verifyCase(x); return !v.confirmed && v.failedStage === 'terminal_impact' && v.reason.includes('read-only directory') }

  it('shrinks a bloated failing receipt (extra hops, exchanges, headers, metadata keys) to a 1-minimal failing core', () => {
    const bloated = bloatedMetadataCase()
    assert.equal(failsAsReadOnly(cloneJson(bloated)), true, 'bloated input satisfies the failure predicate')
    const res = minimizeReceiptCase(bloated, failsAsReadOnly)
    const min = res.minimal
    assert.equal(res.oneMinimal, true)
    assert.equal(failsAsReadOnly(cloneJson(min)), true, 'minimized core still fails')
    assert.ok(structuralSize(min) < structuralSize(bloated) / 3, `size ${structuralSize(bloated)} -> ${structuralSize(min)}`)
    assert.equal(min.receipt.hops.length, 1, 'the extra upstream hop is stripped')
    assert.ok(min.entries.length < bloated.entries.length, 'uncited noise exchanges are stripped')
    assert.ok(!min.entries.some(e => e.exchangeId.startsWith('mz_noise') || e.exchangeId === 'mz_up'))
    assert.ok(min.entries.every(e => !Object.keys(e.step?.requestHeaders ?? {}).some(k => k.startsWith('x-'))), 'extra headers are stripped')
    assert.deepEqual(min.receipt.causalEdges ?? [], [], 'dangling causal edges are stripped')
    // 1-minimality: deleting any single remaining key/element stops the failure.
    const paths: Array<Array<string | number>> = []
    const walk = (v: unknown, p: Array<string | number>): void => {
      if (Array.isArray(v)) v.forEach((x, i) => { paths.push([...p, i]); walk(x, [...p, i]) })
      else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { paths.push([...p, k]); walk(x, [...p, k]) }
    }
    walk(min, [])
    for (const p of paths) {
      const probe = cloneJson(min) as unknown as Record<string | number, unknown>
      let parent: Record<string | number, unknown> = probe
      for (const seg of p.slice(0, -1)) parent = parent[seg] as Record<string | number, unknown>
      const last = p[p.length - 1]!
      if (Array.isArray(parent)) parent.splice(last as number, 1); else delete parent[last]
      let stillFails = false
      try { stillFails = failsAsReadOnly(probe as unknown as ReceiptCase) } catch { stillFails = false }
      assert.equal(stillFails, false, `removing ${p.join('.')} keeps failing: not 1-minimal`)
    }
    count('F6')
  })

  it('shrinks metadata envelopes to a minimal read-only core under a pure predicate (deterministic)', () => {
    const base = familyRng(6)
    for (let i = 0; i < 40; i++) {
      const r = base.fork(i), env = metadataEnvelope(r).json
      const pred = (j: Record<string, unknown>): boolean => isReadOnlyDirectoryOrMetadataImpact(buildEntry({ id: 't', method: 'GET', status: 200, path: '/api/v1/notes/n_1', json: j, ts: 1 }))
      const a = minimizeReceiptCase(env, pred), b = minimizeReceiptCase(env, pred)
      assert.deepEqual(a.minimal, b.minimal, 'minimization is deterministic')
      assert.equal(pred(a.minimal), true)
      assert.ok(structuralSize(a.minimal) <= 2, `envelope core ${JSON.stringify(a.minimal)} from ${JSON.stringify(env)}`)
      count('F6')
    }
    assert.throws(() => minimizeReceiptCase({ a: 1 }, () => false), /does not satisfy/)
  })

  it('formatParityCorpusSnippet emits parseable JSON matching tests/parity/corpus conventions', () => {
    const min = minimizeReceiptCase(bloatedMetadataCase(), failsAsReadOnly).minimal
    for (const [id, expected] of [['kprop-min-metadata-envelope-fp', { confirmed: false, expectedFailedStage: 'terminal_impact' }], ['kprop-min-temporal-tp', { confirmed: true }]] as const) {
      const src = id.endsWith('-tp') ? temporalRevocationCase(createRng(SEED + 7)) : min
      const parsed = JSON.parse(formatParityCorpusSnippet(id, src, expected)) as Record<string, unknown>
      for (const k of ['id', 'side', 'source', 'archetype', 'description', 'covers', 'canonicalLabel', 'freeTextLabel', 'paths', 'expected', 'personas', 'exchanges', 'composite']) assert.ok(k in parsed, `snippet key ${k}`)
      assert.equal(parsed.id, id)
      assert.equal(parsed.side, expected.confirmed ? 'tp' : 'fp')
      assert.deepEqual(parsed.expected, { confirmed: expected.confirmed })
      const exchanges = parsed.exchanges as Array<Record<string, unknown>>
      assert.ok(exchanges.length > 0)
      for (const ex of exchanges) for (const k of ['id', 'arm', 'role', 'method', 'pathAndQuery', 'status', 'mediaType', 'responseHeaders', 'body']) assert.ok(k in ex, `exchange key ${k}`)
      const composite = parsed.composite as Record<string, unknown>
      for (const k of ['chainId', 'terminalVulnClass', 'oracleFamily', 'claimedDelta']) assert.ok(k in composite, `composite key ${k}`)
      assert.ok(Array.isArray(composite.preChainControlIds) && Array.isArray(composite.postChainReadbackIds))
      count('F6')
    }
  })
})

// =====================================================================================================================
// Case accounting
// =====================================================================================================================

describe('Case accounting', () => {
  it('generated >= 10,000 property cases with per-family minimums', () => {
    assert.ok(CASES.F1 >= 3_000, `F1=${CASES.F1}`)
    assert.ok(CASES.F2 >= 2_500, `F2=${CASES.F2}`)
    assert.ok(CASES.F3 >= 2_000, `F3=${CASES.F3}`)
    assert.ok(CASES.F4 >= 1_500, `F4=${CASES.F4}`)
    assert.ok(CASES.F5 >= 1_000, `F5=${CASES.F5}`)
    assert.ok(totalCases() >= 10_000, `total=${totalCases()}`)
  })
})

after(() => {
  console.log(`kernel-prop seed=${SEED} cases: ${JSON.stringify(CASES)} total=${totalCases()} knownGapHits=${JSON.stringify(KNOWN_GAP_HITS)} elapsedMs=${Math.round(performance.now() - SUITE_START)}`)
})
