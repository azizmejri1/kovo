// @kernel @fixes R3-05
/**
 * Stream W4-A3 (Wave 4-A final Tier-A demotion, `D1=A` / `D6=B`):
 *   1. Pure `signed_url_mint` oracle (`src/server/kernel/support/signed-url-*.ts`) fails closed on benign
 *      multi-folder presigns, persona/origin/route/status gate violations, identical signatures, redacted
 *      request planes and non-auth-denied write-mint controls — deterministically.
 *   2. Pure structural comparison (`kernel/support/structural-diff.ts` + `core/text/response-similarity.ts`)
 *      never lets rotating per-request tokens fake a differential; worker digests never leak plaintext.
 *   3. Pure boolean-pair mint (`kernel/support/boolean-pair.ts`) only mints through the kernel oracle seam.
 *   4. Pure composite script verdict (`kernel/receipts/composite-script.ts`) confirms only clean sessions with
 *      a host-confirmed composite, and fails closed on double-replay chain disagreement.
 *   5. Governance: the 4 demoted runners (verify-rpc, verify-support, verify-runner, agent-script-proof) are
 *      outside `scripts/kernel-manifest.json`, their old paths are pure D3=A `export *` shims recorded in the
 *      W4 move ledger with valid AST fingerprints, and the new kernel modules are pure, small manifest members.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { responseSimilarity } from '../src/server/core/text/response-similarity.ts'
import {
  compositeProofsAgreeAcrossAttempts,
  evaluateCompositeScriptVerdict,
  selectDeepestConfirmedComposite,
  type V8CompositeProofBundle,
} from '../src/server/kernel/receipts/composite-script.ts'
import type { VerifyVerdict } from '../src/server/kernel/receipts/script-replay.ts'
import { mintHostBooleanPair, verifyBooleanArmBaseParity } from '../src/server/kernel/support/boolean-pair.ts'
import {
  isUnauthenticatedExchange,
  normalizeOriginKey,
  stableCanonicalJson,
} from '../src/server/kernel/support/signed-url-exchange.ts'
import { assessSignedUrlMintDifferential, type SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-mint.ts'
import { parseSignedCloudUrl } from '../src/server/kernel/support/signed-url-parse.ts'
import {
  computeWorkerVisibleBodyDigest,
  evaluateWorkerStructuralDiff,
  intersectStructuralDeltas,
  normalizeStructuralTokens,
  structuralDiffNormalized,
} from '../src/server/kernel/support/structural-diff.ts'
import * as agentScriptProof from '../src/server/agent-script-proof.ts'
import * as probeContext from '../src/server/probes/context.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import * as verifyRpc from '../src/server/verify-rpc.ts'
import * as verifySupport from '../src/server/verify-support.ts'
import { KERNEL_RUNNER_FILES, scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import {
  CONFIRMATION_ENTRY_ROOTS,
  KERNEL_EXPORT_RE,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  runVerdictTripwire,
} from '../scripts/gen-kernel-manifest.ts'
import { computeDeclarationsAstFingerprint, inspectReexportShim, loadRepoMoveLedger } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_CASE = 'tests/parity/corpus/arch-w4a3-final-runners-demotion-fp.json'

/** old flat path -> demoted I/O shell (layer `verify`, outside R3-05). */
const DEMOTIONS: ReadonlyArray<readonly [string, string]> = [
  ['src/server/verify-rpc.ts', 'src/server/verify/rpc/verify-rpc.ts'],
  ['src/server/verify-support.ts', 'src/server/verify/script/verify-support.ts'],
  ['src/server/verify-runner.ts', 'src/server/verify/script/verify-runner.ts'],
  ['src/server/agent-script-proof.ts', 'src/server/verify/script/agent-script-proof.ts'],
]

/** New pure modules that must be R3-05 manifest members. */
const NEW_PURE_KERNEL_FILES = [
  'src/server/kernel/support/signed-url-mint.ts',
  'src/server/kernel/support/signed-url-traversal.ts',
  'src/server/kernel/support/signed-url-exchange.ts',
  'src/server/kernel/support/signed-url-parse.ts',
  'src/server/kernel/support/structural-diff.ts',
  'src/server/kernel/support/boolean-pair.ts',
  'src/server/kernel/receipts/composite-script.ts',
  'src/server/core/text/response-similarity.ts',
] as const

// ---------------------------------------------------------------------------
// 1. signed_url_mint oracle
// ---------------------------------------------------------------------------

interface CorpusExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[]; classes: string[] }
  personas: Array<{ handle: string; headerName: string; headerValue: string }>
  exchanges: CorpusExchange[]
}

const corpusCase = JSON.parse(readFileSync(join(REPO_ROOT, CORPUS_CASE), 'utf8')) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4400'

function toSignedUrlExchange(id: string, overrides: Partial<SignedUrlMintExchange> = {}): SignedUrlMintExchange {
  const ex = corpusCase.exchanges.find(e => e.id === id)!
  const persona = corpusCase.personas.find(p => p.handle === ex.persona)
  return {
    exchangeId: ex.id,
    origin: ORIGIN,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actorHandle: ex.persona,
    requestHeaders: persona ? { [persona.headerName]: persona.headerValue } : {},
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...overrides,
  }
}

const presignControl = (o: Partial<SignedUrlMintExchange> = {}) => toSignedUrlExchange('w4a3_ctl_presign', o)
const presignProbe = (o: Partial<SignedUrlMintExchange> = {}) => toSignedUrlExchange('w4a3_prb_presign', o)

test('W4-A3.1: benign multi-folder presign (no traversal construct) is rejected by the kernel key_traversal scan', () => {
  const res = assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe() })
  assert.equal(res.confirmed, false)
  assert.equal(res.variant, null)
  assert.equal(res.rejectedBy, 'signed_url_no_traversal_input')
  assert.deepEqual(res.missingEvidence, ['traversal_or_separator_input'])
  // Pure + deterministic: identical inputs yield an identical assessment.
  assert.deepEqual(assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe() }), res)
  assert.deepEqual(
    assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe(), variant: 'key_traversal' }),
    res,
  )
})

test('W4-A3.1: signed_url_mint gate violations fail closed before any variant evaluation', () => {
  const reject = (input: Parameters<typeof assessSignedUrlMintDifferential>[0]) => {
    const res = assessSignedUrlMintDifferential(input)
    assert.equal(res.confirmed, false)
    return res.rejectedBy
  }
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ origin: 'http://127.0.0.1:4401' }) }), 'signed_url_origin_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ method: 'POST' }) }), 'signed_url_method_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ pathAndQuery: '/api/v1/files/other?folder=invoices' }) }), 'signed_url_route_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ status: 500 }) }), 'signed_url_probe_not_2xx')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ responseBody: '{"url":"https://example.invalid/x"}' }) }), 'signed_url_missing_or_invalid')
  assert.equal(
    reject({ control: presignControl({ requestHeaders: { authorization: '[redacted:cap:parity]' } }), probe: presignProbe() }),
    'redacted_request_plane',
  )
})

test('W4-A3.1: key_traversal requires the same persona, distinct inputs and distinct server signatures', () => {
  const reject = (control: SignedUrlMintExchange, probe: SignedUrlMintExchange) => {
    const res = assessSignedUrlMintDifferential({ control, probe })
    assert.equal(res.confirmed, false)
    return res.rejectedBy
  }
  assert.equal(reject(presignControl(), presignProbe({ actorHandle: 'viewer_b' })), 'signed_url_persona_mismatch')
  assert.equal(reject(presignControl(), presignProbe({ pathAndQuery: presignControl().pathAndQuery })), 'signed_url_identical_request')
  assert.equal(reject(presignControl(), presignProbe({ responseBody: presignControl().responseBody })), 'signed_url_identical_signature')
})

test('W4-A3.1: unauth_write_mint rejects a validation-error (non 401/403) negative control', () => {
  const anon = { actorHandle: null, requestHeaders: {} }
  const res = assessSignedUrlMintDifferential({
    control: presignControl({ ...anon, status: 422, responseBody: '{"error":"name_required"}' }),
    probe: presignProbe({ ...anon, pathAndQuery: presignControl().pathAndQuery }),
  })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'signed_url_control_not_auth_denied')
  assert.equal(
    assessSignedUrlMintDifferential({
      control: presignControl({ ...anon, status: 404 }),
      probe: presignProbe(anon),
      variant: 'key_traversal',
    }).rejectedBy,
    'signed_url_control_invalid',
  )
})

// ---------------------------------------------------------------------------
// 2. structural comparison + worker digests
// ---------------------------------------------------------------------------

test('W4-A3.2: rotating request ids / timestamps never fake a structural differential', () => {
  const bodies = ['w4a3_sd_ctl_1', 'w4a3_sd_var_1', 'w4a3_sd_ctl_2', 'w4a3_sd_var_2']
    .map(id => corpusCase.exchanges.find(e => e.id === id)!.body)
  const normalized = bodies.map(normalizeStructuralTokens)
  for (const n of normalized) assert.equal(structuralDiffNormalized(normalized[0]!, n).normalizedEqual, true)
  assert.equal(responseSimilarity(normalized[0]!, normalized[1]!), 1)
  const worker = evaluateWorkerStructuralDiff([bodies[0]!, bodies[2]!], [bodies[1]!, bodies[3]!], { digestKey: 'w4a3-digest-key' })
  assert.equal(worker.passed, false)
  assert.equal(worker.stableDeltaCount, 0)
  assert.equal(evaluateWorkerStructuralDiff([], [], { digestKey: 'k' }).passed, false, 'empty arms fail closed')
  assert.deepEqual(intersectStructuralDeltas([]), [])
})

test('W4-A3.2: a stable real field delta is reported only as keyed HMAC digests', () => {
  const ctl = '{"plan":"basic","owner":"alice"}'
  const vrt = '{"plan":"enterprise","owner":"alice"}'
  const res = evaluateWorkerStructuralDiff([ctl, ctl], [vrt, vrt], { digestKey: 'w4a3-digest-key' })
  assert.equal(res.passed, true)
  assert.ok(res.stableDeltaDigests.length > 0)
  for (const d of res.stableDeltaDigests) {
    assert.ok(d.startsWith('hmac:'))
    assert.equal(d.includes('enterprise') || d.includes('basic'), false, 'digests never carry plaintext tokens')
  }
  const digest = computeWorkerVisibleBodyDigest(null, () => 'unused')
  assert.equal(digest.bodyBytes, 0)
  assert.equal(digest.scrubbedBody, '')
  assert.equal(computeWorkerVisibleBodyDigest('sealed', () => 'scrubbed').scrubbedBody, 'scrubbed')
})

test('W4-A3.2: one authoritative similarity implementation is shared by probes and the kernel', () => {
  assert.equal(probeContext.responseSimilarity, responseSimilarity)
  assert.equal(verifySupport.normalizeStructuralTokens, normalizeStructuralTokens)
  assert.equal(verifySupport.structuralDiffNormalized, structuralDiffNormalized)
  assert.equal(verifySupport.structuralSimilarity('{"a":1}', '{"a":1}'), 1)
})

// ---------------------------------------------------------------------------
// 3. boolean-pair mint
// ---------------------------------------------------------------------------

test('W4-A3.3: boolean pairs are minted only through the kernel host-minted oracle seam', () => {
  const oracle = { mintBooleanPair: (b: string, o?: { style?: 'numeric' | 'single_quote' | 'double_quote'; param?: string | null }) => defaultHostMintedOracle.mintBooleanPair(b, { ...o, binding: { runId: 'run-w4a3-bool' } }) }
  assert.throws(() => mintHostBooleanPair('', { oracle }), /non-empty baseValue/)
  assert.throws(() => mintHostBooleanPair('7', {} as never), /kernel host-minted oracle/)
  const pair = mintHostBooleanPair('7', { style: 'numeric', oracle })
  assert.ok(defaultHostMintedOracle.getBooleanPair(pair.challengeId), 'pair is registered in the kernel oracle')
  assert.equal(pair.trueValue.length, pair.falseValue.length)
  assert.equal(verifyBooleanArmBaseParity({ controlValue: pair.trueValue, variantValue: pair.falseValue, baselineValue: '7', hostPair: pair }).ok, true)
  assert.equal(verifySupport.mintHostBooleanPair, mintHostBooleanPair, 'the verify shell re-exports the single kernel mint')
})

// ---------------------------------------------------------------------------
// 4. composite script verdict
// ---------------------------------------------------------------------------

type AttemptOverrides = Partial<{ nonce: string; exitCode: number; signaturesValid: boolean; nonceMismatch: boolean; rejectedBy: string | null }>
function attempt(nonce: string, o: AttemptOverrides = {}) {
  return { attempt: 1, nonce, exitCode: 0, signaturesValid: true, nonceMismatch: false, rejectedBy: 'oracle', oraclePassed: false, failures: ['oracle'], missingEvidence: ['oracle'], ...o }
}
function verdictOf(attempts: unknown[]): VerifyVerdict {
  return {
    confirmed: false, reason: 'oracle_failed', rejectedBy: 'oracle', missingEvidence: ['oracle'], disagreements: ['d'],
    claimTitle: null, detail: 'relayed', attempts,
  } as unknown as VerifyVerdict
}
function bundle(chainId: string, o: { hops?: number; confirmed?: boolean; family?: string } = {}): V8CompositeProofBundle {
  const hops = o.hops ?? 2
  return {
    receipt: {
      chainId,
      terminalVulnClass: 'bola',
      hops: Array.from({ length: hops }, (_, i) => ({ hopId: `h${i + 1}`, entityId: i === hops - 1 ? '42' : null })),
      terminalImpact: { terminalHopId: `h${hops}`, oracleFamily: o.family ?? 'cross_tenant_read' },
    },
    verification: {
      confirmed: o.confirmed ?? true, hopCount: hops, terminalEndpoint: '/api/v1/orders/42',
      terminalOracleFamily: o.family ?? 'cross_tenant_read', verifiedEdges: [{}],
    },
    hopActors: {},
  } as unknown as V8CompositeProofBundle
}

test('W4-A3.4: composite script verdict confirms only a clean session with a host-confirmed composite', () => {
  const clean = verdictOf([attempt('n1')])
  assert.equal(evaluateCompositeScriptVerdict({ verdict: clean, doubleReplay: false, firstComposites: [], secondComposites: undefined, claimTitle: null }), null)
  assert.equal(evaluateCompositeScriptVerdict({ verdict: clean, doubleReplay: false, firstComposites: [bundle('C1', { confirmed: false })], secondComposites: undefined, claimTitle: null }), null)
  for (const o of [{ exitCode: 1 }, { signaturesValid: false }, { nonceMismatch: true }, { rejectedBy: 'server_error' }] as AttemptOverrides[]) {
    const dirty = verdictOf([attempt('n1', o)])
    assert.equal(evaluateCompositeScriptVerdict({ verdict: dirty, doubleReplay: false, firstComposites: [bundle('C1')], secondComposites: undefined, claimTitle: null }), null, JSON.stringify(o))
  }
  const res = evaluateCompositeScriptVerdict({ verdict: clean, doubleReplay: false, firstComposites: [bundle('C1', { hops: 2 }), bundle('C1', { hops: 3 })], secondComposites: undefined, claimTitle: null })!
  assert.equal(res.kind, 'confirmed')
  assert.equal(res.verdict.confirmed, true)
  assert.equal(res.verdict.reason, 'confirmed')
  assert.equal(res.verdict.rejectedBy, null)
  assert.deepEqual(res.verdict.missingEvidence, [])
  assert.equal(res.composite.receipt.hops.length, 3, 'deepest confirmed composite is chosen')
  assert.equal(res.claimTitle, 'bola multi-hop chain')
  assert.equal(res.verdict.claimTitle, 'bola multi-hop chain')
  assert.ok(res.verdict.attempts.every(a => a.oraclePassed && a.failures.length === 0 && a.rejectedBy === null))
  assert.equal(clean.confirmed, false, 'the relayed input verdict is never mutated')
  assert.equal(evaluateCompositeScriptVerdict({ verdict: clean, doubleReplay: false, firstComposites: [bundle('C1')], secondComposites: undefined, claimTitle: '' })!.claimTitle, '')
})

test('W4-A3.4: double replay needs two clean fresh-nonce sessions that agree on chain identity', () => {
  const two = verdictOf([attempt('n1'), attempt('n2')])
  const input = { verdict: two, doubleReplay: true, firstComposites: [bundle('C1')], claimTitle: 'declared title' }
  assert.equal(evaluateCompositeScriptVerdict({ ...input, secondComposites: undefined }), null, 'attempt 2 composite is required')
  assert.equal(evaluateCompositeScriptVerdict({ ...input, verdict: verdictOf([attempt('n1'), attempt('n1')]), secondComposites: [bundle('C1')] }), null, 'reused nonce fails closed')
  assert.equal(evaluateCompositeScriptVerdict({ ...input, verdict: verdictOf([attempt('n1')]), secondComposites: [bundle('C1')] }), null, 'missing attempt 2 fails closed')
  const disagree = evaluateCompositeScriptVerdict({ ...input, secondComposites: [bundle('C2')] })!
  assert.equal(disagree.kind, 'chain_disagreement')
  assert.equal(disagree.verdict.confirmed, false)
  assert.equal(disagree.verdict.reason, 'transcript_mismatch')
  assert.equal(disagree.verdict.rejectedBy, 'composite_receipt')
  const familyDrift = evaluateCompositeScriptVerdict({ ...input, secondComposites: [bundle('C1', { family: 'cross_tenant_write' })] })!
  assert.equal(familyDrift.kind, 'chain_disagreement')
  const second = bundle('C1')
  const agree = evaluateCompositeScriptVerdict({ ...input, secondComposites: [second] })!
  assert.equal(agree.kind, 'confirmed')
  assert.equal(agree.verdict.confirmed, true)
  assert.equal(agree.claimTitle, 'declared title')
  assert.equal(agree.composite, second, 'the attempt 2 composite is the chosen one under double replay')
})

test('W4-A3.4: selectDeepestConfirmedComposite ignores unconfirmed bundles and prefers later ties; the shell relays the kernel', () => {
  const a = bundle('A', { hops: 2 }), b = bundle('B', { hops: 2 }), deep = bundle('D', { hops: 4, confirmed: false })
  assert.equal(selectDeepestConfirmedComposite([a, b, deep]), b)
  assert.equal(selectDeepestConfirmedComposite(undefined), null)
  assert.equal(agentScriptProof.selectDeepestConfirmedComposite, selectDeepestConfirmedComposite)
})

// ---------------------------------------------------------------------------
// 5. Governance: manifest, purity, tripwire, ledger, shims, corpus
// ---------------------------------------------------------------------------

test('W4-A3.5: demoted runners are outside the kernel manifest; their pure halves are small, pure manifest members', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  for (const [from, to] of DEMOTIONS) {
    assert.equal(manifest.files.has(from), false, `${from} must leave the kernel manifest`)
    assert.equal(manifest.files.has(to), false, `${to} (layer verify) must stay outside R3-05`)
    assert.equal(KERNEL_RUNNER_FILES.has(from), false, `${from} must leave KERNEL_RUNNER_FILES`)
    assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === from || r.file === to), false, `${from} is no longer an entry root`)
  }
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [])
  assert.ok(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === 'src/server/kernel/receipts/composite-script.ts'))
  for (const f of NEW_PURE_KERNEL_FILES) {
    assert.equal(manifest.files.has(f), true, `${f} must be an R3-05 manifest member`)
    const src = readFileSync(join(REPO_ROOT, f), 'utf8')
    assert.ok(src.trimEnd().split('\n').length <= 400, `${f} must stay <= 400 LOC`)
    assert.deepEqual(scanKernelFilePurity(f, src, manifest.files), [], `${f} must have zero purity violations`)
    for (const forbidden of ["/verify/", "/runtime/", "/boundary/", "/probes/"]) {
      const importsForbidden = src.split('\n').some(line => line.startsWith('import') && line.includes(forbidden))
      assert.equal(importsForbidden, false, `${f} must not import ${forbidden}`)
    }
  }
})

test('W4-A3.5: verdict tripwire is clean over the demoted shells; only the verifyScript relay is allowlisted', () => {
  const live = runVerdictTripwire(REPO_ROOT)
  const shells = new Set(DEMOTIONS.map(([, to]) => to))
  assert.deepEqual(live.violations.filter(h => shells.has(h.file)), [])
  assert.deepEqual(
    live.hits.filter(h => shells.has(h.file)).map(h => `${h.file}:${h.rule}:${h.context}`),
    ['src/server/verify/script/verify-runner.ts:verdict-return-type:verifyScript'],
  )
  for (const mod of [verifyRpc, verifySupport, agentScriptProof] as Array<Record<string, unknown>>) {
    assert.deepEqual(Object.keys(mod).filter(k => KERNEL_EXPORT_RE.test(k)), [], 'demoted shells re-export no kernel-shaped verdict names')
  }
  assert.equal('evaluateClaims' in verifyRpc, false)
  assert.equal('assessSignedUrlMintDifferential' in verifySupport, false)
  for (const [, to] of DEMOTIONS) {
    const src = readFileSync(join(REPO_ROOT, to), 'utf8')
    assert.equal(src.includes("export * from '../../kernel/"), false, `${to} must not star-re-export a kernel module (manifest Seed 4)`)
  }
})

test('W4-A3.5: W4 verify/{rpc,script} moves are fingerprinted D3=A moves with pure export-star shims', async () => {
  const moves = loadRepoMoveLedger(REPO_ROOT).moves.filter(
    m => m.wave === 'W4' && (m.to === 'src/server/verify/rpc/verify-rpc.ts' || m.to.startsWith('src/server/verify/script/')),
  )
  assert.deepEqual(moves.map(m => [m.from, m.to]).sort(), DEMOTIONS.map(d => [...d]).sort())
  for (const m of moves) {
    assert.equal(m.kind, 'move')
    assert.equal(m.shimExpiresWave, 'W4-D')
    assert.equal(m.astFingerprint, computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to)), `${m.to} fingerprint`)
    const shim = inspectReexportShim(join(REPO_ROOT, m.from))
    assert.equal(shim.ok, true, `${m.from}: ${shim.reason}`)
    const rel = m.to.replace('src/server/', './')
    assert.equal(readFileSync(join(REPO_ROOT, m.from), 'utf8').trim(), `export * from '${rel}'`)
    const shimModule = await import(join(REPO_ROOT, m.from)) as Record<string, unknown>
    const targetModule = await import(join(REPO_ROOT, m.to)) as Record<string, unknown>
    assert.deepEqual(Object.keys(shimModule).sort(), Object.keys(targetModule).sort(), `${m.from} export surface`)
  }
})

test('W4-A3.5: the W4-A3 FP parity case is a rejecting case covering every new live kernel module', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(corpusCase.id, 'arch-w4a3-final-runners-demotion-fp')
  assert.equal(corpusCase.side, 'fp')
  assert.deepEqual(corpusCase.expected, { confirmed: false })
  for (const f of corpusCase.covers.files) assert.equal(manifest.files.has(f), true, `covers.files entry ${f} must be a live manifest member`)
  for (const f of NEW_PURE_KERNEL_FILES) assert.ok(corpusCase.covers.files.includes(f), `corpus case must cover ${f}`)
})

// ---------------------------------------------------------------------------
// 6. R3-05 Independent Cross-Family Adversarial Review Hardening (Neon)
// ---------------------------------------------------------------------------

test('W4-A3.6 (R3-05 review): signed-url oracle rejects opaque/non-HTTP origins, userinfo/port smuggling, and wire-authenticated probes', () => {
  // Opaque 'null' origins (data:, file:, javascript:) and userinfo/unparseable origins must never match.
  assert.equal(normalizeOriginKey('data:text/html,a'), '')
  assert.equal(normalizeOriginKey('file:///etc/passwd'), '')
  assert.equal(normalizeOriginKey('null'), '')
  assert.equal(normalizeOriginKey('not-a-url'), '')
  assert.equal(normalizeOriginKey('https://evil.invalid@target.example.test'), '')
  assert.equal(normalizeOriginKey('https://Target.Example.Test:443/'), 'https://target.example.test')

  const opaqueRes = assessSignedUrlMintDifferential({
    control: presignControl({ origin: 'data:text/html,ctl' }),
    probe: presignProbe({ origin: 'file:///prb' }),
  })
  assert.equal(opaqueRes.confirmed, false)
  assert.equal(opaqueRes.rejectedBy, 'signed_url_origin_mismatch')

  // Userinfo and non-default ports in cloud signed URLs must fail closed in parseSignedCloudUrl.
  const sig = '8b9c0f23456789abcdef0123456789abcdef0123456789abcdef0123454d7e1a'
  const baseQuery = `?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${sig}`
  assert.equal(parseSignedCloudUrl(`https://spoof@kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`), null)
  assert.equal(parseSignedCloudUrl(`https://u:p@kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`), null)
  assert.equal(parseSignedCloudUrl(`https://kovo-neon-w4a3.storage.googleapis.com:8443/secrets/q4.csv${baseQuery}`), null)
  assert.ok(parseSignedCloudUrl(`https://kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`))

  // Wire-provenance authenticated probe (e.g. explicit_header / personaHandle / session) must fail Variant B.
  const authedProbe: SignedUrlMintExchange = presignProbe({
    actorHandle: null,
    requestHeaders: {},
    wireCredentialProvenance: {
      authenticated: true,
      source: 'explicit_header',
      sources: ['explicit_header'],
      personaHandle: null,
      session: null,
      vaultHeaderNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
    },
  })
  assert.equal(isUnauthenticatedExchange(authedProbe), false)
  assert.equal(
    isUnauthenticatedExchange(presignProbe({
      actorHandle: null,
      requestHeaders: {},
      wireCredentialProvenance: {
        authenticated: false,
        source: 'none',
        sources: [],
        personaHandle: 'admin',
        session: null,
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
      },
    })),
    false,
  )
  assert.equal(
    isUnauthenticatedExchange(presignProbe({
      actorHandle: null,
      requestHeaders: {},
      wireCredentialProvenance: {
        authenticated: false,
        source: 'none',
        sources: [],
        personaHandle: null,
        session: 'anon-session-bucket',
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
      },
    })),
    true,
    'anonymous session bucket ID without credentials remains unauthenticated',
  )
  assert.equal(stableCanonicalJson({ b: 1, a: undefined, c: [1, undefined] }), '{"b":1,"c":[1,null]}')

  // Exercise the independent Neon FP bypass corpus case directly.
  const neonCorpus = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests/parity/corpus/w4a3-final-runners-neon-fp.json'), 'utf8'),
  ) as CorpusCase
  assert.equal(neonCorpus.side, 'fp')
  assert.deepEqual(neonCorpus.expected, { confirmed: false })
  const neonCtl = neonCorpus.exchanges.find(e => e.id === 'w4a3_neon_ctl_presign')!
  const neonPrb = neonCorpus.exchanges.find(e => e.id === 'w4a3_neon_prb_presign')!
  const neonRes = assessSignedUrlMintDifferential({
    control: {
      origin: ORIGIN,
      method: neonCtl.method,
      pathAndQuery: neonCtl.pathAndQuery,
      status: neonCtl.status,
      actorHandle: neonCtl.persona,
      responseHeaders: neonCtl.responseHeaders,
      responseBody: neonCtl.body,
    },
    probe: {
      origin: ORIGIN,
      method: neonPrb.method,
      pathAndQuery: neonPrb.pathAndQuery,
      status: neonPrb.status,
      actorHandle: neonPrb.persona,
      responseHeaders: neonPrb.responseHeaders,
      responseBody: neonPrb.body,
    },
  })
  assert.equal(neonRes.confirmed, false)
  assert.equal(neonRes.rejectedBy, 'signed_url_missing_or_invalid')
})

test('W4-A3.6 (R3-05 review): composite script verdict rejects empty nonces, execution/nonce rejections, 0-hop/empty-identity or contradictory composites', () => {
  const validBundle = bundle('C1')
  // Empty/whitespace nonces and execution/nonce rejections must fail closed.
  assert.equal(
    evaluateCompositeScriptVerdict({ verdict: verdictOf([attempt('')]), doubleReplay: false, firstComposites: [validBundle], secondComposites: undefined, claimTitle: null }),
    null,
  )
  assert.equal(
    evaluateCompositeScriptVerdict({ verdict: verdictOf([attempt('   ')]), doubleReplay: false, firstComposites: [validBundle], secondComposites: undefined, claimTitle: null }),
    null,
  )
  assert.equal(
    evaluateCompositeScriptVerdict({ verdict: verdictOf([attempt('n1', { rejectedBy: 'execution' })]), doubleReplay: false, firstComposites: [validBundle], secondComposites: undefined, claimTitle: null }),
    null,
  )
  assert.equal(
    evaluateCompositeScriptVerdict({ verdict: verdictOf([attempt('n1', { rejectedBy: 'nonce' })]), doubleReplay: false, firstComposites: [validBundle], secondComposites: undefined, claimTitle: null }),
    null,
  )
  assert.equal(
    evaluateCompositeScriptVerdict({ verdict: verdictOf([attempt(' n1 '), attempt('n1')]), doubleReplay: true, firstComposites: [validBundle], secondComposites: [validBundle], claimTitle: null }),
    null,
  )

  // Malformed / 0-hop / empty-identity / contradictory verification composites must never confirm.
  const zeroHop = bundle('C1', { hops: 0 })
  const emptyId = bundle('   ')
  const failedStageBundle = {
    ...bundle('C1'),
    verification: { ...bundle('C1').verification, failedStage: 'terminal' },
  } as unknown as V8CompositeProofBundle
  const rejectedVerdictBundle = {
    ...bundle('C1'),
    verification: { ...bundle('C1').verification, verdict: 'rejected' },
  } as unknown as V8CompositeProofBundle
  assert.equal(selectDeepestConfirmedComposite([zeroHop, emptyId, failedStageBundle, rejectedVerdictBundle]), null)
  assert.equal(compositeProofsAgreeAcrossAttempts(emptyId, emptyId), false)
  assert.equal(compositeProofsAgreeAcrossAttempts(zeroHop, zeroHop), false)
})

test('W4-A3.6 (R3-05 review): structural-diff and response-similarity fail closed on NaN/Infinity thresholds, empty digestKey, and prototype keys', () => {
  const ctl = '{"__proto__":"a","constructor":"b","plan":"basic"}'
  const vrt = '{"__proto__":"a","constructor":"b","plan":"enterprise"}'
  assert.equal(evaluateWorkerStructuralDiff([ctl], [vrt], { digestKey: '' }).passed, false)
  assert.equal(evaluateWorkerStructuralDiff([ctl], [vrt], { digestKey: 'k', maxSimilarity: Number.NaN }).passed, false)
  assert.equal(evaluateWorkerStructuralDiff([ctl], [vrt], { digestKey: 'k', maxSimilarity: Number.POSITIVE_INFINITY }).passed, false)
  assert.equal(evaluateWorkerStructuralDiff([ctl], [vrt], { digestKey: 'k', minDeltaTokens: Number.NaN }).passed, false)
  assert.equal(evaluateWorkerStructuralDiff([ctl], [ctl], { digestKey: 'k', maxSimilarity: 1.5 }).passed, false)
  assert.equal(structuralDiffNormalized(ctl, vrt, -5).changedTokens.length, 0)
  assert.equal(Number.isFinite(responseSimilarity('__proto__ constructor toString', 'constructor valueOf')), true)
})
