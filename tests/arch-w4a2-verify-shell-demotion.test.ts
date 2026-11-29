// @kernel @fixes R3-05
/**
 * Stream W4-A2 (Wave 4-A Tier-A demotion, `D1=A` / `D6=B`):
 *   1. Pure host-origin judgment (`src/server/kernel/receipts/composite-host.ts`) fails closed on scheme, port,
 *      authority-confusion and non-terminal hop origin mismatches, and the persistence gate never promotes
 *      without a cited host-recorded terminal + classified attribution.
 *   2. Pure script-replay verdict core (`src/server/kernel/receipts/script-replay.ts`) only confirms a clean,
 *      signed, nonce-bound, oracle-passing replay; every other branch (incl. an unexpected second attempt
 *      when double replay is off) fails closed, and host redaction is applied through the injected port.
 *   3. Manifest membership: both kernel/receipts modules are R3-05 kernel files with 0 purity violations;
 *      the demoted inline verification shell and its D3=A shim are outside the manifest and carry no
 *      verdict tripwire hits.
 *   4. Move ledger + shim parity for the W4 `src/server/verify/{inline,rpc,script}/` moves.
 *   5. Parity gate: a kernel file vacated by a recorded W4 move is bound by the commit's corpus only when that
 *      corpus covers a live kernel file the same diff touches; unrecorded demotions stay uncovered (fail closed).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import {
  inspectCompositeHostOrigin,
  resolveAgentProofPersistenceGate,
  resolveCompositeTerminalExchange,
  resolveVerifiedProofTerminal,
  selectCitedReceiptExchange,
  type HostRecordedExchangeView,
} from '../src/server/kernel/receipts/composite-host.ts'
import {
  evaluateScriptReplayVerdict,
  findUnhandledServerError5xx,
  type ScriptReplayAttemptOutcome,
  type ScriptReplayVerdictPorts,
  type VerifyAttemptReport,
} from '../src/server/kernel/receipts/script-replay.ts'
import * as verifyRunner from '../src/server/verify-runner.ts'
import { evaluateParityGate } from '../scripts/check-contract-change.ts'
import { classifyKernelFile, scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import {
  CONFIRMATION_ENTRY_ROOTS,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  scanSourceForVerdictTripwires,
} from '../scripts/gen-kernel-manifest.ts'
import { computeDeclarationsAstFingerprint, inspectReexportShim, loadRepoMoveLedger } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const COMPOSITE_HOST = 'src/server/kernel/receipts/composite-host.ts'
const SCRIPT_REPLAY = 'src/server/kernel/receipts/script-replay.ts'
const EXEC_VERIFY_SHIM = 'src/server/exec-verify.ts'
const EXEC_VERIFY_SHELL = 'src/server/verify/inline/exec-verify.ts'
const ORIGIN = 'http://127.0.0.1:4300'

// ---------------------------------------------------------------------------
// 1. composite-host.ts
// ---------------------------------------------------------------------------

function exchange(id: string, overrides: Partial<HostRecordedExchangeView> = {}): HostRecordedExchangeView {
  return { exchangeId: id, origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${id}`, status: 200, sessionRole: 'probe', ...overrides }
}

function compositeReceipt(opts: { terminalOrigin?: string; setupOrigin?: string } = {}): CompositeProofReceipt {
  return {
    hops: [
      { hopId: 'hop1', exchangeIds: ['ex_setup'], target: { origin: opts.setupOrigin ?? ORIGIN, method: 'POST', pathAndQuery: '/v1/ex_setup' } },
      { hopId: 'hop2', exchangeIds: ['ex_ctl', 'ex_prb'], target: { origin: opts.terminalOrigin ?? ORIGIN, method: 'GET', pathAndQuery: '/v1/ex_prb' } },
    ],
    terminalImpact: { terminalHopId: 'hop2', terminalExchangeId: 'ex_prb', oracleFamily: 'dual_tenant_abac' },
  } as unknown as CompositeProofReceipt
}

function exchangeIndex(overrides: Record<string, Partial<HostRecordedExchangeView>> = {}): Map<string, HostRecordedExchangeView> {
  const base = {
    ex_setup: exchange('ex_setup', { method: 'POST', sessionRole: 'setup', status: 201 }),
    ex_ctl: exchange('ex_ctl', { sessionRole: 'control', status: 403 }),
    ex_prb: exchange('ex_prb'),
  }
  return new Map(Object.entries(base).map(([id, ex]) => [id, { ...ex, ...(overrides[id] ?? {}) }]))
}

test('W4-A2.1: inspectCompositeHostOrigin accepts only the host-signed terminal origin (case-insensitive host)', () => {
  const ok = inspectCompositeHostOrigin(compositeReceipt(), exchangeIndex())
  assert.equal(ok.ok, true)
  if (ok.ok) {
    assert.equal(ok.origin, ORIGIN)
    assert.equal(ok.terminalExchange.exchangeId, 'ex_prb')
  }
  const upper = inspectCompositeHostOrigin(compositeReceipt({ terminalOrigin: 'HTTP://127.0.0.1:4300/' }), exchangeIndex())
  assert.equal(upper.ok, true, 'scheme/host case and a trailing slash are not origin changes')
  assert.equal(resolveCompositeTerminalExchange(compositeReceipt(), exchangeIndex())?.exchangeId, 'ex_prb')
})

test('W4-A2.1: inspectCompositeHostOrigin fails closed on scheme, port, authority-confusion and setup-hop origin mismatches', () => {
  for (const terminalOrigin of [
    'https://127.0.0.1:4300',
    'http://127.0.0.1:4301',
    'http://localhost:4301',
    'http://127.0.0.1:4300@kovo-parity.invalid',
  ]) {
    const res = inspectCompositeHostOrigin(compositeReceipt({ terminalOrigin }), exchangeIndex())
    assert.equal(res.ok, false, `declared terminal origin ${terminalOrigin} must not match the host-signed ${ORIGIN}`)
    if (!res.ok) assert.ok(res.reason.includes('disagrees with host-signed terminal exchange'), res.reason)
  }
  const setup = inspectCompositeHostOrigin(compositeReceipt({ setupOrigin: 'http://[::1]:4302' }), exchangeIndex())
  assert.equal(setup.ok, false)
  if (!setup.ok) assert.ok(setup.reason.includes('hop "hop1"'), setup.reason)
})

test('W4-A2.1: inspectCompositeHostOrigin fails closed when the terminal exchange has no host-signed origin', () => {
  const blank = inspectCompositeHostOrigin(compositeReceipt(), exchangeIndex({ ex_prb: { origin: '   ' }, ex_ctl: { origin: '' } }))
  assert.equal(blank.ok, false)
  const missing = inspectCompositeHostOrigin(compositeReceipt(), new Map())
  assert.equal(missing.ok, false)
  if (!missing.ok) assert.ok(missing.reason.includes('missing a host-signed terminal exchange'), missing.reason)
})

test('W4-A2.1: verified terminal + persistence gate derive only from cited host-recorded exchanges', () => {
  const index = exchangeIndex()
  assert.equal(selectCitedReceiptExchange({ exchangeIds: ['ex_ctl', 'ex_prb'] }, index)?.exchangeId, 'ex_prb')
  assert.equal(selectCitedReceiptExchange({ exchangeIds: ['not-recorded'] }, index), undefined)
  assert.equal(resolveVerifiedProofTerminal({ compositeReceipt: null, receipt: { exchangeIds: [] }, exchangeById: index }), null)
  assert.equal(
    resolveVerifiedProofTerminal({ compositeReceipt: null, receipt: { exchangeIds: ['ex_prb'] }, exchangeById: exchangeIndex({ ex_prb: { method: 'ANY' } }) }),
    null,
    'a wildcard method is not a verified terminal',
  )
  assert.deepEqual(
    resolveVerifiedProofTerminal({ compositeReceipt: compositeReceipt(), receipt: null, exchangeById: index }),
    { method: 'GET', endpoint: '/v1/ex_prb', terminalExchangeId: 'ex_prb' },
  )

  const promoted = resolveAgentProofPersistenceGate(null, { exchangeIds: ['ex_prb'] }, 'bola', index)
  assert.equal(promoted.promoted, true)
  assert.equal(promoted.note, null)
  const uncited = resolveAgentProofPersistenceGate(null, { exchangeIds: ['not-recorded'] }, 'bola', index)
  assert.equal(uncited.promoted, false, 'no cited host-recorded terminal must never promote')
  assert.equal(uncited.promotion.status, 'needs_review')
  const unclassified = resolveAgentProofPersistenceGate(null, { exchangeIds: ['ex_prb'] }, 'zz_unmapped_receipt_class', index)
  assert.equal(unclassified.promoted, false, 'unclassified attribution must never promote')
  const unconfirmedComposite = resolveAgentProofPersistenceGate({ receipt: compositeReceipt(), verification: { confirmed: false } }, null, 'bola', index)
  assert.equal(unconfirmedComposite.chainShape.multiStepChain, false, 'an unconfirmed composite never counts as a multi-step chain')
  assert.equal(unconfirmedComposite.verifiedTerminal, null, 'an unconfirmed composite must not yield a verified terminal')
  assert.equal(unconfirmedComposite.promoted, false, 'an unconfirmed composite must never promote without a confirmed receipt')
  assert.equal(unconfirmedComposite.promotion.status, 'needs_review')
})

test('W4-A2.1 (R3-05 review): inspectCompositeHostOrigin rejects opaque null-origin URLs on terminal and setup hops', () => {
  const opaqueTerminal = inspectCompositeHostOrigin(
    compositeReceipt({ terminalOrigin: 'data:text/plain,foo' }),
    exchangeIndex({ ex_prb: { origin: 'file:///etc/hosts' } }),
  )
  assert.equal(opaqueTerminal.ok, false, 'two distinct opaque URLs both producing URL.origin==="null" must never match')
  const opaqueSetup = inspectCompositeHostOrigin(
    compositeReceipt({ setupOrigin: 'data:text/plain,foo' }),
    exchangeIndex({ ex_setup: { origin: 'file:///etc/hosts' } }),
  )
  assert.equal(opaqueSetup.ok, false, 'opaque setup hop origin must never match an opaque host exchange')
})

// ---------------------------------------------------------------------------
// 2. script-replay.ts
// ---------------------------------------------------------------------------

const PORTS: ScriptReplayVerdictPorts = {
  redact: text => text.replaceAll('SECRET-TOKEN-1', '[redacted]'),
  stderrPreview: raw => raw.replaceAll('SECRET-TOKEN-1', '[redacted]').trim().slice(0, 400),
}

function report(overrides: Partial<VerifyAttemptReport> = {}): VerifyAttemptReport {
  return {
    attempt: 1,
    nonce: 'nonce-attempt-1',
    exitCode: 0,
    durationMs: 5,
    oraclePassed: true,
    failures: [],
    claimCount: 1,
    exchangeCount: 2,
    transcriptDigest: 'digest',
    signaturesValid: true,
    causal: [],
    title: 'Cross-tenant invoice read',
    nonceMismatch: false,
    rejectedBy: null,
    missingEvidence: [],
    transcriptSummary: [],
    ...overrides,
  }
}

function outcome(overrides: Partial<VerifyAttemptReport> = {}, fingerprints: string[] = ['fp-a']): ScriptReplayAttemptOutcome {
  return { report: report(overrides), fingerprints }
}

function verdict(first: ScriptReplayAttemptOutcome, second: ScriptReplayAttemptOutcome | null = null, doubleReplay = false) {
  return evaluateScriptReplayVerdict({ first, second, doubleReplay, aliasHits: [], usageHint: 'usage-hint' }, PORTS)
}

test('W4-A2.2: a clean signed nonce-bound oracle-passing replay is the only confirming 1x path', () => {
  const ok = verdict(outcome())
  assert.equal(ok.confirmed, true)
  assert.equal(ok.reason, 'confirmed')
  const failClosed: Array<[string, Partial<VerifyAttemptReport>, string]> = [
    ['nonce mismatch', { nonceMismatch: true }, 'nonce_mismatch'],
    ['invalid signatures', { signaturesValid: false }, 'transcript_mismatch'],
    ['oracle failure', { oraclePassed: false, rejectedBy: 'oracle' }, 'oracle_failed'],
    ['no claims', { claimCount: 0 }, 'claims_missing'],
    ['non-zero exit', { exitCode: 2 }, 'execution_failed'],
    ['missing title', { title: null }, 'transcript_mismatch'],
  ]
  for (const [label, overrides, reason] of failClosed) {
    const v = verdict(outcome(overrides))
    assert.equal(v.confirmed, false, `${label} must fail closed`)
    assert.equal(v.reason, reason, label)
  }
  const missing = verdict(outcome({ claimCount: 0 }))
  assert.equal(missing.usageHint, 'usage-hint')
})

test('W4-A2.2: checkpoint-only scripts never confirm and point at the composite receipt', () => {
  const checkpoint: ScriptReplayAttemptOutcome = {
    report: report({ claimCount: 0, rejectedBy: 'checkpoint', missingEvidence: ['composite_receipt'] }),
    fingerprints: [],
    checkpointOps: { hasCheckpointOps: true, sealedHandles: ['cap_1'], cryptoOpCount: 0, asyncPollCount: 0, httpShapes: [] },
  }
  const v = verdict(checkpoint)
  assert.equal(v.confirmed, false)
  assert.equal(v.reason, 'checkpoint_only')
  assert.equal(v.rejectedBy, 'checkpoint')
  assert.deepEqual(v.missingEvidence, ['composite_receipt'])
})

test('W4-A2.2: double replay requires fresh nonces, both attempts, and identical causal fingerprints', () => {
  const second = (overrides: Partial<VerifyAttemptReport> = {}, fingerprints = ['fp-a']) =>
    outcome({ attempt: 2, nonce: 'nonce-attempt-2', ...overrides }, fingerprints)
  assert.equal(verdict(outcome(), second(), true).confirmed, true)
  assert.equal(verdict(outcome(), second({ nonce: 'nonce-attempt-1' }), true).reason, 'nonce_reuse')
  assert.equal(verdict(outcome(), null, true).reason, 'execution_failed', 'a skipped second attempt never confirms under double replay')
  const drift = verdict(outcome(), second({}, ['fp-b']), true)
  assert.equal(drift.confirmed, false)
  assert.equal(drift.reason, 'transcript_mismatch')
  assert.ok(drift.disagreements.some(d => d.includes('fp-a') && d.includes('fp-b')), drift.disagreements.join('; '))
  assert.equal(verdict(outcome(), second({ title: 'Different proof' }), true).reason, 'transcript_mismatch')
})

test('W4-A2.2 bypass: an unexpected failing second attempt is never ignored when double replay is off', () => {
  const failingSecond = outcome({ attempt: 2, nonce: 'nonce-attempt-2', oraclePassed: false }, [])
  const v = verdict(outcome(), failingSecond, false)
  assert.equal(v.confirmed, false)
  assert.equal(v.reason, 'oracle_failed')
  const unsignedSecond = outcome({ attempt: 2, nonce: 'nonce-attempt-2', signaturesValid: false })
  assert.equal(verdict(outcome(), unsignedSecond, false).confirmed, false)
})

test('W4-A2.2 (R3-05 review): missing transcript, empty nonce, empty double-replay fingerprints, and malformed ports fail closed', () => {
  const failCases: Array<[string, Partial<VerifyAttemptReport>, string]> = [
    ['empty nonce', { nonce: '   ' }, 'nonce_mismatch'],
    ['negative claimCount', { claimCount: -1 }, 'claims_missing'],
    ['NaN claimCount', { claimCount: Number.NaN }, 'claims_missing'],
    ['empty transcriptDigest', { transcriptDigest: '   ' }, 'transcript_mismatch'],
    ['zero exchangeCount', { exchangeCount: 0 }, 'transcript_mismatch'],
  ]
  for (const [label, overrides, reason] of failCases) {
    const v = verdict(outcome(overrides))
    assert.equal(v.confirmed, false, `${label} must fail closed`)
    assert.equal(v.reason, reason, label)
  }
  const emptyFp = verdict(outcome({}, []), outcome({ attempt: 2, nonce: 'nonce-attempt-2' }, []), true)
  assert.equal(emptyFp.confirmed, false, 'double replay with empty causal fingerprints must fail closed')
  assert.equal(emptyFp.reason, 'transcript_mismatch')

  for (const badPorts of [null, undefined, {}, { redact: () => '' }] as unknown as ScriptReplayVerdictPorts[]) {
    const v = evaluateScriptReplayVerdict(
      { first: outcome({ title: 'Leak SECRET-TOKEN-1' }), second: null, doubleReplay: false, aliasHits: [], usageHint: 'h' },
      badPorts,
    )
    assert.equal(v.confirmed, false, 'malformed ScriptReplayVerdictPorts must fail closed')
    assert.equal(v.reason, 'execution_failed')
    assert.equal(JSON.stringify(v).includes('SECRET-TOKEN-1'), false, 'must never echo unredacted strings when ports are malformed')
  }
})

test('W4-A2.2: host redaction is applied to every worker-influenced verdict string through the injected port', () => {
  const v = verdict(outcome({
    title: 'Leak SECRET-TOKEN-1',
    exitCode: 1,
    stderr: 'trace SECRET-TOKEN-1',
    missingEvidence: ['need SECRET-TOKEN-1'],
  }))
  assert.equal(v.confirmed, false)
  const text = JSON.stringify({ claimTitle: v.claimTitle, detail: v.detail, stderrPreview: v.stderrPreview, missingEvidence: v.missingEvidence })
  assert.equal(text.includes('SECRET-TOKEN-1'), false, text)
  assert.ok(text.includes('[redacted]'), text)
})

test('W4-A2.2: unhandled 5xx fails closed unless an injection-class claim cites that exact exchange', () => {
  const transcript = {
    list: () => [
      { exchangeId: 'ex_ok', op: 'http', response: { status: 200 } },
      { exchangeId: 'ex_err', op: 'http', response: { status: 502 } },
    ],
  } as unknown as Parameters<typeof findUnhandledServerError5xx>[0]
  type Claims = Parameters<typeof findUnhandledServerError5xx>[1]
  assert.equal(findUnhandledServerError5xx(transcript, [] as Claims)?.exchangeId, 'ex_err')
  const injection = [{ kind: 'impact', impactClass: 'injection', exchangeId: 'ex_err' }] as unknown as Claims
  assert.equal(findUnhandledServerError5xx(transcript, injection), null)
  const otherCitation = [{ kind: 'impact', impactClass: 'authorization', exchangeId: 'ex_err' }] as unknown as Claims
  assert.equal(findUnhandledServerError5xx(transcript, otherCitation)?.exchangeId, 'ex_err', 'only injection-class citations exempt a 5xx')
  assert.equal(verifyRunner.findUnhandledServerError5xx, findUnhandledServerError5xx, 'verify-runner relays the kernel helper')
})

// ---------------------------------------------------------------------------
// 3. Manifest membership, purity, tripwires
// ---------------------------------------------------------------------------

test('W4-A2.3: kernel/receipts modules are R3-05 entry roots; the demoted shell and shim are outside the manifest', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT).files
  assert.equal(manifest.has(COMPOSITE_HOST), true)
  assert.equal(manifest.has(SCRIPT_REPLAY), true)
  assert.equal(manifest.has(EXEC_VERIFY_SHIM), false)
  assert.equal(manifest.has(EXEC_VERIFY_SHELL), false)
  assert.deepEqual([...manifest].filter(f => f.startsWith('src/server/verify/')), [], 'no src/server/verify/** shell may join the kernel')

  const roots = new Map(CONFIRMATION_ENTRY_ROOTS.map(r => [r.file, r.symbols]))
  assert.equal(roots.has(EXEC_VERIFY_SHIM), false)
  assert.ok(roots.get(COMPOSITE_HOST)?.includes('inspectCompositeHostOrigin'))
  assert.ok(roots.get(COMPOSITE_HOST)?.includes('resolveAgentProofPersistenceGate'))
  assert.ok(roots.get(SCRIPT_REPLAY)?.includes('evaluateScriptReplayVerdict'))
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [])

  for (const rel of [COMPOSITE_HOST, SCRIPT_REPLAY]) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.equal(classifyKernelFile(rel), 'verdict-core')
    assert.deepEqual(scanKernelFilePurity(rel, src, manifest), [], `${rel} must have 0 purity violations`)
    assert.ok(src.split('\n').length <= 400, `${rel} must stay <= 400 LOC`)
  }
  for (const rel of [EXEC_VERIFY_SHIM, EXEC_VERIFY_SHELL]) {
    assert.deepEqual(scanSourceForVerdictTripwires(rel, readFileSync(join(REPO_ROOT, rel), 'utf8')), [], `${rel} must not produce verdicts`)
  }
})

// ---------------------------------------------------------------------------
// 4. Move ledger + D3=A shim parity
// ---------------------------------------------------------------------------

test('W4-A2.4: W4 verify-shell moves are fingerprinted D3=A moves with pure, export-identical shims', async () => {
  const moves = loadRepoMoveLedger(REPO_ROOT).moves.filter(
    m => m.wave === 'W4' && (m.to.startsWith('src/server/verify/inline/') || m.to.startsWith('src/server/verify/rpc/') || m.to.startsWith('src/server/verify/script/')),
  )
  assert.ok(moves.some(m => m.from === EXEC_VERIFY_SHIM && m.to === EXEC_VERIFY_SHELL), 'exec-verify move must be recorded')
  for (const m of moves) {
    assert.equal(m.kind, 'move')
    assert.equal(m.shimExpiresWave, 'W4-D')
    assert.equal(m.astFingerprint, computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to)), `${m.to} fingerprint`)
    const shim = inspectReexportShim(join(REPO_ROOT, m.from))
    assert.equal(shim.ok, true, `${m.from}: ${shim.reason}`)
    const shimModule = await import(join(REPO_ROOT, m.from)) as Record<string, unknown>
    const targetModule = await import(join(REPO_ROOT, m.to)) as Record<string, unknown>
    assert.deepEqual(Object.keys(shimModule).sort(), Object.keys(targetModule).sort(), `${m.from} export surface`)
    for (const key of Object.keys(targetModule)) assert.equal(shimModule[key], targetModule[key], `${m.from} re-exports ${key} by reference`)
  }
  const shell = await import(join(REPO_ROOT, EXEC_VERIFY_SHELL)) as Record<string, unknown>
  assert.equal(shell.inspectCompositeHostOrigin, inspectCompositeHostOrigin, 'shell relays the kernel host-origin verdict')
  assert.equal(shell.resolveAgentProofPersistenceGate, resolveAgentProofPersistenceGate, 'shell relays the kernel persistence gate')
})

// ---------------------------------------------------------------------------
// 5. Parity gate binding for kernel files vacated by a recorded W4 move
// ---------------------------------------------------------------------------

function syntheticDiff(files: readonly string[]): string {
  return files.map(f => `diff --git a/${f} b/${f}\n--- a/${f}\n+++ b/${f}\n@@ -1 +1 @@\n-export const v = 1\n+export const v = 2\n`).join('')
}

test('W4-A2.5: a ledger-vacated kernel path is bound by the corpus only alongside a covered live kernel file', () => {
  const RETIRED_UNRECORDED = 'src/server/retired-unrecorded-kernel-file.ts'
  const gate = (files: readonly string[]) => evaluateParityGate({
    diffText: syntheticDiff(files),
    commitMessages: 'arch(w4a2): demotion\n\nParity-case: arch-w4a2-verify-demotion-fp',
    mode: 'strict',
    rootDir: REPO_ROOT,
    baseKernelFiles: new Set([EXEC_VERIFY_SHIM, RETIRED_UNRECORDED, COMPOSITE_HOST, SCRIPT_REPLAY]),
    headKernelFiles: new Set([COMPOSITE_HOST, SCRIPT_REPLAY]),
  })
  const bound = gate([EXEC_VERIFY_SHIM, COMPOSITE_HOST, SCRIPT_REPLAY])
  assert.equal(bound.ok, true, bound.reason ?? '')
  assert.deepEqual(bound.uncoveredKernelFiles, [])

  const alone = gate([EXEC_VERIFY_SHIM])
  assert.equal(alone.ok, false, 'a vacated path with no covered live kernel file in the same diff must stay uncovered')
  assert.deepEqual(alone.uncoveredKernelFiles, [EXEC_VERIFY_SHIM])

  const unrecorded = gate([RETIRED_UNRECORDED, COMPOSITE_HOST])
  assert.equal(unrecorded.ok, false, 'a kernel file leaving the manifest without a ledger move must stay uncovered')
  assert.deepEqual(unrecorded.uncoveredKernelFiles, [RETIRED_UNRECORDED])

  // R3-05 review hardening: touching an UNRELATED live kernel file (script-replay.ts, not imported by
  // verify/inline/exec-verify.ts) must NOT excuse the vacated exec-verify.ts path.
  const piggyback = gate([EXEC_VERIFY_SHIM, SCRIPT_REPLAY])
  assert.equal(piggyback.ok, false, 'unrelated touched+covered live kernel file must not excuse a vacated move source')
  assert.deepEqual(piggyback.uncoveredKernelFiles, [EXEC_VERIFY_SHIM])
})

test('W4-A2.5 (R3-05 review): parity gate rejects fake/non-shim/type-only move-ledger entries on demotion', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w4a2-parity-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  mkdirSync(join(dir, 'src/server/kernel'), { recursive: true })
  mkdirSync(join(dir, 'src/server/verify'), { recursive: true })
  mkdirSync(join(dir, 'tests/parity/corpus'), { recursive: true })
  const KERNEL_K = 'src/server/kernel/verdict.ts'
  const MOVED_FROM = 'src/server/old-shell.ts'
  const MOVED_TO = 'src/server/verify/new-shell.ts'
  writeFileSync(join(dir, KERNEL_K), 'export function check() { return false }\nexport type K = { ok: boolean }\n')
  writeFileSync(join(dir, 'scripts/kernel-manifest.json'), JSON.stringify({ version: 1, files: [KERNEL_K] }))
  writeFileSync(join(dir, 'scripts/path-moves.json'), JSON.stringify({
    version: 1,
    moves: [{ from: MOVED_FROM, to: MOVED_TO, wave: 'W4', shimExpiresWave: 'W4-D', kind: 'move' }],
  }))
  writeFileSync(join(dir, 'tests/parity/corpus/case-fp.json'), JSON.stringify({
    id: 'case-fp', side: 'fp', expected: { confirmed: false }, covers: { files: [KERNEL_K] },
  }))
  const run = () => evaluateParityGate({
    diffText: syntheticDiff([MOVED_FROM, KERNEL_K]),
    commitMessages: 'arch: demote\n\nParity-case: case-fp',
    mode: 'strict',
    rootDir: dir,
    baseKernelFiles: new Set([MOVED_FROM, KERNEL_K]),
    headKernelFiles: new Set([KERNEL_K]),
  })

  // Case 1: move source still has executable code (not a pure re-export shim) -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export function smuggled() { return true }\n')
  writeFileSync(join(dir, MOVED_TO), 'import { check } from "../kernel/verdict.ts"\nexport const run = check\n')
  assert.equal(run().ok, false, 'non-shim move source must fail closed')

  // Case 2: shim re-exports an unrecorded module -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export * from "./kernel/verdict.ts"\n')
  assert.equal(run().ok, false, 'shim pointing outside recorded move target must fail closed')

  // Case 3: valid shim, but destination only has a type-only import of the covered kernel file -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export * from "./verify/new-shell.ts"\n')
  writeFileSync(join(dir, MOVED_TO), 'import type { K } from "../kernel/verdict.ts"\nexport const k: K = { ok: false }\n')
  assert.equal(run().ok, false, 'type-only import in demoted shell must not bind a vacated move source')

  // Case 4: valid shim + destination value-imports the touched+covered live kernel file -> passes
  writeFileSync(join(dir, MOVED_TO), 'import { check } from "../kernel/verdict.ts"\nexport const run = check\n')
  assert.equal(run().ok, true, 'verified D3=A shim whose destination value-imports the covered live kernel file must pass')
})
