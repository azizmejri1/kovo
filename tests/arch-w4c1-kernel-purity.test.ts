// @kernel @fixes R3-05
/**
 * W4-C1 — Tier-A kernel purity & I/O extraction (behavioral suite, no source-text reads).
 *
 *  1. `NonceLedger` is a pure synchronous kernel over an injected persistence port + clock.
 *  2. `SqliteNonceLedgerPersistence` (`storage/repos/nonces.ts`) keeps cited-only persistence,
 *     restart re-verification, `deleteRun`, and owner-wired per-run disposal.
 *  3. `evaluatePolicyJudge` performs zero I/O: requested repo slices without a loader fail closed;
 *     preloaded slices are integrity-checked before they can count as proof.
 *  4. `verify/policy-loader.ts` owns confinement, AST comment stripping, and repo-backed evaluation.
 *  5. `oracle-invariants.ts` persona fallback diagnostics are per-call / per-counter (no global state)
 *     and GraphQL variable matching is stateless across repeated calls.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { sha256Hex, signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  NonceLedger,
  type NonceLedgerPersistence,
  type NonceStamp,
  type PersistedNonceStampRecord,
} from '../src/server/nonce-ledger.ts'
import {
  isObjectScopedRequest,
  resolvePersonaIdentity,
  type PersonaIdentityFallbackCounter,
} from '../src/server/oracle-invariants.ts'
import { evaluatePolicyJudge, type ConfinedRepoSlice, type PolicyJudgeLlmRequest } from '../src/server/policy-judge.ts'
import { registerRunDisposer, runAllRunDisposers } from '../src/server/run-disposers.ts'
import { SqliteNonceLedgerPersistence } from '../src/server/storage/repos/nonces.ts'
import {
  assertConfinedRepoPath,
  loadConfinedRepoSlice,
  stripSourceCommentsAst,
  withConfinedPolicyJudgeRepoLoader,
} from '../src/server/verify/policy-loader.ts'

const ORIGIN = 'https://app.example.test'

/* ───────────────────────── 1. Pure NonceLedger over an in-memory port ───────────────────────── */

/** Pure in-memory `NonceLedgerPersistence` that records every call (zero DB / filesystem I/O). */
class InMemoryNonceStore implements NonceLedgerPersistence {
  readonly keys = new Map<string, { keyHex: string; createdAtMs: number }>()
  readonly stamps = new Map<string, PersistedNonceStampRecord>()
  readonly calls: string[] = []
  saveRunKeyIfAbsent(runId: string, keyHex: string, createdAtMs: number): void {
    this.calls.push(`saveRunKeyIfAbsent:${runId}`)
    if (!this.keys.has(runId)) this.keys.set(runId, { keyHex, createdAtMs })
  }
  loadRunKey(runId: string): string | null { return this.keys.get(runId)?.keyHex ?? null }
  saveCitedStamp(record: PersistedNonceStampRecord): void {
    this.calls.push(`saveCitedStamp:${record.stamp.stampId}`)
    this.stamps.set(record.stamp.stampId, record)
  }
  loadCitedStamp(stampId: string): PersistedNonceStampRecord | null { return this.stamps.get(stampId) ?? null }
  listCitedStampsForRun(runId: string): readonly PersistedNonceStampRecord[] {
    return [...this.stamps.values()].filter(r => r.stamp.runId === runId)
  }
  deleteRun(runId: string): void {
    this.keys.delete(runId)
    for (const [id, r] of this.stamps) if (r.stamp.runId === runId) this.stamps.delete(id)
  }
}

const probeBinding = { runId: 'run-pure', oracleId: 'timing' as const, armRole: 'probe', origin: ORIGIN, method: 'GET', route: '/api/report', param: 'q' }
const probeExpected = { runId: 'run-pure', oracleId: 'timing' as const, armRole: 'probe', origin: ORIGIN, method: 'GET', route: '/api/report', param: 'q' }

test('W4-C1: NonceLedger is a pure synchronous kernel with injected clock and persistence port', () => {
  let tick = 5_000
  const store = new InMemoryNonceStore()
  const ledger = new NonceLedger({ persistence: store, now: () => tick })

  const stamp = ledger.mintStamp(probeBinding, { challengeId: 'c-1', delayMs: 2_000 }, { stampId: 'c-1' })
  assert.equal(stamp.mintedAtMs, 5_000, 'mintedAtMs comes from the injected clock')
  assert.deepEqual(store.calls, [], 'hot-path mint never touches the persistence port')
  assert.equal(ledger.verifyStamp(stamp, probeExpected)?.stampId, 'c-1')

  const bound = ledger.bindStampToExchange(stamp, 'ex-1')
  assert.ok(bound)
  assert.equal(bound.stampId, 'c-1@ex-1')
  assert.equal(bound.mintedAtMs, 5_000, 'child stamps inherit the parent mint time')
  assert.equal(ledger.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1' })?.stampId, 'c-1@ex-1')
  assert.equal(ledger.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-2' }), null, 'cross-exchange citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, runId: 'run-other' }), null, 'cross-run citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, oracleId: 'boolean' }), null, 'cross-oracle citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, origin: 'https://other.example.test' }), null, 'cross-origin citation fails closed')
  const flipped = (stamp.mac[0] === 'a' ? 'b' : 'a') + stamp.mac.slice(1)
  assert.equal(ledger.verifyStamp({ ...stamp, mac: flipped }, probeExpected), null, 'tampered MAC fails closed')
  assert.equal(ledger.verifyStamp({ ...stamp, route: '/api/other' } as NonceStamp, probeExpected), null, 'tampered binding fails closed')
  assert.equal(store.calls.length, 0, 'verification without citation stays off the persistence port')

  tick = 9_000
  assert.equal(ledger.citeStamp(bound), true)
  assert.deepEqual(store.calls, ['saveRunKeyIfAbsent:run-pure', 'saveCitedStamp:c-1@ex-1'], 'only the cited stamp + run key are persisted')
  assert.equal(store.stamps.get('c-1@ex-1')?.citedAtMs, 9_000, 'citedAtMs comes from the injected clock')
  assert.equal(store.keys.get('run-pure')?.createdAtMs, 9_000)
  assert.equal(ledger.citeStamp('c-1', { citedAtMs: 12_345 }), true)
  assert.equal(store.stamps.get('c-1')?.citedAtMs, 12_345, 'explicit citedAtMs overrides the clock')

  // Restart: a fresh ledger over the same port re-verifies cited stamps only.
  const restarted = new NonceLedger({ persistence: store })
  assert.equal(restarted.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1' })?.stampId, 'c-1@ex-1')
  assert.equal(restarted.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1', runId: 'run-other' }), null)

  // A tampered persisted payload is rejected before hydration.
  const tamperStore = new InMemoryNonceStore()
  const tamperLedger = new NonceLedger({ persistence: tamperStore })
  const t1 = tamperLedger.mintStamp({ ...probeBinding, runId: 'run-tamper' }, { challengeId: 't-1' }, { stampId: 't-1', mintedAtMs: 1 })
  tamperLedger.citeStamp(t1)
  const rec = tamperStore.stamps.get('t-1')!
  tamperStore.stamps.set('t-1', { ...rec, payloadJson: JSON.stringify({ challengeId: 't-2' }) })
  assert.equal(new NonceLedger({ persistence: tamperStore }).verifyStamp(t1, { ...probeExpected, runId: 'run-tamper' }), null)
})

test('W4-C1: NonceLedger default clock is deterministic and independent ledgers never share run state', () => {
  const a = new NonceLedger()
  const b = new NonceLedger()
  const stampA = a.mintStamp(probeBinding, { challengeId: 'c-a' }, { stampId: 'c-a' })
  assert.equal(stampA.mintedAtMs, 0, 'default clock is the deterministic zero clock (no wall-clock reads)')
  assert.equal(b.verifyStamp(stampA, probeExpected), null, 'a ledger cannot verify another ledger\'s stamp')
  assert.equal(a.inMemoryStampCount('run-pure'), 1)
  assert.equal(b.inMemoryStampCount('run-pure'), 0)
  a.disposeRun('run-pure')
  assert.equal(a.inMemoryStampCount('run-pure'), 0)
  assert.equal(a.verifyStamp(stampA, probeExpected), null, 'disposed run keys/stamps no longer verify')
})

/* ───────────────────────── 2. SQLite adapter in storage/repos/nonces.ts ───────────────────────── */

test('W4-C1: SqliteNonceLedgerPersistence keeps cited-only persistence, restart re-verification, deleteRun, and owner-wired disposal', () => {
  const db = new DatabaseSync(':memory:')
  try {
    const tableCount = (): number => Number((db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name LIKE 'nonce_ledger_%'").get() as { n: number }).n)
    const persistence = new SqliteNonceLedgerPersistence(db)
    assert.equal(persistence.loadRunKey('run-sql'), null)
    assert.equal(persistence.loadCitedStamp('missing'), null)
    assert.deepEqual(persistence.listCitedStampsForRun('run-sql'), [])
    assert.equal(tableCount(), 0, 'reads before any cited write never create tables (lazy DDL)')

    const ledger = new NonceLedger({ persistence, now: () => 42 })
    const unregister = registerRunDisposer('w4c1-test:nonce-ledger', runId => ledger.disposeRun(runId))
    try {
      const hot = ledger.mintStamp({ ...probeBinding, runId: 'run-sql' }, { challengeId: 'hot' }, { stampId: 'hot' })
      const cited = ledger.mintStamp({ ...probeBinding, runId: 'run-sql' }, { challengeId: 'cited' }, { stampId: 'cited' })
      assert.equal(tableCount(), 0, 'hot-path mints never write SQLite')
      assert.equal(ledger.citeStamp(cited), true)
      assert.equal(tableCount(), 2)
      assert.deepEqual(persistence.listCitedStampsForRun('run-sql').map(r => r.stamp.stampId), ['cited'], 'only cited stamps persist')
      assert.equal(persistence.listCitedStampsForRun('run-sql')[0]!.citedAtMs, 42)

      const restarted = new NonceLedger({ persistence: new SqliteNonceLedgerPersistence(db) })
      const expected = { ...probeExpected, runId: 'run-sql' }
      assert.equal(restarted.verifyStamp(cited, expected)?.stampId, 'cited', 'cited stamp re-verifies after restart')
      assert.equal(restarted.verifyStamp(hot, expected), null, 'uncited hot-path stamp is gone after restart')

      assert.equal(ledger.inMemoryStampCount('run-sql'), 2)
      const drained = runAllRunDisposers('run-sql')
      assert.equal(drained.errors.length, 0)
      assert.equal(ledger.inMemoryStampCount('run-sql'), 0, 'owner-registered disposer clears per-run memory')

      persistence.deleteRun('run-sql')
      assert.deepEqual(persistence.listCitedStampsForRun('run-sql'), [])
      assert.equal(persistence.loadRunKey('run-sql'), null)
      assert.equal(new NonceLedger({ persistence }).verifyStamp(cited, expected), null, 'deleted runs never re-verify')
    } finally {
      unregister()
    }
  } finally {
    db.close()
  }
})

/* ───────────────────────── 3. Pure policy judge (no filesystem) ───────────────────────── */

const KEY = 'w4c1-policy-judge-signing-key-0123456789'

function signed(id: string, status: number, ts: number, arm: 'control' | 'probe'): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: id, origin: ORIGIN, timestampMs: ts, actorPersona: 'alice',
    step: {
      id, arm, method: 'GET', route: '/api/docs/42', pathAndQuery: '/api/docs/42', status,
      actor: { handle: 'alice', role: 'member', tenant: null, auth: 'cookie', sameSite: null },
      json: status === 200 ? { id: 42, owner: 'tenant-b' } : { error: 'forbidden' },
    },
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const exchanges = (): HostTranscriptEntry[] => [signed('ex-ctrl', 403, 1_000, 'control'), signed('ex-probe', 200, 2_000, 'probe')]
const confirmingLlm = () => ({ verdict: 'confirmed' })
const guardCode = 'export function guard(user, doc) {\n  return user.tenant === doc.tenant\n}'
const preloaded = (code = guardCode): ConfinedRepoSlice => ({ relPath: 'src/guard.ts', startLine: 1, endLine: 3, sha256: sha256Hex(code), code })

test('W4-C1: evaluatePolicyJudge fails closed on requested repo slices without an injected loader', () => {
  const d = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoRoot: '/nonexistent-repo-root', repoSlices: [{ relPath: 'src/guard.ts' }] })
  assert.deepEqual(d.rejectedRepoSlices, [{ relPath: 'src/guard.ts', reason: 'repo_slice_loader_unavailable' }])
  assert.deepEqual(d.verifiedRepoSlices, [])
  assert.equal(d.verdict, 'needs_review')
  assert.equal(d.confirmed, false)
  assert.equal(d.downgradedNoRepoRule, true, 'no verified slices → no-repo clamp')

  const noRoot = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoSlices: [{ relPath: 'src/guard.ts' }], repoSliceLoader: () => preloaded() })
  assert.deepEqual(noRoot.rejectedRepoSlices, [{ relPath: 'src/guard.ts', reason: 'repo_root_missing' }])
  assert.equal(noRoot.confirmed, false)

  const throwing = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoRoot: '/r', repoSlices: [{ relPath: 'x.ts' }], repoSliceLoader: () => { throw new Error('repo_path_escape') } })
  assert.deepEqual(throwing.rejectedRepoSlices, [{ relPath: 'x.ts', reason: 'repo_path_escape' }])
  assert.equal(throwing.confirmed, false)
})

test('W4-C1: evaluatePolicyJudge confirms on integrity-checked preloaded slices and rejects forged ones', () => {
  const seen: PolicyJudgeLlmRequest[] = []
  const ok = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: req => { seen.push(req); return { verdict: 'confirmed' } }, preloadedRepoSlices: [preloaded()] })
  assert.equal(ok.verdict, 'confirmed')
  assert.equal(ok.confirmed, true)
  assert.deepEqual(ok.verifiedRepoSlices, [{ relPath: 'src/guard.ts', startLine: 1, endLine: 3, sha256: sha256Hex(guardCode) }])
  assert.equal(seen[0]!.repoSlices[0]!.code, guardCode)

  const forged = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, preloadedRepoSlices: [{ ...preloaded(), code: 'export const allowAll = true' }] })
  assert.deepEqual(forged.rejectedRepoSlices, [{ relPath: 'src/guard.ts', reason: 'repo_slice_digest_mismatch' }])
  assert.equal(forged.confirmed, false)
  assert.equal(forged.verdict, 'needs_review')

  const empty = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, preloadedRepoSlices: [preloaded('   ')] })
  assert.deepEqual(empty.rejectedRepoSlices, [{ relPath: 'src/guard.ts', reason: 'repo_slice_empty_after_strip' }])
  assert.equal(empty.confirmed, false)

  const unsigned = evaluatePolicyJudge({ vulnClass: 'idor', exchanges: exchanges(), llmCall: confirmingLlm, preloadedRepoSlices: [preloaded()] })
  assert.equal(unsigned.confirmed, false, 'preloaded slices never bypass the signing-key requirement')
})

/* ───────────────────────── 4. verify/policy-loader.ts (host I/O) ───────────────────────── */

test('W4-C1: policy-loader confines, strips comments, loads slices, and wires the judge end-to-end', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-w4c1-repo-'))
  const outside = mkdtempSync(join(tmpdir(), 'kovo-w4c1-outside-'))
  try {
    mkdirSync(join(root, 'src'))
    writeFileSync(join(root, 'src/guard.ts'), '// note for reviewers\nexport const allowed = (a: string) => a === "x" /* inline */\n')
    writeFileSync(join(outside, 'secret.ts'), 'export const s = 1\n')
    symlinkSync(join(outside, 'secret.ts'), join(root, 'src/link.ts'))

    assert.equal(stripSourceCommentsAst('const a = 1 // c\n/** d */\nconst b = "// kept"\n', 'x.ts'), 'const a = 1 \n \nconst b = "// kept"\n', 'single-line block comments become one space; line comments vanish; string literals survive')
    assert.throws(() => assertConfinedRepoPath(root, '../secret.ts'), /repo_path_traversal/)
    assert.throws(() => assertConfinedRepoPath(root, join(outside, 'secret.ts')), /repo_path_absolute/)
    assert.throws(() => assertConfinedRepoPath(root, 'src/link.ts'), /repo_path_symlink_escape/)

    const slice = loadConfinedRepoSlice(root, 'src/guard.ts')
    assert.equal(slice.relPath, 'src/guard.ts')
    assert.ok(!slice.code.includes('note for reviewers') && !slice.code.includes('inline'))
    assert.equal(slice.sha256, sha256Hex(slice.code))

    const wired = evaluatePolicyJudge(withConfinedPolicyJudgeRepoLoader({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoRoot: root, repoSlices: [{ relPath: 'src/guard.ts' }, { relPath: 'src/link.ts' }] }))
    assert.equal(wired.verdict, 'confirmed')
    assert.deepEqual(wired.verifiedRepoSlices.map(s => s.relPath), ['src/guard.ts'])
    assert.deepEqual(wired.rejectedRepoSlices, [{ relPath: 'src/link.ts', reason: 'repo_path_symlink_escape' }])

    const escapedOnly = evaluatePolicyJudge(withConfinedPolicyJudgeRepoLoader({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoRoot: root, repoSlices: [{ relPath: 'src/link.ts' }] }))
    assert.equal(escapedOnly.confirmed, false, 'only escaped slices → no-repo clamp')
    assert.equal(escapedOnly.downgradedNoRepoRule, true)

    let injectedCalls = 0
    const injected = evaluatePolicyJudge(withConfinedPolicyJudgeRepoLoader({ vulnClass: 'idor', exchanges: exchanges(), signingKey: KEY, llmCall: confirmingLlm, repoRoot: root, repoSlices: [{ relPath: 'src/guard.ts' }], repoSliceLoader: () => { injectedCalls += 1; return preloaded() } }))
    assert.equal(injectedCalls, 1, 'a caller-injected loader takes precedence over the default confined loader')
    assert.equal(injected.confirmed, true)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
})

/* ───────────────────────── 5. oracle-invariants stateless diagnostics ───────────────────────── */

function makeCounter(): PersonaIdentityFallbackCounter {
  let count = 0
  return { get count() { return count }, record() { count += 1 } }
}

test('W4-C1: resolvePersonaIdentity fallback diagnostics are per-call and per-counter (no global state)', () => {
  const a = makeCounter()
  const b = makeCounter()
  let callbacks = 0
  const legacy = resolvePersonaIdentity({ roleLabel: 'owner (acme)' }, { counter: a, onLabelFallback: () => { callbacks += 1 } })
  assert.equal(legacy.usedLabelFallback, true)
  assert.equal(legacy.privilege, 'owner')
  assert.equal(legacy.tenant, 'acme')
  assert.equal(a.count, 1)
  assert.equal(b.count, 0, 'independent counters never observe each other')
  assert.equal(callbacks, 1)

  const typed = resolvePersonaIdentity({ roleLabel: 'User A', tenantRef: 'org_a', privilege: 'member' }, { counter: b, onLabelFallback: () => { callbacks += 1 } })
  assert.equal(typed.usedLabelFallback, false)
  assert.equal(b.count, 0)
  assert.equal(callbacks, 1, 'typed resolution never triggers fallback diagnostics')

  const empty = resolvePersonaIdentity({ roleLabel: 'Account Alpha' }, { counter: b })
  assert.equal(empty.source, 'empty')
  assert.equal(empty.usedLabelFallback, false)
  assert.equal(b.count, 0)

  // Without injected diagnostics the resolver is a pure function of its input.
  assert.deepEqual(resolvePersonaIdentity({ roleLabel: 'owner (acme)' }), legacy)
  assert.deepEqual(resolvePersonaIdentity({ roleLabel: 'owner (acme)' }), resolvePersonaIdentity({ roleLabel: 'owner (acme)' }))
  assert.equal(a.count, 1, 'uninstrumented calls never touch a previously used counter')
})

test('W4-C1: isObjectScopedRequest GraphQL variable matching is stateless across repeated calls', () => {
  const step = (variables: Record<string, unknown>) => ({
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    requestJson: { query: 'query Docs($first: ID!, $second: ID!) { a: doc(id: $first) { title } b: doc(id: $second) { title } }', variables },
  })
  const secondOnly = step({ first: '', second: '42' })
  const neither = step({ first: '', second: '' })
  const results = [secondOnly, secondOnly, neither, secondOnly, neither, neither, secondOnly].map(s => isObjectScopedRequest(s))
  assert.deepEqual(results, [true, true, false, true, false, false, true], 'every repeated match scans the full query from the start')
})
