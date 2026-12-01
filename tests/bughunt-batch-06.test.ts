/**
 * Bughunt batch-06 regression guards (zero-LLM, hermetic: tmp dirs only, never the tracked ledger).
 *
 * x06-secret-hygiene-leakage-02 — credential-bearing `KOVO_EGRESS_PROXY` (URL userinfo) and
 * `KOVO_AUTHORIZED_HEADERS` (JSON auth-header map) were persisted verbatim in
 * `effectiveConfig.kovoEnv` (name-based denylist only) and written/promoted into ledger JSONL.
 * Class fix: value-level `sanitizeConfigValue` at the source + fail-closed `scrubLedgerRowSecrets`
 * in both `buildLedgerRow` and `appendLedgerRow` (covers hand-built and legacy rows on promotion).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  appendLedgerRow,
  computeEffectiveConfig,
  promoteLedgerRows,
  REDACTED_CONFIG_VALUE,
  resolveGitState,
  sanitizeConfigValue,
  scrubLedgerRowSecrets,
  stripUrlUserinfo,
  type LedgerRow,
} from '../scripts/bench-ledger.ts'
import { buildLedgerRow } from '../scripts/score-primitives.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PROXY_PASSWORD = 'hunter2-canary'
const HEADER_TOKEN = 'tok123456-canary'
const HASH_A = 'a'.repeat(64)
const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha

const leakyEnv = (): NodeJS.ProcessEnv => ({
  KOVO_EGRESS_PROXY: `http://u:${PROXY_PASSWORD}@proxy.example:3128`,
  KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': HEADER_TOKEN }),
}) as unknown as NodeJS.ProcessEnv

function assertNoCanary(text: string, where: string): void {
  assert.ok(!text.includes(PROXY_PASSWORD), `${where} contains KOVO_EGRESS_PROXY password`)
  assert.ok(!text.includes(HEADER_TOKEN), `${where} contains KOVO_AUTHORIZED_HEADERS token`)
}

function withTmp(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'bughunt-b06-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('x06-secret-hygiene-leakage-02: credential-bearing KOVO_* env never reaches the ledger', () => {
  test('computeEffectiveConfig strips proxy userinfo and authorized-header values (structural summary only)', () => {
    const { effectiveConfig } = computeEffectiveConfig({ env: leakyEnv() })
    assertNoCanary(JSON.stringify(effectiveConfig), 'effectiveConfig')
    assert.equal(effectiveConfig.kovoEnv.KOVO_EGRESS_PROXY, 'http://proxy.example:3128')
    assert.equal(effectiveConfig.kovoEnv.KOVO_AUTHORIZED_HEADERS, '[json-keys:x-t]')
  })

  test('appendLedgerRow + promoteLedgerRows never write credential values to JSONL', () => {
    withTmp((tmp) => {
      const { effectiveConfig, effectiveConfigHash } = computeEffectiveConfig({ env: leakyEnv() })
      const row = buildLedgerRow({
        cell: { app: 'acme-saas', seed: 42, llm: 'deterministic-no-llm', targets: 10, confirmed: 3 },
        suite: 'realistic-bench',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash,
        effectiveConfig,
      })
      const runsDir = join(tmp, 'runs')
      appendLedgerRow(row, join(runsDir, 'run-1.jsonl'), REPO_ROOT, { skipGitCheck: true })
      assertNoCanary(readFileSync(join(runsDir, 'run-1.jsonl'), 'utf8'), 'per-run ledger JSONL')

      const promotedPath = join(tmp, 'ledger.jsonl')
      const res = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
      assert.equal(res.promoted, 1)
      assertNoCanary(readFileSync(promotedPath, 'utf8'), 'promoted ledger JSONL')
    })
  })

  test('fingerprint keeps behavior-relevant structure but is invariant to credential values', () => {
    const hashFor = (env: Record<string, string>) =>
      computeEffectiveConfig({ env: env as unknown as NodeJS.ProcessEnv }).effectiveConfigHash
    const proxyA = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-one@proxy.example:3128' })
    const proxyB = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-two@proxy.example:3128' })
    const proxyOtherHost = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-one@other.example:3128' })
    assert.equal(proxyA, proxyB, 'rotating proxy credentials must not change effectiveConfigHash')
    assert.notEqual(proxyA, proxyOtherHost, 'a different proxy host is a different config')
    assert.notEqual(proxyA, hashFor({}), 'proxy-vs-direct must stay distinguishable')

    const hdrA = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': 'v1' }) })
    const hdrB = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'x-t': 'v2' }) })
    const hdrC = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': 'v1', 'X-U': 'v1' }) })
    assert.equal(hdrA, hdrB, 'rotating header values must not change effectiveConfigHash')
    assert.notEqual(hdrA, hdrC, 'a different authorized header-name set is a different config')

    // Plain behavior flags stay verbatim, so existing flag-only fingerprints are unchanged.
    const { effectiveConfig } = computeEffectiveConfig({
      env: { KOVO_BENCH_MODE: '1', KOVO_V9_ENGINE: ' on ', KOVO_MAX_RPS: '25' } as unknown as NodeJS.ProcessEnv,
    })
    assert.deepEqual(effectiveConfig.kovoEnv, { KOVO_BENCH_MODE: '1', KOVO_MAX_RPS: '25', KOVO_V9_ENGINE: 'on' })
  })

  test('sanitizeConfigValue is deny-by-shape for arbitrary KOVO_* names (fail-closed on malformed carriers)', () => {
    assert.equal(sanitizeConfigValue('KOVO_EGRESS_PROXY', `socks5://u:${PROXY_PASSWORD}@10.1.2.3:1080`), 'socks5://10.1.2.3:1080')
    assert.equal(sanitizeConfigValue('KOVO_EGRESS_PROXY', `u:${PROXY_PASSWORD}@proxy.example:3128`), REDACTED_CONFIG_VALUE)
    assert.equal(sanitizeConfigValue('KOVO_AUTHORIZED_HEADERS', `X-T: ${HEADER_TOKEN}`), REDACTED_CONFIG_VALUE)
    assert.equal(sanitizeConfigValue('KOVO_AUTHORIZED_HEADERS', JSON.stringify([HEADER_TOKEN])), REDACTED_CONFIG_VALUE)
    // Unknown URL-valued vars reduce to origin (userinfo/path/query can carry credentials).
    assert.equal(
      sanitizeConfigValue('KOVO_WEB_SEARCH_ENDPOINT', `https://u:${PROXY_PASSWORD}@search.example/v1?key=${HEADER_TOKEN}`),
      'https://search.example',
    )
    // Unknown JSON-valued vars keep key names only.
    assert.equal(sanitizeConfigValue('KOVO_FUTURE_HEADERS', JSON.stringify({ B: HEADER_TOKEN, a: 1 })), '[json-keys:a,b]')
    // Residual credential shapes in non-sensitively named vars are redacted.
    assert.equal(sanitizeConfigValue('KOVO_FUTURE_FLAG', `Bearer ${HEADER_TOKEN}`), REDACTED_CONFIG_VALUE)
    assert.equal(sanitizeConfigValue('KOVO_FUTURE_LIST', `a,http://u:${PROXY_PASSWORD}@h.example`), REDACTED_CONFIG_VALUE)
    assert.equal(sanitizeConfigValue('KOVO_BENCH_MODE', ' 1 '), '1')

    const { effectiveConfig } = computeEffectiveConfig({
      env: {} as unknown as NodeJS.ProcessEnv,
      extra: { upstream: `http://u:${PROXY_PASSWORD}@proxy.example`, allowWebSearch: false },
    })
    assertNoCanary(JSON.stringify(effectiveConfig), 'effectiveConfig.extra')
    assert.equal(effectiveConfig.extra?.upstream, 'http://proxy.example')
    assert.equal(effectiveConfig.extra?.allowWebSearch, false)
  })

  test('stripUrlUserinfo strips through the last @ of the authority, leaving plain URLs intact', () => {
    assert.equal(stripUrlUserinfo(`see http://u:p@ss-${PROXY_PASSWORD}@h.example:8/x?y=1#z`), 'see http://h.example:8/x?y=1#z')
    assert.equal(stripUrlUserinfo('https://h.example/a@b'), 'https://h.example/a@b')
    assert.equal(stripUrlUserinfo('mail me at a@b.example'), 'mail me at a@b.example')
  })

  test('writer-level scrub sanitizes hand-built and legacy leaked rows on append and promotion (never silent)', () => {
    withTmp((tmp) => {
      // Legacy row written by pre-fix code: raw secrets inside kovoEnv + notes, bypassing every builder.
      const legacy = {
        schemaVersion: 1,
        recordedAt: '2026-11-30T00:00:00.000Z',
        suite: 'realistic-bench',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: HASH_A,
        effectiveConfig: {
          deterministicOnly: true,
          environment: 'local-lab',
          approvalPolicy: 'auto_review',
          wordlistOn: false,
          proofReceiptMode: 'strict',
          verifierBackend: 'auto',
          mode: 'grey-box',
          kovoEnv: {
            KOVO_BENCH_MODE: '1',
            KOVO_EGRESS_PROXY: `http://u:${PROXY_PASSWORD}@proxy.example:3128`,
            KOVO_AUTHORIZED_HEADERS: JSON.stringify({ Authorization: `Bearer ${HEADER_TOKEN}` }),
          },
        },
        app: 'acme-saas',
        split: 'dev',
        mode: 'grey-box',
        llm: 'deterministic-no-llm',
        seed: 42,
        repeat: 1,
        certifying: false,
        reportable: true,
        status: 'VALID',
        targets: 10,
        confirmed: 3,
        recall: 0.3,
        rawPrecision: 1,
        strictPrecision: 1,
        precision: 1,
        decoyFalsePositives: 0,
        unmatchedFalsePositives: 0,
        costUsd: 0,
      } as unknown as LedgerRow

      const runsDir = join(tmp, 'runs')
      mkdirSync(runsDir, { recursive: true })
      writeFileSync(join(runsDir, 'legacy.jsonl'), `${JSON.stringify(legacy)}\n`)

      const promotedPath = join(tmp, 'ledger.jsonl')
      const res = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
      assert.equal(res.promoted, 1)
      const promotedText = readFileSync(promotedPath, 'utf8')
      assertNoCanary(promotedText, 'promoted legacy ledger JSONL')
      const promoted = JSON.parse(promotedText.trim()) as LedgerRow
      assert.equal(promoted.effectiveConfig?.kovoEnv.KOVO_BENCH_MODE, '1')
      assert.equal(promoted.effectiveConfig?.kovoEnv.KOVO_EGRESS_PROXY, 'http://proxy.example:3128')
      const scrubNote = (promoted.notes ?? []).find(n => n.startsWith('ledger-secret-scrub:'))
      assert.ok(scrubNote, 'scrub must be recorded in notes, never silent')
      assert.match(scrubNote, /effectiveConfig\.kovoEnv\.KOVO_EGRESS_PROXY/)
      assert.match(scrubNote, /effectiveConfig\.kovoEnv\.KOVO_AUTHORIZED_HEADERS/)
      assertNoCanary(scrubNote, 'scrub note')

      // Idempotent: re-scrubbing a clean row neither mutates it nor stacks notes; re-promotion dedups.
      assert.deepEqual(scrubLedgerRowSecrets(promoted), promoted)
      const again = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
      assert.equal(again.promoted, 0)
      assert.equal(again.skippedDuplicate, 1)

      // Direct hand-built append is scrubbed too; buildLedgerRow scrubs free-text notes.
      const built = buildLedgerRow({
        cell: { app: 'acme-saas', seed: 42, llm: 'deterministic-no-llm', targets: 10, confirmed: 3 },
        suite: 'realistic-bench',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: HASH_A,
        notes: [`proxy http://u:${PROXY_PASSWORD}@proxy.example`, `auth Bearer ${HEADER_TOKEN}`],
      })
      assertNoCanary(JSON.stringify(built), 'buildLedgerRow output')
      const direct = appendLedgerRow(legacy, join(tmp, 'direct.jsonl'), REPO_ROOT, { skipGitCheck: true })
      assertNoCanary(JSON.stringify(direct), 'appendLedgerRow return value')
      assertNoCanary(readFileSync(join(tmp, 'direct.jsonl'), 'utf8'), 'direct-append ledger JSONL')
    })
  })
})
