/**
 * V9 Bounded LLM Cassette Record & Replay Regression Suite (auto-run by `scripts/sim-gate.sh`).
 *
 * Enforces the hard bloat & secret-free ratchets over `tests/sim/cassettes/*`, verifies
 * record -> playback round-trip + origin port normalization + secret-guard rejection, and
 * auto-discovers every committed pre-flip (legacy-investigator profile) cassette to replay end-to-end
 * through the REAL `Execution` + `KOVO_V9_ENGINE=1` + live loopback apps at $0.00 LLM spend and zero
 * network calls (shared harness: `./cassette-replay-harness.ts`). Default-ON Recall v10 cassettes
 * (`recallProfile: 'v10-default-on'`) are replayed by `./recall-default-on-replay.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  createCassettePlayer,
  createCassetteRecorder,
  denormalizeLoopbackOrigins,
  hasSecretLeak,
  loadCassetteFile,
  normalizeLoopbackOrigins,
  trimCassetteEntries,
  type CassetteTurnEntry,
} from '../../src/server/engine/cassette.ts'
import type { Option7TurnRequest } from '../../src/server/engine/option7-coordinator.ts'
import { discoverCassettes, MAX_CASSETTE_BYTES, MAX_COMMITTED_CASSETTES, replayCassetteThroughExecution } from './cassette-replay-harness.ts'

/**
 * Turn-request asset shape derived structurally from the live `Option7TurnRequest` contract
 * (no direct import of the legacy v9 triage module, so v10 can retire it cleanly).
 */
type StubTurnAsset = Option7TurnRequest['asset']

function stubTurnReq(assetId: string, turn: number, branchId = 'root'): Option7TurnRequest {
  const asset: StubTurnAsset = {
    assetId, category: assetId.replace(/^asset_/, ''), title: assetId,
    origins: [], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
  }
  return { asset, branchId, turn, messages: [], toolNames: ['http_send', 'verify_chain', 'complete'] }
}

test('cassette ratchet: count <= 8, total <= 100 KB, secret-free, and valid manifest', () => {
  const files = discoverCassettes().map(c => c.path)
  assert.ok(files.length >= 1, 'expected at least 1 committed seed cassette under tests/sim/cassettes/')
  assert.ok(files.length <= MAX_COMMITTED_CASSETTES, `too many committed cassettes: ${files.length} > ${MAX_COMMITTED_CASSETTES}`)
  const totalBytes = files.reduce((sum, file) => sum + statSync(file).size, 0)
  assert.ok(totalBytes <= MAX_CASSETTE_BYTES, `committed cassettes total ${totalBytes}B exceeds ${MAX_CASSETTE_BYTES}B budget`)
  for (const file of files) {
    const bytes = statSync(file).size
    assert.ok(bytes > 0 && bytes <= MAX_CASSETTE_BYTES, `cassette ${file} size ${bytes}B exceeds ${MAX_CASSETTE_BYTES}B cap`)
    const raw = readFileSync(file, 'utf8')
    assert.equal(hasSecretLeak(raw), false, `cassette ${file} failed fail-closed secret scan`)
    const parsed = loadCassetteFile(file)
    assert.ok(parsed.manifest, `cassette ${file} missing kovo-v9-cassette-v1 manifest header`)
    assert.ok(typeof parsed.manifest.app === 'string' && parsed.manifest.app.length > 0, `cassette ${file} missing manifest.app`)
    assert.ok(parsed.entries.length > 0, `cassette ${file} has zero turn entries`)
  }
})

test('cassette unit: record -> playback round-trip, origin port normalization, secret guard, and trimming', () => {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-v9-cassette-unit-'))
  try {
    const filePath = join(scratchDir, 'roundtrip.cassette.jsonl')
    const recOrigins = ['http://127.0.0.1:41001', 'http://127.0.0.1:41002']
    const namedSecret = 'tok_super_secret_persona_value_998877'
    const syntheticApiKey = ['sk', 'or', 'v1', 'deadbeefcafe1234567890'].join('-')
    const syntheticBearer = `Bearer ${'a'.repeat(24)}`
    const syntheticJwt = `eyJhbGciOiJIUzI1NiJ9.${'e'.repeat(16)}.${'s'.repeat(16)}`
    const syntheticSalt = 'a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788'

    assert.equal(hasSecretLeak(syntheticApiKey), true)
    assert.equal(hasSecretLeak(syntheticBearer), true)
    assert.equal(hasSecretLeak(syntheticJwt), true)
    assert.equal(hasSecretLeak(syntheticSalt), true)
    assert.equal(hasSecretLeak('Bearer cap:cap1'), false, 'opaque v9 capability handle must remain allowed')
    assert.equal(hasSecretLeak('Bearer [redacted]'), false, 'redacted placeholder must remain allowed')

    const norm = normalizeLoopbackOrigins('GET http://127.0.0.1:49999 and http://127.0.0.1:41002 and http://127.0.0.1:41001', recOrigins)
    assert.equal(norm, 'GET <origin:2> and <origin:1> and <origin:0>')
    assert.equal(denormalizeLoopbackOrigins(norm, ['http://127.0.0.1:51001', 'http://127.0.0.1:51002', 'http://127.0.0.1:51003']),
      'GET http://127.0.0.1:51003 and http://127.0.0.1:51002 and http://127.0.0.1:51001')

    const recorder = createCassetteRecorder(filePath, {
      knownOrigins: recOrigins,
      secrets: [{ value: namedSecret, placeholder: '[secret:persona]' }],
    })
    recorder.recordTurn(stubTurnReq('asset_whitebox_planner', 1, 'wb_plan_root'), [
      { tool: 'complete', summary: JSON.stringify([{ title: 'Probe plan', routes: ['GET /items'], steps: ['1. call GET http://127.0.0.1:41001/items'] }]) },
    ], 'stop')
    recorder.recordTurn(stubTurnReq('asset_ledger', 1), [
      {
        tool: 'http_send', principalId: 'member_b', origin: 'http://127.0.0.1:41002', method: 'POST', path: '/items',
        headers: { authorization: syntheticBearer, 'x-note': syntheticApiKey },
        body: JSON.stringify({ note: namedSecret, jwt: syntheticJwt }),
      },
    ], 'toolUse')
    recorder.recordTurn({ ...stubTurnReq('asset_ledger', 2), messages: [{ role: 'tool', content: JSON.stringify({ exchangeId: 'ex-rec-999' }) }] }, [
      { tool: 'verify_chain', terminalExchangeId: 'ex-rec-999' },
    ], 'toolUse')
    recorder.recordTurn(stubTurnReq('asset_ledger', 3), [
      { tool: 'complete', summary: 'done' },
    ], 'stop')

    const rawOnDisk = readFileSync(filePath, 'utf8')
    assert.equal(rawOnDisk.includes('41001'), false, 'raw recorded port 41001 must be normalized out')
    assert.equal(rawOnDisk.includes('41002'), false, 'raw recorded port 41002 must be normalized out')
    assert.equal(rawOnDisk.includes('ex-rec-999'), false, 'ephemeral exchangeId must normalize to <exchange:last>')
    assert.equal(rawOnDisk.includes('<exchange:last>'), true)
    assert.equal(rawOnDisk.includes(namedSecret), false, 'named secret must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticApiKey), false, 'API key must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticJwt), false, 'JWT must be scrubbed before disk write')
    assert.equal(hasSecretLeak(rawOnDisk), false, 'recorded cassette file must pass fail-closed secret scan')

    const liveOrigins = ['http://127.0.0.1:59001', 'http://127.0.0.1:59002']
    const player = createCassettePlayer(filePath, liveOrigins)
    const wbActions = player.nextTurn(stubTurnReq('asset_whitebox_planner', 1, 'wb_plan_root'))
    assert.equal(wbActions.length, 1)
    assert.equal(wbActions[0]!.tool, 'complete')
    assert.ok(String((wbActions[0] as { summary?: string }).summary).includes('http://127.0.0.1:59001/items'))

    const t1 = player.nextTurn(stubTurnReq('asset_ledger', 1))
    assert.equal(t1.length, 1)
    assert.equal(t1[0]!.tool, 'http_send')
    assert.equal((t1[0] as { origin: string }).origin, 'http://127.0.0.1:59002')

    const t2 = player.nextTurn({ ...stubTurnReq('asset_ledger', 2), messages: [{ role: 'tool', content: JSON.stringify({ exchangeId: 'ex-live-777' }) }] })
    assert.equal(t2[0]!.tool, 'verify_chain')
    assert.equal((t2[0] as { terminalExchangeId?: string }).terminalExchangeId, 'ex-live-777')

    const t3 = player.nextTurn(stubTurnReq('asset_ledger', 3))
    assert.equal(t3[0]!.tool, 'complete')

    const pastEnd = player.nextTurn(stubTurnReq('asset_ledger', 4))
    assert.equal(pastEnd.length, 1)
    assert.equal(pastEnd[0]!.tool, 'complete', 'running past recorded turns must return a clean terminal stop')
    assert.equal(player.remainingCount(), 0)

    const noisy: CassetteTurnEntry[] = [
      { seq: 1, callKind: 'turn', assetKey: 'a', turnIndex: 1, text: 'x'.repeat(500), toolCalls: [{ name: 'complete', arguments: { summary: 'x'.repeat(500) } }], stopReason: 'stop' },
      { seq: 2, callKind: 'turn', assetKey: 'a', turnIndex: 2, text: 'dup', toolCalls: [{ name: 'complete', arguments: { summary: 'dup' } }], stopReason: 'stop' },
    ]
    const trimmed = trimCassetteEntries(noisy, { maxTextChars: 140 })
    assert.equal(trimmed.length, 1, 'duplicate idle complete turns must be stripped')
    assert.ok(trimmed[0]!.text.length <= 140)
  } finally {
    rmSync(scratchDir, { recursive: true, force: true })
  }
})

// Pre-flip cassettes (no manifest `recallProfile`) replay on the classic investigator flow (`KOVO_V10_LEAD_MARKET=0`);
// `recallProfile: 'v10-default-on'` cassettes replay with every Recall v10 flag unset in `recall-default-on-replay.test.ts`.
for (const cassette of discoverCassettes().filter(c => c.profile === 'legacy-investigator')) {
  const { manifest, label } = cassette
  test(`cassette replay: ${label} (${manifest?.app ?? 'unknown'})`, async () => {
    assert.ok(manifest, `missing manifest in ${label}`)
    const out = await replayCassetteThroughExecution(cassette.path, manifest, cassette.profile)
    if (manifest.app === 'paygrid' && manifest.mode === 'white-box') {
      const wbPlanEv = out.events.find(e => e.kind === 'v9.option7.wb_plan')
      assert.ok(wbPlanEv && Number(wbPlanEv.detail?.hypothesesCount ?? 0) >= 1, 'expected wb_plan cassette replay to emit >=1 hypothesis')
      assert.ok(out.inlineKernelConfirmedSpecs >= 1, 'expected kernel-verified CompositeProofReceipt in ReplaySpecs')
    }
  })
}
