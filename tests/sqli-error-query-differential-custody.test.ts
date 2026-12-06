/**
 * `sqli_error` / `nosqli` clean-twin precision: the `query_differential` family confirms only from its host custody
 * kernel (host-minted `hostBooleanPair` rounds), never from single-hop error-signature matching.
 *
 * Live failure class (Wave #5 clean-twin certification): a clean endpoint confirmed CWE-89 (`sqli_error`, Mode D,
 * one round over two `POST 200 application/json` exchanges) because a benign driver/package token in a JSON error
 * response satisfied the single-hop injection fingerprint rule. Three seams are pinned:
 *   1. claim-less script transcripts route `sqli_error` / `nosqli` through `adjudicateScriptNonAuthzCustody`;
 *   2. a single-hop-CONFIRMED claim-bearing receipt in the family must also clear the custody kernel
 *      (`adjudicateReceiptQueryDifferentialCustody`, used by `submit_verify_script` before persisting);
 *   3. `verify_finding` rejects a confirmed family proof whose `adjudicatorPath` is not the custody kernel;
 *   4. `submit_verify_script` gates EVERY confirmation path (composite, transcript adjudication, universal
 *      `ctx.prove.*`) pre-persist, so a verdict verify_finding would reject never leaves a finding row behind.
 * Host-stamped boolean differential twins keep confirming (recall preserved).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  gateQueryDifferentialCustodyPrePersist,
  queryDifferentialCustodySink,
} from '../src/server/engine/oracle-tool-handlers.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import {
  adjudicateReceiptQueryDifferentialCustody,
  receiptQueryDifferentialOracles,
  scriptNonAuthzCustodyOracleFor,
} from '../src/server/verify/adjudicator/script-nonauthz-custody.ts'
import {
  adjudicateScriptProofTranscript,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { adjudicateTranscript } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  verifyNonAuthzFinding,
  type NonAuthzOracleId,
  type NonAuthzScriptProofResult,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'

const ORIGIN = 'http://127.0.0.1:4200'
const SCRIPT = 'export default async function (ctx) { return true }'
/** Benign driver/package token in a JSON error envelope (no probe string anywhere in the fixture). */
const DRIVER_ERROR_BODY = '{"error":"lookup failed","driver":"psycopg2"}'

const recordsOf = (log: HostFactLog) =>
  log.orderedExchanges().map(f => ({ exchangeId: f.exchangeId, request: { origin: ORIGIN } }))

const claimLess = (log: HostFactLog): ScriptProofTranscriptView => ({
  verdict: { confirmed: false, reason: 'claims_missing', rejectedBy: null },
  receipt: null,
  compositeReceipt: null,
  hostTranscript: log.toHostSignedTranscript(),
  transcriptRecords: recordsOf(log),
})

/** Clean twin: two same-route `POST 200 application/json` exchanges; only the second carries the driver token. */
function cleanTwinErrorLog(runId: string): HostFactLog {
  const log = new HostFactLog({ runId })
  const rec = (exchangeId: string, value: string, body: string) =>
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rest/search',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ q: value }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'user-a',
    })
  rec('c1', 'alpha', '{"results":[]}')
  rec('p1', 'alpha-variant', DRIVER_ERROR_BODY)
  return log
}

/** Host-stamped `ctx.prove.booleanDiff` twin: baseline + two true/false rounds on one host-minted pair. */
function stampedBooleanLog(runId: string, hardened = false): HostFactLog {
  const binding = { origin: ORIGIN, method: 'GET', route: '/items', param: 'id' } as const
  const rows = '{"items":[{"name":"alpha"},{"name":"beta"}]}'
  const log = new HostFactLog({ runId })
  const pair = defaultHostMintedOracle.mintBooleanPair('10', {
    style: 'numeric',
    binding: { runId, ...binding },
  })
  const rec = (exchangeId: string, arm: 'baseline' | 'true' | 'false') => {
    const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, arm, { ...binding, exchangeId })
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/items?id=${encodeURIComponent(stamp.mintedValue)}`,
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: arm === 'false' && !hardened ? '{"items":[]}' : rows,
      actor: 'user-a',
      hostBooleanPair: stamp,
    })
  }
  rec('b', 'baseline')
  for (const r of [1, 2]) {
    rec(`t${r}`, 'true')
    rec(`f${r}`, 'false')
  }
  return log
}

/** Real single-hop receipt verification of a claim-bearing script receipt over the recorded exchanges. */
function verifiedReceipt(log: HostFactLog, runId: string, claim: Record<string, unknown>) {
  const built = buildAgentScriptReceipt({
    claims: [claim],
    exchanges: [],
    factLog: log,
    origin: ORIGIN,
    title: 'clean twin receipt',
    runId,
  })
  assert.ok(built, 'receipt buildable')
  return verifyReceipt(built.receipt, built.transcript, { runId } as never)
}

describe('query_differential routing for claim-less script transcripts', () => {
  test('sqli_error / nosqli take the custody route; sqli_boolean and compute_expr are unchanged', () => {
    for (const cls of ['sqli_error', 'nosqli', 'sqli_boolean', 'ssti'] as const)
      assert.equal(scriptNonAuthzCustodyOracleFor(cls), cls)
    assert.equal(scriptNonAuthzCustodyOracleFor('SQLi-Error'), 'sqli_error')
    for (const cls of ['tenancy_canary', 'xss_reflected', 'ssrf', '', null])
      assert.equal(scriptNonAuthzCustodyOracleFor(cls), null, String(cls))
  })

  test('receipt family oracles come from host data; the hint only refines a generic injection receipt', () => {
    const fp = { fingerprint: { family: 'sqli', label: 'postgres' } }
    assert.deepEqual([...receiptQueryDifferentialOracles({ vulnClass: 'sqli_error' })].sort(), [
      'sqli_boolean',
      'sqli_error',
    ])
    assert.deepEqual(receiptQueryDifferentialOracles({ vulnClass: 'nosqli' }), ['nosqli'])
    assert.ok(
      receiptQueryDifferentialOracles({ vulnClass: 'injection', evidence: fp }).includes(
        'sqli_error',
      ),
    )
    assert.deepEqual(receiptQueryDifferentialOracles({ vulnClass: 'injection' }), [])
    assert.deepEqual(receiptQueryDifferentialOracles({ vulnClass: 'injection' }, 'sqli_error'), [
      'sqli_error',
    ])
    assert.equal(
      receiptQueryDifferentialOracles({ vulnClass: 'sqli_error' }, 'sqli_error')[0],
      'sqli_error',
      'the routing hint is tried first',
    )
    // A specific non-family receipt class is never re-routed by a worker hint.
    for (const vulnClass of ['ssti', 'xss_reflected', 'ssrf', 'bola'])
      assert.deepEqual(receiptQueryDifferentialOracles({ vulnClass }, 'sqli_error'), [], vulnClass)
  })
})

describe('clean twin (0 FP): a driver token in one JSON error response never confirms the family', () => {
  test('claim-less transcript: typed custody rejection instead of single-hop error-signature matching', () => {
    const runId = 'run-sqli-error-claimless'
    const log = cleanTwinErrorLog(runId)
    // Fixture realism: the single-hop fingerprint rule alone accepts this shape (the live bypass).
    const generic = adjudicateTranscript({
      hostTranscript: log.toHostSignedTranscript(),
      exchangeOrigins: new Map(recordsOf(log).map(r => [r.exchangeId, ORIGIN])),
      runId,
      personas: new Map(),
      vulnClassHint: 'sqli_error',
      credentialProvenance: null,
    })
    assert.equal(generic.adjudicatorPath, 'single_hop_kernel')
    assert.equal(generic.confirmed, true, 'precondition: single-hop path is the bypass shape')
    for (const hint of ['sqli_error', 'nosqli', 'SQLi Error']) {
      const adj = adjudicateScriptProofTranscript({
        proof: claimLess(log),
        runId,
        vulnClassHint: hint,
      })
      assert.ok(adj, hint)
      assert.equal(adj.trigger, 'non_authz_custody_class', hint)
      assert.equal(adj.confirmed, false, hint)
      assert.equal(adj.receiptRow, undefined, hint)
      assert.equal(adj.adjudicatorPath, 'v8_family_kernel', hint)
      assert.equal(adj.rejectedBy, 'host_boolean_pair_custody_missing', hint)
      assert.ok(adj.recoveryHint?.trim(), `${hint}: actionable recovery hint`)
    }
  })

  test('claim-bearing injection / sqli receipt confirmed single-hop is rejected by the custody gate', () => {
    const runId = 'run-sqli-error-receipt'
    const log = cleanTwinErrorLog(runId)
    for (const vulnClass of ['sqli', 'sqli_error', 'injection', 'nosqli']) {
      const verification = verifiedReceipt(log, runId, {
        kind: 'impact',
        impactClass: 'injection',
        vulnClass,
        probeExchangeId: 'p1',
        controlExchangeIds: ['c1'],
      })
      assert.equal(verification.confirmed, true, `${vulnClass}: precondition single-hop confirmed`)
      assert.equal(verification.rule, 'impact')
      const proof = {
        receipt: { verification },
        hostTranscript: log.toHostSignedTranscript(),
        transcriptRecords: recordsOf(log),
      }
      const gate = adjudicateReceiptQueryDifferentialCustody(proof, runId)
      assert.ok(gate, `${vulnClass}: family receipt is gated`)
      assert.equal(gate.confirmed, false, vulnClass)
      assert.equal(gate.receiptRow, undefined, vulnClass)
      assert.equal(gate.rejectedBy, 'host_boolean_pair_custody_missing', vulnClass)
      // No host transcript at all is judged as an empty one: still fail closed.
      const bare = adjudicateReceiptQueryDifferentialCustody(
        { ...proof, hostTranscript: null },
        runId,
      )
      assert.equal(bare?.confirmed, false, `${vulnClass}: missing transcript`)
    }
  })

  test('unconfirmed or non-family receipts are left to their own verdict', () => {
    const verification = { confirmed: true, vulnClass: 'xss_reflected' }
    const transcript = { hostTranscript: null, transcriptRecords: [] }
    assert.equal(
      adjudicateReceiptQueryDifferentialCustody({ ...transcript, receipt: { verification } }, 'r'),
      null,
    )
    assert.equal(
      adjudicateReceiptQueryDifferentialCustody(
        { ...transcript, receipt: { verification: { confirmed: false, vulnClass: 'sqli_error' } } },
        'r',
      ),
      null,
    )
    assert.equal(
      adjudicateReceiptQueryDifferentialCustody({ ...transcript, receipt: null }, 'r'),
      null,
    )
  })
})

describe('verify_finding: a confirmed family proof needs the custody kernel adjudicatorPath', () => {
  const sinkSpy = () => {
    const persisted: unknown[] = []
    const sink = {
      confirm(outcome: unknown) {
        persisted.push(outcome)
        return { findingId: 'f-qd-gate', created: true }
      },
    } as unknown as FindingSink
    return { sink, persisted }
  }
  const nonAuthz = (oracle: NonAuthzOracleId, res: NonAuthzScriptProofResult) => {
    const { sink, persisted } = sinkSpy()
    const out = verifyNonAuthzFinding({
      oracle,
      factLog: new HostFactLog({ runId: 'run-qd-gate' }),
      exchangeIds: [],
      script: SCRIPT,
      sink,
      runScriptProof: async () => res,
    })
    return { out, persisted }
  }
  const confirmedStub = (
    vulnClass: string,
    adjudicatorPath?: string,
  ): NonAuthzScriptProofResult => ({
    confirmed: true,
    reason: 'host settled',
    vulnClass,
    findingId: 'f-stub',
    ...(adjudicatorPath ? { adjudicatorPath } : {}),
  })

  test('single-hop / unattributed confirmations of sqli_error, nosqli, sqli_boolean are rejected', async () => {
    for (const oracle of ['sqli_error', 'nosqli', 'sqli_boolean'] as const) {
      for (const path of ['single_hop_kernel', 'none', undefined]) {
        const { out, persisted } = nonAuthz(oracle, confirmedStub(oracle, path))
        const res = await out
        assert.equal(res.verified, false, `${oracle}/${path}`)
        assert.equal(!res.verified && res.failureCode, 'query_differential_custody_missing')
        assert.equal(!res.verified && res.rejectedBy, 'kernel:query_differential')
        assert.equal(persisted.length, 0, `${oracle}/${path}: nothing persisted`)
      }
    }
  })

  test('custody-kernel confirmations and other families are unchanged', async () => {
    const custody = await nonAuthz('sqli_error', confirmedStub('sqli_error', 'v8_family_kernel'))
      .out
    assert.equal(custody.verified, true)
    assert.equal(custody.verified && custody.vulnClass, 'sqli_error')
    const ssrf = await nonAuthz('ssrf', confirmedStub('ssrf')).out
    assert.equal(ssrf.verified, true, 'non-family oracles keep their seam')
  })

  test('Mode D: a host-confirmed sqli_error class settled single-hop is rejected', async () => {
    const modeD = (res: NonAuthzScriptProofResult) =>
      executeVerifyFinding(
        { script: SCRIPT, title: 'qd gate mode D' },
        {
          factLog: new HostFactLog({ runId: 'run-qd-gate-d' }),
          personas: new Map(),
          transport: async () => {
            throw new Error('Mode D never uses the choreography transport')
          },
          runScriptProof: async () => res,
        },
      )
    const single = await modeD(confirmedStub('sqli_error', 'single_hop_kernel'))
    assert.equal(single.verified, false)
    assert.equal(!single.verified && single.failureCode, 'query_differential_custody_missing')
    const custody = await modeD(confirmedStub('sqli_error', 'v8_family_kernel'))
    assert.equal(custody.verified, true)
  })
})

describe('recall preserved: host-stamped boolean differential twins still confirm', () => {
  test('claim-less stamped twin confirms through the custody kernel; hardened twin rejects', () => {
    const runId = 'run-qd-recall-claimless'
    for (const hint of ['sqli_boolean', 'nosqli']) {
      const adj = adjudicateScriptProofTranscript({
        proof: claimLess(stampedBooleanLog(runId)),
        runId,
        vulnClassHint: hint,
      })
      assert.equal(adj?.confirmed, true, `${hint}: ${adj?.reason}`)
      assert.equal(adj?.adjudicatorPath, 'v8_family_kernel')
      assert.ok(adj?.receiptRow, hint)
    }
    const hardened = adjudicateScriptProofTranscript({
      proof: claimLess(stampedBooleanLog(runId, true)),
      runId,
      vulnClassHint: 'sqli_boolean',
    })
    assert.equal(hardened?.confirmed, false)
  })

  test('a host-stamped boolean receipt clears the custody gate under every family hint', () => {
    const runId = 'run-qd-recall-receipt'
    const log = stampedBooleanLog(runId)
    const verification = verifiedReceipt(log, runId, {
      kind: 'structural_diff',
      vulnClass: 'sqli',
      baselineIds: ['b'],
      controlIds: ['t1', 't2'],
      variantIds: ['f1', 'f2'],
    })
    assert.equal(verification.confirmed, true, verification.reason)
    const proof = {
      receipt: { verification },
      hostTranscript: log.toHostSignedTranscript(),
      transcriptRecords: recordsOf(log),
    }
    // `sqli_error` is tried first under its hint; the error-arm kernel rejects and the boolean kernel confirms.
    for (const hint of [undefined, 'sqli_boolean', 'sqli_error']) {
      const gate = adjudicateReceiptQueryDifferentialCustody(proof, runId, hint)
      assert.equal(gate?.confirmed, true, `hint=${hint}: ${gate?.reason}`)
      assert.equal(gate?.adjudicatorPath, 'v8_family_kernel')
    }
  })
})

describe('submit_verify_script pre-persist custody gate: every confirmation path, zero finding rows', () => {
  const recordingSink = () => {
    const persistedFindings: unknown[] = []
    const sink = {
      confirm(outcome: unknown) {
        persistedFindings.push(outcome)
        return { findingId: `f-${persistedFindings.length}`, created: true }
      },
      adoptPersisted() {},
      get confirmedPersisted() {
        return persistedFindings.length
      },
    } as unknown as FindingSink
    return { sink, persistedFindings }
  }
  const view = (log: HostFactLog) => ({
    receipt: null,
    hostTranscript: log.toHostSignedTranscript(),
    transcriptRecords: recordsOf(log),
  })

  test('composite receipt with a family terminal class (no custody kernel) is rejected pre-persist', () => {
    const runId = 'run-qd-pre-persist-composite'
    const log = cleanTwinErrorLog(runId)
    for (const terminal of ['sqli_error', 'nosqli', 'SQLi Error']) {
      for (const hint of [undefined, 'sqli_error', 'ssrf']) {
        const gate = gateQueryDifferentialCustodyPrePersist({
          proof: view(log),
          runId,
          vulnClassHint: hint ?? null,
          adjudicatorPath: 'composite_kernel',
          confirmedClasses: [terminal],
        })
        const label = `${terminal}/${hint}`
        assert.ok(gate, `${label}: gated`)
        assert.equal(gate.confirmed, false, label)
        assert.equal(gate.receiptRow, undefined, `${label}: no receipt row to persist`)
        assert.equal(gate.adjudicatorPath, 'v8_family_kernel', label)
        assert.equal(gate.rejectedBy, 'host_boolean_pair_custody_missing', label)
      }
    }
  })

  test('generic single_hop_kernel transcript confirmation under sqli_error is rejected pre-persist', () => {
    const runId = 'run-qd-pre-persist-generic'
    const log = cleanTwinErrorLog(runId)
    const generic = adjudicateTranscript({
      hostTranscript: log.toHostSignedTranscript(),
      exchangeOrigins: new Map(recordsOf(log).map(r => [r.exchangeId, ORIGIN])),
      runId,
      personas: new Map(),
      vulnClassHint: 'sqli_error',
      credentialProvenance: null,
    })
    assert.equal(generic.confirmed, true, 'precondition: the bypass shape confirms single-hop')
    assert.equal(generic.adjudicatorPath, 'single_hop_kernel')
    const gate = gateQueryDifferentialCustodyPrePersist({
      proof: view(log),
      runId,
      vulnClassHint: 'sqli_error',
      adjudicatorPath: generic.adjudicatorPath,
      confirmedClasses: [generic.vulnClass, generic.receiptRow?.receipt.vulnClass],
    })
    assert.equal(gate?.confirmed, false)
    assert.equal(gate?.receiptRow, undefined)
    assert.equal(gate?.rejectedBy, 'host_boolean_pair_custody_missing')
  })

  test('universal ctx.prove.* verdicts under a family hint or class write 0 finding rows', () => {
    const outcome = (vulnClass: string) => ({ kind: 'kernel', vulnClass }) as never
    for (const [hint, vulnClass] of [
      ['sqli_error', 'bola'],
      ['sqli_boolean', 'bola'],
      [undefined, 'nosqli'],
    ] as const) {
      const { sink, persistedFindings } = recordingSink()
      const gated = queryDifferentialCustodySink(sink, hint ?? null)
      assert.throws(() => gated.confirm(outcome(vulnClass)), /query_differential_custody_missing/)
      assert.equal(persistedFindings.length, 0, `${hint}/${vulnClass}: zero rows written`)
      assert.deepEqual(gated.blockedClasses, [vulnClass])
      const runId = `run-qd-universal-${vulnClass}`
      const gate = gateQueryDifferentialCustodyPrePersist({
        proof: view(cleanTwinErrorLog(runId)),
        runId,
        vulnClassHint: hint ?? null,
        adjudicatorPath: 'universal_prove',
        confirmedClasses: gated.blockedClasses,
      })
      assert.equal(gate?.confirmed, false, `${hint}/${vulnClass}: typed custody rejection`)
    }
    const { sink, persistedFindings } = recordingSink()
    const passthrough = queryDifferentialCustodySink(sink, 'ssrf')
    assert.equal(passthrough.confirm(outcome('bola')).findingId, 'f-1')
    assert.equal(persistedFindings.length, 1, 'non-family universal verdicts persist unchanged')
    assert.equal(passthrough.confirmedPersisted, 1)
  })

  test('recall: v8_family_kernel confirmations pass; a stamped twin re-judged from a composite confirms', () => {
    const runId = 'run-qd-pre-persist-recall'
    const log = stampedBooleanLog(runId)
    for (const hint of ['sqli_boolean', 'sqli_error', null])
      assert.equal(
        gateQueryDifferentialCustodyPrePersist({
          proof: view(log),
          runId,
          vulnClassHint: hint,
          adjudicatorPath: 'v8_family_kernel',
          confirmedClasses: ['sqli_boolean'],
        }),
        null,
        `hint=${hint}: custody-kernel confirmation is not re-gated`,
      )
    const rejudged = gateQueryDifferentialCustodyPrePersist({
      proof: view(log),
      runId,
      vulnClassHint: 'sqli_boolean',
      adjudicatorPath: 'composite_kernel',
      confirmedClasses: ['sqli_boolean'],
    })
    assert.equal(rejudged?.confirmed, true, rejudged?.reason ?? 'no outcome')
    assert.equal(rejudged?.adjudicatorPath, 'v8_family_kernel')
    assert.ok(rejudged?.receiptRow, 'custody receipt row is what gets persisted')
    // Outside the family and with no family hint: never gated.
    assert.equal(
      gateQueryDifferentialCustodyPrePersist({
        proof: view(log),
        runId,
        adjudicatorPath: 'composite_kernel',
        confirmedClasses: ['ssrf', 'bola'],
      }),
      null,
    )
  })
})
