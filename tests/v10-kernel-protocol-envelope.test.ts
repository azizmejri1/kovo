// @kernel
/**
 * V10-P1 Phase 1 Confirmation-Kernel ProtocolEnvelopeCodec & SCA Subpath Binding Suite.
 *
 * Hermetic TP + FP verification covering:
 *  1. GraphQL / tRPC / JSON-RPC BOLA & AuthZ in `composite-receipt.ts` + `victim-setup-idor.ts`
 *     (exact `operationKey`, typed `SemanticOutcome` denials with null/absent data, read-op
 *     recognition for `POST` GraphQL queries / JSON-RPC reads, and operationKey-scoped publicness veto).
 *  2. `proof-kernel/publicness.ts` operationKey scoping (anon `__typename` never vetoes `getRecord`;
 *     anon `200 + data` on `getRecord` DOES veto; anon `200 + FORBIDDEN` never vetoes).
 *  3. `engine/causal-autocompiler.ts` + `causal-autocompiler-emit.ts` (GraphQL query read classification,
 *     observed semantic-denial control pairing, and POST GraphQL query pre/post-mutation readbacks).
 *  4. `kernel/oracles/sca-corroborated-cve.ts` (subpath/symbol reachability fail-closed enforcement
 *     for `hono/css`, `declared_only`/`not_applicable` rejection, and true CVSS severity propagation).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CausalEdgeBinding,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateScaCorroboratedCve,
  type ScaCorroboratedCveInput,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { assessPublicness, evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://app.v10-envelope.test'
const KEY = 'v10-kernel-protocol-envelope-signing-key-987654321'

const GQL_CREATE = 'mutation CreateRecord($title: String!) { createRecord(title: $title) { id owner_id title secret } }'
const GQL_GET = 'query GetRecord($id: ID!) { getRecord(id: $id) { id owner_id title secret } }'
const GQL_UPDATE = 'mutation UpdateRecord($id: ID!, $title: String!) { updateRecord(id: $id, title: $title) { id title } }'
const GQL_OTHER = 'query AdminAuditLog($id: ID!) { adminAuditLog(id: $id) { id entry } }'
const GQL_TYPENAME = 'query { __typename }'

let clock = 1_750_000_000_000
let seqCounter = 0

function makeEntry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  opts: {
    persona?: string | null
    role?: ImpactStep['actor']['role']
    tenant?: string | null
    roleLabel?: string | null
    requestJson?: unknown
    requestBody?: string
    requestHeaders?: Record<string, string>
    json?: unknown
    body?: string
    responseHeaders?: Record<string, string>
    entityId?: string
    timestampMs?: number
  } = {},
): HostTranscriptEntry {
  clock += 200
  seqCounter += 1
  const persona = opts.persona ?? null
  const body = opts.body ?? (opts.json !== undefined ? JSON.stringify(opts.json) : '')
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: {
      handle: persona,
      role: opts.role ?? null,
      tenant: opts.tenant ?? null,
      auth: persona ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
    ...(opts.json !== undefined ? { json: opts.json } : {}),
    body,
    requestHeaders: opts.requestHeaders ?? (persona ? { authorization: `Bearer tok-${persona}` } : {}),
    responseHeaders: opts.responseHeaders ?? { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: seqCounter,
    origin: ORIGIN,
    timestampMs: opts.timestampMs ?? clock,
    actorPersona: persona,
    actorRoleLabel: opts.roleLabel ?? (persona && opts.tenant ? `member (${opts.tenant})` : null),
    cleanSession: true,
    ...(opts.entityId ? { entityId: opts.entityId } : {}),
    step,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function makeTwoHopReceipt(
  chainId: string,
  setupEx: HostTranscriptEntry,
  termEx: HostTranscriptEntry,
  controlIds: string[],
  readbackIds: string[] = [],
  causalEdges: CausalEdgeBinding[] = [],
): CompositeProofReceipt {
  return {
    chainId,
    terminalVulnClass: 'bola',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'graphql',
        target: { origin: ORIGIN, method: setupEx.step.method, pathAndQuery: setupEx.step.pathAndQuery },
        exchangeIds: [setupEx.exchangeId],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Victim user_a creates a fresh private record.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop_2',
        surface: 'graphql',
        target: { origin: ORIGIN, method: termEx.step.method, pathAndQuery: termEx.step.pathAndQuery },
        exchangeIds: [termEx.exchangeId],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Attacker user_b accesses victim record across tenant boundary.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges,
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: termEx.exchangeId,
      claimedImpact: 'Cross-account GraphQL BOLA confirmed via ProtocolEnvelopeCodec.',
      summary: 'Cross-account GraphQL BOLA confirmed via ProtocolEnvelopeCodec.',
      preChainControlExchangeIds: controlIds,
      postChainReadbackExchangeIds: readbackIds,
    },
    replayMode: 'fresh_clean_replay',
  }
}

const VERIFY_OPTS: CompositeVerifyOptions = {
  signingKey: KEY,
  attackerPersonas: ['user_b'],
  personaRoleLabels: { user_a: 'member (tenant_a)', user_b: 'member (tenant_b)' },
  autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
}

describe('V10-P1 Confirmation Kernel: GraphQL / tRPC / JSON-RPC ProtocolEnvelopeCodec (@kernel)', () => {
  it('TP: GraphQL BOLA read confirms with anon 200+FORBIDDEN control even when unrelated anon __typename returns 200', () => {
    const anonTypename = makeEntry('ex_anon_typename', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: GQL_TYPENAME },
      json: { data: { __typename: 'Query' } },
    })
    const setup = makeEntry('ex_setup', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'CreateRecord', query: GQL_CREATE, variables: { title: 'Private Q4 filing' } },
      json: { data: { createRecord: { id: 'rec_gql_101', owner_id: 'user_a', title: 'Private Q4 filing', secret: 'Confidential payroll sheet alpha' } } },
    })
    const ctrl = makeEntry('ex_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_gql_101' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    const probe = makeEntry('ex_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_gql_101' } },
      json: { data: { getRecord: { id: 'rec_gql_101', owner_id: 'user_a', title: 'Private Q4 filing', secret: 'Confidential payroll sheet alpha' } } },
    })
    const res = verifyCompositeReceipt(
      makeTwoHopReceipt('v10-gql-read-tp', setup, probe, [ctrl.exchangeId]),
      { entries: [anonTypename, setup, ctrl, probe] },
      VERIFY_OPTS,
    )
    assert.equal(res.confirmed, true, `expected GraphQL BOLA TP to confirm: ${res.reason}`)
  })

  it('TP: GraphQL mutation IDOR confirms with POST GraphQL query readback proving persisted cross-account write', () => {
    const setup = makeEntry('ex_mut_setup', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'CreateRecord', query: GQL_CREATE, variables: { title: 'Original title' } },
      json: { data: { createRecord: { id: 'rec_gql_202', owner_id: 'user_a', title: 'Original title', secret: 'Victim payload' } } },
    })
    const ctrl = makeEntry('ex_mut_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'UpdateRecord', query: GQL_UPDATE, variables: { id: 'rec_gql_202', title: 'Tampered by user_b' } },
      json: { data: { updateRecord: null }, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] },
    })
    const probe = makeEntry('ex_mut_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'UpdateRecord', query: GQL_UPDATE, variables: { id: 'rec_gql_202', title: 'Tampered by user_b' } },
      json: { data: { updateRecord: { id: 'rec_gql_202', title: 'Tampered by user_b' } } },
    })
    const readback = makeEntry('ex_mut_rb', 'control', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_gql_202' } },
      json: { data: { getRecord: { id: 'rec_gql_202', owner_id: 'user_a', title: 'Tampered by user_b', secret: 'Victim payload' } } },
    })
    const res = verifyCompositeReceipt(
      makeTwoHopReceipt('v10-gql-mut-tp', setup, probe, [ctrl.exchangeId], [readback.exchangeId]),
      { entries: [setup, ctrl, probe, readback] },
      VERIFY_OPTS,
    )
    assert.equal(res.confirmed, true, `expected GraphQL mutation IDOR with POST query readback to confirm: ${res.reason}`)
  })

  it('FP guards: rejects GraphQL 200+FORBIDDEN probe, partial-data control, untyped message control, BAD_USER_INPUT control, unsighted NOT_FOUND control, mismatched opKey, inline-arg mismatch, public op veto, query setup, and unrelated GraphQL readback', () => {
    const setup = makeEntry('fp_setup', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'CreateRecord', query: GQL_CREATE, variables: { title: 'Private note' } },
      json: { data: { createRecord: { id: 'rec_fp_303', owner_id: 'user_a', title: 'Private note', secret: 'Secret fiscal ledger 303' } } },
    })
    const goodCtrl = makeEntry('fp_good_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    const goodProbe = makeEntry('fp_good_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: { id: 'rec_fp_303', owner_id: 'user_a', title: 'Private note', secret: 'Secret fiscal ledger 303' } } },
    })

    // 1. Denied probe (200 + FORBIDDEN + null data)
    const deniedProbe = makeEntry('fp_denied_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-1', setup, deniedProbe, [goodCtrl.exchangeId]), { entries: [setup, goodCtrl, deniedProbe] }, VERIFY_OPTS).confirmed, false)

    // 2. Control with substantive data alongside FORBIDDEN error
    const partialDataCtrl = makeEntry('fp_partial_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: { id: 'rec_fp_303', title: 'Leaked' } }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-2', setup, goodProbe, [partialDataCtrl.exchangeId]), { entries: [setup, partialDataCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)

    // 3. Control with untyped message-only error (no extensions.code / code / status)
    const untypedCtrl = makeEntry('fp_untyped_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden' }] },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-3', setup, goodProbe, [untypedCtrl.exchangeId]), { entries: [setup, untypedCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)

    // 4. Control with validation error BAD_USER_INPUT
    const invalidCtrl = makeEntry('fp_invalid_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Bad input', extensions: { code: 'BAD_USER_INPUT' } }] },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-4', setup, goodProbe, [invalidCtrl.exchangeId]), { entries: [setup, invalidCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)

    // 5. Unsighted sibling NOT_FOUND control
    const unsightedNfCtrl = makeEntry('fp_nf_ctrl', 'control', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_never_existed_999' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Not found', extensions: { code: 'NOT_FOUND' } }] },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-5', setup, goodProbe, [unsightedNfCtrl.exchangeId]), { entries: [setup, unsightedNfCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)

    // 6. Mismatched GraphQL operation control (both 200 FORBIDDEN and literal 403)
    for (const [tag, st] of [['200', 200], ['403', 403]] as const) {
      const mismatchCtrl = makeEntry(`fp_mismatch_${tag}`, 'control', 'POST', st, '/graphql', {
        requestJson: { operationName: 'AdminAuditLog', query: GQL_OTHER, variables: { id: 'rec_fp_303' } },
        json: { data: { adminAuditLog: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
      })
      assert.equal(verifyCompositeReceipt(makeTwoHopReceipt(`fp-6-${tag}`, setup, goodProbe, [mismatchCtrl.exchangeId]), { entries: [setup, mismatchCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)
    }

    // 7. Inline GraphQL query argument mismatch (org_b vs org_a)
    const inlineCtrl = makeEntry('fp_inline_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: 'query GetRecord($id: ID!) { getRecord(org: "org_b", id: $id) { id title secret } }', variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    const inlineProbe = makeEntry('fp_inline_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: 'query GetRecord($id: ID!) { getRecord(org: "org_a", id: $id) { id title secret } }', variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: { id: 'rec_fp_303', owner_id: 'user_a', title: 'Private note', secret: 'Secret fiscal ledger 303' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-7', setup, inlineProbe, [inlineCtrl.exchangeId]), { entries: [setup, inlineCtrl, inlineProbe] }, VERIFY_OPTS).confirmed, false)

    // 8. Public GraphQL operation (anon gets 200 + data on SAME getRecord operationKey -> MUST veto!)
    const anonSameOp = makeEntry('fp_anon_same_op', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_fp_303' } },
      json: { data: { getRecord: { id: 'rec_fp_303', owner_id: 'user_a', title: 'Private note', secret: 'Secret fiscal ledger 303' } } },
    })
    const vetoRes = verifyCompositeReceipt(makeTwoHopReceipt('fp-8', setup, goodProbe, [goodCtrl.exchangeId]), { entries: [setup, anonSameOp, goodCtrl, goodProbe] }, VERIFY_OPTS)
    assert.equal(vetoRes.confirmed, false)
    assert.match(vetoRes.reason, /victim_setup_idor_public_route/)

    // 9. POST GraphQL query cannot be used as a victim setup creation hop
    const querySetup = makeEntry('fp_query_setup', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'GetRecord', query: GQL_GET, variables: { id: 'rec_existing_1' } },
      json: { data: { getRecord: { id: 'rec_fp_303', owner_id: 'user_a', title: 'Private note', secret: 'Secret fiscal ledger 303' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-9', querySetup, goodProbe, [goodCtrl.exchangeId]), { entries: [querySetup, goodCtrl, goodProbe] }, VERIFY_OPTS).confirmed, false)

    // 10. GraphQL mutation with unrelated POST GraphQL query readback (missing minted ID) must reject
    const mutCtrl = makeEntry('fp_mut_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { operationName: 'UpdateRecord', query: GQL_UPDATE, variables: { id: 'rec_fp_303', title: 'Mutated' } },
      json: { data: { updateRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    const mutProbe = makeEntry('fp_mut_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { operationName: 'UpdateRecord', query: GQL_UPDATE, variables: { id: 'rec_fp_303', title: 'Mutated' } },
      json: { data: { updateRecord: { id: 'rec_fp_303', title: 'Mutated' } } },
    })
    const unrelatedRb = makeEntry('fp_unrelated_rb', 'control', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { query: 'query { viewer { name title } }' },
      json: { data: { viewer: { name: 'user_a', title: 'Mutated' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('fp-10', setup, mutProbe, [mutCtrl.exchangeId], [unrelatedRb.exchangeId]), { entries: [setup, mutCtrl, mutProbe, unrelatedRb] }, VERIFY_OPTS).confirmed, false)
  })

  it('TP + FP: tRPC and JSON-RPC structured semantic denials confirm on exact operationKey and reject mismatches', () => {
    // tRPC TP + procedure mismatch FP
    const trpcSetup = makeEntry('trpc_setup', 'setup', 'POST', 200, '/api/trpc/record.create', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { title: 'Private tRPC doc' },
      json: { result: { data: { id: 'trpc_rec_77', owner_id: 'user_a', title: 'Private tRPC doc', secret: 'Sensitive tRPC memo' } } },
    })
    const trpcCtrl = makeEntry('trpc_ctrl', 'control', 'GET', 200, '/api/trpc/record.get?input=%7B%22id%22%3A%22trpc_rec_77%22%7D', {
      json: { error: { data: { code: 'FORBIDDEN', httpStatus: 403 }, message: 'Forbidden' } },
    })
    const trpcMismatch = makeEntry('trpc_mismatch', 'control', 'GET', 200, '/api/trpc/admin.audit?input=%7B%22id%22%3A%22trpc_rec_77%22%7D', {
      json: { error: { data: { code: 'FORBIDDEN', httpStatus: 403 }, message: 'Forbidden' } },
    })
    const trpcProbe = makeEntry('trpc_probe', 'probe', 'GET', 200, '/api/trpc/record.get?input=%7B%22id%22%3A%22trpc_rec_77%22%7D', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      json: { result: { data: { id: 'trpc_rec_77', owner_id: 'user_a', title: 'Private tRPC doc', secret: 'Sensitive tRPC memo' } } },
    })
    const trpcEdges: CausalEdgeBinding[] = [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex('trpc_rec_77') }]
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('v10-trpc-tp', trpcSetup, trpcProbe, [trpcCtrl.exchangeId], [], trpcEdges), { entries: [trpcSetup, trpcCtrl, trpcProbe] }, VERIFY_OPTS).confirmed, true)
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('v10-trpc-fp', trpcSetup, trpcProbe, [trpcMismatch.exchangeId], [], trpcEdges), { entries: [trpcSetup, trpcMismatch, trpcProbe] }, VERIFY_OPTS).confirmed, false)

    // JSON-RPC TP (POST read op `getRecord`) + method mismatch FP
    const rpcSetup = makeEntry('rpc_setup', 'setup', 'POST', 200, '/rpc', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { jsonrpc: '2.0', id: 1, method: 'createRecord', params: { title: 'Private RPC doc' } },
      json: { jsonrpc: '2.0', id: 1, result: { id: 'rpc_rec_88', owner_id: 'user_a', title: 'Private RPC doc', secret: 'Sensitive RPC vault note' } },
    })
    const rpcCtrl = makeEntry('rpc_ctrl', 'control', 'POST', 200, '/rpc', {
      requestJson: { jsonrpc: '2.0', id: 2, method: 'getRecord', params: { id: 'rpc_rec_88' } },
      json: { jsonrpc: '2.0', id: 2, error: { code: -32003, message: 'Forbidden' } },
    })
    const rpcMismatch = makeEntry('rpc_mismatch', 'control', 'POST', 200, '/rpc', {
      requestJson: { jsonrpc: '2.0', id: 2, method: 'adminAudit', params: { id: 'rpc_rec_88' } },
      json: { jsonrpc: '2.0', id: 2, error: { code: -32003, message: 'Forbidden' } },
    })
    const rpcProbe = makeEntry('rpc_probe', 'probe', 'POST', 200, '/rpc', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { jsonrpc: '2.0', id: 3, method: 'getRecord', params: { id: 'rpc_rec_88' } },
      json: { jsonrpc: '2.0', id: 3, result: { id: 'rpc_rec_88', owner_id: 'user_a', title: 'Private RPC doc', secret: 'Sensitive RPC vault note' } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('v10-rpc-tp', rpcSetup, rpcProbe, [rpcCtrl.exchangeId]), { entries: [rpcSetup, rpcCtrl, rpcProbe] }, VERIFY_OPTS).confirmed, true)
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('v10-rpc-fp', rpcSetup, rpcProbe, [rpcMismatch.exchangeId]), { entries: [rpcSetup, rpcMismatch, rpcProbe] }, VERIFY_OPTS).confirmed, false)
  })

  it('R3-05 Opus review regressions (B1–B5 + Should-Fix): batch slot-swap, persisted hash spoof, unbound sibling FORBIDDEN, publicness veto evasions, partial GraphQL share/mutation, literal 403 var mismatch, and codec hardening', () => {
    const setup = makeEntry('r3_setup', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { operationName: 'CreateRecord', query: GQL_CREATE, variables: { title: 'Private R3-05 audit filing' } },
      json: { data: { createRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })

    // B1: GraphQL batch slot-swap control vs probe MUST reject with victim_setup_idor_missing_denied_control
    const b1Ctrl = makeEntry('r3_b1_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: [
        { query: GQL_GET, variables: { id: 'rec_r3_505' } },
        { query: 'query($id: ID!) { recordPreview(id: $id) { id owner_id title } }', variables: { id: 'rec_own_1' } },
      ],
      json: [
        { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
        { data: { recordPreview: null }, errors: [{ message: 'Forbidden', path: ['recordPreview'], extensions: { code: 'FORBIDDEN' } }] },
      ],
    })
    const b1Probe = makeEntry('r3_b1_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: [
        { query: 'query($id: ID!) { recordPreview(id: $id) { id owner_id title } }', variables: { id: 'rec_r3_505' } },
        { query: GQL_GET, variables: { id: 'rec_own_1' } },
      ],
      json: [
        { data: { recordPreview: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing' } } },
        { data: { getRecord: { id: 'rec_own_1', owner_id: 'user_b', title: 'Own note', secret: 'Own secret' } } },
      ],
    })
    const b1Res = verifyCompositeReceipt(makeTwoHopReceipt('r3-b1-swap', setup, b1Probe, [b1Ctrl.exchangeId]), { entries: [setup, b1Ctrl, b1Probe] }, VERIFY_OPTS)
    assert.equal(b1Res.confirmed, false)
    assert.match(b1Res.reason, /victim_setup_idor_missing_denied_control/)

    // Non-vacuous B1 TP: identical, non-swapped batch (matching control + probe slot order) DOES confirm
    const b1MatchedProbe = makeEntry('r3_b1_probe_ok', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: [
        { query: GQL_GET, variables: { id: 'rec_r3_505' } },
        { query: 'query($id: ID!) { recordPreview(id: $id) { id owner_id title } }', variables: { id: 'rec_own_1' } },
      ],
      json: [
        { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
        { data: { recordPreview: { id: 'rec_own_1', owner_id: 'user_b', title: 'Own note' } } },
      ],
    })
    const b1TpRes = verifyCompositeReceipt(makeTwoHopReceipt('r3-b1-tp', setup, b1MatchedProbe, [b1Ctrl.exchangeId]), { entries: [setup, b1Ctrl, b1MatchedProbe] }, VERIFY_OPTS)
    assert.equal(b1TpRes.confirmed, true, `identical non-swapped batch must still confirm: ${b1TpRes.reason}`)

    // B2: Persisted-query opId keyed on sha256Hash (same client-chosen operationName with different hash MUST reject; matching hash on GET APQ confirms)
    const hashA = 'a'.repeat(64)
    const hashB = 'b'.repeat(64)
    const apqPath = (hash: string) => `/graphql?operationName=GetRecord&variables=${encodeURIComponent(JSON.stringify({ id: 'rec_r3_505' }))}&extensions=${encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, sha256Hash: hash } }))}`
    const b2CtrlSpoof = makeEntry('r3_b2_ctrl_spoof', 'control', 'GET', 200, apqPath(hashA), {
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b2CtrlMatch = makeEntry('r3_b2_ctrl_match', 'control', 'GET', 200, apqPath(hashB), {
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b2Probe = makeEntry('r3_b2_probe', 'probe', 'GET', 200, apqPath(hashB), {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    const b2Edges: CausalEdgeBinding[] = [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex('rec_r3_505') }]
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b2-fp', setup, b2Probe, [b2CtrlSpoof.exchangeId], [], b2Edges), { entries: [setup, b2CtrlSpoof, b2Probe] }, VERIFY_OPTS).confirmed, false)
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b2-tp', setup, b2Probe, [b2CtrlMatch.exchangeId], [], b2Edges), { entries: [setup, b2CtrlMatch, b2Probe] }, VERIFY_OPTS).confirmed, true)
    // POST persisted queries also key strictly on full sha256Hash (never client-chosen operationName)
    const postPqA = decodeProtocolRequest({ method: 'POST', path: '/graphql', body: { operationName: 'GetRecord', variables: { id: '1' }, extensions: { persistedQuery: { version: 1, sha256Hash: hashA } } } })
    const postPqB = decodeProtocolRequest({ method: 'POST', path: '/graphql', body: { operationName: 'GetRecord', variables: { id: '1' }, extensions: { persistedQuery: { version: 1, sha256Hash: hashB } } } })
    assert.equal(postPqA.opId, `gql:persisted:${hashA}`)
    assert.notEqual(postPqA.operationKey, postPqB.operationKey)

    // B3: Typed FORBIDDEN on auth-gated sibling field (`viewer`) OR pathless error on multi-field query MUST reject
    const gqlMulti = 'query GetAndViewer($id: ID!) { getRecord(id: $id) { id owner_id title secret } viewer { id } }'
    const b3Probe = makeEntry('r3_b3_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: gqlMulti, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' }, viewer: { id: 'user_b' } } },
    })
    const b3CtrlSiblingPath = makeEntry('r3_b3_ctrl_sib', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: gqlMulti, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: null, viewer: null }, errors: [{ message: 'Forbidden', path: ['viewer'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b3CtrlPathlessMulti = makeEntry('r3_b3_ctrl_pathless', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: gqlMulti, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: null, viewer: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    })
    const b3CtrlWrongPathSingle = makeEntry('r3_b3_ctrl_wrong', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['viewer'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b3ProbeSingle = makeEntry('r3_b3_probe_single', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b3-sib', setup, b3Probe, [b3CtrlSiblingPath.exchangeId]), { entries: [setup, b3CtrlSiblingPath, b3Probe] }, VERIFY_OPTS).confirmed, false)
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b3-pathless', setup, b3Probe, [b3CtrlPathlessMulti.exchangeId]), { entries: [setup, b3CtrlPathlessMulti, b3Probe] }, VERIFY_OPTS).confirmed, false)
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b3-wrong', setup, b3ProbeSingle, [b3CtrlWrongPathSingle.exchangeId]), { entries: [setup, b3CtrlWrongPathSingle, b3ProbeSingle] }, VERIFY_OPTS).confirmed, false)

    // B4: Public-route veto evasion via (a) extra root field, (b) root fragment spread, (c) 1-item batch wrapper MUST ALL be vetoed by anon plain getRecord 200
    const anonPlainGet = makeEntry('r3_b4_anon_plain', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    const b4CtrlMulti = makeEntry('r3_b4_ctrl_multi', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: gqlMulti, variables: { id: 'rec_r3_505' } },
      json: {
        data: { getRecord: null, viewer: null },
        errors: [
          { message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } },
          { message: 'Forbidden', path: ['viewer'], extensions: { code: 'FORBIDDEN' } },
        ],
      },
    })
    const b4ResExtra = verifyCompositeReceipt(makeTwoHopReceipt('r3-b4-extra', setup, b3Probe, [b4CtrlMulti.exchangeId]), { entries: [setup, anonPlainGet, b4CtrlMulti, b3Probe] }, VERIFY_OPTS)
    assert.equal(b4ResExtra.confirmed, false)
    assert.match(b4ResExtra.reason, /victim_setup_idor_public_route/)

    const gqlFrag = 'fragment AttackerNamed on Query { getRecord(id: $id) { id owner_id title secret } } query($id: ID!) { ...AttackerNamed }'
    const b4CtrlFrag = makeEntry('r3_b4_ctrl_frag', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: gqlFrag, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b4ProbeFrag = makeEntry('r3_b4_probe_frag', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: gqlFrag, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    const b4ResFrag = verifyCompositeReceipt(makeTwoHopReceipt('r3-b4-frag', setup, b4ProbeFrag, [b4CtrlFrag.exchangeId]), { entries: [setup, anonPlainGet, b4CtrlFrag, b4ProbeFrag] }, VERIFY_OPTS)
    assert.equal(b4ResFrag.confirmed, false)
    assert.match(b4ResFrag.reason, /victim_setup_idor_public_route/)

    const b4CtrlOneBatch = makeEntry('r3_b4_ctrl_1batch', 'control', 'POST', 200, '/graphql', {
      requestJson: [{ query: GQL_GET, variables: { id: 'rec_r3_505' } }],
      json: [{ data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] }],
    })
    const b4ProbeOneBatch = makeEntry('r3_b4_probe_1batch', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: [{ query: GQL_GET, variables: { id: 'rec_r3_505' } }],
      json: [{ data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } }],
    })
    const b4ResBatch = verifyCompositeReceipt(makeTwoHopReceipt('r3-b4-1batch', setup, b4ProbeOneBatch, [b4CtrlOneBatch.exchangeId]), { entries: [setup, anonPlainGet, b4CtrlOneBatch, b4ProbeOneBatch] }, VERIFY_OPTS)
    assert.equal(b4ResBatch.confirmed, false)
    assert.match(b4ResBatch.reason, /victim_setup_idor_public_route/)

    // Residual B4: padded/over-limit (>65,536 chars or >8,192 tokens) AND >8-deep fragment GraphQL queries MUST fail closed and trigger public-route veto
    const paddedCommentQuery = `# ${'x'.repeat(66_000)}\n${GQL_GET}`
    const paddedTokenQuery = `query($id: ID!) { ${Array.from({ length: 4_200 }, (_, i) => `a${i}: __typename`).join(' ')} getRecord(id: $id) { id owner_id title secret } }`
    const deepFragQuery = `${Array.from({ length: 10 }, (_, i) => `fragment F${i} on Query { ${i < 9 ? `...F${i + 1}` : 'getRecord(id: $id) { id owner_id title secret }'} }`).join(' ')} query($id: ID!) { ...F0 }`
    for (const [tag, q] of [['padded-chars', paddedCommentQuery], ['padded-tokens', paddedTokenQuery], ['deep-frag', deepFragQuery]] as const) {
      const truncCtrl = makeEntry(`r3_b4_ctrl_${tag}`, 'control', 'POST', 200, '/graphql', {
        requestJson: { query: q, variables: { id: 'rec_r3_505' } },
        json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
      })
      const truncProbe = makeEntry(`r3_b4_probe_${tag}`, 'probe', 'POST', 200, '/graphql', {
        persona: 'user_b', role: 'member', tenant: 'tenant_b',
        requestJson: { query: q, variables: { id: 'rec_r3_505' } },
        json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
      })
      const truncVeto = verifyCompositeReceipt(makeTwoHopReceipt(`r3-b4-${tag}`, setup, truncProbe, [truncCtrl.exchangeId]), { entries: [setup, anonPlainGet, truncCtrl, truncProbe] }, VERIFY_OPTS)
      assert.equal(truncVeto.confirmed, false, `${tag} must be rejected`)
      assert.match(truncVeto.reason, /victim_setup_idor_public_route/, `${tag} must trigger public-route veto fail-closed`)
    }

    // B5: Partial GraphQL mutation (shareRecord succeeded + sibling FORBIDDEN) MUST be caught by victimSharedLater & hasInterveningMutation
    const b5Ctrl = makeEntry('r3_b5_ctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', path: ['getRecord'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b5PartialShare = makeEntry('r3_b5_partial_share', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { query: 'mutation($id: ID!) { shareRecord(id: $id) { ok } forbiddenSibling }', variables: { id: 'rec_r3_505' } },
      json: { data: { shareRecord: { ok: true }, forbiddenSibling: null }, errors: [{ message: 'Forbidden', path: ['forbiddenSibling'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b5Probe = makeEntry('r3_b5_probe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b5-share', setup, b5Probe, [b5Ctrl.exchangeId]), { entries: [setup, b5Ctrl, b5PartialShare, b5Probe] }, VERIFY_OPTS).confirmed, false)

    // B5 (hasInterveningMutation): partial GraphQL mutation between attacker write and readback MUST reject
    const b5MutCtrl = makeEntry('r3_b5_mctrl', 'control', 'POST', 200, '/graphql', {
      requestJson: { query: GQL_UPDATE, variables: { id: 'rec_r3_505', title: 'Mutated title' } },
      json: { data: { updateRecord: null }, errors: [{ message: 'Forbidden', path: ['updateRecord'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b5MutProbe = makeEntry('r3_b5_mprobe', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: GQL_UPDATE, variables: { id: 'rec_r3_505', title: 'Mutated title' } },
      json: { data: { updateRecord: { id: 'rec_r3_505', title: 'Mutated title' } } },
    })
    const b5Intervening = makeEntry('r3_b5_intervening', 'setup', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { query: 'mutation($id: ID!, $title: String!) { updateRecord(id: $id, title: $title) { id } forbiddenSibling }', variables: { id: 'rec_r3_505', title: 'Mutated title' } },
      json: { data: { updateRecord: { id: 'rec_r3_505' }, forbiddenSibling: null }, errors: [{ message: 'Forbidden', path: ['forbiddenSibling'], extensions: { code: 'FORBIDDEN' } }] },
    })
    const b5Readback = makeEntry('r3_b5_rb', 'control', 'POST', 200, '/graphql', {
      persona: 'user_a', role: 'member', tenant: 'tenant_a',
      requestJson: { query: GQL_GET, variables: { id: 'rec_r3_505' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Mutated title', secret: 'Confidential R3-05 secret ledger' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-b5-intervening', setup, b5MutProbe, [b5MutCtrl.exchangeId], [b5Readback.exchangeId]), { entries: [setup, b5MutCtrl, b5MutProbe, b5Intervening, b5Readback] }, VERIFY_OPTS).confirmed, false)

    // Should-Fix: literal HTTP 403 GraphQL control with mismatched non-ID variable MUST reject
    const literal403VarMismatch = makeEntry('r3_sf_403_var', 'control', 'POST', 403, '/graphql', {
      requestJson: { query: 'query($id: ID!, $scope: String!) { getRecord(id: $id, scope: $scope) { id owner_id title secret } }', variables: { id: 'rec_r3_505', scope: 'admin_only' } },
      json: { error: 'Forbidden' },
    })
    const varProbe = makeEntry('r3_sf_probe_var', 'probe', 'POST', 200, '/graphql', {
      persona: 'user_b', role: 'member', tenant: 'tenant_b',
      requestJson: { query: 'query($id: ID!, $scope: String!) { getRecord(id: $id, scope: $scope) { id owner_id title secret } }', variables: { id: 'rec_r3_505', scope: 'member' } },
      json: { data: { getRecord: { id: 'rec_r3_505', owner_id: 'user_a', title: 'Private R3-05 audit filing', secret: 'Confidential R3-05 secret ledger' } } },
    })
    assert.equal(verifyCompositeReceipt(makeTwoHopReceipt('r3-sf-403', setup, varProbe, [literal403VarMismatch.exchangeId]), { entries: [setup, literal403VarMismatch, varProbe] }, VERIFY_OPTS).confirmed, false)

    // Should-Fix codecs: application/graphql body wins over ?query=, pathless message denial fails closed, JSON-RPC compound verbs are never reads
    const appGql = decodeProtocolRequest({
      method: 'POST', path: '/graphql?query=%7B__typename%7D', headers: { 'content-type': 'application/graphql' },
      body: 'mutation { deleteRecord(id: "1") { ok } }',
    })
    assert.equal(appGql.isReadOperation, false)
    assert.equal(appGql.opId, 'gql:mutation:deleteRecord')

    const pathlessMsgRes = decodeProtocolResponse(decodeProtocolRequest({ method: 'POST', path: '/graphql', body: { query: '{ me { id } secret { v } }' } }), {
      status: 200, json: { data: { me: { id: 'u1' }, secret: null }, errors: [{ message: 'Not authorized' }] },
    })
    assert.equal(pathlessMsgRes.outcome, 'denied')

    for (const compoundMethod of ['getOrCreateRecord', 'findAndModify', 'fetchAndLock', 'list_and_purge']) {
      assert.equal(decodeProtocolRequest({ method: 'POST', path: '/rpc', body: { jsonrpc: '2.0', id: 1, method: compoundMethod, params: {} } }).isReadOperation, false, `${compoundMethod} must not be classified as a read`)
    }
  })
})

describe('V10-P1 Publicness Kernel Stage: OperationKey Scoping (@kernel)', () => {
  const authSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:authorization')!
  const discSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:disclosure')!
  const anon = { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null }
  const userB = { handle: 'user_b', role: 'member' as const, tenant: 'tenant_b', auth: 'bearer' as const, sameSite: null }

  it('scopes GraphQL publicness veto to operationKey and ignores semantic-denial 200 envelopes', () => {
    const anonTypename: ImpactStep = {
      id: 'anon_tn', arm: 'control', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: anon,
      requestJson: { query: GQL_TYPENAME }, json: { data: { __typename: 'Query' } },
    }
    const anonDenied: ImpactStep = {
      id: 'anon_deny', arm: 'control', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: anon,
      requestJson: { query: GQL_GET, variables: { id: 'rec_1' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    }
    const probeOk: ImpactStep = {
      id: 'prb_ok', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: { query: GQL_GET, variables: { id: 'rec_1' } },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } },
    }
    // Unrelated anon __typename 200 + anon 200 FORBIDDEN denial MUST NOT veto getRecord
    assert.equal(assessPublicness({ steps: [anonTypename, anonDenied, probeOk], probe: probeOk }).public, false)
    assert.equal(evaluateMustBeNonPublicStage({ spec: discSpec, steps: [anonTypename, anonDenied, probeOk], probe: probeOk }).passed, true)

    // Same operationKey anon 200 + data MUST veto getRecord
    const anonPublicSameOp: ImpactStep = {
      id: 'anon_pub', arm: 'control', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: anon,
      requestJson: { query: GQL_GET, variables: { id: 'rec_1' } },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } },
    }
    assert.equal(assessPublicness({ steps: [anonPublicSameOp, probeOk], probe: probeOk }).public, true)
    assert.equal(evaluateMustBeNonPublicStage({ spec: authSpec, steps: [anonPublicSameOp, probeOk], probe: probeOk }).passed, false)

    // Probe returning GraphQL 200 + FORBIDDEN fails closed when no succeeding probe exists
    const probeDenied: ImpactStep = {
      id: 'prb_deny', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: { query: GQL_GET, variables: { id: 'rec_1' } },
      json: { data: { getRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
    }
    assert.equal(evaluateMustBeNonPublicStage({ spec: authSpec, steps: [probeDenied] }).passed, false)

    // B4 publicness.ts: anon plain getRecord 200 MUST veto extra-field, root-fragment-spread, and 1-item-batch probes
    const probeExtraField: ImpactStep = {
      id: 'prb_extra', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: { query: 'query($id: ID!) { getRecord(id: $id) { id owner_id secret } viewer { id } }', variables: { id: 'rec_1' } },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' }, viewer: { id: 'user_b' } } },
    }
    const probeFragment: ImpactStep = {
      id: 'prb_frag', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: { query: 'fragment F on Query { getRecord(id: $id) { id owner_id secret } } query($id: ID!) { ...F }', variables: { id: 'rec_1' } },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } },
    }
    const probeOneBatch: ImpactStep = {
      id: 'prb_1batch', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: [{ query: GQL_GET, variables: { id: 'rec_1' } }],
      json: [{ data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } }],
    }
    for (const p of [probeExtraField, probeFragment, probeOneBatch]) {
      assert.equal(assessPublicness({ steps: [anonPublicSameOp, p], probe: p }).public, true, `${p.id} must be vetoed by anon plain getRecord`)
      assert.equal(evaluateMustBeNonPublicStage({ spec: authSpec, steps: [anonPublicSameOp, p], probe: p }).passed, false, `${p.id} must fail must_be_non_public`)
    }

    // Residual B4 publicness.ts: padded/over-limit query and >8-deep fragment query fail closed on public-route veto
    const probePaddedChars: ImpactStep = {
      id: 'prb_pad_chars', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: { query: `# ${'x'.repeat(66_000)}\n${GQL_GET}`, variables: { id: 'rec_1' } },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } },
    }
    const probeDeepFrag: ImpactStep = {
      id: 'prb_deep_frag', arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, actor: userB,
      requestJson: {
        query: `${Array.from({ length: 10 }, (_, i) => `fragment F${i} on Query { ${i < 9 ? `...F${i + 1}` : 'getRecord(id: $id) { id owner_id secret }'} }`).join(' ')} query($id: ID!) { ...F0 }`,
        variables: { id: 'rec_1' },
      },
      json: { data: { getRecord: { id: 'rec_1', owner_id: 'user_a', secret: 'Private invoice' } } },
    }
    assert.equal(evaluateMustBeNonPublicStage({ spec: discSpec, steps: [anonPublicSameOp, probePaddedChars], probe: probePaddedChars }).passed, false, 'padded-chars GraphQL probe must fail must_be_non_public')
    assert.equal(assessPublicness({ steps: [anonPublicSameOp, probeDeepFrag], probe: probeDeepFrag }).public, true, '>8-deep fragment GraphQL probe must be vetoed by assessPublicness')
    assert.equal(evaluateMustBeNonPublicStage({ spec: authSpec, steps: [anonPublicSameOp, probeDeepFrag], probe: probeDeepFrag }).passed, false, '>8-deep fragment GraphQL probe must fail must_be_non_public')
  })
})

describe('V10-P1 Causal Autocompiler: GraphQL Read Operations & Structured Controls', () => {
  it('classifies POST GraphQL query as read_disclosure, pairs typed 200+FORBIDDEN control, and attaches POST GraphQL query readbacks', () => {
    const exchanges: BrokerExchangeRecord[] = [
      {
        exchangeId: 'ex_ctrl_other', seq: 1, origin: ORIGIN, method: 'POST', path: '/graphql', status: 403,
        body: { query: GQL_OTHER, variables: { id: 'rec_1' } },
        responseJson: { data: { adminAuditLog: null }, errors: [{ extensions: { code: 'FORBIDDEN' } }] },
      },
      {
        exchangeId: 'ex_ctrl_untyped', seq: 2, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200,
        body: { query: GQL_UPDATE, variables: { id: 'rec_1', title: 'New' } },
        responseJson: { data: { updateRecord: null }, errors: [{ message: 'Forbidden' }] },
      },
      {
        exchangeId: 'ex_ctrl_gql', seq: 3, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200,
        body: { query: GQL_UPDATE, variables: { id: 'rec_1', title: 'New' } },
        responseJson: { data: { updateRecord: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
      },
      {
        exchangeId: 'ex_pre_rb', seq: 4, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, personaId: 'user_a',
        body: { query: GQL_GET, variables: { id: 'rec_1' } },
        responseJson: { data: { getRecord: { id: 'rec_1', title: 'Old' } } },
      },
      {
        exchangeId: 'ex_term_mut', seq: 5, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, personaId: 'user_b',
        body: { query: GQL_UPDATE, variables: { id: 'rec_1', title: 'New' } },
        responseJson: { data: { updateRecord: { id: 'rec_1', title: 'New' } } },
      },
      {
        exchangeId: 'ex_post_rb', seq: 6, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, personaId: 'user_a',
        body: { query: GQL_GET, variables: { id: 'rec_1' } },
        responseJson: { data: { getRecord: { id: 'rec_1', title: 'New' } } },
      },
    ]
    const draft = compileCausalReplayDraft({ brokerExchanges: exchanges, capabilityNodes: [], terminalExchangeId: 'ex_term_mut' })
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, 'ex_ctrl_gql', 'must pick typed FORBIDDEN control over mismatched 403 and untyped message error')
    assert.equal(draft.control.semanticDenialOutcome, 'denied')
    assert.equal(draft.terminal.readbacks.preMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.preMutation?.exchangeId, 'ex_pre_rb')
    assert.equal(draft.terminal.readbacks.postMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.postMutation?.exchangeId, 'ex_post_rb')

    // GraphQL POST query terminal classifies as read_disclosure (not resource_mutation)
    const readDraft = compileCausalReplayDraft({
      brokerExchanges: [
        {
          exchangeId: 'ex_q_ctrl', seq: 1, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200,
          body: { query: GQL_GET, variables: { id: 'rec_1' } },
          responseJson: { data: { getRecord: null }, errors: [{ extensions: { code: 'FORBIDDEN' } }] },
        },
        {
          exchangeId: 'ex_q_term', seq: 2, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, personaId: 'user_b',
          body: { query: GQL_GET, variables: { id: 'rec_1' } },
          responseJson: { data: { getRecord: { id: 'rec_1', title: 'Secret' } } },
        },
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_q_term',
    })
    assert.equal(readDraft.terminal.impactTier, 'read_disclosure')
    assert.equal(readDraft.control.source, 'observed')
    assert.equal(readDraft.control.exchangeId, 'ex_q_ctrl')
  })
})

describe('V10-P1 SCA Corroborated CVE Oracle: Subpath Reachability & True CVSS Severity (@kernel)', () => {
  function makeHonoInput(overrides: {
    lockfile?: Partial<ScaCorroboratedCveInput['lockfile']>
    config?: Partial<ScaCorroboratedCveInput['config']>
  } = {}): ScaCorroboratedCveInput {
    return {
      lockfile: {
        advisoryId: 'CVE-2026-44001',
        packageName: 'hono',
        installedVersion: '4.6.1',
        fixedVersion: '4.6.5',
        vulnerableRange: '>=4.0.0 <4.6.5',
        lockfilePath: 'apps/edge/package-lock.json',
        isDevOnly: false,
        requiredSubpath: 'hono/css',
        requiredSymbols: ['css'],
        cvssScore: 5.3,
        ...overrides.lockfile,
      },
      config: {
        configStatus: 'confirmed_config_match',
        configFile: 'apps/edge/src/render.tsx',
        matchedSymbolOrDirective: 'css',
        expectedRoutePattern: '/api/render',
        expectedMethod: 'GET',
        reachabilityStatus: 'imported_and_called',
        verifiedSubpaths: ['hono/css'],
        verifiedSymbols: ['css'],
        reachabilityEvidenceFiles: ['apps/edge/src/render.tsx'],
        ...overrides.config,
      },
      exchange: {
        hostWitness: createHostVerifiedExchangeWitness('ex-sca-live'),
        signedExchangeId: 'ex-sca-live',
        origin: ORIGIN,
        method: 'GET',
        livePath: '/api/render',
        status: 200,
        bodyHash: 'aaaa1111aaaa1111aaaa1111aaaa1111',
        contentType: 'application/json',
        responseBody: '{"rendered":true}',
      },
      negativeControl: {
        hostWitness: createHostVerifiedExchangeWitness('ex-sca-neg'),
        signedExchangeId: 'ex-sca-neg',
        origin: ORIGIN,
        method: 'GET',
        livePath: '/api/nonexistent-sibling-404',
        status: 404,
        bodyHash: 'bbbb2222bbbb2222bbbb2222bbbb2222',
        contentType: 'application/json',
        responseBody: '{"error":"not_found"}',
      },
      inScopeOrigins: [ORIGIN],
    }
  }

  it('TP: confirms hono/css with verified subpath + symbol reachability and propagates true CVSS severity', () => {
    const med = evaluateScaCorroboratedCve(makeHonoInput())
    assert.equal(med.confirmed, true, med.reason)
    assert.equal(med.severity, 'medium')
    assert.equal(med.evidence.severity, 'medium')
    assert.equal(med.evidence.cvssScore, 5.3)
    assert.equal(med.evidence.requiredSubpath, 'hono/css')

    // Numeric CVSS overrides inflated advisorySeverity string
    const lowFromCvss = evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { cvssScore: 3.1, advisorySeverity: 'high' } }))
    assert.equal(lowFromCvss.confirmed, true)
    assert.equal(lowFromCvss.severity, 'low')

    // Critical CVSS + inline subpath packageName ('hono/css' without requiredSubpath)
    const critInline = evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { packageName: 'hono/css', requiredSubpath: null, cvssScore: 9.8 } }))
    assert.equal(critInline.confirmed, true)
    assert.equal(critInline.severity, 'critical')

    // Advisory severity label ('moderate' -> 'medium') when cvssScore omitted
    const labelSev = evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { cvssScore: null, advisorySeverity: 'moderate' } }))
    assert.equal(labelSev.confirmed, true)
    assert.equal(labelSev.severity, 'medium')

    // CVSS 6.95 stays medium (never inflated to high by 1-decimal rounding)
    const boundary695 = evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { cvssScore: 6.95 } }))
    assert.equal(boundary695.confirmed, true)
    assert.equal(boundary695.severity, 'medium')
  })

  it('FP: rejects unused hono/css subpath, declared_only/not_applicable leads, missing symbol reachability, out-of-workspace evidence, and invalid CVSS', () => {
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { verifiedSubpaths: [] } })).rejectedBy, 'sca_subpath_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { verifiedSubpaths: ['hono/cors'] } })).rejectedBy, 'sca_subpath_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { packageName: 'hono/css', requiredSubpath: null }, config: { verifiedSubpaths: undefined } })).rejectedBy, 'sca_subpath_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { reachabilityStatus: 'declared_only' } })).rejectedBy, 'sca_subpath_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { reachabilityStatus: 'not_applicable' } })).rejectedBy, 'sca_subpath_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { configStatus: 'declared_only' } })).rejectedBy, 'sca_config_not_confirmed')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { configStatus: 'not_applicable' } })).rejectedBy, 'sca_config_not_confirmed')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { verifiedSymbols: ['jsx'] } })).rejectedBy, 'sca_symbol_not_reachable')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ config: { reachabilityEvidenceFiles: ['apps/other/src/render.tsx'] } })).rejectedBy, 'sca_invalid_reachability_evidence')
    assert.equal(evaluateScaCorroboratedCve(makeHonoInput({ lockfile: { cvssScore: 11.5 } })).rejectedBy, 'sca_invalid_cvss_score')
  })
})
