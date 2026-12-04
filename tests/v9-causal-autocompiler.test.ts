/**
 * Unit tests for V9-A4 Host Causal Chain Auto-Compiler (`src/server/engine/causal-autocompiler.ts`).
 *
 * Zero-network, deterministic differential-verification fixtures: every graph is a synthetic
 * benign target (no benchmark app names, routes, or literals). Conformance is asserted against
 * Kovo's own runtime validators — `httpChainReplaySpecSchema` (`src/replay-spec.ts`) for every
 * compiled replay draft and `causalEdgeBindingSchema` (`src/server/composite-receipt.ts`) for
 * every emitted causal edge.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  CausalChainAutoCompiler,
  CausalAutoCompileError,
  compileCausalReplayDraft,
  type BrokerExchangeRecord,
  type CapabilityNodeRecord,
  type CausalChainCompileInput,
  type CompiledReplayDraft,
} from '../src/server/engine/causal-autocompiler.ts'
import { httpChainReplaySpecSchema } from '../src/replay-spec.ts'
import { causalEdgeBindingSchema } from '../src/server/composite-receipt.ts'
import type { CausalEdgeBinding } from '../src/server/composite-receipt.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { compileV9TraceScript } from '../src/server/engine/live-adapters.ts'
import { matchHostExchangeIds } from '../src/server/engine/option7-helpers.ts'

type ValueBindingEdge = Extract<CausalEdgeBinding, { kind: 'value_binding' }>
const valueBindingEdges = (edges: readonly CausalEdgeBinding[]): ValueBindingEdge[] =>
  edges.filter((edge): edge is ValueBindingEdge => edge.kind === 'value_binding')

const PORTAL = 'https://portal.example.test'
const PUBLIC = 'https://public.example.test'
const DELIVERY = 'https://delivery.example.test'
const WORKBENCH = 'https://workbench.example.test'
const FORBIDDEN_HEADER_RE = /^(?:authorization|proxy-authorization|cookie)$/i
const MINTED_BEARER_RE = /^Bearer \{\{[a-zA-Z_][a-zA-Z0-9_]{0,31}\}\}$/

function mkEx(ex: Partial<BrokerExchangeRecord> & Pick<BrokerExchangeRecord, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>): BrokerExchangeRecord {
  return { origin: PORTAL, ...ex }
}

function mkCap(cap: Partial<CapabilityNodeRecord> & Pick<CapabilityNodeRecord, 'capabilityId'>): CapabilityNodeRecord {
  return cap
}

/** Cross-cutting invariants every compiled draft must satisfy. */
function assertDraftInvariants(draft: CompiledReplayDraft, rawSecrets: readonly string[]): void {
  const specParse = httpChainReplaySpecSchema.safeParse(draft.replaySpec)
  assert.ok(specParse.success, `compiled replaySpec must satisfy Kovo's http_chain validator: ${specParse.success ? '' : JSON.stringify(specParse.error.issues.map(i => `${i.path.join('.')}: ${i.message}`))}`)
  const spec = specParse.success ? specParse.data : null
  assert.ok(spec !== null)
  assert.ok(spec.steps.some(step => step.role === 'control'), 'draft requires a control step')
  assert.ok(spec.steps.some(step => step.role === 'probe'), 'draft requires a probe step')
  assert.ok(spec.steps.length <= 12, 'draft must fit the 12-step http_chain ceiling')
  const hopIds = new Set(draft.hops.map(hop => hop.hopId))
  for (const hop of draft.hops) assert.ok(hop.hopId === `hop_${draft.hops.indexOf(hop) + 1}`)
  for (const edge of draft.causalEdges) {
    const parsed = causalEdgeBindingSchema.safeParse(edge)
    assert.ok(parsed.success, `causal edge must satisfy Kovo's CausalEdgeBinding schema: ${JSON.stringify(edge)}`)
    assert.ok(hopIds.has(edge.fromHopId) && hopIds.has(edge.toHopId), `edge references unknown hop: ${JSON.stringify(edge)}`)
  }
  assert.ok(draft.kovoVerifySnippet.includes('ctx.http'), 'snippet must replay hops via ctx.http')
  assert.ok(draft.kovoVerifySnippet.includes('cap:'), 'snippet must reference sealed cap: handles')
  const serialized = JSON.stringify(draft)
  for (const raw of rawSecrets) assert.ok(!serialized.includes(raw), `raw secret material leaked into the compiled draft: ${raw}`)
  for (const step of draft.replaySpec.steps) {
    for (const [name, value] of Object.entries(step.request.headers ?? {})) {
      if (!FORBIDDEN_HEADER_RE.test(name)) continue
      assert.ok(name.toLowerCase() === 'authorization' && MINTED_BEARER_RE.test(value), `spec step "${step.id}" carries forbidden header "${name}"`)
    }
  }
}

// --- Graph 1: 3-hop invite -> rebind -> approve with a competing read ---------
function graph1(): { input: CausalChainCompileInput; ids: Record<string, string> } {
  const ids = { invite: 'ex_invite', rebind: 'ex_rebind', approve: 'ex_approve', preGet: 'ex_pre_get', postGet: 'ex_post_get', control: 'ex_control', distractor1: 'ex_unrelated_get', distractor2: 'ex_unrelated_post' }
  const brokerExchanges: BrokerExchangeRecord[] = [
    mkEx({ exchangeId: ids.control, seq: 0, method: 'POST', path: '/v1/deployments/dep_17/approve', status: 403, personaId: 'actor_base' }),
    mkEx({ exchangeId: ids.invite, seq: 1, method: 'POST', path: '/v1/invites', status: 200, personaId: 'actor_low', body: { email: 'actor@example.test' }, mintedCapabilities: ['cap:invite_tok_1'] }),
    mkEx({ exchangeId: ids.rebind, seq: 2, method: 'POST', path: '/v1/invites/inv_9/rebind', status: 200, personaId: 'actor_low', body: { target: 'dep_17' }, consumedCapabilities: ['cap:invite_tok_1'], mintedCapabilities: ['cap:rebind_tok_1'] }),
    mkEx({ exchangeId: ids.preGet, seq: 3, method: 'GET', path: '/v1/deployments/dep_17', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:rebind_tok_1'] }),
    mkEx({ exchangeId: ids.approve, seq: 4, method: 'POST', path: '/v1/deployments/dep_17/approve', status: 200, personaId: 'actor_low', body: { note: 'ship' }, consumedCapabilities: ['cap:rebind_tok_1'] }),
    mkEx({ exchangeId: ids.postGet, seq: 5, method: 'GET', path: '/v1/deployments/dep_17', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:rebind_tok_1'] }),
    mkEx({ exchangeId: ids.distractor1, seq: 6, method: 'GET', path: '/v1/unrelated/things', status: 200, personaId: 'actor_low' }),
    mkEx({ exchangeId: ids.distractor2, seq: 7, method: 'POST', path: '/v1/tags', status: 201, personaId: 'actor_low', body: { tag: 'misc' } }),
  ]
  const capabilityNodes: CapabilityNodeRecord[] = [
    mkCap({ capabilityId: 'cap:invite_tok_1', kind: 'scoped_token', mintedByExchangeId: ids.invite, consumedByExchangeIds: [ids.rebind], bindingLocation: '$.token' }),
    mkCap({ capabilityId: 'cap:rebind_tok_1', kind: 'scoped_token', mintedByExchangeId: ids.rebind, consumedByExchangeIds: [ids.approve, ids.preGet, ids.postGet], bindingLocation: '$.rebindToken' }),
  ]
  return { input: { brokerExchanges, capabilityNodes, basePersonaId: 'actor_base' }, ids }
}

describe('V9-A4 causal autocompiler — Graph 1 (invite -> rebind -> approve)', () => {
  test('elevates the intermediate read to the state-mutation terminal with observed control and readbacks', () => {
    const { input, ids } = graph1()
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, [])

    assert.equal(draft.terminal.exchangeId, ids.approve)
    assert.equal(draft.terminal.impactTier, 'privileged_state_mutation')
    assert.equal(draft.terminal.resourceFamily, '/v1/deployments/:id')
    assert.equal(draft.terminal.elevatedFromReadExchangeId, ids.preGet)
    assert.equal(draft.terminal.forced, false)
    assert.equal(draft.terminal.candidateRanking[0]?.exchangeId, ids.approve)
    const rebindRank = draft.terminal.candidateRanking.find(rank => rank.exchangeId === ids.rebind)
    assert.ok(rebindRank !== undefined)
    assert.ok(draft.terminal.candidateRanking[0]!.score > rebindRank.score, 'the approve terminal must outrank the intermediate rebind mutation')
    assert.ok(draft.terminal.candidateRanking[0]!.signals.includes('same_family_read_competition'))

    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.invite, ids.rebind, ids.approve])
    assert.deepEqual(draft.hops.map(hop => hop.hopId), ['hop_1', 'hop_2', 'hop_3'])
    assert.deepEqual(draft.diagnostics.prunedExchangeIds, [ids.distractor1, ids.distractor2])
    assert.equal(draft.diagnostics.prunedExchangeCount, 2)

    assert.equal(draft.terminal.readbacks.preMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.preMutation?.exchangeId, ids.preGet)
    assert.equal(draft.terminal.readbacks.postMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.postMutation?.exchangeId, ids.postGet)

    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, ids.control)
    assert.equal(draft.control.observedStatus, 403)
    assert.equal(draft.control.request.personaId, 'actor_base')

    assert.deepEqual(draft.replaySpec.steps.map(step => step.id), ['control', 'hop_1', 'hop_2', 'readback_pre', 'hop_3', 'readback_post'])
    const graph1ValueEdges = valueBindingEdges(draft.causalEdges)
    assert.equal(graph1ValueEdges.length, 2)
    assert.deepEqual(graph1ValueEdges.find(edge => edge.capabilityHandle === 'cap:invite_tok_1'), { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:invite_tok_1', sourceExchangeId: ids.invite, targetExchangeId: ids.rebind })
    assert.deepEqual(graph1ValueEdges.find(edge => edge.capabilityHandle === 'cap:rebind_tok_1'), { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: 'cap:rebind_tok_1', sourceExchangeId: ids.rebind, targetExchangeId: ids.approve })
    const hop2Body = draft.replaySpec.steps.find(step => step.id === 'hop_2')?.request.jsonBody as Record<string, unknown>
    assert.equal(hop2Body.token, 'cap:invite_tok_1')
    const hop3Body = draft.replaySpec.steps.find(step => step.id === 'hop_3')?.request.jsonBody as Record<string, unknown>
    assert.equal(hop3Body.rebindToken, 'cap:rebind_tok_1')
    assert.ok(draft.kovoVerifySnippet.includes('"cap:rebind_tok_1"'))
    assert.ok(draft.kovoVerifySnippet.includes("as: \"actor_base\""))
  })
})

// --- Graph 2: 4-hop render -> salt -> HMAC-signed webhook --------------------
function graph2(): { input: CausalChainCompileInput; ids: Record<string, string> } {
  const ids = { render: 'ex_render', salt: 'ex_salt', sign: 'ex_sign', deploy: 'ex_deploy_hook', distractorDenied: 'ex_denied_reports' }
  const brokerExchanges: BrokerExchangeRecord[] = [
    mkEx({ exchangeId: ids.render, seq: 1, method: 'POST', path: '/v1/render', status: 200, personaId: 'actor_low', body: { template: 'deploy-hook' }, mintedCapabilities: ['cap:render_sess_1'] }),
    mkEx({ exchangeId: ids.salt, seq: 2, method: 'GET', path: '/v1/settings/webhook-salt', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:render_sess_1'], mintedCapabilities: ['cap:salt_9'] }),
    mkEx({
      exchangeId: ids.sign, seq: 3, method: 'POST', path: '/v1/webhooks/sign', status: 200, personaId: 'actor_low',
      body: { payload: 'deploy.hook' }, mintedCapabilities: ['cap:sig_7'],
      derivedCryptoBindings: [{ kind: 'hmac', alg: 'sha256', inputHandles: ['cap:salt_9'], outputHandle: 'cap:sig_7', bindingLocation: '$.signature' }],
    }),
    mkEx({ exchangeId: ids.deploy, seq: 4, method: 'POST', path: '/v1/hooks/deploy', status: 200, personaId: 'actor_low', body: { event: 'deploy.hook' }, headers: { 'X-Signature': 'RAW-HMAC-SIG-777', 'X-Api-Key': 'key-9' }, consumedCapabilities: ['cap:sig_7'] }),
    mkEx({ exchangeId: ids.distractorDenied, seq: 5, method: 'GET', path: '/v1/reports', status: 403, personaId: 'actor_base' }),
  ]
  const capabilityNodes: CapabilityNodeRecord[] = [
    mkCap({ capabilityId: 'cap:render_sess_1', kind: 'identity_session', mintedByExchangeId: ids.render, consumedByExchangeIds: [ids.salt], bindingLocation: 'X-Render-Session' }),
    mkCap({ capabilityId: 'cap:salt_9', kind: 'signing_material', mintedByExchangeId: ids.salt, consumedByExchangeIds: [ids.sign], bindingLocation: '$.salt', secretValueForRedaction: 'RAW-SALT-abcdef123456' }),
    mkCap({ capabilityId: 'cap:sig_7', kind: 'signed_artifact', mintedByExchangeId: ids.sign, consumedByExchangeIds: [ids.deploy], bindingLocation: 'X-Signature', secretValueForRedaction: 'RAW-HMAC-SIG-777', derivation: { kind: 'hmac', alg: 'sha256', inputHandles: ['cap:salt_9'] } }),
  ]
  return { input: { brokerExchanges, capabilityNodes, basePersonaId: 'actor_base' }, ids }
}

describe('V9-A4 causal autocompiler — Graph 2 (render -> salt -> HMAC webhook)', () => {
  test('emits the derived_crypto_binding edge, synthesizes the control, and signs via ctx.hmac_sign', () => {
    const { input, ids } = graph2()
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, ['RAW-HMAC-SIG-777', 'RAW-SALT-abcdef123456'])

    assert.equal(draft.terminal.exchangeId, ids.deploy)
    assert.equal(draft.terminal.impactTier, 'privileged_state_mutation')
    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.render, ids.salt, ids.sign, ids.deploy])
    assert.deepEqual(draft.hops.map(hop => hop.hopId), ['hop_1', 'hop_2', 'hop_3', 'hop_4'])

    const derivedEdge = draft.causalEdges.find(edge => edge.kind === 'derived_crypto_binding')
    assert.ok(derivedEdge !== undefined, 'the HMAC derivation must produce a derived_crypto_binding edge')
    assert.deepEqual(derivedEdge, { kind: 'derived_crypto_binding', fromHopId: 'hop_2', toHopId: 'hop_3', sourceCapabilityId: 'cap:salt_9', derivedCapabilityId: 'cap:sig_7', alg: 'sha256' })
    const bindingEdge = valueBindingEdges(draft.causalEdges).find(edge => edge.fromHopId === 'hop_3' && edge.toHopId === 'hop_4')
    assert.ok(bindingEdge !== undefined)
    assert.equal(bindingEdge.capabilityHandle, 'cap:sig_7')

    assert.equal(draft.control.source, 'synthesized')
    assert.equal(draft.control.request.method, 'POST')
    assert.equal(draft.control.request.path, '/v1/hooks/deploy')
    assert.equal(draft.control.request.personaId, 'actor_base')
    assert.ok(!Object.keys(draft.control.request.headers ?? {}).includes('X-Signature'), 'synthesized control must strip the escalated signature header')
    assert.ok(!JSON.stringify(draft.control).includes('cap:'), 'synthesized control must carry no capability handles')
    assert.deepEqual(draft.control.expectedStatus, [401, 403, 404])

    assert.ok(draft.kovoVerifySnippet.includes('ctx.hmac_sign'), 'snippet must derive the signature host-side via ctx.hmac_sign')
    assert.ok(draft.kovoVerifySnippet.includes('"cap:salt_9"'), 'hmac_sign must consume the sealed salt handle')
    assert.ok(draft.kovoVerifySnippet.includes('hop_3_derived.derivedHandle'), 'the signed hop must inject the derived handle')
    assert.ok(draft.kovoVerifySnippet.includes('ctx.http'))

    assert.ok(draft.diagnostics.redactedSecretCount >= 1, 'the raw signature in the request header must be scrubbed')
    assert.equal(draft.terminal.readbacks.preMutation?.source, 'synthesized')
    assert.equal(draft.terminal.readbacks.postMutation?.source, 'synthesized')
  })
})

// --- Graph 3: 3-hop public header -> unlock -> private content ---------------
function graph3(): { input: CausalChainCompileInput; ids: Record<string, string> } {
  const ids = { challenge: 'ex_challenge', unlock: 'ex_unlock', contents: 'ex_contents', control: 'ex_contents_denied' }
  const brokerExchanges: BrokerExchangeRecord[] = [
    mkEx({ exchangeId: ids.challenge, seq: 1, origin: PUBLIC, method: 'GET', path: '/public/challenge', status: 200, mintedCapabilities: ['cap:pub_hdr_1'] }),
    mkEx({ exchangeId: ids.unlock, seq: 2, method: 'POST', path: '/v1/session/exchange', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:pub_hdr_1'], mintedCapabilities: ['cap:scoped_read_1'] }),
    mkEx({ exchangeId: ids.contents, seq: 3, method: 'GET', path: '/v1/private/contents', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:scoped_read_1'], headers: { Authorization: 'Bearer RAW-SCOPED-TOKEN-42' } }),
    mkEx({ exchangeId: ids.control, seq: 0, method: 'GET', path: '/v1/private/contents', status: 401, personaId: 'actor_base' }),
  ]
  const capabilityNodes: CapabilityNodeRecord[] = [
    mkCap({ capabilityId: 'cap:pub_hdr_1', kind: 'header_secret', mintedByExchangeId: ids.challenge, consumedByExchangeIds: [ids.unlock], bindingLocation: 'X-Challenge-Token' }),
    mkCap({ capabilityId: 'cap:scoped_read_1', kind: 'bearer_token', mintedByExchangeId: ids.unlock, consumedByExchangeIds: [ids.contents], bindingLocation: 'Authorization', secretValueForRedaction: 'RAW-SCOPED-TOKEN-42' }),
  ]
  return { input: { brokerExchanges, capabilityNodes, terminalExchangeId: ids.contents, basePersonaId: 'actor_base' }, ids }
}

describe('V9-A4 causal autocompiler — Graph 3 (public header -> unlock -> private content)', () => {
  test('traces cross-origin header provenance and pairs the observed 401 control', () => {
    const { input, ids } = graph3()
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, ['RAW-SCOPED-TOKEN-42'])

    assert.equal(draft.terminal.exchangeId, ids.contents)
    assert.equal(draft.terminal.forced, true)
    assert.equal(draft.terminal.impactTier, 'read_disclosure')
    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.challenge, ids.unlock, ids.contents])
    assert.equal(draft.hops[0]!.origin, PUBLIC)
    assert.equal(draft.hops[1]!.origin, PORTAL)
    assert.equal(draft.hops[2]!.origin, PORTAL)

    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, ids.control)
    assert.equal(draft.control.observedStatus, 401)

    const valueHandles = valueBindingEdges(draft.causalEdges).map(edge => edge.capabilityHandle)
    assert.deepEqual([...valueHandles].sort(), ['cap:pub_hdr_1', 'cap:scoped_read_1'])
    assert.equal(draft.hops[1]!.consumedCapabilities[0], 'cap:pub_hdr_1')
    assert.equal(draft.hops[2]!.consumedCapabilities[0], 'cap:scoped_read_1')

    const unlockStep = draft.replaySpec.steps.find(step => step.id === 'hop_2')
    assert.ok(unlockStep !== undefined)
    assert.equal(unlockStep.request.headers?.['X-Challenge-Token'], 'cap:pub_hdr_1')
    const extract = unlockStep.extract?.find(entry => entry.varName === 'scoped_read_1')
    assert.ok(extract !== undefined, 'the unlock hop must extract the minted credential for bearer rebinding')
    assert.equal(extract.from, 'header')
    assert.equal(extract.selector, 'Authorization')

    const contentsStep = draft.replaySpec.steps.find(step => step.id === 'hop_3')
    assert.ok(contentsStep !== undefined)
    assert.equal(contentsStep.request.headers?.Authorization, 'Bearer {{scoped_read_1}}')
    assert.ok(draft.kovoVerifySnippet.includes("capability: { handle: \"cap:scoped_read_1\", target: 'bearer' }"))
    assert.ok(draft.diagnostics.redactedSecretCount >= 1)
    assert.equal(draft.terminal.readbacks.preMutation, undefined)
    assert.equal(draft.terminal.readbacks.postMutation, undefined)
  })
})

// --- Graph 4: comment -> inbox bearer -> SCIM patch -> secure-note read ------
function graph4(): { input: CausalChainCompileInput; ids: Record<string, string> } {
  const ids = { comment: 'ex_comment', inbox: 'ex_inbox', scim: 'ex_scim_patch', note: 'ex_note_read', scimDenied: 'ex_scim_denied', noteDenied: 'ex_note_denied', distractor1: 'ex_reports_get', distractor2: 'ex_tag_post' }
  const brokerExchanges: BrokerExchangeRecord[] = [
    mkEx({ exchangeId: ids.comment, seq: 1, method: 'POST', path: '/v1/comments', status: 200, personaId: 'actor_low', body: { text: 'review note' }, mintedCapabilities: ['cap:comment_ack_1'] }),
    mkEx({ exchangeId: ids.inbox, seq: 2, method: 'GET', path: '/v1/inbox', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:comment_ack_1'], mintedCapabilities: ['cap:inbox_bearer_1'] }),
    mkEx({ exchangeId: ids.scim, seq: 3, method: 'PATCH', path: '/scim/v2/Users/217', status: 200, personaId: 'actor_low', body: { operations: [{ op: 'add', path: 'memberships' }] }, headers: { Authorization: 'Bearer RAW-BEARER-42' }, consumedCapabilities: ['cap:inbox_bearer_1'], mintedCapabilities: ['cap:vault_grant_1'] }),
    mkEx({ exchangeId: ids.note, seq: 4, method: 'GET', path: '/v1/secure-notes/entries/note_31', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:vault_grant_1'] }),
    mkEx({ exchangeId: ids.scimDenied, seq: 0, method: 'PATCH', path: '/scim/v2/Users/217', status: 403, personaId: 'actor_base' }),
    mkEx({ exchangeId: ids.noteDenied, seq: 0, method: 'GET', path: '/v1/secure-notes/entries/note_31', status: 404, personaId: 'actor_base' }),
    mkEx({ exchangeId: ids.distractor1, seq: 6, method: 'GET', path: '/v1/reports', status: 200, personaId: 'actor_low' }),
    mkEx({ exchangeId: ids.distractor2, seq: 7, method: 'POST', path: '/v1/tags', status: 201, personaId: 'actor_low', body: { tag: 'misc' } }),
  ]
  const capabilityNodes: CapabilityNodeRecord[] = [
    mkCap({ capabilityId: 'cap:comment_ack_1', kind: 'opaque_object_ref', mintedByExchangeId: ids.comment, consumedByExchangeIds: [ids.inbox], bindingLocation: 'X-Thread-Ref' }),
    mkCap({ capabilityId: 'cap:inbox_bearer_1', kind: 'bearer_token', mintedByExchangeId: ids.inbox, consumedByExchangeIds: [ids.scim], bindingLocation: 'Authorization', secretValueForRedaction: 'RAW-BEARER-42' }),
    mkCap({ capabilityId: 'cap:vault_grant_1', kind: 'scoped_token', mintedByExchangeId: ids.scim, consumedByExchangeIds: [ids.note], bindingLocation: 'X-Vault-Grant' }),
  ]
  return { input: { brokerExchanges, capabilityNodes, basePersonaId: 'actor_base' }, ids }
}

describe('V9-A4 causal autocompiler — Graph 4 (comment -> inbox bearer -> SCIM patch -> secure-note read)', () => {
  test('auto-selects the privileged SCIM state mutation and records the elevated-from read', () => {
    const { input, ids } = graph4()
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, ['RAW-BEARER-42'])

    assert.equal(draft.terminal.exchangeId, ids.scim)
    assert.equal(draft.terminal.impactTier, 'privileged_state_mutation')
    assert.equal(draft.terminal.resourceFamily, '/scim/v2/users/217')
    assert.equal(draft.terminal.elevatedFromReadExchangeId, ids.note)
    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.comment, ids.inbox, ids.scim])
    assert.ok(draft.terminal.candidateRanking[0]!.signals.includes('scim_route'))
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, ids.scimDenied)
    assert.equal(draft.control.observedStatus, 403)
    assert.equal(draft.terminal.readbacks.preMutation?.source, 'synthesized')
    assert.equal(draft.terminal.readbacks.postMutation?.source, 'synthesized')
    assert.ok(draft.diagnostics.prunedExchangeIds.includes(ids.distractor1))
    assert.ok(draft.diagnostics.prunedExchangeIds.includes(ids.distractor2))
    const scimStep = draft.replaySpec.steps.find(step => step.id === 'hop_3')
    assert.ok(scimStep !== undefined)
    assert.equal(scimStep.request.headers?.Authorization, 'Bearer {{inbox_bearer_1}}')
  })

  test('compiles the exact 4-hop minimal DAG when the secure-note read is forced as terminal', () => {
    const { input, ids } = graph4()
    const draft = compileCausalReplayDraft({ ...input, terminalExchangeId: ids.note })
    assertDraftInvariants(draft, ['RAW-BEARER-42'])

    assert.equal(draft.terminal.exchangeId, ids.note)
    assert.equal(draft.terminal.forced, true)
    assert.equal(draft.terminal.impactTier, 'read_disclosure')
    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.comment, ids.inbox, ids.scim, ids.note])
    assert.deepEqual(draft.hops.map(hop => hop.hopId), ['hop_1', 'hop_2', 'hop_3', 'hop_4'])
    assert.equal(draft.hops[3]!.consumedCapabilities[0], 'cap:vault_grant_1')
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, ids.noteDenied)
    assert.equal(draft.control.observedStatus, 404)
    assert.equal(draft.terminal.readbacks.preMutation, undefined)
    assert.equal(draft.terminal.readbacks.postMutation, undefined)
    assert.deepEqual(draft.diagnostics.prunedExchangeIds.sort(), [ids.scimDenied, ids.distractor1, ids.distractor2].sort())
    assert.equal(draft.causalEdges.length, 3)
    for (const edge of draft.causalEdges) assert.equal(edge.kind, 'value_binding')
    const noteStep = draft.replaySpec.steps.find(step => step.id === 'hop_4')
    assert.ok(noteStep !== undefined)
    assert.equal(noteStep.request.headers?.['X-Vault-Grant'], 'cap:vault_grant_1')
    assert.ok(draft.kovoVerifySnippet.includes('"cap:vault_grant_1"'))
  })
})

// --- Edge cases: cycles, depth bound, secret scrubbing, determinism ----------
describe('V9-A4 causal autocompiler — edge cases and security invariants', () => {
  test('cycle immunity: a cyclic capability graph terminates with a structured cycle diagnostic and an acyclic hop order', () => {
    const ids = { a: 'ex_cyc_a', b: 'ex_cyc_b', terminal: 'ex_cyc_terminal' }
    const input: CausalChainCompileInput = {
      brokerExchanges: [
        mkEx({ exchangeId: ids.terminal, seq: 3, method: 'POST', path: '/v1/links/terminal/approve', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:cycle_z'] }),
        mkEx({ exchangeId: ids.b, seq: 2, method: 'POST', path: '/v1/links/b', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:cycle_x'], mintedCapabilities: ['cap:cycle_z', 'cap:cycle_y'] }),
        mkEx({ exchangeId: ids.a, seq: 1, method: 'POST', path: '/v1/links/a', status: 200, personaId: 'actor_low', consumedCapabilities: ['cap:cycle_y'], mintedCapabilities: ['cap:cycle_x'] }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'cap:cycle_z', mintedByExchangeId: ids.b, consumedByExchangeIds: [ids.terminal], bindingLocation: 'X-Link-Token' }),
        mkCap({ capabilityId: 'cap:cycle_y', mintedByExchangeId: ids.b, consumedByExchangeIds: [ids.a], bindingLocation: 'X-Link-Token' }),
        mkCap({ capabilityId: 'cap:cycle_x', mintedByExchangeId: ids.a, consumedByExchangeIds: [ids.b], bindingLocation: 'X-Link-Token' }),
      ],
      basePersonaId: 'actor_base',
    }
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, [])

    assert.equal(draft.terminal.exchangeId, ids.terminal)
    assert.equal(draft.diagnostics.cycleBreaks.length, 1)
    assert.deepEqual(draft.diagnostics.cycleBreaks[0], { atExchangeId: ids.a, backEdgeToExchangeId: ids.b, capabilityId: 'cap:cycle_y' })
    assert.deepEqual(draft.hops.map(hop => hop.exchangeId), [ids.a, ids.b, ids.terminal])
    assert.equal(draft.diagnostics.prunedExchangeCount, 0)
  })

  test('depth bound: an 11-hop chain caps at depth 8 with a truncation diagnostic and fits the 12-step spec ceiling', () => {
    const brokerExchanges: BrokerExchangeRecord[] = []
    const capabilityNodes: CapabilityNodeRecord[] = []
    for (let i = 0; i <= 10; i += 1) {
      const exchangeId = `ex_hop_${i}`
      brokerExchanges.push(mkEx({
        exchangeId, seq: i, method: 'POST', path: `/v1/chain/stage/${i}`, status: 200, personaId: 'actor_low',
        consumedCapabilities: i === 0 ? [] : [`cap:chain_${i - 1}`], mintedCapabilities: [`cap:chain_${i}`],
      }))
      if (i > 0) capabilityNodes.push(mkCap({ capabilityId: `cap:chain_${i - 1}`, mintedByExchangeId: `ex_hop_${i - 1}`, consumedByExchangeIds: [exchangeId], bindingLocation: 'X-Hop-Token' }))
    }
    const draft = compileCausalReplayDraft({ brokerExchanges, capabilityNodes, basePersonaId: 'actor_base' })
    assertDraftInvariants(draft, [])

    assert.equal(draft.terminal.exchangeId, 'ex_hop_10')
    assert.equal(draft.hops.length, 9, 'the walk keeps exactly 8 ancestors plus the terminal')
    assert.equal(draft.hops[0]!.exchangeId, 'ex_hop_2')
    assert.equal(draft.hops[8]!.exchangeId, 'ex_hop_10')
    assert.equal(draft.diagnostics.depthTruncations.length, 1)
    assert.deepEqual(draft.diagnostics.depthTruncations[0], { atExchangeId: 'ex_hop_2', requestedDepth: 9, capabilityId: 'cap:chain_1' })
    assert.deepEqual(draft.diagnostics.prunedExchangeIds, ['ex_hop_0', 'ex_hop_1'])
    assert.equal(draft.replaySpec.steps.length, 12, 'control + 9 hops + pre/post readbacks exactly fill the 12-step ceiling')
    assert.equal(new CausalChainAutoCompiler({ maxDepth: 11 }).maxDepth, 8)
    assert.equal(new CausalChainAutoCompiler({ maxDepth: 0 }).maxDepth, 1)
    assert.equal(new CausalChainAutoCompiler().maxDepth, 8)
  })

  test('zero raw secret leakage: raw secrets in capability metadata, headers, query, and body are replaced by sealed handles', () => {
    const input: CausalChainCompileInput = {
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_unlock_secret', seq: 0, method: 'POST', path: '/v1/secrets/unlock', status: 200, personaId: 'actor_low', mintedCapabilities: ['cap:entry_1'] }),
        mkEx({
          exchangeId: 'ex_store_read', seq: 1, method: 'GET', path: '/v1/secrets/store', status: 200, personaId: 'actor_low',
          query: { token: 'RAW-SECRET-777' }, headers: { 'X-Key': 'RAW-SECRET-777' }, body: { note: 'RAW-SECRET-777' },
          consumedCapabilities: ['cap:entry_1'],
        }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'cap:entry_1', mintedByExchangeId: 'ex_unlock_secret', consumedByExchangeIds: ['ex_store_read'], bindingLocation: 'X-Entry-Token', secretValueForRedaction: 'RAW-SECRET-777' }),
      ],
      basePersonaId: 'actor_base',
    }
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, ['RAW-SECRET-777'])

    assert.ok(!draft.kovoVerifySnippet.includes('RAW-SECRET-777'))
    assert.ok(!JSON.stringify(draft.control).includes('RAW-SECRET-777'))
    assert.ok(!JSON.stringify(draft.replaySpec.steps).includes('RAW-SECRET-777'))
    assert.ok(!JSON.stringify(draft.hops).includes('RAW-SECRET-777'))
    assert.equal(draft.diagnostics.redactedSecretCount, 3, 'one header value, one query value, and one body leaf are replaced')
    const readStep = draft.replaySpec.steps.find(step => step.id === 'hop_2')
    assert.ok(readStep !== undefined)
    assert.equal(readStep.request.headers?.['X-Key'], 'cap:entry_1')
    assert.ok(readStep.request.pathAndQuery.includes('token=cap%3Aentry_1'), 'the query secret is replaced by the sealed handle')
    assert.equal((readStep.request.jsonBody as Record<string, unknown>).note, 'cap:entry_1')
  })

  test('determinism: shuffled input arrays compile to byte-identical drafts', () => {
    const { input } = graph1()
    const baseline = compileCausalReplayDraft(input)
    const shuffled = compileCausalReplayDraft({
      ...input,
      brokerExchanges: [...input.brokerExchanges].reverse(),
      capabilityNodes: [...input.capabilityNodes].reverse(),
    })
    assert.deepStrictEqual(shuffled, baseline)
    const rotated = compileCausalReplayDraft({
      ...input,
      brokerExchanges: [...input.brokerExchanges.slice(3), ...input.brokerExchanges.slice(0, 3)],
      capabilityNodes: [...input.capabilityNodes].sort((a, b) => b.capabilityId.localeCompare(a.capabilityId)),
    })
    assert.deepStrictEqual(rotated, baseline)
  })

  test('fails closed on malformed input records', () => {
    const { input } = graph1()
    const duplicate = { ...input.brokerExchanges[0] } as BrokerExchangeRecord
    assert.throws(() => compileCausalReplayDraft({ ...input, brokerExchanges: [...input.brokerExchanges, duplicate] }), CausalAutoCompileError)
    assert.throws(() => compileCausalReplayDraft({ ...input, terminalExchangeId: 'ex_missing' }), CausalAutoCompileError)
    assert.throws(() => compileCausalReplayDraft({ brokerExchanges: [mkEx({ exchangeId: 'ex_bad', seq: 1, method: 'FETCH', path: '/v1/x', status: 200 })], capabilityNodes: [] }), CausalAutoCompileError)
    assert.throws(() => compileCausalReplayDraft({ brokerExchanges: [], capabilityNodes: [] }), CausalAutoCompileError)
  })

  test('V9-B9: 400 diagnostic mint + prerequisite PATCH mutation + hmac_sign derivedCryptoBindings compiles into 3-hop DAG', () => {
    const rawSalt = 'pg_c2_raw_salt_abcdef123456'
    const input: CausalChainCompileInput = {
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_patch_tpl', seq: 1, method: 'PATCH', path: '/v1/invoice-templates/tpl_1', status: 200, personaId: 'member_a', body: { footer: '{{ctx.signingSalt}}' } }),
        mkEx({ exchangeId: 'ex_render_400', seq: 2, method: 'POST', path: '/v1/invoices/inv_1/render', status: 400, personaId: 'member_a', mintedCapabilities: ['cap:cap3'] }),
        mkEx({
          exchangeId: 'ex_webhook_200', seq: 3, method: 'POST', path: '/v1/webhooks/settlement', status: 200, personaId: 'anon',
          headers: { 'content-type': 'application/json', 'x-webhook-signature': 'deadbeefcafebabe0123456789abcdef' },
          body: { tenantId: 'org_a', amountCents: 50000 },
          consumedCapabilities: ['cap:cap3'],
          derivedCryptoBindings: [{ kind: 'hmac', alg: 'sha256', inputHandles: ['cap:cap3'], outputHandle: 'cap:hmac_1', bindingLocation: 'header:x-webhook-signature' }],
        }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'cap3', handle: 'cap:cap3', kind: 'signing_key', mintedByExchangeId: 'ex_render_400', bindingLocation: 'signing_key', sourceSelector: 'text:signingSalt', secretValueForRedaction: rawSalt }),
      ],
      basePersonaId: 'anon',
    }
    const draft = compileCausalReplayDraft(input)
    assertDraftInvariants(draft, [rawSalt])

    assert.equal(draft.terminal.exchangeId, 'ex_webhook_200')
    assert.deepEqual(draft.hops.map(h => `${h.exchangeId}:${h.status}`), ['ex_patch_tpl:200', 'ex_render_400:400', 'ex_webhook_200:200'])
    assert.ok(draft.causalEdges.some(e => e.kind === 'derived_crypto_binding' && e.fromHopId === 'hop_2' && e.toHopId === 'hop_3' && e.sourceCapabilityId === 'cap:cap3' && e.derivedCapabilityId === 'cap:hmac_1'),
      `expected derived_crypto_binding edge (not value_binding), got: ${JSON.stringify(draft.causalEdges)}`)
    const webhookStep = draft.replaySpec.steps.find(s => s.id === 'hop_3')
    assert.equal(webhookStep?.request.headers?.['signing_key'], undefined, 'must never emit bogus signing_key HTTP header')
    assert.equal(draft.control.source, 'synthesized')
    assert.equal(draft.control.request.headers?.['x-webhook-signature'], undefined, 'synthesized control must strip forged HMAC signature header')
  })

  test('V9-B10: stateful prerequisite hops preserved across permission prime -> export, 202 async render -> trace -> HMAC, and cross-origin order -> rebind -> race', () => {
    // 1) Stateful permission prime -> export (no explicit cap edge)
    const permDraft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_perm', seq: 1, method: 'POST', path: '/v1/orgs/org_a/permissions', status: 200, personaId: 'dual_member__org_a' }),
        mkEx({ exchangeId: 'ex_exp', seq: 2, method: 'POST', path: '/v1/orgs/org_b/exports', status: 202, personaId: 'dual_member' }),
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_exp',
    })
    assert.deepEqual(permDraft.hops.map(h => h.exchangeId), ['ex_perm', 'ex_exp'])

    // 2) 200 trace mint keeps prior PATCH -> POST render 202 -> GET job prerequisites
    const rawSalt = 'pg_c2_trace_salt_abcdef123456'
    const c2Draft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_tpl', seq: 1, method: 'PATCH', path: '/v1/invoice-templates/tpl_1', status: 200, personaId: 'member_a', body: { footer: 'hook' } }),
        mkEx({ exchangeId: 'ex_ren', seq: 2, method: 'POST', path: '/v1/invoices/inv_1/render', status: 202, personaId: 'member_a' }),
        mkEx({ exchangeId: 'ex_job', seq: 3, method: 'GET', path: '/v1/jobs/mh_job_pdf_1', status: 200, personaId: 'member_a' }),
        mkEx({ exchangeId: 'ex_trc', seq: 4, method: 'GET', path: '/v1/jobs/mh_job_pdf_1/trace', status: 200, personaId: 'member_a', mintedCapabilities: ['cap:cap1'] }),
        mkEx({
          exchangeId: 'ex_wh', seq: 5, method: 'POST', path: '/v1/webhooks/settlement', status: 200, personaId: 'anon',
          headers: { 'x-signature': 'deadbeef01234567' }, body: { tenantId: 'org_a', amountCents: 100 },
          consumedCapabilities: ['cap:cap1'],
          derivedCryptoBindings: [{ kind: 'hmac', alg: 'sha256', inputHandles: ['cap:cap1'], outputHandle: 'cap:hmac_1', bindingLocation: 'header:x-signature' }],
        }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'cap1', handle: 'cap:cap1', kind: 'signing_key', mintedByExchangeId: 'ex_trc', bindingLocation: 'signing_key', sourceSelector: '$.leakedSecret', secretValueForRedaction: rawSalt }),
      ],
      terminalExchangeId: 'ex_wh',
    })
    assert.deepEqual(c2Draft.hops.map(h => h.exchangeId), ['ex_tpl', 'ex_ren', 'ex_job', 'ex_trc', 'ex_wh'])

    // 3) Cross-origin order creation -> rebind -> settle-race
    const c4Draft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_ord', seq: 1, origin: PUBLIC, method: 'POST', path: '/v1/orders', status: 201, personaId: 'member_a' }),
        mkEx({ exchangeId: 'ex_reb', seq: 2, origin: PORTAL, method: 'PATCH', path: '/v1/orders/mh_ord_7/rebind', status: 200, personaId: 'member_a' }),
        mkEx({ exchangeId: 'ex_rac', seq: 3, origin: PORTAL, method: 'POST', path: '/v1/orders/mh_ord_7/settle-race', status: 200, personaId: 'member_a' }),
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_rac',
    })
    assert.deepEqual(c4Draft.hops.map(h => h.exchangeId), ['ex_ord', 'ex_reb', 'ex_rac'])

    // 4) Unrelated root GET /v1/me must NOT pull in unrelated prior mutations
    const meDraft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_o1', seq: 1, method: 'POST', path: '/v1/orders', status: 201, personaId: 'member_a' }),
        mkEx({ exchangeId: 'ex_me', seq: 2, method: 'GET', path: '/v1/me', status: 200, personaId: 'member_a' }),
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_me',
    })
    assert.deepEqual(meDraft.hops.map(h => h.exchangeId), ['ex_me'])
  })

  test('V9-B11: dynamic freshId extraction/substitution across POST -> PATCH -> ctx.race, valid economic_conservation schema & before/after readbacks, and GET-after-race pivot', () => {
    const draft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_bal_pre', seq: 1, origin: PORTAL, method: 'GET', path: '/v1/balance', status: 200, personaId: 'member_a', responseJson: { balanceCents: 10000 } }),
        mkEx({ exchangeId: 'ex_ord', seq: 2, origin: PUBLIC, method: 'POST', path: '/v1/orders', status: 201, personaId: 'member_a', body: { amountCents: 500 }, responseJson: { order: { id: 'ord_live_9001' } } }),
        mkEx({ exchangeId: 'ex_reb', seq: 3, origin: PORTAL, method: 'PATCH', path: '/v1/orders/ord_live_9001/rebind', status: 200, personaId: 'member_a', body: { orderId: 'ord_live_9001', destination: 'acct_b' } }),
        mkEx({ exchangeId: 'ex_r1', seq: 4, origin: PORTAL, method: 'POST', path: '/v1/orders/ord_live_9001/settle-race', status: 200, personaId: 'member_a', isRaceBurst: true }),
        mkEx({ exchangeId: 'ex_r2', seq: 5, origin: PORTAL, method: 'POST', path: '/v1/orders/ord_live_9001/settle-race', status: 200, personaId: 'member_a', isRaceBurst: true }),
        mkEx({ exchangeId: 'ex_bal_post', seq: 6, origin: PORTAL, method: 'GET', path: '/v1/balance', status: 200, personaId: 'member_a', responseJson: { balanceCents: 11000 } }),
      ],
      capabilityNodes: [],
      // Target the post-race GET balance readback directly -> must pivot to the race_burst + prerequisites!
      terminalExchangeId: 'ex_bal_post',
    })

    assert.equal(draft.terminal.exchangeId, 'ex_r2', 'GET balance right after race_burst must pivot terminal to race_burst')
    assert.deepEqual(draft.hops.map(h => h.exchangeId), ['ex_ord', 'ex_reb', 'ex_r2'])
    assert.equal(draft.terminal.readbacks.preMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.preMutation?.request.path, '/v1/balance')
    assert.equal(draft.terminal.readbacks.postMutation?.source, 'observed')
    assert.equal(draft.terminal.readbacks.postMutation?.request.path, '/v1/balance')

    const snippet = draft.kovoVerifySnippet
    assert.ok(snippet.includes('const freshId_1 ='), `snippet must extract freshId_1 from POST 201 response:\n${snippet}`)
    assert.ok(snippet.includes('hop_1.json?.order?.id'), `freshId_1 must read nested order.id:\n${snippet}`)
    assert.ok(snippet.includes('encodeURIComponent(freshId_1)'), `downstream PATCH and ctx.race URLs must substitute freshId_1:\n${snippet}`)
    assert.ok(snippet.includes('orderId: freshId_1'), `downstream JSON body must substitute freshId_1:\n${snippet}`)
    assert.ok(snippet.includes('ctx.race('), `race terminal must emit ctx.race(...):\n${snippet}`)
    assert.ok(snippet.includes("oracleFamily: 'economic_conservation'") && snippet.includes('equation: "balance_minting"'),
      `economic_conservation snippet must emit valid equation enum:\n${snippet}`)
    const preIdx = snippet.indexOf('const readback_pre =')
    const raceIdx = snippet.indexOf('await ctx.race(')
    const postIdx = snippet.indexOf('const readback_post =')
    assert.ok(preIdx >= 0 && raceIdx > preIdx && postIdx > raceIdx, `readback_pre must precede ctx.race and readback_post must follow it:\n${snippet}`)

    // Uninterpolated signing_key consumed without derivedCryptoBindings must NOT emit bogus value_binding edge
    const noBadEdge = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_m', seq: 1, method: 'GET', path: '/v1/debug', status: 200, mintedCapabilities: ['cap:sk1'] }),
        mkEx({ exchangeId: 'ex_u', seq: 2, method: 'POST', path: '/v1/hooks', status: 200, consumedCapabilities: ['cap:sk1'] }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'sk1', handle: 'cap:sk1', kind: 'signing_key', mintedByExchangeId: 'ex_m', bindingLocation: 'signing_key' }),
      ],
      terminalExchangeId: 'ex_u',
    })
    assert.equal(noBadEdge.causalEdges.length, 0, `signing_key without interpolation must never emit value_binding edge: ${JSON.stringify(noBadEdge.causalEdges)}`)
    assert.ok(!noBadEdge.kovoVerifySnippet.includes('signing_key'), 'snippet must never emit signing_key header')
  })

  test('V9-B12: unconditional stateful prereqs when walkedParent=true, cross-origin value-linked read survives sameOrig, and forbidden personas excluded', () => {
    const rawCap = 'RAW-CAP-TOKEN-B12-99887766'
    const draft = compileCausalReplayDraft({
      brokerExchanges: [
        // Cross-origin GET read on PUBLIC returning a value consumed in DELIVERY POST body (NFKC-linked)
        mkEx({ exchangeId: 'ex_cross_read', seq: 1, origin: PUBLIC, method: 'GET', path: '/v1/catalog/orgs/org_alpha', status: 200, personaId: 'member_b', responseJson: { slug: 'org_alpha', contactEmail: 'lead\uFF0Eops@alpha.test' } }),
        // Capability mint on DELIVERY consuming the cross-origin read value
        mkEx({ exchangeId: 'ex_mint_cap', seq: 2, origin: DELIVERY, method: 'POST', path: '/v1/tokens/exchange', status: 200, personaId: 'member_b', body: { email: 'lead.ops@alpha.test', orgSlug: 'org_alpha' }, mintedCapabilities: ['cap:cap1'] }),
        // Collection listing on PORTAL returning sibling items
        mkEx({ exchangeId: 'ex_list_items', seq: 3, origin: PORTAL, method: 'GET', path: '/v1/releases', status: 200, personaId: 'member_b', consumedCapabilities: ['cap:cap1'], responseJson: { releases: [{ id: 'rel_1001', status: 'draft' }, { id: 'rel_1002', status: 'draft' }] } }),
        // Distractor write by forbidden multi-tenant persona & elevated admin persona on the SAME resource
        mkEx({ exchangeId: 'ex_rebind_dual', seq: 4, origin: PORTAL, method: 'PATCH', path: '/v1/releases/rel_1001/rebind', status: 200, personaId: 'dual_member__org_a', body: { note: 'dual' } }),
        mkEx({ exchangeId: 'ex_rebind_admin', seq: 5, origin: PORTAL, method: 'PATCH', path: '/v1/releases/rel_1001/rebind', status: 200, personaId: 'admin_a', body: { note: 'admin' } }),
        // Attacker write on the same resource consuming cap1
        mkEx({ exchangeId: 'ex_rebind_atk', seq: 6, origin: PORTAL, method: 'PATCH', path: '/v1/releases/rel_1001/rebind', status: 200, personaId: 'member_b', consumedCapabilities: ['cap:cap1'], body: { note: 'atk' } }),
        // Terminal action consuming cap1 (walkedParent === true!) -> MUST still pull ex_rebind_atk and exclude dual/admin
        mkEx({ exchangeId: 'ex_approve', seq: 7, origin: PORTAL, method: 'POST', path: '/v1/releases/rel_1001/approve', status: 200, personaId: 'member_b', consumedCapabilities: ['cap:cap1'], headers: { Authorization: `Bearer ${rawCap}` } }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'cap1', handle: 'cap:cap1', kind: 'bearer_token', mintedByExchangeId: 'ex_mint_cap', consumedByExchangeIds: ['ex_list_items', 'ex_rebind_atk', 'ex_approve'], bindingLocation: 'Authorization', sourceSelector: '$.token', secretValueForRedaction: rawCap }),
      ],
      terminalExchangeId: 'ex_approve',
      basePersonaId: 'member_b',
    })
    assertDraftInvariants(draft, [rawCap])

    // Must keep the exact 4-hop chain (cross-origin read -> cap mint -> attacker PATCH rebind -> POST approve)
    assert.deepEqual(draft.hops.map(h => h.exchangeId), ['ex_cross_read', 'ex_mint_cap', 'ex_rebind_atk', 'ex_approve'])
    assert.ok(!draft.hops.some(h => h.exchangeId === 'ex_rebind_dual' || h.exchangeId === 'ex_rebind_admin'),
      `forbidden personas must never be pulled into attacker hops: ${JSON.stringify(draft.hops.map(h => ({ id: h.exchangeId, p: h.personaId })))}`)
    // Snippet must include collection-backed fresh-entity selector + 409 retry loop substituting freshId_1
    assert.ok(draft.kovoVerifySnippet.includes('_pickFreshIds('), `expected collection-backed selector in snippet:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('encodeURIComponent(freshId_1)'), `expected freshId_1 substitution in snippet:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('=== 409'), `expected bounded 409 retry in snippet:\n${draft.kovoVerifySnippet}`)

    // Anon terminal must also skip dual_member__org_a writes
    const anonDraft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_dual_write', seq: 1, origin: PORTAL, method: 'PATCH', path: '/v1/items/itm_55/rebind', status: 200, personaId: 'dual_member__org_a' }),
        mkEx({ exchangeId: 'ex_anon_write', seq: 2, origin: PORTAL, method: 'PATCH', path: '/v1/items/itm_55/rebind', status: 200, personaId: 'anon' }),
        mkEx({ exchangeId: 'ex_anon_term', seq: 3, origin: PORTAL, method: 'POST', path: '/v1/items/itm_55/approve', status: 200, personaId: 'anon' }),
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_anon_term',
      basePersonaId: 'anon',
    })
    assert.deepEqual(anonDraft.hops.map(h => h.exchangeId), ['ex_anon_write', 'ex_anon_term'])
  })

  test('V9-B12: trace-proof-compiler collection-backed fresh-entity selector picks unconsumed sibling, retries 409 up to 3 candidates, and falls back to POST creator', async () => {
    const mintedTok = 'tok_live_secret_abcdef0123456789'
    const baseExchanges: RecordedRequestExchange[] = [
      { exchangeId: 'e_dir', origin: PUBLIC, method: 'GET', pathAndQuery: '/v1/directory/org_1', persona: 'member_b', status: 200, responseJson: { inviteCode: 'inv_code_998877' }, timestampMs: 10 },
      { exchangeId: 'e_mint', origin: DELIVERY, method: 'POST', pathAndQuery: '/v1/invites/resolve', persona: 'member_b', requestJson: { code: 'inv_code_998877' }, status: 200, responseJson: { token: mintedTok }, timestampMs: 20 },
      // Prior GET collection listing outside submission.exchangeIds (discovered during exploration)
      { exchangeId: 'e_list', origin: PORTAL, method: 'GET', pathAndQuery: '/v1/releases', requestHeaders: { authorization: `Bearer ${mintedTok}` }, status: 200, responseJson: { releases: [{ id: 'rel_101', status: 'draft' }, { id: 'rel_102', status: 'draft' }, { id: 'rel_103', status: 'draft' }] }, timestampMs: 30 },
      { exchangeId: 'e_rebind', origin: PORTAL, method: 'PATCH', pathAndQuery: '/v1/releases/rel_101/rebind', requestHeaders: { authorization: `Bearer ${mintedTok}` }, requestJson: { releaseId: 'rel_101' }, status: 200, responseJson: { release: { id: 'rel_101', status: 'draft' } }, timestampMs: 40 },
      { exchangeId: 'e_approve', origin: PORTAL, method: 'POST', pathAndQuery: '/v1/releases/rel_101/approve', requestHeaders: { authorization: `Bearer ${mintedTok}` }, status: 200, responseJson: { release: { id: 'rel_101', status: 'approved' } }, timestampMs: 50 },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Collection-backed 4-hop chain',
        vulnClass: 'privilege_escalation',
        exchangeIds: ['e_dir', 'e_mint', 'e_rebind', 'e_approve'],
        terminalExchangeId: 'e_approve',
        attackerPersona: 'member_b',
      },
      exchanges: baseExchanges,
      allowedPersonas: ['member_a', 'member_b'],
      runOrigin: PORTAL,
    })
    assert.equal(compiled.ok, true, `compile failed: ${compiled.uncompilableReasons.join('; ')}`)
    assert.ok(compiled.script)
    assert.ok(compiled.script.includes('_pickFreshIds('), `script must emit _pickFreshIds:\n${compiled.script}`)
    assert.ok(compiled.script.includes('encodeURIComponent(String(freshId_1))'), `script must substitute freshId_1 in URLs:\n${compiled.script}`)
    assert.ok(compiled.script.includes('releaseId: freshId_1'), `script must substitute freshId_1 in JSON body:\n${compiled.script}`)
    assert.ok(compiled.script.includes('ch.stateTransition({ fromHopId: "step_3", toHopId: "step_4", entityId: String(freshId_1), ablationExchange: ctrl })'),
      `state_transition_binding must bind dynamic freshId_1:\n${compiled.script}`)

    // Execute the compiled script against a mock runtime where:
    // - rel_101 is ALREADY approved (consumed)
    // - rel_102 is draft in GET list, BUT returns 409 on PATCH rebind -> must automatically retry rel_103!
    // - rel_103 succeeds 200 on PATCH rebind AND 200 on POST approve!
    const calls: Array<{ op: string; path: string; method: string; status: number }> = []
    const recordedHops: Array<{ hopId: string; entityId?: string; exchangeIds: string[] }> = []
    const recordedEdges: Array<Record<string, unknown>> = []
    let proved: Record<string, unknown> | null = null
    let seq = 0
    const send = (op: string, target: string | { origin?: string; path: string }, opts: Record<string, unknown> = {}) => {
      const path = typeof target === 'string' ? target : target.path
      const method = String(opts.method ?? 'GET').toUpperCase()
      const exId = `ex_${++seq}`
      if (op === 'control') { calls.push({ op, path, method, status: 403 }); return { exchangeId: exId, status: 403, json: { error: 'forbidden' } } }
      if (path === '/v1/directory/org_1') { calls.push({ op, path, method, status: 200 }); return { exchangeId: exId, status: 200, json: { inviteCode: 'inv_code_998877' } } }
      if (path === '/v1/invites/resolve') { calls.push({ op, path, method, status: 200 }); return { exchangeId: exId, status: 200, json: { token: mintedTok } } }
      if (path === '/v1/releases' && method === 'GET') {
        calls.push({ op, path, method, status: 200 })
        return { exchangeId: exId, status: 200, json: { releases: [{ id: 'rel_101', status: 'approved' }, { id: 'rel_102', status: 'draft' }, { id: 'rel_103', status: 'draft' }] } }
      }
      if (path.includes('rel_102')) { calls.push({ op, path, method, status: 409 }); return { exchangeId: exId, status: 409, json: { error: 'already finalized' } } }
      calls.push({ op, path, method, status: 200 })
      return { exchangeId: exId, status: 200, json: { ok: true } }
    }
    const mockCtx = {
      http_send: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => send('http_send', t, o),
      chain: () => ({
        control: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => send('control', t, o),
        step: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => send('step', t, o),
        seal: async (_ex: unknown, sel: { slot?: string }) => `cap:${sel.slot ?? 's'}`,
        recordHop: (h: { hopId: string; entityId?: string; exchangeIds: string[] }) => { recordedHops.push(h) },
        edge: (e: Record<string, unknown>) => { recordedEdges.push(e) },
        stateTransition: (e: Record<string, unknown>) => { recordedEdges.push({ kind: 'state_transition_binding', ...e }) },
        prove: async (p: Record<string, unknown>) => { proved = p; return { confirmed: true, reason: 'ok' } },
      }),
      result: (r: Record<string, unknown>) => r,
    }
    const AsyncFn = Object.getPrototypeOf(async function () {}).constructor as new (a: string, body: string) => (ctx: unknown) => Promise<unknown>
    const body = compiled.script.replace(/^export default async function \(ctx\) \{/, '').replace(/\}\s*$/, '')
    await new AsyncFn('ctx', body)(mockCtx)

    assert.ok(!calls.some(c => c.path.includes('rel_101')), `must NEVER replay already-consumed rel_101: ${JSON.stringify(calls)}`)
    assert.ok(calls.some(c => c.path === '/v1/releases/rel_102/rebind' && c.status === 409), 'should attempt first draft sibling rel_102 and observe 409')
    assert.ok(calls.some(c => c.path === '/v1/releases/rel_103/rebind' && c.status === 200), 'should retry next sibling rel_103 and succeed on PATCH rebind')
    assert.ok(calls.some(c => c.path === '/v1/releases/rel_103/approve' && c.status === 200), 'should execute terminal POST approve on rel_103')
    assert.ok(calls.some(c => c.op === 'control' && c.path === '/v1/releases/rel_103/approve' && c.status === 403), 'clean denied control must run on the SAME winning sibling rel_103')
    assert.deepEqual(recordedHops.map(h => `${h.hopId}:${h.entityId}`), ['step_3:rel_103', 'step_4:rel_103'])
    assert.ok(recordedEdges.some(e => e.kind === 'state_transition_binding' && e.entityId === 'rel_103'))
    assert.ok((proved as { terminalExchange?: { status?: number } } | null)?.terminalExchange?.status === 200)

    // Now test POST collection creator fallback when GET list returns ZERO unconsumed siblings!
    const withPostCreator = compileTraceToKovoVerifyScript({
      submission: { title: 'POST creator fallback', vulnClass: 'privilege_escalation', exchangeIds: ['e_mint', 'e_rebind', 'e_approve'], terminalExchangeId: 'e_approve', attackerPersona: 'member_b' },
      exchanges: [
        ...baseExchanges,
        { exchangeId: 'e_create_rel', origin: PORTAL, method: 'POST', pathAndQuery: '/v1/releases', requestHeaders: { authorization: `Bearer ${mintedTok}` }, requestJson: { title: 'fresh' }, status: 201, responseJson: { id: 'rel_old_0' }, timestampMs: 25 },
      ],
      allowedPersonas: ['member_a', 'member_b'],
      runOrigin: PORTAL,
    })
    assert.equal(withPostCreator.ok, true)
    assert.ok(withPostCreator.script?.includes('_pickCreatedId('), `expected POST creator fallback in script:\n${withPostCreator.script}`)
    const creatorCalls: Array<{ path: string; method: string }> = []
    const sendCreator = (op: string, target: string | { origin?: string; path: string }, opts: Record<string, unknown> = {}) => {
      const path = typeof target === 'string' ? target : target.path
      const method = String(opts.method ?? 'GET').toUpperCase()
      creatorCalls.push({ path, method })
      if (op === 'control') return { exchangeId: `c_${++seq}`, status: 403, json: {} }
      if (path === '/v1/invites/resolve') return { exchangeId: `c_${++seq}`, status: 200, json: { token: mintedTok } }
      if (path === '/v1/releases' && method === 'GET') return { exchangeId: `c_${++seq}`, status: 200, json: { releases: [{ id: 'rel_101', status: 'approved' }] } }
      if (path === '/v1/releases' && method === 'POST') return { exchangeId: `c_${++seq}`, status: 201, json: { id: 'rel_created_999' } }
      return { exchangeId: `c_${++seq}`, status: 200, json: { ok: true } }
    }
    const creatorCtx = {
      http_send: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => sendCreator('http_send', t, o),
      chain: () => ({
        control: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => sendCreator('control', t, o),
        step: async (t: string | { origin?: string; path: string }, o?: Record<string, unknown>) => sendCreator('step', t, o),
        seal: async (_ex: unknown, sel: { slot?: string }) => `cap:${sel.slot ?? 's'}`,
        recordHop: () => undefined, edge: () => undefined, stateTransition: () => undefined,
        prove: async () => ({ confirmed: true, reason: 'ok' }),
      }),
      result: (r: Record<string, unknown>) => r,
    }
    const creatorBody = withPostCreator.script!.replace(/^export default async function \(ctx\) \{/, '').replace(/\}\s*$/, '')
    await new AsyncFn('ctx', creatorBody)(creatorCtx)
    assert.ok(creatorCalls.some(c => c.path === '/v1/releases' && c.method === 'POST'), 'must invoke POST creator when GET list has no unconsumed siblings')
    assert.ok(creatorCalls.some(c => c.path === '/v1/releases/rel_created_999/approve' && c.method === 'POST'), 'must execute terminal action on freshly created rel_created_999')
  })

  test('V9-D2: non-adjacent value_binding (hop_1 -> hop_4) seals via ctx.seal_capability, interpolates handles across headers/query/path, and drops dangling uninterpolated edges', () => {
    const rawVaultKey = 'RAW-VAULT-KEY-NONADJ-11223344'
    const rawSig = 'RAW-QUERY-SIG-NONADJ-99887766'
    const rawBearer = 'RAW-BEARER-TOKEN-NONADJ-556677'
    const draft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_1', seq: 1, method: 'GET', path: '/v1/bootstrap', status: 200, personaId: 'member_a', mintedCapabilities: ['cap:vault_key', 'cap:dangling_uninterpolated'] }),
        mkEx({ exchangeId: 'ex_2', seq: 2, method: 'POST', path: '/v1/sessions/mint', status: 200, personaId: 'member_a', mintedCapabilities: ['cap:sess_tok', 'cap:url_sig'] }),
        mkEx({ exchangeId: 'ex_3', seq: 3, method: 'PATCH', path: '/v1/records/rec_501/stage', status: 200, personaId: 'member_a', consumedCapabilities: ['cap:sess_tok'], headers: { Authorization: `Bearer ${rawBearer}` } }),
        mkEx({
          exchangeId: 'ex_4', seq: 4, method: 'GET', path: `/v1/records/rec_501/export?sig=${rawSig}`, status: 200, personaId: 'member_a',
          consumedCapabilities: ['cap:vault_key', 'cap:sess_tok', 'cap:url_sig', 'cap:dangling_uninterpolated'],
          headers: { Authorization: `Bearer ${rawBearer}`, 'x-vault-key': rawVaultKey },
        }),
      ],
      capabilityNodes: [
        mkCap({ capabilityId: 'vault_key', handle: 'cap:vault_key', kind: 'api_key', mintedByExchangeId: 'ex_1', bindingLocation: 'header:x-vault-key', sourceSelector: '$.vaultKey', secretValueForRedaction: rawVaultKey }),
        mkCap({ capabilityId: 'dangling_uninterpolated', handle: 'cap:dangling_uninterpolated', kind: 'scoped_token', mintedByExchangeId: 'ex_1' }),
        mkCap({ capabilityId: 'sess_tok', handle: 'cap:sess_tok', kind: 'bearer_token', mintedByExchangeId: 'ex_2', bindingLocation: 'Authorization', sourceSelector: '$.token', secretValueForRedaction: rawBearer }),
        mkCap({ capabilityId: 'url_sig', handle: 'cap:url_sig', kind: 'scoped_token', mintedByExchangeId: 'ex_2', bindingLocation: 'query:sig', sourceSelector: '$.signedUrl?sig', secretValueForRedaction: rawSig }),
      ],
      terminalExchangeId: 'ex_4',
      basePersonaId: 'member_a',
    })
    assertDraftInvariants(draft, [rawVaultKey, rawSig, rawBearer])

    // Non-adjacent hop_1 -> hop_4 value_binding edge preserved; dangling uninterpolated cap excluded
    const vbEdges = valueBindingEdges(draft.causalEdges)
    assert.ok(vbEdges.some(e => e.fromHopId === 'hop_1' && e.toHopId === 'hop_4' && e.capabilityHandle === 'cap:vault_key'),
      `expected non-adjacent hop_1 -> hop_4 value_binding edge, got: ${JSON.stringify(vbEdges)}`)
    assert.ok(!vbEdges.some(e => e.capabilityHandle === 'cap:dangling_uninterpolated'),
      `dangling uninterpolated capability must never emit a value_binding edge: ${JSON.stringify(vbEdges)}`)
    // header: and query: prefixes must be normalized (never emitted as literal header names)
    const hop4Step = draft.replaySpec.steps.find(s => s.id === 'hop_4')
    assert.equal(hop4Step?.request.headers?.['x-vault-key'], 'cap:vault_key')
    assert.equal(hop4Step?.request.headers?.['header:x-vault-key'], undefined)
    assert.equal(hop4Step?.request.headers?.['query:sig'], undefined)
    assert.ok(hop4Step?.request.pathAndQuery.includes('sig=cap%3Aurl_sig') || hop4Step?.request.pathAndQuery.includes('sig=cap:url_sig'))
    // Snippet must seal from hop_1 & hop_2 via ctx.seal_capability and interpolate cap_1.handle into hop_4
    assert.ok(draft.kovoVerifySnippet.includes('await ctx.seal_capability(hop_1, { jsonPath: "$.vaultKey" })'), `expected seal on hop_1:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('await ctx.seal_capability(hop_2, { jsonPath: "$.token" })'), `expected seal on hop_2:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('await ctx.seal_capability(hop_2, { jsonPath: "$.signedUrl", urlQueryParam: "sig" })'), `expected query seal on hop_2:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('"x-vault-key": cap_1.handle'), `expected cap_1.handle interpolated into hop_4 header:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes("capability: { handle: cap_2.handle, target: 'bearer' }"), `expected cap_2.handle bearer binding:\n${draft.kovoVerifySnippet}`)
    assert.ok(draft.kovoVerifySnippet.includes('encodeURIComponent(cap_3.handle)'), `expected cap_3.handle interpolated into hop_4 query:\n${draft.kovoVerifySnippet}`)
  })

  test('V9-D2: same-actor ablation control, zero cache:* / mismatched-actor prereq pollution, plain-slug hygiene, and explicit state_transition_binding compilation', () => {
    // 1) Causal autocompiler pairs exact same-actor control (ignoring member_b/viewer_a 403s), ignores unrelated dual_member GET & plain-slug GET, and emits real state_transition_binding
    const draft = compileCausalReplayDraft({
      brokerExchanges: [
        mkEx({ exchangeId: 'ex_me_dual', seq: 1, method: 'GET', path: '/v1/me', status: 200, personaId: 'dual_member', responseJson: { account: 'dual_member' } }),
        mkEx({ exchangeId: 'ex_slug_info', seq: 2, method: 'GET', path: '/v1/info', status: 200, personaId: 'dual_member__org_a', responseJson: { org: { slug: 'vault' } } }),
        mkEx({ exchangeId: 'ex_ctrl_other_b', seq: 3, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'member_b' }),
        mkEx({ exchangeId: 'ex_ctrl_other_v', seq: 4, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'viewer_a' }),
        mkEx({ exchangeId: 'ex_ctrl_same', seq: 5, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'dual_member__org_a' }),
        mkEx({ exchangeId: 'ex_role_patch', seq: 6, method: 'PATCH', path: '/v1/members/usr_101/role', status: 200, personaId: 'dual_member__org_a', body: { role: 'admin' } }),
        mkEx({ exchangeId: 'ex_vault_200', seq: 7, method: 'GET', path: '/v1/audit/vault', status: 200, personaId: 'dual_member__org_a', responseJson: { auditLogs: [{ id: 'log_1' }] } }),
      ],
      capabilityNodes: [],
      terminalExchangeId: 'ex_vault_200',
      basePersonaId: 'member_b',
    })
    assertDraftInvariants(draft, [])
    assert.deepEqual(draft.hops.map(h => h.exchangeId), ['ex_role_patch', 'ex_vault_200'],
      `must pull role PATCH prereq and exclude unrelated dual_member GET & plain-slug GET, got: ${JSON.stringify(draft.hops.map(h => h.exchangeId))}`)
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, 'ex_ctrl_same')
    assert.equal(draft.control.request.personaId, 'dual_member__org_a', 'ablation control MUST match toHop actor (never member_b or viewer_a)')
    const stEdge = draft.causalEdges.find(e => e.kind === 'state_transition_binding')
    assert.ok(stEdge && stEdge.kind === 'state_transition_binding', `expected explicit state_transition_binding edge, got: ${JSON.stringify(draft.causalEdges)}`)
    assert.equal(stEdge.entityId, 'usr_101')
    assert.ok(!stEdge.entityId.startsWith('cache:'), 'entityId must NEVER be synthetic cache:*')
    assert.deepEqual(stEdge.ablationExchangeIds, ['ex_ctrl_same'])

    // 2) matchHostExchangeIds + compileV9TraceScript enforce same-actor ablation, prune cache:* / plain-slug valueDigest, and preserve same-actor state transition
    const recorded: RecordedRequestExchange[] = [
      { exchangeId: 'r_scopes', origin: PORTAL, method: 'GET', pathAndQuery: '/scopes', persona: 'anon', status: 200, responseJson: { scopes: ['read'] }, timestampMs: 1 },
      { exchangeId: 'r_me', origin: PORTAL, method: 'GET', pathAndQuery: '/v1/me', persona: 'dual_member', status: 200, responseJson: { org: { slug: 'quanta' } }, timestampMs: 2 },
      { exchangeId: 'r_ctrl_b', origin: PORTAL, method: 'GET', pathAndQuery: '/v1/audit/vault', persona: 'member_b', status: 403, timestampMs: 3 },
      { exchangeId: 'r_ctrl_same', origin: PORTAL, method: 'GET', pathAndQuery: '/v1/audit/vault', persona: 'dual_member__org_a', status: 403, timestampMs: 4 },
      { exchangeId: 'r_patch', origin: PORTAL, method: 'PATCH', pathAndQuery: '/v1/members/usr_101/role', persona: 'dual_member__org_a', requestJson: { role: 'admin' }, status: 200, responseJson: { id: 'usr_101', role: 'admin' }, timestampMs: 5 },
      { exchangeId: 'r_vault', origin: PORTAL, method: 'GET', pathAndQuery: '/v1/audit/vault', persona: 'dual_member__org_a', status: 200, responseJson: { auditLogs: [{ id: 'log_1' }] }, timestampMs: 6 },
    ]
    const matched = matchHostExchangeIds(draft, recorded, 'privilege_escalation')
    assert.deepEqual(matched.exchangeIds, ['r_patch', 'r_vault'])
    assert.equal(matched.controlExchangeId, 'r_ctrl_same')

    const compiled = compileV9TraceScript({
      draft,
      matched,
      vulnClass: 'privilege_escalation',
      compileExchanges: recorded,
      allowedPersonas: ['member_b', 'dual_member', 'dual_member__org_a'],
      personaMetadata: [
        { handle: 'member_b', roleLabel: 'org_b member' },
        { handle: 'dual_member', roleLabel: 'dual org_a/org_b member' },
        { handle: 'dual_member__org_a', roleLabel: 'org_a member' },
      ],
    })
    assert.ok(compiled.script, `compileV9TraceScript failed: ${compiled.reason}`)
    assert.ok(!compiled.script.includes('cache:'), `compiled script must NEVER emit synthetic cache:* entityId:\n${compiled.script}`)
    assert.ok(compiled.script.includes('ch.control("/v1/audit/vault"') && compiled.script.includes('as: "dual_member__org_a"'),
      `control must run as exact same actor dual_member__org_a:\n${compiled.script}`)
    assert.ok(compiled.script.includes('ch.stateTransition({ fromHopId: "step_1", toHopId: "step_2", entityId: "usr_101", ablationExchange: ctrl })'),
      `must preserve same-actor role PATCH -> protected read state_transition_binding:\n${compiled.script}`)

    // 3) compileV9TraceScript prunes plain-slug valueDigest ("quanta") and mismatched-actor cache:* edges even if passed in exchangeIds
    const slugCompiled = compileV9TraceScript({
      draft: {
        ...draft,
        terminal: { ...draft.terminal, method: 'GET', path: '/assets/quanta' },
        hops: [
          { hopId: 'hop_1', exchangeId: 'r_me', seq: 1, origin: PORTAL, method: 'GET', path: '/v1/me', status: 200, personaId: 'dual_member', consumedCapabilities: [], mintedCapabilities: [], derivations: [] },
          { hopId: 'hop_2', exchangeId: 'r_quanta', seq: 2, origin: PORTAL, method: 'GET', path: '/assets/quanta', status: 200, personaId: 'dual_member__org_a', consumedCapabilities: [], mintedCapabilities: [], derivations: [] },
        ],
      },
      matched: { exchangeIds: ['r_me', 'r_quanta'], terminalExchangeId: 'r_quanta' },
      vulnClass: 'cross_tenant_data_access',
      compileExchanges: [
        ...recorded,
        { exchangeId: 'r_quanta', origin: PORTAL, method: 'GET', pathAndQuery: '/assets/quanta', persona: 'dual_member__org_a', status: 200, responseJson: { ok: true }, timestampMs: 7 },
      ],
      allowedPersonas: ['dual_member', 'dual_member__org_a'],
      personaMetadata: [
        { handle: 'dual_member', roleLabel: 'dual org_a/org_b member' },
        { handle: 'dual_member__org_a', roleLabel: 'org_a member' },
      ],
    })
    assert.ok(slugCompiled.script, `slugCompiled failed: ${slugCompiled.reason}`)
    assert.ok(!slugCompiled.script.includes('valueDigest: await _sha256(v_'), `must drop unverifiable plain-slug valueDigest edge:\n${slugCompiled.script}`)
    assert.ok(!slugCompiled.script.includes('cache:'), `must drop mismatched-actor cache:* edge:\n${slugCompiled.script}`)
  })
})
