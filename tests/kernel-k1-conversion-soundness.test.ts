// @kernel @fixes R3-05
/**
 * Stream K1 — composite confirmation-kernel soundness + conversion behavioral suite.
 *
 * Pure behavioral assertions (host-signed transcripts through `verifyCompositeReceipt`, exported
 * selection/dedup helpers) covering:
 *  1. A multi-tenant persona holding owner/admin standing in tenant T that drives an upstream
 *     attacker-arm hop can never make T's own resource confirm as a cross-tenant leak
 *     (`privileged_victim_tenant_actor`), while dual-tenant ABAC chains whose upstream actor holds
 *     only viewer/member (or no) standing in the leaked tenant still confirm.
 *  2. Deepest confirmed composite selection per script attempt.
 *  3. Credential-less public root hops under `attackerPersonas` (tenants derived from downstream
 *     authenticated attacker-arm hops; forbidden personas / credentialed-unattributed roots still reject).
 *  4. Terminal-control identity parity for DAG-minted credentials (mirrors edge ablation).
 *  5. Contract-accurate missing-control remediation hint (mutation vs read/export terminals).
 *  6. Shared-root-cause / host-alias composite dedup preferring the deeper composite.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { selectDeepestConfirmedComposite, type V8CompositeProofBundle } from '../src/server/verify/script/agent-script-proof.ts'
import {
  compositeOriginsHostAliasEquivalent,
  matchSharedRootCauseCompositeDedup,
  resolveCompositeSupersessionMatch,
  type UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'k1-conversion-soundness-signing-key-0123456789abcdef'

interface PersonaSpec { handle: string; role: 'admin' | 'owner' | 'member' | 'viewer'; tenant: string; label: string }
const DUAL: PersonaSpec = { handle: 'dual_member', role: 'admin', tenant: 'tenant-b', label: 'admin (tenant-a); viewer (tenant-b)' }
const DUAL_OWNER: PersonaSpec = { handle: 'dual_owner', role: 'owner', tenant: 'tenant-b', label: 'owner (tenant-a); member (tenant-b)' }
const MEMBER_A: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
const HELPER_A: PersonaSpec = { handle: 'helper_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
const MEMBER_B: PersonaSpec = { handle: 'member_b', role: 'member', tenant: 'tenant-b', label: 'member (tenant-b)' }

let clock = 1_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  persona: PersonaSpec | null,
  json: unknown,
  extra: Partial<HostTranscriptEntry> & { responseHeaders?: Record<string, string>; requestHeaders?: Record<string, string> } = {},
): HostTranscriptEntry {
  clock += 100
  const { responseHeaders, requestHeaders, ...rest } = extra
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: persona
      ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null }
      : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json, body: JSON.stringify(json),
    requestHeaders: requestHeaders ?? (persona ? { authorization: `Bearer tok-${persona.handle}` } : {}),
    responseHeaders: responseHeaders ?? { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step,
    actorPersona: persona?.handle ?? null, actorRoleLabel: persona?.label ?? null, ...rest,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type HopSpec = { hopId: string; ex: HostTranscriptEntry; extraExchangeIds?: string[]; produced?: string[]; consumed?: string[] }
function receiptOf(chainId: string, terminalVulnClass: string, hops: HopSpec[], causalEdges: CompositeProofReceipt['causalEdges'], ctrlIds: string[], extra: Partial<CompositeProofReceipt['terminalImpact']> = {}): CompositeProofReceipt {
  const term = hops[hops.length - 1]!
  return {
    chainId, terminalVulnClass, replayMode: 'fresh_clean_replay',
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const,
      target: { origin: ORIGIN, method: h.ex.step.method, pathAndQuery: h.ex.step.pathAndQuery! },
      exchangeIds: [...(h.extraExchangeIds ?? []), h.ex.exchangeId], oobEventIds: [], browserTraceIds: [],
      claimedDelta: `hop ${h.hopId}`, producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [],
    })),
    causalEdges,
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: term.ex.exchangeId,
      claimedImpact: 'Terminal hop reads or mutates a resource beyond the attacker identity scope.',
      summary: 'Terminal hop reads or mutates a resource beyond the attacker identity scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [], ...extra,
    },
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[], opts: CompositeVerifyOptions = {}): CompositeReceiptVerification =>
  verifyCompositeReceipt(r, { entries }, { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag, ...opts })

// ---------------------------------------------------------------------------------------------
// 1. Privileged upstream mutator in the leaked tenant
// ---------------------------------------------------------------------------------------------

/** Upstream share by `mutator`, then a tenant-b collaborator reads the shared document via the minted share token. */
function shareThenReadChain(mutator: PersonaSpec, leakedTenant: string, cls = 'dual_tenant_abac') {
  const tok = 'q7Zp3LwX9vRk2NcT8hYb'
  const ctl = entry('s-ctl', 'control', 'GET', 403, '/api/v1/docs/doc-77', MEMBER_B, { error: 'forbidden' })
  const share = entry('s-share', 'probe', 'POST', 201, '/api/v1/docs/doc-77/share', mutator, { id: 'doc-77', shared: true }, {
    responseHeaders: { 'content-type': 'application/json', location: `/api/v1/docs/doc-77?token=${tok}` },
  })
  const read = entry('s-read', 'probe', 'GET', 200, `/api/v1/docs/doc-77?token=${tok}`, MEMBER_B, { id: 'doc-77', tenantId: leakedTenant, title: 'Quarterly plan', content: 'confidential roadmap draft' })
  const receipt = receiptOf(`share-${mutator.handle}-${leakedTenant}-${cls}`, cls, [{ hopId: 'hop_1', ex: share }, { hopId: 'hop_2', ex: read }], [], [ctl.exchangeId])
  return { receipt, entries: [ctl, share, read] }
}

test('K1-1a: a tenant whose own admin/owner drove the upstream mutation never confirms as a cross-tenant leak of its own resource', () => {
  for (const mutator of [DUAL, DUAL_OWNER]) {
    for (const cls of ['dual_tenant_abac', 'cross_tenant_read']) {
      const { receipt, entries } = shareThenReadChain(mutator, 'tenant-a', cls)
      for (const opts of [{}, { attackerPersonas: [mutator.handle, MEMBER_B.handle] }] as CompositeVerifyOptions[]) {
        const res = verify(receipt, entries, opts)
        assert.equal(res.confirmed, false, `${mutator.handle}/${cls}: self-tenant share must not confirm (${res.reason})`)
        if (mutator === DUAL) {
          assert.equal(res.rejectedBy, 'privileged_victim_tenant_actor', `${cls}: ${res.reason}`)
          assert.equal(res.failedStage, 'attacker_provenance')
        }
      }
    }
  }
})

test('K1-1b: the same chain still confirms when the upstream mutator holds no owner/admin standing in the leaked tenant', () => {
  for (const cls of ['dual_tenant_abac', 'cross_tenant_read']) {
    const { receipt, entries } = shareThenReadChain(DUAL, 'tenant-c', cls)
    const res = verify(receipt, entries)
    assert.equal(res.confirmed, true, `${cls}: leak of a tenant where the mutator has no privileged standing must confirm (${res.reason})`)
  }
})

test('K1-1c: legitimate dual-tenant ABAC (admin in tenant-a primes, viewer-tenant tenant-b data bleeds) still confirms', () => {
  const label = 'admin (tenant-a), viewer (tenant-b)'
  const dual: PersonaSpec = { handle: 'dual_member', role: 'admin', tenant: 'tenant-a', label }
  const cap = 'cap:hop_1:dual_prime_tok'
  const ctl = entry('d-ctl', 'control', 'GET', 403, '/api/v1/reports/billing', dual, { error: 'forbidden' })
  const prime = entry('d-prime', 'probe', 'POST', 200, '/api/v1/orgs/tenant-a/cache/prime', dual, { tenantId: 'tenant-a', primed: true }, { emittedCapabilities: [cap] })
  const bled = entry('d-bled', 'probe', 'GET', 200, '/api/v1/reports/billing', dual, { tenantId: 'tenant-b', rows: [{ id: 'inv-9', amount: 88000 }] }, { consumedCapabilities: [cap] })
  const receipt = receiptOf('k1-legit-dual', 'dual_tenant_abac', [{ hopId: 'hop_1', ex: prime, produced: [cap] }, { hopId: 'hop_2', ex: bled, consumed: [cap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId], { oracleFamily: 'dual_tenant_abac' })
  const res = verify(receipt, [ctl, prime, bled], { dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'], attackerPersonas: ['member_a'], personaRoleLabels: { dual_member: label } })
  assert.equal(res.confirmed, true, `legitimate dual-tenant ABAC must keep confirming (${res.reason})`)
  assert.equal(res.terminalOracleFamily, 'dual_tenant_abac')
})

// ---------------------------------------------------------------------------------------------
// 2. Deepest confirmed composite selection
// ---------------------------------------------------------------------------------------------

function bundle(chainId: string, hopCount: number, confirmed: boolean): V8CompositeProofBundle {
  const hops = Array.from({ length: hopCount }, (_, i) => ({
    hopId: `hop_${i + 1}`, surface: 'http' as const, target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/v1/step/${i + 1}` },
    exchangeIds: [`${chainId}-ex${i + 1}`], oobEventIds: [], browserTraceIds: [], claimedDelta: 'step', producedCapabilities: [], consumedCapabilities: [],
  }))
  const receipt: CompositeProofReceipt = {
    chainId, terminalVulnClass: 'bola', replayMode: 'fresh_clean_replay', hops, causalEdges: [],
    terminalImpact: { terminalHopId: `hop_${hopCount}`, claimedImpact: 'impact', summary: 'impact', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
  }
  const verification = { confirmed, chainId, terminalVulnClass: 'bola', replayMode: 'fresh_clean_replay', modeBVerified: false, hopCount, verifiedEdges: [], reason: confirmed ? 'confirmed' : 'rejected' } as CompositeReceiptVerification
  return { receipt, verification, hopActors: {} }
}

test('K1-2: deepest confirmed composite wins over an earlier shorter prefix; later equal-depth composite wins ties; rejected ones never win', () => {
  assert.equal(selectDeepestConfirmedComposite(undefined), null)
  assert.equal(selectDeepestConfirmedComposite([]), null)
  assert.equal(selectDeepestConfirmedComposite([bundle('only-rejected', 4, false)]), null)
  assert.equal(selectDeepestConfirmedComposite([bundle('prefix', 2, true), bundle('full', 4, true)])?.receipt.chainId, 'full')
  assert.equal(selectDeepestConfirmedComposite([bundle('full', 4, true), bundle('later-prefix', 2, true)])?.receipt.chainId, 'full')
  assert.equal(selectDeepestConfirmedComposite([bundle('first-3', 3, true), bundle('second-3', 3, true)])?.receipt.chainId, 'second-3')
  assert.equal(selectDeepestConfirmedComposite([bundle('prefix', 2, true), bundle('deeper-rejected', 5, false)])?.receipt.chainId, 'prefix')
})

// ---------------------------------------------------------------------------------------------
// 3. Credential-less public root hop
// ---------------------------------------------------------------------------------------------

/** Public directory lookup leaks a share token; an authenticated attacker redeems it on the shared view. */
function publicRootChain(opts: { rootPersona?: PersonaSpec | null; rootHeaders?: Record<string, string>; termPersona?: PersonaSpec | null; leakedTenant?: string } = {}) {
  const tok = 'Vb8kQ2mN7xLp4RtZ9wYc'
  const termPersona = opts.termPersona === undefined ? MEMBER_A : opts.termPersona
  const ctl = entry('p-ctl', 'control', 'GET', 403, '/api/v1/shared/view', termPersona ?? MEMBER_A, { error: 'forbidden' })
  const root = entry('p-root', 'probe', 'GET', 200, '/api/v1/public/directory?q=quarterly', opts.rootPersona ?? null, { entries: [{ title: 'Quarterly plan', shareToken: tok }] }, opts.rootHeaders ? { requestHeaders: opts.rootHeaders } : {})
  const term = entry('p-term', 'probe', 'GET', 200, `/api/v1/shared/view?token=${tok}`, termPersona, { tenantId: opts.leakedTenant ?? 'tenant-b', document: 'confidential roadmap draft', ownerEmail: 'owner@tenant-b.example' })
  const receipt = receiptOf('k1-public-root', 'cross_tenant_read', [{ hopId: 'hop_1', ex: root }, { hopId: 'hop_2', ex: term }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex(tok), sourceExchangeId: root.exchangeId, targetExchangeId: term.exchangeId }], [ctl.exchangeId])
  return { receipt, entries: [ctl, root, term] }
}

test('K1-3a: a credential-less public root hop is permitted under attackerPersonas; attacker tenants come from the downstream authenticated hop', () => {
  const ok = publicRootChain()
  const res = verify(ok.receipt, ok.entries, { attackerPersonas: ['member_a'] })
  assert.equal(res.confirmed, true, `public root + authenticated attacker terminal must confirm (${res.reason})`)
  // attackerTenants derived from the authenticated member_a hop: tenant-a data is own-tenant, never cross-tenant impact.
  const own = publicRootChain({ leakedTenant: 'tenant-a' })
  assert.equal(verify(own.receipt, own.entries, { attackerPersonas: ['member_a'] }).confirmed, false, 'own-tenant data behind a public root must not confirm')
})

test('K1-3b: public-root relaxation keeps every provenance rejection (no authenticated hop, unattributed credential header, forbidden persona)', () => {
  const anonOnly = publicRootChain({ termPersona: null })
  const anonRes = verify(anonOnly.receipt, anonOnly.entries, { attackerPersonas: ['member_a'] })
  assert.equal(anonRes.confirmed, false)
  assert.equal(anonRes.failedStage, 'attacker_provenance', anonRes.reason)

  const credHeader = publicRootChain({ rootHeaders: { authorization: 'Bearer unattributed-token-value' } })
  const credRes = verify(credHeader.receipt, credHeader.entries, { attackerPersonas: ['member_a'] })
  assert.equal(credRes.confirmed, false)
  assert.equal(credRes.failedStage, 'attacker_provenance', credRes.reason)

  const admin: PersonaSpec = { handle: 'admin_a', role: 'admin', tenant: 'tenant-a', label: 'admin (tenant-a)' }
  const forbiddenRoot = publicRootChain({ rootPersona: admin })
  const forbRes = verify(forbiddenRoot.receipt, forbiddenRoot.entries, { attackerPersonas: ['member_a'], forbiddenShortcutPersonas: ['admin_a'] })
  assert.equal(forbRes.confirmed, false)
  assert.equal(forbRes.failedStage, 'attacker_provenance', forbRes.reason)

  const otherPersonaRoot = publicRootChain({ rootPersona: MEMBER_B })
  const otherRes = verify(otherPersonaRoot.receipt, otherPersonaRoot.entries, { attackerPersonas: ['member_a'] })
  assert.equal(otherRes.confirmed, false, 'a non-attacker persona root is not credential-less')
  assert.equal(otherRes.failedStage, 'attacker_provenance', otherRes.reason)
})

// ---------------------------------------------------------------------------------------------
// 4. Terminal-control identity parity for DAG-minted credentials
// ---------------------------------------------------------------------------------------------

/**
 * member_a issues an invite, helper_a redeems it into a foreign-tenant session credential, the terminal reads with it.
 * `mintInDag: false` keeps the same DAG (redeem -> terminal bound by a redeemed-ticket digest) but the terminal
 * credential is minted by an exchange OUTSIDE every hop.
 */
function mintedCredChain(opts: { mintInDag?: boolean; ctrlPersona?: PersonaSpec } = {}) {
  const inviteCap = 'cap:hop_1:invite_tok', sessCap = 'cap:hop_2:foreign_session', ticket = 'Hk3sW8qPz2LmV6yRb9Tn', inDag = opts.mintInDag !== false
  const ctl = entry('m-ctl', 'control', 'GET', 403, '/api/v1/vault/export', opts.ctrlPersona ?? MEMBER_A, { error: 'forbidden' })
  const invite = entry('m-invite', 'probe', 'POST', 200, '/api/v1/invites', MEMBER_A, { inviteId: 'inv-41', status: 'pending' }, { emittedCapabilities: [inviteCap] })
  const redeem = entry('m-redeem', 'probe', 'POST', 200, '/api/v1/invites/redeem', HELPER_A, { redeemed: true, ticket }, { consumedCapabilities: [inviteCap], ...(inDag ? { emittedCapabilities: [sessCap] } : {}) })
  const outside = entry('m-outside', 'probe', 'POST', 200, '/api/v1/sessions/clone', HELPER_A, { cloned: true }, { emittedCapabilities: [sessCap] })
  const term = entry('m-term', 'probe', 'GET', 200, `/api/v1/vault/export?token=${ticket}`, null, { tenantId: 'tenant-b', records: [{ id: 'v1', balanceCents: 99900 }] }, { actorPersona: sessCap, consumedCapabilities: [sessCap], requestHeaders: { authorization: 'Bearer [sealed]' } })
  const edges: CompositeProofReceipt['causalEdges'] = [
    { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: inviteCap },
    inDag
      ? { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: sessCap }
      : { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', valueDigest: sha256Hex(ticket), sourceExchangeId: redeem.exchangeId, targetExchangeId: term.exchangeId },
  ]
  const hops: HopSpec[] = [{ hopId: 'hop_1', ex: invite, produced: [inviteCap] }, { hopId: 'hop_2', ex: redeem, consumed: [inviteCap], produced: inDag ? [sessCap] : [] }, { hopId: 'hop_3', ex: term, consumed: [sessCap] }]
  const receipt = receiptOf(`k1-minted-${inDag ? 'dag' : 'outside'}`, 'cross_tenant_read', hops, edges, [ctl.exchangeId])
  return { receipt, entries: inDag ? [ctl, invite, redeem, term] : [ctl, outside, invite, redeem, term] }
}

test('K1-4: a base-persona denied control pairs with a terminal using a DAG-minted credential; unminted or non-attacker controls still reject', () => {
  const opts = { attackerPersonas: ['member_a', 'helper_a'] }
  const ok = mintedCredChain()
  const res = verify(ok.receipt, ok.entries, opts)
  assert.equal(res.confirmed, true, `DAG-minted credential terminal with base-persona control must confirm (${res.reason})`)

  const outside = mintedCredChain({ mintInDag: false })
  const outRes = verify(outside.receipt, outside.entries, opts)
  assert.equal(outRes.confirmed, false, 'credential minted outside the verified DAG must not relax terminal-control identity')
  assert.equal(outRes.failedStage, 'terminal_impact', outRes.reason)
  assert.ok(outRes.missingEvidence?.includes('clean_denied_control_401_403_404'), outRes.reason)

  const stranger: PersonaSpec = { handle: 'auditor_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
  const strangerCtl = mintedCredChain({ ctrlPersona: stranger })
  const strRes = verify(strangerCtl.receipt, strangerCtl.entries, { attackerPersonas: ['member_a', 'helper_a', 'auditor_a'] })
  assert.equal(strRes.confirmed, false, 'a control issued by an identity absent from the upstream attacker arm must not pair with a minted credential')
  assert.equal(strRes.failedStage, 'terminal_impact', strRes.reason)
  assert.ok(strRes.missingEvidence?.includes('clean_denied_control_401_403_404'), strRes.reason)
})

// ---------------------------------------------------------------------------------------------
// 5. Contract-accurate missing-control remediation hint
// ---------------------------------------------------------------------------------------------

function noControlChain(method: 'GET' | 'POST', path: string, cls: string) {
  const cap = 'cap:hop_1:handle_tok'
  const h1 = entry(`n-${method}-1`, 'probe', 'POST', 200, '/api/v1/exports/request', MEMBER_A, { requestId: 'r-1' }, { emittedCapabilities: [cap] })
  const h2 = entry(`n-${method}-2`, 'probe', method, 200, path, MEMBER_A, { tenantId: 'tenant-b', approved: method === 'POST', rows: [{ id: 'x-1', amount: 400 }] }, { consumedCapabilities: [cap] })
  const receipt = receiptOf(`k1-hint-${method}`, cls, [{ hopId: 'hop_1', ex: h1, produced: [cap] }, { hopId: 'hop_2', ex: h2, consumed: [cap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [])
  return verify(receipt, [h1, h2], { attackerPersonas: ['member_a'] })
}

test('K1-5: missing terminal control hint is tailored to the terminal contract (pre-mutation control vs handle fetch)', () => {
  const mut = noControlChain('POST', '/api/v1/orders/o-9/approve', 'bola')
  assert.equal(mut.confirmed, false)
  assert.ok(mut.missingEvidence?.includes('clean_denied_control_401_403_404'), JSON.stringify(mut.missingEvidence))
  assert.ok(mut.reason.includes('pre-mutation denied control'), mut.reason)
  assert.ok(!mut.reason.includes('job/export handle'), `mutation terminal must not get the handle-fetch hint: ${mut.reason}`)

  const read = noControlChain('GET', '/api/v1/exports/r-1/download', 'bola')
  assert.equal(read.confirmed, false)
  assert.ok(read.missingEvidence?.includes('clean_denied_control_401_403_404'), JSON.stringify(read.missingEvidence))
  assert.ok(read.reason.includes('job/export handle'), `read/export terminal keeps the handle-fetch hint: ${read.reason}`)
})

// ---------------------------------------------------------------------------------------------
// 6. Shared-root-cause / host-alias composite dedup
// ---------------------------------------------------------------------------------------------

type RawReceipt = Parameters<typeof matchSharedRootCauseCompositeDedup>[0]['incomingReceipt']
function rawChain(origin: string, hops: Array<[string, string, boolean]>, cls: string): RawReceipt {
  return {
    chainId: `raw-${origin}-${hops.length}`, terminalVulnClass: cls, replayMode: 'fresh_clean_replay',
    hops: hops.map(([method, path, mints], i) => ({ hopId: `hop_${i + 1}`, target: { origin, method, pathAndQuery: path }, exchangeIds: [`e${i}`], producedCapabilities: mints ? [`cap:hop_${i + 1}:export_tok`] : [] })),
    causalEdges: hops.slice(1).map((_, i) => ({ kind: 'value_binding', fromHopId: `hop_${i + 1}`, toHopId: `hop_${i + 2}`, capabilityHandle: `cap:hop_${i + 1}:export_tok` })),
    terminalImpact: { terminalHopId: `hop_${hops.length}` },
  } as unknown as RawReceipt
}
const exactMatch = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) => a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint

test('K1-6: duplicates sharing terminal path family + upstream mint lineage collapse across host aliases and class labels, deeper wins', () => {
  const deep = rawChain('http://app:4800', [['GET', '/api/v1/profile', false], ['POST', '/api/v1/exports/request', true], ['GET', '/api/v1/exports/1001/download', false]], 'cross_tenant_export')
  const shallow = rawChain('http://127.0.0.1:4800', [['POST', '/api/v1/exports/request', true], ['GET', '/api/v1/exports/2002/download', false]], 'bola')
  assert.equal(compositeOriginsHostAliasEquivalent('http://app:4800', 'http://127.0.0.1:4800'), true)
  assert.equal(compositeOriginsHostAliasEquivalent('http://127.0.0.1:4800', 'http://127.0.0.1:4801'), false, 'distinct ports never alias')
  assert.equal(compositeOriginsHostAliasEquivalent('https://a.example.com', 'https://b.example.com'), false, 'distinct public hosts never alias')

  const fwd = resolveCompositeSupersessionMatch({
    incomingReceipt: deep, incomingOrigin: 'http://app:4800', incomingUpstreamNonGeneric: [],
    earlierCompReceipt: shallow, earlierOrigin: 'http://127.0.0.1:4800', earlierEndpoints: [], endpointsMatchExact: exactMatch,
  })
  assert.equal(fwd.direction, 'incoming_supersedes_earlier')
  assert.equal(fwd.sameTerminal, true)
  const rev = matchSharedRootCauseCompositeDedup({ incomingReceipt: shallow, incomingOrigin: 'http://127.0.0.1:4800', earlierCompReceipt: deep, earlierOrigin: 'http://app:4800' })
  assert.equal(rev.direction, 'earlier_supersedes_incoming', 'a shallower incoming duplicate is superseded by the deeper earlier one')

  const otherPort = rawChain('http://127.0.0.1:4801', [['POST', '/api/v1/exports/request', true], ['GET', '/api/v1/exports/2002/download', false]], 'bola')
  assert.equal(matchSharedRootCauseCompositeDedup({ incomingReceipt: deep, incomingOrigin: 'http://app:4800', earlierCompReceipt: otherPort, earlierOrigin: 'http://127.0.0.1:4801' }).direction, 'none')
  const otherMint = rawChain('http://127.0.0.1:4800', [['POST', '/api/v1/reports/schedule', true], ['GET', '/api/v1/exports/2002/download', false]], 'bola')
  assert.equal(matchSharedRootCauseCompositeDedup({ incomingReceipt: deep, incomingOrigin: 'http://app:4800', earlierCompReceipt: otherMint, earlierOrigin: 'http://127.0.0.1:4800' }).direction, 'none', 'no shared mint lineage -> distinct root cause')
  const otherTerm = rawChain('http://127.0.0.1:4800', [['POST', '/api/v1/exports/request', true], ['DELETE', '/api/v1/exports/2002', false]], 'bola')
  assert.equal(matchSharedRootCauseCompositeDedup({ incomingReceipt: deep, incomingOrigin: 'http://app:4800', earlierCompReceipt: otherTerm, earlierOrigin: 'http://127.0.0.1:4800' }).direction, 'none', 'distinct terminal path family -> distinct finding')
})

// ---------------------------------------------------------------------------------------------
// 7. R3-05 Independent Review Soundness Closures (Gemini 4 Neon)
// ---------------------------------------------------------------------------------------------

test('K1-R3-05-1: pre-seeded entitled persona consuming an upstream cap cannot borrow a less-privileged upstream persona control', () => {
  const VIEWER_A: PersonaSpec = { handle: 'viewer_a', role: 'viewer', tenant: 'tenant-a', label: 'viewer (tenant-a)' }
  const cap = 'cap:hop_1:benign_nonce'
  const ctl = entry('b-ctl', 'control', 'GET', 403, '/api/v1/billing/summary', VIEWER_A, { error: 'forbidden' })
  const h1 = entry('b-h1', 'probe', 'GET', 200, '/api/v1/profile/context', VIEWER_A, { nonce: 'n9xK2pQ7mR4vL8sW' }, { emittedCapabilities: [cap] })
  const h2 = entry('b-h2', 'probe', 'GET', 200, '/api/v1/billing/summary', MEMBER_A, { invoices: [{ id: 'inv-101', amount: 50000, status: 'paid' }] }, { consumedCapabilities: [cap] })
  const receipt = receiptOf('k1-neon-control-borrow', 'bfla', [{ hopId: 'hop_1', ex: h1, produced: [cap] }, { hopId: 'hop_2', ex: h2, consumed: [cap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId])
  const res = verify(receipt, [ctl, h1, h2], { attackerPersonas: ['viewer_a', 'member_a'] })
  assert.equal(res.confirmed, false, `pre-seeded member_a must not borrow viewer_a 403 control (${res.reason})`)
  assert.equal(res.failedStage, 'terminal_impact')
  assert.ok(res.missingEvidence?.includes('clean_denied_control_401_403_404'), res.reason)

  // Also reject when terminal uses a login cap minted by an authenticated pre-seeded login of member_a
  const loginCap = 'cap:hop_2:member_login_sess'
  const loginEx = entry('b-login', 'probe', 'POST', 200, '/api/v1/login', MEMBER_A, { token: 'member-jwt' }, { consumedCapabilities: [cap], emittedCapabilities: [loginCap] })
  const h3 = entry('b-h3', 'probe', 'GET', 200, '/api/v1/billing/summary', null, { invoices: [{ id: 'inv-101', amount: 50000, status: 'paid' }] }, { actorPersona: loginCap, consumedCapabilities: [loginCap], requestHeaders: { authorization: 'Bearer [sealed]' } })
  const loginReceipt = receiptOf('k1-neon-login-cap-borrow', 'bfla', [
    { hopId: 'hop_1', ex: h1, produced: [cap] },
    { hopId: 'hop_2', ex: loginEx, consumed: [cap], produced: [loginCap] },
    { hopId: 'hop_3', ex: h3, consumed: [loginCap] },
  ], [
    { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap },
    { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: loginCap },
  ], [ctl.exchangeId])
  const loginRes = verify(loginReceipt, [ctl, h1, loginEx, h3], { attackerPersonas: ['viewer_a', 'member_a'] })
  assert.equal(loginRes.confirmed, false, `member_a login cap must not borrow viewer_a 403 control (${loginRes.reason})`)
  assert.equal(loginRes.failedStage, 'terminal_impact')
})

test('K1-R3-05-2: privileged_victim_tenant_actor catches CSV bodies, route-attributed plaintext bodies, and outside-hop dual_member capabilities', () => {
  // 2a. CSV terminal body
  const tok = 'm4Xk8QpZ2wRv7LnT9cYb'
  const ctlCsv = entry('csv-ctl', 'control', 'GET', 403, '/api/v1/exports/exp-77.csv', MEMBER_B, { error: 'forbidden' })
  const shareCsv = entry('csv-share', 'probe', 'POST', 201, '/api/v1/exports/exp-77/share', DUAL, { id: 'exp-77', shared: true }, {
    responseHeaders: { 'content-type': 'application/json', location: `/api/v1/exports/exp-77.csv?token=${tok}` },
  })
  const readCsvBase: HostTranscriptEntry = {
    exchangeId: 'csv-read', seq: ++clock, origin: ORIGIN, timestampMs: clock, cleanSession: true,
    actorPersona: MEMBER_B.handle, actorRoleLabel: MEMBER_B.label,
    step: {
      id: 'csv-read', arm: 'probe', method: 'GET', status: 200, route: '/api/v1/exports/exp-77.csv', pathAndQuery: `/api/v1/exports/exp-77.csv?token=${tok}`,
      actor: { handle: MEMBER_B.handle, role: MEMBER_B.role, tenant: MEMBER_B.tenant, auth: 'bearer', sameSite: null },
      body: 'id,tenant_id,title,amount\nexp-77,tenant-a,Quarterly plan,99900\n',
      requestHeaders: { authorization: 'Bearer tok-member_b' }, responseHeaders: { 'content-type': 'text/csv' },
    },
  }
  const readCsv: HostTranscriptEntry = { ...readCsvBase, hostSignature: signHostRecord(readCsvBase, KEY) }
  const csvReceipt = receiptOf('k1-neon-csv', 'cross_tenant_export', [{ hopId: 'hop_1', ex: shareCsv }, { hopId: 'hop_2', ex: readCsv }], [], [ctlCsv.exchangeId])
  const csvRes = verify(csvReceipt, [ctlCsv, shareCsv, readCsv], { attackerPersonas: ['dual_member', 'member_b'] })
  assert.equal(csvRes.confirmed, false, `CSV self-tenant export must reject (${csvRes.reason})`)
  assert.equal(csvRes.rejectedBy, 'privileged_victim_tenant_actor')
  assert.equal(csvRes.failedStage, 'attacker_provenance')

  // 2b. Route-attributed opaque plain-text terminal body (bound by URL token digest, no cap handle)
  const tokTxt = 'w9Lp3RzX7vQm2NkT5hYc'
  const ctlTxt = entry('txt-ctl', 'control', 'GET', 403, '/api/v1/tenants/tenant-a/exports/exp-78', MEMBER_B, { error: 'forbidden' })
  const shareTxt = entry('txt-share', 'probe', 'POST', 201, '/api/v1/exports/exp-78/share', DUAL, { id: 'exp-78', shared: true }, {
    responseHeaders: { 'content-type': 'application/json', location: `/api/v1/tenants/tenant-a/exports/exp-78?token=${tokTxt}` },
  })
  const readTxtBase: HostTranscriptEntry = {
    exchangeId: 'txt-read', seq: ++clock, origin: ORIGIN, timestampMs: clock, cleanSession: true,
    actorPersona: MEMBER_B.handle, actorRoleLabel: MEMBER_B.label,
    step: {
      id: 'txt-read', arm: 'probe', method: 'GET', status: 200, route: '/api/v1/tenants/tenant-a/exports/exp-78', pathAndQuery: `/api/v1/tenants/tenant-a/exports/exp-78?token=${tokTxt}`,
      actor: { handle: MEMBER_B.handle, role: MEMBER_B.role, tenant: MEMBER_B.tenant, auth: 'bearer', sameSite: null },
      body: 'CONFIDENTIAL ROADMAP QUARTERLY FINANCIALS',
      requestHeaders: { authorization: 'Bearer tok-member_b' }, responseHeaders: { 'content-type': 'text/plain' },
    },
  }
  const readTxt: HostTranscriptEntry = { ...readTxtBase, hostSignature: signHostRecord(readTxtBase, KEY) }
  const txtReceipt = receiptOf('k1-neon-txt', 'cross_tenant_read', [{ hopId: 'hop_1', ex: shareTxt }, { hopId: 'hop_2', ex: readTxt }], [], [ctlTxt.exchangeId])
  const txtRes = verify(txtReceipt, [ctlTxt, shareTxt, readTxt], { attackerPersonas: ['dual_member', 'member_b'] })
  assert.equal(txtRes.confirmed, false, `route-attributed plaintext self-tenant leak must reject (${txtRes.reason})`)
  assert.equal(txtRes.rejectedBy, 'privileged_victim_tenant_actor')
  assert.equal(txtRes.failedStage, 'attacker_provenance')

  // 2c. Outside-hop capability minted by dual_member and consumed by member_b on hop_1
  const extCap = 'cap:ext:dual_share', hopCap = 'cap:hop_1:redeemed_view'
  const extDual = entry('ext-dual', 'probe', 'POST', 201, '/api/v1/docs/doc-79/share', DUAL, { shared: true }, { emittedCapabilities: [extCap] })
  const ctlExt = entry('ext-ctl', 'control', 'GET', 403, '/api/v1/docs/doc-79', MEMBER_B, { error: 'forbidden' })
  const h1Ext = entry('ext-h1', 'probe', 'POST', 200, '/api/v1/shares/exchange', MEMBER_B, { exchanged: true }, { consumedCapabilities: [extCap], emittedCapabilities: [hopCap] })
  const h2Ext = entry('ext-h2', 'probe', 'GET', 200, '/api/v1/docs/doc-79', MEMBER_B, { id: 'doc-79', tenantId: 'tenant-a', content: 'confidential roadmap draft' }, { consumedCapabilities: [hopCap] })
  const extReceipt = receiptOf('k1-neon-ext-cap', 'dual_tenant_abac', [{ hopId: 'hop_1', ex: h1Ext, produced: [hopCap] }, { hopId: 'hop_2', ex: h2Ext, consumed: [hopCap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: hopCap }], [ctlExt.exchangeId])
  const extRes = verify(extReceipt, [extDual, ctlExt, h1Ext, h2Ext], { attackerPersonas: ['dual_member', 'member_b'] })
  assert.equal(extRes.confirmed, false, `outside-hop dual_member capability must still trigger privileged_victim_tenant_actor (${extRes.reason})`)
  assert.equal(extRes.rejectedBy, 'privileged_victim_tenant_actor')
  assert.equal(extRes.failedStage, 'attacker_provenance')
})

test('K1-R3-05-3: public-root guard rejects custom session headers & wire-credential auth, and deepest composite uses verified hopCount', () => {
  const customHdr = publicRootChain({ rootHeaders: { 'x-session-token': 'opaque-session-secret' } })
  const hdrRes = verify(customHdr.receipt, customHdr.entries, { attackerPersonas: ['member_a'] })
  assert.equal(hdrRes.confirmed, false, 'custom x-session-token header is not credential-less')
  assert.equal(hdrRes.failedStage, 'attacker_provenance')

  const genuine3 = bundle('genuine-3', 3, true)
  const padded2 = bundle('padded-4-raw-2-verified', 4, true)
  padded2.verification.hopCount = 2
  assert.equal(selectDeepestConfirmedComposite([genuine3, padded2])?.receipt.chainId, 'genuine-3', 'verified hopCount must beat raw padded receipt.hops.length')
})
