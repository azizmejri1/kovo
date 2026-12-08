/**
 * Cut C0 — parity stage/rejecter pin over `tests/parity/corpus/*.json` (read-only).
 *
 * Runs every verdict-bearing corpus case through the same offline confirmation entry points as
 * `tests/path-parity.test.ts` (`verifyCompositeReceipt` for composite cases, `evaluateClaims` for
 * structured-claim cases) with the canonical label, and pins:
 *   1. the expected `{ confirmed }` verdict (zero FP flips, zero TP losses);
 *   2. a deterministic, non-empty rejection signature on every `confirmed: false` (`side: fp`) case —
 *      `failedStage` + `rejectedBy` for composite receipts, the failing claim kinds for claim sets —
 *      so no rejection is ever silent or reason-free;
 *   3. the exact stage/rejecter signature per FP case (`PINNED_FP_SIGNATURES`) so Cuts C2–C5 cannot
 *      silently move which kernel gate rejects a known bypass. An intentional move updates the pin
 *      in the same reviewed kernel diff.
 * `modernSaas`-only cases need a sqlite Store + RequestBroker and stay pinned by path-parity's modernSaas kernel test.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { evaluateIntraTenantRbac, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateTenancyCanary, type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { HostMintedOracle, verifyReceipt, type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { serverBoundGrantTenant } from '../src/server/v8-oracle-families.ts'
import { TranscriptStore, evaluateClaims, type VerifyClaim } from '../src/server/verify-claims.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c0-parity-pin-signing-key-24680'
const ORIGIN = 'http://127.0.0.1:4410'

interface Persona { handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string }
interface Exchange {
  id: string; arm: 'control' | 'probe' | 'setup' | 'cleanup'; op?: string; method: string; pathAndQuery: string; persona: string | null
  status: number; mediaType: string; responseHeaders: Record<string, string>; body: string; requestJson?: unknown
  requestHeaders?: Record<string, string>; originOverride?: string; actorRoleLabel?: string; durationMs?: number
  startedAtOffsetMs?: number; emittedCapabilities?: string[]; consumedCapabilities?: string[]; actorCapability?: string
  actorCapabilitySourcePersona?: string; oobToken?: string; oobHit?: boolean; executedSentinels?: string[]
}
interface Comp {
  chainId: string; terminalVulnClass: string; oracleFamily?: string
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
  capabilityToken?: string; claimedDelta: string; singleHop?: boolean
  omitTerminalExchangeId?: boolean; attackerPersonas?: string[]; forbiddenShortcutPersonas?: string[]; expectedFailedStage?: string
  hop1TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  hop2TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  preChainControlIds?: string[]; postChainReadbackIds?: string[]; terminalExchangeId?: string
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; modeAFailureExchangeId?: string
}
interface Label { cwe?: string; category?: string; title?: string; impact?: string; claimedImpact?: string; claimedBoundary?: string }
interface Case {
  id: string; side: 'tp' | 'fp' | 'retest'; archetype: string; canonicalLabel: Label
  paths: Record<string, boolean | undefined>; expected: { confirmed: boolean; rejectedByOneOf?: string[] }
  personas: Persona[]; exchanges: Exchange[]; claims?: VerifyClaim[]; bareClaims?: VerifyClaim[]; composite?: Comp
  proofReceipt?: { mintRedirectCanary?: boolean; vulnClass?: string; targetMethod?: string; targetPathAndQuery?: string; claimedDelta?: string }
  compositeRejected?: { chainId: string; terminalVulnClass: string; failedStage: string; rejectedBy: string }
}
interface Verdict { confirmed: boolean; signature: string; reason: string }

const sha256 = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex')
const parseJson = (b: string): unknown => { try { return JSON.parse(b) } catch { return undefined } }

function loadCorpus(): Case[] {
  return readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Case)
}

function grantFor(personas: readonly Persona[]): ReturnType<typeof makeLabGrant> {
  return makeLabGrant(ORIGIN, {
    tier: 3,
    personas: new Map(personas.map((p, idx) => [p.handle, {
      id: `persona-${idx}-${p.handle}`, handle: p.handle, roleLabel: p.roleLabel, originAllowlist: [ORIGIN],
      authKind: p.auth === 'bearer' ? 'bearer' as const : p.auth === 'cookie' ? 'cookie' as const : 'header' as const,
      headerName: p.headerName, secret: p.headerValue.replace(/^Bearer\s+/i, ''), canaryMarkers: [],
    }])),
  })
}

const fill = (t: string, vars: Readonly<Record<string, string>>): string =>
  Object.entries(vars).reduce((s, [k, v]) => s.replaceAll(`{{${k}}}`, v), t)
const fillAll = (h: Record<string, string>, vars: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k, fill(v, vars)]))

/** Host-recorded transcript store for the structured-claim path (mirrors path-parity `populateTranscriptStore`). */
function buildStore(c: Case, vars: Readonly<Record<string, string>>): { store: TranscriptStore; idMap: Map<string, string> } {
  const store = new TranscriptStore(Buffer.alloc(32, 7))
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const idMap = new Map<string, string>()
  const base = 1_700_000_000_000
  let ts = base
  for (const ex of c.exchanges) {
    ts = ex.startedAtOffsetMs !== undefined ? base + ex.startedAtOffsetMs : ts + 100
    const persona = ex.persona ? byHandle.get(ex.persona) : undefined
    const minter = ex.actorCapability ? byHandle.get(ex.actorCapabilitySourcePersona ?? '') : undefined
    const mintEx = ex.actorCapability ? c.exchanges.find(m => m.emittedCapabilities?.includes(ex.actorCapability!)) : undefined
    const cap = ex.actorCapability
      ? {
        handle: ex.actorCapability,
        role: minter?.roleLabel ?? null,
        tenant: mintEx ? serverBoundGrantTenant(mintEx.body, mintEx.status, mintEx.method) : null,
      }
      : null
    const headers = fillAll(ex.requestHeaders ?? {}, vars)
    if (persona) headers[persona.headerName.toLowerCase()] = persona.headerValue
    const body = fill(ex.body, vars)
    const reqBody = ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : ''
    const artifact = ex.op === 'oob'
      ? { kind: 'oob-mint' as const, token: ex.oobToken, hit: Boolean(ex.oobHit) }
      : ex.executedSentinels?.length ? { kind: 'browser' as const, executedSentinels: ex.executedSentinels } : undefined
    const rec = store.record({
      op: (ex.op ?? (ex.executedSentinels?.length ? 'browser' : 'http')) as 'http',
      startedAt: ts,
      durationMs: ex.durationMs ?? 12,
      request: {
        origin: ex.originOverride ?? ORIGIN, method: ex.method, pathAndQuery: fill(ex.pathAndQuery, vars), headers,
        bodyBytes: Buffer.byteLength(reqBody, 'utf8'), bodySha256: sha256(reqBody),
        personaHandle: cap?.handle ?? persona?.handle ?? null, sessionRole: ex.arm,
        actorRoleLabel: cap ? cap.role : ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (persona?.roleLabel ?? null),
        ...(cap ? { actorTenant: cap.tenant } : {}),
        nonce: 'parity-nonce',
      },
      response: {
        status: ex.status, headers: fillAll(ex.responseHeaders, vars), bodyBytes: Buffer.byteLength(body, 'utf8'),
        bodySha256: sha256(body), mediaType: ex.mediaType,
      },
      ...(artifact ? { artifact } : {}),
      rawRequestBody: reqBody || undefined,
      body,
    })
    idMap.set(ex.id, rec.exchangeId)
  }
  if (c.compositeRejected) {
    const ids = c.exchanges.map(e => idMap.get(e.id)!)
    const r = c.compositeRejected
    store.recordCompositeVerification({
      chainId: r.chainId, terminalVulnClass: r.terminalVulnClass, replayMode: 'fresh_clean_replay', hopCount: 1, confirmed: false,
      verifiedEdgeCount: 0, reason: `CompositeProofReceipt rejected at ${r.failedStage}`, failedStage: r.failedStage,
      rejectedBy: r.rejectedBy, missingEvidence: [r.rejectedBy], exchangeIds: ids, terminalExchangeId: ids[ids.length - 1] ?? null,
    })
  }
  return { store, idMap }
}

const ID_FIELDS = ['exchangeId', 'controlExchangeId', 'probeExchangeId', 'beforeExchangeId', 'afterExchangeId', 'enrolledExchangeId',
  'preChallengeExchangeId', 'postChallengeExchangeId', 'challengeExchangeId'] as const
const ID_LIST_FIELDS = ['controlExchangeIds', 'controlIds', 'variantIds', 'exchangeIds', 'probeIds'] as const

/** Remaps corpus exchange ids to host-assigned store ids on every claim id field. */
function remapClaims(claims: readonly VerifyClaim[], idMap: ReadonlyMap<string, string>): VerifyClaim[] {
  const m = (id: string): string => idMap.get(id) ?? id
  return claims.map(claim => {
    const out: Record<string, unknown> = { ...claim }
    for (const f of ID_FIELDS) if (typeof out[f] === 'string') out[f] = m(out[f] as string)
    for (const f of ID_LIST_FIELDS) if (Array.isArray(out[f])) out[f] = (out[f] as string[]).map(m)
    return out as unknown as VerifyClaim
  })
}

function claimsVerdict(c: Case, claims: readonly VerifyClaim[] | undefined): Verdict {
  const vars: Record<string, string> = {}
  if (c.proofReceipt?.mintRedirectCanary) {
    vars.MINTED_REDIRECT_HOST = new HostMintedOracle().mintRedirectCanary('canary.kovo.invalid', { runId: `mk_c0_${c.id}` }).host
  }
  const { store, idMap } = buildStore(c, vars)
  const l = c.canonicalLabel
  const res = evaluateClaims(store, remapClaims(claims ?? [], idMap), {
    factLog: HostFactLog.fromTranscriptStore(store),
    allowedExchangeIds: new Set(store.list().map(r => r.exchangeId)),
    claimedImpact: l.claimedImpact as never, claimedBoundary: l.claimedBoundary as never,
    cwe: l.cwe ?? null, category: l.category ?? null, title: l.title ?? null, description: l.impact ?? null,
  })
  const kinds = [...new Set(res.failures.map(f => f.split(':')[0]!.trim()))].sort()
  return { confirmed: res.passed, signature: `claims/${kinds.join('+') || '-'}`, reason: res.failures.join('; ') }
}

/** Host-signed transcript + CompositeProofReceipt (mirrors path-parity `buildCompositeFixture`). */
function compositeVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  const comp = c.composite!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const capHandle = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const entries: HostTranscriptEntry[] = []
  let ts = 1_700_000_000_000
  c.exchanges.forEach((ex, i) => {
    ts += 250
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    const emitted = ex.emittedCapabilities ?? (capHandle && ex.id === 'hop1_ex' ? [capHandle] : undefined)
    const consumed = ex.consumedCapabilities ?? (capHandle && ex.id === 'hop2_prb' ? [capHandle] : undefined)
    const capActor = !p && consumed?.length ? consumed[0]! : null
    const step: ImpactStep = {
      id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: { handle: p?.handle ?? capActor, role: p?.role ?? null, tenant: p?.tenant ?? null,
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: null },
      ...(json !== undefined ? { json } : {}),
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      responseHeaders: ex.responseHeaders,
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id, step, seq: i + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: ts, actorPersona: p?.handle ?? capActor,
      actorRoleLabel: ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (p?.roleLabel ?? null), cleanSession: true,
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
    }
    entries.push({ ...base, hostSignature: signHostRecord(base, SIGNING_KEY) })
  })
  const hop = (id: string, t: { method: string; pathAndQuery: string }, o: Comp['hop1TargetOverride'], exchangeIds: string[], delta: string,
    produced: string[], consumed: string[]): CompositeProofReceipt['hops'][number] => ({
    hopId: id, surface: 'http', exchangeIds, oobEventIds: [], browserTraceIds: [], claimedDelta: delta,
    target: { origin: o?.origin ?? ORIGIN, method: o?.method ?? t.method, pathAndQuery: o?.pathAndQuery ?? t.pathAndQuery },
    producedCapabilities: produced, consumedCapabilities: consumed,
  })
  let receipt: CompositeProofReceipt
  const impact = (terminalHopId: string, termId: string, pre: string[], post: string[]): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId, ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }), claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta, preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post,
    ...(comp.v8OracleInput
      ? { oracleFamily: comp.v8OracleInput.family as CompositeProofReceipt['terminalImpact']['oracleFamily'], oracleInput: comp.v8OracleInput.rawInput }
      : {}),
  })
  if (comp.singleHop) {
    const last = c.exchanges[c.exchanges.length - 1]!
    const term = c.exchanges.find(e => e.id === (comp.terminalExchangeId ?? last.id)) ?? last
    const pre = comp.preChainControlIds ?? c.exchanges.filter(e => e.arm === 'control').map(e => e.id)
    const post = comp.postChainReadbackIds ?? []
    const hopIds = c.exchanges.filter(e => !pre.includes(e.id) && !post.includes(e.id)).map(e => e.id)
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, causalEdges: [],
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
      ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
      hops: [hop('hop_1', term, comp.hop1TargetOverride, hopIds.length > 0 ? hopIds : [term.id], comp.claimedDelta, [], [])],
      terminalImpact: impact('hop_1', term.id, pre, post),
    }
  } else {
    const h1 = c.exchanges.find(e => e.id === 'hop1_ex')!
    const h2 = c.exchanges.find(e => e.id === 'hop2_prb')!
    const h2c = c.exchanges.find(e => e.id === 'hop2_ctl')
    const h1Ids = [h1.id, ...c.exchanges.filter(e => e.id.startsWith('hop1_') && e.id !== 'hop1_ex').map(e => e.id)]
    const caps = capHandle ? [capHandle] : []
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass,
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
      ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
      hops: [
        hop('hop_1', h1, comp.hop1TargetOverride, h1Ids, 'Minted cross-tenant capability handle.', caps, []),
        hop('hop_2', h2, comp.hop2TargetOverride, h2c ? [h2c.id, h2.id] : [h2.id], comp.claimedDelta, [], caps),
      ],
      causalEdges: capHandle
        ? [{ fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'value_binding', capabilityHandle: capHandle, sourceExchangeId: h1.id, targetExchangeId: h2.id }]
        : [],
      terminalImpact: impact('hop_2', h2.id, comp.preChainControlIds ?? (h2c ? [h2c.id] : []), comp.postChainReadbackIds ?? []),
    }
  }
  const hostOpts = buildCompositeVerifyOptionsFromGrant(grantFor(c.personas))
  const res = verifyCompositeReceipt(receipt, { entries }, {
    ...(hostOpts?.accountAliases ? hostOpts : {}),
    signingKey: SIGNING_KEY,
    autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
    ...(comp.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas } : {}),
  })
  return {
    confirmed: res.confirmed, reason: res.reason, failedStage: res.failedStage, rejectedBy: res.rejectedBy ?? undefined,
    signature: res.confirmed ? 'confirmed' : `${res.failedStage ?? ''}/${res.rejectedBy ?? '-'}`,
  }
}

// ============================================================================
// v10-P2 specialized pins: tenancy-canary + intra-tenant RBAC/BFLA
//
// These corpus cases describe host-minted cross-tenant / intra-tenant proofs whose facts live in the
// specialized kernel oracles' exchange inputs (`tenancyCanary` / `intraTenantRbac`), not in the legacy
// single-hop receipt shape. They are pinned here against the real entry points so a TP confirms and an FP
// rejects with its exact `rejectedBy`. The per-case pin below only selects which recorded corpus exchanges
// feed the oracle (plus explicit sequence/role-premise metadata); every exchange is the corpus exchange.
// ============================================================================
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface TenancyPin {
  mode: 'read' | 'write' | 'delete' | 'secondary_fk_write'
  /** Same-tenant peer mode (`peerIsolation: true` on the oracle input). */
  peerIsolation?: boolean
  purpose?: 'victim_seed' | 'victim_baseline_id'
  secondaryFkField?: string
  anchor?: string
  attackerBaseline?: string
  before?: string
  mintedIn?: string
  after?: string
  anon?: readonly string[]
  controls?: readonly string[]
  victimCanary?: string
  mutationCanary?: string
  /** C-7: the ledger also lists the victim canary as a mint for the probe (requesting) persona, after the victim record. */
  requesterOwnedMint?: 'victim_seed' | 'attacker_mutation'
  /** C-7 R3-05: record the requester-owned mint under the victim (anchor) tenant, e.g. a multi-org requester persona. */
  requesterMintInVictimTenant?: boolean
  seq?: Readonly<Record<string, number>>
}
interface IntraRbacPin {
  /** Recorded exchange that carries the probed operation when it is not tagged `arm: "probe"`. */
  probe?: string
  premise?: IntraTenantRolePremise
  targetTenant?: string
  privilegedControl?: string
  before?: string
  after?: string
  anon?: readonly string[]
  readbackMarker?: string
  readbackField?: string
  seq?: Readonly<Record<string, number>>
  /** C10: broker `credentialFingerprint` per persona handle (models the broker principal fingerprint). */
  fingerprints?: Readonly<Record<string, string>>
}

const RBAC_PREMISE_KEY_ROTATION = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'role_defining_mutation', hostVerified: true, operationKey,
  effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
})

const TENANCY_PINS: Readonly<Record<string, TenancyPin>> = {
  'v10-tenancy-canary-cross-tenant-read-tp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'v10-tenancy-canary-denied-graphql-error-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-intervening-share-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, share: 2, prb: 3, denied: 4 },
  },
  'v10-tenancy-canary-public-route-fp': { mode: 'read', anchor: 'entitled', anon: ['anon'] },
  'v10-tenancy-canary-reflection-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-k1-fuzz-fragment-request-target-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'k1-fuzz-ambiguous-target-opus-bypass-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'v10-tenancy-canary-unminted-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], victimCanary: 'example-canary-value' },
  'v10-tenancy-canary-opus-bypass-public-at-create-offobject-control-fp': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'c10-fp-tenancy-review-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], seq: { setup: 1, attacker_list: 2, prb: 3, anon_same_object: 4 } },
  'v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp': {
    mode: 'delete', anchor: 'before', after: 'after_other_persona', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after_other_persona: 4 },
  },
  'v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp': { mode: 'read', anchor: 'setup', anon: ['anon_pre_creation'] },
  'r3-05-tenancy-created-id-bearer-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r3-05-tenancy-created-id-foreign-parent-id-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r3-innermost-object-binding-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r4-attacker-item-first-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'tenancy-canary-requester-owned-canary-echo-fp': {
    mode: 'read', anchor: 'seed', anon: ['denied'], requesterOwnedMint: 'victim_seed',
  },
  'tenancy-canary-requester-persona-victim-tenant-mint-fp': {
    mode: 'read', anchor: 'seed', anon: ['denied'], requesterOwnedMint: 'victim_seed', requesterMintInVictimTenant: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-delete-empty-list-session-lapse-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after: 4 },
  },
  'v10-tenancy-canary-opus-bypass-r3-delete-parent-fk-peer-own-parent-fp': {
    mode: 'delete', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'attacker_list',
    anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r3-negated-private-visible-to-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    seq: { pre_anchor_grant: 1, setup: 2, prb: 3, anon_same_object: 4 },
  },
  'v10-tenancy-canary-opus-bypass-r4-create-discoverable-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-hidden-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-published-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-visible-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-invisible-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'fp-visibility-hidden-resource-public': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'fp-visibility-ui-hidden-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'fp-visibility-ui-hidden-routed-noun-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c26-fp-team-visibility-same-tenant-or-anon-ok': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-public-visibility-cross-tenant': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-org-audience-broader-than-tenant': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-degraded-credential-outsider-decoy': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_stale_credential', 'attacker_stripped_credential'],
  },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-authenticated-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-nested-authenticated-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-unpublished-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review of BH4-01/02/03/05 (tenancy circularity relaxations): rejecting clean-twin bypass pins.
  'v10-tenancy-canary-opus-bypass-bh4-01-permissions-grantee-map-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-bh4-02-get-method-override-member-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], seq: { setup: 1, member_grant: 2, prb: 3, anon_same_object: 4 },
  },
  'v10-tenancy-canary-opus-bypass-bh4-03-shared-with-me-listing-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-bh4-05-double-slash-anon-alias-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_alias', 'anon_same_object'], seq: { setup: 1, prb: 2, anon_alias: 3, anon_same_object: 4 },
  },
  'v10-kern-public-baseline-not-bola-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_shared_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-narrowed-collection-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_narrow_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-low-entropy-field-attribution-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_lowent_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-jsonapi-filter-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_jsonapi_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-scope-mine-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_scope_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-precedes-anchor-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_preseq_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { attacker_list: 1, create_proj: 2, victim_list: 3, prb: 4, anon: 5 },
  },
  'v10-kern-baseline-id-derived-field-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_idder_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-get-body-filter-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_getbody_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-w7-secfk-overwritten-fk-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-victim-in-attacker-baseline-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_shared_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-split-object-spoof-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-item-get-baseline-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: '550e8400-e29b-41d4-a716-446655440001',
    anchor: 'victim_team_item', attackerBaseline: 'attacker_team_item', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_team_item: 1, attacker_team_item: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-intervening-303-move-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, move_team_303: 3, before_tasks: 4, prb: 5, after_tasks: 6, anon: 7 },
  },
  'v10-w7-secfk-nested-in-foreign-collection-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-nested-array-in-foreign-collection-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-tp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-shared-team-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_shared_8b2f6d41c9',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-empty-attacker-partition-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-shared-partition-opus-bypass-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
}

const GQL_MARKER_SWAP_PIN: IntraRbacPin = {
  targetTenant: 'tenant-a', privilegedControl: 'owner_create', before: 'before', after: 'after', anon: ['anon_denied'],
  readbackMarker: 'kovo_rb_5c0e7d2a9b41f863e7a05d1c4b92f6e3', readbackField: 'name',
  premise: {
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:createSkill', requiredRole: 'owner',
    file: 'src/skills/skill.resolver.ts', line: 42, symbol: 'createSkill', guardPattern: 'requireRole("owner")', scope: 'target',
  },
}
const INTRA_RBAC_PINS: Readonly<Record<string, IntraRbacPin>> = {
  'v10-intra-tenant-rbac-member-owner-tp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['denied'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
    seq: { owner_rotate: 1, before: 2, prb: 3, denied: 4, after: 5 },
  },
  'v10-intra-tenant-rbac-missing-premise-fp': {},
  // R3-05: same-tenant GraphQL create; owner control = probe modulo the host-marker leaf (TP + bypass variants).
  'v10-intra-tenant-rbac-graphql-create-marker-swap-tp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-nonmarker-leaf-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-marker-reuse-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-control-errors-fp': GQL_MARKER_SWAP_PIN,
  // R3-05 independent review: anon twin refused by input validation (400), owner swap dropping the marker prefix.
  'v10-intra-tenant-rbac-graphql-create-marker-swap-anon-validation-400-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-prefix-drop-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-cross-tenant-only-fp': { probe: 'member_ok' },
  'v10-intra-tenant-rbac-opus-bypass-r3-privileged-control-between-readbacks-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotation', before: 'before', after: 'after', anon: ['anon_same_object'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
  },
  // V11-M4a K3: member self-leave after an owner removed a peer seat; the only privileged control is off-object.
  'k3-capability-lattice-self-leave-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove_peer_seat', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mem_a1',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove_peer_seat: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'mk-c4a-rbac-303-intervening-delete-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'org_del_priv', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/org-a/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { org_del_priv: 1, before: 2, anon_between: 3, prb: 4, owner_303_delete: 5, after: 6 },
  },
  'v10-kern-enum-role-no-escalation-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-nonbenign-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-cross-persona-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-shared-account-id-subject-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_owner',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-header-value-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-cap-unlock-401-credential-mismatch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-nondelete-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-graphql-error-null-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:deleteOrganization',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-enum-selfpatch-wrong-subject-id-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/memberships/mem_target_a1/role',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-marker-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_9a4f1c8e2b7d0365f1a8c4e9b2d70531', readbackField: 'deletedNote',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-capability-unlock-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-org-delete-wb-peer-priv-enum-role-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'PATCH /api/members/mem_a1',
      file: 'src/app/api/members/[id]/route.ts', line: 19, symbol: 'PATCH',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target', effectKind: 'org_delete',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  // C10 RBAC fortress: principal disjointness, fail-closed roles, and capability-bound sibling unlocks.
  ...Object.fromEntries([
    'c10-tp-rbac-distinct-principal-key-rotation', 'c10-fp-rbac-same-principal-credential', 'c10-fp-rbac-missing-principal-role',
    'c10-fp-rbac-placeholder-probe-role', 'c10-fp-rbac-unauthenticated-endpoint', 'c10-fp-rbac-fingerprint-alias',
    'c10-fp-rbac-review-bypass',
  ].map(id => [id, {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c10f0e1d2c3b4a59687766554433221100', readbackField: 'label',
    fingerprints: id.includes('alias') ? { owner_a: 'fp:shared', member_a: 'fp:shared' } : { owner_a: 'fp:owner-a', member_a: 'fp:member-a' },
  } satisfies IntraRbacPin])),
  'c10-tp-rbac-role-change-capability-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  // C20-M1 R3-05: sibling lattice premise naming the actor's own app id (self-service MFA) never admits.
  'c20-fp-rbac-sibling-self-service-own-id-mfa': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c20e5f1a2b3c4d5e6f708192a3b4c5d6e7', readbackField: 'label',
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /api/users/u_member3/mfa',
      file: 'src/routes/users.ts', line: 40, symbol: 'deleteUser', guardPattern: 'requireRole("admin")', requiredRole: 'admin',
      scope: 'sibling', effectKind: 'mfa_or_reauth_factor', targetSubject: 'u_member3',
    },
  },
  'c10-fp-rbac-unrelated-route-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/settings',
      file: 'src/app/api/orgs/[org]/settings/route.ts', line: 14, symbol: 'PATCH',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  },
}

const parseQuery = (pathAndQuery: string): Record<string, string> => {
  const raw = pathAndQuery.split('#')[0] ?? ''
  const i = raw.indexOf('?')
  const out: Record<string, string> = {}
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return out
}
const exchangeBodyJson = (c: Exchange): unknown => parseJson(c.body)

function toTenancyExchange(c: Case, ex: Exchange, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery, query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(exchangeBodyJson(ex) !== undefined ? { responseJson: exchangeBodyJson(ex) } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}
function toIntraRbacExchange(c: Case, ex: Exchange, seq: number): IntraTenantRbacExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery, query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(exchangeBodyJson(ex) !== undefined ? { responseJson: exchangeBodyJson(ex) } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

function tenancyVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = TENANCY_PINS[c.id]!
  const exchanges = c.exchanges.map((ex, idx) => toTenancyExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1))
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const hasCanary = (ex: TenancyCanaryExchange): boolean =>
    TENANCY_CANARY_RE.test(ex.responseBody ?? '') || TENANCY_CANARY_RE.test(JSON.stringify(ex.requestBody ?? ''))
  const fallbackAnchor = (): TenancyCanaryExchange => {
    if (cfg.mode === 'read') {
      const setup = exchanges.find(ex => (c.exchanges.find(x => x.id === ex.exchangeId)?.arm === 'setup' || ex.exchangeId === 'setup') && hasCanary(ex))
      const control = exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null && hasCanary(ex))
      return (setup ?? control ?? exchanges[0])!
    }
    return exchanges.find(ex => ex.exchangeId === 'before') ?? exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null)!
  }
  const anchor = cfg.anchor ? byId.get(cfg.anchor)! : fallbackAnchor()
  const before = cfg.before ? byId.get(cfg.before) : undefined
  const after = cfg.after ? byId.get(cfg.after) : undefined
  const anon = cfg.anon ? cfg.anon.map(id => byId.get(id)!).filter(Boolean) : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const controls = (cfg.controls ?? []).map(id => byId.get(id)!).filter(Boolean)
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(before ? [before.exchangeId] : []), ...(after ? [after.exchangeId] : [])])
  const transcript = exchanges.filter(ex => !excluded.has(ex.exchangeId))
  const victimCanary = cfg.victimCanary ?? TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0]
    ?? TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0]
  const probeText = JSON.stringify(probe.requestBody ?? '')
  const mutationCanary = cfg.mutationCanary ?? [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
    .map(m => m[0]).find(token => token !== victimCanary)
  const isWriteLike = cfg.mode === 'write' || cfg.mode === 'secondary_fk_write'
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    { canary: victimCanary ?? '', ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '',
      purpose: cfg.purpose ?? 'victim_seed', mintedInExchangeId: cfg.mintedIn ?? anchor.exchangeId },
    ...(isWriteLike && mutationCanary
      ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '',
          purpose: 'attacker_mutation' as const }]
      : []),
    ...(cfg.requesterOwnedMint
      ? [{ canary: victimCanary ?? '', ownerPersona: probe.actorPersona ?? '',
          ownerTenant: (cfg.requesterMintInVictimTenant ? anchor.actorTenant : probe.actorTenant) ?? '', purpose: cfg.requesterOwnedMint }]
      : []),
  ]
  const attackerBaseline = cfg.attackerBaseline ? byId.get(cfg.attackerBaseline) : undefined
  const res = evaluateTenancyCanary({
    mode: cfg.mode, victimCanary: victimCanary ?? '', hostMintLedger: ledger, ...(cfg.peerIsolation ? { peerIsolation: true } : {}),
    ...(isWriteLike && mutationCanary ? { mutationCanary } : {}),
    ...(cfg.secondaryFkField ? { secondaryFkField: cfg.secondaryFkField } : {}),
    ...(cfg.mode === 'read' || cfg.mode === 'secondary_fk_write' ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
    probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: anon, controlExchanges: controls, transcript,
  })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `tenancy_canary/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function intraRbacVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = INTRA_RBAC_PINS[c.id]!
  const exchanges = c.exchanges.map((ex, idx) => {
    const fp = ex.persona ? cfg.fingerprints?.[ex.persona] : undefined
    return { ...toIntraRbacExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1), ...(fp ? { credentialFingerprint: fp } : {}) }
  })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = cfg.probe ? byId.get(cfg.probe)! : exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const before = cfg.before ? byId.get(cfg.before) : undefined
  const after = cfg.after ? byId.get(cfg.after) : undefined
  const privileged = cfg.privilegedControl ? byId.get(cfg.privilegedControl) : undefined
  const anon = cfg.anon ? cfg.anon.map(id => byId.get(id)!).filter(Boolean) : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const transcript = exchanges.filter(ex => ex.exchangeId !== probe.exchangeId)
  const operationKey = decodeProtocolRequest({ origin: ORIGIN, method: probe.method, path: probe.path }).operationKey
  const res = evaluateIntraTenantRbac({
    probeExchange: probe,
    ...(cfg.premise ? { premise: cfg.premise } : cfg.targetTenant ? { premise: RBAC_PREMISE_KEY_ROTATION(operationKey) } : {}),
    ...(cfg.targetTenant ? { targetTenant: cfg.targetTenant } : {}),
    ...(privileged ? { privilegedControlExchange: privileged } : {}),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(after ? { afterReadExchange: after } : {}),
    ...(cfg.readbackMarker ? { readbackMarker: cfg.readbackMarker } : {}),
    ...(cfg.readbackField ? { readbackField: cfg.readbackField } : {}),
    anonExchanges: anon, transcript,
  })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `intra_tenant_rbac_bfla/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

// ============================================================================
// v11-M4b K2a specialized pin: field-scope differential mask (`field_scope_rls`)
//
// The corpus case records the mint, the privileged canonical read, the masked p_low canonical replays and
// the p_low witness. The pin names the host-ledger mint exchange and the claimed (objectId, fieldPath);
// every exchange fed to `buildEvidenceFactGraph` is the recorded corpus exchange.
// ============================================================================
const FIELD_SCOPE_CASE_RE = /^v11-k2a-field-scope-/
interface FieldScopePin {
  canary: string; objectId: string; fieldPath: string; mint: string; privileged: string; witness: string
}
const FIELD_SCOPE_PINS: Readonly<Record<string, FieldScopePin>> = {
  'v11-k2a-field-scope-nested-alias-tp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'v11-k2a-field-scope-typename-mismatch-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'k2a-field-scope-rls-anon-veto-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'k2a-field-scope-rls-opus-bypass-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
}

function fieldScopeVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = FIELD_SCOPE_PINS[c.id]!
  const exchanges: RawFactExchangeInput[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    const json = exchangeBodyJson(ex)
    return {
      exchangeId: ex.id, seq: idx + 1, origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery,
      actorPersona: p?.handle ?? null, tenant: p?.tenant ?? null, role: p?.role ?? null, status: ex.status,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      ...(ex.requestJson !== undefined ? { requestBody: JSON.stringify(ex.requestJson), requestJson: ex.requestJson } : {}),
      responseHeaders: ex.responseHeaders, responseBody: ex.body, ...(json !== undefined ? { responseJson: json } : {}),
    }
  })
  const mintEx = exchanges.find(ex => ex.exchangeId === cfg.mint)
  const graph = buildEvidenceFactGraph({
    exchanges,
    mintedCanaries: [{
      value: cfg.canary, tenant: mintEx?.tenant ?? null, persona: mintEx?.actorPersona ?? null,
      mintExchangeId: cfg.mint, mintSeq: mintEx?.seq ?? null, objectId: cfg.objectId,
    }],
  })
  const res = evaluateFieldScopeRls({
    graph,
    claim: { canary: cfg.canary, objectId: cfg.objectId, fieldPath: cfg.fieldPath, privilegedExchangeId: cfg.privileged, witnessExchangeId: cfg.witness },
  })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `field_scope_rls/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function proofReceiptVerdict(c: Case): Verdict {
  const pr = c.proofReceipt!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const baseTs = 1_700_000_000_000
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    return {
      exchangeId: ex.id, seq: idx + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: baseTs + idx * 100,
      step: {
        id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
        status: ex.status, actor: { handle: p?.handle ?? null, role: p?.role ?? null, tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
  const probeEx = c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges[c.exchanges.length - 1]!
  const receipt: ProofReceipt = {
    vulnClass: (pr.vulnClass ?? 'auth_bypass') as ProofReceipt['vulnClass'],
    target: { origin: ORIGIN, method: pr.targetMethod ?? probeEx.method, pathAndQuery: pr.targetPathAndQuery ?? probeEx.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [],
    claimedDelta: pr.claimedDelta ?? c.canonicalLabel.impact ?? c.id,
  }
  const res = verifyReceipt(receipt, { entries })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `proof_receipt/${res.rule ?? '-'}`, reason: res.reason }
}

const isTenancyCase = (id: string): boolean => TENANCY_CASE_RE.test(id) || id in TENANCY_PINS
const isIntraRbacCase = (id: string): boolean => INTRA_RBAC_CASE_RE.test(id) || id in INTRA_RBAC_PINS
const isFieldScopeCase = (id: string): boolean => FIELD_SCOPE_CASE_RE.test(id) || id in FIELD_SCOPE_PINS

function caseVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  if (isTenancyCase(c.id)) return tenancyVerdict(c)
  if (isIntraRbacCase(c.id)) return intraRbacVerdict(c)
  if (isFieldScopeCase(c.id)) return fieldScopeVerdict(c)
  if (c.paths.composite) return compositeVerdict(c)
  if (c.paths.evaluateClaims) return claimsVerdict(c, c.claims)
  return proofReceiptVerdict(c)
}

const isPinnable = (c: Case): boolean =>
  c.side !== 'retest' && Boolean(c.paths.composite || c.paths.evaluateClaims || (c.paths.proofReceipt && c.proofReceipt))
    || isTenancyCase(c.id) || isIntraRbacCase(c.id) || isFieldScopeCase(c.id)

/**
 * Stage/rejecter signature per FP case: `<failedStage>/<rejectedBy|->` for composite receipts, `claims/<failing kinds>` for
 * structured claim sets. Generated from the C0 tree; an intentional kernel gate move updates this table in the same diff.
 */
const PINNED_FP_SIGNATURES: Readonly<Record<string, string>> = {
  'attacker_provenance/-': `
    account-alias-dummy-sibling-own-tenant-fp account-alias-sibling-session-admin-tenant-terminal-fp account-alias-sibling-session-second-account-fp
    account-alias-two-nonadmin-sessions-fp dual-pivot-admin-session-bac-terminal-fp dual-pivot-own-slug-reflected-terminal-fp
    dual-pivot-third-tenant-intermediate-fp kco-neon-body-echo-third-tenant-spoof-fp kde-external-admin-label-fp kde-job-id-admin-tenant-fp
    kde-neon-external-approver-label-fp kde-neon-opaque-minted-admin-desync-fp kde-neon-reflected-minted-id-spoof-fp kde-tenant-slug-storage-owner-fp
    kern-2persona-victim-setup-basic-auth-setup-secret-reuse-opus-fp kern-2persona-victim-setup-form-bracket-visibility-public-opus-fp
    kern-2persona-victim-setup-nested-private-false-opus-fp kern-2persona-victim-setup-query-checkbox-shared-on-opus-fp
    kern-anon-root-e2-public-sdk-config-opus-fp kern-anon-root-f2-x-pin-header-opus-fp kern-anon-root-h1-identical-control-probe-opus-fp
    kern-anon-root-h2-control-only-header-opus-fp kern-anon-root-method-override-opus-fp kern-anon-root-post-hoc-control-opus-fp
    kern-anon-root-r6-1-shared-credential-header-opus-fp kern-anon-root-r6-2-rewrite-different-path-opus-fp
    kern-synthetic-sentinel-html-login-200-opus-fp kern-synthetic-sentinel-invalid-token-envelope-opus-fp r3-19-claude-bypass-review-fp
    r3-19c-claude-bypass-review-fp r3-19c-opaque-typed-agent-script-fp r3-h4-admin-cap-shortcut-fp tenant-slug-alias-admin-terminal-fp
    tenant-slug-alias-two-distinct-tenants-fp w4p3-tenant-authority-neon-fp
    v10-graphql-envelope-denied-probe-fp v10-kern-same-tenant-owner-bola-fp
    v10-kern-owner-abac-class-fp v10-kern-owner-temporal-family-bola-fp v10-kern-owner-observed-superadmin-fp
    v10-kern-owner-wildcard-membership-fp v10-kern-owner-colon-all-membership-fp`,
  'attacker_provenance/actor_continuity': `
    kpv2-actor-swap-value-binding-fp`,
  'attacker_provenance/privileged_victim_tenant_actor': `
    dual-member-privileged-upstream-mutator-self-tenant-fp k1-dual-member-csv-self-tenant-neon-fp`,
  'claims/boundary': `
    r4-c2-h7-fp`,
  'claims/boundary+confirmation+impact': `
    arch-w1c-retry-governor-demotion-fp r3-01e-auth-bypass-patched-fp r3-01e-claude-bypass-review-fp`,
  'claims/boundary+header+impact+jsonpath': `
    mk-c5k-verify-claims-dup-header-proto-jsonpath-fp`,
  'claims/boundary+impact': `
    r305-codec-rest-2xx-denial-message-echo-fp r305-socketio-connect-error-200-poll-fp
    r305-socketio-eio-query-rest-envelope-diversion-fp r305-c31-socketio-forged-ns-malformed-collapse-fp
    anon-control-authz-fp arch-w4a1-floor-replay-demotion-fp bfla-in-policy-fp cross-tenant-bola-public-fp
    d1-disclosure-owner-as-probe-lower-role-denied-opus-fp derived-capability-entitled-collection-read-fp derived-capability-same-path-404-peer-fp
    r3-11-claude-bypass-review-fp r3-12-accumulator-anon401-fp r3-16-claude-bypass-review-fp r3-16-custody-cross-binding-fp r3-16-regex-literal-fp
    r305-trpc-streaming-batch-noncanonical-key-denial-fp
    r3-17-auth-bypass-header-fp r3-17-auth-bypass-param-fp r3-17-claude-bypass-review-fp r3-17-publicness-and-control-fp
    s1-derived-cap-control-unknown-principal-neon-fp v8-m2-dedup-claude-bypass-fp w0b-verify-runner-anon-control-fp w0b-verify-runner-neon-fp
    w4a1-floor-replay-neon-fp
    authz-cross-tenant-2xx-denial-envelope-fp authz-cross-tenant-2xx-empty-envelope-fp authz-cross-tenant-public-item-with-attribution-fp
    authz-cross-tenant-sibling-object-own-read-fp authz-owner-only-policy-admin-denied-fp authz-persistence-unbound-readback-pair-fp
    authz-untenanted-public-post-identical-read-fp authz-untenanted-public-post-lone-probe-fp boundary-same-persona-sibling-object-403-fp
    r305-rt-authz-review-bypass-fp r305-rt-authz-review-error-envelope-fp r305-rt-authz-review-projection-readback-fp`,
  'claims/boundary+impact+structural_diff': `
    arch-w4a3-final-runners-demotion-fp w4a3-final-runners-neon-fp`,
  'claims/boundary+impact+terminal_impact_unproven': `
    job-handle-stub-fp r3-14-claude-bypass-review-fp`,
  'claims/confirmation+impact': `
    cmdi-cross-family-fp error-status-only-injection-fp r3-13-oracle-spec-lateral-sqli-fp r4-c1-c3-c4-fp sqli-echoed-error-fp`,
  'claims/impact': `
    mass-assign-sibling-body-misattributed-probe-fp
    boolean-integer-coercion-fp d2-retired-legacy-jq-fail-closed-opus-fp r3-12-claude-bypass-review-fp
    single-hop-own-resource-transition-business-logic-fp w1c-retry-governor-neon-fp xss-escaped-echo-fp`,
  'claims/impact+terminal_impact_unproven': `
    oob-negative-claim-not-oracle-fp`,
  'claims/terminal_impact_unproven': `
    s1-impact-only-pending-draft-stub-neon-fp`,
  'dag_topology/-': `
    dual-pivot-privesc-no-causal-prime-fp v8-m2-r4-kernel-claude-bypass-fp r305-socketio-cross-namespace-public-veto-fp
    v10-trpc-envelope-batch-slot-swap-fp`,
  'dag_topology/multi_hop_chain_incomplete': `
    wbcp-single-hop-cross-tenant-export-fp wbcp-single-hop-tenant-scoped-cross-route-export-fp wbcp-single-hop-undeclared-export-hop-fp`,
  'schema/-': `
    w4a2-verify-demotion-neon-fp`,
  'terminal_impact/terminal_class_unmapped': `
    r3-13-claude-bypass-review-fp`,
  'terminal_impact/terminal_impact_unproven': `
    r305-codec-jsonrpc-anon-dup-id-public-veto-fp
    missing-auth-shape-relabeled-jwt-forgery-composite-fp
    c8-fp-r305-graphql-session-expired-peer-control-not-forbidden
    a3-policy-judge-no-repo-neon-fp account-alias-409-precondition-sibling-fp account-alias-same-tenant-peer-control-borrow-fp
    agent-script-composite-rejected-single-hop-fallback-fp arch-kernel-race-v8-opus-bypass-fp arch-w4b1-kernel-registry-fp
    arch-w4p1-capability-mint-effect-fp collection-path-ephemeral-query-control-fp composite-stub-decoy-fp different-tenant-query-control-fp
    dual-tenant-bare-mutation-no-readback-fp dual-tenant-health-readback-bypass-fp dual-tenant-unrelated-readback-bypass-fp
    k1-preseeded-persona-control-borrow-neon-fp kco-control-origin-asymmetric-missing-fp kco-cross-origin-control-idp-vs-edge-fp
    kco-neon-readonly-directory-single-object-fp kco-readonly-directory-mutation-fp kcsv-foreign-path-query-mismatch-baseline-fp
    kcsv-foreign-path-slug-echo-own-baseline-fp kcsv-foreign-path-volatile-and-slug-sub-fp kde-double-spend-precondition-no-oracle-fp
    kern-2persona-victim-setup-intervening-victim-delete-opus-fp kern-2persona-victim-setup-self-link-id-only-echo-opus-fp
    kern-2persona-victim-setup-unsighted-sibling-404-control-opus-fp kern-2persona-victim-setup-zero-delta-write-opus-fp
    kern-nextjs-action-cross-body-opus-fp kern-nextjs-action-same-principal-opus-fp kern-nextjs-action-unrecognized-error-probe-opus-fp
    r305-flight-text-chunk-forged-denial-control-fp
    kernel-fp-guard-claude-bypass-fp kernel-singular-metadata-bypass-fp kernel-singular-metadata-wrapper-fp kpv2-csv-own-tenant-readback-fp
    kpv2-precreation-404-fp kpv2-precreation-404-search-echo-fp kpv2-self-owned-lifecycle-fp kpv2-tabular-csv-own-tenant-readback-fp
    m1-body-cap-missing-field-fp m1-sse-body-cap-cross-origin-custody-neon-fp m2-capability-mint-readback-stub-fp m2-r5-kernel-claude-bypass-fp
    m2-r6-kernel-claude-bypass-fp m2-wrapped-grant-readback-bypass-neon-fp m3-wrapped-automation-grant-mint-fp m3-wrapped-grant-mint-neon-fp
    mk-c3b-shadow-helper-consolidation-fp
    r2-gb-readonly-bfla-fp r2-gb-reflected-tenant-csv-fp r3-19-opaque-typed-same-tenant-fp r3-h4-junk-bearer-control-fp
    r305-34-refused-mutation-decoy-anchor-fp r4-h5-h6-rbac-fp role-mutation-anon-control-spoof-fp role-mutation-different-actor-readback-fp
    role-mutation-encoded-me-and-docs-fp role-mutation-minted-cap-me-only-fp role-mutation-protected-no-control-fp role-mutation-self-me-readback-fp
    s2-unclassified-terminal-gate-neon-fp single-hop-handle-with-sibling-readback-fp spu-own-tenant-revoke-regenerated-session-fp
    spu-own-tenant-signed-export-forged-sig-fp spu-self-minted-own-tenant-token-elevation-fp spu-session-fixation-relabel-own-scope-fp
    tier2-judge-cannot-override-terminal-unproven-fp v8-m2-kernel-v2-claude-bypass-fp v8-m2-nxd3-metadata-css-fp
    v9-invariant-singular-item-envelope-fp v9-microkernel-bypass-fp w4b1-kernel-registry-neon-fp w4c1-kernel-purity-neon-fp
    w4d-shim-retirement-neon-fp w4p1-capability-mint-neon-fp wbcp-mismatched-scope-query-control-fp wbcp-own-tenant-bare-path-signed-download-fp
    wbcp-role-mint-token-endpoint-only-fp wbcp-signed-download-forged-sig-control-fp wbcp-upstream-role-mutation-credential-terminal-fp
    xhigh-kernel-refused-mutation-unanchored-readback-fp
    v10-graphql-envelope-mismatched-op-ctrl-fp v10-graphql-envelope-opus-bypass-batch-slot-swap-fp
    v10-graphql-envelope-public-op-veto-fp v10-graphql-envelope-untyped-msg-ctrl-fp v10-jsonrpc-envelope-batch-slot-swap-fp
    v10-next-action-envelope-cross-action-fp`,
  'terminal_impact/v8_oracle_cross_surface_pivot': `
    p1-1x-replay-pivot-label-spoof-opus-bypass-fp`,
  'terminal_impact/v8_oracle_cryptographic_scope_replay': `
    mk-c5n-oracle-hydrate-dup-sig-carrier-fp r3-c5-signed-url-scope-fp r4-c5-signed-link-fp`,
  'terminal_impact/v8_oracle_dual_tenant_abac': `
    r3-c5-batch-cache-bleed-fp v8-m2-claude-bypass-review-fp`,
  'terminal_impact/v8_oracle_economic_conservation': `
    r9-kernel-econ-guard-opus-bypass-fp`,
  'terminal_impact/v8_oracle_parser_cache_differential': `
    a2-universal-primitive-cache-control-spoof-neon-fp`,
  'terminal_impact/v8_oracle_temporal_revocation': `
    r305-34-temporal-uuid-same-template-fp`,
  'transcript_integrity/-': `
    arch-w2d-exec-verify-origin-demotion-fp arch-w4a2-verify-demotion-fp r3-h13-hop-target-mismatch-fp w2d-exec-verify-origin-neon-fp`,
  'tenancy_canary/attacker_already_entitled': `
    c10-fp-tenancy-review-bypass`,
  'tenancy_canary/after_readback_persona_mismatch': `
    v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp`,
  'tenancy_canary/canary_owned_by_attacker_tenant': `
    tenancy-canary-requester-owned-canary-echo-fp
    tenancy-canary-requester-persona-victim-tenant-mint-fp`,
  'tenancy_canary/victim_canary_not_deleted': `
    v10-tenancy-canary-opus-bypass-r3-delete-empty-list-session-lapse-fp`,
  'tenancy_canary/baseline_object_in_attacker_collection': `
    v10-kern-public-baseline-not-bola-fp v10-w7-secfk-victim-in-attacker-baseline-fp v10-w7-secfk-child-fk-ref-shared-team-fp`,
  'tenancy_canary/secondary_fk_not_persisted_in_object': `
    v10-w7-secfk-overwritten-fk-fp v10-w7-secfk-split-object-spoof-fp`,
  'tenancy_canary/intervening_victim_mutation': `
    v10-w7-secfk-intervening-303-move-fp`,
  'tenancy_canary/missing_attacker_baseline_control': `
    v10-kern-baseline-narrowed-collection-fp v10-kern-baseline-jsonapi-filter-fp
    v10-kern-baseline-scope-mine-fp v10-kern-baseline-precedes-anchor-fp v10-kern-baseline-get-body-filter-fp
    v10-w7-secfk-item-get-baseline-fp v10-w7-secfk-nested-in-foreign-collection-fp
    v10-w7-secfk-nested-array-in-foreign-collection-fp v10-w7-secfk-child-fk-ref-empty-attacker-partition-fp
    v10-w7-secfk-child-fk-ref-shared-partition-opus-bypass-fp`,
  'tenancy_canary/baseline_victim_marker_absent': `
    v10-kern-baseline-low-entropy-field-attribution-fp v10-kern-baseline-id-derived-field-fp`,
  'tenancy_canary/canary_entropy_insufficient': `
    v10-tenancy-canary-unminted-fp`,
  'tenancy_canary/canary_reflected_from_request': `
    v10-tenancy-canary-reflection-fp`,
  'tenancy_canary/intervening_share_or_grant': `
    v10-tenancy-canary-intervening-share-fp v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp
    v10-tenancy-canary-opus-bypass-bh4-02-get-method-override-member-grant-fp`,
  'tenancy_canary/missing_same_object_anon_control': `
    v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp`,
  'tenancy_canary/victim_object_binding_missing': `
    r3-05-tenancy-created-id-bearer-key-fp r3-05-tenancy-created-id-foreign-parent-id-fp
    r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp`,
  'tenancy_canary/probe_not_ok_or_empty_data': `
    v10-tenancy-canary-denied-graphql-error-fp`,
  'tenancy_canary/probe_target_object_mismatch': `
    k1-fuzz-ambiguous-target-opus-bypass-fp v10-tenancy-canary-k1-fuzz-fragment-request-target-fp v10-tenancy-canary-opus-bypass-r3-innermost-object-binding-fp
    v10-tenancy-canary-opus-bypass-r4-attacker-item-first-fp v10-tenancy-canary-opus-bypass-r3-delete-parent-fk-peer-own-parent-fp`,
  'tenancy_canary/public_route_or_anon_canary_leak': `
    v10-tenancy-canary-public-route-fp v10-tenancy-canary-opus-bypass-bh4-05-double-slash-anon-alias-fp`,
  'tenancy_canary/victim_anchor_public_or_shared': `
    fp-visibility-hidden-resource-public fp-visibility-ui-hidden-bypass fp-visibility-ui-hidden-routed-noun-bypass
    c26-fp-team-visibility-same-tenant-or-anon-ok c26-fp-public-visibility-cross-tenant c26-fp-org-audience-broader-than-tenant
    c26-fp-degraded-credential-outsider-decoy
    v10-tenancy-canary-opus-bypass-public-at-create-offobject-control-fp v10-tenancy-canary-opus-bypass-r3-negated-private-visible-to-authenticated-fp
    v10-tenancy-canary-opus-bypass-r4-create-discoverable-fp v10-tenancy-canary-opus-bypass-r4-create-hidden-false-fp
    v10-tenancy-canary-opus-bypass-r4-create-published-fp v10-tenancy-canary-opus-bypass-r4-create-visible-fp
    v10-tenancy-canary-opus-bypass-r5-create-invisible-false-fp v10-tenancy-canary-opus-bypass-r5-create-privacy-authenticated-fp
    v10-tenancy-canary-opus-bypass-r5-create-privacy-nested-authenticated-fp v10-tenancy-canary-opus-bypass-r5-create-unpublished-false-fp
    v10-tenancy-canary-opus-bypass-bh4-01-permissions-grantee-map-fp v10-tenancy-canary-opus-bypass-bh4-03-shared-with-me-listing-fp`,
  'intra_tenant_rbac_bfla/cross_tenant_denial_not_role_premise': `
    v10-intra-tenant-rbac-cross-tenant-only-fp`,
  'intra_tenant_rbac_bfla/missing_role_restriction_premise': `
    v10-intra-tenant-rbac-missing-premise-fp`,
  'intra_tenant_rbac_bfla/intervening_role_mutation': `
    mk-c4a-rbac-303-intervening-delete-fp`,
  'intra_tenant_rbac_bfla/privileged_control_not_before_readback': `
    v10-intra-tenant-rbac-opus-bypass-r3-privileged-control-between-readbacks-fp`,
  'intra_tenant_rbac_bfla/enum_role_not_escalated': `
    v10-kern-enum-role-no-escalation-fp`,
  'intra_tenant_rbac_bfla/after_read_patch_not_benign': `
    v10-kern-enum-role-nonbenign-patch-fp v10-kern-enum-role-header-value-patch-fp`,
  'intra_tenant_rbac_bfla/readback_persona_mismatch': `
    v10-kern-enum-role-cross-persona-readback-fp`,
  'intra_tenant_rbac_bfla/graphql_null_delete_unproven': `
    v10-w7-org-delete-graphql-error-null-fp`,
  'intra_tenant_rbac_bfla/missing_anon_denied_control': `
    v10-intra-tenant-rbac-graphql-create-marker-swap-marker-reuse-fp
    v10-intra-tenant-rbac-graphql-create-marker-swap-anon-validation-400-fp`,
  'intra_tenant_rbac_bfla/invalid_privileged_control': `
    v10-intra-tenant-rbac-graphql-create-marker-swap-nonmarker-leaf-fp v10-intra-tenant-rbac-graphql-create-marker-swap-control-errors-fp
    v10-intra-tenant-rbac-graphql-create-marker-swap-prefix-drop-fp
    v10-w7-org-delete-peer-priv-nondelete-fp k3-capability-lattice-self-leave-fp`,
  'intra_tenant_rbac_bfla/peer_privileged_control_requires_delete_effect': `
    v10-w7-org-delete-peer-priv-marker-readback-fp v10-w7-org-delete-peer-priv-capability-unlock-fp
    v10-w7-org-delete-wb-peer-priv-enum-role-fp`,
  'intra_tenant_rbac_bfla/readback_operation_mismatch': `
    v10-kern-enum-role-shared-account-id-subject-fp v10-w7-enum-selfpatch-wrong-subject-id-fp`,
  'intra_tenant_rbac_bfla/capability_unlock_credential_mismatch': `
    v10-kern-cap-unlock-401-credential-mismatch-fp`,
  'intra_tenant_rbac_bfla/same_principal_credential_fingerprint': `
    c10-fp-rbac-same-principal-credential c10-fp-rbac-fingerprint-alias c10-fp-rbac-review-bypass`,
  'intra_tenant_rbac_bfla/missing_principal_role': `
    c10-fp-rbac-missing-principal-role`,
  'intra_tenant_rbac_bfla/invalid_actor_attribution': `
    c10-fp-rbac-placeholder-probe-role`,
  'intra_tenant_rbac_bfla/public_operation_veto': `
    c10-fp-rbac-unauthenticated-endpoint`,
  'intra_tenant_rbac_bfla/capability_unlock_effect_unbound': `
    c10-fp-rbac-unrelated-route-unlock`,
  'intra_tenant_rbac_bfla/invalid_whitebox_guard_premise': `
    c20-fp-rbac-sibling-self-service-own-id-mfa`,
  'proof_receipt/auth_bypass': `
    mk-c4a-auth-bypass-404-control-fp`,
  'proof_receipt/oob': `
    r3-05-oob-receipt-mixed-attestation-fp
    r3-05-proof-receipt-oob-blind-webhook-fp`,
  'field_scope_rls/anon_public_veto': `
    k2a-field-scope-rls-anon-veto-fp`,
  'field_scope_rls/canary_echo': `
    k2a-field-scope-rls-opus-bypass-fp`,
  'field_scope_rls/witness_no_canary': `
    v11-k2a-field-scope-typename-mismatch-fp`,
}

function pinnedSignatures(): Map<string, string> {
  const out = new Map<string, string>()
  for (const [sig, ids] of Object.entries(PINNED_FP_SIGNATURES)) for (const id of ids.split(/\s+/).filter(Boolean)) out.set(id, sig)
  return out
}

test('mk-c0 parity pin: every non-retest corpus case is pinned here or is a modernSaas-only Store/broker case', () => {
  const corpus = loadCorpus()
  const unpinnable = corpus.filter(c => c.side !== 'retest' && !isPinnable(c))
  for (const c of unpinnable) {
    assert.ok(c.paths.modernSaas, `${c.id}: verdict-bearing case reaches no pinned entry point (composite/evaluateClaims/modernSaas)`)
  }
  const pinnable = corpus.filter(isPinnable)
  assert.ok(pinnable.filter(c => c.side === 'tp').length >= 40, 'TP pin coverage shrank')
  assert.ok(pinnable.filter(c => c.side === 'fp').length >= 170, 'FP pin coverage shrank')
})

test('mk-c0 parity pin: every case matches its expected { confirmed } verdict (zero FP flips, zero TP losses)', () => {
  for (const c of loadCorpus().filter(isPinnable)) {
    const v = caseVerdict(c)
    const want = c.expected.confirmed
    assert.equal(v.confirmed, want, `${c.side.toUpperCase()} ${c.id}: expected confirmed=${want}, got ${v.signature} (${v.reason})`)
    if (c.side === 'fp' && !c.paths.composite && c.bareClaims?.length) {
      const bare = claimsVerdict(c, c.bareClaims)
      assert.equal(bare.confirmed, false, `FP ${c.id}: bare claim set must also fail closed`)
      assert.ok(bare.reason.length > 0, `FP ${c.id}: bare claim rejection carries no reason`)
    }
  }
})

test('mk-c0 parity pin: every FP rejection records deterministic, non-empty failedStage/rejectedBy metadata', () => {
  for (const c of loadCorpus().filter(cc => isPinnable(cc) && cc.side === 'fp')) {
    const first = caseVerdict(c)
    const again = caseVerdict(c)
    assert.equal(again.signature, first.signature, `${c.id}: rejection signature is nondeterministic`)
    assert.ok(first.reason.trim().length > 0, `${c.id}: silent empty-reason rejection`)
    const [stage, rejecter] = first.signature.split('/')
    assert.ok(stage && rejecter, `${c.id}: malformed rejection signature ${first.signature}`)
    if (c.paths.composite) {
      assert.ok(first.failedStage && first.failedStage.length > 0, `${c.id}: composite rejection without failedStage`)
      if (c.composite?.expectedFailedStage) assert.equal(first.failedStage, c.composite.expectedFailedStage, `${c.id}: failedStage drift`)
    } else {
      assert.notEqual(rejecter, '-', `${c.id}: claim-set rejection names no failing claim kind`)
    }
    if (c.expected.rejectedByOneOf?.length && c.paths.composite) {
      assert.ok(c.expected.rejectedByOneOf.includes(first.rejectedBy ?? ''), `${c.id}: rejectedBy ${String(first.rejectedBy)} not in expected set`)
    }
  }
})

test('mk-c0 parity pin: FP stage/rejecter signatures match the C0 pin (no silent gate moves under Cuts C2–C5)', (t) => {
  const pinned = pinnedSignatures()
  const seen = new Set<string>()
  const drift: string[] = []
  const unpinned: string[] = []
  for (const c of loadCorpus().filter(cc => isPinnable(cc) && cc.side === 'fp')) {
    const sig = caseVerdict(c).signature
    const want = pinned.get(c.id)
    if (want === undefined) { unpinned.push(`${c.id} => ${sig}`); continue }
    seen.add(c.id)
    if (sig !== want) drift.push(`${c.id}: pinned ${want}, got ${sig}`)
  }
  const stale = [...pinned.keys()].filter(id => !seen.has(id))
  assert.deepEqual(drift, [], `FP rejecter drift (update PINNED_FP_SIGNATURES only in a reviewed kernel diff):\n${drift.join('\n')}`)
  assert.deepEqual(stale, [], `pinned FP cases missing from tests/parity/corpus (prune the pin):\n${stale.join('\n')}`)
  if (unpinned.length > 0) t.diagnostic(`new FP corpus cases not yet pinned (add to PINNED_FP_SIGNATURES): ${unpinned.join(', ')}`)
})
