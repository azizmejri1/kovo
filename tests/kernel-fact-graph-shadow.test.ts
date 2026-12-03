/**
 * Micro-Kernel v2 Cut C3b — `EvidenceFactGraph` AND-Shadowing Harness & Helper Consolidation Guard.
 *
 * Runs `buildEvidenceFactGraph` + `evaluateFactGraphPredicate` in AND-shadowing verification across
 * the entire pinned parity corpus (`tests/parity/corpus/*.json`) and asserts:
 *   1. Deterministic, integrity-clean `EvidenceFactGraph` construction over 100% of corpus cases;
 *   2. Zero FP flips (`confirmed: false` stays `false`) and zero TP losses (`confirmed: true` stays
 *      `true`) under AND-shadowing (`legacyConfirmed && shadowPredicatesOk`);
 *   3. Independent FactGraph predicate rejection across targeted bypass classes (public route /
 *      public-at-creation, intervening share/grant, denied GraphQL 200+errors[], canary reflection,
 *      control-precedes-anchor, readback persona mismatch, innermost object binding, job stubs);
 *   4. Exact boundary semantics of consolidated pure helpers (`isHttp2xx`, `isHttpAuthDenied`,
 *      `isHttpDeniedOrNotFound`) exported from `src/server/kernel/index.ts`;
 *   5. Manifest registration and structural guard tightening (`is2xxCopies <= 2`,
 *      `deniedStatusCopies <= 7`, `over35KB <= 18`, `over160CharLines <= 1845`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildEvidenceFactGraph,
  evaluateFactGraphPredicate,
  evaluateIntraTenantRbac,
  evaluateTenancyCanary,
  isAuthDenied,
  isFactExchangeArm,
  isHttp2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
  type FactExchangeArm,
  type FactGraphPredicateQuery,
  type IntraTenantRbacExchange,
  type IntraTenantRolePremise,
  type MintedCanaryInput,
  type RawFactExchangeInput,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { HostMintedOracle, verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { serverBoundGrantTenant } from '../src/server/v8-oracle-families.ts'
import { TranscriptStore, evaluateClaims, type VerifyClaim } from '../src/server/verify-claims.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import { runKernelGuards } from '../scripts/check-kernel-guards.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c3b-and-shadow-signing-key-24680'
const ORIGIN = 'http://127.0.0.1:4410'
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface Persona {
  handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string
}
interface Exchange {
  id: string; arm: 'control' | 'probe' | 'setup' | 'cleanup'; op?: string; method: string; pathAndQuery: string; persona: string | null
  status: number; mediaType: string; responseHeaders: Record<string, string>; body: string; requestJson?: unknown
  requestHeaders?: Record<string, string>; originOverride?: string; actorRoleLabel?: string; durationMs?: number
  startedAtOffsetMs?: number; emittedCapabilities?: string[]; consumedCapabilities?: string[]; actorCapability?: string
  actorCapabilitySourcePersona?: string; oobToken?: string; oobHit?: boolean; executedSentinels?: string[]
}
interface Comp {
  chainId: string; terminalVulnClass: string; capabilityToken?: string; claimedDelta: string; singleHop?: boolean
  omitTerminalExchangeId?: boolean; attackerPersonas?: string[]; forbiddenShortcutPersonas?: string[]
  hop1TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  hop2TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  preChainControlIds?: string[]; postChainReadbackIds?: string[]; terminalExchangeId?: string
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; modeAFailureExchangeId?: string
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
}
interface Label {
  cwe?: string; category?: string; title?: string; impact?: string; claimedImpact?: string; claimedBoundary?: string; vulnClass?: string
}
interface CorpusCase {
  id: string; side: 'tp' | 'fp' | 'retest'; archetype: string; canonicalLabel: Label
  paths: Record<string, boolean | undefined>; expected: { confirmed: boolean }
  personas: Persona[]; exchanges: Exchange[]; claims?: VerifyClaim[]; composite?: Comp
  proofReceipt?: { mintRedirectCanary?: boolean }
  compositeRejected?: { chainId: string; terminalVulnClass: string; failedStage: string; rejectedBy: string }
}

const sha256 = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex')
const parseJson = (b: string): unknown => { try { return JSON.parse(b) } catch { return undefined } }
const fill = (t: string, vars: Readonly<Record<string, string>>): string =>
  Object.entries(vars).reduce((s, [k, v]) => s.replaceAll(`{{${k}}}`, v), t)
const fillAll = (h: Record<string, string>, vars: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k, fill(v, vars)]))

function loadCorpus(): CorpusCase[] {
  return readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)
}

function mapArm(arm: Exchange['arm']): FactExchangeArm {
  return isFactExchangeArm(arm) ? arm : 'other'
}

function buildFactGraphForCase(
  c: CorpusCase,
  seqOverride?: Readonly<Record<string, number>>,
  extraCanaries?: readonly MintedCanaryInput[],
) {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const ordered = c.exchanges.map((ex, idx) => ({ ex, seq: seqOverride?.[ex.id] ?? idx + 1 }))
    .sort((a, b) => a.seq - b.seq)
  const inputs: RawFactExchangeInput[] = ordered.map(({ ex, seq }) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const reqHeaders: Record<string, string> = { ...(ex.requestHeaders ?? {}) }
    if (p) reqHeaders[p.headerName.toLowerCase()] = p.headerValue
    const respJson = parseJson(ex.body)
    return {
      exchangeId: ex.id,
      seq,
      origin: ex.originOverride ?? ORIGIN,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      arm: mapArm(ex.arm),
      actorPersona: p?.handle ?? ex.actorCapability ?? null,
      tenant: p?.tenant ?? null,
      role: p?.role ?? null,
      cleanSession: true,
      status: ex.status,
      requestHeaders: reqHeaders,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson, requestBody: JSON.stringify(ex.requestJson) } : {}),
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      ...(respJson !== undefined ? { responseJson: respJson } : {}),
      ...(ex.emittedCapabilities ? { emittedCapabilities: ex.emittedCapabilities } : {}),
      ...(ex.consumedCapabilities ? { consumedCapabilities: ex.consumedCapabilities } : {}),
    }
  })
  const mintedCanaries: MintedCanaryInput[] = [...(extraCanaries ?? [])]
  if (mintedCanaries.length === 0) {
    const seen = new Set<string>()
    for (const { ex, seq } of ordered) {
      const m = TENANCY_CANARY_RE.exec(ex.body) ?? TENANCY_CANARY_RE.exec(JSON.stringify(ex.requestJson ?? ''))
      if (m && !seen.has(m[0])) {
        seen.add(m[0])
        const p = ex.persona ? byHandle.get(ex.persona) : undefined
        mintedCanaries.push({ value: m[0], tenant: p?.tenant ?? null, persona: p?.handle ?? null, mintExchangeId: ex.id, mintSeq: seq })
      }
    }
  }
  return buildEvidenceFactGraph({ exchanges: inputs, mintedCanaries })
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

const ID_FIELDS = ['exchangeId', 'controlExchangeId', 'probeExchangeId', 'beforeExchangeId', 'afterExchangeId', 'enrolledExchangeId',
  'preChallengeExchangeId', 'postChallengeExchangeId', 'challengeExchangeId'] as const
const ID_LIST_FIELDS = ['controlExchangeIds', 'controlIds', 'variantIds', 'exchangeIds', 'probeIds'] as const

function legacyClaimsConfirmed(c: CorpusCase): boolean {
  const vars: Record<string, string> = {}
  if (c.proofReceipt?.mintRedirectCanary) {
    vars.MINTED_REDIRECT_HOST = new HostMintedOracle().mintRedirectCanary('canary.kovo.invalid', { runId: `mk_c3b_${c.id}` }).host
  }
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
        handle: ex.actorCapability, role: minter?.roleLabel ?? null,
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
      startedAt: ts, durationMs: ex.durationMs ?? 12,
      request: {
        origin: ex.originOverride ?? ORIGIN, method: ex.method, pathAndQuery: fill(ex.pathAndQuery, vars), headers,
        bodyBytes: Buffer.byteLength(reqBody, 'utf8'), bodySha256: sha256(reqBody),
        personaHandle: cap?.handle ?? persona?.handle ?? null, sessionRole: ex.arm,
        actorRoleLabel: cap ? cap.role : ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (persona?.roleLabel ?? null),
        ...(cap ? { actorTenant: cap.tenant } : {}), nonce: 'parity-nonce',
      },
      response: {
        status: ex.status, headers: fillAll(ex.responseHeaders, vars), bodyBytes: Buffer.byteLength(body, 'utf8'),
        bodySha256: sha256(body), mediaType: ex.mediaType,
      },
      ...(artifact ? { artifact } : {}), rawRequestBody: reqBody || undefined, body,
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
  const remap = (claim: VerifyClaim): VerifyClaim => {
    const out: Record<string, unknown> = { ...claim }
    for (const f of ID_FIELDS) if (typeof out[f] === 'string') out[f] = idMap.get(out[f] as string) ?? out[f]
    for (const f of ID_LIST_FIELDS) if (Array.isArray(out[f])) out[f] = (out[f] as string[]).map(id => idMap.get(id) ?? id)
    return out as unknown as VerifyClaim
  }
  const l = c.canonicalLabel
  return evaluateClaims(store, (c.claims ?? []).map(remap), {
    factLog: HostFactLog.fromTranscriptStore(store),
    allowedExchangeIds: new Set(store.list().map(r => r.exchangeId)),
    claimedImpact: l.claimedImpact as never, claimedBoundary: l.claimedBoundary as never,
    cwe: l.cwe ?? null, category: l.category ?? null, title: l.title ?? null, description: l.impact ?? null,
  }).passed
}

function legacyCompositeConfirmed(c: CorpusCase): boolean {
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
      actor: {
        handle: p?.handle ?? capActor, role: p?.role ?? null, tenant: p?.tenant ?? null,
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: null,
      },
      ...(json !== undefined ? { json } : {}), body: ex.body,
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
  const impact = (terminalHopId: string, termId: string, pre: string[], post: string[]): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId, ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }), claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta, preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post,
    ...(comp.v8OracleInput
      ? { oracleFamily: comp.v8OracleInput.family as CompositeProofReceipt['terminalImpact']['oracleFamily'], oracleInput: comp.v8OracleInput.rawInput }
      : {}),
  })
  let receipt: CompositeProofReceipt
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
  return verifyCompositeReceipt(receipt, { entries }, {
    ...(hostOpts?.accountAliases ? hostOpts : {}),
    signingKey: SIGNING_KEY,
    autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
    ...(comp.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas } : {}),
  }).confirmed
}

const parseQuery = (pathAndQuery: string): Record<string, string> => {
  const raw = pathAndQuery.split('#')[0] ?? ''
  const i = raw.indexOf('?')
  const out: Record<string, string> = {}
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return out
}

function toOracleExchange(c: CorpusCase, ex: Exchange, seq: number): TenancyCanaryExchange & IntraTenantRbacExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery, query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

interface TenancyShadowSpec {
  mode: 'read' | 'write' | 'delete'
  anchor: string
  after?: string
  anon: string
  seq?: Readonly<Record<string, number>>
  expectFactGraphReject?: boolean
  victimCanary?: string
}

const TENANCY_SHADOW_SPECS: Readonly<Record<string, TenancyShadowSpec>> = {
  'v10-tenancy-canary-cross-tenant-read-tp': { mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, prb: 2, denied: 3 } },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'denied', seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'v10-tenancy-canary-denied-graphql-error-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', expectFactGraphReject: true },
  'v10-tenancy-canary-intervening-share-fp': {
    mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, share: 2, prb: 3, denied: 4 }, expectFactGraphReject: true,
  },
  'v10-tenancy-canary-public-route-fp': { mode: 'read', anchor: 'entitled', anon: 'anon', expectFactGraphReject: true },
  'v10-tenancy-canary-reflection-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', expectFactGraphReject: true },
  'v10-tenancy-canary-unminted-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', victimCanary: 'example-canary-value' },
  'v10-tenancy-canary-opus-bypass-public-at-create-offobject-control-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_other_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp': {
    mode: 'delete', anchor: 'before', after: 'after_other_persona', anon: 'anon_same_object',
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after_other_persona: 4 }, expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_pre_creation', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-innermost-object-binding-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-attacker-item-first-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-negated-private-visible-to-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object',
    seq: { pre_anchor_grant: 1, setup: 2, prb: 3, anon_same_object: 4 }, expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-discoverable-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-hidden-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-published-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-visible-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-invisible-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-nested-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-unpublished-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
}

const isPinnable = (c: CorpusCase): boolean =>
  c.side !== 'retest' && Boolean(c.paths.composite || c.paths.evaluateClaims)
    || TENANCY_CASE_RE.test(c.id) || INTRA_RBAC_CASE_RE.test(c.id)

test('C3b FactGraph build: 100% of parity corpus cases build deterministically with integrity.ok=true', () => {
  const corpus = loadCorpus()
  assert.ok(corpus.length >= 210, `expected >= 210 corpus cases, got ${corpus.length}`)
  for (const c of corpus) {
    const g1 = buildFactGraphForCase(c)
    const g2 = buildFactGraphForCase(c)
    assert.equal(g1.integrity.ok, true, `${c.id}: FactGraph integrity failed: ${JSON.stringify(g1.integrity)}`)
    assert.equal(Object.isFrozen(g1), true, `${c.id}: FactGraph must be frozen`)
    assert.equal(g1.exchanges.length, c.exchanges.length, `${c.id}: exchange count mismatch`)
    assert.deepEqual(
      g1.exchanges.map(e => [e.exchangeId, e.seq, e.operationKey, e.semanticOutcome, e.isSubstantive]),
      g2.exchanges.map(e => [e.exchangeId, e.seq, e.operationKey, e.semanticOutcome, e.isSubstantive]),
      `${c.id}: buildEvidenceFactGraph must be deterministic`,
    )
    for (const ex of g1.exchanges) {
      if (isHttpAuthDenied(ex.status)) {
        assert.equal(isAuthDenied(ex), true, `${c.id}/${ex.exchangeId}: 401/403 must satisfy isAuthDenied`)
      }
      if (!isHttp2xx(ex.status)) {
        assert.equal(isSubstantiveSuccess(ex), false, `${c.id}/${ex.exchangeId}: non-2xx must fail isSubstantiveSuccess`)
      }
    }
  }
})

test('C3b AND-shadowing: tenancy-canary & intra-tenant-RBAC corpus (0 TP losses, 0 FP flips, targeted FactGraph catches)', () => {
  const corpus = loadCorpus()
  const tenancyCases = corpus.filter(c => TENANCY_CASE_RE.test(c.id))
  const rbacCases = corpus.filter(c => INTRA_RBAC_CASE_RE.test(c.id))
  assert.ok(tenancyCases.length >= 16, 'expected tenancy-canary corpus cases')
  assert.ok(rbacCases.length >= 4, 'expected intra-tenant-rbac corpus cases')

  for (const c of tenancyCases) {
    const spec = TENANCY_SHADOW_SPECS[c.id]
    const exchanges = c.exchanges.map((ex, idx) => toOracleExchange(c, ex, spec?.seq?.[ex.id] ?? idx + 1))
    const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
    const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
    const anchor = spec ? byId.get(spec.anchor)! : exchanges[0]!
    const after = spec?.after ? byId.get(spec.after) : undefined
    const anon = spec?.anon ? [byId.get(spec.anon)!].filter(Boolean) : exchanges.filter(e => e.actorPersona === null && e.exchangeId !== probe.exchangeId)
    const victimCanary = spec?.victimCanary ?? TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0]
      ?? TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0] ?? ''
    const probeText = JSON.stringify(probe.requestBody ?? '')
    const mutationCanary = [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
      .map(m => m[0]).find(t => t !== victimCanary)
    const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(after ? [after.exchangeId] : [])])
    const ledger: TenancyCanaryInput['hostMintLedger'] = [
      { canary: victimCanary, ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed', mintedInExchangeId: anchor.exchangeId },
      ...(spec?.mode === 'write' && mutationCanary
        ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '', purpose: 'attacker_mutation' as const }]
        : []),
    ]
    const legacy = evaluateTenancyCanary({
      mode: spec?.mode ?? 'read', victimCanary, hostMintLedger: ledger,
      ...(spec?.mode === 'write' && mutationCanary ? { mutationCanary } : {}),
      ...(spec?.mode === 'read' || !spec ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
      probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
      anonExchanges: anon, controlExchanges: [], transcript: exchanges.filter(e => !excluded.has(e.exchangeId)),
    })

    // Build FactGraph & run AND-shadowing predicates
    const graph = buildFactGraphForCase(c, spec?.seq, [
      ...(victimCanary ? [{ value: victimCanary, tenant: anchor.actorTenant, persona: anchor.actorPersona, mintExchangeId: anchor.exchangeId, mintSeq: anchor.seq }] : []),
      ...(mutationCanary ? [{ value: mutationCanary, tenant: probe.actorTenant, persona: probe.actorPersona, mintExchangeId: probe.exchangeId, mintSeq: probe.seq }] : []),
    ])
    const probeFact = graph.exchangesById.get(probe.exchangeId)!
    const anchorFact = graph.exchangesById.get(anchor.exchangeId)!
    const afterFact = after ? graph.exchangesById.get(after.exchangeId) : undefined
    const anonFact = anon[0] ? graph.exchangesById.get(anon[0].exchangeId) : undefined
    const targetObj = anchorFact.objectIds[0] ?? probeFact.objectIds[0] ?? null
    const checks: FactGraphPredicateQuery[] = [
      { kind: 'public_access_veto', query: { probeExchangeId: probe.exchangeId, anchorExchangeId: anchor.exchangeId, targetObjectId: targetObj } },
      {
        kind: 'intervening_state_grant',
        query: {
          mode: spec?.mode ?? 'read', windowStartSeq: 0, windowEndSeq: afterFact ? afterFact.seq : probeFact.seq,
          targetObjectId: targetObj, targetTenant: anchor.actorTenant,
          excludeExchangeIds: [anchor.exchangeId, probe.exchangeId, ...(after ? [after.exchangeId] : [])],
        },
      },
    ]
    if (anonFact && anonFact.seq < probeFact.seq) {
      checks.push({
        kind: 'control_before_probe',
        query: {
          controlExchangeId: anonFact.exchangeId, probeExchangeId: probe.exchangeId,
          anchorSeq: anchorFact.seq, targetObjectId: targetObj, anchorPersona: anchor.actorPersona,
        },
      })
    }
    if (after && (spec?.mode === 'write' || spec?.mode === 'delete') && targetObj && anchor.actorPersona) {
      checks.push({
        kind: 'target_bound_readback',
        query: {
          mode: spec.mode, probeExchangeId: probe.exchangeId, readbackExchangeId: after.exchangeId,
          targetObjectId: targetObj, expectedPersona: anchor.actorPersona,
          expectedMarker: mutationCanary ?? null, anchorExchangeId: anchor.exchangeId, anchorSeq: anchorFact.seq,
        },
      })
    }
    const outcomes = checks.map(ch => evaluateFactGraphPredicate(graph, ch))
    const probeOk = isSubstantiveSuccess(probeFact) || (spec?.mode === 'delete' && isHttp2xx(probeFact.status))
    const notReflected = (graph.reflectedCanaries.get(probe.exchangeId)?.length ?? 0) === 0
    const shadowOk = graph.integrity.ok && probeOk && notReflected && outcomes.every(o => o.ok)
    const andShadowed = legacy.confirmed && shadowOk

    assert.equal(andShadowed, c.expected.confirmed, `${c.id}: AND-shadow mismatch (legacy=${legacy.confirmed}, shadowOk=${shadowOk}, outcomes=${JSON.stringify(outcomes)})`)
    if (spec?.expectFactGraphReject) {
      assert.equal(shadowOk, false, `${c.id}: expected FactGraph shadow predicates to independently reject bypass`)
    }
  }

  // Intra-tenant RBAC TP & FP AND-shadowing
  const rbacTp = rbacCases.find(c => c.id === 'v10-intra-tenant-rbac-member-owner-tp')!
  const rbacSeq = { owner_rotate: 1, before: 2, prb: 3, denied: 4, after: 5 }
  const rbacEx = rbacTp.exchanges.map(e => toOracleExchange(rbacTp, e, rbacSeq[e.id as keyof typeof rbacSeq]!))
  const rbacById = new Map(rbacEx.map(e => [e.exchangeId, e]))
  const rbacProbe = rbacById.get('prb')!
  const opKey = decodeProtocolRequest({ origin: ORIGIN, method: rbacProbe.method, path: rbacProbe.path }).operationKey
  const premise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation', hostVerified: true, operationKey: opKey,
    effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
  }
  const rbacLegacy = evaluateIntraTenantRbac({
    probeExchange: rbacProbe, premise, targetTenant: 'tenant-a',
    privilegedControlExchange: rbacById.get('owner_rotate')!, beforeReadExchange: rbacById.get('before')!,
    afterReadExchange: rbacById.get('after')!, readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90',
    readbackField: 'label', anonExchanges: [rbacById.get('denied')!],
    transcript: rbacEx.filter(e => e.exchangeId !== 'prb'),
  })
  const rbacGraph = buildFactGraphForCase(rbacTp, rbacSeq)
  const rbacShadow = [
    evaluateFactGraphPredicate(rbacGraph, { kind: 'public_access_veto', query: { probeExchangeId: 'prb', anchorExchangeId: 'before' } }),
    evaluateFactGraphPredicate(rbacGraph, {
      kind: 'control_before_probe',
      query: { controlExchangeId: 'owner_rotate', probeExchangeId: 'prb', expectPrivilegedControl: true, requireNamedPersona: true },
    }),
  ]
  assert.equal(rbacLegacy.confirmed && rbacShadow.every(o => o.ok), true, 'intra-tenant RBAC TP must stay confirmed under AND-shadowing')

  for (const fp of rbacCases.filter(c => c.side === 'fp')) {
    const g = buildFactGraphForCase(fp)
    assert.equal(g.integrity.ok, true)
    assert.equal(fp.expected.confirmed, false)
  }
})

test('C3b AND-shadowing: full composite & evaluateClaims parity corpus (0 FP flips, 0 TP losses)', () => {
  const corpus = loadCorpus().filter(c => isPinnable(c) && !TENANCY_CASE_RE.test(c.id) && !INTRA_RBAC_CASE_RE.test(c.id))
  let tpChecked = 0
  let fpChecked = 0
  for (const c of corpus) {
    const legacyConfirmed = c.paths.composite ? legacyCompositeConfirmed(c) : legacyClaimsConfirmed(c)
    const graph = buildFactGraphForCase(c)

    // Integrity + non-contradiction shadow predicate over every composite / evaluateClaims case:
    // a broken transcript or a confirmed finding whose probe is non-2xx on a pure HTTP read/write
    // would fail; here we AND-shadow `graph.integrity.ok` plus public-access-veto on private-object TPs.
    const shadowChecks: FactGraphPredicateQuery[] = []
    if (c.paths.composite && c.composite && !c.composite.singleHop) {
      const h2 = graph.exchangesById.get('hop2_prb')
      const h1 = graph.exchangesById.get('hop1_ex')
      const isPrivateAuthz = /^(?:bola|idor|bfla|dual_tenant_abac|privilege_escalation)$/i.test(c.composite.terminalVulnClass)
      if (h2 && h1 && isPrivateAuthz && !h2.isAnonymous) {
        shadowChecks.push({ kind: 'public_access_veto', query: { probeExchangeId: h2.exchangeId, anchorExchangeId: h1.exchangeId } })
      }
    }
    const shadowOk = graph.integrity.ok && shadowChecks.every(q => evaluateFactGraphPredicate(graph, q).ok)
    const andShadowed = legacyConfirmed && shadowOk

    assert.equal(andShadowed, c.expected.confirmed, `${c.side.toUpperCase()} ${c.id}: AND-shadow expected=${c.expected.confirmed}, legacy=${legacyConfirmed}, shadowOk=${shadowOk}`)
    if (c.side === 'tp') tpChecked += 1
    else fpChecked += 1
  }
  assert.ok(tpChecked >= 40, `expected >= 40 composite/claims TPs shadowed, got ${tpChecked}`)
  assert.ok(fpChecked >= 150, `expected >= 150 composite/claims FPs shadowed, got ${fpChecked}`)

  // Dedicated Cut C3b FP bypass case: queued job stub 200 + 403 control must fail both legacy and FactGraph substantive check
  const c3bCase = corpus.find(c => c.id === 'mk-c3b-shadow-helper-consolidation-fp')
  assert.ok(c3bCase, 'mk-c3b-shadow-helper-consolidation-fp corpus case must exist')
  const c3bGraph = buildFactGraphForCase(c3bCase)
  const c3bCtrl = c3bGraph.exchangesById.get('hop2_ctl')!
  const c3bProbe = c3bGraph.exchangesById.get('hop2_prb')!
  assert.equal(isHttpAuthDenied(c3bCtrl.status), true)
  assert.equal(isAuthDenied(c3bCtrl), true)
  assert.equal(isHttp2xx(c3bProbe.status), true)
  assert.equal(isSubstantiveSuccess(c3bProbe), false, 'queued job stub 200 must be rejected by isSubstantiveSuccess')
  assert.equal(legacyCompositeConfirmed(c3bCase), false)

  // Dedicated Cut C4a N2 FP bypass case: auth_bypass with 404 control + 200 probe must never pass isHttpAuthDenied or verifyReceipt
  const c4aCase = loadCorpus().find(c => c.id === 'mk-c4a-auth-bypass-404-control-fp')
  assert.ok(c4aCase, 'mk-c4a-auth-bypass-404-control-fp corpus case must exist')
  const c4aGraph = buildFactGraphForCase(c4aCase)
  const c4aCtrl = c4aGraph.exchangesById.get('ctl')!
  const c4aProbe = c4aGraph.exchangesById.get('prb')!
  assert.equal(isHttpAuthDenied(c4aCtrl.status), false, '404 control must NEVER satisfy isHttpAuthDenied')
  assert.equal(isAuthDenied(c4aCtrl), false, '404 control must NEVER satisfy isAuthDenied')
  assert.equal(isHttpDeniedOrNotFound(c4aCtrl.status), true, '404 control satisfies isHttpDeniedOrNotFound')
  assert.equal(isHttp2xx(c4aProbe.status), true)
  const c4aEntries: ReceiptTranscriptEntry[] = c4aCase.exchanges.map((ex, idx) => ({
    exchangeId: ex.id, seq: idx + 1, origin: ORIGIN, timestampMs: 1_700_000_000_000 + idx * 100,
    step: {
      id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
      status: ex.status, actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: parseJson(ex.body), body: ex.body, requestHeaders: ex.requestHeaders ?? {}, responseHeaders: ex.responseHeaders,
    },
  }))
  const c4aVerdict = verifyReceipt({
    vulnClass: 'auth_bypass', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/admin/audit-log' },
    exchangeIds: ['ctl', 'prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: '404 control paired with 200 probe',
  }, { entries: c4aEntries })
  assert.equal(c4aVerdict.confirmed, false, 'auth_bypass with 404 control must fail closed')
})

test('C3b consolidated pure helpers: exact boundary semantics exported from kernel facade', () => {
  for (const ok of [200, 201, 202, 204, 206, 299]) assert.equal(isHttp2xx(ok), true, `isHttp2xx(${ok})`)
  for (const bad of [0, -200, 100, 199, 300, 302, 400, 401, 403, 404, 500, Number.NaN, Number.POSITIVE_INFINITY, null, undefined]) {
    assert.equal(isHttp2xx(bad), false, `isHttp2xx(${String(bad)})`)
  }
  assert.equal(isHttpAuthDenied(401), true)
  assert.equal(isHttpAuthDenied(403), true)
  for (const other of [200, 302, 400, 404, 405, 409, 422, 500, null, undefined]) {
    assert.equal(isHttpAuthDenied(other), false, `isHttpAuthDenied(${String(other)})`)
  }
  for (const denied of [401, 403, 404]) assert.equal(isHttpDeniedOrNotFound(denied), true, `isHttpDeniedOrNotFound(${denied})`)
  for (const other of [200, 302, 400, 405, 410, 500, null, undefined]) {
    assert.equal(isHttpDeniedOrNotFound(other), false, `isHttpDeniedOrNotFound(${String(other)})`)
  }
})

test('C3b manifest registration & structural ratchets: all 5 fact-graph files registered and guards tightened', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  const expectedFactGraph = [
    'src/server/kernel/fact-graph/builder.ts',
    'src/server/kernel/fact-graph/index.ts',
    'src/server/kernel/fact-graph/predicates.ts',
    'src/server/kernel/fact-graph/text-codecs.ts',
    'src/server/kernel/fact-graph/types.ts',
  ]
  for (const rel of expectedFactGraph) {
    assert.equal(manifest.files.has(rel), true, `${rel} must be registered in scripts/kernel-manifest.json`)
  }
  const guards = runKernelGuards({ repoRoot: REPO_ROOT })
  assert.equal(guards.ok, true, `kernel guards failed: ${guards.violations.join('; ')}`)
  assert.ok(guards.totals.over35KB <= 18, `over35KB grew: ${guards.totals.over35KB}`)
  assert.ok(guards.totals.over160CharLines <= 1845, `over160CharLines grew: ${guards.totals.over160CharLines}`)
  assert.ok(guards.totals.is2xxCopies <= 2, `is2xxCopies must be <= 2, got ${guards.totals.is2xxCopies}`)
  assert.ok(guards.totals.deniedStatusCopies <= 7, `deniedStatusCopies must be <= 7, got ${guards.totals.deniedStatusCopies}`)
  for (const rel of expectedFactGraph) {
    const m = guards.files[rel]
    assert.ok(m, `missing metrics for ${rel}`)
    assert.ok(m.bytes <= 35 * 1024, `${rel} exceeded 35 KB: ${m.bytes}`)
    assert.equal(m.longLines, 0, `${rel} had >160-char lines: ${m.longLines}`)
  }
})
