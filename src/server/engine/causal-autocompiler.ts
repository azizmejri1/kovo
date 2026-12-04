/**
 * V9-A4 — Host Causal Chain Auto-Compiler (`ReplaySpec` DAG synthesizer).
 *
 * Compiles a run's recorded broker exchanges + capability nodes into a ready-to-execute,
 * schema-valid `http_chain` replay draft plus the matching typed causal DAG artifacts: ordered
 * hop descriptors (`hop_1..hop_N`), `CausalEdgeBinding[]` edges (`value_binding` /
 * `derived_crypto_binding`), a paired observed-or-synthesized denied control, pre/post mutation
 * readbacks for state-mutation terminals, a sealed-handle-only `kovo_verify` JS snippet, and
 * structured diagnostics.
 *
 * Hard invariants: zero dynamic `new RegExp(...)` and zero prose-regex parsing of prose fields
 * (typed records in, typed records out); zero benchmark literals; zero raw secret values in any
 * emitted artifact (raw material is scrubbed at normalization and replaced by sealed `cap:*`
 * handles); cycle-safe, depth-bounded (1..8) backwards provenance; deterministic output.
 */
import type { z } from 'zod'
import type { httpChainReplaySpecSchema } from '../../replay-spec.ts'
import type { CausalEdgeBinding } from '../composite-receipt.ts'
import { buildReplaySpec, buildSnippet, compareStr, pathAndQueryOf, selectStatefulPrerequisites } from './causal-autocompiler-emit.ts'
import { CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION, carriesAnonSyntheticSentinel, isAnonReplayPersona, isAnonSyntheticSentinelHeader } from './replay-header-policy.ts'
import { nextActionHeadersAgree, nextActionRequestBodiesAgree } from '../core/http/next-flight.ts'
import { decodeProtocolRequest, decodeProtocolResponse, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess, type DecodedRequest, type DecodedResponse } from '../protocol/index.ts'

// --- Constants (all literal; zero dynamic RegExp) ----------------------------
const DEFAULT_MAX_DEPTH = 8, MAX_WALK_DEPTH = 8
/** Graph-depth ceiling used only for ranking provenance depth (independent of the walk's hop bound). */
const RANKING_DEPTH_CEILING = 32
const SEALED_HANDLE_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/, HANDLE_UNSAFE_CHARS_RE = /[^A-Za-z0-9._:-]+/g
const PERSONA_HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/
const FORBIDDEN_HEADER_NAME_RE = /^(?:authorization|proxy-authorization|cookie)$/i, AUTHORIZATION_HEADER_RE = /^authorization$/i
const VERSION_SEGMENT_RE = /^v\d+$/i
const ID_SHAPED_SEGMENT_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,10}_[A-Za-z0-9_-]{4,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i
const JSON_PATH_RE = /^\$\.([A-Za-z0-9_.-]+)$/
const DENIED_CONTROL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const PRIVILEGED_ACTION_SEGMENTS: ReadonlySet<string> = new Set(('approve rebind transfer patch deploy release withdraw grant rotate revoke promote publish exec update delete remove accept confirm activate suspend reset assign merge move close cancel enable disable escalate impersonate unlock sign resend redeem settle finalize import sync push overwrite purge archive restore submit send').split(' '))
const MUTATING_TIERS: ReadonlySet<ImpactTier> = new Set(['privileged_state_mutation', 'resource_mutation'])

export interface DerivedCryptoBindingRecord { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[]; outputHandle: string; bindingLocation?: string }
export interface BrokerExchangeRecord {
  exchangeId: string; seq: number; timestamp?: number; origin: string; method: string; path: string; status: number
  query?: Record<string, string>; headers?: Record<string, string>; body?: unknown; personaId?: string
  consumedCapabilities?: string[]; mintedCapabilities?: string[]; derivedCryptoBindings?: DerivedCryptoBindingRecord[]
  responseJson?: unknown; isRaceBurst?: boolean; /** Exact host (broker) exchange id; threaded onto hops/terminal/control/readbacks so live verify resolves it exactly (no URL-prefix matching). */ hostExchangeId?: string
  /** Response headers/body (classification-only; never emitted) — lets bound Next.js Server Action denials pair as controls. */
  responseHeaders?: Record<string, string>; responseBody?: string
}
export interface CapabilityNodeRecord {
  capabilityId: string; handle?: string; kind?: string; mintedByExchangeId?: string; bindingLocation?: string; /** Extraction source on the minting hop: `$.json.path` or `header:<name>` (falls back to bindingLocation). */ sourceSelector?: string
  consumedByExchangeIds?: string[]; consumedByExchangeId?: string; secretValueForRedaction?: string
  derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }
}
export interface CausalChainCompileInput {
  brokerExchanges: BrokerExchangeRecord[]; capabilityNodes: CapabilityNodeRecord[]
  terminalExchangeId?: string; basePersonaId?: string
}
export interface CausalAutoCompilerOptions { maxDepth?: number }

export type ImpactTier = 'privileged_state_mutation' | 'resource_mutation' | 'read_disclosure' | 'intermediate'
/** The exact runtime `http_chain` replay spec type (`z.output` of Kovo's own zod schema). */
export type CompiledReplaySpec = z.output<typeof httpChainReplaySpecSchema>

export interface ReplayRequestDescriptor {
  origin: string; method: string; path: string; query?: Record<string, string>
  headers?: Record<string, string>; body?: unknown; personaId?: string
}
export interface CompiledHop {
  hopId: string; exchangeId: string; hostExchangeId?: string; seq: number; origin: string; method: string; path: string; status: number
  personaId?: string; consumedCapabilities: string[]; mintedCapabilities: string[]; derivations: DerivedCryptoBindingRecord[]
}
export interface TerminalCandidateRank { exchangeId: string; score: number; impactTier: ImpactTier; provenanceDepth: number; signals: string[] }
export interface ReadbackDescriptor { source: 'observed' | 'synthesized'; exchangeId?: string; hostExchangeId?: string; request: ReplayRequestDescriptor; expectedStatus: number[] }
export interface TerminalSelection {
  exchangeId: string; hostExchangeId?: string; origin: string; method: string; path: string; status: number; resourceFamily: string
  impactTier: ImpactTier; forced: boolean; elevatedFromReadExchangeId?: string; candidateRanking: TerminalCandidateRank[]
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
}
export type NextActionControlDenial = 'auth_redirect' | 'rsc_auth_denial'
export interface ControlDescriptor { source: 'observed' | 'synthesized'; exchangeId?: string; hostExchangeId?: string; observedStatus?: number; request: ReplayRequestDescriptor; expectedStatus: number[]; /** Set when the observed control is a same-`Next-Action` semantic denial (not a literal 401/403/404). */ nextActionDenial?: NextActionControlDenial; /** Set when the observed control is a structured protocol (GraphQL/tRPC/JSON-RPC) semantic denial. */ semanticDenialOutcome?: 'denied' | 'not_found' }
export interface CycleBreakRecord { atExchangeId: string; backEdgeToExchangeId: string; capabilityId: string }
export interface DepthTruncationRecord { atExchangeId: string; requestedDepth: number; capabilityId: string }
export interface CompileDiagnostics {
  maxDepth: number; cycleBreaks: CycleBreakRecord[]; depthTruncations: DepthTruncationRecord[]
  prunedExchangeCount: number; prunedExchangeIds: string[]; redactedSecretCount: number; droppedCredentialHeaders: string[]
}
export interface CompiledReplayDraft {
  replaySpec: CompiledReplaySpec; causalEdges: CausalEdgeBinding[]; hops: CompiledHop[]
  terminal: TerminalSelection; control: ControlDescriptor; kovoVerifySnippet: string; diagnostics: CompileDiagnostics
}

export type CausalAutoCompileErrorCode = 'invalid_input' | 'no_terminal_candidates' | 'invalid_replay_spec'
export class CausalAutoCompileError extends Error {
  readonly code: CausalAutoCompileErrorCode
  constructor(code: CausalAutoCompileErrorCode, message: string) {
    super(`[${code}] ${message}`); this.name = 'CausalAutoCompileError'; this.code = code
  }
}

interface CapInfo { handle: string; minterExchangeId?: string; derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }; bindingLocation?: string; sourceSelector?: string }
interface ConsumptionEntry { cap: CapInfo; edgeKind: 'value_binding' | 'derived_crypto_binding'; derivedHandle?: string; alg?: string }
interface EdgeDraft { fromExchangeId: string; toExchangeId: string; kind: 'value_binding' | 'derived_crypto_binding'; cap: CapInfo; derivedHandle?: string; alg?: string }
interface WalkResult { keptIds: Set<string>; edges: EdgeDraft[]; cycleBreaks: CycleBreakRecord[]; depthTruncations: DepthTruncationRecord[] }
interface HopRequestModel {
  origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown
  personaId?: string; extracts: Array<{ varName: string; from: 'header' | 'json'; selector: string }>
}
interface HopModel { hopId: string; exchange: BrokerExchangeRecord; consumed: ConsumptionEntry[]; mintedHandles: string[]; derivations: DerivedCryptoBindingRecord[]; request: HopRequestModel }
interface NormalizedRun {
  exchanges: BrokerExchangeRecord[]; byId: Map<string, BrokerExchangeRecord>; capsByHandle: Map<string, CapInfo>
  consumed: Map<string, ConsumptionEntry[]>; secretTable: Map<string, string>
  redactedSecretCount: number; droppedCredentialHeaders: string[]
}
const hostIdOf = (ex: Pick<BrokerExchangeRecord, 'hostExchangeId'>): { hostExchangeId?: string } => (typeof ex.hostExchangeId === 'string' && ex.hostExchangeId.length > 0 && ex.hostExchangeId.length <= 128 ? { hostExchangeId: ex.hostExchangeId } : {})
const chronologicalKey = (ex: Pick<BrokerExchangeRecord, 'seq' | 'timestamp' | 'exchangeId'>): string => `${String(ex.seq).padStart(12, '0')}:${String(ex.timestamp ?? ex.seq).padStart(16, '0')}:${ex.exchangeId}`
const is2xx = (status: number): boolean => status >= 200 && status < 300
const cloneJson = (value: unknown): unknown => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)))
const validPersona = (p: string | undefined): string | undefined => (typeof p === 'string' && PERSONA_HANDLE_RE.test(p) ? p : undefined)

function sealedHandleFor(node: CapabilityNodeRecord): string {
  const raw = typeof node.handle === 'string' && node.handle.trim().length > 0 ? node.handle.trim() : node.capabilityId
  const handle = SEALED_HANDLE_RE.test(raw) ? raw : `cap:${raw.replace(HANDLE_UNSAFE_CHARS_RE, '_')}`.slice(0, 184)
  if (!SEALED_HANDLE_RE.test(handle)) throw new CausalAutoCompileError('invalid_input', `Capability "${node.capabilityId}" has no representable sealed handle.`)
  return handle
}

function varNameForHandle(handle: string): string {
  let name = handle.replace(/^cap:/, '').replace(/[^A-Za-z0-9_]/g, '_').slice(0, 32)
  if (!/^[A-Za-z_]/.test(name)) name = `v_${name}`.slice(0, 32)
  return name.length > 0 ? name : 'v'
}

function resourceFamilyOf(path: string): string {
  const norm: string[] = []
  for (const seg of path.split('?')[0]!.toLowerCase().split('/').filter(s => s.length > 0)) {
    if (VERSION_SEGMENT_RE.test(seg)) norm.push(seg)
    else if (ID_SHAPED_SEGMENT_RE.test(seg) && (seg.length >= 4 || /^[a-z]\d{1,3}$/i.test(seg))) norm.push(':id')
    else norm.push(seg)
  }
  if (norm.length > 1 && PRIVILEGED_ACTION_SEGMENTS.has(norm[norm.length - 1]!)) norm.pop()
  return `/${norm.join('/')}`
}

function stripTrailingActionSegment(path: string): string {
  const segments = path.split('?')[0]!.split('/').filter(s => s.length > 0)
  if (segments.length > 1 && PRIVILEGED_ACTION_SEGMENTS.has(segments[segments.length - 1]!.toLowerCase())) segments.pop()
  return `/${segments.join('/')}`
}

function setJsonPath(body: unknown, fieldPath: string, value: string): Record<string, unknown> {
  const root = body && typeof body === 'object' && !Array.isArray(body) ? { ...(body as Record<string, unknown>) } : {}
  let cur: Record<string, unknown> = root
  const parts = fieldPath.split('.')
  for (let i = 0; i < parts.length - 1; i += 1) {
    const next = cur[parts[i]!]
    cur[parts[i]!] = next && typeof next === 'object' && !Array.isArray(next) ? { ...(next as Record<string, unknown>) } : {}
    cur = cur[parts[i]!] as Record<string, unknown>
  }
  cur[parts[parts.length - 1]!] = value
  return root
}

function deleteJsonPathLeaf(body: unknown, fieldPath: string): unknown {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return body
  const root = { ...(body as Record<string, unknown>) }, parts = fieldPath.split('.')
  let cur = root
  for (let i = 0; i < parts.length - 1; i += 1) {
    const next = cur[parts[i]!]
    if (!next || typeof next !== 'object' || Array.isArray(next)) return root
    cur[parts[i]!] = { ...(next as Record<string, unknown>) }; cur = cur[parts[i]!] as Record<string, unknown>
  }
  delete cur[parts[parts.length - 1]!]
  return root
}

// --- Input normalization, secret scrubbing, capability table ------------------
function scrubString(value: string, secretTable: Map<string, string>): { value: string; count: number } {
  let out = value, count = 0
  for (const [raw, handle] of [...secretTable.entries()].sort((a, b) => b[0].length - a[0].length)) {
    if (!out.includes(raw)) continue
    count += out.split(raw).length - 1; out = out.split(raw).join(handle)
  }
  return { value: out, count }
}

function scrubValue(value: unknown, secretTable: Map<string, string>, counter: { n: number }): unknown {
  if (typeof value === 'string') { const res = scrubString(value, secretTable); counter.n += res.count; return res.value }
  if (Array.isArray(value)) return value.map(v => scrubValue(v, secretTable, counter))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort(compareStr)) out[key] = scrubValue((value as Record<string, unknown>)[key], secretTable, counter)
    return out
  }
  return value
}

function filterValidExchangeRecords(exchanges: readonly BrokerExchangeRecord[], terminalExchangeId?: string): BrokerExchangeRecord[] {
  const seen = new Set<string>(), valid: BrokerExchangeRecord[] = []
  for (const ex of exchanges) {
    const idOk = typeof ex.exchangeId === 'string' && ex.exchangeId.length > 0 && ex.exchangeId.length <= 128
    if (!idOk) continue
    if (seen.has(ex.exchangeId)) throw new CausalAutoCompileError('invalid_input', `Exchange id must be a unique 1..128 char string (got "${String(ex.exchangeId)}").`)
    seen.add(ex.exchangeId)
    const ok = typeof ex.origin === 'string' && ex.origin.length > 0 && HTTP_METHODS.has(ex.method)
      && typeof ex.path === 'string' && ex.path.startsWith('/') && !ex.path.startsWith('//')
      && Number.isInteger(ex.status) && ex.status >= 100 && ex.status <= 599 && Number.isFinite(ex.seq)
    if (!ok) {
      if (terminalExchangeId !== undefined && ex.exchangeId === terminalExchangeId) throw new CausalAutoCompileError('invalid_input', `Exchange "${ex.exchangeId}" has an invalid origin, HTTP method, path, or status.`)
      continue
    }
    valid.push(ex)
  }
  if (exchanges.length > 0 && valid.length === 0) throw new CausalAutoCompileError('invalid_input', 'All recorded exchanges were malformed (invalid origin, HTTP method, path, or status).')
  return valid
}

function buildSecretTable(nodes: readonly CapabilityNodeRecord[]): Map<string, string> {
  const table = new Map<string, string>()
  for (const node of nodes) if (typeof node.secretValueForRedaction === 'string' && node.secretValueForRedaction.length >= 6) table.set(node.secretValueForRedaction, sealedHandleFor(node))
  return table
}

function buildCapTable(nodes: readonly CapabilityNodeRecord[], exchanges: readonly BrokerExchangeRecord[]): Map<string, CapInfo> {
  const capsByHandle = new Map<string, CapInfo>()
  const intern = (handle: string): CapInfo => { const hit = capsByHandle.get(handle); if (hit) return hit; const info: CapInfo = { handle }; capsByHandle.set(handle, info); return info }
  for (const node of [...nodes].sort((a, b) => compareStr(a.capabilityId, b.capabilityId))) {
    const info = intern(sealedHandleFor(node))
    if (typeof node.mintedByExchangeId === 'string') info.minterExchangeId = node.mintedByExchangeId
    if (typeof node.bindingLocation === 'string') info.bindingLocation = node.bindingLocation; if (typeof node.sourceSelector === 'string') info.sourceSelector = node.sourceSelector
    if (node.derivation) info.derivation = { ...node.derivation }
  }
  for (const ex of exchanges) {
    for (const minted of ex.mintedCapabilities ?? []) { const info = intern(minted); if (info.minterExchangeId === undefined) info.minterExchangeId = ex.exchangeId }
    for (const binding of ex.derivedCryptoBindings ?? []) {
      const info = intern(binding.outputHandle)
      if (info.minterExchangeId === undefined) info.minterExchangeId = ex.exchangeId
      info.derivation = { kind: binding.kind, alg: binding.alg, inputHandles: [...binding.inputHandles] }; if (binding.bindingLocation) info.bindingLocation = binding.bindingLocation
    }
  }
  return capsByHandle
}
function buildConsumptionIndex(exchanges: readonly BrokerExchangeRecord[], capsByHandle: Map<string, CapInfo>): Map<string, ConsumptionEntry[]> {
  const byExchange = new Map<string, Map<string, ConsumptionEntry>>()
  const ensureCap = (handle: string): CapInfo => { const hit = capsByHandle.get(handle); if (hit) return hit; const info: CapInfo = { handle }; capsByHandle.set(handle, info); return info }
  const add = (exchangeId: string, cap: CapInfo, edgeKind: ConsumptionEntry['edgeKind'], derivedHandle?: string, alg?: string): void => {
    const map = byExchange.get(exchangeId) ?? new Map<string, ConsumptionEntry>()
    const prev = map.get(cap.handle)
    if (!prev || (edgeKind === 'derived_crypto_binding' && prev.edgeKind !== 'derived_crypto_binding')) {
      map.set(cap.handle, { cap, edgeKind, ...(derivedHandle ? { derivedHandle } : {}), ...(alg ? { alg } : {}) })
    }
    byExchange.set(exchangeId, map)
  }
  for (const ex of exchanges) {
    for (const binding of ex.derivedCryptoBindings ?? []) for (const input of binding.inputHandles) add(ex.exchangeId, ensureCap(input), 'derived_crypto_binding', binding.outputHandle, binding.alg)
    for (const [handle, info] of [...capsByHandle.entries()].sort((a, b) => compareStr(a[0], b[0]))) if (info.minterExchangeId === ex.exchangeId && info.derivation) for (const input of info.derivation.inputHandles) add(ex.exchangeId, ensureCap(input), 'derived_crypto_binding', handle, info.derivation.alg)
    for (const handle of ex.consumedCapabilities ?? []) add(ex.exchangeId, ensureCap(handle), 'value_binding')
  }
  const out = new Map<string, ConsumptionEntry[]>()
  for (const [exchangeId, map] of byExchange) out.set(exchangeId, [...map.entries()].sort((a, b) => compareStr(a[0], b[0])).map(([, entry]) => entry))
  return out
}

function normalizeRun(input: CausalChainCompileInput): NormalizedRun {
  const validExchanges = filterValidExchangeRecords(input.brokerExchanges ?? [], input.terminalExchangeId)
  const exchanges = [...validExchanges].sort((a, b) => compareStr(chronologicalKey(a), chronologicalKey(b)))
  const nodes = input.capabilityNodes ?? [], secretTable = buildSecretTable(nodes), counter = { n: 0 }
  const scrubbed = exchanges.map(ex => {
    const pathRes = scrubString(ex.path, secretTable); counter.n += pathRes.count
    const headers = scrubValue(ex.headers, secretTable, counter) as Record<string, string> | undefined
    const query = scrubValue(ex.query, secretTable, counter) as Record<string, string> | undefined
    const body = scrubValue(ex.body, secretTable, counter)
    const responseJson = ex.responseJson !== undefined ? scrubValue(ex.responseJson, secretTable, counter) : undefined
    return { ...ex, path: pathRes.value, ...(headers !== undefined ? { headers } : {}), ...(query !== undefined ? { query } : {}), ...(body !== undefined ? { body } : {}), ...(responseJson !== undefined ? { responseJson } : {}) }
  })
  const capsByHandle = buildCapTable(nodes, scrubbed), byId = new Map(scrubbed.map(ex => [ex.exchangeId, ex]))
  if (input.terminalExchangeId !== undefined && !byId.has(input.terminalExchangeId)) throw new CausalAutoCompileError('invalid_input', `terminalExchangeId "${input.terminalExchangeId}" not found in brokerExchanges.`)
  return { exchanges: scrubbed, byId, capsByHandle, consumed: buildConsumptionIndex(scrubbed, capsByHandle), secretTable, redactedSecretCount: counter.n, droppedCredentialHeaders: [] }
}

// --- Backwards provenance walk (cycle-safe, depth-bounded) --------------------
const MAX_STATEFUL_PREREQS = 3

function walkProvenance(run: NormalizedRun, terminalId: string, maxDepth: number, basePersonaId?: string): WalkResult {
  const keptIds = new Set<string>(), edges: EdgeDraft[] = [], edgeKeys = new Set<string>()
  const cycleBreaks: CycleBreakRecord[] = [], depthTruncations: DepthTruncationRecord[] = [], active = new Set<string>()
  const truncatedIds = new Set<string>()
  const terminalPersonaId = run.byId.get(terminalId)?.personaId
  // C14-A: an anon header-presence sentinel terminal with no consumed capability is a self-contained 1-hop differential.
  const terminalEx = run.byId.get(terminalId), sentinelOnly = terminalEx !== undefined && carriesAnonSyntheticSentinel(terminalEx.headers, terminalEx.personaId) && (run.consumed.get(terminalId) ?? []).length === 0
  let prereqAdded = 0
  const walk = (exchangeId: string, depth: number): void => {
    if (active.has(exchangeId)) return
    keptIds.add(exchangeId), active.add(exchangeId)
    let walkedParent = false
    for (const entry of run.consumed.get(exchangeId) ?? []) {
      const minter = entry.cap.minterExchangeId
      if (!minter) continue
      walkedParent = true
      if (minter === exchangeId || active.has(minter)) { cycleBreaks.push({ atExchangeId: exchangeId, backEdgeToExchangeId: minter, capabilityId: entry.cap.handle }); continue }
      if (!keptIds.has(minter) && depth + 1 > maxDepth) { truncatedIds.add(minter); depthTruncations.push({ atExchangeId: exchangeId, requestedDepth: depth + 1, capabilityId: entry.cap.handle }); continue }
      const key = `${minter}>${exchangeId}:${entry.edgeKind}:${entry.cap.handle}`
      if (!edgeKeys.has(key)) { edgeKeys.add(key); edges.push({ fromExchangeId: minter, toExchangeId: exchangeId, kind: entry.edgeKind, cap: entry.cap, ...(entry.derivedHandle ? { derivedHandle: entry.derivedHandle } : {}), ...(entry.alg ? { alg: entry.alg } : {}) }) }
      if (!keptIds.has(minter)) walk(minter, depth + 1)
    }
    const ex = run.byId.get(exchangeId)
    if (ex && !sentinelOnly && depth + 1 <= maxDepth && prereqAdded < MAX_STATEFUL_PREREQS) {
      const excluded = new Set([...active, ...keptIds, ...truncatedIds])
      const prereqs = selectStatefulPrerequisites({
        exchanges: run.exchanges, target: ex, excluded, depth, maxCount: Math.min(MAX_STATEFUL_PREREQS - prereqAdded, maxDepth - depth),
        resourceFamilyOf, chronologicalKey, walkedParent, terminalPersonaId, basePersonaId,
      })
      for (const prereq of prereqs) {
        if (keptIds.has(prereq.exchangeId)) continue
        keptIds.add(prereq.exchangeId)
        prereqAdded += 1
        walk(prereq.exchangeId, depth + 1)
      }
    }
    active.delete(exchangeId)
  }
  walk(terminalId, 0)
  return { keptIds, edges, cycleBreaks, depthTruncations }
}

function orderHops(run: NormalizedRun, keptIds: Set<string>, edges: readonly EdgeDraft[]): string[] {
  const ids = run.exchanges.filter(ex => keptIds.has(ex.exchangeId)).map(ex => ex.exchangeId), idSet = new Set(ids)
  const inDegree = new Map(ids.map(id => [id, 0])), adjacency = new Map(ids.map(id => [id, [] as string[]]))
  for (const edge of edges) {
    if (!idSet.has(edge.fromExchangeId) || !idSet.has(edge.toExchangeId) || edge.fromExchangeId === edge.toExchangeId) continue
    adjacency.get(edge.fromExchangeId)!.push(edge.toExchangeId); inDegree.set(edge.toExchangeId, (inDegree.get(edge.toExchangeId) ?? 0) + 1)
  }
  const ordered: string[] = [], emitted = new Set<string>()
  const pickBest = (requireZeroInDegree: boolean): string | null => {
    let best: string | null = null
    for (const id of ids) if (!emitted.has(id) && (!requireZeroInDegree || (inDegree.get(id) ?? 0) === 0)) if (best === null || compareStr(chronologicalKey(run.byId.get(id)!), chronologicalKey(run.byId.get(best)!)) < 0) best = id
    return best
  }
  while (ordered.length < ids.length) {
    const next = pickBest(true) ?? pickBest(false)
    ordered.push(next!); emitted.add(next!)
    for (const follower of adjacency.get(next!) ?? []) inDegree.set(follower, (inDegree.get(follower) ?? 0) - 1)
  }
  return ordered
}

const TYPED_DENIAL_CODES: ReadonlySet<string> = new Set(['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'FORBIDDEN', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'NOT_AUTHORIZED', 'NOT_AUTHENTICATED', 'AUTH_REQUIRED', 'AUTHENTICATION_REQUIRED', 'LOGIN_REQUIRED', 'INSUFFICIENT_PERMISSIONS', 'SESSION_EXPIRED']), TYPED_NOT_FOUND_CODES: ReadonlySet<string> = new Set(['NOT_FOUND', 'RESOURCE_NOT_FOUND', 'NOTFOUND'])
const TYPED_DENIAL_NUMS: ReadonlySet<number> = new Set([401, 403, -32001, -32003]), TYPED_NOT_FOUND_NUMS: ReadonlySet<number> = new Set([404, 410, -32004]), STRUCT_PROTOCOLS: ReadonlySet<string> = new Set(['graphql', 'trpc', 'jsonrpc'])
const decodeBrokerReq = (ex: BrokerExchangeRecord): DecodedRequest => decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, query: ex.query, headers: ex.headers, body: ex.body })
const decodeBrokerRes = (ex: BrokerExchangeRecord, req?: DecodedRequest): DecodedResponse => decodeProtocolResponse(req ?? decodeBrokerReq(ex), { status: ex.status, headers: ex.responseHeaders, body: ex.responseBody, json: ex.responseJson })
const hasCapturedResp = (ex: BrokerExchangeRecord): boolean => ex.responseJson !== undefined || typeof ex.responseBody === 'string' || (ex.responseHeaders !== undefined && Object.keys(ex.responseHeaders).length > 0)
const isBrokerSuccess = (ex: BrokerExchangeRecord, req?: DecodedRequest): boolean => { if (!is2xx(ex.status)) return false; const r = req ?? decodeBrokerReq(ex); if (r.transport !== 'next-action' && !hasCapturedResp(ex)) return true; const d = decodeBrokerRes(ex, r); return r.transport === 'rest' ? !isSemanticDenial(d) : isSemanticSuccess(d) }
const brokerOpsAgree = (a: DecodedRequest, b: DecodedRequest): boolean => (a.transport !== 'rest' || b.transport !== 'rest') ? (a.transport === b.transport && a.operationKey === b.operationKey) : true
function hasTypedBrokerErrCode(ex: BrokerExchangeRecord, req: DecodedRequest, res: DecodedResponse): boolean {
  if (!STRUCT_PROTOCOLS.has(req.transport) || (res.outcome !== 'denied' && res.outcome !== 'not_found') || res.hasSubstantiveData) return false
  let parsed: unknown = ex.responseJson; if (parsed === undefined && typeof ex.responseBody === 'string' && /^[\[{]/.test(ex.responseBody.trim())) { try { parsed = JSON.parse(ex.responseBody) as unknown } catch { return false } }
  if (!parsed || typeof parsed !== 'object') return false
  const strSet = res.outcome === 'denied' ? TYPED_DENIAL_CODES : TYPED_NOT_FOUND_CODES, numSet = res.outcome === 'denied' ? TYPED_DENIAL_NUMS : TYPED_NOT_FOUND_NUMS
  const matchErr = (err: unknown): boolean => { if (!err || typeof err !== 'object' || Array.isArray(err)) return false; const o = err as Record<string, unknown>; if (o.json && typeof o.json === 'object' && !Array.isArray(o.json)) return matchErr(o.json); const ext = o.extensions && typeof o.extensions === 'object' && !Array.isArray(o.extensions) ? o.extensions as Record<string, unknown> : undefined, data = o.data && typeof o.data === 'object' && !Array.isArray(o.data) ? o.data as Record<string, unknown> : undefined, extHttp = ext?.http && typeof ext.http === 'object' && !Array.isArray(ext.http) ? ext.http as Record<string, unknown> : undefined; return [ext?.code, data?.code, o.code, o.type, data?.httpStatus, ext?.status, extHttp?.status, o.status, o.statusCode].some(v => (typeof v === 'number' && numSet.has(v)) || (typeof v === 'string' && ((/^\d{3}$/.test(v.trim()) && numSet.has(Number(v.trim()))) || strSet.has(v.trim().toUpperCase().replace(/[\s-]+/g, '_'))))) }
  const items = Array.isArray(parsed) ? parsed : [parsed]
  return req.transport === 'graphql' ? items.some(it => Boolean(it && typeof it === 'object' && !Array.isArray(it) && Array.isArray((it as Record<string, unknown>).errors) && ((it as Record<string, unknown>).errors as unknown[]).some(matchErr))) : items.some(it => Boolean(it && typeof it === 'object' && !Array.isArray(it) && matchErr((it as Record<string, unknown>).error)))
}

function classifyExchange(ex: BrokerExchangeRecord): { tier: ImpactTier; mutating: boolean; privilegedSegment: boolean; scimRoute: boolean } {
  const segments = ex.path.split('?')[0]!.toLowerCase().split('/').filter(s => s.length > 0)
  const dReq = decodeBrokerReq(ex), isRead = isProtocolReadOperation(dReq)
  const mutating = !isRead && MUTATING_METHODS.has(ex.method)
  const privilegedSegment = segments.some(seg => PRIVILEGED_ACTION_SEGMENTS.has(seg)), scimRoute = segments.includes('scim')
  let tier: ImpactTier = 'intermediate'
  if (mutating && (privilegedSegment || scimRoute)) tier = 'privileged_state_mutation'
  else if (mutating) tier = 'resource_mutation'
  else if (isRead || READ_METHODS.has(ex.method)) tier = 'read_disclosure'
  return { tier, mutating, privilegedSegment, scimRoute }
}

function provenanceDepthsOf(run: NormalizedRun): Map<string, number> {
  const memo = new Map<string, number>()
  const depthOf = (exchangeId: string, onPath: Set<string>): number => {
    const hit = memo.get(exchangeId)
    if (hit !== undefined) return hit
    if (onPath.has(exchangeId)) return 0
    onPath.add(exchangeId)
    let depth = 0
    for (const entry of run.consumed.get(exchangeId) ?? []) {
      const minter = entry.cap.minterExchangeId
      if (minter && minter !== exchangeId) depth = Math.max(depth, 1 + depthOf(minter, onPath))
      if (depth >= RANKING_DEPTH_CEILING) { depth = RANKING_DEPTH_CEILING; break }
    }
    onPath.delete(exchangeId), memo.set(exchangeId, depth)
    return depth
  }
  for (const ex of run.exchanges) depthOf(ex.exchangeId, new Set<string>())
  return memo
}
function rankTerminalCandidates(run: NormalizedRun): TerminalCandidateRank[] {
  const depths = provenanceDepthsOf(run)
  const familyDeniedControl = (candidate: BrokerExchangeRecord): boolean => { const cReq = decodeBrokerReq(candidate); return run.exchanges.some(ex => { if (ex.origin !== candidate.origin || ex.method !== candidate.method || ex.seq >= candidate.seq || ex.exchangeId === candidate.exchangeId) return false; const eReq = decodeBrokerReq(ex); if (!brokerOpsAgree(eReq, cReq) || (cReq.transport === 'rest' && resourceFamilyOf(ex.path) !== resourceFamilyOf(candidate.path))) return false; if (DENIED_CONTROL_STATUSES.has(ex.status)) return true; const eRes = decodeBrokerRes(ex, eReq); return eReq.transport !== 'rest' && (eRes.outcome === 'denied' || eRes.outcome === 'not_found') && !eRes.hasSubstantiveData }) }
  const familyReadCompetition = (candidate: BrokerExchangeRecord): boolean => {
    const candidateCaps = new Set((run.consumed.get(candidate.exchangeId) ?? []).map(entry => entry.cap.handle))
    return run.exchanges.some(ex => ex.exchangeId !== candidate.exchangeId && isBrokerSuccess(ex) && isProtocolReadOperation(decodeBrokerReq(ex)) &&
      resourceFamilyOf(ex.path) === resourceFamilyOf(candidate.path) && (run.consumed.get(ex.exchangeId) ?? []).some(entry => candidateCaps.has(entry.cap.handle)))
  }
  const ranks: TerminalCandidateRank[] = []
  for (const ex of run.exchanges) {
    const consumed = run.consumed.get(ex.exchangeId) ?? []
    if (consumed.length === 0 || !isBrokerSuccess(ex)) continue
    const cls = classifyExchange(ex), signals: string[] = ['success_2xx'], depth = depths.get(ex.exchangeId) ?? 0
    let score = 0
    if (cls.tier === 'privileged_state_mutation') { score += 40; signals.push('privileged_state_mutation') }
    else if (cls.tier === 'resource_mutation') { score += 25; signals.push('resource_mutation') }
    else if (cls.tier === 'read_disclosure') { score += 5; signals.push('read_disclosure') }
    if (cls.privilegedSegment) { score += 15; signals.push('privileged_action_segment') }
    if (cls.scimRoute) { score += 15; signals.push('scim_route') }
    if (cls.mutating) signals.push('mutating_method')
    if (depth > 0) { score += Math.min(24, 2 * depth); signals.push(`capability_provenance_depth:${depth}`) }
    if (consumed.some(entry => entry.cap.derivation || entry.edgeKind === 'derived_crypto_binding')) { score += 8; signals.push('crypto_derivation_input') }
    if (familyDeniedControl(ex)) { score += 6; signals.push('observed_denied_control') }
    if (cls.mutating && familyReadCompetition(ex)) { score += 6; signals.push('same_family_read_competition') }
    ranks.push({ exchangeId: ex.exchangeId, score, impactTier: cls.tier, provenanceDepth: depth, signals })
  }
  if (ranks.length === 0) {
    const multi = new Set(run.exchanges.map(e => validPersona(e.personaId)).filter((p): p is string => p !== undefined && !isAnonHandle(p))).size >= 2
    for (const ex of run.exchanges) {
      const p = validPersona(ex.personaId)
      if (!p || isAnonHandle(p) || !isBrokerSuccess(ex)) continue
      const cls = classifyExchange(ex), signals: string[] = ['success_2xx', 'authenticated_persona_fallback']
      let score = cls.tier === 'privileged_state_mutation' ? 20 : cls.tier === 'resource_mutation' ? 12 : cls.tier === 'read_disclosure' ? 3 : 1
      if (cls.privilegedSegment) { score += 8; signals.push('privileged_action_segment') }
      if (cls.scimRoute) { score += 8; signals.push('scim_route') }
      if (familyDeniedControl(ex)) { score += 10; signals.push('observed_denied_control') }
      if (multi) { score += 6; signals.push('multi_persona_transcript') }
      ranks.push({ exchangeId: ex.exchangeId, score, impactTier: cls.tier, provenanceDepth: 0, signals })
    }
    return ranks.sort((a, b) => b.score - a.score || compareStr(chronologicalKey(run.byId.get(b.exchangeId)!), chronologicalKey(run.byId.get(a.exchangeId)!)))
  }
  return ranks.sort((a, b) => b.score - a.score || b.provenanceDepth - a.provenanceDepth || compareStr(chronologicalKey(run.byId.get(a.exchangeId)!), chronologicalKey(run.byId.get(b.exchangeId)!)))
}

/**
 * Drop credential headers from a compiled replay request. C14-A: the exact synthetic invalid-Bearer sentinel is KEPT (canonicalized)
 * on an anonymous hop (`sentinelPersona` = the hop's raw persona; `null` = never keep, e.g. the no-header differential control).
 */
function cleanRequestHeaders(run: NormalizedRun, exchangeId: string, headers: Record<string, string> | undefined, stripCapabilityValues: boolean, sentinelPersona: string | undefined | null): Record<string, string> {
  const out: Record<string, string> = {}
  for (const name of Object.keys(headers ?? {}).sort(compareStr)) {
    const value = (headers ?? {})[name]!
    if (FORBIDDEN_HEADER_NAME_RE.test(name)) {
      if (sentinelPersona !== null && isAnonSyntheticSentinelHeader(name, value, sentinelPersona)) { out[name] = CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION; continue }
      run.droppedCredentialHeaders.push(`${exchangeId}:${name}`); continue
    }
    if (stripCapabilityValues && value.includes('cap:')) continue
    out[name] = value
  }
  return out
}

const isAnonHandle = (p?: string): boolean => !p || p === 'anon' || p === 'anonymous'

function nextActionRequestBodyView(body: unknown): { json: unknown; raw: string | undefined } {
  if (body === undefined || body === null) return { json: undefined, raw: undefined }
  if (typeof body !== 'string') return { json: body, raw: JSON.stringify(body) }
  const t = body.trim()
  if (!t.startsWith('[') && !t.startsWith('{')) return { json: undefined, raw: body }
  try { return { json: JSON.parse(t) as unknown, raw: body } } catch { return { json: undefined, raw: body } }
}
/** Unified semantic-denial pairing (Next-Action Flight/redirect + GraphQL/tRPC/JSON-RPC typed error envelopes). */
function protocolControlDenialOf(
  ex: BrokerExchangeRecord, terminal: BrokerExchangeRecord, termReq: DecodedRequest, termRes: DecodedResponse,
): { nextActionDenial?: NextActionControlDenial; semanticDenialOutcome?: 'denied' | 'not_found' } | undefined {
  if (termReq.transport === 'rest' || !isSemanticSuccess(termRes)) return undefined
  const exReq = decodeBrokerReq(ex)
  if (!nextActionHeadersAgree(ex.headers, terminal.headers) || !brokerOpsAgree(exReq, termReq)) return undefined
  const exRes = decodeBrokerRes(ex, exReq)
  if (termReq.transport === 'next-action') {
    const c = nextActionRequestBodyView(ex.body), t = nextActionRequestBodyView(terminal.body)
    if (!nextActionRequestBodiesAgree(c.json, c.raw, t.json, t.raw)) return undefined
    return exRes.outcome === 'denied' && (exRes.denialReason === 'auth_redirect' || exRes.denialReason === 'rsc_auth_denial') ? { nextActionDenial: exRes.denialReason } : undefined
  }
  if (!hasCapturedResp(ex) || !hasTypedBrokerErrCode(ex, exReq, exRes)) return undefined
  return { semanticDenialOutcome: exRes.outcome as 'denied' | 'not_found' }
}

function pairControl(run: NormalizedRun, terminal: BrokerExchangeRecord, keptIds: Set<string>, chainCaps: Set<string>, basePersonaId: string | undefined): ControlDescriptor {
  const family = resourceFamilyOf(terminal.path), termReq = decodeBrokerReq(terminal), termRes = decodeBrokerRes(terminal, termReq)
  const termPersona = validPersona(terminal.personaId)
  const termConsumesChainCap = (run.consumed.get(terminal.exchangeId) ?? []).some(entry => entry.cap.minterExchangeId !== undefined)
  const requireSameActor = !termConsumesChainCap && termPersona !== undefined && !isAnonHandle(termPersona)
  const sentinelTerminal = carriesAnonSyntheticSentinel(terminal.headers, terminal.personaId)
  const preferredPersona = requireSameActor || sentinelTerminal ? termPersona : (validPersona(basePersonaId) ?? termPersona)
  const semanticDenials = new Map<string, { nextActionDenial?: NextActionControlDenial; semanticDenialOutcome?: 'denied' | 'not_found' }>()
  for (const ex of run.exchanges) {
    const denial = DENIED_CONTROL_STATUSES.has(ex.status) ? undefined : protocolControlDenialOf(ex, terminal, termReq, termRes)
    if (denial !== undefined) semanticDenials.set(ex.exchangeId, denial)
  }
  const candidates = run.exchanges.filter(ex => (DENIED_CONTROL_STATUSES.has(ex.status) || semanticDenials.has(ex.exchangeId)) && nextActionHeadersAgree(ex.headers, terminal.headers) && brokerOpsAgree(decodeBrokerReq(ex), termReq) && ex.origin === terminal.origin && ex.method === terminal.method &&
    resourceFamilyOf(ex.path) === family && ex.seq < terminal.seq && ex.exchangeId !== terminal.exchangeId && !keptIds.has(ex.exchangeId) &&
    !(run.consumed.get(ex.exchangeId) ?? []).some(entry => chainCaps.has(entry.cap.handle)) &&
    (!requireSameActor || validPersona(ex.personaId) === termPersona || (isAnonHandle(ex.personaId) && !carriesAnonSyntheticSentinel(ex.headers, ex.personaId))) &&
    (!sentinelTerminal || (isAnonReplayPersona(ex.personaId) && !carriesAnonSyntheticSentinel(ex.headers, ex.personaId))))
  candidates.sort((a, b) => Number(validPersona(b.personaId) === preferredPersona) - Number(validPersona(a.personaId) === preferredPersona) || compareStr(chronologicalKey(a), chronologicalKey(b)))
  const observed = candidates[0]
  const observedRequest = (ex: BrokerExchangeRecord): ReplayRequestDescriptor => ({ origin: ex.origin, method: ex.method, path: ex.path, query: ex.query ? { ...ex.query } : undefined, headers: cleanRequestHeaders(run, ex.exchangeId, ex.headers, false, ex.personaId), body: cloneJson(ex.body), personaId: validPersona(ex.personaId) })
  if (observed !== undefined) {
    const sem = semanticDenials.get(observed.exchangeId)
    return { source: 'observed', exchangeId: observed.exchangeId, ...hostIdOf(observed), observedStatus: observed.status, request: observedRequest(observed), expectedStatus: sem !== undefined ? [observed.status] : [401, 403, 404], ...(sem?.nextActionDenial !== undefined ? { nextActionDenial: sem.nextActionDenial } : {}), ...(sem?.semanticDenialOutcome !== undefined ? { semanticDenialOutcome: sem.semanticDenialOutcome } : {}) }
  }
  let body = cloneJson(terminal.body)
  for (const entry of run.consumed.get(terminal.exchangeId) ?? []) {
    const location = entry.cap.bindingLocation
    if (location !== undefined && JSON_PATH_RE.test(location)) body = deleteJsonPathLeaf(body, JSON_PATH_RE.exec(location)![1]!)
  }
  const derivedHdrs = new Set((terminal.derivedCryptoBindings ?? []).map(b => b.bindingLocation).filter((l): l is string => typeof l === 'string' && l.startsWith('header:')).map(l => l.slice(7).toLowerCase()))
  const ctrlHeaders = cleanRequestHeaders(run, terminal.exchangeId, terminal.headers, true, null)
  for (const name of Object.keys(ctrlHeaders)) if (derivedHdrs.has(name.toLowerCase())) delete ctrlHeaders[name]
  const qIdx = terminal.path.indexOf('?')
  let ctrlPath = qIdx >= 0 ? terminal.path.slice(0, qIdx) : terminal.path
  if (qIdx >= 0) {
    const kept = [...new URLSearchParams(terminal.path.slice(qIdx + 1)).entries()].filter(([, v]) => !v.includes('cap:'))
    if (kept.length > 0) ctrlPath = `${ctrlPath}?${kept.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')}`
  }
  const ctrlQueryEntries = Object.entries(terminal.query ?? {}).filter(([, v]) => !v.includes('cap:'))
  const ctrlQuery = ctrlQueryEntries.length > 0 ? Object.fromEntries(ctrlQueryEntries) : undefined
  return {
    source: 'synthesized', expectedStatus: [401, 403, 404],
    request: { origin: terminal.origin, method: terminal.method, path: ctrlPath, ...(ctrlQuery ? { query: ctrlQuery } : {}), headers: ctrlHeaders, body, personaId: preferredPersona },
  }
}
function attachReadbacks(run: NormalizedRun, terminal: BrokerExchangeRecord, keptIds: Set<string>, control: ControlDescriptor): { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor } {
  const family = resourceFamilyOf(terminal.path)
  const match = (before: boolean): BrokerExchangeRecord | undefined => run.exchanges
    .filter(ex => { const exReq = decodeBrokerReq(ex); return isBrokerSuccess(ex, exReq) && isProtocolReadOperation(exReq) && ex.origin === terminal.origin && resourceFamilyOf(ex.path) === family && !keptIds.has(ex.exchangeId) && ex.exchangeId !== control.exchangeId && ex.exchangeId !== terminal.exchangeId && (before ? ex.seq < terminal.seq : ex.seq > terminal.seq) })
    .sort((a, b) => (before ? compareStr(chronologicalKey(b), chronologicalKey(a)) : compareStr(chronologicalKey(a), chronologicalKey(b))))[0]
  const observedDescriptor = (ex: BrokerExchangeRecord): ReadbackDescriptor => ({
    source: 'observed', exchangeId: ex.exchangeId, ...hostIdOf(ex), expectedStatus: [200],
    request: { origin: ex.origin, method: ex.method, path: ex.path, query: ex.query ? { ...ex.query } : undefined, headers: cleanRequestHeaders(run, ex.exchangeId, ex.headers, false, ex.personaId), body: cloneJson(ex.body), personaId: validPersona(ex.personaId) },
  })
  const synthesize = (): ReadbackDescriptor => ({
    source: 'synthesized', expectedStatus: [200],
    request: { origin: terminal.origin, method: 'GET', path: stripTrailingActionSegment(terminal.path), headers: cleanRequestHeaders(run, terminal.exchangeId, terminal.headers, false, terminal.personaId), personaId: validPersona(terminal.personaId) },
  })
  const pre = match(true), post = match(false)
  return { preMutation: pre !== undefined ? observedDescriptor(pre) : synthesize(), postMutation: post !== undefined ? observedDescriptor(post) : synthesize() }
}

function buildHopRequestModel(run: NormalizedRun, exchange: BrokerExchangeRecord, consumed: ConsumptionEntry[], authBoundHandles: Set<string>): HopRequestModel {
  const headers = cleanRequestHeaders(run, exchange.exchangeId, exchange.headers, false, exchange.personaId)
  let body = cloneJson(exchange.body)
  const query = exchange.query ? { ...exchange.query } : undefined
  let mergedQuery: Record<string, string> | undefined = query
  for (const entry of consumed) {
    const location = entry.cap.bindingLocation
    if (!location || location === 'signing_key' || location === 'path' || location === 'url') continue
    if (AUTHORIZATION_HEADER_RE.test(location) || location.toLowerCase() === 'header:authorization') { authBoundHandles.add(entry.cap.handle); headers['Authorization'] = `Bearer {{${varNameForHandle(entry.cap.handle)}}}`; continue }
    if (JSON_PATH_RE.test(location)) { body = setJsonPath(body, JSON_PATH_RE.exec(location)![1]!, entry.cap.handle); continue }
    if (location.startsWith('query:')) {
      const qk = location.slice(6).trim()
      if (qk) { mergedQuery = { ...(mergedQuery ?? {}), [qk]: entry.cap.handle } }
      continue
    }
    if (location.startsWith('header:')) {
      if (entry.edgeKind === 'derived_crypto_binding') continue
      const hk = location.slice(7).trim()
      if (hk) headers[hk] = entry.cap.handle
      continue
    }
    headers[location] = entry.cap.handle
  }
  return { origin: exchange.origin, method: exchange.method, pathAndQuery: pathAndQueryOf(exchange.path, mergedQuery), headers, body, personaId: validPersona(exchange.personaId), extracts: [] }
}

function assignExtracts(run: NormalizedRun, hops: readonly HopModel[], authBoundHandles: Set<string>): void {
  if (authBoundHandles.size === 0) return
  for (const hop of hops) {
    for (const handle of hop.mintedHandles) {
      if (!authBoundHandles.has(handle)) continue
      const cap = run.capsByHandle.get(handle), src = cap?.sourceSelector, location = src ?? cap?.bindingLocation, varName = varNameForHandle(handle)
      if (location) hop.request.extracts.push(location.startsWith('header:') ? { varName, from: 'header', selector: location.slice(7) } : { varName, from: (src !== undefined ? location.startsWith('$') : JSON_PATH_RE.test(location)) ? 'json' : 'header', selector: location })
    }
    hop.request.extracts.sort((a, b) => compareStr(a.varName, b.varName))
  }
}

function findPrecedingRaceBurst(run: NormalizedRun, readEx: BrokerExchangeRecord): { raceEx: BrokerExchangeRecord; concurrency: number } | null {
  if (!isProtocolReadOperation(decodeBrokerReq(readEx)) || !isBrokerSuccess(readEx)) return null
  const idx = run.exchanges.findIndex(e => e.exchangeId === readEx.exchangeId)
  if (idx <= 0) return null
  let lastMut: BrokerExchangeRecord | undefined
  for (let i = idx - 1; i >= 0; i -= 1) {
    const cand = run.exchanges[i]!, candReq = decodeBrokerReq(cand)
    if (isProtocolReadOperation(candReq)) continue
    if (MUTATING_METHODS.has(cand.method) && isBrokerSuccess(cand, candReq)) lastMut = cand
    break
  }
  if (!lastMut) return null
  const sibs = run.exchanges.slice(0, idx).filter(e =>
    e.origin === lastMut!.origin && e.method === lastMut!.method && e.path === lastMut!.path
    && is2xx(e.status) && (e.personaId === lastMut!.personaId || !e.personaId || !lastMut!.personaId),
  )
  if (!lastMut.isRaceBurst && sibs.length < 2) return null
  return { raceEx: lastMut, concurrency: Math.max(2, Math.min(10, sibs.length)) }
}

function hopInterpolatesValueBinding(hop: HopModel, cap: CapInfo, authBoundHandles: ReadonlySet<string>): boolean {
  if (cap.bindingLocation === 'signing_key') return false
  if (authBoundHandles.has(cap.handle)) return true
  const encHandle = encodeURIComponent(cap.handle)
  if (hop.request.pathAndQuery.includes(cap.handle) || hop.request.pathAndQuery.includes(encHandle)) return true
  if (Object.values(hop.request.headers).some(v => v.includes(cap.handle))) return true
  if (hop.request.body !== undefined) {
    try {
      const text = typeof hop.request.body === 'string' ? hop.request.body : JSON.stringify(hop.request.body)
      if (text.includes(cap.handle)) return true
    } catch { /* ignore */ }
  }
  // If bindingLocation is omitted, buildSnippet injects `{ capability: { handle } }` ONLY when this cap owns the primary slot.
  if (cap.bindingLocation === undefined) {
    const nonSign = hop.consumed.filter(c => c.cap.bindingLocation !== 'signing_key')
    const hasAuthPrimary = nonSign.some(c => c.cap.bindingLocation !== undefined && (AUTHORIZATION_HEADER_RE.test(c.cap.bindingLocation) || c.cap.bindingLocation.toLowerCase() === 'header:authorization'))
    const firstUndef = nonSign.find(c => c.cap.bindingLocation === undefined)
    return !hasAuthPrimary && firstUndef?.cap.handle === cap.handle && firstUndef.edgeKind === 'value_binding'
  }
  return false
}

function extractLiteralEntityId(ex: BrokerExchangeRecord): string | undefined {
  const segs = ex.path.split('?')[0]!.split('/').filter(s => s.length >= 4 && !VERSION_SEGMENT_RE.test(s) && ID_SHAPED_SEGMENT_RE.test(s) && !s.startsWith('cap:'))
  return segs[0]
}

function appendExplicitStateTransitionEdges(hops: readonly HopModel[], causalEdges: CausalEdgeBinding[], control: ControlDescriptor): void {
  if (hops.length < 2 || control.source !== 'observed' || !control.exchangeId) return
  const termHop = hops[hops.length - 1]!
  const revAdj = new Map<string, string[]>()
  const edgeKeys = new Set(causalEdges.map(e => `${e.fromHopId}>${e.toHopId}:${e.kind}`))
  for (const e of causalEdges) {
    const list = revAdj.get(e.toHopId) ?? []
    list.push(e.fromHopId)
    revAdj.set(e.toHopId, list)
  }
  const reachesTerm = (): Set<string> => {
    const seen = new Set<string>([termHop.hopId]), q = [termHop.hopId]
    while (q.length > 0) for (const p of revAdj.get(q.shift()!) ?? []) if (!seen.has(p)) { seen.add(p); q.push(p) }
    return seen
  }
  const ctrlPersona = validPersona(control.request.personaId)
  let reach = reachesTerm()
  for (let i = hops.length - 2; i >= 0; i -= 1) {
    const fromHop = hops[i]!
    if (reach.has(fromHop.hopId) || isProtocolReadOperation(decodeBrokerReq(fromHop.exchange)) || !MUTATING_METHODS.has(fromHop.exchange.method) || !isBrokerSuccess(fromHop.exchange)) continue
    const fromEnt = extractLiteralEntityId(fromHop.exchange)
    const fromPersona = validPersona(fromHop.exchange.personaId)
    for (let j = i + 1; j < hops.length; j += 1) {
      const toHop = hops[j]!
      if (!reach.has(toHop.hopId)) continue
      const toPersona = validPersona(toHop.exchange.personaId)
      const toUsesCap = toHop.consumed.some(c => c.cap.minterExchangeId !== undefined)
      if (!toUsesCap && toPersona && !isAnonHandle(toPersona) && ctrlPersona !== toPersona) continue
      const toEnt = extractLiteralEntityId(toHop.exchange)
      const sharedEnt = fromEnt && toEnt && fromEnt === toEnt ? fromEnt : undefined
      const sameActor = Boolean(fromPersona && toPersona && !isAnonHandle(toPersona) && fromPersona === toPersona)
      const entityId = sharedEnt ?? (sameActor ? (fromEnt ?? toEnt ?? toPersona) : undefined)
      if (!entityId) continue
      const key = `${fromHop.hopId}>${toHop.hopId}:state_transition_binding`
      if (edgeKeys.has(key)) continue
      edgeKeys.add(key)
      causalEdges.push({ kind: 'state_transition_binding', fromHopId: fromHop.hopId, toHopId: toHop.hopId, entityId, ablationExchangeIds: [control.exchangeId] })
      const list = revAdj.get(toHop.hopId) ?? []
      list.push(fromHop.hopId)
      revAdj.set(toHop.hopId, list)
      reach = reachesTerm()
      break
    }
  }
}

// --- Orchestration -------------------------------------------------------------
function compileCausalDraft(input: CausalChainCompileInput, maxDepth: number): CompiledReplayDraft {
  const run = normalizeRun(input)
  const ranking = rankTerminalCandidates(run)
  const forced = input.terminalExchangeId !== undefined
  if (!forced && ranking.length === 0) throw new CausalAutoCompileError('no_terminal_candidates', 'No 2xx capability-consuming exchange is available as a terminal candidate.')
  let terminalEx = forced ? run.byId.get(input.terminalExchangeId!)! : run.byId.get(ranking[0]!.exchangeId)!
  let pivotedReadbackEx: BrokerExchangeRecord | undefined
  let raceConcurrency = 0
  if (forced) {
    const racePivot = findPrecedingRaceBurst(run, terminalEx)
    if (racePivot) {
      pivotedReadbackEx = terminalEx
      terminalEx = racePivot.raceEx
      raceConcurrency = racePivot.concurrency
    }
  }
  if (raceConcurrency === 0 && MUTATING_METHODS.has(terminalEx.method) && is2xx(terminalEx.status)) {
    const sibs = run.exchanges.filter(e =>
      e.origin === terminalEx.origin && e.method === terminalEx.method && e.path === terminalEx.path && is2xx(e.status),
    )
    if (terminalEx.isRaceBurst === true || sibs.length >= 2) raceConcurrency = Math.max(2, Math.min(10, sibs.length))
  }
  const walk = walkProvenance(run, terminalEx.exchangeId, maxDepth, input.basePersonaId)
  const hopIds = orderHops(run, walk.keptIds, walk.edges)
  const hopIdByExchange = new Map(hopIds.map((id, i) => [id, `hop_${i + 1}`]))
  const chainCaps = new Set<string>()
  for (const id of walk.keptIds) {
    for (const entry of run.consumed.get(id) ?? []) chainCaps.add(entry.cap.handle)
    for (const [handle, info] of run.capsByHandle) if (info.minterExchangeId === id) chainCaps.add(handle)
  }
  const authBoundHandles = new Set<string>()
  const mintedHandlesOf = (exchangeId: string): string[] => {
    const ex = run.byId.get(exchangeId)!, handles = new Set<string>([...(ex.mintedCapabilities ?? []), ...(ex.derivedCryptoBindings ?? []).map(b => b.outputHandle)])
    for (const [handle, info] of run.capsByHandle) if (info.minterExchangeId === exchangeId) handles.add(handle)
    return [...handles].sort(compareStr)
  }
  const derivationsOf = (exchangeId: string): DerivedCryptoBindingRecord[] => {
    const ex = run.byId.get(exchangeId)!, out = new Map<string, DerivedCryptoBindingRecord>(ex.derivedCryptoBindings?.map(b => [b.outputHandle, { ...b }]) ?? [])
    for (const handle of mintedHandlesOf(exchangeId)) {
      const info = run.capsByHandle.get(handle)
      if (info?.derivation !== undefined && !out.has(handle)) out.set(handle, { kind: info.derivation.kind, alg: info.derivation.alg, inputHandles: [...info.derivation.inputHandles], outputHandle: handle, ...(info.bindingLocation ? { bindingLocation: info.bindingLocation } : {}) })
    }
    return [...out.values()].sort((a, b) => compareStr(a.outputHandle, b.outputHandle))
  }
  const hops: HopModel[] = hopIds.map((exchangeId, i) => {
    const ex = run.byId.get(exchangeId)!, consumed = run.consumed.get(exchangeId) ?? []
    return { hopId: `hop_${i + 1}`, exchange: ex, consumed, mintedHandles: mintedHandlesOf(exchangeId), derivations: derivationsOf(exchangeId), request: buildHopRequestModel(run, ex, consumed, authBoundHandles) }
  })
  assignExtracts(run, hops, authBoundHandles)
  const control = pairControl(run, terminalEx, walk.keptIds, chainCaps, input.basePersonaId)
  const terminalClass = classifyExchange(terminalEx)
  const mutating = MUTATING_TIERS.has(terminalClass.tier)
  let readbacks = mutating ? attachReadbacks(run, terminalEx, walk.keptIds, control) : {}
  if (pivotedReadbackEx) {
    const obsRb: ReadbackDescriptor = {
      source: 'observed', exchangeId: pivotedReadbackEx.exchangeId, ...hostIdOf(pivotedReadbackEx), expectedStatus: [200],
      request: {
        origin: pivotedReadbackEx.origin, method: pivotedReadbackEx.method, path: pivotedReadbackEx.path,
        query: pivotedReadbackEx.query ? { ...pivotedReadbackEx.query } : undefined,
        headers: cleanRequestHeaders(run, pivotedReadbackEx.exchangeId, pivotedReadbackEx.headers, false, pivotedReadbackEx.personaId),
        body: cloneJson(pivotedReadbackEx.body), personaId: validPersona(pivotedReadbackEx.personaId),
      },
    }
    readbacks = { preMutation: obsRb, postMutation: obsRb }
  }
  let elevatedFromReadExchangeId: string | undefined
  if (mutating) {
    elevatedFromReadExchangeId = run.exchanges
      .filter(ex => { const exReq = decodeBrokerReq(ex); return isBrokerSuccess(ex, exReq) && isProtocolReadOperation(exReq) && ex.exchangeId !== terminalEx.exchangeId && !walk.keptIds.has(ex.exchangeId) && ex.exchangeId !== control.exchangeId && (run.consumed.get(ex.exchangeId) ?? []).some(entry => chainCaps.has(entry.cap.handle)) })
      .sort((a, b) => compareStr(chronologicalKey(a), chronologicalKey(b)))[0]?.exchangeId
  }
  const hopByExchangeId = new Map(hops.map(h => [h.exchange.exchangeId, h]))
  const causalEdges: CausalEdgeBinding[] = []
  for (const edge of walk.edges) {
    if (edge.kind === 'derived_crypto_binding') {
      causalEdges.push({ kind: 'derived_crypto_binding' as const, fromHopId: hopIdByExchange.get(edge.fromExchangeId)!, toHopId: hopIdByExchange.get(edge.toExchangeId)!, sourceCapabilityId: edge.cap.handle, ...(edge.derivedHandle ? { derivedCapabilityId: edge.derivedHandle } : {}), ...(edge.alg ? { alg: edge.alg } : {}) })
      continue
    }
    const toHop = hopByExchangeId.get(edge.toExchangeId)
    if (!toHop || !hopInterpolatesValueBinding(toHop, edge.cap, authBoundHandles)) continue
    causalEdges.push({ kind: 'value_binding' as const, fromHopId: hopIdByExchange.get(edge.fromExchangeId)!, toHopId: hopIdByExchange.get(edge.toExchangeId)!, capabilityHandle: edge.cap.handle, sourceExchangeId: edge.fromExchangeId, targetExchangeId: edge.toExchangeId })
  }
  appendExplicitStateTransitionEdges(hops, causalEdges, control)
  const terminal: TerminalSelection = {
    exchangeId: terminalEx.exchangeId, ...hostIdOf(terminalEx), origin: terminalEx.origin, method: terminalEx.method, path: terminalEx.path, status: terminalEx.status,
    resourceFamily: resourceFamilyOf(terminalEx.path), impactTier: terminalClass.tier, forced,
    ...(elevatedFromReadExchangeId !== undefined ? { elevatedFromReadExchangeId } : {}), candidateRanking: ranking, readbacks,
  }
  const replaySpec = buildReplaySpec({ terminal, control, hops, readbacks, onInvalidSpec: msg => new CausalAutoCompileError('invalid_replay_spec', msg) })
  const referenced = new Set(walk.keptIds)
  if (control.exchangeId !== undefined) referenced.add(control.exchangeId)
  for (const rb of [readbacks.preMutation, readbacks.postMutation]) if (rb?.exchangeId !== undefined) referenced.add(rb.exchangeId)
  if (elevatedFromReadExchangeId !== undefined) referenced.add(elevatedFromReadExchangeId)
  const prunedExchangeIds = run.exchanges.map(ex => ex.exchangeId).filter(id => !referenced.has(id)).sort(compareStr)
  const diagnostics: CompileDiagnostics = {
    maxDepth,
    cycleBreaks: walk.cycleBreaks.sort((a, b) => compareStr(chronologicalKey(run.byId.get(a.atExchangeId)!), chronologicalKey(run.byId.get(b.atExchangeId)!)) || compareStr(a.capabilityId, b.capabilityId)),
    depthTruncations: walk.depthTruncations, prunedExchangeCount: prunedExchangeIds.length, prunedExchangeIds,
    redactedSecretCount: run.redactedSecretCount, droppedCredentialHeaders: run.droppedCredentialHeaders.slice(0, 16),
  }
  const compiledHops: CompiledHop[] = hops.map(hop => ({
    hopId: hop.hopId, exchangeId: hop.exchange.exchangeId, ...hostIdOf(hop.exchange), seq: hop.exchange.seq, origin: hop.exchange.origin, method: hop.exchange.method,
    path: hop.exchange.path, status: hop.exchange.status, ...(hop.exchange.personaId !== undefined ? { personaId: hop.exchange.personaId } : {}),
    consumedCapabilities: hop.consumed.map(entry => entry.cap.handle), mintedCapabilities: hop.mintedHandles, derivations: hop.derivations,
  }))
  const rbExId = readbacks.postMutation?.exchangeId ?? readbacks.preMutation?.exchangeId
  const readbackResponseJson = (rbExId ? run.byId.get(rbExId)?.responseJson : undefined) ?? pivotedReadbackEx?.responseJson
  return {
    replaySpec, causalEdges, hops: compiledHops, terminal, control,
    kovoVerifySnippet: buildSnippet({ capsByHandle: run.capsByHandle, hops, hopIdByExchange, control, readbacks, title: replaySpec.title, raceConcurrency, readbackResponseJson, allExchanges: run.exchanges }), diagnostics,
  }
}

export class CausalChainAutoCompiler {
  readonly maxDepth: number
  constructor(options: CausalAutoCompilerOptions = {}) {
    const requested = options.maxDepth
    this.maxDepth = typeof requested === 'number' && Number.isFinite(requested) ? Math.min(MAX_WALK_DEPTH, Math.max(1, Math.floor(requested))) : DEFAULT_MAX_DEPTH
  }
  compile(input: CausalChainCompileInput): CompiledReplayDraft { return compileCausalDraft(input, this.maxDepth) }
}
export function compileCausalReplayDraft(input: CausalChainCompileInput, options: CausalAutoCompilerOptions = {}): CompiledReplayDraft { return new CausalChainAutoCompiler(options).compile(input) }
