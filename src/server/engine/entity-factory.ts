/**
 * Council 11 (Wave 1A) — run-scoped `RunEntityFactory` + `RunCanaryRegistry` (defensive control-vs-variant setup).
 *
 * The factory is a join view over the run's `PersonaObjectLedger` (who owns which ids), its `WireTemplateCatalog`
 * (observed create exemplars), and Stage 0.5 `CanaryDagNode`s (world seeds). It mints benign canary entities for a
 * proof plan and binds them as immutable `BoundEntityHandle`s:
 *
 *   - Protocol-neutral wire: every create request is decoded into a `BidirectionalSlotCodec` `SlotTree` (REST JSON, tRPC,
 *     Next-Action Flight, GraphQL variables / inline args, form-urlencoded, multipart text parts), patched via `patchSlot`
 *     and re-encoded with its exact framing. JSON-template recipes keep JSON-pointer `canarySlot`s (the `EntityRecipe`
 *     contract); non-JSON exemplars carry a factory-private encoded `wireBody` + protocol `wireHeaders` and codec slot paths.
 *   - Canary slot by ROUND-TRIP REFLECTION EQUALITY, never by field name: a mutable string body leaf (or query JSON /
 *     GraphQL arg leaf) is the slot iff the value placed there echoes verbatim in the create response or its readback.
 *     Discovery order: attested slot (single send) -> one multi-slot reflection probe (a distinct host-minted canary per
 *     candidate leaf) -> per-leaf probes, all bounded by `MAX_ECHO_LEAVES` sends.
 *   - Entity id structurally: opaque-id scalars beside the echoing object (or new same-origin `Location` segments) that
 *     were not present in the request and are not already known to the ledger.
 *   - Parent FKs by VALUE EQUALITY against ledger `resourceId`s: any SlotTree leaf (path segment, query, JSON / GraphQL /
 *     form / multipart body) equal to a ledger id owned by another persona is rebound to the minting persona's own entity of
 *     that kind (minted recursively when absent; bounded depth, cycle guard).
 *   - Success is SEMANTIC (Invariant I3): a 2xx whose protocol envelope is an error (GraphQL `errors[]`, tRPC `error`, ...)
 *     is never a create nor a list baseline. 2xx and 301/302/303/307/308 `Location` + readback: `anchorExchangeId ===
 *     createExchangeId` ALWAYS; the readback exchange is recorded separately as `readbackExchangeId`.
 *   - A Flash `mintSpec` (`{{canary}}` placeholder) is an untrusted hint: it is used once and cached as a recipe only
 *     after a live 2xx/3xx create attested the canary echo.
 *
 * All traffic is `arm: 'setup'`, sent as the minting persona, to allowed origins only. The registry is keyed by run and
 * drained by `registerRunDisposer`; Stage 0.5 seeds are registered with `scope: 'world_seed'` and are visible to a proof
 * plan only when the plan explicitly references them (they never shadow a plan's own `victim_baseline_id` reads).
 */
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/index.ts'
import { BidirectionalSlotCodec, type SlotNode, type SlotTree, type WireEnvelopeOutput } from '../protocol/slot-codec.ts'
import { isOpaqueResourceId } from '../resource-harvest.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type {
  BaselineHandle, BoundEntityHandle, CanaryDagNode, EntityPurpose, EntityRecipe, ProofOperationRef, ScopedProofLedger,
  WorldSetupResponse, WorldSetupTransport,
} from './engine-types.ts'
import { inferEntityKindFromPath, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RedactedBodySkeleton, WireExemplar, WireProtocolHeaders, WireTemplateCatalog } from './wire-template-catalog.ts'

// kovo-cap: physical:ECHO_REFLECTION_REQUESTS — bounds create sends spent discovering one recipe's canary slot and
// readback sends spent attesting candidate entity ids per mint (setup-traffic request budget, never a frontier draw).
export const MAX_ECHO_LEAVES = 16
const MAX_PARENT_FK_DEPTH = 4
const MAX_LEAF_WALK_DEPTH = 12
const MAX_PARSE_BYTES = 256 * 1024
export const WORLD_SEED_PLAN_ID = 'world_seed'
const CANARY_PLACEHOLDER = '{{canary}}'
const ID_PLACEHOLDER = '{id}'
const CREATE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT'])
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const PARAM_SEG_RE = /^(?:\{[^}]+\}|:[A-Za-z_]\w*|\[[^\]]+\])$/
const FORM_PLACEHOLDER = 'kovo'
const MULTIPART_BOUNDARY = 'kovoEntityFactoryBoundary'
const QUERY_CANARY_TARGETS: ReadonlySet<string> = new Set(['query_json', 'query_graphql_inline_arg'])
const FLIGHT_MEDIA = Object.freeze({ 'content-type': 'text/x-component' })
// @syntactic-regex: wire-grammar — React Flight row prefix (`<hex id>:`) on every non-empty line of an RSC payload.
const FLIGHT_ROW_RE = /^[0-9a-f]{1,8}:/i
/** Protocol framing headers a replayed create must carry verbatim (never credentials). */
const PROTOCOL_HEADER_NAMES: readonly string[] = ['content-type', 'next-action', 'x-trpc-source', 'apollo-require-preflight']
const codec = new BidirectionalSlotCodec()

export type EntityMintFailureCode =
  | 'no_recipe' | 'origin_out_of_scope' | 'parent_fk_cycle' | 'parent_fk_depth' | 'parent_unmaterialized'
  | 'no_canary_slot' | 'create_failed' | 'canary_unattested' | 'no_resource_id' | 'registry_conflict'
export interface EntityMintFailure { readonly ok: false; readonly reasonCode: EntityMintFailureCode; readonly status?: number; readonly requests: number }
export type EntityMintOutcome = { readonly ok: true; readonly handle: BoundEntityHandle; readonly requests: number } | EntityMintFailure
export type BaselineFailureCode = 'origin_out_of_scope' | 'list_failed' | 'no_isolated_id'
export type BaselineOutcome = { readonly ok: true; readonly baseline: BaselineHandle } | { readonly ok: false; readonly reasonCode: BaselineFailureCode; readonly status?: number }

/** Untrusted Flash hint: literal create op whose JSON `body` carries the `{{canary}}` placeholder in the intended slot. */
export interface FlashMintSpec {
  readonly entityKind: string; readonly origin: string; readonly method: string; readonly path: string; readonly body: string
  readonly contentType?: string; readonly readbackPath?: string
}
/** A live create observed elsewhere in the run (host-private raw text; used only for passive echo equality). */
export interface ObservedCreate {
  readonly origin: string; readonly method: string; readonly path: string; readonly status: number
  readonly requestBody?: string; readonly responseBody?: string; readonly readbackBody?: string
  readonly contentType?: string; readonly entityKind?: string; readonly readbackPath?: string
}
export interface RunEntityFactoryDeps {
  readonly ledger: PersonaObjectLedger
  readonly transport: WorldSetupTransport
  readonly allowedOrigins: readonly string[]
  readonly catalog?: WireTemplateCatalog | null
  /** Host canary mint (defaults to the run mint-ledger `kovo_tc_` minter). */
  readonly mintCanary?: (persona: string, purpose: EntityPurpose) => string
}
/**
 * Static create-operation spec derived host-side from a schema / source route (REST POST, SDL Mutation, tRPC mutation,
 * Next.js Server Action): the encoded wire body + protocol framing headers. Unattested until a live create echoes a canary.
 */
export interface StaticCreateRecipe {
  readonly origin: string; readonly method: string; readonly path: string; readonly body: string
  readonly contentType?: string; readonly protocolHeaders?: Readonly<Record<string, string>>
  readonly entityKind?: string; readonly readbackPath?: string
}
/** Per-call I/O override: a witness round routes setup sends + canary mints through its own isolated recorder / ledger. */
export interface EntityMintIo {
  readonly transport?: WorldSetupTransport
  readonly mintCanary?: (persona: string, purpose: EntityPurpose) => string
}
export interface EntityFactoryCounters {
  readonly 'fixture.recipes_learned': number
  readonly 'fixture.mints_ok': number
  readonly 'fixture.mints_failed': number
}

/**
 * Factory-private recipe extension (structurally still an `EntityRecipe`, so spreads / registry round-trips keep it).
 * Non-JSON creates (GraphQL / form / multipart) carry their encoded wire text in `wireBody` and leave `bodyTemplate`
 * unset, so JSON-pointer consumers of `EntityRecipe` stay inert on them; `canarySlot` is then a codec slot path.
 */
interface WireRecipe extends EntityRecipe {
  readonly wireBody?: string
  /** Protocol headers replayed on every create send (`next-action`, `x-trpc-source`, `apollo-require-preflight`). */
  readonly wireHeaders?: Readonly<Record<string, string>>
}
/** A list / readback operation as forwarded to the transport (body + headers verbatim; Invariant I3 checked on reply). */
export interface FactoryListOperation extends ProofOperationRef {
  readonly entityKind?: string
  readonly body?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface WireRequest {
  readonly method: string; readonly path: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string
}
interface SentRequest { readonly tree: SlotTree; readonly wire: WireEnvelopeOutput }
interface JsonLeaf { readonly pointer: string; readonly parent: string; readonly value: string | number; readonly inArray: boolean }
interface BoundRequest { readonly tree: SlotTree; readonly readbackPath?: string; readonly fkValues: ReadonlySet<string> }
interface Binding { readonly canary: string; readonly slot: string; readonly entityId: string; readonly readbackExchangeId?: string; readonly createHasEchoJson: boolean }
interface MintCtx {
  readonly persona: string; readonly purpose: EntityPurpose; readonly planId: string; readonly chain: readonly string[]; requests: number
  readonly io?: EntityMintIo
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const ok2xx = (s: number): boolean => s >= 200 && s < 300
const lower = (s: string): string => s.trim().toLowerCase()
const escPtr = (k: string): string => k.replace(/~/g, '~0').replace(/\//g, '~1')
const unescPtr = (k: string): string => k.replace(/~1/g, '/').replace(/~0/g, '~')
const parentPtr = (p: string): string => p.slice(0, Math.max(0, p.lastIndexOf('/')))
const pathOnly = (p: string): string => p.split('?')[0]!.split('#')[0]!
const pathSegs = (p: string): string[] => pathOnly(p).split('/').filter(Boolean)
const kindOf = (raw: string): string => inferEntityKindFromPath(`/${raw}`)
const fail = (reasonCode: EntityMintFailureCode, requests: number, status?: number): EntityMintFailure =>
  ({ ok: false, reasonCode, requests, ...(status !== undefined ? { status } : {}) })

function parseJson(text: string | undefined): unknown {
  if (!text || text.length > MAX_PARSE_BYTES) return undefined
  try { return JSON.parse(text) as unknown } catch { return parseFlight(text) } // non-JSON bodies are expected (HTML / empty)
}

/** Next.js Server Action responses are React Flight rows (`0:{...}`): decode them so action creates bind like JSON ones. */
function parseFlight(text: string): unknown {
  const rows = text.split(/\r?\n/).filter(Boolean)
  return rows.length > 0 && rows.every(l => FLIGHT_ROW_RE.test(l)) ? extractNextActionFlightData(FLIGHT_MEDIA, text) : undefined
}

/** Lossless Plane-1 create frame -> wire recipe: verbatim body + protocol framing headers (credentials never captured). */
function recipeFromFrame(f: CapturedWireFrame, all: readonly CapturedWireFrame[]): WireRecipe | null {
  const method = f.method.toUpperCase(), body = f.rawRequestBody
  if (!CREATE_METHODS.has(method) || !body || f.requestBodyTruncated || f.pathTruncated) return null
  if (!(ok2xx(f.status) || REDIRECT_STATUSES.has(f.status))) return null
  // Create shape: the response (or Location) names an entity id the request did not carry (updates echo their own id).
  const sent = `${f.pathAndQuery}\n${body}`
  if (!f.entityIds.some(id => !sent.includes(id))) return null
  const hash = f.operationKey.indexOf('#')
  const entityKind = inferEntityKindFromPath(f.pathTemplate, hash >= 0 ? f.operationKey.slice(hash + 1) : undefined)
  const headers: Record<string, string> = {}
  for (const name of PROTOCOL_HEADER_NAMES) { const v = headerOf(f.requestHeaders, name); if (v) headers[name] = v }
  const { 'content-type': contentType, ...wireHeaders } = headers
  const createSegs = pathSegs(f.pathTemplate)
  const child = all.find(r => r.method === 'GET' && r.origin === f.origin && ok2xx(r.status) && (() => {
    const segs = pathSegs(r.pathTemplate)
    return segs.length === createSegs.length + 1 && PARAM_SEG_RE.test(segs.at(-1)!) && createSegs.every((s, i) => s === segs[i])
  })())
  return {
    entityKind, origin: lower(f.origin), method, path: f.pathAndQuery, source: 'observed_create', wireBody: body,
    ...(contentType ? { contentType } : {}), ...(Object.keys(wireHeaders).length > 0 ? { wireHeaders } : {}),
    ...(child ? { readbackPath: `${pathOnly(f.pathAndQuery).replace(/\/+$/, '')}/${ID_PLACEHOLDER}` } : {}),
    ...passiveCanarySlot(f.rawRequestBody, f.rawResponseBody, headers, method, f.pathAndQuery),
  }
}

function recipeFromStatic(spec: StaticCreateRecipe): WireRecipe | null {
  const method = spec.method.trim().toUpperCase()
  if (!CREATE_METHODS.has(method) || !spec.body) return null
  const wireHeaders = Object.fromEntries(Object.entries(spec.protocolHeaders ?? {}).filter(([k]) => lower(k) !== 'content-type'
    && PROTOCOL_HEADER_NAMES.includes(lower(k))).map(([k, v]) => [lower(k), v]))
  const opId = decodeProtocolRequest({
    origin: spec.origin, method, path: spec.path, body: spec.body,
    headers: { ...wireHeaders, ...(spec.contentType ? { 'content-type': spec.contentType } : {}) },
  }).opId
  return {
    entityKind: spec.entityKind ? kindOf(spec.entityKind) : inferEntityKindFromPath(pathOnly(spec.path), opId),
    origin: lower(spec.origin), method, path: spec.path, source: 'explicit', wireBody: spec.body,
    contentType: spec.contentType ?? 'application/json', ...(Object.keys(wireHeaders).length > 0 ? { wireHeaders } : {}),
    ...(spec.readbackPath ? { readbackPath: spec.readbackPath } : {}),
  }
}

/** Passive reflection: the codec slot whose recorded request value echoes verbatim in the recorded create response. */
function passiveCanarySlot(
  reqBody: string | null, resBody: string | null, headers: Readonly<Record<string, string>>, method: string, path: string,
): { canarySlot?: string } {
  if (!reqBody || !resBody) return {}
  const tree = codec.decode({ method, path, headers, body: reqBody })
  const echoed = new Set(jsonLeaves(parseJson(resBody)).map(l => String(l.value)))
  const leaf = tree.leaves.find(l => isCanaryLeaf(tree, l) && String(l.value).length >= 3 && echoed.has(String(l.value)))
  return leaf ? { canarySlot: leaf.path } : {}
}

/** Every string / finite-number leaf with its JSON pointer (bounded depth). */
function jsonLeaves(root: unknown): JsonLeaf[] {
  const out: JsonLeaf[] = []
  const walk = (node: unknown, ptr: string, depth: number, inArray: boolean): void => {
    if (depth > MAX_LEAF_WALK_DEPTH || node === null || typeof node !== 'object') return
    const arr = Array.isArray(node)
    const entries: Array<[string, unknown]> = arr ? node.map((v, i): [string, unknown] => [String(i), v]) : Object.entries(node)
    for (const [k, v] of entries) {
      const p = `${ptr}/${escPtr(k)}`
      if (typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))) out.push({ pointer: p, parent: ptr, value: v, inArray: inArray || arr })
      else walk(v, p, depth + 1, inArray || arr)
    }
  }
  walk(root, '', 0, false)
  return out
}

function setPointer(root: unknown, pointer: string, value: unknown): unknown {
  const clone = structuredClone(root) as unknown
  const keys = pointer.split('/').map(unescPtr)
  keys.shift()
  let cur: unknown = clone
  for (let i = 0; i < keys.length - 1; i += 1) cur = (cur as Record<string, unknown>)[keys[i]!]
  if (cur !== null && typeof cur === 'object' && keys.length > 0) (cur as Record<string, unknown>)[keys[keys.length - 1]!] = value
  return clone
}

/** Rebuild a sendable body template from a redacted wire skeleton (placeholders -> neutral literals; redactions dropped). */
function templateFromShape(node: unknown): unknown {
  if (typeof node === 'string') {
    if (node === '<number>') return 1
    if (node === '<boolean>') return false
    return node.startsWith('[redacted') || node === '<nested>' || node === '<unknown>' ? undefined : node
  }
  if (Array.isArray(node)) return node.map(templateFromShape).filter(v => v !== undefined)
  if (isRecord(node)) {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node)) { const t = templateFromShape(v); if (t !== undefined) out[k] = t }
    return out
  }
  return node ?? null
}

function headerOf(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name && v.trim()) return v.trim()
  return undefined
}

/** Decode a recipe's create request into a `SlotTree` (JSON templates are serialized exactly as the legacy JSON send). */
function requestTree(recipe: WireRecipe): SlotTree {
  const body = recipe.wireBody ?? (recipe.bodyTemplate !== undefined ? JSON.stringify(recipe.bodyTemplate) : undefined)
  const headers = { ...(body !== undefined ? { 'content-type': recipe.contentType ?? 'application/json' } : {}), ...recipe.wireHeaders }
  return codec.decode({ method: recipe.method, path: recipe.path, headers, ...(body !== undefined ? { body } : {}) })
}

const scalarText = (l: SlotNode): string | undefined =>
  typeof l.value === 'string' || (typeof l.value === 'number' && Number.isFinite(l.value)) ? String(l.value) : undefined

/** Candidate canary leaf: mutable string in the body, or inside query JSON / GraphQL inline args (never path / plain query). */
function isCanaryLeaf(tree: SlotTree, l: SlotNode): boolean {
  if (!l.mutable || typeof l.value !== 'string' || l.meta?.flightSentinel === true) return false
  return l.location === 'body' || QUERY_CANARY_TARGETS.has(tree.framing.targets.get(l.path)?.kind ?? '')
}

/** Recipe-facing slot id: a JSON pointer for JSON-template recipes (the `EntityRecipe.canarySlot` contract), else the slot path. */
function slotId(tree: SlotTree, l: SlotNode, jsonPointers: boolean): string {
  const t = tree.framing.targets.get(l.path)
  return jsonPointers && t?.kind === 'body_json' ? t.jsonPath.map(k => `/${escPtr(String(k))}`).join('') : l.path
}

/** Invariant I3: success is the protocol's semantic outcome (a 2xx GraphQL `errors[]` / tRPC `error` envelope is a failure). */
function semanticOk(origin: string, req: WireRequest, res: WorldSetupResponse): boolean {
  if (!ok2xx(res.status)) return false
  const reqBody = req.body !== undefined ? { body: req.body } : {}, resBody = res.bodyText !== undefined ? { body: res.bodyText } : {}
  const decoded = decodeProtocolRequest({ origin, method: req.method, path: req.path, headers: req.headers ?? {}, ...reqBody })
  return decodeProtocolResponse(decoded, { status: res.status, headers: res.headers ?? {}, ...resBody }).outcome === 'ok'
}

function protocolHeadersOf(h: WireProtocolHeaders): Record<string, string> | undefined {
  const out: Record<string, string> = {
    ...(h.nextAction ? { 'next-action': h.nextAction } : {}), ...(h.xTrpcSource ? { 'x-trpc-source': h.xTrpcSource } : {}),
    ...(h.apolloRequirePreflight ? { 'apollo-require-preflight': h.apolloRequirePreflight } : {}),
  }
  return Object.keys(out).length > 0 ? out : undefined
}

/** Sendable create body per skeleton kind: JSON-shaped kinds keep a JSON template; GraphQL / form / multipart ride as wire text. */
type ExemplarBody = Pick<WireRecipe, 'bodyTemplate' | 'wireBody' | 'contentType'>
function exemplarBody(sk: RedactedBodySkeleton, ct: string | undefined): ExemplarBody | null {
  if (sk.kind === 'json' || sk.kind === 'trpc' || sk.kind === 'next_action') {
    return sk.jsonShape === undefined ? null : { bodyTemplate: templateFromShape(sk.jsonShape), ...(ct ? { contentType: ct } : {}) }
  }
  if (sk.kind === 'graphql') {
    if (!sk.graphqlQuery) return null
    const variables = sk.variablesShape ? { variables: templateFromShape(sk.variablesShape) } : {}
    const op = sk.graphqlOperationName ? { operationName: sk.graphqlOperationName } : {}
    return { wireBody: JSON.stringify({ query: sk.graphqlQuery, ...op, ...variables }), contentType: 'application/json' }
  }
  const fields = sk.kind === 'form' ? sk.formFields ?? [] : []
  if (fields.length === 0) return null
  if ((ct ?? '').toLowerCase().includes('multipart/form-data')) {
    const parts = fields.map(n => `--${MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${FORM_PLACEHOLDER}\r\n`)
    const contentType = `multipart/form-data; boundary=${MULTIPART_BOUNDARY}`
    return { wireBody: `${parts.join('')}--${MULTIPART_BOUNDARY}--\r\n`, contentType }
  }
  const wireBody = fields.map(n => `${encodeURIComponent(n)}=${FORM_PLACEHOLDER}`).join('&')
  return { wireBody, contentType: 'application/x-www-form-urlencoded' }
}

/** Multiplexed exemplars (GraphQL/tRPC/JSON-RPC) carry their canonical `opId` after `#` in `operationKey`. */
function exemplarKind(ex: WireExemplar): string {
  const hash = ex.operationKey?.indexOf('#') ?? -1
  const opId = hash >= 0 ? ex.operationKey!.slice(hash + 1) : undefined
  return inferEntityKindFromPath(ex.pathTemplate, opId)
}

function recipeFromExemplar(ex: WireExemplar, all: readonly WireExemplar[]): WireRecipe | null {
  const sk = ex.redactedBodySkeleton
  if (!CREATE_METHODS.has(ex.method) || !(ok2xx(ex.responseStatus) || REDIRECT_STATUSES.has(ex.responseStatus))) return null
  const wire = sk ? exemplarBody(sk, ex.protocolHeaders.contentType) : null
  if (!sk || !wire) return null
  const wireHeaders = protocolHeadersOf(ex.protocolHeaders)
  const createSegs = pathSegs(ex.pathTemplate)
  const hasChildRead = all.some(r => r.method === 'GET' && r.origin === ex.origin && ok2xx(r.responseStatus) && (() => {
    const segs = pathSegs(r.pathTemplate)
    return segs.length === createSegs.length + 1 && PARAM_SEG_RE.test(segs[segs.length - 1]!) && createSegs.every((s, i) => s === segs[i])
  })())
  const base = pathOnly(ex.path).replace(/\/+$/, '')
  return {
    entityKind: exemplarKind(ex), origin: ex.origin, method: ex.method, path: ex.path, source: 'wire_exemplar', ...wire,
    ...(wireHeaders ? { wireHeaders } : {}), ...(hasChildRead ? { readbackPath: `${base}/${ID_PLACEHOLDER}` } : {}),
  }
}

function recipeFromMintSpec(spec: FlashMintSpec): EntityRecipe | null {
  const parsed = parseJson(spec.body), method = spec.method.trim().toUpperCase()
  if (parsed === undefined || !CREATE_METHODS.has(method)) return null
  const slots = jsonLeaves(parsed).filter(l => typeof l.value === 'string' && l.value.includes(CANARY_PLACEHOLDER))
  if (slots.length === 0) return null
  let body: unknown = parsed
  for (const l of slots) body = setPointer(body, l.pointer, String(l.value).split(CANARY_PLACEHOLDER).join('kovo'))
  return {
    entityKind: kindOf(spec.entityKind), origin: lower(spec.origin), method, path: spec.path, bodyTemplate: body,
    canarySlot: slots[0]!.pointer, source: 'flash_mint_spec',
    ...(spec.contentType ? { contentType: spec.contentType } : {}), ...(spec.readbackPath ? { readbackPath: spec.readbackPath } : {}),
  }
}

/**
 * Join view minting benign canary entities for proof plans. One instance per run (obtain via
 * `getRunCanaryRegistry(runId).createFactory(deps)`); every successful mint is recorded in the persona ledger and bound in
 * the run's `RunCanaryRegistry`.
 */
export class RunEntityFactory {
  private readonly deps: RunEntityFactoryDeps
  private readonly registry: RunCanaryRegistry
  private readonly allowed: ReadonlySet<string>
  private readonly learned = new Map<string, WireRecipe>()
  private readonly attested = new Map<string, WireRecipe>()
  private recipesLearned = 0
  private mintsOk = 0
  private mintsFailed = 0

  constructor(deps: RunEntityFactoryDeps, registry: RunCanaryRegistry) {
    this.deps = deps
    this.registry = registry
    this.allowed = new Set(deps.allowedOrigins.map(lower))
  }

  /** Learn unattested create recipes from the run's wire catalog (first exemplar per entity kind wins). */
  learnFromCatalog(catalog: WireTemplateCatalog | null | undefined = this.deps.catalog): number {
    if (!catalog) return 0
    const all = catalog.list()
    let added = 0
    for (const ex of all) {
      const recipe = this.allowed.has(ex.origin) ? recipeFromExemplar(ex, all) : null
      if (!recipe || this.learned.has(recipe.entityKind)) continue
      this.learned.set(recipe.entityKind, recipe); added += 1
    }
    this.recipesLearned += added
    return added
  }

  /**
   * Learn create recipes from the run's lossless Plane-1 vault (REST POST / GraphQL mutation / tRPC mutation / Next.js
   * Server Action frames, verbatim bodies + protocol headers) and host-derived static create specs. A vault frame
   * replaces a redacted catalog / static recipe of the same kind (never an attested one); static specs fill gaps only.
   */
  learnFromVault(
    vault: Pick<CapturedWireVaultPort, 'listTemplates'> | null | undefined, staticCreateRecipes: readonly StaticCreateRecipe[] = [],
  ): number {
    let added = 0
    const put = (recipe: WireRecipe | null, replace: boolean): void => {
      if (!recipe || !this.allowed.has(recipe.origin) || this.attested.has(recipe.entityKind)) return
      const prior = this.learned.get(recipe.entityKind)
      if (prior && (!replace || prior.source === 'observed_create')) return
      this.learned.set(recipe.entityKind, recipe); added += 1
    }
    for (const spec of staticCreateRecipes) put(recipeFromStatic(spec), false)
    const frames = vault?.listTemplates() ?? []
    for (const f of frames) put(recipeFromFrame(f, frames), true)
    this.recipesLearned += added
    return added
  }

  snapshotCounters(): EntityFactoryCounters {
    return Object.freeze({
      'fixture.recipes_learned': this.recipesLearned, 'fixture.mints_ok': this.mintsOk, 'fixture.mints_failed': this.mintsFailed,
    })
  }

  /** Passive slot discovery: the request string leaf whose value round-trips verbatim into the create response / readback. */
  learnObservedCreate(obs: ObservedCreate): EntityRecipe | null {
    const method = obs.method.trim().toUpperCase(), origin = lower(obs.origin), body = parseJson(obs.requestBody)
    if (!CREATE_METHODS.has(method) || !this.allowed.has(origin) || body === undefined) return null
    if (!ok2xx(obs.status) && !REDIRECT_STATUSES.has(obs.status)) return null
    const known = this.knownIds()
    const echoed = new Set(jsonLeaves(parseJson(obs.responseBody)).map(l => String(l.value)))
    const readText = obs.readbackBody ?? ''
    const slot = jsonLeaves(body).find(l => typeof l.value === 'string' && l.value.length >= 3 && !known.has(l.value)
      && (echoed.has(l.value) || readText.includes(l.value)))
    const recipe: EntityRecipe = {
      entityKind: obs.entityKind ? kindOf(obs.entityKind) : inferEntityKindFromPath(obs.path), origin, method, path: obs.path,
      bodyTemplate: body, source: 'observed_create', ...(slot ? { canarySlot: slot.pointer } : {}),
      ...(obs.contentType ? { contentType: obs.contentType } : {}), ...(obs.readbackPath ? { readbackPath: obs.readbackPath } : {}),
    }
    this.learned.set(recipe.entityKind, recipe)
    this.recipesLearned += 1
    return recipe
  }

  /** Attested recipe first, then learned (unattested) recipe; Flash hints are never returned before attestation. */
  recipeFor(kind: string): EntityRecipe | undefined {
    const k = kindOf(kind)
    return this.attested.get(k) ?? this.learned.get(k)
  }

  isAttested(kind: string): boolean {
    return this.attested.has(kindOf(kind))
  }

  /**
   * Mint a canary entity for `persona` and bind it to `planId` (`scope: 'proof_plan'`). `opts.transport` / `opts.mintCanary`
   * route this call's setup sends and canary mints through a caller-owned recorder (witness rounds); `no_recipe` sends nothing.
   */
  async mintAndBind(
    persona: string, kindOrRecipe: string | EntityRecipe, purpose: EntityPurpose, planId: string,
    opts: { readonly mintSpec?: FlashMintSpec } & EntityMintIo = {},
  ): Promise<EntityMintOutcome> {
    let recipe = typeof kindOrRecipe === 'string' ? this.recipeFor(kindOrRecipe) : kindOrRecipe
    if (!recipe && opts.mintSpec && typeof kindOrRecipe === 'string' && kindOf(opts.mintSpec.entityKind) === kindOf(kindOrRecipe)) {
      recipe = recipeFromMintSpec(opts.mintSpec) ?? undefined
    }
    const io: EntityMintIo = {
      ...(opts.transport ? { transport: opts.transport } : {}), ...(opts.mintCanary ? { mintCanary: opts.mintCanary } : {}),
    }
    const out = await this.mintRecipe({ persona: persona.trim(), purpose, planId, chain: [], requests: 0, io }, recipe)
    if (out.ok) this.mintsOk += 1
    else if (out.reasonCode !== 'no_recipe') this.mintsFailed += 1
    return out
  }

  /**
   * Victim vs attacker list-baseline pair: the first opaque id (list rows first, victim-owned ledger ids first) visible
   * in the victim's semantically successful list and absent from the attacker's. The list op's body + headers are
   * forwarded verbatim on both sends; an HTTP 2xx protocol error envelope (GraphQL `errors[]`, tRPC `error`) is
   * `list_failed` (Invariant I3). Each call returns a fresh frozen handle, bound to `planId` only when given (never to
   * the world-seed scope).
   */
  async harvestBaselinePair(victim: string, attacker: string, listOp: FactoryListOperation, planId?: string): Promise<BaselineOutcome> {
    const origin = lower(listOp.origin), method = listOp.method.trim().toUpperCase() || 'GET'
    if (!this.allowed.has(origin)) return { ok: false, reasonCode: 'origin_out_of_scope' }
    const body = listOp.body === undefined || typeof listOp.body === 'string' ? listOp.body : JSON.stringify(listOp.body)
    const jsonCt = body !== undefined && typeof listOp.body !== 'string' && !headerOf(listOp.headers, 'content-type')
    const headers = { ...listOp.headers, ...(jsonCt ? { 'content-type': 'application/json' } : {}) }
    const req: WireRequest = { method, path: listOp.path, headers, ...(body !== undefined ? { body } : {}) }
    const v = await this.send(victim, origin, req)
    if (!semanticOk(origin, req, v)) return { ok: false, reasonCode: 'list_failed', status: v.status }
    const a = await this.send(attacker, origin, req)
    if (!semanticOk(origin, req, a)) return { ok: false, reasonCode: 'list_failed', status: a.status }
    const attackerJson = parseJson(a.bodyText)
    const attackerValues = attackerJson === undefined ? null : new Set(jsonLeaves(attackerJson).map(l => String(l.value)))
    const absentForAttacker = (val: string): boolean => attackerValues ? !attackerValues.has(val) : !(a.bodyText ?? '').includes(val)
    const entityKind = listOp.entityKind ? kindOf(listOp.entityKind) : inferEntityKindFromPath(listOp.path)
    // Value-equality typing: ids the ledger knows as ANOTHER kind are row FKs, never the listed entity's own id.
    const kindsOf = new Map<string, Set<string>>(), victimOwned = new Set<string>()
    for (const e of this.deps.ledger.list()) {
      kindsOf.set(e.resourceId, (kindsOf.get(e.resourceId) ?? new Set()).add(e.entityKind))
      if (lower(e.ownerPersona) === lower(victim) && e.entityKind === entityKind) victimOwned.add(e.resourceId)
    }
    const cands = jsonLeaves(parseJson(v.bodyText)).filter(l => {
      const val = String(l.value), kinds = kindsOf.get(val)
      return isOpaqueResourceId(val) && absentForAttacker(val) && (!kinds || kinds.has(entityKind))
    })
    const rank = (l: JsonLeaf): number => (victimOwned.has(String(l.value)) ? 0 : 2) + (l.inArray ? 0 : 1)
    const pick = cands.map((l, i) => ({ l, i })).sort((x, y) => rank(x.l) - rank(y.l) || x.i - y.i)[0]?.l
    if (!pick) return { ok: false, reasonCode: 'no_isolated_id' }
    const baseline: BaselineHandle = Object.freeze({
      victimListExchangeId: v.exchangeId, attackerListExchangeId: a.exchangeId, victimBaselineId: String(pick.value), entityKind,
    })
    if (planId) this.registry.registerBaseline(planId, baseline)
    return { ok: true, baseline }
  }

  // ---- mint pipeline -------------------------------------------------------------------------------------------------
  private async mintRecipe(ctx: MintCtx, recipe: WireRecipe | undefined): Promise<EntityMintOutcome> {
    if (!recipe) return fail('no_recipe', ctx.requests)
    const kind = kindOf(recipe.entityKind)
    if (ctx.chain.includes(kind)) return fail('parent_fk_cycle', ctx.requests)
    if (ctx.chain.length > MAX_PARENT_FK_DEPTH) return fail('parent_fk_depth', ctx.requests)
    if (!this.allowed.has(lower(recipe.origin))) return fail('origin_out_of_scope', ctx.requests)
    const inner: MintCtx = { ...ctx, chain: [...ctx.chain, kind] }
    const bound = await this.rebindParents(inner, recipe)
    ctx.requests = inner.requests
    if ('ok' in bound) return bound
    const slotPaths = this.slotOrder(recipe, bound), slots = [...slotPaths.keys()]
    if (slots.length === 0) return fail('no_canary_slot', ctx.requests)
    // Hinted / attested slot alone first (attested => that single send only); then one multi-slot reflection probe over
    // the remaining leaves, then per-leaf probes only when the multi-slot create was rejected.
    const hint = recipe.canarySlot && slots[0] === recipe.canarySlot ? recipe.canarySlot : undefined
    const rest = hint ? slots.filter(s => s !== hint) : slots
    const groups = hint && this.attested.get(kind)?.canarySlot === hint ? [[hint]]
      : [...(hint ? [[hint]] : []), ...(rest.length > 1 ? [rest] : []), ...rest.map(s => [s])]
    const start = ctx.requests
    let last: EntityMintFailure = fail('canary_unattested', ctx.requests)
    for (const group of groups) {
      if (ctx.requests - start >= MAX_ECHO_LEAVES) break
      const canaries = group.map(() => this.mint(ctx.persona, ctx.purpose, ctx.io))
      let tree = bound.tree
      group.forEach((id, i) => { tree = codec.patchSlot(tree, slotPaths.get(id)!, canaries[i]!) })
      const sent: SentRequest = { tree, wire: codec.encode(tree) }
      const res = await this.send(ctx.persona, recipe.origin, sent.wire, ctx.io)
      ctx.requests += 1
      const bind = await this.bindResponse(ctx, recipe, bound, sent, res, canaries, group)
      if (!('ok' in bind)) return this.commit(ctx, recipe, kind, res, bind)
      last = bind
      if (group.length > 1 && bind.reasonCode !== 'create_failed') break // every candidate was already reflected once
    }
    return last
  }

  /**
   * Rebind every SlotTree leaf (path segment, query / query JSON, JSON / GraphQL / form / multipart body) equal to another
   * persona's ledger id onto the minting persona's own entity, via `patchSlot` (framing preserved).
   */
  private async rebindParents(ctx: MintCtx, recipe: WireRecipe): Promise<BoundRequest | EntityMintFailure> {
    const index = new Map<string, PersonaObjectEntry[]>()
    for (const e of this.deps.ledger.list()) index.set(e.resourceId, [...(index.get(e.resourceId) ?? []), e])
    const persona = lower(ctx.persona), subs = new Map<string, string>()
    const base = requestTree(recipe), leaves = base.leaves.filter(l => l.mutable && scalarText(l) !== undefined)
    for (const val of leaves.map(l => scalarText(l)!)) {
      const owners = index.get(val)
      if (!owners || subs.has(val)) continue
      if (owners.some(e => lower(e.ownerPersona) === persona)) { subs.set(val, val); continue }
      const ref = owners[0]!
      const own = this.deps.ledger.query({ ownerPersona: ctx.persona, entityKind: ref.entityKind }).find(e => !index.get(e.resourceId)?.some(o => lower(o.ownerPersona) !== persona))
      if (own) { subs.set(val, own.resourceId); continue }
      const parent = await this.mintRecipe({ ...ctx, purpose: 'parent_fk', requests: ctx.requests }, this.recipeFor(ref.entityKind))
      ctx.requests = parent.requests
      if (!parent.ok) return fail(parent.reasonCode === 'parent_fk_cycle' || parent.reasonCode === 'parent_fk_depth' ? parent.reasonCode : 'parent_unmaterialized', ctx.requests)
      subs.set(val, parent.handle.entityId)
    }
    const swapPath = (p: string): string => p.split('/').map(seg => subs.get(seg) ?? seg).join('/')
    let tree = base
    for (const l of leaves) {
      const next = subs.get(scalarText(l)!)
      if (next === undefined || next === scalarText(l)) continue
      tree = codec.patchSlot(tree, l.path, typeof l.value === 'number' && /^\d+$/.test(next) ? Number(next) : next)
    }
    return {
      tree, fkValues: new Set([...subs.keys(), ...subs.values()]),
      ...(recipe.readbackPath ? { readbackPath: swapPath(recipe.readbackPath) } : {}),
    }
  }

  /** Candidate canary slots (id -> slot path): hinted / attested slot first, then remaining string leaves (never FK / known ids). */
  private slotOrder(recipe: WireRecipe, bound: BoundRequest): Map<string, string> {
    const known = this.knownIds(), t = bound.tree
    const leaves = t.leaves.filter(l => isCanaryLeaf(t, l) && !bound.fkValues.has(String(l.value)) && !known.has(String(l.value)))
    const ordered = leaves.map(l => [slotId(t, l, recipe.wireBody === undefined), l.path] as const)
      .sort(([a], [b]) => Number(b === recipe.canarySlot) - Number(a === recipe.canarySlot))
    return new Map(ordered.filter((p, i) => i < MAX_ECHO_LEAVES))
  }

  private async bindResponse(
    ctx: MintCtx, recipe: EntityRecipe, bound: BoundRequest, sent: SentRequest, res: WorldSetupResponse,
    canaries: readonly string[], slots: readonly string[],
  ): Promise<Binding | EntityMintFailure> {
    const reqValues = new Set(sent.tree.leaves.map(scalarText).filter((v): v is string => v !== undefined))
    const slotOf = (canary: string): string => slots[canaries.indexOf(canary)]!
    const echoIn = (text: string | undefined): string | undefined => canaries.find(c => (text ?? '').includes(c))
    if (REDIRECT_STATUSES.has(res.status)) return this.bindRedirect(ctx, recipe, res, reqValues, echoIn, slotOf)
    if (!semanticOk(recipe.origin, sent.wire, res)) return fail('create_failed', ctx.requests, res.status)
    const json = parseJson(res.bodyText), leaves = jsonLeaves(json), known = this.knownIds()
    const fresh = (l: JsonLeaf): boolean => {
      const val = String(l.value)
      return !canaries.some(c => val.includes(c)) && !reqValues.has(val) && !known.has(val) && isOpaqueResourceId(val)
    }
    const echoLeaf = leaves.find(l => typeof l.value === 'string' && echoIn(l.value))
    let ids: string[]
    if (echoLeaf) {
      const chain: string[] = []
      for (let p = echoLeaf.parent; ; p = parentPtr(p)) { chain.push(p); if (p === '') break }
      ids = [...new Set(chain.flatMap(anc => leaves.filter(l => l.parent === anc && fresh(l)).map(l => String(l.value))))]
    } else {
      ids = [...new Set(leaves.filter(fresh).map(l => String(l.value)))]
    }
    if (ids.length === 0) return fail(echoLeaf ? 'no_resource_id' : 'canary_unattested', ctx.requests, res.status)
    const readTemplate = bound.readbackPath ?? (echoLeaf ? undefined : `${pathOnly(bound.tree.path).replace(/\/+$/, '')}/${ID_PLACEHOLDER}`)
    let readbacks = 0
    for (const id of ids) {
      if (!readTemplate || readbacks >= MAX_ECHO_LEAVES) break
      readbacks += 1
      const readPath = readTemplate.split(ID_PLACEHOLDER).join(encodeURIComponent(id))
      const read = await this.send(ctx.persona, recipe.origin, { method: 'GET', path: readPath }, ctx.io)
      ctx.requests += 1
      const canary = ok2xx(read.status) ? (echoLeaf ? echoIn(String(echoLeaf.value)) : echoIn(read.bodyText)) : undefined
      if (canary && (read.bodyText ?? '').includes(canary)) {
        return { canary, slot: slotOf(canary), entityId: id, readbackExchangeId: read.exchangeId, createHasEchoJson: Boolean(echoLeaf) }
      }
    }
    if (!echoLeaf) return fail('canary_unattested', ctx.requests, res.status)
    const canary = echoIn(String(echoLeaf.value))!
    return { canary, slot: slotOf(canary), entityId: ids[0]!, createHasEchoJson: true }
  }

  private async bindRedirect(
    ctx: MintCtx, recipe: EntityRecipe, res: WorldSetupResponse, reqValues: ReadonlySet<string>,
    echoIn: (text: string | undefined) => string | undefined, slotOf: (canary: string) => string,
  ): Promise<Binding | EntityMintFailure> {
    const loc = headerOf(res.headers, 'location')
    if (!loc) return fail('no_resource_id', ctx.requests, res.status)
    let target: URL
    try { target = new URL(loc, recipe.origin) } catch { return fail('no_resource_id', ctx.requests, res.status) } // malformed Location => typed failure
    if (lower(target.origin) !== lower(recipe.origin)) return fail('origin_out_of_scope', ctx.requests, res.status)
    const known = this.knownIds() // snapshot BEFORE ingesting Location ids (the new entity id may be a mapped parent segment)
    this.deps.ledger.ingestRedirectOrPathIds({ origin: recipe.origin, urlOrPath: loc, ownerPersona: ctx.persona, status: res.status })
    const read = await this.send(ctx.persona, recipe.origin, { method: 'GET', path: `${target.pathname}${target.search}` }, ctx.io)
    ctx.requests += 1
    const canary = ok2xx(read.status) ? echoIn(read.bodyText) : undefined
    if (!canary) return fail('canary_unattested', ctx.requests, read.status)
    const id = pathSegs(target.pathname).map(s => { try { return decodeURIComponent(s) } catch { return s } }) // undecodable segment => keep raw
      .filter(s => !reqValues.has(s) && !known.has(s) && isOpaqueResourceId(s)).pop()
    if (!id) return fail('no_resource_id', ctx.requests, res.status)
    return { canary, slot: slotOf(canary), entityId: id, readbackExchangeId: read.exchangeId, createHasEchoJson: false }
  }

  private commit(ctx: MintCtx, recipe: EntityRecipe, kind: string, res: WorldSetupResponse, bind: Binding): EntityMintOutcome {
    const { tenant, role } = this.deps.ledger.personaIdentity(ctx.persona)
    const handle: BoundEntityHandle = Object.freeze({
      entityId: bind.entityId, entityKind: kind, canary: bind.canary, createExchangeId: res.exchangeId, anchorExchangeId: res.exchangeId,
      ...(bind.readbackExchangeId ? { readbackExchangeId: bind.readbackExchangeId } : {}), createHasEchoJson: bind.createHasEchoJson,
      tenant, persona: ctx.persona, purpose: ctx.purpose, scope: 'proof_plan', planId: ctx.planId,
    })
    if (!this.registry.register(handle)) return fail('registry_conflict', ctx.requests)
    this.attested.set(kind, { ...recipe, entityKind: kind, canarySlot: bind.slot })
    this.deps.ledger.record({
      resourceId: bind.entityId, entityKind: kind, ownerPersona: ctx.persona, tenant, role, fieldName: 'id', mintSource: 'live_create',
      origin: lower(recipe.origin), canaryMarker: bind.canary, scope: 'proof_plan',
      sampleMutateTemplate: `${recipe.method} ${pathOnly(recipe.path)}`,
    })
    return { ok: true, handle, requests: ctx.requests }
  }

  private knownIds(): Set<string> {
    return new Set(this.deps.ledger.list().map(e => e.resourceId))
  }

  private mint(persona: string, purpose: EntityPurpose, io?: EntityMintIo): string {
    const minter = io?.mintCanary ?? this.deps.mintCanary
    if (minter) return minter(persona, purpose)
    return mintHostTenancyCanary(persona, purpose === 'attacker_mutation' ? 'attacker_mutation' : 'victim_seed')
  }

  /** Setup-arm send of an encoded wire request (headers / body verbatim; `accept` defaults to JSON). */
  private send(persona: string, origin: string, req: WireRequest, io?: EntityMintIo): Promise<WorldSetupResponse> {
    return (io?.transport ?? this.deps.transport)({
      origin: lower(origin), method: req.method, path: req.path, headers: { accept: 'application/json', ...req.headers },
      principalId: persona, arm: 'setup', ...(req.body !== undefined ? { body: req.body } : {}),
    })
  }
}

/**
 * Run-scoped canary binding registry (one per run, drained by `registerRunDisposer`). Canaries are unique: the first
 * binding wins and a conflicting re-bind fails closed. Plans see only their own handles + explicitly referenced seeds.
 */
export class RunCanaryRegistry {
  readonly runId: string
  private readonly byCanary = new Map<string, BoundEntityHandle>()
  private readonly baselines = new Map<string, BaselineHandle[]>()
  private readonly worldRefs = new Map<string, Set<string>>()
  private closed = false

  constructor(runId: string) {
    this.runId = runId
  }

  get disposed(): boolean {
    return this.closed
  }

  createFactory(deps: RunEntityFactoryDeps): RunEntityFactory {
    return new RunEntityFactory(deps, this)
  }

  register(handle: BoundEntityHandle): boolean {
    if (this.closed || !handle.canary || this.byCanary.has(handle.canary)) return false
    this.byCanary.set(handle.canary, Object.freeze({ ...handle }))
    return true
  }

  /** Register Stage 0.5 nodes as `scope: 'world_seed'` handles (never visible to a plan unless referenced). */
  registerWorldSeeds(nodes: readonly CanaryDagNode[]): number {
    let added = 0
    for (const n of nodes) {
      const ok = this.register({
        entityId: n.resourceId, entityKind: kindOf(n.entity), canary: n.tenancyCanary, createExchangeId: n.createdExchangeId,
        anchorExchangeId: n.createdExchangeId, readbackExchangeId: n.attestExchangeId, createHasEchoJson: false,
        tenant: n.tenantId, persona: n.ownerPrincipalId, purpose: 'victim_seed', scope: 'world_seed', planId: WORLD_SEED_PLAN_ID,
      })
      if (ok) added += 1
    }
    return added
  }

  /** Explicitly admit a world seed into a plan's view; returns false for unknown / non-seed canaries. */
  referenceWorldSeed(planId: string, canary: string): boolean {
    const h = this.byCanary.get(canary)
    if (this.closed || !h || h.scope !== 'world_seed') return false
    this.worldRefs.set(planId, (this.worldRefs.get(planId) ?? new Set()).add(canary))
    return true
  }

  registerBaseline(planId: string, baseline: BaselineHandle): void {
    if (this.closed) return
    this.baselines.set(planId, [...(this.baselines.get(planId) ?? []), Object.freeze({ ...baseline })])
  }

  /** Resolve a canary or entity id within a plan: own `proof_plan` handles first, then referenced world seeds only. */
  lookup(planId: string, canaryOrEntityId: string): BoundEntityHandle | undefined {
    const view = this.scopedLedger(planId)
    const match = (h: BoundEntityHandle): boolean => h.canary === canaryOrEntityId || h.entityId === canaryOrEntityId
    return view.handles.find(match) ?? view.referencedWorldSeeds.find(match)
  }

  scopedLedger(planId: string): ScopedProofLedger {
    const all = [...this.byCanary.values()], refs = this.worldRefs.get(planId) ?? new Set<string>()
    return Object.freeze({
      planId,
      handles: Object.freeze(all.filter(h => h.scope === 'proof_plan' && h.planId === planId)),
      baselines: Object.freeze([...(this.baselines.get(planId) ?? [])]),
      referencedWorldSeeds: Object.freeze(all.filter(h => h.scope === 'world_seed' && refs.has(h.canary))),
    })
  }

  dispose(): void {
    this.closed = true
    this.byCanary.clear(); this.baselines.clear(); this.worldRefs.clear()
  }
}

const runRegistries = new Map<string, RunCanaryRegistry>()

registerRunDisposer('c11-run-canary-registry', runId => {
  const reg = runRegistries.get(runId)
  runRegistries.delete(runId)
  reg?.dispose()
})

/** Get-or-create the run's canary registry (released by run disposal; empty run id => detached, unregistered). */
export function getRunCanaryRegistry(runId: string): RunCanaryRegistry {
  const key = runId.trim()
  if (!key) return new RunCanaryRegistry('')
  let reg = runRegistries.get(key)
  if (!reg) { reg = new RunCanaryRegistry(key); runRegistries.set(key, reg) }
  return reg
}
