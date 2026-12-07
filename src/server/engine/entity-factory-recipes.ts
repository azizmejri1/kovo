/**
 * `RunEntityFactory` recipe learning (defensive control-vs-variant setup): every source a create recipe can come from
 * (lossless Plane-1 vault frames, Plane-2 catalog exemplars, host-derived static specs, untrusted Flash mint hints) and
 * the multi-recipe `RecipeBook` keyed by `(entityKind, recipeKey)`.
 *
 *   - Vault frames: only protocol MUTATIONS whose response names an entity id the request did not carry (whole-token
 *     check: `?batch=1` / substrings never count) become recipes. A Next.js Server Action frame with no free-text canary
 *     slot, or a Flight LIST result echoing none of its request leaves (a read-only action), is rejected so a read
 *     action can never poison a kind's create slot.
 *   - Replayed headers keep protocol framing, tenant-context headers (rebound to the minting tenant at mint time) and a
 *     protocol-negotiated `Accept` (`text/x-component` for Next-Actions).
 *   - `RecipeBook`: up to `MAX_RECIPES_PER_KIND` recipes per kind, observed creates ahead of catalog exemplars ahead of
 *     static specs; a vault frame replaces a lower-ranked recipe with the same `recipeKey`; overflow is counted.
 */
import { ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH } from '../core/budgets/run-safety-budgets-entity-factory.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { decodeProtocolRequest } from '../protocol/index.ts'
import { BidirectionalSlotCodec } from '../protocol/slot-codec.ts'
import type { EntityRecipe } from './engine-types.ts'
import {
  exemplarBody,
  frameEntityKind,
  hasRequestEntityToken,
  isReadOnlyActionFrame,
  learnReadbackWire,
  parseJsonOrFlightBody,
  PROTOCOL_HEADER_NAMES,
  protocolHeadersOf,
  protocolHeadersOfFrame,
  rankCanaryLeaves,
  type ReadbackWire,
  recordParseBodyTruncation,
} from './entity-factory-polyglot.ts'
import { inferEntityKindFromPath } from './persona-object-ledger.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

// kovo-cap: physical:FACTORY_RECIPES_PER_KIND — create recipes retained per entity kind (each failed recipe costs bounded
// setup sends at mint time); overflow is counted in `fixture.recipes_truncated`, never silent.
export const MAX_RECIPES_PER_KIND = 8
const CANARY_PLACEHOLDER = '{{canary}}'
export const ID_PLACEHOLDER = '{id}'
const CREATE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT'])
export const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
export const PARAM_SEG_RE = /^(?:\{[^}]+\}|:[A-Za-z_]\w*|\[[^\]]+\])$/
const SOURCE_RANK: Readonly<Record<string, number>> = {
  observed_create: 0,
  wire_exemplar: 1,
  explicit: 2,
  flash_mint_spec: 3,
}
const codec = new BidirectionalSlotCodec()

/** Untrusted Flash hint: literal create op whose JSON `body` carries the `{{canary}}` placeholder in the intended slot. */
export interface FlashMintSpec {
  readonly entityKind: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly body: string
  readonly contentType?: string
  readonly readbackPath?: string
}
/** A live create observed elsewhere in the run (host-private raw text; used only for passive echo equality). */
export interface ObservedCreate {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly requestBody?: string
  readonly responseBody?: string
  readonly readbackBody?: string
  readonly contentType?: string
  readonly entityKind?: string
  readonly readbackPath?: string
}
/**
 * Static create-operation spec derived host-side from a schema / source route (REST POST, SDL Mutation, tRPC mutation,
 * Next.js Server Action): the encoded wire body + protocol framing headers. Unattested until a live create echoes a canary.
 */
export interface StaticCreateRecipe {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly body: string
  readonly contentType?: string
  readonly protocolHeaders?: Readonly<Record<string, string>>
  readonly entityKind?: string
  readonly readbackPath?: string
}
/** A host-recorded exchange (`HostFactLog` fact shape) an observed create recipe can be learned from. */
export interface ObservedFactExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly rawRequestBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly rawResponseBody?: string | null
  readonly actor?: string | null
}

/**
 * Factory-private recipe extension (structurally still an `EntityRecipe`, so spreads / registry round-trips keep it).
 * Non-JSON creates (GraphQL / form / multipart) carry their encoded wire text in `wireBody` and leave `bodyTemplate`
 * unset, so JSON-pointer consumers of `EntityRecipe` stay inert on them; `canarySlot` is then a codec slot path.
 */
export interface WireRecipe extends EntityRecipe {
  readonly wireBody?: string
  /** Replayed headers (`next-action`, `x-trpc-source`, `apollo-require-preflight`, negotiated `accept`, tenant context). */
  readonly wireHeaders?: Readonly<Record<string, string>>
  /** Learned by-id read for multiplexed creates (GraphQL / tRPC) with no REST child route; id patched via the codec. */
  readonly readbackWire?: ReadbackWire
  /** Values the vault classified as entity ids (FKs / duplicate sources): never canary slots. */
  readonly idLiterals?: readonly string[]
  /** Operation identity within a kind (`POST /graphql#gql:mutation:createX`): one recipe per key. */
  readonly recipeKey?: string
}
export interface JsonLeaf {
  readonly pointer: string
  readonly parent: string
  readonly value: string | number
  readonly inArray: boolean
}

export const lower = (s: string): string => s.trim().toLowerCase()
const escPtr = (k: string): string => k.replace(/~/g, '~0').replace(/\//g, '~1')
const unescPtr = (k: string): string => k.replace(/~1/g, '/').replace(/~0/g, '~')
export const pathOnly = (p: string): string => p.split('?')[0]!.split('#')[0]!
export const pathSegs = (p: string): string[] => pathOnly(p).split('/').filter(Boolean)
export const kindOf = (raw: string): string => inferEntityKindFromPath(`/${raw}`)
export const ok2xx = (s: number): boolean => s >= 200 && s < 300
export { escPtr }

/** Every string / finite-number leaf with its JSON pointer (bounded depth; a clipped walk counts as a truncated body). */
export function jsonLeaves(root: unknown): JsonLeaf[] {
  const out: JsonLeaf[] = []
  let clipped = false
  const walk = (node: unknown, ptr: string, depth: number, inArray: boolean): void => {
    if (node === null || typeof node !== 'object') return
    if (depth > ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH) {
      clipped = true
      return
    }
    const arr = Array.isArray(node)
    const entries: Array<[string, unknown]> = arr
      ? node.map((v, i): [string, unknown] => [String(i), v])
      : Object.entries(node)
    for (const [k, v] of entries) {
      const p = `${ptr}/${escPtr(k)}`
      if (typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v)))
        out.push({ pointer: p, parent: ptr, value: v, inArray: inArray || arr })
      else walk(v, p, depth + 1, inArray || arr)
    }
  }
  walk(root, '', 0, false)
  if (clipped) recordParseBodyTruncation()
  return out
}

function setPointer(root: unknown, pointer: string, value: unknown): unknown {
  const clone = structuredClone(root) as unknown
  const keys = pointer.split('/').map(unescPtr)
  keys.shift()
  let cur: unknown = clone
  for (let i = 0; i < keys.length - 1; i += 1) cur = (cur as Record<string, unknown>)[keys[i]!]
  if (cur !== null && typeof cur === 'object' && keys.length > 0)
    (cur as Record<string, unknown>)[keys[keys.length - 1]!] = value
  return clone
}

/** A child `GET <create path>/{id}` route among `reads` (REST readback template). */
function hasChildRead(
  createTemplate: string,
  reads: readonly { readonly method: string; readonly pathTemplate: string }[],
): boolean {
  const createSegs = pathSegs(createTemplate)
  return reads.some(r => {
    if (r.method !== 'GET') return false
    const segs = pathSegs(r.pathTemplate)
    return (
      segs.length === createSegs.length + 1 &&
      PARAM_SEG_RE.test(segs.at(-1)!) &&
      createSegs.every((s, i) => s === segs[i])
    )
  })
}

/** Passive reflection: the ranked canary slot whose recorded request value echoes verbatim in the recorded response. */
function passiveCanarySlot(
  f: CapturedWireFrame,
  idLiterals: ReadonlySet<string>,
): { canarySlot?: string } {
  if (!f.rawRequestBody || !f.rawResponseBody) return {}
  const tree = codec.decode({
    method: f.method,
    path: f.pathAndQuery,
    headers: protocolHeadersOfFrame(f.requestHeaders),
    body: f.rawRequestBody,
  })
  const parsed = parseJsonOrFlightBody(f.rawResponseBody, f.responseHeaders)
  const echoed = new Set(jsonLeaves(parsed).map(l => String(l.value)))
  const leaf = rankCanaryLeaves(tree, idLiterals).find(
    l => String(l.value).length >= 3 && echoed.has(String(l.value)),
  )
  return leaf ? { canarySlot: leaf.path } : {}
}

/** Lossless Plane-1 create frame -> wire recipe: verbatim body + replayed headers (credentials never captured). */
export function recipeFromFrame(
  f: CapturedWireFrame,
  all: readonly CapturedWireFrame[],
  actionExports?: ReadonlyMap<string, string>,
): WireRecipe | null {
  const method = f.method.toUpperCase(),
    body = f.rawRequestBody
  if (!f.isMutation || !CREATE_METHODS.has(method) || !body) return null
  if (f.requestBodyTruncated || f.pathTruncated) return null
  if (!(ok2xx(f.status) || REDIRECT_STATUSES.has(f.status))) return null
  // Create shape: the response (or Location) names an entity id the request did not carry (updates echo their own id).
  const sent = `${f.pathAndQuery}\n${body}`
  if (!f.entityIds.some(id => !hasRequestEntityToken(sent, id))) return null
  const idLiterals = f.entityIds.filter(id => hasRequestEntityToken(sent, id))
  if (isReadOnlyActionFrame(f, new Set(idLiterals))) return null
  const entityKind = frameEntityKind(f, actionExports)
  const { 'content-type': contentType, ...wireHeaders } = protocolHeadersOfFrame(f.requestHeaders)
  const child = hasChildRead(
    f.pathTemplate,
    all.filter(r => r.origin === f.origin && ok2xx(r.status)),
  )
  const readbackWire = child ? null : learnReadbackWire(f, all, entityKind)
  return {
    entityKind,
    origin: lower(f.origin),
    method,
    path: f.pathAndQuery,
    source: 'observed_create',
    wireBody: body,
    recipeKey: `${method} ${f.operationKey}`,
    ...(readbackWire ? { readbackWire } : {}),
    ...(idLiterals.length > 0 ? { idLiterals } : {}),
    ...(contentType ? { contentType } : {}),
    ...(Object.keys(wireHeaders).length > 0 ? { wireHeaders } : {}),
    ...(child
      ? { readbackPath: `${pathOnly(f.pathAndQuery).replace(/\/+$/, '')}/${ID_PLACEHOLDER}` }
      : {}),
    ...passiveCanarySlot(f, new Set(idLiterals)),
  }
}

export function recipeFromStatic(spec: StaticCreateRecipe): WireRecipe | null {
  const method = spec.method.trim().toUpperCase()
  if (!CREATE_METHODS.has(method) || !spec.body) return null
  const wireHeaders = Object.fromEntries(
    Object.entries(spec.protocolHeaders ?? {})
      .filter(([k]) => lower(k) !== 'content-type' && PROTOCOL_HEADER_NAMES.includes(lower(k)))
      .map(([k, v]) => [lower(k), v]),
  )
  const decoded = decodeProtocolRequest({
    origin: spec.origin,
    method,
    path: spec.path,
    body: spec.body,
    headers: { ...wireHeaders, ...(spec.contentType ? { 'content-type': spec.contentType } : {}) },
  })
  return {
    entityKind: spec.entityKind
      ? kindOf(spec.entityKind)
      : inferEntityKindFromPath(pathOnly(spec.path), decoded.opId),
    origin: lower(spec.origin),
    method,
    path: spec.path,
    source: 'explicit',
    wireBody: spec.body,
    recipeKey: `${method} ${pathOnly(spec.path)}#${decoded.opId}`,
    contentType: spec.contentType ?? 'application/json',
    ...(Object.keys(wireHeaders).length > 0 ? { wireHeaders } : {}),
    ...(spec.readbackPath ? { readbackPath: spec.readbackPath } : {}),
  }
}

/** Multiplexed exemplars (GraphQL/tRPC/JSON-RPC) carry their canonical `opId` after `#` in `operationKey`. */
function exemplarKind(ex: WireExemplar): string {
  const hash = ex.operationKey?.indexOf('#') ?? -1
  const opId = hash >= 0 ? ex.operationKey!.slice(hash + 1) : undefined
  return inferEntityKindFromPath(ex.pathTemplate, opId)
}

export function recipeFromExemplar(
  ex: WireExemplar,
  all: readonly WireExemplar[],
): WireRecipe | null {
  const sk = ex.redactedBodySkeleton
  if (!CREATE_METHODS.has(ex.method)) return null
  if (!(ok2xx(ex.responseStatus) || REDIRECT_STATUSES.has(ex.responseStatus))) return null
  const wire = sk ? exemplarBody(sk, ex.protocolHeaders.contentType) : null
  if (!sk || !wire) return null
  const wireHeaders = protocolHeadersOf(ex.protocolHeaders)
  const child = hasChildRead(
    ex.pathTemplate,
    all.filter(r => r.origin === ex.origin && ok2xx(r.responseStatus)),
  )
  const base = pathOnly(ex.path).replace(/\/+$/, '')
  return {
    entityKind: exemplarKind(ex),
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    source: 'wire_exemplar',
    ...wire,
    recipeKey: ex.operationKey ?? `${ex.method} ${ex.pathTemplate}`,
    ...(wireHeaders ? { wireHeaders } : {}),
    ...(child ? { readbackPath: `${base}/${ID_PLACEHOLDER}` } : {}),
  }
}

export function recipeFromMintSpec(spec: FlashMintSpec): EntityRecipe | null {
  const parsed = parseJsonOrFlightBody(spec.body),
    method = spec.method.trim().toUpperCase()
  if (parsed === undefined || !CREATE_METHODS.has(method)) return null
  const slots = jsonLeaves(parsed).filter(
    l => typeof l.value === 'string' && l.value.includes(CANARY_PLACEHOLDER),
  )
  if (slots.length === 0) return null
  let body: unknown = parsed
  for (const l of slots)
    body = setPointer(body, l.pointer, String(l.value).split(CANARY_PLACEHOLDER).join('kovo'))
  return {
    entityKind: kindOf(spec.entityKind),
    origin: lower(spec.origin),
    method,
    path: spec.path,
    bodyTemplate: body,
    canarySlot: slots[0]!.pointer,
    source: 'flash_mint_spec',
    ...(spec.contentType ? { contentType: spec.contentType } : {}),
    ...(spec.readbackPath ? { readbackPath: spec.readbackPath } : {}),
  }
}

/** Passive slot discovery recipe (JSON request leaf echoed in the create response / readback). */
export function recipeFromObservedCreate(
  obs: ObservedCreate,
  known: ReadonlySet<string>,
): EntityRecipe | null {
  const method = obs.method.trim().toUpperCase(),
    body = parseJsonOrFlightBody(obs.requestBody)
  if (!CREATE_METHODS.has(method) || body === undefined) return null
  if (!ok2xx(obs.status) && !REDIRECT_STATUSES.has(obs.status)) return null
  const echoed = new Set(
    jsonLeaves(parseJsonOrFlightBody(obs.responseBody)).map(l => String(l.value)),
  )
  const readText = obs.readbackBody ?? ''
  const slot = jsonLeaves(body).find(
    l =>
      typeof l.value === 'string' &&
      l.value.length >= 3 &&
      !known.has(l.value) &&
      (echoed.has(l.value) || readText.includes(l.value)),
  )
  return {
    entityKind: obs.entityKind ? kindOf(obs.entityKind) : inferEntityKindFromPath(obs.path),
    origin: lower(obs.origin),
    method,
    path: obs.path,
    bodyTemplate: body,
    source: 'observed_create',
    ...(slot ? { canarySlot: slot.pointer } : {}),
    ...(obs.contentType ? { contentType: obs.contentType } : {}),
    ...(obs.readbackPath ? { readbackPath: obs.readbackPath } : {}),
  }
}

const recipeKeyOf = (r: WireRecipe): string =>
  r.recipeKey ?? `${r.method} ${lower(r.origin)}${pathOnly(r.path)}`
const rankOf = (r: EntityRecipe): number => SOURCE_RANK[r.source] ?? SOURCE_RANK.explicit!
/** Learned completeness: a readback (REST child / learned wire) and a passive canary slot each add one. */
const completenessOf = (r: WireRecipe): number =>
  Number(Boolean(r.readbackWire || r.readbackPath)) + Number(Boolean(r.canarySlot))
const COMPLETE_RECIPE_SCORE = 2

/**
 * Multi-recipe store: `entityKind -> WireRecipe[]` (one per `recipeKey`), observed creates first, capped at
 * `MAX_RECIPES_PER_KIND` per kind (lowest-ranked overflow dropped and counted).
 */
export class RecipeBook {
  private readonly byKind = new Map<string, WireRecipe[]>()
  private readonly byKey = new Map<string, WireRecipe>()
  private dropped = 0

  /** True when an observed-create recipe for `recipeKey` is already complete (re-learning it cannot improve it). */
  isComplete(recipeKey: string): boolean {
    const r = this.byKey.get(recipeKey)
    return (
      r !== undefined &&
      r.source === 'observed_create' &&
      completenessOf(r) >= COMPLETE_RECIPE_SCORE
    )
  }

  get truncated(): number {
    return this.dropped
  }

  get size(): number {
    let n = 0
    for (const list of this.byKind.values()) n += list.length
    return n
  }

  list(kind: string): readonly WireRecipe[] {
    return this.byKind.get(kind) ?? []
  }

  first(kind: string): WireRecipe | undefined {
    return this.byKind.get(kind)?.[0]
  }

  /**
   * Add `recipe` (`replace`: a same-key recipe of a LOWER source rank, or of the same rank but less complete, is
   * replaced; `force`: any same-key recipe is replaced). Returns true when the book changed and the recipe is retained.
   */
  put(
    recipe: WireRecipe,
    opts: { readonly replace?: boolean; readonly force?: boolean } = {},
  ): boolean {
    const list = [...(this.byKind.get(recipe.entityKind) ?? [])]
    const key = recipeKeyOf(recipe)
    const at = list.findIndex(r => recipeKeyOf(r) === key)
    if (at >= 0) {
      const prior = list[at]!
      const better =
        rankOf(recipe) < rankOf(prior) ||
        (rankOf(recipe) === rankOf(prior) && completenessOf(recipe) > completenessOf(prior))
      const replaceable = opts.force || (opts.replace && better)
      if (!replaceable) return false
      list.splice(at, 1)
    }
    list.push(recipe)
    const sorted = list
      .map((r, i) => ({ r, i }))
      .sort((a, b) => rankOf(a.r) - rankOf(b.r) || a.i - b.i)
    const kept = sorted.slice(0, MAX_RECIPES_PER_KIND).map(x => x.r)
    this.dropped += sorted.length - kept.length
    this.byKind.set(recipe.entityKind, kept)
    for (const r of sorted.slice(MAX_RECIPES_PER_KIND)) this.byKey.delete(recipeKeyOf(r.r))
    if (!kept.includes(recipe)) return false
    this.byKey.set(key, recipe)
    return true
  }
}
