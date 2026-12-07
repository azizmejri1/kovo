/**
 * Protocol-neutral wire helpers for `RunEntityFactory` (defensive control-vs-variant setup).
 *
 *   - Catalog exemplar bodies: JSON-shaped skeletons (REST / tRPC SuperJSON / Next-Action) keep a JSON template;
 *     GraphQL / form-urlencoded / multipart exemplars ride as encoded wire text.
 *   - By-id readback learning: multiplexed creates (GraphQL `mutation createX`, tRPC `POST /api/trpc/<ns>.<proc>`)
 *     have no REST `GET <collection>/{id}` child route, so a create whose selection set omits the canary field could
 *     never be attested. The vault's own successful same-kind READ frame (GraphQL query / tRPC query / REST GET) whose
 *     request carries an entity id that its response echoes is learned as a `ReadbackWire`; at mint time its id slot is
 *     patched through the `BidirectionalSlotCodec` (framing preserved: tRPC `?input=` JSON, GraphQL variables / inline
 *     args, path segments) with the freshly minted id.
 *   - Entity-id literals: values the vault already classified as entity ids (FKs, duplicate sources) are never canary
 *     slots, so a `duplicate*` create cannot overwrite its source id with a canary.
 */
import { ENTITY_FACTORY_PARSE_BUDGETS } from '../core/budgets/run-safety-budgets-entity-factory.ts'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { BidirectionalSlotCodec, type SlotNode, type SlotTree } from '../protocol/slot-codec.ts'
import { baselineIdKeyKind } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import {
  isClosedSetLeaf,
  isIdentifierLiteral,
  seedRejection,
} from '../verify/compiler/trace-witness-seed-slots.ts'
import { isNestedUnderOwnIdObject } from '../verify/compiler/trace-witness-target-alignment.ts'
import type { EntityRecipe } from './engine-types.ts'
import {
  entityKindFromActionExport,
  inferEntityKindFromPath,
  TENANT_CONTEXT_HEADER_RE,
} from './persona-object-ledger.ts'
import type { RedactedBodySkeleton, WireProtocolHeaders } from './wire-template-catalog.ts'

/** Protocol framing headers a replayed create / readback must carry verbatim (never credentials). */
export const PROTOCOL_HEADER_NAMES: readonly string[] = [
  'content-type',
  'next-action',
  'x-trpc-source',
  'apollo-require-preflight',
]
/** Response media a protocol negotiates through `Accept` (Next.js Flight, GraphQL-over-HTTP): replayed verbatim. */
const NEGOTIATED_ACCEPT_MEDIA: readonly string[] = [
  'text/x-component',
  'application/graphql-response+json',
]
const FLIGHT_ACCEPT = 'text/x-component'
const QUERY_CANARY_TARGETS: ReadonlySet<string> = new Set([
  'query_json',
  'query_graphql_inline_arg',
])
// @syntactic-regex: wire-grammar — React Flight row prefix (`<hex id>:`) on every non-empty line of an RSC payload.
const FLIGHT_ROW_RE = /^[0-9a-f]{1,8}:/i
const FLIGHT_MEDIA = Object.freeze({ 'content-type': FLIGHT_ACCEPT })
const MAX_PARSE_BYTES = ENTITY_FACTORY_PARSE_BUDGETS.maxParseBodyBytes
let parseBodyTruncations = 0
/** Process-monotonic count of bodies over `ENTITY_FACTORY_PARSE_BUDGETS.maxParseBodyBytes` (factory reports deltas). */
export const parseBodyTruncationCount = (): number => parseBodyTruncations
/** Count one body whose decode was clipped (byte ceiling or leaf-walk depth ceiling). */
export const recordParseBodyTruncation = (): void => {
  parseBodyTruncations += 1
}
const FORM_PLACEHOLDER = 'kovo'
const MULTIPART_BOUNDARY = 'kovoEntityFactoryBoundary'
const codec = new BidirectionalSlotCodec()

/**
 * A learned readback: encoded wire request + the codec slot path carrying the entity id (`null` = collection readback
 * replayed verbatim; it attests only when its listing carries both the freshly minted id and the canary).
 */
export interface ReadbackWire {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly idSlot: string | null
  readonly numericId: boolean
}
export interface ReadbackRequest {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const ok2xx = (s: number): boolean => s >= 200 && s < 300

function headerOf(headers: Readonly<Record<string, string>>, name: string): string | undefined {
  for (const [k, v] of Object.entries(headers))
    if (k.toLowerCase() === name && v.trim()) return v.trim()
  return undefined
}

/**
 * Replayed framing headers of a captured frame: protocol headers (content-type included), tenant-context headers
 * (`TENANT_CONTEXT_HEADER_RE`, rebound to the minting persona's tenant at mint time), and a protocol-negotiated `Accept`
 * (`text/x-component` / `application/graphql-response+json`). A Next-Action frame always replays `Accept:
 * text/x-component` (a JSON `Accept` makes Server Actions answer a non-Flight page); credentials are never captured.
 */
export function protocolHeadersOfFrame(
  headers: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const name of PROTOCOL_HEADER_NAMES) {
    const v = headerOf(headers, name)
    if (v) out[name] = v
  }
  for (const [k, v] of Object.entries(headers)) {
    const name = k.trim().toLowerCase()
    if (TENANT_CONTEXT_HEADER_RE.test(name) && v.trim()) out[name] = v.trim()
  }
  const accept = headerOf(headers, 'accept')
  if (accept && NEGOTIATED_ACCEPT_MEDIA.some(m => accept.toLowerCase().includes(m)))
    out.accept = accept
  else if (out['next-action']) out.accept = FLIGHT_ACCEPT
  return out
}

/** `Accept` a setup send carries: the replayed header verbatim, Flight for Next-Actions, else JSON. */
export function acceptFor(headers: Readonly<Record<string, string>> | undefined): string {
  const h = headers ?? {}
  return headerOf(h, 'accept') ?? (headerOf(h, 'next-action') ? FLIGHT_ACCEPT : 'application/json')
}

/**
 * Entity kind of a frame (multiplexed frames carry their canonical `opId` after `#` in `operationKey`); a Next-Action
 * frame whose action id the static surface names (`actionExports`: action id -> export name) takes the export's entity.
 */
export function frameEntityKind(
  f: Pick<CapturedWireFrame, 'operationKey' | 'pathTemplate'> &
    Partial<Pick<CapturedWireFrame, 'requestHeaders'>>,
  actionExports?: ReadonlyMap<string, string>,
): string {
  const actionId = f.requestHeaders ? headerOf(f.requestHeaders, 'next-action') : undefined
  const fromExport = actionId
    ? entityKindFromActionExport(actionExports?.get(actionId.toLowerCase()))
    : null
  if (fromExport) return fromExport
  const hash = f.operationKey.indexOf('#')
  return inferEntityKindFromPath(
    f.pathTemplate,
    hash >= 0 ? f.operationKey.slice(hash + 1) : undefined,
  )
}

/**
 * Response body -> JSON value: a `text/x-component` response is decoded as React Flight FIRST (length-prefixed
 * `T<hexlen>,` text rows span lines, so a per-line row check would reject them), then JSON, then a header-less Flight
 * stream whose every line is a row.
 */
export function parseJsonOrFlightBody(
  text: string | null | undefined,
  headers?: Readonly<Record<string, string>> | null,
): unknown {
  if (!text) return undefined
  if (text.length > MAX_PARSE_BYTES) {
    recordParseBodyTruncation()
    return undefined
  }
  const ct = headers ? (headerOf(headers, 'content-type') ?? '') : ''
  if (ct.toLowerCase().startsWith(FLIGHT_ACCEPT)) return extractNextActionFlightData(headers, text)
  try {
    return JSON.parse(text) as unknown
  } catch {
    // Non-JSON bodies (HTML / empty / Flight without a content-type) are expected: try header-less Flight rows.
    const rows = text.split(/\r?\n/).filter(Boolean)
    return rows.length > 0 && rows.every(l => FLIGHT_ROW_RE.test(l))
      ? extractNextActionFlightData(FLIGHT_MEDIA, text)
      : undefined
  }
}

const isTokenChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)

/**
 * Whole-token presence of an entity id in request text (path + body): `1` never matches inside `?batch=1`, `12` or
 * `id_1x`, so a minted integer PK is not mistaken for a value the request already carried.
 */
export function hasRequestEntityToken(sent: string, id: string): boolean {
  if (!id) return false
  const text = sent.replace(/([?&])batch=(?:1|true)(?=&|$|\n)/g, '$1')
  for (let at = text.indexOf(id); at >= 0; at = text.indexOf(id, at + 1)) {
    if (!isTokenChar(text[at - 1]) && !isTokenChar(text[at + id.length])) return true
  }
  return false
}

/** Candidate canary leaf: mutable string in the body, or inside query JSON / GraphQL inline args (never path / plain query). */
export function isCanaryLeaf(tree: SlotTree, l: SlotNode): boolean {
  if (!l.mutable || typeof l.value !== 'string' || l.meta?.flightSentinel === true) return false
  return (
    l.location === 'body' || QUERY_CANARY_TARGETS.has(tree.framing.targets.get(l.path)?.kind ?? '')
  )
}

/** Root-entity leaves ahead of leaves nested under a child object carrying its own id (stable otherwise). */
export const rootEntityFirst = (leaves: readonly SlotNode[]): SlotNode[] =>
  [...leaves].sort(
    (a, b) =>
      Number(isNestedUnderOwnIdObject(a, leaves)) - Number(isNestedUnderOwnIdObject(b, leaves)),
  )

/**
 * Free-text canary slots of a request, ranked by VALUE SHAPE (never by key name): candidate leaves whose value is not an
 * id ref / URL / email / numeral / timestamp (`seedRejection`), not a closed-set enum literal (`isClosedSetLeaf`) and not
 * a vault-classified entity id; prose-shaped values ahead of code-identifier literals, root entity ahead of nested
 * children. `[]` = the request has no slot a create could carry a canary in (a read-only action / lookup).
 */
export function rankCanaryLeaves(
  tree: SlotTree,
  idLiterals: ReadonlySet<string> = new Set(),
): SlotNode[] {
  const ranked = rootEntityFirst(tree.leaves).filter(
    l =>
      isCanaryLeaf(tree, l) &&
      !idLiterals.has(String(l.value)) &&
      seedRejection(l) === null &&
      !isClosedSetLeaf(l),
  )
  return ranked
    .map((l, i) => ({ l, i, ident: isIdentifierLiteral(String(l.value)) ? 1 : 0 }))
    .sort((a, b) => a.ident - b.ident || a.i - b.i)
    .map(x => x.l)
}

/**
 * Self-id first ranking of freshly minted response ids, by the KEY SHAPE of the JSON pointer's last segment: a self id
 * key (`id`, `uid`, `uuid`) first, then `<kind>Id` / `<kind>_id`, then other id-ref keys, then any other value (metadata
 * integers such as a `version` counter last). Stable within a rank.
 */
export function rankMintedResponseIds<T extends { readonly pointer: string }>(
  leaves: readonly T[],
  entityKind: string,
): T[] {
  const kind = entityKind.toLowerCase().replace(/[^a-z0-9]/g, '')
  const rank = (l: T): number => {
    const key = l.pointer.split('/').at(-1) ?? ''
    const shape = baselineIdKeyKind(key)
    if (shape === 'self') return 0
    if (shape === 'ref')
      return kind &&
        key
          .toLowerCase()
          .replace(/[^a-z0-9]/g, '')
          .startsWith(kind)
        ? 1
        : 2
    return 3
  }
  return leaves
    .map((l, i) => ({ l, i, r: rank(l) }))
    .sort((a, b) => a.r - b.r || a.i - b.i)
    .map(x => x.l)
}

/**
 * A captured Next-Action frame that cannot seed a create: no free-text canary slot (`rankCanaryLeaves` empty), or a
 * Flight LIST payload (array result) echoing none of the request's leaves (a listing / lookup action, not a create).
 */
export function isReadOnlyActionFrame(
  f: CapturedWireFrame,
  idLiterals: ReadonlySet<string>,
): boolean {
  if (f.transport !== 'next-action') return false
  const tree = frameTree(f)
  const slots = rankCanaryLeaves(tree, idLiterals)
  if (slots.length === 0) return true
  const payload = parseJsonOrFlightBody(f.rawResponseBody, f.responseHeaders)
  if (!Array.isArray(payload)) return false
  const body = f.rawResponseBody ?? ''
  return !slots.some(l => String(l.value).length >= 3 && body.includes(String(l.value)))
}

const scalarText = (l: SlotNode): string | undefined =>
  typeof l.value === 'string' || (typeof l.value === 'number' && Number.isFinite(l.value))
    ? String(l.value)
    : undefined

function frameTree(f: CapturedWireFrame): SlotTree {
  const body = f.rawRequestBody ?? undefined
  return codec.decode({
    method: f.method.toUpperCase(),
    path: f.pathAndQuery,
    headers: protocolHeadersOfFrame(f.requestHeaders),
    ...(body !== undefined ? { body } : {}),
  })
}

/** Last literal (non-parameter) path segment of a route template (`/api/v1/client/:id/items` -> `items`). */
function trailingLiteralSegment(pathTemplate: string): string | undefined {
  return pathTemplate
    .split('/')
    .filter(s => s && !s.startsWith(':') && !s.startsWith('{'))
    .at(-1)
}

/** Same-kind read for a create: identical entity kind, or (non-multiplexed routes) the same trailing collection segment. */
function sameKindRead(
  create: CapturedWireFrame,
  r: CapturedWireFrame,
  entityKind: string,
): boolean {
  if (frameEntityKind(r) === entityKind) return true
  if (create.operationKey.includes('#') || r.operationKey.includes('#')) return false
  const seg = trailingLiteralSegment(create.pathTemplate)
  return seg !== undefined && seg === trailingLiteralSegment(r.pathTemplate)
}

/** Replay-eligible read frame: successful same-origin non-mutation frame with an untruncated response body. */
function readableFrame(create: CapturedWireFrame, r: CapturedWireFrame): boolean {
  if (r === create || r.isMutation || r.origin !== create.origin || !ok2xx(r.status)) return false
  return !(
    r.pathTruncated ||
    r.requestBodyTruncated ||
    r.responseBodyTruncated ||
    !r.rawResponseBody
  )
}

function wireOf(tree: SlotTree, idSlot: string | null, numericId: boolean): ReadbackWire {
  const wire = codec.encode(tree)
  return {
    method: wire.method,
    path: wire.path,
    ...(Object.keys(wire.headers).length > 0 ? { headers: wire.headers } : {}),
    ...(wire.body !== undefined ? { body: wire.body } : {}),
    idSlot,
    numericId,
  }
}

/**
 * Readback for a create frame:
 *   1. By-id: first successful same-origin, same-kind non-mutation frame carrying a vault-classified entity id echoed
 *      by its response.
 *   2. Collection (non-echoing creates with no by-id read): first such frame whose response lists a minted id from the
 *      create (absent from the create's request). Kind matching also accepts a non-multiplexed read sharing the create's
 *      trailing collection segment when wrapper words shift inferred path kinds; the minted id binds the listing.
 */
export function learnReadbackWire(
  create: CapturedWireFrame,
  frames: readonly CapturedWireFrame[],
  entityKind: string,
): ReadbackWire | null {
  for (const r of frames) {
    if (!readableFrame(create, r) || frameEntityKind(r) !== entityKind) continue
    const ids = new Set(r.entityIds)
    const tree = frameTree(r)
    const leaf = tree.leaves.find(l => {
      const v = l.mutable ? scalarText(l) : undefined
      return v !== undefined && ids.has(v) && r.rawResponseBody!.includes(v)
    })
    if (leaf) return wireOf(tree, leaf.path, typeof leaf.value === 'number')
  }
  const sent = `${create.pathAndQuery}\n${create.rawRequestBody ?? ''}`
  const minted = create.entityIds.filter(id => !hasRequestEntityToken(sent, id))
  if (minted.length === 0) return null
  const listing = frames.find(
    r =>
      readableFrame(create, r) &&
      sameKindRead(create, r, entityKind) &&
      minted.some(id => r.rawResponseBody!.includes(id)),
  )
  return listing ? wireOf(frameTree(listing), null, false) : null
}

/** Encode a learned readback with `entityId` patched into its id slot (framing preserved; collection reads verbatim). */
export function readbackRequest(rb: ReadbackWire, entityId: string): ReadbackRequest {
  if (rb.idSlot === null) {
    return {
      method: rb.method,
      path: rb.path,
      ...(rb.headers ? { headers: rb.headers } : {}),
      ...(rb.body !== undefined ? { body: rb.body } : {}),
    }
  }
  const tree = codec.decode({
    method: rb.method,
    path: rb.path,
    headers: rb.headers ?? {},
    ...(rb.body !== undefined ? { body: rb.body } : {}),
  })
  const next = rb.numericId && /^\d+$/.test(entityId) ? Number(entityId) : entityId
  const wire = codec.encode(codec.patchSlot(tree, rb.idSlot, next))
  return {
    method: wire.method,
    path: wire.path,
    ...(Object.keys(wire.headers).length > 0 ? { headers: wire.headers } : {}),
    ...(wire.body !== undefined ? { body: wire.body } : {}),
  }
}

/** Rebuild a sendable body template from a redacted wire skeleton (placeholders -> neutral literals; redactions dropped). */
export function templateFromShape(node: unknown): unknown {
  if (typeof node === 'string') {
    if (node === '<number>') return 1
    if (node === '<boolean>') return false
    return node.startsWith('[redacted') || node === '<nested>' || node === '<unknown>'
      ? undefined
      : node
  }
  if (Array.isArray(node)) return node.map(templateFromShape).filter(v => v !== undefined)
  if (isRecord(node)) {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node)) {
      const t = templateFromShape(v)
      if (t !== undefined) out[k] = t
    }
    return out
  }
  return node ?? null
}

export function protocolHeadersOf(h: WireProtocolHeaders): Record<string, string> | undefined {
  const out: Record<string, string> = {
    ...(h.nextAction ? { 'next-action': h.nextAction } : {}),
    ...(h.xTrpcSource ? { 'x-trpc-source': h.xTrpcSource } : {}),
    ...(h.apolloRequirePreflight ? { 'apollo-require-preflight': h.apolloRequirePreflight } : {}),
  }
  return Object.keys(out).length > 0 ? out : undefined
}

/** Sendable create body per skeleton kind: JSON-shaped kinds keep a JSON template; GraphQL / form / multipart ride as wire text. */
export type ExemplarBody = Pick<EntityRecipe, 'bodyTemplate' | 'contentType'> & {
  readonly wireBody?: string
}
export function exemplarBody(
  sk: RedactedBodySkeleton,
  ct: string | undefined,
): ExemplarBody | null {
  if (sk.kind === 'json' || sk.kind === 'trpc' || sk.kind === 'next_action') {
    return sk.jsonShape === undefined
      ? null
      : { bodyTemplate: templateFromShape(sk.jsonShape), ...(ct ? { contentType: ct } : {}) }
  }
  if (sk.kind === 'graphql') {
    if (!sk.graphqlQuery) return null
    const variables = sk.variablesShape ? { variables: templateFromShape(sk.variablesShape) } : {}
    const op = sk.graphqlOperationName ? { operationName: sk.graphqlOperationName } : {}
    return {
      wireBody: JSON.stringify({ query: sk.graphqlQuery, ...op, ...variables }),
      contentType: 'application/json',
    }
  }
  const fields = sk.kind === 'form' ? (sk.formFields ?? []) : []
  if (fields.length === 0) return null
  if ((ct ?? '').toLowerCase().includes('multipart/form-data')) {
    const parts = fields.map(
      n =>
        `--${MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${FORM_PLACEHOLDER}\r\n`,
    )
    const contentType = `multipart/form-data; boundary=${MULTIPART_BOUNDARY}`
    return { wireBody: `${parts.join('')}--${MULTIPART_BOUNDARY}--\r\n`, contentType }
  }
  const wireBody = fields.map(n => `${encodeURIComponent(n)}=${FORM_PLACEHOLDER}`).join('&')
  return { wireBody, contentType: 'application/x-www-form-urlencoded' }
}
