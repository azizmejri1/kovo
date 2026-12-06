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
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { BidirectionalSlotCodec, type SlotNode, type SlotTree } from '../protocol/slot-codec.ts'
import type { EntityRecipe } from './engine-types.ts'
import { inferEntityKindFromPath } from './persona-object-ledger.ts'
import type { RedactedBodySkeleton, WireProtocolHeaders } from './wire-template-catalog.ts'

/** Protocol framing headers a replayed create / readback must carry verbatim (never credentials). */
export const PROTOCOL_HEADER_NAMES: readonly string[] = [
  'content-type',
  'next-action',
  'x-trpc-source',
  'apollo-require-preflight',
]
const FORM_PLACEHOLDER = 'kovo'
const MULTIPART_BOUNDARY = 'kovoEntityFactoryBoundary'
const codec = new BidirectionalSlotCodec()

/** A learned by-id read: encoded wire request + the codec slot path carrying the entity id. */
export interface ReadbackWire {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly idSlot: string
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

/** Protocol framing headers of a captured frame (content-type included; credentials never captured). */
export function protocolHeadersOfFrame(
  headers: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const name of PROTOCOL_HEADER_NAMES) {
    const v = headerOf(headers, name)
    if (v) out[name] = v
  }
  return out
}

/** Entity kind of a frame (multiplexed frames carry their canonical `opId` after `#` in `operationKey`). */
export function frameEntityKind(
  f: Pick<CapturedWireFrame, 'operationKey' | 'pathTemplate'>,
): string {
  const hash = f.operationKey.indexOf('#')
  return inferEntityKindFromPath(
    f.pathTemplate,
    hash >= 0 ? f.operationKey.slice(hash + 1) : undefined,
  )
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

/**
 * By-id readback for a create frame: the first successful same-origin, same-kind non-mutation frame whose request
 * carries a vault-classified entity id (path segment, query JSON, GraphQL variable / inline arg) echoed by its response.
 */
export function learnReadbackWire(
  create: CapturedWireFrame,
  frames: readonly CapturedWireFrame[],
  entityKind: string,
): ReadbackWire | null {
  for (const r of frames) {
    if (r === create || r.isMutation || r.origin !== create.origin || !ok2xx(r.status)) continue
    if (r.pathTruncated || r.requestBodyTruncated || r.responseBodyTruncated || !r.rawResponseBody)
      continue
    if (frameEntityKind(r) !== entityKind) continue
    const ids = new Set(r.entityIds)
    const tree = frameTree(r)
    const leaf = tree.leaves.find(l => {
      const v = l.mutable ? scalarText(l) : undefined
      return v !== undefined && ids.has(v) && r.rawResponseBody!.includes(v)
    })
    if (!leaf) continue
    const wire = codec.encode(tree)
    return {
      method: wire.method,
      path: wire.path,
      ...(Object.keys(wire.headers).length > 0 ? { headers: wire.headers } : {}),
      ...(wire.body !== undefined ? { body: wire.body } : {}),
      idSlot: leaf.path,
      numericId: typeof leaf.value === 'number',
    }
  }
  return null
}

/** Encode a learned readback with `entityId` patched into its id slot (framing preserved by the codec). */
export function readbackRequest(rb: ReadbackWire, entityId: string): ReadbackRequest {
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
