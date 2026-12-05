/**
 * Protocol-Agnostic `RequestCompiler` over `BidirectionalSlotCodec` (`layer: core`, non-kernel).
 *
 * Strictly non-kernel: never imported by `src/server/kernel/*` or `src/server/protocol/operation-ir.ts`.
 * Pure, synchronous, zero I/O, zero external dependencies. Enforces Formal Zero-FP Invariants:
 *  - I1 `OperationIdentityInvariant`: compiled requests preserve canonical `OperationKey`; patching
 *    immutable protocol-control nodes (`jsonrpc`, `method`, `id`, GraphQL `query`/`operationName`,
 *    tRPC `meta`/procedure, Next-Flight `$ACTION_*`, credential headers) fails closed.
 *  - I2 `LensFrameIsolationInvariant`: delegates slot mutations to `BidirectionalSlotCodec`.
 *  - I4 `AntiReflectionAndControlHygieneInvariant`: `compileControlEnvelope` strips canaries and
 *    rewrites exact-match tenant values across ALL mutable `SlotTree` leaves (zero regex splicing).
 *  - I5 `BatchProjectionAtomicityInvariant`: `decodeTemplate` projects batched tRPC / GraphQL /
 *    JSON-RPC envelopes atomically to a single `batchIndex`.
 */
import { resolveEntitySlots, type ResolveEntitySlotsContext } from './entity-slot.ts'
import { decodeProtocolRequest, type DecodedRequest } from './operation-ir.ts'
import {
  BidirectionalSlotCodec,
  projectBatchIndex,
  type SlotTree,
  type SlotValue,
  type WireEnvelopeFormat,
  type WireEnvelopeOutput,
} from './slot-codec.ts'

const SLOT_CODEC = new BidirectionalSlotCodec()

export interface WireOperationInput {
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly pathTemplate?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly transport?: string
  /** Optional batch index for atomic single-operation projection (Invariant I5). */
  readonly batchIndex?: number
}

export interface CompiledRequestTemplate {
  readonly origin: string
  readonly tree: SlotTree
  readonly decoded: DecodedRequest
  readonly operationKey: string
  readonly format: WireEnvelopeFormat
  readonly bodyWasJsonObject: boolean
}

export interface VariantBinding {
  readonly slotPath?: string
  readonly value: SlotValue
  readonly resolve?: ResolveEntitySlotsContext
  readonly patchAllMatches?: boolean
}

export type CompileVariantFailureCode =
  | 'immutable_control_slot'
  | 'operation_identity_drift'
  | 'no_matching_slot'
  | 'slot_patch_failed'

export type CompileVariantResult =
  | {
      readonly ok: true
      readonly request: WireEnvelopeOutput & {
        readonly origin: string
        readonly operationKey: string
      }
      readonly tree: SlotTree
      readonly patchedSlotPaths: readonly string[]
    }
  | {
      readonly ok: false
      readonly reasonCode: CompileVariantFailureCode
      readonly detail: string
    }

export interface CompileControlEnvelopeOptions {
  readonly stripCanaries?: readonly string[]
  readonly canaryPlaceholder?: string
  readonly tenantRewrite?: {
    readonly from: string
    readonly to: string
  }
  readonly overrides?: readonly VariantBinding[]
}

export interface ReadbackRecipeLike {
  readonly origin?: string
  readonly method?: string
  readonly path?: string
  readonly readbackPath?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly slotPath?: string
}

const DEFAULT_CONTROL_PLACEHOLDER = 'kovo_anon_control_probe'
const ID_TOKEN_RE = /\{\{id\}\}|\{id\}/

function normalizeOperationInput(op: WireOperationInput): {
  readonly origin: string
  readonly method: string
  readonly headers: Record<string, string>
  readonly bodyStr?: string
  readonly bodyWasJsonObject: boolean
} {
  const origin = op.origin ?? ''
  const method = op.method.trim().toUpperCase() || 'GET'
  const headers: Record<string, string> = op.headers ? { ...op.headers } : {}
  if (op.body === undefined) return { origin, method, headers, bodyWasJsonObject: false }
  if (typeof op.body === 'string') {
    return { origin, method, headers, bodyStr: op.body, bodyWasJsonObject: false }
  }
  if (!Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) {
    headers['content-type'] = 'application/json'
  }
  return { origin, method, headers, bodyStr: JSON.stringify(op.body), bodyWasJsonObject: true }
}

/**
 * Decode an operation template into a `CompiledRequestTemplate` carrying its `SlotTree` and
 * canonical `OperationKey`, projecting batched envelopes atomically when `batchIndex` is set (I5).
 */
export function decodeTemplate(op: WireOperationInput): CompiledRequestTemplate {
  const norm = normalizeOperationInput(op)
  let tree = SLOT_CODEC.decode({
    method: norm.method,
    path: op.path,
    headers: norm.headers,
    ...(norm.bodyStr !== undefined ? { body: norm.bodyStr } : {}),
    ...(op.transport !== undefined ? { transport: op.transport } : {}),
    ...(op.pathTemplate !== undefined ? { pathTemplate: op.pathTemplate } : {}),
  })
  if (op.batchIndex !== undefined) tree = projectBatchIndex(tree, op.batchIndex)
  const enc = SLOT_CODEC.encode(tree)
  const decoded = decodeProtocolRequest({
    origin: norm.origin,
    method: enc.method,
    path: enc.path,
    headers: enc.headers,
    ...(enc.body !== undefined ? { body: enc.body } : {}),
  })
  return {
    origin: norm.origin,
    tree,
    decoded,
    operationKey: decoded.operationKey,
    format: tree.format,
    bodyWasJsonObject: norm.bodyWasJsonObject,
  }
}

function isImmutableExplicitSlot(tree: SlotTree, slotPath: string): boolean {
  const node = tree.nodes.get(slotPath)
  if (!node) return false
  return (
    !node.mutable ||
    node.meta?.protocolControl === true ||
    node.meta?.flightControlPart === true ||
    node.meta?.flightSentinel === true
  )
}

function verifyOperationIdentity(
  tpl: CompiledRequestTemplate,
  curTree: SlotTree,
  out: WireEnvelopeOutput,
  patchedSlotPaths: readonly string[],
):
  | { readonly ok: true; readonly operationKey: string }
  | { readonly ok: false; readonly detail: string } {
  const post = decodeProtocolRequest({
    origin: tpl.origin,
    method: out.method,
    path: out.path,
    headers: out.headers,
    ...(out.body !== undefined ? { body: out.body } : {}),
  })
  if (post.transport !== tpl.decoded.transport) {
    return { ok: false, detail: `transport drifted: ${tpl.decoded.transport} -> ${post.transport}` }
  }
  const patchedPathIndices = new Set<number>()
  for (const p of patchedSlotPaths) {
    if (p.startsWith('path.')) {
      const idx = Number(p.slice('path.'.length))
      if (Number.isInteger(idx)) patchedPathIndices.add(idx)
    }
  }
  if (tpl.decoded.transport !== 'rest' || patchedPathIndices.size === 0) {
    if (post.operationKey !== tpl.operationKey) {
      return {
        ok: false,
        detail: `operationKey drifted: ${tpl.operationKey} -> ${post.operationKey}`,
      }
    }
    return { ok: true, operationKey: post.operationKey }
  }
  if (post.key.method !== tpl.decoded.key.method) {
    return {
      ok: false,
      detail: `REST method drifted: ${tpl.decoded.key.method} -> ${post.key.method}`,
    }
  }
  const origSegs = tpl.tree.framing.pathSegments
  const postSegs = curTree.framing.pathSegments
  if (postSegs.length !== origSegs.length) {
    return {
      ok: false,
      detail: `REST path segment count drifted: ${origSegs.length} -> ${postSegs.length}`,
    }
  }
  for (let i = 0; i < origSegs.length; i += 1) {
    if (!patchedPathIndices.has(i) && postSegs[i] !== origSegs[i]) {
      return { ok: false, detail: `unpatched REST path segment ${i} drifted` }
    }
  }
  const hasParamTemplate =
    Boolean(tpl.tree.pathTemplate) &&
    tpl.tree.leaves.some(l => l.location === 'path' && l.meta?.isTemplateParam === true)
  if (hasParamTemplate) {
    for (const idx of patchedPathIndices) {
      const origLeaf = tpl.tree.nodes.get(`path.${idx}`)
      if (origLeaf && origLeaf.meta?.isTemplateParam !== true) {
        return { ok: false, detail: `static REST path segment ${idx} mutated against pathTemplate` }
      }
    }
  }
  return { ok: true, operationKey: tpl.operationKey }
}

function resolveBindingPaths(tree: SlotTree, b: VariantBinding): string[] {
  if (b.slotPath) return [b.slotPath]
  const resolved = resolveEntitySlots(tree, b.resolve)
  if (resolved.length === 0) return []
  if (!b.patchAllMatches) return [resolved[0]!.slotPath]
  const topPriority = resolved[0]!.priority
  const atTop = resolved.filter(s => s.priority === topPriority)
  if (topPriority === 2) return atTop.map(s => s.slotPath)
  const seenBatch = new Set<string>()
  const picked: string[] = []
  for (const s of atTop) {
    const g = s.batchIndex !== undefined ? `b:${s.batchIndex}` : 'single'
    if (seenBatch.has(g)) continue
    seenBatch.add(g)
    picked.push(s.slotPath)
  }
  return picked
}

/**
 * Compile a variant request by patching one or more `VariantBinding`s onto `tpl`, enforcing
 * Invariant I1 (`OperationIdentityInvariant`) fail-closed on immutable protocol-control nodes
 * and operation-identity drift.
 */
export function compileVariant(
  tpl: CompiledRequestTemplate,
  bindings: readonly VariantBinding[] | VariantBinding,
): CompileVariantResult {
  const list = Array.isArray(bindings) ? bindings : [bindings]
  let curTree = tpl.tree
  const patchedSlotPaths: string[] = []

  for (const b of list) {
    if (b.slotPath && isImmutableExplicitSlot(curTree, b.slotPath)) {
      return {
        ok: false,
        reasonCode: 'immutable_control_slot',
        detail: `Slot "${b.slotPath}" is an immutable protocol-control node`,
      }
    }
    const targetPaths = resolveBindingPaths(curTree, b)
    if (targetPaths.length === 0) {
      return {
        ok: false,
        reasonCode: 'no_matching_slot',
        detail: `No patchable EntitySlot resolved for ${tpl.operationKey}`,
      }
    }
    for (const slotPath of targetPaths) {
      if (isImmutableExplicitSlot(curTree, slotPath)) {
        return {
          ok: false,
          reasonCode: 'immutable_control_slot',
          detail: `Slot "${slotPath}" is an immutable protocol-control node`,
        }
      }
      try {
        curTree = SLOT_CODEC.patchSlot(curTree, slotPath, b.value)
        patchedSlotPaths.push(slotPath)
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const isControl =
          msg.includes('immutable_control_slot') || msg.includes('immutable header slot')
        return {
          ok: false,
          reasonCode: isControl ? 'immutable_control_slot' : 'slot_patch_failed',
          detail: msg,
        }
      }
    }
  }

  const out = SLOT_CODEC.encode(curTree)
  const idCheck = verifyOperationIdentity(tpl, curTree, out, patchedSlotPaths)
  if (!idCheck.ok) {
    return { ok: false, reasonCode: 'operation_identity_drift', detail: idCheck.detail }
  }
  return {
    ok: true,
    request: { ...out, origin: tpl.origin, operationKey: idCheck.operationKey },
    tree: curTree,
    patchedSlotPaths,
  }
}

/**
 * Compile a sanitized control envelope (Invariant I4): strips every forbidden canary across ALL
 * mutable `SlotTree` leaves (path, query, GraphQL vars/inline args, tRPC SuperJSON, JSON-RPC
 * params, form, multipart, Flight, allowlisted headers) and rewrites exact-match tenant values.
 */
export function compileControlEnvelope(
  tpl: CompiledRequestTemplate,
  opts?: CompileControlEnvelopeOptions,
): CompileVariantResult {
  const canaries = (opts?.stripCanaries ?? []).filter(c => c.length > 0)
  const placeholder = opts?.canaryPlaceholder ?? DEFAULT_CONTROL_PLACEHOLDER
  const tenantFrom = opts?.tenantRewrite?.from.trim() ?? ''
  const tenantTo = opts?.tenantRewrite?.to ?? ''
  const bindings: VariantBinding[] = []

  for (const leaf of tpl.tree.leaves) {
    if (
      !leaf.mutable ||
      leaf.kind !== 'scalar' ||
      leaf.meta?.protocolControl === true ||
      leaf.meta?.flightSentinel === true ||
      leaf.meta?.flightControlPart === true
    ) {
      continue
    }
    if (typeof leaf.value !== 'string') continue
    let next = leaf.value
    for (const canary of canaries) {
      if (next.includes(canary)) next = next.split(canary).join(placeholder)
    }
    if (tenantFrom && next === tenantFrom) next = tenantTo
    if (next !== leaf.value) bindings.push({ slotPath: leaf.path, value: next })
  }

  for (const ov of opts?.overrides ?? []) bindings.push(ov)

  if (bindings.length === 0) {
    const out = SLOT_CODEC.encode(tpl.tree)
    return {
      ok: true,
      request: { ...out, origin: tpl.origin, operationKey: tpl.operationKey },
      tree: tpl.tree,
      patchedSlotPaths: [],
    }
  }
  return compileVariant(tpl, bindings)
}

/**
 * Compile a protocol-agnostic readback envelope for `entityId` from an explicit readback recipe,
 * catalog entry, or target template fallback, preserving Invariant I1 across REST and non-REST.
 */
export function compileReadbackEnvelope(
  targetTpl: CompiledRequestTemplate,
  recipeOrCatalog: ReadbackRecipeLike | undefined,
  entityId: string,
): CompileVariantResult {
  const explicitPath = recipeOrCatalog?.readbackPath ?? recipeOrCatalog?.path
  const rbOp: WireOperationInput = explicitPath
    ? {
        origin: recipeOrCatalog?.origin ?? targetTpl.origin,
        method: recipeOrCatalog?.method ?? 'GET',
        path: explicitPath,
        ...(recipeOrCatalog?.headers ? { headers: recipeOrCatalog.headers } : {}),
        ...(recipeOrCatalog?.body !== undefined ? { body: recipeOrCatalog.body } : {}),
      }
    : targetTpl.decoded.transport === 'rest'
      ? {
          origin: targetTpl.origin,
          method: 'GET',
          path: targetTpl.tree.path,
          headers: targetTpl.tree.headers,
        }
      : {
          origin: targetTpl.origin,
          method: targetTpl.tree.method,
          path: targetTpl.tree.path,
          headers: targetTpl.tree.headers,
          ...(SLOT_CODEC.encode(targetTpl.tree).body !== undefined
            ? { body: SLOT_CODEC.encode(targetTpl.tree).body }
            : {}),
        }

  const rbTpl = decodeTemplate(rbOp)
  const unchanged = (): CompileVariantResult => ({
    ok: true,
    request: {
      ...SLOT_CODEC.encode(rbTpl.tree),
      origin: rbTpl.origin,
      operationKey: rbTpl.operationKey,
    },
    tree: rbTpl.tree,
    patchedSlotPaths: [],
  })
  if (!entityId) return unchanged()

  const tokenBindings: VariantBinding[] = []
  for (const leaf of rbTpl.tree.leaves) {
    if (
      !leaf.mutable ||
      leaf.kind !== 'scalar' ||
      typeof leaf.value !== 'string' ||
      !ID_TOKEN_RE.test(leaf.value)
    ) {
      continue
    }
    tokenBindings.push({
      slotPath: leaf.path,
      value: leaf.value.split('{{id}}').join(entityId).split('{id}').join(entityId),
    })
  }
  if (tokenBindings.length > 0) return compileVariant(rbTpl, tokenBindings)
  if (recipeOrCatalog?.slotPath)
    return compileVariant(rbTpl, { slotPath: recipeOrCatalog.slotPath, value: entityId })
  const slots = resolveEntitySlots(rbTpl.tree)
  return slots.length > 0
    ? compileVariant(rbTpl, { slotPath: slots[0]!.slotPath, value: entityId })
    : unchanged()
}
