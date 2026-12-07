/**
 * Wave #9 kind-scoped entity-id disambiguation for witness replay (pure, zero I/O). Per-table auto-increment primary
 * keys collide across entity kinds (`project=1`, `export=1`, `task=1`), so a flat `recorded -> fresh` id map marks the
 * bare value globally ambiguous and cannot rebind a dual-kind URL (`/a/1/b/1/c`). Every learned rebinding is also keyed
 * by the structural entity kind of its producer response leaf (JSON key, owning ancestor, or created collection path
 * segment) and every consumer slot resolves through its own structural kind (path param name, preceding collection
 * segment, body/query key). Genuine same-kind collisions and unrecognized cross-kind aliases still fail closed with
 * `entity_slot_ambiguous`; the untouched confirmation kernel still decides every verdict.
 */
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { baselineIdKeyKind, snakeKey } from '../inline/live-tenancy-baseline-helpers.ts'
import { singularizeSegment } from './trace-witness-factory-seed.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import { fail, type WitnessReplayFailure } from './trace-witness-plan.ts'
import { isPatchableLeaf } from './trace-witness-seed-slots.ts'
import {
  entityKindStem,
  idStem,
  isArrayElementSlot,
  slotPropertyKey,
} from './trace-witness-slot-key.ts'

interface KindIdEntry {
  readonly nextVal: string
  readonly path: string
  /** True when recorded and fresh values differed (a real mint, not an identity observation). */
  readonly changed: boolean
}

export interface KindIdRegistry {
  /** `${kind}\u0000${oldVal}` -> the unique learned mapping for that entity kind. */
  readonly byKind: Map<string, KindIdEntry>
  /** `${kind}\u0000${oldVal}` -> competing response JSON pointers within the SAME kind. */
  readonly ambiguousByKind: Map<string, string[]>
  /** Recorded values with at least one changed kind-scoped mapping (small-int scalar guard). */
  readonly changedVals: Set<string>
}

/** Round-scoped id state the resolver reads (a `RoundCtx` satisfies it structurally). */
export interface KindIdScope {
  readonly kindIds: KindIdRegistry
  readonly pinned: ReadonlySet<string>
  readonly ambiguous: ReadonlyMap<string, readonly string[]>
}

/** Mutable round state `learnKindIds` updates (kind registry plus the flat legacy id map). */
interface KindLearnState {
  readonly kindIds: KindIdRegistry
  readonly idMap: Map<string, string>
  readonly idPaths: Map<string, string>
  readonly ambiguous: Map<string, string[]>
  readonly pinned: Set<string>
}

export const createKindIdRegistry = (): KindIdRegistry => ({
  byKind: new Map(),
  ambiguousByKind: new Map(),
  changedVals: new Set(),
})

const DIGIT_ONLY_RE = /^\d+$/
// @syntactic-regex: wire-grammar — URL API version segment (`v1`, `V2`).
const VERSION_SEG_RE = /^v\d+$/i
// @syntactic-regex: wire-grammar — slot-path separators (`body.task_ids.0`, `a[0]`).
const SLOT_SEP_RE = /[./[\]]+/
// @syntactic-regex: wire-grammar — RFC 6648 legacy `X-` extension header prefix.
const X_HEADER_PREFIX_RE = /^x-/i
/** Wire-grammar transport wrapper keys around a response payload. */
const RESPONSE_ENVELOPE_KEYS: ReadonlySet<string> = new Set(['data', 'result', 'json'])
/** Wire-grammar transport wrapper keys around a request argument object. */
const REQUEST_ENVELOPE_KEYS: ReadonlySet<string> = new Set(['json', 'variables', 'params', 'data'])

const kindKey = (kind: string, val: string) => `${kind}\u0000${val}`
const isRouteNoise = (seg: string) => seg.toLowerCase() === 'api' || VERSION_SEG_RE.test(seg)

/** Structural entity kind of a key / collection segment (`projectId` / `projects` -> `project`), `''` if generic. */
function canonicalEntityKind(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed || DIGIT_ONLY_RE.test(trimmed) || baselineIdKeyKind(trimmed) === 'self') return ''
  const stem = snakeKey(entityKindStem(trimmed))
  if (stem.length < 2 || DIGIT_ONLY_RE.test(stem)) return ''
  const words = stem.split('_')
  return [...words.slice(0, -1), singularizeSegment(words.at(-1)!)].join('_')
}

const pathLeaves = (tpl: CompiledRequestTemplate): SlotNode[] =>
  tpl.tree.leaves
    .filter(l => l.location === 'path')
    .sort((a, b) => Number(a.meta?.pathSegmentIndex ?? 0) - Number(b.meta?.pathSegmentIndex ?? 0))

/** Kind of the resource a REST endpoint addresses: its last static, non-ref path segment (`/a/1/exports` -> `export`). */
function endpointEntityKind(tpl: CompiledRequestTemplate): string {
  if (tpl.decoded.transport !== 'rest') return ''
  const segs = pathLeaves(tpl)
  for (let i = segs.length - 1; i >= 0; i--) {
    const l = segs[i]!
    const val = String(l.value ?? '')
    if (isEntityRefSlotValue(l) || l.meta?.isTemplateParam === true) continue
    if (!val || DIGIT_ONLY_RE.test(val) || isRouteNoise(val)) continue
    return canonicalEntityKind(val)
  }
  return ''
}

/** Kind of the nearest non-envelope owner among `ancestors` (nearest last), else the endpoint's resource kind. */
function ownerKind(
  ancestors: readonly string[],
  envelope: ReadonlySet<string>,
  tpl: CompiledRequestTemplate,
): string {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    if (!envelope.has(ancestors[i]!.toLowerCase())) return canonicalEntityKind(ancestors[i]!)
  }
  return endpointEntityKind(tpl)
}

/** Kind of a producer response leaf at JSON pointer `jsonPtr` (`/folderId` -> `folder`, `/id` -> endpoint kind). */
function producerLeafKind(jsonPtr: string, producerTpl: CompiledRequestTemplate): string {
  const segs = jsonPtr.split('/').filter(s => s && !DIGIT_ONLY_RE.test(s))
  const leafKey = segs.at(-1)
  if (leafKey === undefined) return endpointEntityKind(producerTpl)
  if (baselineIdKeyKind(leafKey) === 'self')
    return ownerKind(segs.slice(0, -1), RESPONSE_ENVELOPE_KEYS, producerTpl)
  return RESPONSE_ENVELOPE_KEYS.has(leafKey.toLowerCase())
    ? endpointEntityKind(producerTpl)
    : canonicalEntityKind(leafKey)
}

/** Kind of a consumer request slot (`{projectId}`, `/projects/1` segment, `?project=`, `body.task_ids.0`). */
function consumerSlotKind(tpl: CompiledRequestTemplate, leaf: SlotNode): string {
  if (leaf.location === 'header')
    return canonicalEntityKind(leaf.name.replace(X_HEADER_PREFIX_RE, ''))
  if (leaf.location === 'path') {
    const param =
      typeof leaf.meta?.paramName === 'string' ? canonicalEntityKind(leaf.meta.paramName) : ''
    if (param) return param
    const idx = leaf.meta?.pathSegmentIndex
    const prev = pathLeaves(tpl).find(
      l => typeof idx === 'number' && l.meta?.pathSegmentIndex === idx - 1,
    )
    const prevVal = String(prev?.value ?? '')
    if (!prev || !prevVal || isEntityRefSlotValue(prev) || isRouteNoise(prevVal)) return ''
    return canonicalEntityKind(prevVal)
  }
  const key = slotPropertyKey(leaf.path)
  if (baselineIdKeyKind(key) !== 'self') return canonicalEntityKind(key)
  if (leaf.location !== 'body') return endpointEntityKind(tpl)
  const segs = leaf.path.split(SLOT_SEP_RE).filter(s => s && !DIGIT_ONLY_RE.test(s))
  const ancestors = segs.slice(segs[0] === 'body' ? 1 : 0, -1)
  return ownerKind(ancestors, REQUEST_ENVELOPE_KEYS, tpl)
}

const isEntityRefOrArrayIdSlot = (leaf: SlotNode): boolean =>
  leaf.location === 'header' ||
  isEntityRefSlotValue(leaf) ||
  (isArrayElementSlot(leaf.path) && idStem(slotPropertyKey(leaf.path)) !== '')

function learnKind(reg: KindIdRegistry, k: string, oldVal: string, nextVal: string, path: string) {
  if (reg.ambiguousByKind.has(k)) {
    if (nextVal !== oldVal) reg.ambiguousByKind.get(k)!.push(path)
    return
  }
  const prior = reg.byKind.get(k)
  if (nextVal === oldVal) {
    if (!prior) reg.byKind.set(k, { nextVal, path, changed: false })
    return
  }
  reg.changedVals.add(oldVal)
  if (!prior || !prior.changed) reg.byKind.set(k, { nextVal, path, changed: true })
  else if (prior.nextVal !== nextVal) reg.ambiguousByKind.set(k, [prior.path, path])
}

/**
 * Learn `recorded -> fresh` rebindings from one replayed producer response: kind-scoped (identity observations record
 * the kind's value as unchanged; a second distinct same-kind mint is a genuine collision) plus the flat legacy map
 * (`entitySlot` pin, cross-route aliases, and global ambiguity exactly as before).
 */
export function learnKindIds(
  state: KindLearnState,
  recLeaves: ReadonlyMap<string, string>,
  freshLeaves: ReadonlyMap<string, string>,
  producerTpl: CompiledRequestTemplate,
  pin: string,
): void {
  for (const [path, oldVal] of recLeaves) {
    const nextVal = freshLeaves.get(path)
    if (!oldVal || !nextVal || state.pinned.has(oldVal)) continue
    const kind = producerLeafKind(path, producerTpl)
    if (kind) learnKind(state.kindIds, kindKey(kind, oldVal), oldVal, nextVal, path)
    if (nextVal === oldVal) continue
    if (pin && path === pin) {
      state.idMap.set(oldVal, nextVal)
      state.pinned.add(oldVal)
      state.ambiguous.delete(oldVal)
      continue
    }
    const prior = state.idMap.get(oldVal)
    if (prior === undefined) {
      state.idMap.set(oldVal, nextVal)
      state.idPaths.set(oldVal, path)
    } else if (prior !== nextVal) {
      const seen = state.ambiguous.get(oldVal) ?? [state.idPaths.get(oldVal) ?? '']
      state.ambiguous.set(oldVal, [...seen, path])
    }
  }
}

/** Fresh id for one patchable consumer slot, or `undefined` to keep the recorded value verbatim. */
export function resolveSlotId(
  tpl: CompiledRequestTemplate,
  leaf: SlotNode,
  idMap: ReadonlyMap<string, string>,
  scope: KindIdScope,
): string | undefined {
  const oldVal = String(leaf.value)
  if (scope.pinned.has(oldVal)) return idMap.get(oldVal)
  const kind = consumerSlotKind(tpl, leaf)
  const k = kindKey(kind, oldVal)
  if (kind && scope.kindIds.ambiguousByKind.has(k)) return undefined
  const entry = kind ? scope.kindIds.byKind.get(k) : undefined
  if (entry) return entry.changed ? entry.nextVal : undefined
  if (scope.ambiguous.has(oldVal)) return undefined
  const scalarGuard = DIGIT_ONLY_RE.test(oldVal) && kind !== '' && !isEntityRefOrArrayIdSlot(leaf)
  return scalarGuard && scope.kindIds.changedVals.has(oldVal) ? undefined : idMap.get(oldVal)
}

/** Fail closed (`entity_slot_ambiguous`) when a slot's recorded id has competing fresh mints it cannot disambiguate. */
export function slotAmbiguity(
  tpl: CompiledRequestTemplate,
  scope: KindIdScope,
): WitnessReplayFailure | null {
  for (const leaf of tpl.tree.leaves) {
    if (!isPatchableLeaf(leaf) || leaf.value == null) continue
    const oldVal = String(leaf.value)
    if (scope.pinned.has(oldVal)) continue
    const kind = consumerSlotKind(tpl, leaf)
    const k = kindKey(kind, oldVal)
    const sameKind = kind ? scope.kindIds.ambiguousByKind.get(k) : undefined
    const paths =
      sameKind ?? (kind && scope.kindIds.byKind.has(k) ? undefined : scope.ambiguous.get(oldVal))
    if (!paths || (!sameKind && !isEntityRefOrArrayIdSlot(leaf))) continue
    const scoped = sameKind ? `${kind} ` : ''
    const msg = `${leaf.path} matches competing ${scoped}entity slots [${[...new Set(paths)].join(', ')}]; pass entitySlot`
    return fail('entity_slot_ambiguous', msg, tpl.operationKey)
  }
  return null
}
