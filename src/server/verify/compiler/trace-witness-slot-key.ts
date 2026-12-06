/**
 * Pure slot-path grammar shared by the witness planner, factory seeding, Mode 3 and the replayer (zero transport, zero
 * compiler imports so `trace-witness-modes.ts` can depend on it without a cycle). One authoritative property-key
 * resolver replaces the former per-file `.split(...).pop()` helpers that returned `"0"` for array-indexed slots.
 */
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { isValidBaselineId, snakeKey } from '../inline/live-tenancy-baseline-helpers.ts'

// @syntactic-regex: wire-grammar — slot-path separators (`body.0.input.ids.0`, `a[0]`, JSON pointer `/a/0`).
const SLOT_SEP_RE = /[./[\]]+/
// @syntactic-regex: wire-grammar — slot location roots of a compiled request template.
const SLOT_ROOT_RE = /^(?:body|query|path|header)$/
// @syntactic-regex: wire-grammar — transport envelope keys (`json` / `variables` / `params`) wrapping the argument object.
const ENVELOPE_KEY_RE = /^(?:json|variables|params)$/i
const ARRAY_INDEX_RE = /^\d+$/
// @syntactic-regex: identifier grammar — singular/plural id suffix word of a camel/snake key (`tagIds`, `team_ids`).
const ID_SUFFIX_WORD_RE = /^(?:ids?|uids?|uuids?|guids?)$/
// @syntactic-regex: identifier grammar — a bare generic primary-key leaf (`id` / `uuid`).
const GENERIC_ID_KEY_RE = /^(?:id|uuid)$/i
/** Structural envelope / meta keys that never name a relation (Mode 3 FK slots, nested ORM `id` owners). */
export const NON_FK_KEY_RE =
  /^(?:id|uuid|ok|status|type|kind|message|error|errors|data|result|json|title|name|description|note|body|content|text|query|operationName)$/i

/** Slot path segments after the location root (`body.0.a.b.0` -> `0 a b 0`); JSON pointers keep every segment. */
function postRootSegments(slotPath: string): string[] {
  const segs = slotPath.split(SLOT_SEP_RE).filter(Boolean)
  return !slotPath.startsWith('/') && segs.length > 1 && SLOT_ROOT_RE.test(segs[0]!)
    ? segs.slice(1)
    : segs
}

/**
 * Property key of a slot: the last non-array-index segment after the location root (`body.0.input.tagIds.0` ->
 * `tagIds`, `body.0.tagId` -> `tagId`), else the final segment when every segment is an index (`body.0` -> `0`).
 */
export function slotPropertyKey(slotPath: string): string {
  const segs = postRootSegments(slotPath)
  for (let i = segs.length - 1; i >= 0; i--) if (!ARRAY_INDEX_RE.test(segs[i]!)) return segs[i]!
  return segs.at(-1) ?? slotPath
}

/** True when the slot's final raw segment is an array index (`triggers.0`), i.e. an element rather than a property. */
export const isArrayElementSlot = (slotPath: string): boolean =>
  ARRAY_INDEX_RE.test(slotPath.split(SLOT_SEP_RE).filter(Boolean).at(-1) ?? '')

/**
 * Boundary-safe entity stem of an FK key: strips a trailing singular/plural id WORD (`tagId` / `tagIds` -> `tag`,
 * `team_ids` -> `team`, `folderUuid` -> `folder`); `''` for bare `id` / `ids` and non-suffix words (`paid`, `valid`).
 */
export function idStem(key: string): string {
  const words = snakeKey(key).split('_').filter(Boolean)
  const last = words.at(-1) ?? ''
  if (words.length < 2 || !ID_SUFFIX_WORD_RE.test(last)) return ''
  return key.slice(0, key.length - last.length).replace(/[_\s-]+$/, '')
}

/** Entity-kind stem of a body key: its `idStem`, the key itself when it carries no id word, `''` for a bare `id`. */
export const entityKindStem = (key: string): string =>
  idStem(key) || (ID_SUFFIX_WORD_RE.test(key.toLowerCase()) ? '' : key)

/**
 * Mode 3 relation-field candidates of a writable body slot holding a baseline-shaped id (nearest first): a
 * self-describing relation key (`projectId`, `team_id`, array element `tagIds.0`), or every non-meta ancestor of a
 * nested ORM `id` / `uuid` (`parent.connect.id` -> `connect`, `parent`). A flat `{ id }` / `{ data: { id } }` has none.
 */
export function fkRelationFields(
  leaf: Pick<SlotNode, 'mutable' | 'location' | 'path' | 'value'>,
): readonly string[] {
  if (!leaf.mutable || leaf.location !== 'body' || typeof leaf.value !== 'string') return []
  if (!isValidBaselineId(leaf.value.trim())) return []
  const raw = postRootSegments(leaf.path).filter(s => !ARRAY_INDEX_RE.test(s))
  const segs = raw.length > 0 && ENVELOPE_KEY_RE.test(raw[0]!) ? raw.slice(1) : raw
  const key = segs.at(-1)
  if (!key) return []
  if (!NON_FK_KEY_RE.test(key)) return [key]
  if (!GENERIC_ID_KEY_RE.test(key)) return []
  return [...segs.slice(0, -1)].reverse().filter(s => !NON_FK_KEY_RE.test(s))
}

/** Nearest Mode 3 relation field of a body slot (`fkRelationFields`), or `null` when it is not FK-shaped. */
export const fkBodySlotField = (
  leaf: Pick<SlotNode, 'mutable' | 'location' | 'path' | 'value'>,
): string | null => fkRelationFields(leaf)[0] ?? null

/** FK-shaped body slot for the `secondary_fk_unplannable` gate: an id-word key (`tagIds`) or a nested ORM `id`. */
export const isFkShapedBodySlot = (
  leaf: Pick<SlotNode, 'mutable' | 'location' | 'path' | 'value'>,
): boolean => {
  const field = fkBodySlotField(leaf)
  if (field === null) return false
  const key = slotPropertyKey(leaf.path)
  return idStem(key) !== '' || GENERIC_ID_KEY_RE.test(key)
}
