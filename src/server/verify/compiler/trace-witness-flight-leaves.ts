/**
 * Bounded Flight-aware response leaf walker for witness replay (pure, zero I/O).
 *
 * Plain JSON: every string / number scalar is a data leaf, capped at `maxLeaves` (`WITNESS_RESPONSE_MAX_JSON_LEAVES`)
 * and `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`; past either the walk fails closed (`truncated`).
 *
 * `text/x-component` Flight: React element tuples `["$", tag, key, props]` are page scaffolding, not record data. The
 * walker descends them structurally, bounded by `WITNESS_FLIGHT_MAX_STRUCTURAL_NODES` node visits and by the
 * `RSC_FLIGHT_PROJECTION_BUDGETS.maxRows` recursion depth (both fail closed with a structured `truncationCause`), and
 * counts against the data-leaf cap only data-bearing values: element props (each props object re-roots the data
 * depth), text children, and non-null element keys. The element marker / tag, React DOM presentation props, the
 * `$undefined` wire sentinel, and whole `svg` drawing subtrees are skipped. Leaf paths are unchanged
 * (`/3/children/0/3/user/id`), so path consumers (`findLeafPath`, own-id matching) see the same pointers.
 */
import {
  RSC_FLIGHT_PROJECTION_BUDGETS,
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_FLIGHT_MAX_STRUCTURAL_NODES,
} from '../../run-safety-budgets.ts'
import type { JsonLeafWalk } from './trace-witness-plan.ts'

/** Why a bounded walk failed closed: data-leaf cap, data depth, or a Flight structural traversal budget. */
export type FlightLeafTruncationCause =
  | 'data_leaves'
  | 'data_depth'
  | 'flight_structural_nodes'
  | 'flight_structural_depth'

export interface FlightAwareLeafWalk extends JsonLeafWalk {
  readonly truncationCause: FlightLeafTruncationCause | null
}

/** React DOM presentation props on an element's own props object (React DOM attribute grammar, never record data). */
const ELEMENT_CHROME_PROPS: ReadonlySet<string> = new Set([
  'className',
  'style',
  'nonce',
  'srcSet',
  'sizes',
  'd',
  'viewBox',
  'xmlns',
  'fill',
  'stroke',
  'strokeWidth',
  'precedence',
  'crossOrigin',
  'integrity',
])
/** SVG root element: its subtree is drawing primitives (`path` / `d`, `viewBox`, ...). */
const SVG_ROOT_TAG = 'svg'
/** React Flight wire sentinel for an `undefined` prop value. */
const FLIGHT_UNDEFINED = '$undefined'

const isElementTuple = (v: unknown): v is readonly unknown[] =>
  Array.isArray(v) && v.length === 4 && v[0] === '$' && typeof v[1] === 'string'

/** One bounded walk; reuse `walk` across the decoded primary value and every raw Flight row (shared caps). */
export class FlightAwareLeafWalker {
  readonly leaves = new Map<string, string>()
  private cause: FlightLeafTruncationCause | null = null
  private nodes = 0
  private readonly maxLeaves: number
  private readonly flight: boolean
  private readonly maxNodes: number

  constructor(maxLeaves: number, flight: boolean, maxNodes = WITNESS_FLIGHT_MAX_STRUCTURAL_NODES) {
    this.maxLeaves = maxLeaves
    this.flight = flight
    this.maxNodes = maxNodes
  }

  /** `ow`: overwrite an already-recorded leaf at the same path (primary value) vs keep the first (Flight rows). */
  walk(node: unknown, path: string, depth: number, ow: boolean, nest = 0): void {
    if (this.cause) return
    if (this.flight) {
      if (++this.nodes > this.maxNodes) return this.clip('flight_structural_nodes')
      if (nest > RSC_FLIGHT_PROJECTION_BUDGETS.maxRows) return this.clip('flight_structural_depth')
      if (isElementTuple(node)) return this.element(node, path, ow, nest)
      if (node === FLIGHT_UNDEFINED) return
    }
    if (node && typeof node === 'object') {
      const entries = Object.entries(node as Record<string, unknown>)
      if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) {
        if (entries.length > 0) this.clip('data_depth')
        return
      }
      for (const [k, v] of entries) this.walk(v, `${path}/${k}`, depth + 1, ow, nest + 1)
    } else if (
      (typeof node === 'string' || typeof node === 'number') &&
      (ow || !this.leaves.has(path))
    ) {
      if (this.leaves.size >= this.maxLeaves) this.clip('data_leaves')
      else this.leaves.set(path, String(node))
    }
  }

  result(): FlightAwareLeafWalk {
    return { leaves: this.leaves, truncated: this.cause !== null, truncationCause: this.cause }
  }

  private clip(cause: FlightLeafTruncationCause): void {
    this.cause = cause
  }

  /** Element scaffolding: marker / tag skipped, key kept as data, props re-rooted at data depth 1 minus chrome. */
  private element(tuple: readonly unknown[], path: string, ow: boolean, nest: number): void {
    if (tuple[1] === SVG_ROOT_TAG) return
    const [, , key, props] = tuple
    if (typeof key === 'string' || typeof key === 'number')
      this.walk(key, `${path}/2`, 1, ow, nest + 1)
    if (!props || typeof props !== 'object' || Array.isArray(props)) {
      this.walk(props, `${path}/3`, 1, ow, nest + 1)
      return
    }
    for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
      if (!ELEMENT_CHROME_PROPS.has(k)) this.walk(v, `${path}/3/${k}`, 1, ow, nest + 1)
    }
  }
}
