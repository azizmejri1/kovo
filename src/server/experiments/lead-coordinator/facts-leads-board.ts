/**
 * Facts/leads board for the `lead-coordinator` experiment: a run-scoped, append-only, typed bulletin board shared by
 * full-stack worker slices and the event-driven Lead Coordinator.
 *
 * KV-cache friendly by construction: entries are immutable and sequence-numbered, and `digest()` renders them in
 * sequence order, so a later digest is always a strict textual extension of an earlier one. Running slices keep the
 * digest they were launched with (their prompt prefix never changes) and pull fresh bulletins on demand through
 * `readSince(cursor)`; newly launched slices receive the current compact digest at Turn 0.
 */

export type BoardEntryKind =
  | 'auth_quirk'
  | 'confirmed_pattern'
  | 'chained_lead'
  | 'global_middleware'
  | 'dead_end'
  | 'cross_principal_access'
  | 'role_denial_pair'
  | 'unguarded_handler'
  | 'template_sink'
  | 'query_sink'
  | 'repo_fact'
  | 'investigation_lead'

/** High-signal fact kinds that immediately wake the Lead Coordinator for cross-cutting follow-up steering. */
export const HIGH_SIGNAL_FACT_KINDS: ReadonlySet<BoardEntryKind> = new Set([
  'confirmed_pattern',
  'auth_quirk',
  'cross_principal_access',
  'role_denial_pair',
  'unguarded_handler',
  'template_sink',
  'query_sink',
])

/** Entry kinds counted as actionable leads posted to the board. */
export const LEAD_ENTRY_KINDS: ReadonlySet<BoardEntryKind> = new Set([
  'chained_lead',
  'investigation_lead',
])

/** A chained lead either produces values under its link keys or consumes them (e.g. a path parameter). */
export type LeadRole = 'produces' | 'consumes'

export interface BoardEntryInput {
  readonly kind: BoardEntryKind
  readonly sliceId: string
  /** Route family the entry is about (first path segments of the operation). */
  readonly area: string
  readonly opId?: string
  readonly role?: LeadRole
  /** Structural link keys (response field names / path parameter names) used to join chained leads. */
  readonly links?: readonly string[]
  /** Concrete observed values per link key (kept host-side; never rendered into the digest). */
  readonly bindings?: Readonly<Record<string, string>>
  readonly persona?: string
  readonly oracleHint?: string
  readonly priority?: 'high' | 'normal' | 'low'
  readonly note?: string
}

export interface BoardEntry extends BoardEntryInput {
  readonly seq: number
  readonly links: readonly string[]
  readonly atMs: number
}

export interface BoardDigest {
  /** Highest sequence number rendered into `text` (a slice's `readSince` cursor). */
  readonly throughSeq: number
  readonly text: string
}

export type BoardListener = (entry: BoardEntry) => void

// ── Structural link-key vocabulary (field / parameter names only — never English wordlists)

const PATH_PARAM_RE = /\{([^}/]+)\}|:([A-Za-z_]\w*)/g
export const linkKey = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '')

/** Path-parameter link keys of a route template (`/files/{fileId}` -> `['fileid']`). */
export const pathParams = (tpl: string): string[] =>
  [...tpl.matchAll(PATH_PARAM_RE)].map(m => linkKey(m[1] ?? m[2] ?? ''))

/** Fill every path parameter from `bindings`; `null` when any parameter has no known value. */
export function fillPath(tpl: string, bindings: ReadonlyMap<string, string>): string | null {
  let missing = false
  const path = tpl.replace(PATH_PARAM_RE, (_m, a?: string, b?: string) => {
    const v = bindings.get(linkKey(a ?? b ?? ''))
    if (v === undefined) missing = true
    return encodeURIComponent(v ?? '')
  })
  return missing ? null : path
}

/** Route family of a path template: the template without its last segment (or its only segment). */
export function areaOf(pathTemplate: string): string {
  const segs = pathTemplate.split('?')[0]!.split('/').filter(Boolean)
  return segs.length <= 1 ? `/${segs[0] ?? ''}` : `/${segs.slice(0, -1).join('/')}`
}

function collectObjectScalars(obj: unknown, out: Record<string, string>, depth: number): void {
  if (!obj || typeof obj !== 'object' || depth > 2) return
  if (Array.isArray(obj)) {
    const first = obj.find(v => v && typeof v === 'object')
    if (first) collectObjectScalars(first, out, depth + 1)
    return
  }
  for (const [k, v] of Object.entries(obj)) {
    const lk = linkKey(k)
    if ((typeof v === 'string' || typeof v === 'number') && lk && !(lk in out)) {
      out[lk] = String(v)
    } else if (v && typeof v === 'object' && depth < 2) {
      collectObjectScalars(v, out, depth + 1)
    }
  }
}

/** Scalar fields (by link key) of a JSON object body, wrapper envelope, or first element of a JSON array. */
export function scalarFields(body: string): Record<string, string> {
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return {} // non-JSON body: it carries no structural link keys (not an error)
  }
  const out: Record<string, string> = {}
  collectObjectScalars(parsed, out, 0)
  return out
}

/** The shared link key joining two chained leads of opposite roles on different operations, else `undefined`. */
export function chainJoin(a: BoardEntry, b: BoardEntry): string | undefined {
  if (a.kind !== 'chained_lead' || b.kind !== 'chained_lead' || !a.role || !b.role) return undefined
  if (a.role === b.role || !a.opId || !b.opId || a.opId === b.opId) return undefined
  return a.links.find(k => b.links.includes(k))
}

const DISTINCT_NOTE_KINDS: ReadonlySet<BoardEntryKind> = new Set([
  'repo_fact',
  'investigation_lead',
  'cross_principal_access',
  'role_denial_pair',
  'unguarded_handler',
  'template_sink',
  'query_sink',
])

const entryKey = (e: BoardEntryInput): string =>
  [
    e.kind,
    e.area,
    e.opId ?? '',
    e.role ?? '',
    [...(e.links ?? [])].sort().join(','),
    DISTINCT_NOTE_KINDS.has(e.kind) ? (e.note ?? '') : '',
  ].join('|')

const renderLine = (e: BoardEntry): string =>
  [
    `#${e.seq}`,
    e.kind,
    `area=${e.area}`,
    e.opId ? `op=${e.opId}` : '',
    e.role ? `role=${e.role}` : '',
    e.persona ? `persona=${e.persona}` : '',
    e.oracleHint ? `oracle=${e.oracleHint}` : '',
    e.links.length > 0 ? `links=${e.links.join(',')}` : '',
    e.note ? `note=${e.note}` : '',
  ]
    .filter(Boolean)
    .join(' ')

export class FactsLeadsBoard {
  private readonly entries: BoardEntry[] = []
  private readonly keys = new Map<string, BoardEntry>()
  private readonly listeners = new Set<BoardListener>()
  private readonly lines: string[] = []
  private readonly now: () => number
  private factsCount = 0
  private leadsCount = 0
  private closed = false

  constructor(opts: { readonly nowMs?: () => number } = {}) {
    this.now = opts.nowMs ?? Date.now
  }

  get headSeq(): number {
    return this.entries.length
  }

  get factsPosted(): number {
    return this.factsCount
  }

  get leadsPosted(): number {
    return this.leadsCount
  }

  /**
   * Append one entry. A structurally identical entry (same kind / area / op / role / link keys) is deduplicated:
   * the existing entry is returned and subscribers are not re-notified, so repeated observations never re-wake.
   */
  post(input: BoardEntryInput): BoardEntry {
    if (this.closed) throw new Error('FactsLeadsBoard is disposed')
    const key = entryKey(input)
    const prior = this.keys.get(key)
    if (prior) return prior
    const entry: BoardEntry = Object.freeze({
      ...input,
      links: Object.freeze([...(input.links ?? [])]),
      ...(input.bindings ? { bindings: Object.freeze({ ...input.bindings }) } : {}),
      seq: this.entries.length + 1,
      atMs: this.now(),
    })
    this.entries.push(entry)
    this.keys.set(key, entry)
    this.lines.push(renderLine(entry))
    if (LEAD_ENTRY_KINDS.has(entry.kind)) this.leadsCount += 1
    else this.factsCount += 1
    for (const l of this.listeners) l(entry)
    return entry
  }

  /** Every entry with `seq > cursor`, oldest first (on-demand pull for running slices). */
  readSince(cursor: number, kinds?: ReadonlySet<BoardEntryKind>): readonly BoardEntry[] {
    const tail = this.entries.slice(Math.max(0, cursor))
    return kinds ? tail.filter(e => kinds.has(e.kind)) : tail
  }

  /** Compact, prefix-stable rendering of every entry so far (Turn-0 context for a newly launched slice). */
  digest(): BoardDigest {
    return { throughSeq: this.entries.length, text: this.lines.join('\n') }
  }

  /** Known value per link key from every producing entry (first observation wins), pulled on demand. */
  producedBindings(): Map<string, string> {
    const out = new Map<string, string>()
    for (const e of this.entries) {
      if (e.kind === 'chained_lead' && e.role !== 'produces') continue
      for (const [k, v] of Object.entries(e.bindings ?? {})) if (!out.has(k)) out.set(k, v)
    }
    return out
  }

  /** Push notification on every new (non-duplicate) entry; returns the unsubscribe handle. */
  subscribe(listener: BoardListener): () => void {
    this.listeners.add(listener)
    return () => void this.listeners.delete(listener)
  }

  /** Run teardown: drop every entry and subscriber; later posts fail fast. */
  dispose(): void {
    this.closed = true
    this.listeners.clear()
    this.keys.clear()
    this.entries.length = 0
    this.lines.length = 0
  }
}
