/**
 * Code-Auditor CAM relation lenses: language-neutral, framework-free questions a mission worker asks of the code
 * it reads. Each lens names a STRUCTURAL relation between two program facts (a predicate and its branches, an actor's
 * authority and the authority it mutates, an operation and its scope filter) — never an app, framework, or route
 * vocabulary. Lens 0 is the Track-1 sibling guard diff (`sibling-guard-diff.ts`) the host already computed.
 *
 * The rendered block is byte-stable for a given lens set, so it can live in the frozen shared system prefix every
 * mission worker reuses (KV-cache friendly).
 */

export type RelationLensId =
  | 'sibling_guard_diff'
  | 'predicate_disjunction'
  | 'privilege_ceiling'
  | 'step_up_absent'
  | 'global_identifier_write'
  | 'derived_read_scope'
  | 'credential_scope'

export interface RelationLens {
  readonly id: RelationLensId
  /** Lens number as rendered (`0` = Track-1 sibling guard diff). */
  readonly index: number
  /** The structural relation, one sentence. */
  readonly relation: string
  /** What the worker must check on every path to admit a lead. */
  readonly question: string
  /** The evidence a blueprint must cite (file:line pairs) for this lens. */
  readonly evidence: string
}

export const RELATION_LENSES: readonly RelationLens[] = Object.freeze([
  {
    id: 'sibling_guard_diff',
    index: 0,
    relation:
      'Sibling operations on the same resource carry different guard chains (host-computed Track-1 diff).',
    question:
      'Does the weaker sibling reach the same data or state change the stronger sibling protects?',
    evidence: 'The stronger sibling guard line and the weaker sibling handler line.',
  },
  {
    id: 'predicate_disjunction',
    index: 1,
    relation:
      'An access or scope predicate contains an OR-branch that admits a caller on a weaker condition.',
    question:
      'Can a caller satisfy the weaker disjunct (flag, alternate id, fallback lookup) without the strong one?',
    evidence: 'The predicate line and the line establishing the weaker disjunct input.',
  },
  {
    id: 'privilege_ceiling',
    index: 2,
    relation:
      'A sub-privileged actor mutates authority at or above its own level (grants, single sign-on config, ' +
      'privilege assignment, token issuance).',
    question:
      'Is the mutated authority level compared against the caller level, or only checked for a minimum level?',
    evidence: 'The minimum-level check line and the authority write line.',
  },
  {
    id: 'step_up_absent',
    index: 3,
    relation:
      'A destructive self-action or authentication-factor overwrite runs without re-verifying the actor.',
    question:
      'Does every path re-check a current secret, factor, or fresh challenge before the write commits?',
    evidence: 'The handler entry line and the destructive / factor write line.',
  },
  {
    id: 'global_identifier_write',
    index: 4,
    relation:
      'A mutation looks up its target by a globally unique key (id, slug, email) with no enclosing scope bound.',
    question:
      'Is the looked-up record constrained to the caller scope before the write, on every path?',
    evidence: 'The lookup line and the write line (and the missing scope column).',
  },
  {
    id: 'derived_read_scope',
    index: 5,
    relation:
      'An aggregate, activity, timeline, export, or count read derives rows from child records without the ' +
      'parent scope filter its primary read applies.',
    question:
      'Does the derived query re-apply the parent scope predicate, or trust a caller-supplied parent key?',
    evidence: 'The primary scoped read line and the derived unscoped read line.',
  },
  {
    id: 'credential_scope',
    index: 6,
    relation:
      'A non-interactive credential (app token, workflow token, API key) reaches an operation outside its ' +
      'declared scope.',
    question:
      'Is the credential scope set intersected with the operation requirement, or does any valid credential pass?',
    evidence: 'The credential verifier line and the out-of-scope operation line.',
  },
])

export const RELATION_LENS_IDS: readonly RelationLensId[] = Object.freeze(
  RELATION_LENSES.map(l => l.id),
)

/** One lens as a single prompt paragraph. */
export function renderRelationLens(lens: RelationLens): string {
  return (
    `Lens ${lens.index} [${lens.id}]: ${lens.relation} Check: ${lens.question} ` +
    `Cite: ${lens.evidence}`
  )
}

/**
 * Render the lens block (stable lens-index order regardless of the requested order). Unknown ids are dropped; an
 * empty/absent request renders every lens.
 */
export function renderRelationLenses(ids?: readonly RelationLensId[]): string {
  const wanted = ids && ids.length > 0 ? new Set(ids) : undefined
  const lenses = RELATION_LENSES.filter(l => !wanted || wanted.has(l.id))
  return [
    'Relation lenses (structural; apply each to every target you read):',
    ...lenses.map(renderRelationLens),
  ].join('\n')
}

/** Parse a lens id from untrusted tool / LLM text (exact id or `lens <n>`). */
export function parseRelationLensId(raw: unknown): RelationLensId | undefined {
  if (typeof raw !== 'string') return undefined
  const text = raw.trim().toLowerCase()
  const exact = RELATION_LENSES.find(l => l.id === text)
  if (exact) return exact.id
  const numbered = /^lens\s*(\d)$/.exec(text)
  if (!numbered) return undefined
  const index = Number(numbered[1])
  return RELATION_LENSES.find(l => l.index === index)?.id
}

/** Lens ids from a space-separated id list (unknown names dropped). */
export const lensIdsOf = (spec: string): RelationLensId[] =>
  spec
    .split(' ')
    .map(parseRelationLensId)
    .filter((id): id is RelationLensId => id !== undefined)

/** Frozen shared system prefix of every CAM mission worker (byte-identical: KV-cache hit across the pool). */
export const CODE_AUDITOR_MISSION_SYSTEM_PREFIX: string =
  'You are a white-box code auditor on one bounded mission of an authorized defensive scan. Read only the ' +
  'mission targets and the code they call; do not survey the whole repository. For each target, apply the ' +
  'relation lenses below, then either emit an exploit blueprint citing the sink file:line you actually read and ' +
  'the guard chain you checked, or mark the target checked with the dominating predicate that clears it. Leads are ' +
  'proven or refuted live by hunters; never claim a finding yourself.\n\n' +
  renderRelationLenses()
