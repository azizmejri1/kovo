/**
 * Code Auditor emission steering (pure helpers for `code-auditor-worker.ts`).
 *
 * The auditor's only output channel is `emit_blueprint`; a long run of read-only turns with no blueprint wastes the
 * white-box sink index the host already compiled. These helpers render (a) the `auditor_sink_hypotheses` entrypoint
 * lane, (b) the periodic dry-streak checkpoint nudge, and (c) the unread-hypothesis targets that back the one-shot
 * premature `complete()` refusal. Every rendered seed carries only `kind`, `operationKey` and `file:line` (zero source
 * text), and the nudge cadence is a checkpoint, never a turn cap.
 */
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import {
  isLiveBoundOperation,
  requestShapeHintRank,
  routeMatchTierOf,
} from '../discovery/audit/sink-hypothesis-slices.ts'
import {
  ALTERNATE_ROUTES_HINT_MARKER,
  ROUTE_MATCH_TIER,
} from '../discovery/audit/sink-template-compile.ts'
import {
  AUDITOR_DRY_STREAK_NUDGE_TURNS,
  AUDITOR_NUDGE_SEED_LIMIT,
  AUDITOR_REFUSAL_TARGET_LIMIT,
  AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX,
  AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS,
  AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY,
} from '../run-safety-budgets.ts'
import {
  AUTH_TAKEOVER_ORACLE,
  AUTH_TAKEOVER_PROOF_PATH,
  AUTH_TAKEOVER_WIRE_RULES,
  isAuthTakeoverClass,
} from '../verify/compiler/auth-takeover-hints.ts'
import { isMissingAuthClass } from '../verify/compiler/missing-auth-hints.ts'
import {
  normalizeComputeExprAlias,
  normalizeQueryDiffAlias,
} from '../verify/compiler/non-authz-script-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import type { NonAuthzOracleFamily } from '../verify/inline/non-authz-dispatch.ts'
import {
  UNIVERSAL_PROVE_SDK_METHODS,
  type NonAuthzProveSdkMethod,
} from '../verify/script/plain-reproducer-shim.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import type { PromptLane } from './prompt-budget.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'

const normPath = (p: string): string => p.trim().replace(/^\.?\/+/, '')

const wasRead = (readFiles: ReadonlySet<string>, file: string | undefined): boolean => {
  if (!file) return false
  const f = normPath(file)
  for (const r of readFiles) if (r === f || r.endsWith(`/${f}`) || f.endsWith(`/${r}`)) return true
  return false
}

/** `<family>|<file>` key of a co-located file read only around a blueprint emit for a DIFFERENT family. */
const siblingReadKey = (family: string, file: string): string => `${family}|${normPath(file)}`

/** Drop every pending sibling-read key (optionally of one family) whose file matches `files`. */
function clearPendingSiblingReads(
  pending: Set<string>,
  files: ReadonlySet<string>,
  family?: string,
): void {
  for (const key of pending) {
    const at = key.indexOf('|')
    if ((family === undefined || key.slice(0, at) === family) && wasRead(files, key.slice(at + 1)))
      pending.delete(key)
  }
}

/**
 * Record the repo file a `read_source` (`path`) / `repo_search` (`file`) call inspected; a fresh read of a co-located
 * file clears its pending sibling-family reminder (the auditor re-inspected it for every family on it).
 */
export function recordAuditorReadFile(
  readFiles: Set<string>,
  action: SwarmWorkerAction,
  pendingSiblingReads?: Set<string>,
): void {
  for (const key of ['path', 'file'] as const) {
    const value = action[key]
    if (typeof value !== 'string' || !value.trim()) continue
    readFiles.add(normPath(value))
    if (pendingSiblingReads)
      clearPendingSiblingReads(pendingSiblingReads, new Set([normPath(value)]))
  }
}

const loc = (file: string, line: number): string => (line > 0 ? `${file}:${line}` : file)

/** `auditor_sink_hypotheses` lane: compiled route-bound sink hypotheses (omitted by the caller when empty). */
export function sinkHypothesisLane(knowledge: AppKnowledgeIndex): PromptLane {
  const items = knowledge.surface.sinkHypotheses.map(h => {
    // Unbound parameter names and request framing feed emit_blueprint's requestShape directly (zero source text).
    const framing = [
      h.unboundParams.length > 0 ? ` [unbound: ${h.unboundParams.join(', ')}]` : '',
      h.requestShapeHint ? ` [request shape: ${h.requestShapeHint}]` : '',
    ].join('')
    return (
      `sink-hypothesis ${h.kind} ${h.operationKey} @ ${loc(h.entrypointFile, h.entrypointLine)} -> ` +
      `${loc(h.file, h.line)} (oracle ${h.suggestedOracle}): ${h.summary}${framing}`
    )
  })
  return {
    id: 'auditor_sink_hypotheses',
    priority: 1,
    header: `## Route-bound sink hypotheses (Track 1 / Track 2 seeds) (${items.length})`,
    items,
    reach: 'repo_search kinds [sink_hypothesis]',
  }
}

interface AuditorSeed {
  readonly kind: string
  readonly operationKey: string
  readonly file: string
  readonly line: number
  readonly files: readonly string[]
  /** Compiled request shape (dispatch guards / alternate routes), rendered verbatim so the blueprint can reuse it. */
  readonly requestShapeHint?: string
  /** Sink family of a hypothesis seed (groups the per-family coverage reminder / refusal). */
  readonly family?: string
}

const seedOf = (h: CompiledSinkHypothesis): AuditorSeed => ({
  kind: h.kind,
  operationKey: h.operationKey,
  file: h.entrypointFile || h.file,
  line: h.entrypointFile ? h.entrypointLine : h.line,
  files: [h.entrypointFile, h.file].filter(Boolean),
  ...(h.requestShapeHint ? { requestShapeHint: h.requestShapeHint } : {}),
  family: h.family,
})

const hypothesisSeeds = (knowledge: AppKnowledgeIndex): AuditorSeed[] =>
  knowledge.surface.sinkHypotheses.map(seedOf)

/** Host-known Track 1 / Track 2 seeds, risk order: sink hypotheses, guard asymmetries, unverified role premises. */
function auditorSeeds(knowledge: AppKnowledgeIndex): AuditorSeed[] {
  const { surface } = knowledge
  return [
    ...hypothesisSeeds(knowledge),
    ...knowledge.entries
      .filter(e => e.kind === 'guard_asymmetry' && e.file)
      .map(e => ({
        kind: 'guard_asymmetry',
        operationKey: e.symbol ?? e.module ?? '',
        file: e.file!,
        line: e.line ?? 0,
        files: [e.file!],
      })),
    ...surface.rolePremises
      .filter(p => !p.hostVerified && p.file)
      .map(p => ({
        kind: 'role_premise',
        operationKey: p.operationKey,
        file: p.file,
        line: p.line,
        files: [p.file],
      })),
  ]
}

const renderSeed = (s: AuditorSeed): string =>
  `${s.kind} ${s.operationKey || '(unnamed)'} @ ${loc(s.file, s.line)}` +
  (s.requestShapeHint ? ` [request shape: ${s.requestShapeHint}]` : '')

const unreadSeeds = (
  seeds: readonly AuditorSeed[],
  readFiles: ReadonlySet<string>,
): AuditorSeed[] => seeds.filter(s => !s.files.some(f => wasRead(readFiles, f)))

/**
 * Sink-hypothesis targets for the premature `complete()` refusal: non-empty only when hypotheses exist and NONE of
 * their entrypoint / sink files was read (top `AUDITOR_REFUSAL_TARGET_LIMIT` rendered; `overflow` counts the rest).
 */
export function unauditedHypothesisTargets(
  knowledge: AppKnowledgeIndex,
  readFiles: ReadonlySet<string>,
): { readonly total: number; readonly overflow: number; readonly reason: string } {
  const hyps = hypothesisSeeds(knowledge)
  if (hyps.length === 0 || hyps.some(s => s.files.some(f => wasRead(readFiles, f))))
    return { total: 0, overflow: 0, reason: '' }
  const targets = hyps.slice(0, AUDITOR_REFUSAL_TARGET_LIMIT).map(renderSeed)
  const overflow = hyps.length - targets.length
  const reason =
    `zero blueprints and none of the ${hyps.length} host sink hypotheses was read: audit ${targets.join('; ')}` +
    (overflow > 0 ? ` (…+${overflow} more via repo_search kinds [sink_hypothesis])` : '') +
    ' (read_source / repo_search) and emit_blueprint or call complete() again'
  return { total: hyps.length, overflow, reason }
}

/** True on the dry-streak checkpoint turns (every `AUDITOR_DRY_STREAK_NUDGE_TURNS` turns without a new blueprint). */
export const isDryStreakCheckpoint = (turnsSinceEmit: number): boolean =>
  turnsSinceEmit > 0 && turnsSinceEmit % AUDITOR_DRY_STREAK_NUDGE_TURNS === 0

/** Dry-streak checkpoint: nudge text plus the full unread-seed count it was rendered from (never silent truncation). */
export interface DryStreakNudge {
  readonly text: string
  readonly totalUnreadSeeds: number
  readonly truncated: boolean
}

/**
 * Actionable emission checkpoint text: unread seeds while zero blueprints were streamed; afterwards the untouched
 * live-bound sink families (`unauditedFamilyTargets`), else the plain checkpoint.
 */
export function dryStreakNudge(
  knowledge: AppKnowledgeIndex,
  readFiles: ReadonlySet<string>,
  turnsSinceEmit: number,
  emitted: number,
  emittedFamilies: ReadonlySet<string>,
  emittedTargets?: EmittedTargets,
): DryStreakNudge {
  if (emitted > 0) {
    const text =
      `Checkpoint: ${turnsSinceEmit} turns since your last blueprint (${emitted} streamed). Stream the next ` +
      'closed trace with emit_blueprint now, switch to the other audit track, or call complete() if both tracks ' +
      'are exhausted.'
    const untouched = unauditedFamilyTargets(
      knowledge,
      readFiles,
      emittedFamilies,
      AUDITOR_NUDGE_SEED_LIMIT,
      emittedTargets,
    )
    if (untouched.totalFamilies === 0) return { text, totalUnreadSeeds: 0, truncated: false }
    return {
      text: `${text} ${renderFamilyTargets(untouched)}`,
      totalUnreadSeeds: untouched.totalFamilies,
      truncated: untouched.truncated,
    }
  }
  const unread = unreadSeeds(auditorSeeds(knowledge), readFiles)
  const seeds = unread.slice(0, AUDITOR_NUDGE_SEED_LIMIT).map(renderSeed)
  const overflow = unread.length - seeds.length
  const text = [
    `Checkpoint: ${turnsSinceEmit} turns without streaming a single blueprint.`,
    seeds.length > 0
      ? `Unread host seeds: ${seeds.join('; ')}${overflow > 0 ? ` (…+${overflow} more via repo_search)` : ''}.`
      : '',
    'A confirmed Track 1 sibling guard gap (or a weak / missing role guard hypothesis) is already a complete ' +
      'blueprint: call emit_blueprint for it now. Use repo_search (kinds sink_hypothesis, guard_asymmetry, ' +
      'role_premise) instead of repeating grep_source.',
  ]
    .filter(Boolean)
    .join(' ')
  return {
    text,
    totalUnreadSeeds: unread.length,
    truncated: unread.length > AUDITOR_NUDGE_SEED_LIMIT,
  }
}

/** `METHOD /path` of a structured operation key (`http:POST /a`, `server_action:POST /p#action:x` -> `POST /a`, `POST /p`). */
export const operationRouteKey = (operationKey: string): string =>
  (operationKey.replace(/^[a-z_]+:/, '').split('#')[0] ?? '').trim()

/** Runtime custody family -> compiled sink family (keyed by the `NON_AUTHZ_ORACLE_FAMILY` value ids, no vocabulary). */
const CUSTODY_SINK_FAMILY: Readonly<Partial<Record<NonAuthzOracleFamily, string>>> = {
  compute_expr: 'expression_eval',
  query_differential: 'query_injection',
  timing_dose: 'query_injection',
  oob_custody: 'outbound_ssrf',
}

/** Compiled sink family of every `high_impact` kind (`HIGH_IMPACT_KIND_META`), incl. `auth_state_transition`. */
const HIGH_IMPACT_SINK_FAMILY = 'high_impact'

/**
 * Track 3 auth-state-machine lane of the auditor rules: an account-takeover / session-fixation / invite / reset
 * transition becomes an `auth_state_machine` blueprint proven by `ctx.prove.authTakeover` (high_impact coverage).
 */
export const AUTH_STATE_MACHINE_LANE =
  'Track 3 (auth state machine / account takeover): when an invite accept, password reset, email change, session ' +
  'or token exchange, role promotion or impersonation handler trusts a caller-supplied flag, id or token to move the ' +
  `caller into a privileged state, emit_blueprint with vulnClass and oracleId ${AUTH_TAKEOVER_ORACLE}, the exact ` +
  'method and transition route, requestShape naming the flawed parameter and a read the caller is denied before the ' +
  `transition, sinkFile + sinkLine at the state write, and proofPath ${AUTH_TAKEOVER_PROOF_PATH} (${AUTH_TAKEOVER_WIRE_RULES})\n`

const classSinkFamily = (label: string | undefined): string | undefined => {
  if (!label) return undefined
  const key = label.trim().toLowerCase()
  if (normalizeComputeExprAlias(key) !== null) return 'expression_eval'
  if (normalizeQueryDiffAlias(key) !== null) return CUSTODY_SINK_FAMILY.query_differential
  if (isMissingAuthClass(key)) return 'authentication'
  if (isAuthTakeoverClass(key)) return HIGH_IMPACT_SINK_FAMILY
  return Object.hasOwn(NON_AUTHZ_ORACLE_FAMILY, key)
    ? CUSTODY_SINK_FAMILY[NON_AUTHZ_ORACLE_FAMILY[key]!]
    : undefined
}

/** Staged non-AuthZ `ctx.prove.*` method -> compiled sink family (keyed by the SDK method ids, no vocabulary). */
const PROOF_PATH_SINK_FAMILY: Readonly<Record<NonAuthzProveSdkMethod, string>> = {
  booleanDiff: 'query_injection',
  timingDiff: 'query_injection',
  injection: 'expression_eval',
  oob: 'outbound_ssrf',
}
const NON_AUTHZ_SINK_FAMILIES: ReadonlySet<string> = new Set(Object.values(PROOF_PATH_SINK_FAMILY))
const AUTHZ_PROOF_PATHS: ReadonlySet<string> = new Set(UNIVERSAL_PROVE_SDK_METHODS)
const PROVE_REF = 'prove.'

/** `ctx.prove.booleanDiff` / `prove.booleanDiff` / `booleanDiff` -> `booleanDiff`. */
const proofMethodOf = (token: string): string => {
  const at = token.lastIndexOf(PROVE_REF)
  return at >= 0 ? token.slice(at + PROVE_REF.length) : token
}
/** High-impact universal `ctx.prove.*` methods -> the compiled `high_impact` sink family they settle. */
const HIGH_IMPACT_PROOF_PATHS: ReadonlySet<string> = new Set(['authTakeover', 'fileBoundary'])
const proofPathFamily = (method: string): string | undefined =>
  Object.hasOwn(PROOF_PATH_SINK_FAMILY, method)
    ? PROOF_PATH_SINK_FAMILY[method as NonAuthzProveSdkMethod]
    : HIGH_IMPACT_PROOF_PATHS.has(method)
      ? HIGH_IMPACT_SINK_FAMILY
      : undefined

/** Families a label names: its leading class token plus any `ctx.prove.<method>` it carries (`x via ctx.prove.y`). */
function labelSinkFamilies(label: string | undefined): string[] {
  const tokens = label?.trim().split(/\s+/) ?? []
  const lead = classSinkFamily(tokens[0])
  const proofs = tokens
    .filter(t => t.includes(PROVE_REF))
    .map(t => proofPathFamily(proofMethodOf(t)))
  return [lead, ...proofs].filter((f): f is string => !!f)
}

interface BlueprintTarget {
  readonly endpoint: string
  readonly sinkFile: string
  readonly method?: string
}

/** Hypotheses sharing a blueprint's sink file (as sink or entrypoint) or its `METHOD /path` (incl. alternates). */
function blueprintCoLocated(
  knowledge: AppKnowledgeIndex,
  bp: BlueprintTarget,
): CompiledSinkHypothesis[] {
  const sink = new Set([normPath(bp.sinkFile)])
  const route = bp.method ? `${bp.method.toUpperCase()} ${bp.endpoint}` : undefined
  return knowledge.surface.sinkHypotheses.filter(
    h =>
      wasRead(sink, h.file) ||
      wasRead(sink, h.entrypointFile) ||
      (route !== undefined && hypothesisRouteKeys(h).includes(route)),
  )
}

/**
 * Compiled sink families an accepted blueprint covers: the families its vulnClass / oracleId / proofPath route to
 * through the runtime oracle + SDK tables ONLY (a co-located hypothesis of another family is never credited). With
 * no explicit family, every hypothesis sharing its sink file or route — minus non-AuthZ sink families when the
 * proof path is an AuthZ `ctx.prove.*` method.
 */
export function emittedSinkFamiliesForBlueprint(
  knowledge: AppKnowledgeIndex,
  bp: BlueprintTarget & {
    readonly vulnClass: string
    readonly oracleId?: string
    readonly proofPath?: string
  },
): readonly string[] {
  const proof = bp.proofPath?.trim() ? proofMethodOf(bp.proofPath.trim()) : undefined
  const explicit = new Set([
    ...labelSinkFamilies(bp.vulnClass),
    ...labelSinkFamilies(bp.oracleId),
    ...(proof && proofPathFamily(proof) ? [proofPathFamily(proof)!] : []),
  ])
  if (explicit.size > 0) return [...explicit]
  const authz = proof !== undefined && AUTHZ_PROOF_PATHS.has(proof)
  const out = new Set<string>()
  for (const h of blueprintCoLocated(knowledge, bp))
    if (!authz || !NON_AUTHZ_SINK_FAMILIES.has(h.family)) out.add(h.family)
  return [...out]
}

/** Family-scoped sink files / `METHOD /path` routes accepted blueprints cover. */
export interface EmittedFamilyTargets {
  readonly files: Set<string>
  readonly routes: Set<string>
}

/** Sink files (`sinkFile`) and `METHOD /path` routes accepted blueprints already cover. */
export interface EmittedTargets {
  readonly files?: ReadonlySet<string>
  readonly routes?: ReadonlySet<string>
  /** Family-scoped emitted files / routes; when present, coverage is checked ONLY for the hypothesis' family. */
  readonly byFamily?: ReadonlyMap<string, EmittedFamilyTargets>
  /** `<family>|<file>` keys read only around a blueprint emit for a DIFFERENT family (cleared on re-read). */
  readonly pendingSiblingReads?: ReadonlySet<string>
}
const NO_TARGETS: ReadonlySet<string> = new Set()

/**
 * Record an accepted blueprint's normalized sink file and `METHOD /path` route (flat and per covered family). A
 * co-located hypothesis of another family whose file was already read becomes a pending sibling read, so that read
 * no longer counts as auditing that family until the file is re-read or the family is emitted.
 */
export function recordEmittedTargets(
  state: {
    readonly emittedFiles: Set<string>
    readonly emittedRoutes: Set<string>
    readonly emittedByFamily?: Map<string, EmittedFamilyTargets>
    readonly pendingSiblingReads?: Set<string>
    readonly readFiles?: ReadonlySet<string>
  },
  bp: BlueprintTarget & { readonly method: string; readonly families?: readonly string[] },
  knowledge?: AppKnowledgeIndex,
): void {
  const file = normPath(bp.sinkFile)
  const route = `${bp.method.toUpperCase()} ${bp.endpoint}`
  state.emittedFiles.add(file)
  state.emittedRoutes.add(route)
  const families = bp.families ?? []
  for (const fam of families) {
    const t = state.emittedByFamily?.get(fam) ?? {
      files: new Set<string>(),
      routes: new Set<string>(),
    }
    t.files.add(file)
    t.routes.add(route)
    state.emittedByFamily?.set(fam, t)
    if (state.pendingSiblingReads)
      clearPendingSiblingReads(state.pendingSiblingReads, new Set([file]), fam)
  }
  const { pendingSiblingReads: pending, readFiles } = state
  if (!knowledge || !pending || !readFiles || families.length === 0) return
  const scoped: EmittedTargets = { byFamily: state.emittedByFamily ?? new Map() }
  for (const h of blueprintCoLocated(knowledge, bp)) {
    if (families.includes(h.family) || isHypothesisEmitted(h, scoped)) continue
    for (const f of [h.file, h.entrypointFile])
      if (f && wasRead(readFiles, f)) pending.add(siblingReadKey(h.family, f))
  }
}

/** A file of the hypothesis was read for ITS family (not only around another family's co-located emit). */
const isHypothesisReadForFamily = (
  h: CompiledSinkHypothesis,
  readFiles: ReadonlySet<string>,
  t?: EmittedTargets,
): boolean =>
  [h.file, h.entrypointFile].some(
    f => !!f && wasRead(readFiles, f) && !t?.pendingSiblingReads?.has(siblingReadKey(h.family, f)),
  )

/** `GET /a`, `GET /b` from the compiled `alternate routes: /a, /b` request-shape segment (structural delimiter). */
const alternateRoutesOf = (h: Pick<CompiledSinkHypothesis, 'requestShapeHint'>): string[] => {
  const hint = h.requestShapeHint ?? ''
  const at = hint.indexOf(ALTERNATE_ROUTES_HINT_MARKER)
  if (at < 0) return []
  const tail = hint.slice(at + ALTERNATE_ROUTES_HINT_MARKER.length).split(';')[0] ?? ''
  return tail
    .split(',')
    .map(r => r.trim())
    .filter(r => r.startsWith('/'))
    .map(r => `GET ${r}`)
}

/**
 * Route keys a hypothesis binds: an offline template keeps its exact `template:<file>` key; a live-bound one its
 * `METHOD /path` plus every compiled `alternate routes:` entry (single source for co-location matching).
 */
export const hypothesisRouteKeys = (
  h: Pick<CompiledSinkHypothesis, 'operationKey' | 'requestShapeHint'>,
): readonly string[] =>
  isLiveBoundOperation(h.operationKey)
    ? [...new Set([operationRouteKey(h.operationKey), ...alternateRoutesOf(h)])]
    : [h.operationKey]

/**
 * A blueprint already covers the hypothesis: its sink / entry file, its primary route or a listed alternate route —
 * family-scoped when `byFamily` is tracked (a co-located blueprint of another family never clears it).
 */
const isHypothesisEmitted = (h: CompiledSinkHypothesis, t: EmittedTargets | undefined): boolean => {
  const scoped = t?.byFamily ? t.byFamily.get(h.family) : t
  const files = scoped?.files ?? NO_TARGETS
  const routes = scoped?.routes ?? NO_TARGETS
  return (
    wasRead(files, h.file) ||
    wasRead(files, h.entrypointFile) ||
    routes.has(operationRouteKey(h.operationKey)) ||
    alternateRoutesOf(h).some(r => routes.has(r))
  )
}

/** Crawled-space (exact / same-space) live route carrying a concrete `k=v` dispatch guard. */
const isCrawledConcreteGuarded = (h: CompiledSinkHypothesis): boolean =>
  isLiveBoundOperation(h.operationKey) &&
  routeMatchTierOf(h) >= ROUTE_MATCH_TIER.same_space &&
  requestShapeHintRank(h.requestShapeHint) === 2

interface FamilyTargetGroup {
  readonly family: string
  /** Surface dedupe key: `family` (untouched) or `family:guarded` (residual dispatch-guarded sinks). */
  readonly key: string
  readonly hyps: readonly CompiledSinkHypothesis[]
  /** Unread guarded sinks hidden by `AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY`. */
  readonly hidden: number
}

/**
 * Live-bound sink families the auditor has not covered, in surface (risk) order: untouched families first (no
 * blueprint of the family, none of its hypotheses' files read; seeds = riskiest + best dispatch-guarded member), then
 * touched families that still hold unread, un-emitted crawled-space concrete dispatch-guarded sinks (one unguarded
 * blueprint never satisfies the guarded branches; at most `AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY` seeds each).
 * At most `limit` families are shown; `overflow` / `truncated` count hidden families and hidden guarded seeds.
 */
export function unauditedFamilyTargets(
  knowledge: AppKnowledgeIndex,
  readFiles: ReadonlySet<string>,
  emittedFamilies: ReadonlySet<string>,
  limit: number,
  emittedTargets?: EmittedTargets,
) {
  const byFamily = new Map<string, CompiledSinkHypothesis[]>()
  for (const h of knowledge.surface.sinkHypotheses)
    if (isLiveBoundOperation(h.operationKey))
      byFamily.set(h.family, [...(byFamily.get(h.family) ?? []), h])
  const untouched: FamilyTargetGroup[] = []
  const residual: FamilyTargetGroup[] = []
  for (const [family, hs] of byFamily) {
    const readFor = (h: CompiledSinkHypothesis) =>
      isHypothesisReadForFamily(h, readFiles, emittedTargets)
    if (!emittedFamilies.has(family) && !hs.some(readFor)) {
      // Surface order is already risk-ranked within a family: the riskiest member, then its dispatch-guarded ones.
      const guardedRest = hs.filter(
        (h, i) => i > 0 && requestShapeHintRank(h.requestShapeHint) === 2,
      )
      const candidates = [hs[0]!, ...guardedRest]
      const hyps = candidates.slice(0, AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY)
      untouched.push({ family, key: family, hyps, hidden: candidates.length - hyps.length })
      continue
    }
    const unread = hs.filter(
      h => isCrawledConcreteGuarded(h) && !readFor(h) && !isHypothesisEmitted(h, emittedTargets),
    )
    const hyps = unread.slice(0, AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY)
    if (hyps.length > 0)
      residual.push({ family, key: `${family}:guarded`, hyps, hidden: unread.length - hyps.length })
  }
  const all = [...untouched, ...residual]
  const shownGroups = all.slice(0, Math.max(0, limit))
  const hiddenSeeds = shownGroups.reduce((n, g) => n + g.hidden, 0)
  const overflow = all.length - shownGroups.length + hiddenSeeds
  return {
    families: shownGroups.map(g => g.family),
    keys: shownGroups.map(g => g.key),
    totalFamilies: all.length,
    seeds: shownGroups.flatMap(g => g.hyps.map(seedOf)),
    shown: shownGroups.length,
    overflow,
    truncated: overflow > 0,
  }
}

type FamilyTargets = ReturnType<typeof unauditedFamilyTargets>

const renderFamilyTargets = (t: FamilyTargets): string =>
  `Unaudited live-bound sink families: ${t.families
    .map(
      (f, i) =>
        `${f}${t.keys[i] !== f ? ' [unread dispatch-guarded]' : ''} (${t.seeds
          .filter(s => s.family === f)
          .map(renderSeed)
          .join('; ')})`,
    )
    .join(
      ', ',
    )}${t.overflow > 0 ? ` …+${t.overflow} more via repo_search kinds [sink_hypothesis]` : ''}. ` +
  'Read their entrypoint / sink files and emit_blueprint for each closed trace.'

/** Per-family coverage steering state the auditor loop tracks. */
export interface FamilyCoverageState {
  readonly emitted: number
  readonly readFiles: ReadonlySet<string>
  /** Sink families covered by accepted blueprints (`emittedSinkFamiliesForBlueprint`). */
  readonly emittedFamilies: ReadonlySet<string>
  /** Sink files / `METHOD /path` routes of accepted blueprints (residual dispatch-guarded coverage). */
  readonly emittedFiles?: ReadonlySet<string>
  readonly emittedRoutes?: ReadonlySet<string>
  /** Family-scoped emitted targets + pending co-located sibling reads (`recordEmittedTargets`). */
  readonly emittedByFamily?: ReadonlyMap<string, EmittedFamilyTargets>
  readonly pendingSiblingReads?: ReadonlySet<string>
  /** Surface keys (`family` / `family:guarded`) already reported on `swarm.code_auditor.family_coverage_nudge`. */
  readonly surfacedFamilies: Set<string>
}

/** Coverage targets of the loop state (flat, family-scoped and pending sibling reads). */
export const emittedTargetsOf = (
  state: Omit<
    FamilyCoverageState,
    'emitted' | 'readFiles' | 'emittedFamilies' | 'surfacedFamilies'
  >,
): EmittedTargets => ({
  ...(state.emittedFiles ? { files: state.emittedFiles } : {}),
  ...(state.emittedRoutes ? { routes: state.emittedRoutes } : {}),
  ...(state.emittedByFamily ? { byFamily: state.emittedByFamily } : {}),
  ...(state.pendingSiblingReads ? { pendingSiblingReads: state.pendingSiblingReads } : {}),
})

/** Structured (zero source text) co-located sibling-family hypothesis surfaced on an `emit_blueprint` reply. */
export interface CoLocatedHypothesisItem {
  readonly family: string
  readonly kind: string
  readonly operationKey: string
  readonly sink: string
  readonly suggestedOracle: string
  readonly requestShape?: string
}

/**
 * Live-bound hypotheses sharing a just-emitted blueprint's sink file / route whose family the blueprint did not cover
 * and no blueprint of that family emitted yet (top `AUDITOR_NUDGE_SEED_LIMIT`; `overflow` counts the rest).
 */
export function coLocatedHypothesesForBlueprint(
  knowledge: AppKnowledgeIndex,
  bp: BlueprintTarget,
  emittedTargets: EmittedTargets,
  coveredFamilies: readonly string[],
): { readonly items: readonly CoLocatedHypothesisItem[]; readonly overflow: number } {
  const open = blueprintCoLocated(knowledge, bp).filter(
    h =>
      isLiveBoundOperation(h.operationKey) &&
      !coveredFamilies.includes(h.family) &&
      !isHypothesisEmitted(h, emittedTargets),
  )
  const items = open.slice(0, AUDITOR_NUDGE_SEED_LIMIT).map(h => ({
    family: h.family,
    kind: h.kind,
    operationKey: h.operationKey,
    sink: loc(h.file, h.line),
    suggestedOracle: h.suggestedOracle,
    ...(h.requestShapeHint ? { requestShape: h.requestShapeHint } : {}),
  }))
  return { items, overflow: open.length - items.length }
}

export const FAMILY_COVERAGE_NUDGE_EVENT = 'swarm.code_auditor.family_coverage_nudge'

/**
 * Live-turn coverage reminder (null below `AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS` streamed blueprints or when every
 * live-bound family is touched). `event` is set only when the shown set names a newly surfaced family.
 */
export function familyCoverageReminder(
  knowledge: AppKnowledgeIndex,
  state: FamilyCoverageState,
): { readonly text: string; readonly event: Readonly<Record<string, unknown>> | null } | null {
  if (state.emitted < AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS) return null
  const t = unauditedFamilyTargets(
    knowledge,
    state.readFiles,
    state.emittedFamilies,
    AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX,
    emittedTargetsOf(state),
  )
  if (t.totalFamilies === 0) return null
  const fresh = t.keys.filter(f => !state.surfacedFamilies.has(f))
  for (const f of fresh) state.surfacedFamilies.add(f)
  const event = fresh.length
    ? {
        untouchedFamilies: t.totalFamilies,
        shownFamilies: t.shown,
        overflow: t.overflow,
        truncated: t.truncated,
      }
    : null
  return { text: renderFamilyTargets(t), event }
}

/**
 * Per-family one-shot premature `complete()` refusal reason after >= 1 blueprint: non-null while a live-bound sink
 * family stays untouched (top `AUDITOR_REFUSAL_TARGET_LIMIT` families rendered; `overflow` counts the rest).
 */
export function unauditedFamilyRefusal(
  knowledge: AppKnowledgeIndex,
  state: FamilyCoverageState,
): { readonly total: number; readonly overflow: number; readonly reason: string } | null {
  if (state.emitted === 0) return null
  const t = unauditedFamilyTargets(
    knowledge,
    state.readFiles,
    state.emittedFamilies,
    AUDITOR_REFUSAL_TARGET_LIMIT,
    emittedTargetsOf(state),
  )
  if (t.totalFamilies === 0) return null
  const reason =
    `${state.emitted} blueprint(s) streamed but ${t.totalFamilies} live-bound sink family(ies) were never audited. ` +
    `${renderFamilyTargets(t)} Then call complete() again.`
  return { total: t.totalFamilies, overflow: t.overflow, reason }
}

/**
 * Fold an endpoint's raw `?k=v` query (never silently dropped) into the blueprint request shape as `query <raw>`,
 * unless the shape already carries it. The endpoint itself stays normalized without the query.
 */
export function foldEndpointQuery(
  rawEndpoint: string | undefined,
  requestShape: string | undefined,
): { readonly endpoint: string | undefined; readonly requestShape: string | undefined } {
  const q = rawEndpoint?.indexOf('?') ?? -1
  const endpoint = q >= 0 ? rawEndpoint!.slice(0, q) : rawEndpoint
  const rawQuery = q >= 0 ? rawEndpoint!.slice(q + 1).trim() : ''
  if (!rawQuery || requestShape?.includes(rawQuery)) return { endpoint, requestShape }
  return { endpoint, requestShape: [requestShape, `query ${rawQuery}`].filter(Boolean).join('; ') }
}
