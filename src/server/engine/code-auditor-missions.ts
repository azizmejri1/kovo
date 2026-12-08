/**
 * Code-Auditor CAM mission planner: splits the white-box surface into bounded, tiered missions that an elastic pool of
 * ephemeral Flash workers steals (`code-auditor-scheduler.ts`); no worker re-reads the global surface.
 *   - Tier A: trust-boundary files — every guard declaration site the route IR resolved (`guardOrigins`).
 *   - Tier B: high-impact sinks, unpremised authorization leads, advisory guard-level / privilege-lattice leads.
 *   - Tier C: sub-module cohorts over EVERY operation (mutations and reads; REST, Server Actions, tRPC, GraphQL):
 *     monorepo `apps|packages/<pkg>` roots and single-child directory chains are stripped structurally.
 *   - Tier D: variant sweeps minted at run time (`code-auditor-variant-mission.ts`).
 * `renderMissionKickoff` renders the per-mission kickoff (`<= CODE_AUDITOR_POOL_BOUNDS.kickoffBytes`) behind the frozen shared system prefix.
 */
import { CODE_AUDITOR_POOL_BOUNDS } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import {
  NON_AUTHZ_PROVE_SDK_METHODS,
  UNIVERSAL_PROVE_SDK_METHODS,
} from '../verify/script/plain-reproducer-shim.ts'
import type { AppKnowledgeEntry } from './app-knowledge-index.ts'
import {
  CODE_AUDITOR_MISSION_SYSTEM_PREFIX,
  lensIdsOf,
  type RelationLensId,
} from './code-auditor-lenses.ts'
import type { GuardContract, RefutedBlueprintPattern } from './swarm-blueprint-gate.ts'
import { isMutatingOperationVerb } from './swarm-route-shape.ts'

/**
 * Staged `ctx.prove.*` SDK methods a blueprint may name as its verification path (AuthZ universal + non-AuthZ). Lives
 * beside the mission planner (a leaf of the CAM import graph) so the recipe contract and the emit tool share it
 * without an import cycle; `code-auditor-emit.ts` re-exports it.
 */
export const BLUEPRINT_PROOF_PATHS: readonly string[] = Object.freeze([
  ...UNIVERSAL_PROVE_SDK_METHODS,
  ...NON_AUTHZ_PROVE_SDK_METHODS,
])
export const proofRef = (method: string): string => `ctx.prove.${method}`

export type CodeAuditorMissionTier = 'A' | 'B' | 'C' | 'D'
export type CamTransport = 'rest' | 'next-action' | 'trpc' | 'graphql' | 'socketio'

export interface CodeAuditorMissionTarget {
  readonly kind: 'trust_file' | 'operation' | 'sink' | 'lead'
  readonly key: string
  readonly file?: string
  readonly line?: number
  readonly method?: string
  readonly pathTemplate?: string
  readonly transport?: CamTransport
  readonly mutating?: boolean
  /** The route IR dispatches this operation to a separate handler (controller / resolver method, DI-wired). */
  readonly delegated?: true
  readonly note?: string
}

export interface CodeAuditorMission {
  readonly id: string
  readonly tier: CodeAuditorMissionTier
  readonly cohort: string
  /** Higher first (Tier D > A > B > C; within a tier by structural weight). */
  readonly priority: number
  readonly targets: readonly CodeAuditorMissionTarget[]
  readonly files: readonly string[]
  readonly lenses: readonly RelationLensId[]
}

/** Structural subsets of the route IR record, compiled sink hypothesis, and app-knowledge entry. */
type RouteCore = 'opKey' | 'protocol' | 'method' | 'pathTemplate' | 'sourceFile' | 'line'
export type CamRouteRecord = Pick<RouteGuardIRRecord, RouteCore | 'guardOrigins' | 'handler'>
export type CamSinkHypothesis = Pick<
  CompiledSinkHypothesis,
  'id' | 'family' | 'kind' | 'file' | 'line' | 'operationKey'
>
export type CamKnowledgeEntry = Pick<
  AppKnowledgeEntry,
  'id' | 'kind' | 'file' | 'line' | 'method' | 'pathTemplate' | 'summary'
>

/** Structural evidence of a cross-file surface cohort lead (`PolicyModel.cohortLeads`). */
export interface CamCohortEvidence {
  readonly cohort: string
  readonly guardedSiblings: readonly string[]
  readonly summary: string
  readonly widerRoles?: readonly string[]
  readonly routeHint?: string
  readonly nextActionId?: string
}

/** Advisory leads (`PolicyModel.guardLevelLeads` + surface cohort leads); never kernel premises. */
export interface CamAdvisoryLead {
  readonly id: string
  readonly kind: 'guard_level' | 'privilege_lattice_amplification' | 'cohort_guard_divergence'
  readonly file: string
  readonly line: number
  readonly operationHint?: string
  readonly cohort?: CamCohortEvidence
}

/** Kickoff note of an advisory lead: kind + operation, plus the cohort evidence when present. */
function advisoryNote(l: CamAdvisoryLead): string {
  const c = l.cohort
  const head = `${l.kind} ${l.operationHint ?? ''}`.trim()
  if (!c) return head
  return [
    head,
    `[cohort ${c.cohort}]`,
    c.summary,
    c.widerRoles?.length ? `wider roles: ${c.widerRoles.join(', ')}` : '',
    c.guardedSiblings.length ? `guarded siblings: ${c.guardedSiblings.join(', ')}` : '',
    c.routeHint && c.routeHint !== l.operationHint ? `route: ${c.routeHint}` : '',
    c.nextActionId ? `next-action: ${c.nextActionId}` : '',
  ]
    .filter(Boolean)
    .join('; ')
}

export interface CamKnowledge {
  readonly entries: readonly CamKnowledgeEntry[]
  readonly advisoryLeads?: readonly CamAdvisoryLead[]
}

export interface CamStaticSurface {
  readonly routeIr: readonly CamRouteRecord[]
  readonly sinkHypotheses: readonly CamSinkHypothesis[]
}

export interface CodeAuditorMissionPlan {
  readonly missions: readonly CodeAuditorMission[]
  readonly byTier: Readonly<Record<CodeAuditorMissionTier, number>>
  readonly operations: number
}

/** Mission work-unit bounds (physical: one Flash context window of reading per mission). */
export const CODE_AUDITOR_MISSION_BOUNDS = Object.freeze({
  opsPerMission: 16, // kovo-cap: physical:CAM_MISSION_CONTEXT_WINDOW
  filesPerTrustMission: 3, // kovo-cap: physical:CAM_MISSION_CONTEXT_WINDOW
})

const KICKOFF_NOTICE_RESERVE_BYTES = 96
const TIER_BASE = { D: 4000, A: 3000, B: 2000, C: 1000 } as const
const LENSES_A = lensIdsOf(
  'predicate_disjunction credential_scope step_up_absent privilege_ceiling',
)
const LENSES_SINK = lensIdsOf('global_identifier_write derived_read_scope predicate_disjunction')
const LENSES_AUTHZ = lensIdsOf('sibling_guard_diff privilege_ceiling global_identifier_write')
const LENSES_C = lensIdsOf(
  'sibling_guard_diff global_identifier_write derived_read_scope step_up_absent',
)
const MONOREPO_ROOTS = new Set(['apps', 'packages', 'services', 'libs', 'modules'])
const transportOf = (p: CamRouteRecord['protocol']): CamTransport =>
  p === 'http' ? 'rest' : p === 'server_action' ? 'next-action' : p

/** Mission priority: tier band first (D > A > B > C), then a bounded structural weight within the band. */
export const codeAuditorMissionPriority = (tier: CodeAuditorMissionTier, weight: number): number =>
  TIER_BASE[tier] + Math.min(999, Math.max(0, weight))

/** Repo-relative POSIX path (no leading `./`). */
const trimDotSlash = (p: string): string => p.replace(/^\.?\/+/, '')
export const posixRepoPath = (p: string): string => trimDotSlash(p.trim().replaceAll('\\', '/'))

/** `[packageLabel, segments within the package]`: strips a monorepo `apps|packages/<pkg>` prefix. */
function splitPackage(file: string): [string, string[]] {
  const segs = posixRepoPath(file).split('/').filter(Boolean)
  if (segs.length > 2 && MONOREPO_ROOTS.has(segs[0]!))
    return [`${segs[0]}/${segs[1]}`, segs.slice(2)]
  return ['', segs]
}

const chunk = <T>(xs: readonly T[], size: number): T[][] => {
  const out: T[][] = []
  for (let i = 0; i < xs.length; i += size) out.push(xs.slice(i, i + size))
  return out
}

interface CohortOp {
  readonly target: CodeAuditorMissionTarget
  readonly segs: readonly string[]
}

/**
 * Recursive structural split: descend through single-child directory chains (boilerplate such as `src/`), split at
 * the first branching level, and recurse into any cohort still larger than `size`. Leaves are labelled by path.
 */
type Cohorts = Map<string, CohortOp[]>
function splitCohorts(
  ops: readonly CohortOp[],
  depth: number,
  label: string,
  size: number,
): Cohorts {
  const out = new Map<string, CohortOp[]>()
  if (ops.length <= size) return out.set(label, [...ops])
  const groups = new Map<string, CohortOp[]>()
  for (const op of ops) {
    const seg = op.segs[Math.min(depth, op.segs.length - 1)] ?? ''
    const key = depth < op.segs.length - 1 ? seg : `${seg.replace(/\.[^.]+$/, '')}`
    groups.set(key, [...(groups.get(key) ?? []), op])
  }
  const deeper = ops.some(op => depth < op.segs.length - 1)
  if (groups.size === 1 && deeper) return splitCohorts(ops, depth + 1, label, size)
  if (groups.size === 1) return out.set(label, [...ops])
  for (const [seg, members] of [...groups].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const sub = label ? `${label}/${seg}` : seg
    for (const [k, v] of splitCohorts(members, depth + 1, sub, size)) out.set(k, v)
  }
  return out
}

/**
 * Path-sorted leaf cohorts -> missions of `<= size` ops: a crisp cohort (`>= size / 4` ops) is its own mission, an
 * oversized one is chunked alone, and only tiny adjacent leaves are packed together.
 */
function packCohorts(cohorts: Cohorts, size: number): Array<{ cohort: string; ops: CohortOp[] }> {
  const out: Array<{ cohort: string; ops: CohortOp[] }> = []
  const minCohortOps = Math.max(2, Math.ceil(size / 4))
  let open: { labels: string[]; ops: CohortOp[] } | undefined
  const flush = () => {
    if (open) out.push({ cohort: open.labels.join('+'), ops: open.ops })
    open = undefined
  }
  for (const [label, ops] of cohorts) {
    if (ops.length >= minCohortOps) {
      flush()
      const parts = chunk(ops, size)
      parts.forEach((part, i) =>
        out.push({ cohort: parts.length > 1 ? `${label}#${i + 1}` : label, ops: part }),
      )
      continue
    }
    if (open && open.ops.length + ops.length > size) flush()
    open ??= { labels: [], ops: [] }
    open.labels.push(label)
    open.ops.push(...ops)
  }
  flush()
  return out
}

function mission(
  tier: CodeAuditorMissionTier,
  cohort: string,
  targets: readonly CodeAuditorMissionTarget[],
  lenses: readonly RelationLensId[],
  weight: number,
): CodeAuditorMission {
  const files = [...new Set(targets.flatMap(t => (t.file ? [t.file] : [])))].sort()
  const c = cohort || 'root'
  const priority = codeAuditorMissionPriority(tier, weight)
  return { id: `${tier}/${c}`, tier, cohort: c, priority, targets, files, lenses }
}

function leadTarget(kind: 'sink' | 'lead', id: string, file: string, line?: number, note = '') {
  const loc = line !== undefined ? { line } : {}
  return { kind, key: `${kind}:${id}`, file: posixRepoPath(file), ...loc, note }
}

function planTierA(surface: CamStaticSurface, size: number): CodeAuditorMission[] {
  const guarded = new Map<string, { line: number; labels: Set<string>; routes: number }>()
  for (const r of surface.routeIr) {
    for (const g of r.guardOrigins ?? []) {
      const file = posixRepoPath(g.file)
      const rec = guarded.get(file) ?? { line: g.line, labels: new Set<string>(), routes: 0 }
      rec.labels.add(g.label)
      rec.routes += 1
      rec.line = Math.min(rec.line, g.line)
      guarded.set(file, rec)
    }
  }
  const ranked = [...guarded].sort((a, b) => b[1].routes - a[1].routes || (a[0] < b[0] ? -1 : 1))
  return chunk(ranked, size).map(part =>
    mission(
      'A',
      `trust/${part.map(([f]) => f).join('+')}`,
      part.map(([file, rec]) => ({
        kind: 'trust_file' as const,
        key: `trust:${file}`,
        file,
        line: rec.line,
        note: `declares ${[...rec.labels].sort().join(', ')} guarding ${rec.routes} operation(s)`,
      })),
      LENSES_A,
      part.reduce((n, [, rec]) => n + rec.routes, 0),
    ),
  )
}

function planTierB(knowledge: CamKnowledge, surface: CamStaticSurface, size: number) {
  const sinks = surface.sinkHypotheses.map(h =>
    leadTarget('sink', h.id, h.file, h.line, `${h.family}/${h.kind} via ${h.operationKey}`),
  )
  const authz: CodeAuditorMissionTarget[] = knowledge.entries
    .filter(e => (e.kind === 'role_premise' || e.kind === 'guard_asymmetry') && e.file)
    .map(e => ({
      ...leadTarget('lead', e.id, e.file!, e.line, e.summary),
      method: e.method,
      pathTemplate: e.pathTemplate,
    }))
  for (const l of knowledge.advisoryLeads ?? [])
    authz.push(leadTarget('lead', l.id, l.file, l.line, advisoryNote(l)))
  const byFile = (xs: CodeAuditorMissionTarget[]) =>
    xs.sort((a, b) => ((a.file ?? '') < (b.file ?? '') ? -1 : 1) || (a.line ?? 0) - (b.line ?? 0))
  const tierB = (xs: CodeAuditorMissionTarget[], label: string, lenses: RelationLensId[]) =>
    chunk(byFile(xs), size).map((p, i) => mission('B', `${label}#${i + 1}`, p, lenses, p.length))
  return [...tierB(sinks, 'sinks', LENSES_SINK), ...tierB(authz, 'authz', LENSES_AUTHZ)]
}

function planTierC(surface: CamStaticSurface, size: number): CodeAuditorMission[] {
  const byPackage = new Map<string, CohortOp[]>()
  const seen = new Set<string>()
  for (const r of surface.routeIr) {
    if (seen.has(r.opKey)) continue
    seen.add(r.opKey)
    const file = posixRepoPath(r.handler?.file ?? r.sourceFile)
    const [pkg, segs] = splitPackage(file)
    const target: CodeAuditorMissionTarget = {
      kind: 'operation',
      key: r.opKey,
      file,
      line: r.handler?.line ?? r.line,
      method: r.method.toUpperCase(),
      pathTemplate: r.pathTemplate,
      transport: transportOf(r.protocol),
      mutating: isMutatingOperationVerb(r.method),
      ...(r.handler ? { delegated: true as const } : {}),
    }
    byPackage.set(pkg, [...(byPackage.get(pkg) ?? []), { target, segs }])
  }
  const out: CodeAuditorMission[] = []
  for (const [pkg, ops] of [...byPackage].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    for (const { cohort, ops: members } of packCohorts(splitCohorts(ops, 0, pkg, size), size)) {
      // Mutations first, then reads: both are in scope (derived reads leak as much as writes).
      const targets = members
        .map(m => m.target)
        .sort((a, b) => Number(Boolean(b.mutating)) - Number(Boolean(a.mutating)))
      out.push(
        mission('C', `ops/${cohort}`, targets, LENSES_C, targets.filter(t => t.mutating).length),
      )
    }
  }
  return out
}

/** Plan every Tier A/B/C mission (Tier D is minted at run time). Deterministic for a given input. */
export function planCodeAuditorMissions(
  knowledge: CamKnowledge,
  staticSurface: CamStaticSurface,
): CodeAuditorMissionPlan {
  const b = CODE_AUDITOR_MISSION_BOUNDS
  const missions = [
    ...planTierA(staticSurface, b.filesPerTrustMission),
    ...planTierB(knowledge, staticSurface, b.opsPerMission),
    ...planTierC(staticSurface, b.opsPerMission),
  ].sort((x, y) => y.priority - x.priority || (x.id < y.id ? -1 : 1))
  const byTier: Record<CodeAuditorMissionTier, number> = { A: 0, B: 0, C: 0, D: 0 }
  for (const m of missions) byTier[m.tier] += 1
  return { missions, byTier, operations: new Set(staticSurface.routeIr.map(r => r.opKey)).size }
}

export { CODE_AUDITOR_MISSION_SYSTEM_PREFIX }

export interface MissionKickoff {
  readonly systemPrefix: string
  readonly kickoff: string
  readonly bytes: number
  /** Lines omitted to honour the kickoff byte budget (never silent). */
  readonly omitted: number
}

const at = (file: string, line?: number): string =>
  `${posixRepoPath(file)}${line ? `:${line}` : ''}`
const targetLine = (t: CodeAuditorMissionTarget): string =>
  [
    `- [${t.kind}]`,
    t.method && t.pathTemplate ? `${t.method} ${t.pathTemplate}` : '',
    t.transport && t.transport !== 'rest' ? `(${t.transport})` : '',
    t.mutating === false ? '(read)' : '',
    t.file ? `@ ${at(t.file, t.line)}` : '',
    t.note ? `— ${t.note}` : '',
  ]
    .filter(Boolean)
    .join(' ')

/** Stateful byte-budget admitter: each line that fits (UTF-8 bytes + newline) consumes `budget`; others are rejected. */
export function kickoffBudgetFitter(budget: number): (line: string) => boolean {
  let room = budget
  return line => {
    const size = Buffer.byteLength(line, 'utf8') + 1
    if (size > room) return false
    room -= size
    return true
  }
}

/** Render one mission's kickoff (`<= CODE_AUDITOR_POOL_BOUNDS.kickoffBytes`), citing only contracts / refutations touching its files. */
export function renderMissionKickoff(
  mission: CodeAuditorMission,
  guardContracts: readonly GuardContract[],
  refutedPatterns: readonly RefutedBlueprintPattern[],
): MissionKickoff {
  const files = new Set(mission.files)
  const contracts = guardContracts.filter(
    g => mission.tier === 'A' || files.has(posixRepoPath(g.file)),
  )
  const refuted = refutedPatterns.filter(p => files.has(posixRepoPath(p.sinkFile)))
  const lines = [
    `Mission ${mission.id} (tier ${mission.tier}, ${mission.targets.length} target(s)).`,
    `Lenses to apply first: ${mission.lenses.join(', ')}.`,
    'Targets:',
    ...mission.targets.map(targetLine),
    ...(contracts.length > 0 ? ['Known guard contracts:'] : []),
    ...contracts.map(g => `- ${g.guardSymbol} @ ${at(g.file, g.line)}: ${g.summary}`),
    ...(refuted.length > 0
      ? ['Refuted live (re-open only with a new guard file or evidence kind):']
      : []),
    ...refuted.map(p => `- ${p.vulnClass} @ ${at(p.sinkFile)}${p.reason ? `: ${p.reason}` : ''}`),
  ]
  // Reserve room for the omission notice so a trimmed kickoff always says so.
  const kept = lines.filter(
    kickoffBudgetFitter(CODE_AUDITOR_POOL_BOUNDS.kickoffBytes - KICKOFF_NOTICE_RESERVE_BYTES),
  )
  const omitted = lines.length - kept.length
  const tail = omitted > 0 ? `\n(${omitted} line(s) omitted for the kickoff budget)` : ''
  const kickoff = `${kept.join('\n')}${tail}`
  const bytes = Buffer.byteLength(kickoff, 'utf8')
  return { systemPrefix: CODE_AUDITOR_MISSION_SYSTEM_PREFIX, kickoff, bytes, omitted }
}
