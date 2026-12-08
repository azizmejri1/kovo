/**
 * C17-E7 on-demand host AST sibling-guard attestation.
 *
 * Deterministically attests — from the extracted AST policy model (`extractPolicyModel`), never from LLM text and
 * with no app-specific keyword lists — that a cited sibling handler enforces a stricter privileged role guard than
 * the target handler in the same controller / router scope, and emits a host-verified role premise.
 *
 * The premise type mirrors the kernel `IntraTenantRolePremise` members structurally (the `discovery` layer may not
 * import `kernel`). Only a premise the kernel accepts as-is is marked `kernelBindable`: the target handler's OWN
 * role-defining mutation, or the target-scoped guard of a GraphQL resolver sibling group (below). A `scope: 'sibling'`
 * white-box guard is advisory here: the live verifier binds sibling lattice premises (and their host-attested subjects)
 * per replayed probe, so this attestation never launders one onto the target.
 *
 * Scope: same file, or (C21) the same router / action directory (one-procedure-per-file tRPC routers, Next.js
 * action folders) when the sibling enforces an explicit admin-or-higher guard and the handler is a mutation.
 * Multiplexed transports key every operation on its own id (GraphQL field, tRPC procedure, Next.js Server Action), so a
 * weakly guarded mutation instead attests against >= 2 admin-or-higher guarded mutations (one, for an action module's lone
 * weak mutation) of the same resolver (resource stem or single resolver class), tRPC router, or `'use server'` action module
 * (`multiplexedSiblings`); live mid-run Server Action pairings re-bind onto the model (`rebindServerActionInModel`). That group is the
 * resource-level policy, so it binds as a kernel `scope: 'target'` white-box guard at the probed mutation's handler (a
 * multiplexed mount carries no path subject a sibling lattice premise could bind).
 */
import { basename, dirname } from 'node:path'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import {
  extractPolicyModel,
  privRoles,
  rankRoles,
  ROLE_RANK,
  type ExtractedRolePremise,
  type GuardLevelLead,
  type PolicyModel,
} from './policy-model-extractor.ts'
import {
  buildServerActionMap,
  canonicalRoleOperationKey,
  serverActionNameKey,
  serverActionOperationHint,
} from './policy-schema-premises.ts'
import {
  READ_OPERATION_KEY_RE as READ_KEY_RE,
  slotResolvedRouteKey,
} from './sibling-premise-eligibility.ts'

/** Structural mirror of the kernel `IntraTenantRolePremise` members this attestation can emit. */
export type AttestedRolePremise =
  | {
      readonly kind: 'role_defining_mutation'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly effectKind: 'role_change'
      readonly changedField: string
    }
  | {
      readonly kind: 'whitebox_guard'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly scope: 'sibling' | 'target'
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly guardPattern: string
    }

export type SiblingAttestationRejectReason =
  | 'handler_not_found'
  | 'sibling_not_found'
  | 'sibling_not_privileged'
  | 'not_same_scope'
  | 'handler_not_weaker'

export type SiblingRoleAttestation =
  | {
      readonly attested: true
      readonly handlerRoles: readonly string[]
      readonly siblingRoles: readonly string[]
      readonly requiredRole: string
      /**
       * True only when the kernel accepts the premise as-is: the handler's OWN role-defining mutation, or the target guard
       * of a multiplexed sibling group (`multiplexedTargetGuard`).
       */
      readonly kernelBindable: boolean
      readonly premise: AttestedRolePremise
      readonly file: string
    }
  | { readonly attested: false; readonly reason: SiblingAttestationRejectReason }

export interface SiblingAttestationOptions {
  /** Canonical operation key of the replayed probe (defaults to the handler's extracted route hint). */
  readonly operationKey?: string
  /** Prebuilt source index (skips the bounded repo walk). */
  readonly index?: RepoSourceIndex
  /** Prebuilt (memoized) policy model of the repo: skips extraction entirely (wins over `index`). */
  readonly model?: PolicyModel
}

const no = (reason: SiblingAttestationRejectReason): SiblingRoleAttestation => ({
  attested: false,
  reason,
})
/**
 * tRPC procedure refs name one procedure regardless of transport verb: a query may be cited as `POST` (method
 * override / batch link) or as the bare `/api/trpc/<router>.<proc>` path, so the procedure path alone identifies it.
 */
const trpcPath = (s: string): string | undefined => {
  const m = /^(?:(?:GET|POST)\s+)?(\/api\/trpc\/[\w$.-]+)$/i.exec(s.trim())
  return m?.[1]
}
const sameTrpcProcedure = (hint: string | undefined, ref: string): boolean => {
  const h = hint ? trpcPath(hint) : undefined
  return h !== undefined && h === trpcPath(ref)
}
/**
 * Bare symbol a cited ref names: `WorkspaceResolver.deleteWorkspace` -> `deleteWorkspace`, `src/a/b.ts:deleteWorkspace` ->
 * `deleteWorkspace`, `POST /metadata#gql:mutation:deleteWorkspace` -> `deleteWorkspace`; any other ref is returned trimmed
 * (a route `POST /x`, a tRPC path, or a lowercase `router.proc` key is never reduced to its last segment).
 */
function refSymbol(ref: string): string {
  const r = ref.trim()
  const gql = /#gql:(?:query|mutation|subscription):([\w$]+)$/.exec(r)
  if (gql) return gql[1]!
  if (/\s/.test(r) || r.startsWith('/')) return r
  return (
    (
      /^[A-Z][\w$]*\.([A-Za-z_$][\w$]*)$/.exec(r) ?? /^[\w$./-]+\.\w+:([A-Za-z_$][\w$]*)$/.exec(r)
    )?.[1] ?? r
  )
}
const rankOf = (role: string | undefined): number =>
  role === undefined ? ROLE_RANK.length : ROLE_RANK.indexOf(role)

/** A host-verified role premise guarding one canonical operation (white-box guard, attested sibling, or schema annotation). */
export interface VerifiedRolePremise {
  readonly operationKey: string
  /** Least privileged role every premise bound to the operation still requires (conservative lower bound). */
  readonly requiredRole: string
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'
  readonly resource: string
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
  /** Kernel-bindable host guard premise (multiplexed sibling group only; keyed on the canonical operation). */
  readonly kernelPremise?: AttestedRolePremise
}
/**
 * Path-parameter-agnostic shape of a canonical key (`:id`, `{id}`, `<id>`, `[id]` segments collapse to `:id`). A GraphQL
 * operation is identified by its method and `#gql:` opId alone: the extractor's transport path is the universal default,
 * never the deployed mount, so the opId binds on any GraphQL transport endpoint (a bare path never matches an opId).
 * A Next.js Server Action is likewise identified by its `#next-action:` id on any page it is posted from (the Phase-0
 * pairing page `/` or a concrete dynamic page), mirroring the live verifier's next-action probe binding.
 */
const keyShape = (key: string): string =>
  key
    .replace(/\/(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])(?=\/|#|$)/g, '/:id')
    .replace(/^(\S+ )\/[^\s#]*(?=#(?:gql|next-action):)/, '$1')
    .replace(/#next-action:([\w-]+)$/, (_, id: string) => `#next-action:${id.toLowerCase()}`)
/** Server Action id of a key / ref (`POST /p#next-action:<id>`, `/#next-action:<id>`, bare `next-action:<id>`). */
const nextActionId = (s: string): string | undefined =>
  /(?:^|#)next-action:([\w-]+)$/.exec(s.trim())?.[1]?.toLowerCase()
const sameOperation = (hint: string, key: string): boolean =>
  keyShape(canonicalRoleOperationKey(hint)) === keyShape(key) ||
  sameTrpcProcedure(hint, key) ||
  (nextActionId(hint) !== undefined && nextActionId(hint) === nextActionId(key))
const floorOf = (roles: readonly string[]): string | undefined => rankRoles(privRoles(roles)).at(-1)

/**
 * A `sibling_handler_premise` (the probed handler omits the guard its siblings enforce) counts only when the model
 * itself carries a verified white-box guard on a DIFFERENT handler of the same resource in the same file (or, for an
 * admin-or-higher floor, the same router directory) requiring at least the premise's floor role. Never on a read.
 */
function attestedSibling(
  model: Pick<PolicyModel, 'rolePremises'>,
  p: ExtractedRolePremise,
  key: string,
): boolean {
  const floor = floorOf(p.requiredRoles)
  if (floor === undefined || READ_KEY_RE.test(key) || READ_KEY_RE.test(p.operationHint))
    return false
  const dir = dirname(p.file)
  return model.rolePremises.some(
    g =>
      g.kind === 'whitebox_guard_premise' &&
      g.resource === p.resource &&
      !sameOperation(g.operationHint, key) &&
      (g.file === p.file ||
        (dir !== '.' && dirname(g.file) === dir && rankOf(floor) <= rankOf('admin'))) &&
      rankOf(floorOf(g.requiredRoles)) <= rankOf(floor),
  )
}

const GQL_MUTATION_RE = /#gql:mutation:([\w$]+)$/
/** Route path parameter segment (`/:id`, `/{id}`, `/[id]`). */
const ROUTE_PARAM_RE = /\/[:{[]/
/** tRPC procedure mutation key (`POST /api/trpc/<router>.<proc>`): group 1 router path, group 2 procedure. */
const TRPC_PROC_RE = /^POST \/api\/trpc\/([\w$-]+(?:\.[\w$-]+)*)\.([\w$-]+)$/
/**
 * Admin-or-higher guarded sibling mutations a multiplexed group needs before it attests the weak target; ONE suffices
 * only for a `'use server'` action module whose lone weakly guarded mutation is the target (`loneWeakMutation`).
 */
const MULTIPLEXED_GROUP_MIN = 2
/** Resource stem of a resolver file (`workspace-member.resolver.ts` -> `workspacemember`). */
const fileStem = (file: string): string =>
  (basename(file).split('.')[0] ?? '').toLowerCase().replace(/[^a-z0-9]/g, '')
/**
 * Model view the premise lookup reads: weak-guard leads are optional (absent => the multiplexed sibling fallback
 * fails closed); rule / lead route hints join the premise hints as the extracted route table for slot matching.
 */
type PremiseModel = Pick<PolicyModel, 'rolePremises'> &
  Partial<Pick<PolicyModel, 'guardLevelLeads' | 'rules' | 'missingGuardLeads'>>
/** Multiplexed transports: one endpoint, operations keyed by an id (GraphQL field, tRPC procedure, Server Action id). */
type MultiplexKind = 'gql' | 'trpc' | 'next-action'
interface MultiplexedSiblings {
  readonly kind: MultiplexKind
  readonly lead: GuardLevelLead
  /** Target operation id (GraphQL field, tRPC procedure, Server Action export). */
  readonly opId: string
  /** Group label: resolver stem / class resource, tRPC router path, or action module resource. */
  readonly group: string
  /** Least privileged role every counted sibling requires (admin-or-higher). */
  readonly floor: string
  readonly siblings: readonly { readonly premise: ExtractedRolePremise; readonly opId: string }[]
}
const GROUP_NOUN: Readonly<Record<MultiplexKind, string>> = {
  gql: 'resolver mutation',
  trpc: 'router procedure',
  'next-action': 'action module mutation',
}
const sameDirOf = (a: string, b: string): boolean => dirname(a) !== '.' && dirname(a) === dirname(b)

/** The weakly guarded (no / authn-only role guard), non-read lead the multiplexed `key` names. */
function weakLeadFor(
  model: PremiseModel,
  key: string,
  kind: MultiplexKind,
  opId: string,
): GuardLevelLead | undefined {
  const weak = (model.guardLevelLeads ?? []).filter(
    l =>
      l.sensitivity !== 'privileged_read' &&
      (l.guardStrengthTier === 'none' || l.guardStrengthTier === 'authn_only'),
  )
  const byHint = weak.find(l => l.routeHint !== undefined && sameOperation(l.routeHint, key))
  if (byHint || kind !== 'gql') return byHint
  // NestJS resolver leads may carry no route hint: bind those by their exact resolver symbol, only when unambiguous.
  const bySymbol = weak.filter(
    l => l.routeHint === undefined && l.enclosingSymbol.toLowerCase() === opId.toLowerCase(),
  )
  return bySymbol.length === 1 ? bySymbol[0] : undefined
}

/**
 * Is `p` an admin-or-higher guarded sibling MUTATION of the target's multiplexed group? GraphQL: same resolver file and
 * either the resolver's resource stem on both ops or a single-class resolver file. tRPC: same router path in the same
 * router file / dir. Server Actions: same `'use server'` module (or its resource dir), a non-read rule-backed handler.
 */
function groupSiblingOpId(
  model: PremiseModel,
  g: {
    readonly kind: MultiplexKind
    readonly lead: GuardLevelLead
    readonly opId: string
    readonly router?: string
  },
  p: ExtractedRolePremise,
): string | undefined {
  if (p.kind === 'sibling_handler_premise' || rankOf(floorOf(p.requiredRoles)) > rankOf('admin'))
    return undefined
  if (READ_KEY_RE.test(p.operationHint)) return undefined
  if (g.kind === 'gql') {
    const sib = GQL_MUTATION_RE.exec(p.operationHint)?.[1]
    if (!sib || p.file !== g.lead.file || sib === g.opId) return undefined
    // A resolver file stem that names its resource couples target AND sibling to it. Only a stem sharing no word with any
    // op in the file (`core.resolver.ts`) relaxes to the single resolver class the file declares.
    const stem = fileStem(g.lead.file),
      on = (op: string): boolean => stem.length >= 3 && op.toLowerCase().includes(stem)
    if (on(g.opId)) return on(sib) ? sib : undefined
    const words = (basename(g.lead.file).split('.')[0] ?? '')
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(w => w.length >= 3)
    const onWord = (op: string): boolean => words.some(w => op.toLowerCase().includes(w))
    return !stemNamesFileOps(model, g.lead.file, onWord) && singleClassFile(model, g.lead.file)
      ? sib
      : undefined
  }
  if (g.kind === 'trpc') {
    const m = TRPC_PROC_RE.exec(canonicalRoleOperationKey(p.operationHint))
    const near = p.file === g.lead.file || sameDirOf(p.file, g.lead.file)
    return m && m[1] === g.router && m[2] !== g.opId && near ? m[2] : undefined
  }
  if (p.file !== g.lead.file && !sameDirOf(p.file, g.lead.file)) return undefined
  const rule = (model.rules ?? []).find(r => r.file === p.file && r.line === p.line)
  return rule && rule.action !== 'read' && rule.enclosingSymbol !== g.lead.enclosingSymbol
    ? rule.enclosingSymbol
    : undefined
}
/** Does any operation extracted from `file` carry a word of the resolver file's stem (`on`)? */
function stemNamesFileOps(model: PremiseModel, file: string, on: (op: string) => boolean): boolean {
  const hints = [
    ...model.rolePremises.filter(p => p.file === file).map(p => p.operationHint),
    ...(model.guardLevelLeads ?? [])
      .filter(l => l.file === file)
      .flatMap(l => [l.enclosingSymbol, l.routeHint ?? '']),
  ]
  return hints.some(h => on(/#gql:\w+:([\w$]+)$/.exec(h)?.[1] ?? h))
}
/** One resolver class per file: every weak lead / white-box guard premise in `file` names the same class resource. */
function singleClassFile(model: PremiseModel, file: string): boolean {
  const resources = new Set([
    ...(model.guardLevelLeads ?? []).filter(l => l.file === file).map(l => l.resource),
    ...model.rolePremises
      .filter(p => p.file === file && p.kind === 'whitebox_guard_premise')
      .map(p => p.resource),
  ])
  return resources.size === 1
}

/**
 * Multiplexed resource-group siblings for the mutation `key` (GraphQL resolver, tRPC router, Server Action module). 0-FP:
 * binds ONLY when (a) >= 2 DISTINCT admin-or-higher guarded sibling mutations sit in the same group (or ONE, in an action
 * module whose lone weakly guarded mutation is the target: `loneWeakMutation`); (b) the target does
 * selects a client-chosen entity (`targetInput`, or a route path parameter; structural, never names); (c) the target
 * has no own verified premise (any role, incl. member) and no role / ownership guard tier (only `none` / `authn_only`); and
 * (d) the floor is the LEAST privileged role among the counted siblings. Never on a query / read.
 */
function multiplexedSiblings(model: PremiseModel, key: string): MultiplexedSiblings | undefined {
  if (READ_KEY_RE.test(key) || !model.guardLevelLeads) return undefined
  const gql = GQL_MUTATION_RE.exec(key)?.[1],
    trpc = TRPC_PROC_RE.exec(key),
    action = nextActionId(key)
  const kind: MultiplexKind | undefined = gql
    ? 'gql'
    : trpc
      ? 'trpc'
      : action
        ? 'next-action'
        : undefined
  if (!kind) return undefined
  // The probed operation's own white-box guard / schema annotation (any role, incl. member) always wins (fail-closed).
  if (
    model.rolePremises.some(
      p => p.kind !== 'sibling_handler_premise' && sameOperation(p.operationHint, key),
    )
  )
    return undefined
  const lead = weakLeadFor(model, key, kind, gql ?? trpc?.[2] ?? action!)
  if (!lead || !(lead.targetInput || ROUTE_PARAM_RE.test(lead.routeHint ?? ''))) return undefined
  const opId = gql ?? trpc?.[2] ?? lead.enclosingSymbol
  const g = { kind, lead, opId, ...(trpc ? { router: trpc[1]! } : {}) }
  const byOp = new Map<string, ExtractedRolePremise>()
  for (const p of model.rolePremises) {
    const sib = groupSiblingOpId(model, g, p)
    const prev = sib === undefined ? undefined : byOp.get(sib)
    if (
      sib !== undefined &&
      (!prev || rankOf(floorOf(p.requiredRoles)) > rankOf(floorOf(prev.requiredRoles)))
    )
      byOp.set(sib, p)
  }
  const siblings = [...byOp].map(([sib, premise]) => ({ premise, opId: sib }))
  if (
    siblings.length < MULTIPLEXED_GROUP_MIN &&
    !(kind === 'next-action' && siblings.length === 1 && loneWeakMutation(model, lead, siblings))
  )
    return undefined
  const floor = rankRoles(siblings.map(s => floorOf(s.premise.requiredRoles)!)).at(-1)!
  const stem = fileStem(lead.file)
  const group =
    kind === 'trpc'
      ? g.router!
      : kind === 'gql' && stem.length >= 3 && opId.toLowerCase().includes(stem)
        ? stem
        : lead.resource
  return { kind, lead, opId, group, floor, siblings }
}

/**
 * True when the target lead is the ONLY weaker-than-role, non-read handler in its own and its guarded siblings' files
 * (every other guard-level lead there is a privileged read, and no other handler is a missing-guard lead): one
 * admin-or-higher guarded sibling mutation beside a lone unguarded one then attests the group's policy.
 */
function loneWeakMutation(
  model: PremiseModel,
  lead: GuardLevelLead,
  siblings: readonly { readonly premise: ExtractedRolePremise }[],
): boolean {
  const files = new Set([lead.file, ...siblings.map(s => s.premise.file)])
  const other = (l: { readonly file: string; readonly enclosingSymbol: string }): boolean =>
    files.has(l.file) && l.enclosingSymbol !== lead.enclosingSymbol
  return (
    (model.guardLevelLeads ?? []).every(l => !other(l) || l.sensitivity === 'privileged_read') &&
    !(model.missingGuardLeads ?? []).some(other)
  )
}

/**
 * Kernel `scope: 'target'` white-box guard of a multiplexed sibling group, bound at the probed mutation's own handler
 * (`lead`) and naming the floor role every counted sibling mutation enforces. No positive handler line => fail closed.
 */
function multiplexedTargetGuard(
  g: MultiplexedSiblings,
  key: string,
): AttestedRolePremise | undefined {
  if (!Number.isInteger(g.lead.line) || g.lead.line <= 0) return undefined
  const names = g.siblings.map(s => s.opId).join(', ')
  const label = g.kind === 'gql' ? `resolver ${g.group}` : `${GROUP_NOUN[g.kind]} group ${g.group}`
  return {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: key,
    requiredRole: g.floor,
    scope: 'target',
    file: g.lead.file,
    line: g.lead.line,
    symbol: g.opId,
    guardPattern: `${label} sibling mutations (${names}) require ${g.floor}; ${g.opId} omits it`,
  }
}

function multiplexedSiblingPremise(
  model: PremiseModel,
  key: string,
): VerifiedRolePremise | undefined {
  const g = multiplexedSiblings(model, key)
  const kernelPremise = g && multiplexedTargetGuard(g, key)
  if (!g || !kernelPremise) return undefined
  const names = g.siblings.map(s => s.opId)
  return {
    operationKey: key,
    requiredRole: g.floor,
    kind: 'sibling_handler_premise',
    resource: g.group,
    file: g.lead.file,
    line: g.lead.line,
    evidenceSummary:
      `${g.siblings.length} sibling ${GROUP_NOUN[g.kind]}(s) on ${g.group} (${names.join(', ')}) enforce ${g.floor}; ` +
      `${g.opId} enforces no role guard`,
    kernelPremise,
  }
}

/**
 * Concrete REST key bound onto the extracted route table: a non-digit concrete segment (slug / channel) is never folded
 * to `:id` on the wire key, so it binds the unique most specific `:param` template; any exact route always wins.
 */
function routeTableKey(model: PremiseModel, key: string): string {
  const routes = [
    ...model.rolePremises.map(p => p.operationHint),
    ...[
      ...(model.rules ?? []),
      ...(model.guardLevelLeads ?? []),
      ...(model.missingGuardLeads ?? []),
    ].flatMap(r => (r.routeHint ? [r.routeHint] : [])),
  ].map(canonicalRoleOperationKey)
  return slotResolvedRouteKey(key, new Set(routes), r => sameOperation(r, key))
}

function resolvePremise(
  model: PremiseModel,
  operationKey: string,
  withSiblings: boolean,
): VerifiedRolePremise | undefined {
  const key = routeTableKey(model, canonicalRoleOperationKey(operationKey))
  const hits = model.rolePremises.filter(
    p =>
      sameOperation(p.operationHint, key) &&
      (p.kind !== 'sibling_handler_premise' || (withSiblings && attestedSibling(model, p, key))),
  )
  const floors = hits.map(p => floorOf(p.requiredRoles))
  if (floors.length === 0) return withSiblings ? multiplexedSiblingPremise(model, key) : undefined
  if (floors.some(r => r === undefined)) return undefined
  const requiredRole = rankRoles(floors as string[]).at(-1)!
  const p = hits[floors.indexOf(requiredRole)]!
  return {
    operationKey: key,
    requiredRole,
    kind: p.kind,
    resource: p.resource,
    file: p.file,
    line: p.line,
    evidenceSummary: p.evidenceSummary,
  }
}

/**
 * C25: the ONE authoritative, fail-closed lookup of the host-verified role premise guarding `operationKey` (any route
 * shape: REST template, `#gql:` / `#next-action:` suffix, tRPC procedure path), normalized to the canonical
 * `OperationKey` the extractor emits. A sibling-handler premise (an UNGUARDED handler) counts only when attested by a
 * verified sibling guard (`attestedSibling`); a key bound by several premises resolves to the least privileged role any
 * of them requires; no privileged premise => `undefined`. An unpremised weakly guarded GraphQL resolver mutation resolves
 * its resolver / router / action-module sibling group (`multiplexedSiblings`) when the model carries its weak-guard leads.
 */
export function resolveVerifiedRolePremise(
  model: PremiseModel,
  operationKey: string,
): VerifiedRolePremise | undefined {
  return resolvePremise(model, operationKey, true)
}

/** Structural mirror of the verify-layer `LiveServerActionPairing` (the `discovery` layer may not import `verify`). */
export interface ServerActionPairing {
  readonly actionId: string
  readonly exportName: string
  readonly pageRoute: string
  readonly filePath?: string
}
/** Route-bound hint (`METHOD /path`, any `#next-action:` opId): never re-bound by an export name. */
const ROUTED_HINT_RE = /^[A-Za-z]+\s+\/|#next-action:/
/** Export a sibling-divergence premise names on an unrouted handler (`<verb> <resource> (<export>)`). */
const SIBLING_HINT_EXPORT_RE = /\(([\w$]+)\)$/

/**
 * C32 live write-back: re-bind the unrouted `'use server'` export `pairing.exportName` (its white-box / sibling role
 * premises, guard-level and missing-guard leads, and policy rules) onto `POST <pageRoute>#next-action:<id>`, exactly as
 * the T=0 extractor binds a Phase-0 action (`serverActionOperationHint`). Fail closed (model unchanged, `rebound: 0`):
 * a malformed id, an export declared in more than one file without a `filePath`, or an export already bound to a
 * DIFFERENT action id. Idempotent: re-bound entries are routed, so a repeated pairing re-binds nothing.
 */
export function rebindServerActionInModel(
  model: PolicyModel,
  pairing: ServerActionPairing,
): { readonly model: PolicyModel; readonly rebound: number } {
  const unchanged = { model, rebound: 0 }
  const key = serverActionNameKey(pairing.exportName)
  const hit = buildServerActionMap([pairing]).get(key)
  if (!key || !hit) return unchanged
  const hint = serverActionOperationHint(hit)
  const owned = (name: string | undefined, file: string, routed: string | undefined): boolean =>
    name !== undefined &&
    serverActionNameKey(name) === key &&
    !ROUTED_HINT_RE.test(routed ?? '') &&
    (!pairing.filePath || file === pairing.filePath || pairing.filePath.endsWith(`/${file}`))
  const premiseName = (p: ExtractedRolePremise): string | undefined =>
    p.kind === 'whitebox_guard_premise'
      ? p.operationHint
      : p.kind === 'sibling_handler_premise'
        ? SIBLING_HINT_EXPORT_RE.exec(p.operationHint)?.[1]
        : undefined
  const premises = model.rolePremises.map(p =>
    owned(premiseName(p), p.file, p.operationHint) ? p : undefined,
  )
  const weak = model.guardLevelLeads.map(l =>
    owned(l.enclosingSymbol, l.file, l.routeHint ?? l.operationHint) ? l : undefined,
  )
  const missing = model.missingGuardLeads.map(l =>
    owned(l.enclosingSymbol, l.file, l.routeHint ?? l.operationHint) ? l : undefined,
  )
  const rules = model.rules.map(r =>
    owned(r.enclosingSymbol, r.file, r.routeHint) ? r : undefined,
  )
  const files = new Set(
    [...premises, ...weak, ...missing, ...rules].flatMap(x => (x ? [x.file] : [])),
  )
  // Same export already paired to another id in that file (Phase 0 or an earlier pairing): ambiguous, fail closed.
  const boundElsewhere = [...model.missingGuardLeads, ...model.guardLevelLeads].some(
    l =>
      files.has(l.file) &&
      serverActionNameKey(l.enclosingSymbol) === key &&
      l.nextActionId !== undefined &&
      l.nextActionId.toLowerCase() !== hit.actionId.toLowerCase(),
  )
  if (files.size !== 1 || boundElsewhere) return unchanged
  const rebound = [...premises, ...weak, ...missing, ...rules].filter(Boolean).length
  return {
    rebound,
    model: {
      ...model,
      rolePremises: model.rolePremises.map((p, i) =>
        premises[i] ? { ...p, operationHint: hint } : p,
      ),
      guardLevelLeads: model.guardLevelLeads.map((l, i) =>
        weak[i] ? { ...l, routeHint: hint, operationHint: hint, nextActionId: hit.actionId } : l,
      ),
      missingGuardLeads: model.missingGuardLeads.map((l, i) =>
        missing[i]
          ? {
              ...l,
              routeHint: hint,
              operationHint: hint,
              nextActionId: hit.actionId,
              rolePremise: { ...l.rolePremise, operationHint: hint },
            }
          : l,
      ),
      rules: model.rules.map((r, i) => (rules[i] ? { ...r, routeHint: hint } : r)),
    },
  }
}

/** Route-shaped ref (`METHOD /path`, a `#gql:` / `#next-action:` operation id) that binds through `sameOperation`. */
const OPERATION_REF_RE = /^[A-Za-z]+\s+\/|#(?:gql|next-action):/
/** `path/to/file.ts#symbol` citation: the cited file path (group 1) and its exported symbol (group 2). */
const FILE_SYMBOL_REF_RE = /^([^\s#]+\.\w+)#([A-Za-z_$][\w$]*)$/
/** True when `ref` cites `file#symbol` for this handler's file (repo-relative suffix either way) and symbol. */
function fileSymbolRef(ref: string, sym: string, file: string | undefined): boolean {
  const m = FILE_SYMBOL_REF_RE.exec(ref.trim())
  if (!m || !file || m[2]!.toLowerCase() !== sym.toLowerCase()) return false
  const cited = m[1]!.replace(/^\.\//, '')
  return file === cited || file.endsWith(`/${cited}`) || cited.endsWith(`/${file}`)
}

/**
 * Attest that `siblingRef` (symbol or route hint) enforces a stricter privileged role guard than `handlerRef` in the
 * same scope. Fail-closed: unknown refs, unprivileged siblings, cross-scope pairs and equally guarded handlers attest
 * nothing.
 */
export function attestSiblingRolePremise(
  repoRoot: string,
  handlerRef: string,
  siblingRef: string,
  opts: SiblingAttestationOptions = {},
): SiblingRoleAttestation {
  const model =
    opts.model ?? extractPolicyModel({ repoRoot, ...(opts.index ? { index: opts.index } : {}) })
  const is = (ref: string, sym: string, hint?: string, file?: string): boolean =>
    sym.toLowerCase() === ref.trim().toLowerCase() ||
    // A qualified (`Resolver.op`, `file.ts:op`) or opId-cited (`#gql:mutation:op`) ref names its bare symbol.
    ((hint === undefined || !ref.includes('#gql:')) &&
      sym.toLowerCase() === refSymbol(ref).toLowerCase()) ||
    fileSymbolRef(ref, sym, file) ||
    hint === ref.trim() ||
    sameTrpcProcedure(hint, ref) ||
    // A GraphQL op / Server Action binds on its opId / action id whatever mount or page it was cited on
    // (`/metadata#gql:..` vs `/graphql#gql:..`, `/#next-action:..` vs `/env/x/settings#next-action:..`).
    (hint !== undefined &&
      OPERATION_REF_RE.test(ref.trim()) &&
      sameOperation(hint, canonicalRoleOperationKey(ref.trim())))
  const lead = model.missingGuardLeads.find(l =>
    is(handlerRef, l.enclosingSymbol, l.routeHint, l.file),
  )
  const handlerRules = model.rules.filter(r =>
    is(handlerRef, r.enclosingSymbol, r.routeHint, r.file),
  )
  const levelLead = model.guardLevelLeads.find(l =>
    is(handlerRef, l.enclosingSymbol, l.routeHint, l.file),
  )
  const handlerFile = lead?.file ?? handlerRules[0]?.file ?? levelLead?.file
  if (!handlerFile) return no('handler_not_found')
  const ruleSiblings = model.rules.filter(r =>
    is(siblingRef, r.enclosingSymbol, r.routeHint, r.file),
  )
  const handlerKey = canonicalRoleOperationKey(
    opts.operationKey ?? lead?.routeHint ?? levelLead?.routeHint ?? handlerRef.trim(),
  )
  // REST declarative-policy siblings (`@UseGuards(AccessPolicyGuard(ADMIN_POLICY))` controller methods) carry no role RULE,
  // only their own schema annotation premise: a cited one stands in as the sibling guard (never for a GraphQL / read handler).
  const siblingRules =
    ruleSiblings.length > 0 || handlerKey.includes('#gql:') || READ_KEY_RE.test(handlerKey)
      ? ruleSiblings
      : schemaPremiseSiblings(model, siblingRef, is)
  if (siblingRules.length === 0)
    return multiplexedSiblingAttestation(model, handlerKey, siblingRef) ?? no('sibling_not_found')
  const siblingRoles = rankRoles(privRoles(siblingRules.map(r => r.role)))
  if (siblingRoles.length === 0) return no('sibling_not_privileged')
  // Least-privileged role the sibling accepts: the actor must sit below it (conservative 0-FP direction).
  const requiredRole = siblingRoles[siblingRoles.length - 1]!
  // C21: a split-file router / action directory counts only for an admin-or-higher sibling guard on a mutation handler.
  const handlerMutates =
    lead !== undefined || (levelLead !== undefined && levelLead.sensitivity !== 'privileged_read')
  const routerDir = dirname(handlerFile)
  const sameDir = (file: string): boolean =>
    routerDir !== '.' &&
    dirname(file) === routerDir &&
    handlerMutates &&
    rankOf(requiredRole) <= rankOf('admin')
  const scoped = siblingRules.filter(r => r.file === handlerFile || sameDir(r.file))
  if (scoped.length === 0) return no('not_same_scope')
  const handlerRoles = rankRoles(privRoles(handlerRules.map(r => r.role)))
  if (rankOf(handlerRoles[handlerRoles.length - 1]) <= rankOf(requiredRole))
    return no('handler_not_weaker')
  const operationKey = canonicalRoleOperationKey(
    opts.operationKey ?? lead?.routeHint ?? handlerRules[0]?.routeHint ?? handlerRef.trim(),
  )
  // The target operation's OWN verified premise (route-bound middleware, Pundit, schema annotation) at or above the
  // sibling's tier means the handler is not weaker, whatever its symbol-level rules say (fail-closed).
  const own = resolvePremise(model, operationKey, false)
  if (own && rankOf(own.requiredRole) <= rankOf(requiredRole)) return no('handler_not_weaker')
  const sib = scoped[0]!
  const premise: AttestedRolePremise =
    lead?.reason === 'role_defining_mutation'
      ? {
          kind: 'role_defining_mutation',
          hostVerified: true,
          operationKey,
          requiredRole,
          effectKind: 'role_change',
          changedField: 'role',
        }
      : {
          kind: 'whitebox_guard',
          hostVerified: true,
          operationKey,
          requiredRole,
          scope: 'sibling',
          file: sib.file,
          line: sib.line,
          symbol: sib.enclosingSymbol,
          guardPattern: `${sib.guardKind} on ${sib.enclosingSymbol} requires ${siblingRoles.join('|')}`,
        }
  const kernelBindable = premise.kind === 'role_defining_mutation'
  return {
    attested: true,
    handlerRoles,
    siblingRoles,
    requiredRole,
    kernelBindable,
    premise,
    file: handlerFile,
  }
}

/**
 * Multiplexed fallback of `attestSiblingRolePremise`: the cited sibling must be one of the >= 2 admin-or-higher guarded
 * mutations of the handler's resolver / router / action-module group (`multiplexedSiblings`); binds the group's kernel
 * `scope: 'target'` guard (`multiplexedTargetGuard`), the same premise `resolveVerifiedRolePremise` resolves.
 */
function multiplexedSiblingAttestation(
  model: PremiseModel,
  key: string,
  siblingRef: string,
): SiblingRoleAttestation | undefined {
  const g = multiplexedSiblings(model, key)
  const ref = siblingRef.trim()
  const sib = g?.siblings.find(
    s =>
      s.opId.toLowerCase() === refSymbol(ref).toLowerCase() ||
      sameOperation(ref, s.premise.operationHint),
  )
  const premise = g && sib && multiplexedTargetGuard(g, key)
  if (!g || !sib || !premise) return undefined
  return {
    attested: true,
    handlerRoles: [],
    siblingRoles: rankRoles(privRoles(sib.premise.requiredRoles)),
    requiredRole: g.floor,
    kernelBindable: true,
    premise,
    file: g.lead.file,
  }
}

/** Sibling-guard view of a privileged non-GraphQL `schema_role_annotation` premise (the shape `attestSiblingRolePremise` reads). */
interface PremiseSibling {
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly role: string
  readonly guardKind: string
  readonly routeHint?: string
}
/**
 * Cited REST siblings guarded by their own declarative access policy: privileged `schema_role_annotation` premises on a
 * non-GraphQL, non-read operation, matched by the cited symbol (the premise resource is its method name) or route.
 */
function schemaPremiseSiblings(
  model: Pick<PolicyModel, 'rolePremises'>,
  siblingRef: string,
  is: (ref: string, sym: string, hint?: string, file?: string) => boolean,
): PremiseSibling[] {
  return model.rolePremises.flatMap(p => {
    const role = floorOf(p.requiredRoles)
    if (p.kind !== 'schema_role_annotation' || !role || p.operationHint.includes('#gql:')) return []
    if (READ_KEY_RE.test(p.operationHint) || !is(siblingRef, p.resource, p.operationHint, p.file))
      return []
    return [
      {
        file: p.file,
        line: p.line,
        enclosingSymbol: p.resource,
        role,
        guardKind: 'schema_role_annotation',
        routeHint: p.operationHint,
      },
    ]
  })
}
