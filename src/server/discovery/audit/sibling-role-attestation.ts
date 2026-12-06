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
 * GraphQL resolvers key every operation on its own field, so a weakly guarded resolver mutation instead attests against
 * >= 2 admin-or-higher guarded mutations on the same resource stem in the same resolver file (`gqlResolverSiblings`).
 * That group is the resolver's own resource-level policy, so it binds as a kernel `scope: 'target'` white-box guard at
 * the probed mutation's resolver handler (a GraphQL mount carries no path subject a sibling lattice premise could bind).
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
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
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
       * of a GraphQL resolver sibling group (`gqlTargetGuard`).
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
  /** Kernel-bindable host guard premise (GraphQL resolver sibling group only; keyed on the canonical operation). */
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
const GQL_GROUP_MIN = 2
/** Resource stem of a resolver file (`workspace-member.resolver.ts` -> `workspacemember`). */
const fileStem = (file: string): string =>
  (basename(file).split('.')[0] ?? '').toLowerCase().replace(/[^a-z0-9]/g, '')
/**
 * Model view the premise lookup reads: weak-guard leads are optional (absent => the GraphQL resolver sibling fallback
 * fails closed); rule / lead route hints join the premise hints as the extracted route table for slot matching.
 */
type PremiseModel = Pick<PolicyModel, 'rolePremises'> &
  Partial<Pick<PolicyModel, 'guardLevelLeads' | 'rules' | 'missingGuardLeads'>>
interface GqlResolverSiblings {
  readonly lead: GuardLevelLead
  readonly opId: string
  readonly stem: string
  /** Least privileged role every counted sibling requires (admin-or-higher). */
  readonly floor: string
  readonly siblings: readonly { readonly premise: ExtractedRolePremise; readonly opId: string }[]
}

/**
 * GraphQL resolver sibling group for the mutation `key`: the probed mutation is a weakly guarded (no / authn-only guard)
 * resolver mutation with NO verified premise of its own, and its resolver file carries >= 2 DISTINCT other mutations with
 * a verified admin-or-higher guard premise. The probed and counted mutations must all name the file's resource stem, so
 * a stray admin mutation in an unrelated resolver never flags user-self-service mutations. Never on a query / read.
 */
function gqlResolverSiblings(model: PremiseModel, key: string): GqlResolverSiblings | undefined {
  const opId = GQL_MUTATION_RE.exec(key)?.[1]
  if (!opId || READ_KEY_RE.test(key) || !model.guardLevelLeads) return undefined
  // The probed operation's own white-box guard / schema annotation (any role, incl. member) always wins (fail-closed).
  const own = (p: ExtractedRolePremise): boolean =>
    p.kind !== 'sibling_handler_premise' && sameOperation(p.operationHint, key)
  if (model.rolePremises.some(own)) return undefined
  const weak = model.guardLevelLeads.filter(
    l =>
      l.sensitivity !== 'privileged_read' &&
      (l.guardStrengthTier === 'none' || l.guardStrengthTier === 'authn_only'),
  )
  // NestJS resolver leads may carry no route hint: bind those by their exact resolver symbol, only when unambiguous.
  const bySymbol = weak.filter(
    l => l.routeHint === undefined && l.enclosingSymbol.toLowerCase() === opId.toLowerCase(),
  )
  const lead =
    weak.find(l => l.routeHint !== undefined && sameOperation(l.routeHint, key)) ??
    (bySymbol.length === 1 ? bySymbol[0] : undefined)
  const stem = lead ? fileStem(lead.file) : ''
  if (!lead || stem.length < 3 || !opId.toLowerCase().includes(stem)) return undefined
  const byOp = new Map<string, ExtractedRolePremise>()
  for (const p of model.rolePremises) {
    const sib = GQL_MUTATION_RE.exec(p.operationHint)?.[1]
    if (!sib || p.kind === 'sibling_handler_premise' || p.file !== lead.file || sib === opId)
      continue
    if (!sib.toLowerCase().includes(stem) || rankOf(floorOf(p.requiredRoles)) > rankOf('admin'))
      continue
    const prev = byOp.get(sib)
    if (!prev || rankOf(floorOf(p.requiredRoles)) > rankOf(floorOf(prev.requiredRoles)))
      byOp.set(sib, p)
  }
  if (byOp.size < GQL_GROUP_MIN) return undefined
  const siblings = [...byOp].map(([sib, premise]) => ({ premise, opId: sib }))
  const floor = rankRoles(siblings.map(s => floorOf(s.premise.requiredRoles)!)).at(-1)!
  return { lead, opId, stem, floor, siblings }
}

/**
 * Kernel `scope: 'target'` white-box guard of a resolver sibling group, bound at the probed mutation's own resolver handler
 * (`lead`) and naming the floor role every counted sibling mutation enforces. No positive handler line => fail closed.
 */
function gqlTargetGuard(g: GqlResolverSiblings, key: string): AttestedRolePremise | undefined {
  if (!Number.isInteger(g.lead.line) || g.lead.line <= 0) return undefined
  const names = g.siblings.map(s => s.opId).join(', ')
  return {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: key,
    requiredRole: g.floor,
    scope: 'target',
    file: g.lead.file,
    line: g.lead.line,
    symbol: g.opId,
    guardPattern: `resolver ${g.stem} sibling mutations (${names}) require ${g.floor}; ${g.opId} omits it`,
  }
}

function gqlSiblingPremise(model: PremiseModel, key: string): VerifiedRolePremise | undefined {
  const g = gqlResolverSiblings(model, key)
  const kernelPremise = g && gqlTargetGuard(g, key)
  if (!g || !kernelPremise) return undefined
  const names = g.siblings.map(s => s.opId)
  return {
    operationKey: key,
    requiredRole: g.floor,
    kind: 'sibling_handler_premise',
    resource: g.stem,
    file: g.lead.file,
    line: g.lead.line,
    evidenceSummary:
      `${g.siblings.length} sibling resolver mutation(s) on ${g.stem} (${names.join(', ')}) enforce ${g.floor}; ` +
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
  if (floors.length === 0) return withSiblings ? gqlSiblingPremise(model, key) : undefined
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
 * its same-file resolver sibling group (`gqlResolverSiblings`) when the model carries its weak-guard leads.
 */
export function resolveVerifiedRolePremise(
  model: PremiseModel,
  operationKey: string,
): VerifiedRolePremise | undefined {
  return resolvePremise(model, operationKey, true)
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
    return gqlSiblingAttestation(model, handlerKey, siblingRef) ?? no('sibling_not_found')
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
 * GraphQL resolver fallback of `attestSiblingRolePremise`: the cited sibling must be one of the >= 2 admin-or-higher
 * guarded mutations of the handler mutation's same-file resolver sibling group (`gqlResolverSiblings`); binds the group's
 * kernel `scope: 'target'` guard (`gqlTargetGuard`), the same premise `resolveVerifiedRolePremise` resolves.
 */
function gqlSiblingAttestation(
  model: PremiseModel,
  key: string,
  siblingRef: string,
): SiblingRoleAttestation | undefined {
  const g = gqlResolverSiblings(model, key)
  const ref = siblingRef.trim()
  const sib = g?.siblings.find(
    s =>
      s.opId.toLowerCase() === refSymbol(ref).toLowerCase() ||
      sameOperation(ref, s.premise.operationHint),
  )
  const premise = g && sib && gqlTargetGuard(g, key)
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
