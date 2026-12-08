/**
 * Role-premise projection (layer `verify`): the ONE authoritative projection from the policy model's `rolePremises` to
 * kernel-bindable `IntraTenantRolePremise` entries. The live RBAC verifier's host premises (`live-tenancy-verifier.ts`)
 * and the structural premise coverage index (`role-premise-coverage.ts`) both read it, so `op_guarded` can never claim a
 * premise the kernel cannot bind (a restricted-but-unbindable operation is `op_guarded_unbindable` there).
 */
import { resolve as resolvePath } from 'node:path'
import type { IntraTenantRolePremise, RoleDefiningEffectKind } from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { mintOperationKey, splitOperationSuffix } from '../../protocol/operation-key.ts'

export interface PolicyRolePremiseInput {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'
  readonly resource: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
  /**
   * Sibling premise attested by `resolveVerifiedRolePremise` (a verified white-box guard on a different handler of the
   * same resource): the sibling group's guard is the resource-level policy, so it binds as the target's own guard even
   * when no role-defining effect is inferred (structural provenance, never resource-name vocabulary).
   */
  readonly siblingAttested?: boolean
}

export const DYNAMIC_PARAM_SEG_RE = /^(?::[A-Za-z_]\w*|\{[^}]+\}|\[\[?(?:\.\.\.)?[^\]]+\]\]?)$/
export const TOKEN_BOUNDARY_RE = /[^a-z0-9]+/
export const EFFECT_FIELD_PATTERNS: ReadonlyArray<
  readonly [RoleDefiningEffectKind, RegExp, RegExp]
> = [
  [
    'api_key_rotation',
    /(?:api[-_]?key|token|secret|credential|rotat)/i,
    /(?:key|token|secret|credential|rotat)/i,
  ],
  ['role_change', /(?:role|permission|privilege)/i, /role/i],
  [
    'owner_invite_or_remove',
    /(?:owner|member|collaborat|invite|membership)/i,
    /(?:owner|member|collaborat|invite|membership)/i,
  ],
  [
    'billing_change',
    /(?:plan|billing|invoice|payment|subscription|seat)/i,
    /(?:plan|billing|invoice|payment|subscription|seat)/i,
  ],
  ['sso_config_change', /(?:sso|saml|oidc|idp)/i, /(?:sso|saml|oidc|idp|config)/i],
  [
    'org_delete',
    /(?:org|orgs|organi[sz]ation|workspace|tenant|team)/i,
    /(?:org|deleted|deletion)/i,
  ],
]
export const DELETE_OP_RE = /(?:delete|destroy|purge)/i
type SiblingLatticeEffect = 'role_change' | 'member_privilege' | 'api_key_mint' | 'sso_config'
/** C21: kernel C20-M1 lattice effect of each role-defining kind (typed total map, no vocabulary of its own). Billing and org
 * deletion carry none: tenant-resource admin binds only on a router-scoped guard. */
const SIBLING_LATTICE_EFFECT: Readonly<
  Record<RoleDefiningEffectKind, SiblingLatticeEffect | null>
> = Object.freeze({
  role_change: 'role_change',
  owner_invite_or_remove: 'member_privilege',
  api_key_rotation: 'api_key_mint',
  sso_config_change: 'sso_config',
  billing_change: null,
  org_delete: null,
})
const PRIVILEGED_GUARD_ROLES: ReadonlySet<string> = new Set([
  'superadmin',
  'owner',
  'admin',
  'billing',
  'manager',
  'editor',
  'maintainer',
  'moderator',
  'staff',
])
export const DEFAULT_EFFECT_FIELD: Readonly<Record<RoleDefiningEffectKind, string>> = Object.freeze(
  {
    org_delete: 'deleted',
    owner_invite_or_remove: 'membership',
    api_key_rotation: 'keys',
    role_change: 'role',
    billing_change: 'plan',
    sso_config_change: 'sso_config',
  },
)

const norm = (s: string): string => s.trim().toLowerCase()

export function normalizeTemplatePath(rawPath: string): string {
  const base = decodeProtocolRequest({ method: 'GET', path: rawPath }).key.pathTemplate
  const segs = base
    .split('/')
    .filter(Boolean)
    .map(s => (DYNAMIC_PARAM_SEG_RE.test(s) ? ':id' : s))
  return segs.length > 0 ? `/${segs.join('/')}` : '/'
}

/** `METHOD /path[#opId]` policy hint (Socket.IO `socketio:` hints and free text stay verbatim). */
const PREMISE_HINT_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s]*)$/i

/**
 * Canonical operation key of one policy hint, minted by the ONE `mintOperationKey` primitive: REST path templates
 * normalized and a multiplexed protocol opId (`#gql:` / `#next-action:` / `#ns:`) kept. A bare white-box `#opName`
 * (e.g. a GraphQL operation on a shared mount) stays verbatim so a premise never widens to every sibling operation.
 */
export function canonicalizePremiseOpKey(rawHint: string): string {
  const m = PREMISE_HINT_RE.exec(rawHint.trim())
  if (!m) return rawHint.trim()
  const minted = mintOperationKey(
    { method: m[1]!, endpoint: m[2]! },
    { normalizePath: normalizeTemplatePath },
  )
  const split = splitOperationSuffix(m[2]!)
  const hashIdx = m[2]!.indexOf('#')
  return split.opId || hashIdx < 0 ? minted : `${minted}${m[2]!.slice(hashIdx)}`
}

function inferEffectKindFromText(text: string): RoleDefiningEffectKind | null {
  for (const [effectKind, pathRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(text)) continue
    if (effectKind === 'org_delete' && !/\bDELETE\b/i.test(text) && !DELETE_OP_RE.test(text))
      continue
    return effectKind
  }
  return null
}

/** Convert policy-model premises into kernel-valid `IntraTenantRolePremise` entries. C4-P1: only an explicit privileged role literally in the
 * target handler's own guard evidence binds a `scope: 'target'` guard; sibling evidence yields the target's own role-defining mutation and (C21)
 * a `scope: 'sibling'` lattice guard whose host-attested subjects are bound per probe (`bindSiblingSubjects`). Roles never default. Target guards
 * and schema annotations (SDL / OpenAPI) name the operation itself, so they bind reads too; sibling inference (speculative on a read) never. */
export function buildHostRolePremisesFromPolicy(
  rolePremises: readonly PolicyRolePremiseInput[],
): IntraTenantRolePremise[] {
  const out: IntraTenantRolePremise[] = []
  for (const rp of rolePremises) {
    const requiredRole =
      rp.requiredRoles
        .map(norm)
        .filter(r => PRIVILEGED_GUARD_ROLES.has(r))
        .at(-1) ?? '' // any-of list: LEAST privileged
    if (!PRIVILEGED_GUARD_ROLES.has(requiredRole)) continue
    const operationKey = canonicalizePremiseOpKey(rp.operationHint),
      guardPattern = rp.evidenceSummary
    const base = { hostVerified: true, operationKey, requiredRole }
    const namesRole = guardPattern.toLowerCase().split(TOKEN_BOUNDARY_RE).includes(requiredRole)
    if (rp.kind === 'whitebox_guard_premise' && namesRole) {
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'target',
      })
    } else if (rp.kind === 'schema_role_annotation' && namesRole && rp.file.trim() && rp.line > 0) {
      out.push({
        kind: 'schema_role_annotation',
        ...base,
        schemaRef: `${rp.file}:${rp.line}`,
        operationRef: operationKey,
        annotation: guardPattern,
      })
    }
    if (
      rp.kind !== 'sibling_handler_premise' ||
      /^(?:GET|HEAD|OPTIONS)\s|#gql:query:/i.test(operationKey)
    )
      continue
    const text = `${rp.operationHint} ${rp.resource} ${/;\s*([\w$]+) enforces no role guard/.exec(rp.evidenceSummary)?.[1] ?? ''}`
    const effectKind = inferEffectKindFromText(text),
      sib = effectKind ? SIBLING_LATTICE_EFFECT[effectKind] : null
    if (effectKind)
      out.push({
        kind: 'role_defining_mutation',
        ...base,
        effectKind,
        changedField: DEFAULT_EFFECT_FIELD[effectKind],
      })
    const sited = rp.line > 0 && rp.file.trim() !== '' && rp.resource.trim() !== '' && namesRole
    if (sib && sited) {
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'sibling',
        effectKind: sib,
      })
    } else if (!effectKind && rp.siblingAttested === true && sited) {
      // Attested sibling group on a resource with no role-defining effect: its guard binds at the target's own handler.
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'target',
      })
    }
  }
  return out
}

/** Canonical operation keys the kernel can bind a role premise to (deduplicated projection keys, in first-seen order). */
export function kernelBindablePremiseKeys(
  rolePremises: readonly PolicyRolePremiseInput[],
): string[] {
  return [...new Set(buildHostRolePremisesFromPolicy(rolePremises).map(p => p.operationKey))]
}

/** tRPC procedure key (`GET|POST <mount>/trpc/<proc>`): the procedure path, not the HTTP verb, is the RPC identity. */
const TRPC_KEY_RE = /^(GET|POST) (\S*\/trpc\/[^\s#?/,]+)$/
const REST_PROBE_KEY_RE = /^([A-Z]+) (\/[^\s#?]*)$/

/**
 * Normalized operation-identity candidates for binding a static role premise onto a replayed probe's canonical key (the
 * exact key first): the same tRPC procedure under its method twin (`GET` <-> `POST`), and a REST probe path with ONE known
 * framework mount prefix removed (`PATCH /rest/x/:id` -> `PATCH /x/:id`, `mountPrefixes` from the deployed app's own
 * `setGlobalPrefix` / router-module mounts, never guessed). A non-exact candidate names the SAME operation, so only the
 * operation's OWN guard may bind through it on a read (`READ_OPERATION_KEY_RE`): see {@link bindsThroughCandidate}.
 */
export function premiseKeyCandidates(
  probeKey: string,
  mountPrefixes: readonly string[] = [],
): string[] {
  const out = [probeKey]
  const trpc = TRPC_KEY_RE.exec(probeKey)
  if (trpc) out.push(`${trpc[1] === 'GET' ? 'POST' : 'GET'} ${trpc[2]}`)
  const rest = trpc ? null : REST_PROBE_KEY_RE.exec(probeKey)
  for (const raw of rest ? mountPrefixes : []) {
    const prefix = `/${raw.replace(/^\/+|\/+$/g, '')}`
    if (prefix.length > 1 && rest![2]!.startsWith(`${prefix}/`))
      out.push(`${rest![1]} ${rest![2]!.slice(prefix.length)}`)
  }
  return [...new Set(out)]
}

/** A premise kind resolved through a normalized (non-exact) candidate binds a read only when it is the operation's own guard. */
export const bindsThroughCandidate = (
  kind: PolicyRolePremiseInput['kind'],
  isRead: boolean,
): boolean => !isRead || kind !== 'sibling_handler_premise'

/** Telemetry counter: a mid-run Server Action pairing re-bound static role premises onto its live `#next-action:` key. */
export const LIVE_ACTION_PREMISE_REBOUND_EVENT = 'swarm.verify_finding.live_action_premise_rebound'

/** One live Server Action pairing (`'use server'` export -> Next-Action id on a page) made after T=0. */
export interface LiveServerActionPairing {
  readonly actionId: string
  readonly exportName: string
  readonly pageRoute: string
  /** Repo-relative declaring file, when the pairing site knows it (disambiguates a shared export name). */
  readonly filePath?: string
}
/** Re-binds one pairing onto a live session's policy surface; returns the number of premises / leads re-bound. */
export type LiveActionRebinder = (pairing: LiveServerActionPairing) => number

/** Live run sessions' rebinders per repo root (registered on session attach, removed on its release). */
const liveActionRebinders = new Map<string, Set<LiveActionRebinder>>()

/** The ONE rebinder registry key: an absolute, trimmed repo root (`' /repo/ '` and `/repo` share one slot). */
const liveActionRepoKey = (repoRoot: string): string => resolvePath(repoRoot.trim())

/** Register a session's rebinder for `repoRoot`; the returned unregister is idempotent (called by the session's release). */
export function registerLiveActionRebinder(
  repoRoot: string,
  rebind: LiveActionRebinder,
): () => void {
  const key = liveActionRepoKey(repoRoot)
  const set = liveActionRebinders.get(key) ?? new Set<LiveActionRebinder>()
  liveActionRebinders.set(key, set.add(rebind))
  return () => {
    const cur = liveActionRebinders.get(key)
    if (cur?.delete(rebind) && cur.size === 0) liveActionRebinders.delete(key)
  }
}

/**
 * C32: the ONE live write-back of a mid-run Server Action pairing (CAM `pairNextActionOnDemand`, REPL `ctx.nextAction`)
 * into every live session policy surface of `repoRoot`, so `resolveHostRolePremises` binds the session's static premises
 * for that export onto `POST <pageRoute>#next-action:<id>` instead of staying frozen at T=0. Returns the number of
 * premises / leads re-bound (0 when no session is attached, the pairing is malformed, or the export is ambiguous).
 */
export function rebindLiveServerAction(
  repoRoot: string | null | undefined,
  pairing: LiveServerActionPairing,
): number {
  let rebound = 0
  const key = repoRoot?.trim() ? liveActionRepoKey(repoRoot) : null
  for (const rebind of key ? (liveActionRebinders.get(key) ?? []) : [])
    rebound += rebind(pairing)
  return rebound
}
