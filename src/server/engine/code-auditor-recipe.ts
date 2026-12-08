/**
 * C34 W0-A shared CAM verification recipe contract (`kovo.cam.recipe/v1`): the ONE typed shape both the in-process
 * Code Auditor (`emit_blueprint`) and the CLI-bridge mission (JSON output) hand to live verification. A recipe is a
 * lead, never a finding: the confirmation kernel still settles every verdict.
 *   - `CAM_RECIPE_JSON_SCHEMA`: strict JSON Schema with closed enums (bridge `outputJsonSchema` / tool parameters);
 *   - `canonicalizeRecipeDraft`: deterministic, fail-closed host canonicalizer of a model draft (repo-relative paths,
 *     GraphQL / tRPC mount resolution, credential-header stripping, `verifyMode` resolution);
 *   - `compileRecipeToModeDScript`: pure Mode-D script generator for `mode_d_prove` recipes.
 */
import { realpathSync } from 'node:fs'
import { TURN0_RECIPE_MAX_STEPS } from '../core/budgets/run-safety-budgets-swarm.ts'
import { AUTH_TAKEOVER_ORACLE } from '../verify/compiler/auth-takeover-hints.ts'
import {
  isMissingAuthClass,
  MISSING_AUTHENTICATION_ORACLE,
} from '../verify/compiler/missing-auth-hints.ts'
import { NON_AUTHZ_ORACLE_IDS } from '../verify/compiler/non-authz-trace-verify.ts'
import { HOST_CLAIM_ORACLES, WITNESS_KERNEL_ORACLES } from '../verify/compiler/trace-to-kernel.ts'
import { NON_AUTHZ_PROVE_SDK_METHODS } from '../verify/script/plain-reproducer-shim.ts'
import { BLUEPRINT_PROOF_PATHS } from './code-auditor-emit.ts'
import { posixRepoPath } from './code-auditor-missions.ts'

export const CAM_RECIPE_SCHEMA_ID = 'kovo.cam.recipe/v1' as const
export const CAM_RECIPE_TRANSPORTS = Object.freeze([
  'rest',
  'graphql',
  'trpc',
  'next_action',
] as const)
export const CAM_RECIPE_METHODS = Object.freeze([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
] as const)
export const CAM_RECIPE_CONTENT_TYPES = Object.freeze([
  'json',
  'multipart',
  'form',
  'none',
] as const)
export const CAM_RECIPE_ORACLES: readonly string[] = Object.freeze([
  ...new Set<string>([
    ...WITNESS_KERNEL_ORACLES,
    ...HOST_CLAIM_ORACLES,
    ...NON_AUTHZ_ORACLE_IDS,
    MISSING_AUTHENTICATION_ORACLE,
    AUTH_TAKEOVER_ORACLE,
  ]),
])
export const CAM_RECIPE_VERIFY_MODES = Object.freeze([
  'witness_replay',
  'mode_d_prove',
  'host_claim',
] as const)
export const CAM_RECIPE_ACTORS = Object.freeze(['victim', 'attacker', 'anonymous'] as const)

/**
 * Closed wire-contract enums (exact-match validated by `oneOf`, never matched against app identifiers): each is the
 * insertion-ordered key set of an exhaustive `Record<Kind, true>` table, so the type union and the runtime list
 * can never drift apart.
 */
const enumKeys = <K extends string>(table: Readonly<Record<K, true>>): readonly K[] =>
  Object.freeze(Object.keys(table) as K[])
export type CamRecipeAttackerRole =
  | 'anonymous'
  | 'cross_tenant_member'
  | 'same_tenant_lower_role'
  | 'self'
export const CAM_RECIPE_ATTACKER_ROLES = enumKeys<CamRecipeAttackerRole>({
  anonymous: true,
  cross_tenant_member: true,
  same_tenant_lower_role: true,
  self: true,
})
export type CamGuardGapKind =
  | 'missing_authentication'
  | 'missing_tenant_scope'
  | 'missing_role_guard'
  | 'weak_role_guard'
  | 'missing_ownership_check'
  | 'trusted_client_input'
  | 'missing_field_scope'
  | 'missing_step_up'
  | 'unsanitized_sink'
export const CAM_GUARD_GAP_KINDS = enumKeys<CamGuardGapKind>({
  missing_authentication: true,
  missing_tenant_scope: true,
  missing_role_guard: true,
  weak_role_guard: true,
  missing_ownership_check: true,
  trusted_client_input: true,
  missing_field_scope: true,
  missing_step_up: true,
  unsanitized_sink: true,
})
export type CamDominatingPredicateKind =
  | 'auth_middleware'
  | 'tenant_scope_filter'
  | 'role_guard'
  | 'ownership_check'
  | 'field_scope_policy'
  | 'step_up_check'
  | 'parameterized_query'
  | 'input_allowlist'
  | 'output_encoding'
  | 'signed_token_binding'
export const CAM_DOMINATING_PREDICATE_KINDS = enumKeys<CamDominatingPredicateKind>({
  auth_middleware: true,
  tenant_scope_filter: true,
  role_guard: true,
  ownership_check: true,
  field_scope_policy: true,
  step_up_check: true,
  parameterized_query: true,
  input_allowlist: true,
  output_encoding: true,
  signed_token_binding: true,
})

type Of<T extends readonly string[]> = T[number]
export type CamRecipeTransport = Of<typeof CAM_RECIPE_TRANSPORTS>
export type CamRecipeMethod = Of<typeof CAM_RECIPE_METHODS>
export type CamRecipeVerifyMode = Of<typeof CAM_RECIPE_VERIFY_MODES>
export type CamRecipeActor = Of<typeof CAM_RECIPE_ACTORS>

export interface CamRecipeStep {
  readonly actor: CamRecipeActor
  readonly method: CamRecipeMethod
  readonly endpoint: string
  readonly body?: unknown
}
export interface CamRecipeRequestTemplate {
  readonly contentType: Of<typeof CAM_RECIPE_CONTENT_TYPES>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly graphql?: {
    readonly document: string
    readonly operationName: string
    readonly variables: unknown
  }
  readonly trpc?: {
    readonly procedure: string
    readonly kind: 'query' | 'mutation'
    readonly input: unknown
  }
  readonly nextActionArgs?: readonly unknown[]
}
export interface CamVerificationRecipeV1 {
  readonly schema: typeof CAM_RECIPE_SCHEMA_ID
  readonly wireTarget: {
    readonly transport: CamRecipeTransport
    readonly method: CamRecipeMethod
    readonly origin?: string
    readonly endpoint: string
    readonly operation?: string
  }
  readonly requestTemplate: CamRecipeRequestTemplate
  readonly prereqSteps: readonly CamRecipeStep[]
  readonly readbackStep?: CamRecipeStep
  readonly guardedSibling?: { readonly method: CamRecipeMethod; readonly endpoint: string }
  readonly defect: {
    readonly vulnClass: string
    readonly oracle: string
    readonly verifyMode: CamRecipeVerifyMode
    readonly proveMethod: string
    readonly attackerRole: CamRecipeAttackerRole
    readonly hostClaimArgs?: Readonly<Record<string, unknown>>
    readonly proveArgs?: Readonly<Record<string, unknown>>
  }
  readonly guardAnchor: {
    readonly sinkFile: string
    readonly sinkLine: number
    readonly handlerSymbol: string
    readonly siblingGuardFile?: string
    readonly siblingHandlerSymbol?: string
    readonly traceChain: readonly string[]
    readonly guardChain: readonly string[]
    readonly guardGapKind: CamGuardGapKind
  }
  readonly cleanTwinFalsifier: {
    readonly dominatingPredicateKind: CamDominatingPredicateKind
    readonly expectedCleanBehavior: string
  }
}

const S = { type: 'string', minLength: 1 } as const
const en = (values: readonly string[]) => ({ type: 'string', enum: [...values] })
const closed = (properties: Record<string, unknown>, required: readonly string[]) => ({
  type: 'object',
  additionalProperties: false,
  properties,
  required: [...required],
})
const STEP = closed(
  {
    actor: en(CAM_RECIPE_ACTORS),
    method: en(CAM_RECIPE_METHODS),
    endpoint: { ...S, pattern: '^/' },
    body: {},
  },
  ['actor', 'method', 'endpoint'],
)

/** Strict recipe JSON Schema: closed objects, closed enums, origin-relative endpoints. */
export const CAM_RECIPE_JSON_SCHEMA = Object.freeze(
  closed(
    {
      schema: { type: 'string', const: CAM_RECIPE_SCHEMA_ID },
      wireTarget: closed(
        {
          transport: en(CAM_RECIPE_TRANSPORTS),
          method: en(CAM_RECIPE_METHODS),
          origin: S,
          endpoint: { ...S, pattern: '^/' },
          operation: S,
        },
        ['transport', 'method', 'endpoint'],
      ),
      requestTemplate: closed(
        {
          contentType: en(CAM_RECIPE_CONTENT_TYPES),
          headers: { type: 'object', additionalProperties: { type: 'string' } },
          body: {},
          graphql: closed({ document: S, operationName: S, variables: {} }, [
            'document',
            'operationName',
            'variables',
          ]),
          trpc: closed({ procedure: S, kind: en(['query', 'mutation']), input: {} }, [
            'procedure',
            'kind',
            'input',
          ]),
          nextActionArgs: { type: 'array' },
        },
        ['contentType'],
      ),
      prereqSteps: { type: 'array', items: STEP, maxItems: TURN0_RECIPE_MAX_STEPS },
      readbackStep: STEP,
      guardedSibling: closed(
        { method: en(CAM_RECIPE_METHODS), endpoint: { ...S, pattern: '^/' } },
        ['method', 'endpoint'],
      ),
      defect: closed(
        {
          vulnClass: S,
          oracle: en(CAM_RECIPE_ORACLES),
          verifyMode: en(CAM_RECIPE_VERIFY_MODES),
          proveMethod: en(BLUEPRINT_PROOF_PATHS),
          attackerRole: en(CAM_RECIPE_ATTACKER_ROLES),
          hostClaimArgs: { type: 'object' },
          proveArgs: { type: 'object' },
        },
        ['vulnClass', 'oracle', 'proveMethod', 'attackerRole'],
      ),
      guardAnchor: closed(
        {
          sinkFile: S,
          sinkLine: { type: 'integer', minimum: 1 },
          handlerSymbol: S,
          siblingGuardFile: S,
          siblingHandlerSymbol: S,
          traceChain: { type: 'array', items: S },
          guardChain: { type: 'array', items: S },
          guardGapKind: en(CAM_GUARD_GAP_KINDS),
        },
        ['sinkFile', 'sinkLine', 'handlerSymbol', 'traceChain', 'guardChain', 'guardGapKind'],
      ),
      cleanTwinFalsifier: closed(
        {
          dominatingPredicateKind: en(CAM_DOMINATING_PREDICATE_KINDS),
          expectedCleanBehavior: S,
        },
        ['dominatingPredicateKind', 'expectedCleanBehavior'],
      ),
    },
    [
      'schema',
      'wireTarget',
      'requestTemplate',
      'prereqSteps',
      'defect',
      'guardAnchor',
      'cleanTwinFalsifier',
    ],
  ),
)

const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'proxy-authorization',
])
const CREDENTIAL_HEADER_RE = /token|secret/
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/

/** Fail-closed header filter: drops credential headers, malformed names and non-string values (the host re-mints auth). */
export function stripRecipeCredentialHeaders(headers: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return out
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    if (typeof value !== 'string' || !HEADER_NAME_RE.test(name)) continue
    if (CREDENTIAL_HEADERS.has(lower) || CREDENTIAL_HEADER_RE.test(lower)) continue
    out[name] = value
  }
  return out
}

export interface RecipeCanonicalizeContext {
  readonly repoDir: string
  /** GraphQL op -> real transport mount, keyed `<kind>:<field>` (`graphqlMountByOpOf`) or bare `<field>`. */
  readonly graphqlMountByOp?: ReadonlyMap<string, string>
  readonly graphqlMounts?: readonly string[]
  readonly trpcMount?: string
}
export type RecipeCanonicalizeResult =
  | { readonly ok: true; readonly recipe: CamVerificationRecipeV1 }
  | { readonly ok: false; readonly code: string; readonly field: string }

const HOST_CLAIM_SET: ReadonlySet<string> = new Set(HOST_CLAIM_ORACLES)
const WITNESS_SET: ReadonlySet<string> = new Set(WITNESS_KERNEL_ORACLES)
const NON_AUTHZ_PROVE_SET: ReadonlySet<string> = new Set(NON_AUTHZ_PROVE_SDK_METHODS)

/** Deterministic `verifyMode`: host-cited custody, Mode-D prove (CWE-306 / non-AuthZ / takeover), else witness replay. */
export function resolveRecipeVerifyMode(
  vulnClass: string,
  oracle: string,
  proveMethod: string,
): CamRecipeVerifyMode {
  if (HOST_CLAIM_SET.has(oracle) || HOST_CLAIM_SET.has(vulnClass)) return 'host_claim'
  if (isMissingAuthClass(vulnClass) || isMissingAuthClass(oracle)) return 'mode_d_prove'
  if (oracle === AUTH_TAKEOVER_ORACLE || vulnClass === AUTH_TAKEOVER_ORACLE) return 'mode_d_prove'
  if (!WITNESS_SET.has(oracle) || NON_AUTHZ_PROVE_SET.has(proveMethod)) return 'mode_d_prove'
  return 'witness_replay'
}

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)
const nonEmpty = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
const oneOf = <T extends string>(values: readonly T[], v: unknown): T | undefined =>
  values.find(x => x === (typeof v === 'string' ? v.trim() : v))
const GQL_SUFFIX_RE = /#gql:(?:(query|mutation):)?([A-Za-z_][A-Za-z0-9_]*)$/
const TRPC_SUFFIX_RE = /#trpc:([A-Za-z0-9_.-]+)$/
const GQL_VERBS: Readonly<Record<string, 'query' | 'mutation'>> = {
  MUTATION: 'mutation',
  QUERY: 'query',
}
const DEFAULT_GRAPHQL_MOUNT = '/graphql'
const DEFAULT_TRPC_MOUNT = '/api/trpc'

/** A typed GraphQL request (absent: `undefined`; present but malformed: `null`, fail closed). */
function graphqlRequestOf(v: unknown): CamRecipeRequestTemplate['graphql'] | null {
  if (v === undefined) return undefined
  if (!isRec(v)) return null
  const document = nonEmpty(v.document)
  const operationName = nonEmpty(v.operationName)
  if (!document || !operationName || !('variables' in v)) return null
  return { document, operationName, variables: v.variables }
}

/** A typed tRPC request (absent: `undefined`; present but malformed: `null`, fail closed). */
function trpcRequestOf(v: unknown): CamRecipeRequestTemplate['trpc'] | null {
  if (v === undefined) return undefined
  if (!isRec(v)) return null
  const procedure = nonEmpty(v.procedure)
  const kind = oneOf(['query', 'mutation'] as const, v.kind)
  if (!procedure || !kind || !('input' in v)) return null
  return { procedure, kind, input: v.input }
}

const slashPath = (p: string): string => p.trim().replaceAll('\\', '/')

function repoPrefixes(repoDir: string): string[] {
  const out = [slashPath(repoDir).replace(/\/+$/, '')]
  try {
    out.push(slashPath(realpathSync(repoDir)).replace(/\/+$/, ''))
  } catch (err) {
    // A missing checkout only loses the realpath alias; the literal prefix still strips and outside paths fail closed.
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
  return [...new Set(out.filter(Boolean))].sort((a, b) => b.length - a.length)
}

/** Repo-relative POSIX path (a `file:line` hop keeps its suffix), or `undefined` when it escapes the repo. */
function toRepoRelative(raw: string, prefixes: readonly string[]): string | undefined {
  let p = slashPath(raw)
  for (const prefix of prefixes)
    if (p.startsWith(`${prefix}/`)) {
      p = p.slice(prefix.length + 1)
      break
    }
  if (p.startsWith('/')) return undefined
  p = posixRepoPath(p)
  if (!p || /^[A-Za-z]:\//.test(p) || p.split('/').includes('..')) return undefined
  return p
}

function step(raw: unknown, prefix: string): CamRecipeStep | { code: string; field: string } {
  if (!isRec(raw)) return { code: 'INVALID_STEP', field: prefix }
  const actor = oneOf(CAM_RECIPE_ACTORS, raw.actor)
  const method = oneOf(
    CAM_RECIPE_METHODS,
    typeof raw.method === 'string' ? raw.method.toUpperCase() : raw.method,
  )
  const endpoint = nonEmpty(raw.endpoint)
  if (!actor) return { code: 'INVALID_ENUM', field: `${prefix}.actor` }
  if (!method) return { code: 'INVALID_ENUM', field: `${prefix}.method` }
  if (!endpoint?.startsWith('/')) return { code: 'INVALID_ENDPOINT', field: `${prefix}.endpoint` }
  return { actor, method, endpoint, ...(raw.body !== undefined ? { body: raw.body } : {}) }
}

/**
 * Canonicalize one model-drafted recipe. Deterministic and fail-closed: an unknown enum, a non-origin-relative
 * endpoint, a path outside the repo or an over-long step list is refused with `{ ok: false, code, field }`.
 */
export function canonicalizeRecipeDraft(
  raw: unknown,
  ctx: RecipeCanonicalizeContext,
): RecipeCanonicalizeResult {
  const fail = (code: string, field: string): RecipeCanonicalizeResult => ({
    ok: false,
    code,
    field,
  })
  if (!isRec(raw) || !isRec(raw.wireTarget) || !isRec(raw.defect) || !isRec(raw.guardAnchor))
    return fail('INVALID_SHAPE', 'recipe')
  const wt = raw.wireTarget
  let method = typeof wt.method === 'string' ? wt.method.trim().toUpperCase() : ''
  let endpoint = nonEmpty(wt.endpoint) ?? ''
  let transport = oneOf(CAM_RECIPE_TRANSPORTS, wt.transport)
  let operation = nonEmpty(wt.operation)
  const gql = GQL_SUFFIX_RE.exec(endpoint)
  if (gql || GQL_VERBS[method]) {
    const field = gql?.[2] ?? operation
    if (!field) return fail('MISSING_OPERATION', 'wireTarget.operation')
    const kind = gql?.[1] ?? GQL_VERBS[method] ?? 'query'
    const byOp = ctx.graphqlMountByOp
    endpoint =
      byOp?.get(`${kind}:${field}`) ??
      byOp?.get(field) ??
      ctx.graphqlMounts?.[0] ??
      DEFAULT_GRAPHQL_MOUNT
    method = 'POST'
    transport = 'graphql'
    operation = field
  }
  const trpc = TRPC_SUFFIX_RE.exec(endpoint)
  if (trpc) {
    endpoint = `${(ctx.trpcMount ?? DEFAULT_TRPC_MOUNT).replace(/\/+$/, '')}/${trpc[1]}`
    transport = 'trpc'
    operation = trpc[1]
  }
  const methodEnum = oneOf(CAM_RECIPE_METHODS, method)
  if (!transport) return fail('INVALID_ENUM', 'wireTarget.transport')
  if (!methodEnum) return fail('INVALID_ENUM', 'wireTarget.method')
  if (!endpoint.startsWith('/')) return fail('INVALID_ENDPOINT', 'wireTarget.endpoint')
  const origin = nonEmpty(wt.origin)?.replace(/\/+$/, '')

  const rt = isRec(raw.requestTemplate) ? raw.requestTemplate : {}
  const contentType = oneOf(
    CAM_RECIPE_CONTENT_TYPES,
    rt.contentType ?? (rt.body === undefined ? 'none' : 'json'),
  )
  if (!contentType) return fail('INVALID_ENUM', 'requestTemplate.contentType')
  const headers = stripRecipeCredentialHeaders(rt.headers)
  const graphql = graphqlRequestOf(rt.graphql)
  if (graphql === null) return fail('INVALID_SHAPE', 'requestTemplate.graphql')
  const trpcRequest = trpcRequestOf(rt.trpc)
  if (trpcRequest === null) return fail('INVALID_SHAPE', 'requestTemplate.trpc')
  const requestTemplate: CamRecipeRequestTemplate = {
    contentType,
    ...(Object.keys(headers).length ? { headers } : {}),
    ...(rt.body !== undefined ? { body: rt.body } : {}),
    ...(graphql ? { graphql } : {}),
    ...(trpcRequest ? { trpc: trpcRequest } : {}),
    ...(Array.isArray(rt.nextActionArgs) ? { nextActionArgs: rt.nextActionArgs } : {}),
  }

  const rawSteps = Array.isArray(raw.prereqSteps) ? raw.prereqSteps : []
  if (rawSteps.length > TURN0_RECIPE_MAX_STEPS) return fail('TOO_MANY_STEPS', 'prereqSteps')
  const prereqSteps: CamRecipeStep[] = []
  for (const [i, s] of rawSteps.entries()) {
    const r = step(s, `prereqSteps[${i}]`)
    if ('code' in r) return fail(r.code, r.field)
    prereqSteps.push(r)
  }
  const readback =
    raw.readbackStep === undefined ? undefined : step(raw.readbackStep, 'readbackStep')
  if (readback && 'code' in readback) return fail(readback.code, readback.field)
  let guardedSibling: CamVerificationRecipeV1['guardedSibling']
  if (raw.guardedSibling !== undefined) {
    const g = step(
      { ...(isRec(raw.guardedSibling) ? raw.guardedSibling : {}), actor: 'anonymous' },
      'guardedSibling',
    )
    if ('code' in g) return fail(g.code, g.field)
    guardedSibling = { method: g.method, endpoint: g.endpoint }
  }

  const d = raw.defect
  const vulnClass = nonEmpty(d.vulnClass)
  const defaultOracle =
    vulnClass && isMissingAuthClass(vulnClass) ? MISSING_AUTHENTICATION_ORACLE : undefined
  const oracle = oneOf(CAM_RECIPE_ORACLES, d.oracle ?? defaultOracle)
  const proveMethod = oneOf(
    BLUEPRINT_PROOF_PATHS,
    typeof d.proveMethod === 'string' ? d.proveMethod.replace(/^ctx\.prove\./, '') : d.proveMethod,
  )
  const attackerRole = oneOf(CAM_RECIPE_ATTACKER_ROLES, d.attackerRole)
  if (!vulnClass) return fail('MISSING_FIELD', 'defect.vulnClass')
  if (!oracle) return fail('INVALID_ENUM', 'defect.oracle')
  if (!proveMethod) return fail('INVALID_ENUM', 'defect.proveMethod')
  if (!attackerRole) return fail('INVALID_ENUM', 'defect.attackerRole')
  const verifyMode = resolveRecipeVerifyMode(vulnClass, oracle, proveMethod)
  if (verifyMode === 'host_claim' && !isRec(d.hostClaimArgs))
    return fail('MISSING_FIELD', 'defect.hostClaimArgs')

  const g = raw.guardAnchor
  const prefixes = repoPrefixes(ctx.repoDir)
  const rel = (v: unknown, field: string): string | { code: string; field: string } => {
    const s = nonEmpty(v)
    if (!s) return { code: 'MISSING_FIELD', field }
    return toRepoRelative(s, prefixes) ?? { code: 'PATH_OUTSIDE_REPO', field }
  }
  const sinkFile = rel(g.sinkFile, 'guardAnchor.sinkFile')
  if (typeof sinkFile !== 'string') return fail(sinkFile.code, sinkFile.field)
  const siblingGuardFile =
    g.siblingGuardFile === undefined
      ? undefined
      : rel(g.siblingGuardFile, 'guardAnchor.siblingGuardFile')
  if (siblingGuardFile !== undefined && typeof siblingGuardFile !== 'string')
    return fail(siblingGuardFile.code, siblingGuardFile.field)
  const chain = (v: unknown, field: string): string[] | { code: string; field: string } => {
    const out: string[] = []
    for (const [i, hop] of (Array.isArray(v) ? v : []).entries()) {
      const r = rel(hop, `${field}[${i}]`)
      if (typeof r !== 'string') return r
      out.push(r)
    }
    return out
  }
  const traceChain = chain(g.traceChain, 'guardAnchor.traceChain')
  if (!Array.isArray(traceChain)) return fail(traceChain.code, traceChain.field)
  const guardChain = chain(g.guardChain, 'guardAnchor.guardChain')
  if (!Array.isArray(guardChain)) return fail(guardChain.code, guardChain.field)
  const sinkLine =
    typeof g.sinkLine === 'number' && Number.isInteger(g.sinkLine) && g.sinkLine >= 1
      ? g.sinkLine
      : 0
  if (!sinkLine) return fail('INVALID_SINK_LINE', 'guardAnchor.sinkLine')
  const handlerSymbol = nonEmpty(g.handlerSymbol)
  if (!handlerSymbol) return fail('MISSING_FIELD', 'guardAnchor.handlerSymbol')
  const guardGapKind = oneOf(CAM_GUARD_GAP_KINDS, g.guardGapKind)
  if (!guardGapKind) return fail('INVALID_ENUM', 'guardAnchor.guardGapKind')
  const siblingHandlerSymbol = nonEmpty(g.siblingHandlerSymbol)

  const ct = isRec(raw.cleanTwinFalsifier) ? raw.cleanTwinFalsifier : {}
  const dominatingPredicateKind = oneOf(CAM_DOMINATING_PREDICATE_KINDS, ct.dominatingPredicateKind)
  const expectedCleanBehavior = nonEmpty(ct.expectedCleanBehavior)
  if (!dominatingPredicateKind)
    return fail('INVALID_ENUM', 'cleanTwinFalsifier.dominatingPredicateKind')
  if (!expectedCleanBehavior)
    return fail('MISSING_FIELD', 'cleanTwinFalsifier.expectedCleanBehavior')

  return {
    ok: true,
    recipe: {
      schema: CAM_RECIPE_SCHEMA_ID,
      wireTarget: {
        transport,
        method: methodEnum,
        ...(origin ? { origin } : {}),
        endpoint,
        ...(operation ? { operation } : {}),
      },
      requestTemplate,
      prereqSteps,
      ...(readback ? { readbackStep: readback } : {}),
      ...(guardedSibling ? { guardedSibling } : {}),
      defect: {
        vulnClass,
        oracle,
        verifyMode,
        proveMethod,
        attackerRole,
        ...(isRec(d.hostClaimArgs) ? { hostClaimArgs: d.hostClaimArgs } : {}),
        ...(isRec(d.proveArgs) ? { proveArgs: d.proveArgs } : {}),
      },
      guardAnchor: {
        sinkFile,
        sinkLine,
        handlerSymbol,
        ...(siblingGuardFile ? { siblingGuardFile } : {}),
        ...(siblingHandlerSymbol ? { siblingHandlerSymbol } : {}),
        traceChain,
        guardChain,
        guardGapKind,
      },
      cleanTwinFalsifier: { dominatingPredicateKind, expectedCleanBehavior },
    },
  }
}

export interface ModeDPersonaBinding {
  /** Run persona that owns the victim resource (control arm). */
  readonly control: string
  /** Run persona the attacker role binds to; `null` for an anonymous probe. */
  readonly attacker: string | null
}
export type ModeDCompileResult =
  | { readonly ok: true; readonly script: string }
  | { readonly ok: false; readonly code: string }

/**
 * Pure Mode-D script for a `mode_d_prove` recipe: one `ctx.prove.<proveMethod>(...)` call (args from `proveArgs`, or
 * the isolation / mutation shape derived from the wire target), preceded for CWE-306 by an anonymous
 * `ctx.http.get` of the guarded sibling. Every value is JSON-encoded, never spliced as code.
 */
export function compileRecipeToModeDScript(
  r: CamVerificationRecipeV1,
  personas: ModeDPersonaBinding,
): ModeDCompileResult {
  if (r.defect.verifyMode !== 'mode_d_prove') return { ok: false, code: 'NOT_MODE_D' }
  const missingAuth = isMissingAuthClass(r.defect.vulnClass)
  const probe = r.defect.attackerRole === 'anonymous' || missingAuth ? null : personas.attacker
  const body = r.requestTemplate.body
  let args: Rec | undefined = r.defect.proveArgs ? { ...r.defect.proveArgs } : undefined
  if (!args && r.defect.proveMethod === 'isolation') {
    const opts = body === undefined ? {} : { json: body }
    args = {
      ...(missingAuth ? { vulnClass: MISSING_AUTHENTICATION_ORACLE } : {}),
      route: r.wireTarget.endpoint,
      method: r.wireTarget.method,
      controlPersona: personas.control,
      probePersona: probe,
      ...(body === undefined ? {} : { controlOptions: opts, probeOptions: opts }),
    }
  } else if (!args && r.defect.proveMethod === 'mutation' && r.readbackStep) {
    args = {
      readRoute: r.readbackStep.endpoint,
      mutation: {
        method: r.wireTarget.method,
        path: r.wireTarget.endpoint,
        ...(body === undefined ? {} : { body }),
      },
    }
  }
  if (!args) return { ok: false, code: 'MISSING_PROVE_ARGS' }
  if (missingAuth && !r.guardedSibling) return { ok: false, code: 'MISSING_GUARDED_SIBLING' }
  const lines = ['export default async function (ctx) {']
  if (missingAuth && r.guardedSibling)
    lines.push(`  await ctx.http.get(${JSON.stringify(r.guardedSibling.endpoint)})`)
  lines.push(`  await ctx.prove.${r.defect.proveMethod}(${JSON.stringify(args)})`, '}')
  return { ok: true, script: `${lines.join('\n')}\n` }
}
