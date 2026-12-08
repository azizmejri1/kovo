/**
 * C34 W1-C: `$0`-LLM deterministic Turn-0 `BlueprintRecipeExecutor`.
 *
 * A `bp/*` unit carrying a typed CAM recipe (`kovo.cam.recipe/v1`) is executed by the host BEFORE any hunter turn:
 *   1. materialize the recipe into wire requests: REST (JSON / form / multipart / none), GraphQL (the canonicalized
 *      mount), tRPC (SuperJSON or plain envelope, query GET / mutation POST) and Next.js Server Actions; path / value
 *      slots bind ONLY from the owning persona's `PersonaObjectLedger` slice (zero cross-persona bleed);
 *   2. dispatch it through the injected `verifyFinding` port (`executeVerifyFinding` -> the untouched confirmation
 *      kernel) tagged `source: 'blueprint_turn0'`: `witness_replay` as Mode C reproducer steps, `mode_d_prove` as the
 *      compiled Mode D script, `host_claim` as the recipe's host-claim args;
 *   3. classify strictly:
 *      - `confirmed`       the kernel confirmed (zero LLM turns);
 *      - `refuted_clean`   direct target denial per `turn0RefutationEvidence` (HTTP 401 / 403, GraphQL FORBIDDEN), never
 *                          on GraphQL UNAUTHENTICATED / UNAUTHORIZED alone, 400 / 404 / 422 / ceremony / `preflight_*`;
 *      - `repair_fallback` everything else (incl. timeout / transport error), carrying a structured
 *                          `Turn0RecipeDiagnostic` (stage, code, status, missing setup, bounded reason excerpt) that
 *                          leads the Turn-1 repair hunter's kickoff.
 * Bounded: at most `TURN0_RECIPE_CONCURRENCY` recipes in flight, each aborted after `TURN0_RECIPE_TIMEOUT_MS`. The only
 * top-level value import is the budget leaf (Mode D compiler loads lazily): `swarm-unit-planning.ts` imports it cycle-free.
 */
import {
  TURN0_RECIPE_CONCURRENCY,
  TURN0_RECIPE_TIMEOUT_MS,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../verify/leads/refuted-reject-codes.ts'
import type { ReproducerStep } from './captured-fork-source.ts'
import type {
  CamRecipeActor,
  CamRecipeStep,
  CamRecipeVerifyMode,
  CamVerificationRecipeV1,
} from './code-auditor-recipe.ts'
import type { PersonaObjectEntry, PersonaObjectQuery } from './persona-object-ledger.ts'
import type { SwarmWorkUnit } from './swarm-blackboard.ts'
import type {
  BlueprintRefutationEvidence,
  BlueprintTurn0Diagnostic,
} from './swarm-blueprint-settlement.ts'
import type { VerifyFindingArgs, VerifyFindingOutcome } from './tools/verify-finding.ts'

/** Structured Turn-0 receipt: the settlement receipt + repair facts (secret-free; never raw bodies or probe strings). */
export interface Turn0RecipeDiagnostic extends BlueprintTurn0Diagnostic {
  /** Kernel / replay rejection detail, clipped to `TURN0_REASON_EXCERPT_CHARS`. */
  readonly rejectReason?: string
  /** Missing prerequisite (unbound slot, unresolved persona, absent victim setup). */
  readonly missingSetup?: string
  /** HTTP status of a failing prerequisite / setup step (never the attacker probe: no refutation evidence). */
  readonly setupStatus?: number
  /** Error message strings of the probe response (`error` / `message` / `errors[].message`), clipped. */
  readonly bodyExcerpt?: string
}

/** Typed recipe fields a `bp/*` work unit (and its source blueprint) carries on the blackboard. */
export interface BlueprintRecipeCarrier {
  /** The canonical CAM verification recipe the Code Auditor emitted (forwarded verbatim; never re-parsed prose). */
  readonly recipe?: CamVerificationRecipeV1
  /** Turn-0 failure receipt: launches a repair hunter (`swarm-blueprint-settlement.ts`). */
  readonly turn0Diagnostic?: Turn0RecipeDiagnostic
}

export type Turn0Outcome = 'confirmed' | 'refuted_clean' | 'repair_fallback'
export const BLUEPRINT_TURN0_SOURCE = 'blueprint_turn0' as const
export const BLUEPRINT_TURN0_EXECUTED_EVENT = 'swarm.blueprint.turn0_executed'
export const KERNEL_EVALUATIONS_EVENT = 'swarm.verify_finding.kernel_evaluations'
// kovo-cap: render:turn0-reason-excerpt (repair-hunter kickoff fact, never a raw body)
export const TURN0_REASON_EXCERPT_CHARS = 160

// ---- Shared classifier: the ONE genuine-denial rule (executor `refuted_clean`, Pass-2 retry in
// `swarm-unit-planning.ts`, Turn-0 lane + hunter settlement in `swarm-blueprint-settlement.ts`, which re-exports it).

type Turn0Facts = Pick<BlueprintTurn0Diagnostic, 'probeStatus' | 'graphqlErrorCode' | 'reasonCode'>

/** Probe statuses that are a malformed request, never refutation (repairable shape / route errors). */
const CEREMONY_STATUSES: ReadonlySet<number> = new Set([400, 404, 422])
/** Ceremony / setup / shape failure codes a repair hunter can fix (plus every `preflight_*` code). */
const CEREMONY_CODES: ReadonlySet<string> = new Set([
  'no_victim_setup',
  'victim_setup_failed',
  'victim_seed_slot_missing',
  'claims_missing',
  'frame_compile_failed',
  'reproducer_step_ref_unresolved',
  'missing_slot',
  'persona_unbound',
  'compile_failed',
])
const isCeremonyCode = (code: string): boolean =>
  code.startsWith('preflight_') || CEREMONY_CODES.has(code)

/** Probe statuses that are the target's own authorization denial (a 400 / 404 / 5xx is no refutation). */
const DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403])
const GRAPHQL_FORBIDDEN = 'FORBIDDEN'

/** Exact membership in the kernel's refuted-class reject codes (an unclassified code is NOT refutation here). */
export const isRefutedKernelCode = (code: unknown): code is string =>
  typeof code === 'string' &&
  Object.prototype.hasOwnProperty.call(REFUTED_KERNEL_REJECT_CODES, code.trim().toLowerCase())

/**
 * Pure: the genuine denial a Turn-0 receipt recorded, `null` for a ceremony / schema / transport failure. Accepts ONLY
 * HTTP 401 / 403, GraphQL `FORBIDDEN`, or a refuted-class kernel code on an exercised (non-ceremony) probe: GraphQL
 * `UNAUTHENTICATED` / `UNAUTHORIZED` alone on an authenticated principal probe is a credential / setup failure, never
 * authorization denial.
 */
export function turn0RefutationEvidence(
  diag: Partial<Turn0Facts> | undefined,
): BlueprintRefutationEvidence | null {
  if (!diag) return null
  if (typeof diag.probeStatus === 'number' && DENIAL_STATUSES.has(diag.probeStatus))
    return { source: 'turn0', kind: 'http_denial', code: `http_${diag.probeStatus}` }
  if (diag.graphqlErrorCode?.trim().toUpperCase() === GRAPHQL_FORBIDDEN)
    return { source: 'turn0', kind: 'graphql_forbidden', code: GRAPHQL_FORBIDDEN }
  // A malformed / unrouted probe (400 / 404 / 422) or a ceremony reject never exercised the guard: no evidence of safety.
  const ceremony =
    (typeof diag.probeStatus === 'number' && CEREMONY_STATUSES.has(diag.probeStatus)) ||
    isCeremonyCode(diag.reasonCode?.trim().toLowerCase() ?? '')
  if (!ceremony && isRefutedKernelCode(diag.reasonCode))
    return { source: 'turn0', kind: 'kernel_refuted', code: diag.reasonCode.trim().toLowerCase() }
  return null
}

/** Pass-2 retry eligibility of a `bp/*` unit: its Turn-0 receipt failed ONLY on a recoverable ceremony error. */
export const isRecoverableTurn0Failure = (d: Turn0Facts | undefined): boolean =>
  !!d &&
  turn0RefutationEvidence(d) === null &&
  (isCeremonyCode(d.reasonCode) ||
    (d.probeStatus !== undefined && CEREMONY_STATUSES.has(d.probeStatus)))

const clip = (v: string, n = TURN0_REASON_EXCERPT_CHARS): string =>
  v.length > n ? `${v.slice(0, n)}…` : v

/** Structured hunter brief of a recipe-carrying `bp/*` unit: typed `kovo.cam.recipe/v1` fields only (no prose). */
export function recipeUnitBrief(origin: string, r: CamVerificationRecipeV1): string {
  const { wireTarget: w, defect: d, guardAnchor: g, cleanTwinFalsifier: t } = r
  const op = w.operation ? ` op ${w.operation}` : ''
  return [
    `Exploit Blueprint recipe (${r.schema}, ${d.vulnClass}): ${w.transport} ${w.method} ${w.endpoint}${op} on ` +
      `${w.origin ?? origin}; sink ${g.sinkFile}:${g.sinkLine} (${g.handlerSymbol}).`,
    `Defect: ${g.guardGapKind} as ${d.attackerRole}; oracle ${d.oracle} via ${d.verifyMode} ` +
      `(prove.${d.proveMethod}); ${r.prereqSteps.length} prereq step(s)${r.readbackStep ? ' + readback' : ''}.`,
    `Clean twin: ${t.dominatingPredicateKind} -> ${clip(t.expectedCleanBehavior, 240)}`,
    'The host executes this recipe at Turn 0: repair only the failing stage, then re-submit verify_finding. ' +
      'complete() only after a verify_finding verdict.',
  ].join('\n')
}

// ---- Ports.

/** Host persona binding of a recipe's actors (resolved from the run vault; `null` = no persona fits the role). */
export interface Turn0PersonaBinding {
  /** Owns the victim resource (control arm, `victim` steps). */
  readonly victim: string
  /** The attacker role's persona; `null` for an anonymous attacker. */
  readonly attacker: string | null
  /** The run's anonymous principal id. */
  readonly anonymous: string
}

/** Structured facts about the Turn-0 attacker probe (sourced from the host fact log; never raw bodies). */
export interface Turn0ProbeReceipt {
  readonly status?: number
  readonly graphqlErrorCode?: string
  /** Response JSON / text the executor mines for error MESSAGES only (bounded, never forwarded verbatim). */
  readonly responseText?: string
}
export interface Turn0VerifyResult {
  readonly outcome: VerifyFindingOutcome
  readonly probe?: Turn0ProbeReceipt
}
export interface Turn0VerifyContext {
  readonly source: typeof BLUEPRINT_TURN0_SOURCE
  readonly module: string
  readonly signal: AbortSignal
}

export interface BlueprintRecipeExecutorDeps {
  /** `executeVerifyFinding` bound to the run (the untouched R3-05 confirmation kernel decides every verdict). */
  readonly verifyFinding: (
    args: VerifyFindingArgs,
    ctx: Turn0VerifyContext,
  ) => Promise<Turn0VerifyResult>
  readonly resolvePersonas: (
    recipe: CamVerificationRecipeV1,
    unit: SwarmWorkUnit,
  ) => Turn0PersonaBinding | null
  /** Run persona-object ledger (slot binding source). */
  readonly objectLedger?: { query(filter: PersonaObjectQuery): readonly PersonaObjectEntry[] }
  /** Host-known tRPC transformer of an origin (default `plain`). */
  readonly trpcTransformer?: (origin: string) => 'superjson' | 'plain'
  readonly emit?: (kind: string, detail: Readonly<Record<string, unknown>>) => void
  /** Test seams only (defaults: the registered `run-safety-budgets-swarm.ts` caps; values above them are clamped). */
  readonly concurrency?: number
  readonly timeoutMs?: number
  readonly now?: () => number
}

export interface BlueprintTurn0Result {
  readonly module: string
  readonly claimKey: string
  readonly outcome: Turn0Outcome
  readonly verifyMode: CamRecipeVerifyMode
  readonly durationMs: number
  /** `repair_fallback` / `refuted_clean` receipt (`confirmed` carries none). */
  readonly diagnostic?: Turn0RecipeDiagnostic
  /** The kernel verdict, when the kernel was reached. */
  readonly verdict?: VerifyFindingOutcome
}

// ---- Materialization.

class Turn0Failure extends Error {
  readonly failedStage: string
  readonly reasonCode: string
  readonly missingSetup: string | undefined
  constructor(failedStage: string, reasonCode: string, missingSetup?: string) {
    super(reasonCode)
    this.failedStage = failedStage
    this.reasonCode = reasonCode
    this.missingSetup = missingSetup
  }
}

const SLOT_RE =
  /\{([A-Za-z_][A-Za-z0-9_]*)\}|:([A-Za-z_][A-Za-z0-9_]*)|\[([A-Za-z_][A-Za-z0-9_]*)\]/g
const WHOLE_SLOT_RE = /^\{([A-Za-z_][A-Za-z0-9_]*)\}$/
const MULTIPART_BOUNDARY = '----kovoTurn0Boundary'

/** `projectId` / `project_id` -> `project`; a bare `id` slot takes the preceding static path segment (singularized). */
function slotEntityKind(slot: string, prevSegment: string | undefined): string | undefined {
  const stem = slot.replace(/_?id$/i, '').toLowerCase()
  if (stem) return stem
  const seg = prevSegment?.toLowerCase().replace(/[^a-z0-9_-]/g, '')
  if (!seg) return undefined
  return seg.endsWith('ies') ? `${seg.slice(0, -3)}y` : seg.replace(/s$/, '')
}

/** Binds slots of ONE request from ONE owner persona's ledger slice (an entry of another persona is never used). */
class SlotBinder {
  private readonly cache = new Map<string, string>()
  private readonly ledger: BlueprintRecipeExecutorDeps['objectLedger']
  private readonly origin: string
  constructor(ledger: BlueprintRecipeExecutorDeps['objectLedger'], origin: string) {
    this.ledger = ledger
    this.origin = origin
  }

  bind(owner: string, slot: string, prevSegment?: string): string {
    const key = `${owner}|${slot}|${prevSegment ?? ''}`
    const hit = this.cache.get(key)
    if (hit !== undefined) return hit
    const kind = slotEntityKind(slot, prevSegment)
    const queries: PersonaObjectQuery[] = [
      ...(kind ? [{ ownerPersona: owner, entityKind: kind, limit: 8 }] : []),
      { ownerPersona: owner, fieldName: slot, limit: 8 },
    ]
    for (const q of queries) {
      const entry = (this.ledger?.query(q) ?? []).find(
        e => e.ownerPersona === owner && (!e.origin || e.origin === this.origin),
      )
      if (entry) {
        this.cache.set(key, entry.resourceId)
        return entry.resourceId
      }
    }
    throw new Turn0Failure('materialize', 'missing_slot', `${slot}@${owner}`)
  }

  path(owner: string, endpoint: string): string {
    if (endpoint.includes('{{')) return endpoint // Mode C `{{stepN.*}}` refs resolve in the reproducer executor
    const [pathname = '', query] = endpoint.split('?', 2)
    const segs = pathname.split('/')
    const bound = segs.map((seg, i) =>
      seg.replace(SLOT_RE, (_m, a?: string, b?: string, c?: string) =>
        encodeURIComponent(this.bind(owner, (a ?? b ?? c)!, segs[i - 1])),
      ),
    )
    return query === undefined ? bound.join('/') : `${bound.join('/')}?${query}`
  }

  /** Deep-binds string values that are exactly one `{slot}` placeholder (GraphQL variables, tRPC input, bodies). */
  value(owner: string, v: unknown, depth = 0): unknown {
    if (depth > 8) return v
    if (typeof v === 'string') {
      const m = WHOLE_SLOT_RE.exec(v)
      return m ? this.bind(owner, m[1]!) : v
    }
    if (Array.isArray(v)) return v.map(x => this.value(owner, x, depth + 1))
    if (v && typeof v === 'object')
      return Object.fromEntries(
        Object.entries(v).map(([k, x]) => [k, this.value(owner, x, depth + 1)]),
      )
    return v
  }
}

interface WireRequest {
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body?: string
}

const PROOF_HANDLES: ReadonlySet<string> = new Set([
  'script',
  'scriptRunId',
  'exchangeIds',
  'reproducer',
])
const json = (v: unknown): string => JSON.stringify(v ?? null)

function multipartBody(v: unknown): string {
  const fields = v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v) : []
  const parts = fields.map(
    ([name, x]) =>
      `--${MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name="${name.replace(/["\r\n]/g, '')}"\r\n\r\n` +
      `${typeof x === 'string' ? x : json(x)}\r\n`,
  )
  return `${parts.join('')}--${MULTIPART_BOUNDARY}--\r\n`
}

function formBody(v: unknown): string {
  const fields = v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v) : []
  return new URLSearchParams(
    fields.map(([k, x]) => [k, typeof x === 'string' ? x : json(x)]),
  ).toString()
}

/** The recipe's target (attacker) request in its transport's wire envelope. */
function targetRequest(
  r: CamVerificationRecipeV1,
  path: string,
  bind: (v: unknown) => unknown,
  trpc: 'superjson' | 'plain',
): WireRequest {
  const { wireTarget: w, requestTemplate: t } = r
  const headers: Record<string, string> = { ...(t.headers ?? {}) }
  switch (w.transport) {
    case 'graphql': {
      if (!t.graphql) throw new Turn0Failure('materialize', 'compile_failed', 'graphql_template')
      headers['content-type'] = 'application/json'
      const { document, operationName, variables } = t.graphql
      return {
        method: 'POST',
        path,
        headers,
        body: json({ query: document, operationName, variables: bind(variables) }),
      }
    }
    case 'trpc': {
      if (!t.trpc) throw new Turn0Failure('materialize', 'compile_failed', 'trpc_template')
      const input = bind(t.trpc.input)
      const envelope = trpc === 'superjson' ? { json: input } : input
      if (t.trpc.kind === 'query')
        return {
          method: 'GET',
          path: `${path}${path.includes('?') ? '&' : '?'}input=${encodeURIComponent(json(envelope))}`,
          headers,
        }
      headers['content-type'] = 'application/json'
      return { method: 'POST', path, headers, body: json(envelope) }
    }
    case 'next_action': {
      if (!w.operation) throw new Turn0Failure('materialize', 'missing_slot', 'next_action_id')
      headers['next-action'] = w.operation
      headers['content-type'] = 'text/plain;charset=UTF-8'
      headers.accept = 'text/x-component'
      return { method: 'POST', path, headers, body: json(bind(t.nextActionArgs ?? [])) }
    }
    case 'rest': {
      const body = t.body === undefined ? undefined : bind(t.body)
      if (t.contentType === 'none' || body === undefined) return { method: w.method, path, headers }
      if (t.contentType === 'form') {
        headers['content-type'] = 'application/x-www-form-urlencoded'
        return { method: w.method, path, headers, body: formBody(body) }
      }
      if (t.contentType === 'multipart') {
        headers['content-type'] = `multipart/form-data; boundary=${MULTIPART_BOUNDARY}`
        return { method: w.method, path, headers, body: multipartBody(body) }
      }
      headers['content-type'] = 'application/json'
      return { method: w.method, path, headers, body: json(body) }
    }
  }
}

const principalOf = (actor: CamRecipeActor, p: Turn0PersonaBinding): string =>
  actor === 'victim' ? p.victim : actor === 'attacker' ? (p.attacker ?? p.anonymous) : p.anonymous

/** Mode C reproducer of a `witness_replay` recipe: prereq steps, the attacker target request, the readback. */
export function materializeRecipeSteps(
  r: CamVerificationRecipeV1,
  personas: Turn0PersonaBinding,
  origin: string,
  deps: Pick<BlueprintRecipeExecutorDeps, 'objectLedger' | 'trpcTransformer'>,
): ReproducerStep[] {
  const binder = new SlotBinder(deps.objectLedger, origin)
  const step = (s: CamRecipeStep): ReproducerStep => {
    const owner = principalOf(s.actor, personas)
    const body = s.body === undefined ? undefined : binder.value(owner, s.body)
    return {
      principalId: owner,
      origin,
      method: s.method,
      path: binder.path(owner, s.endpoint),
      ...(body === undefined
        ? {}
        : typeof body === 'string'
          ? { body }
          : { body: json(body), headers: { 'content-type': 'application/json' } }),
    }
  }
  // The object under test belongs to the victim (or to the attacker itself for a `self` defect).
  const attacker = principalOf('attacker', personas)
  const owner = r.defect.attackerRole === 'self' ? attacker : personas.victim
  const target = targetRequest(
    r,
    binder.path(owner, r.wireTarget.endpoint),
    v => binder.value(owner, v),
    deps.trpcTransformer?.(origin) ?? 'plain',
  )
  return [
    ...r.prereqSteps.map(step),
    {
      principalId: attacker,
      origin,
      method: target.method,
      path: target.path,
      ...(Object.keys(target.headers).length ? { headers: target.headers } : {}),
      ...(target.body === undefined ? {} : { body: target.body }),
    },
    ...(r.readbackStep ? [step(r.readbackStep)] : []),
  ]
}

/** The `verify_finding` args of one recipe (Mode C reproducer, Mode D script, or host claim). */
async function verifyArgsOf(
  r: CamVerificationRecipeV1,
  mode: CamRecipeVerifyMode,
  personas: Turn0PersonaBinding,
  origin: string,
  deps: BlueprintRecipeExecutorDeps,
): Promise<VerifyFindingArgs> {
  const title = `${r.defect.vulnClass} ${r.wireTarget.method} ${r.wireTarget.endpoint}`
  if (mode === 'mode_d_prove') {
    const { compileRecipeToModeDScript } = await import('./code-auditor-recipe.ts')
    const compiled = compileRecipeToModeDScript(r, {
      control: personas.victim,
      attacker: personas.attacker,
    })
    if (!compiled.ok) throw new Turn0Failure('compile', 'compile_failed', compiled.code)
    return { script: compiled.script, oracle: r.defect.oracle, title }
  }
  if (mode === 'host_claim') {
    // Host-claim args are a typed claim, never a handle: proof handles cannot ride in through the recipe.
    const claim = Object.entries(r.defect.hostClaimArgs ?? {}).filter(
      ([k]) => !PROOF_HANDLES.has(k),
    )
    return { ...Object.fromEntries(claim), oracle: r.defect.oracle, title } as VerifyFindingArgs
  }
  return {
    reproducer: materializeRecipeSteps(r, personas, origin, deps),
    oracle: r.defect.oracle,
    title,
  }
}

// ---- Classification.

const STATUS_CODE_RE = /^(?:http|status)_(\d{3})$/

/** GraphQL `errors[].extensions.code` + error MESSAGE strings of a response (never other body content). */
function responseFacts(text: string | undefined): { gqlCode?: string; messages: string[] } {
  let v: Record<string, unknown> | undefined
  try {
    v = text?.trim() ? (JSON.parse(text) as Record<string, unknown>) : undefined
  } catch {
    v = undefined // non-JSON probe response: no GraphQL code / messages to mine (status still classifies)
  }
  if (!v || typeof v !== 'object') return { messages: [] }
  const messages: string[] = []
  let gqlCode: string | undefined
  if (Array.isArray(v.errors))
    for (const e of v.errors as Record<string, unknown>[]) {
      if (typeof e?.message === 'string') messages.push(e.message)
      const code = (e?.extensions as Record<string, unknown> | undefined)?.code
      if (typeof code === 'string' && !gqlCode) gqlCode = code
    }
  for (const k of ['error', 'message'] as const) if (typeof v[k] === 'string') messages.push(v[k])
  return { ...(gqlCode ? { gqlCode } : {}), messages }
}

/** Pure: the Turn-0 outcome + receipt of one kernel verdict. */
export function classifyTurn0Verdict(
  r: CamVerificationRecipeV1,
  res: Turn0VerifyResult,
): { readonly outcome: Turn0Outcome; readonly diagnostic?: Turn0RecipeDiagnostic } {
  const out = res.outcome
  if (out.verified) return { outcome: 'confirmed' }
  const reasonCode = out.failureCode.trim().toLowerCase() || 'kernel_rejected'
  const facts = responseFacts(res.probe?.responseText ?? out.responsePreview)
  const codeStatus = STATUS_CODE_RE.exec(reasonCode)?.[1]
  const status = res.probe?.status ?? (codeStatus ? Number(codeStatus) : undefined)
  const gqlCode = (res.probe?.graphqlErrorCode ?? facts.gqlCode)?.trim().toUpperCase()
  // A ceremony / preflight reject never reached the attacker probe: its status is setup evidence, not denial.
  const ceremony = isCeremonyCode(reasonCode)
  const base = {
    failedStage: ceremony ? 'prereq' : 'verify',
    reasonCode,
    method: r.wireTarget.method,
    pathTemplate: r.wireTarget.endpoint,
    oracle: r.defect.oracle,
    ...(out.reason ? { rejectReason: clip(out.reason) } : {}),
    ...(facts.messages.length ? { bodyExcerpt: clip(facts.messages.join(' | ')) } : {}),
    ...(reasonCode === 'no_victim_setup' || reasonCode.endsWith('_no_victim_setup')
      ? { missingSetup: 'victim_setup' }
      : {}),
  }
  const diagnostic: Turn0RecipeDiagnostic = ceremony
    ? { ...base, ...(status !== undefined ? { setupStatus: status } : {}) }
    : {
        ...base,
        ...(status !== undefined ? { probeStatus: status } : {}),
        ...(gqlCode ? { graphqlErrorCode: gqlCode } : {}),
      }
  // Fail closed: `refuted_clean` ONLY on the authoritative evidence of a direct target denial (a GraphQL
  // UNAUTHENTICATED / UNAUTHORIZED on an authenticated probe is a credential / setup failure: it stays repairable). A
  // `kernel_refuted` receipt gets one bounded repair hunter, seeded with that same evidence by the settlement.
  const evidence = turn0RefutationEvidence(diagnostic)
  const refuted = evidence !== null && evidence.kind !== 'kernel_refuted'
  return { outcome: refuted ? 'refuted_clean' : 'repair_fallback', diagnostic }
}

// ---- Executor.

/** A repair-fallback receipt (error NAMES only: a thrown message / stack never reaches the receipt). */
const fallbackOf = (
  r: CamVerificationRecipeV1,
  failedStage: string,
  reasonCode: string,
  extra: Partial<Turn0RecipeDiagnostic> = {},
): Pick<BlueprintTurn0Result, 'outcome' | 'diagnostic'> => ({
  outcome: 'repair_fallback',
  diagnostic: {
    ...extra,
    failedStage,
    reasonCode,
    method: r.wireTarget.method,
    pathTemplate: r.wireTarget.endpoint,
    oracle: r.defect.oracle,
  },
})

/** Run a recipe-carrying `bp/*` unit at Turn 0 (bounded pool, per-recipe timeout, structured telemetry). */
export class BlueprintRecipeExecutor {
  private readonly cap: number
  private readonly timeoutMs: number
  private active = 0
  private readonly waiters: (() => void)[] = []
  private readonly deps: BlueprintRecipeExecutorDeps

  constructor(deps: BlueprintRecipeExecutorDeps) {
    this.deps = deps
    this.cap = Math.max(
      1,
      Math.min(deps.concurrency ?? TURN0_RECIPE_CONCURRENCY, TURN0_RECIPE_CONCURRENCY),
    )
    this.timeoutMs = Math.max(
      1,
      Math.min(deps.timeoutMs ?? TURN0_RECIPE_TIMEOUT_MS, TURN0_RECIPE_TIMEOUT_MS),
    )
  }

  /** Execute every recipe-carrying unit (recipe-less units are skipped: their hunter runs as before). */
  async executeAll(units: readonly SwarmWorkUnit[]): Promise<BlueprintTurn0Result[]> {
    const runnable = units.filter(u => u.recipe)
    return Promise.all(runnable.map(u => this.execute(u)))
  }

  async execute(unit: SwarmWorkUnit): Promise<BlueprintTurn0Result> {
    await this.acquire()
    try {
      return await this.run(unit)
    } finally {
      this.release()
    }
  }

  private async acquire(): Promise<void> {
    while (this.active >= this.cap) await new Promise<void>(res => this.waiters.push(res))
    this.active += 1
  }

  private release(): void {
    this.active -= 1
    this.waiters.shift()?.()
  }

  private async run(unit: SwarmWorkUnit): Promise<BlueprintTurn0Result> {
    const now = this.deps.now ?? Date.now
    const started = now()
    const r = unit.recipe
    if (!r) throw new Error(`BlueprintRecipeExecutor: ${unit.module} carries no recipe`)
    const mode: CamRecipeVerifyMode = r.defect.verifyMode
    const origin = r.wireTarget.origin ?? unit.origin
    const ctl = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const timeout = new Promise<'timeout'>(res => {
      timer = setTimeout(() => {
        ctl.abort()
        res('timeout')
      }, this.timeoutMs)
    })
    let settled: Pick<BlueprintTurn0Result, 'outcome' | 'diagnostic' | 'verdict'>
    try {
      const attempt = (async () => {
        const personas = this.deps.resolvePersonas(r, unit)
        if (!personas)
          throw new Turn0Failure('materialize', 'persona_unbound', r.defect.attackerRole)
        const args = await verifyArgsOf(r, mode, personas, origin, this.deps)
        const ctx = { source: BLUEPRINT_TURN0_SOURCE, module: unit.module, signal: ctl.signal }
        return this.deps.verifyFinding(args, ctx)
      })()
      attempt.catch(() => undefined) // a late rejection after the timeout won is already settled
      const res = await Promise.race([attempt, timeout])
      if (res === 'timeout') {
        settled = fallbackOf(r, 'verify', 'turn0_timeout')
      } else {
        this.deps.emit?.(KERNEL_EVALUATIONS_EVENT, {
          oracleId: r.defect.oracle,
          confirmed: res.outcome.verified,
          rounds: res.outcome.verified ? res.outcome.roundsConfirmed : 1,
          source: BLUEPRINT_TURN0_SOURCE,
        })
        settled = { ...classifyTurn0Verdict(r, res), verdict: res.outcome }
      }
    } catch (err) {
      settled =
        err instanceof Turn0Failure
          ? fallbackOf(
              r,
              err.failedStage,
              err.reasonCode,
              err.missingSetup ? { missingSetup: err.missingSetup } : {},
            )
          : fallbackOf(r, 'verify', 'turn0_error', {
              rejectReason: err instanceof Error ? err.name : 'non_error',
            })
    } finally {
      clearTimeout(timer)
    }
    const result: BlueprintTurn0Result = {
      module: unit.module,
      claimKey: unit.claimKey,
      verifyMode: mode,
      durationMs: Math.max(0, now() - started),
      ...settled,
    }
    const d = result.diagnostic
    this.deps.emit?.(BLUEPRINT_TURN0_EXECUTED_EVENT, {
      module: unit.module,
      outcome: result.outcome,
      verifyMode: mode,
      transport: r.wireTarget.transport,
      oracle: r.defect.oracle,
      durationMs: result.durationMs,
      failedStage: d?.failedStage ?? null,
      reasonCode: d?.reasonCode ?? null,
      probeStatus: d?.probeStatus ?? null,
      graphqlErrorCode: d?.graphqlErrorCode ?? null,
      source: BLUEPRINT_TURN0_SOURCE,
    })
    return result
  }
}

/** The unit a Turn-0 result hands to the hunter pool: a repair unit carries its receipt; others pass through. */
export function withTurn0Receipt(unit: SwarmWorkUnit, result: BlueprintTurn0Result): SwarmWorkUnit {
  return result.outcome === 'repair_fallback' && result.diagnostic
    ? { ...unit, turn0Diagnostic: result.diagnostic }
    : unit
}
