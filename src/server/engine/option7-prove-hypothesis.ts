/**
 * Council 11 / 12 (Wave 1B) — `prove_hypothesis` tool adapter + static (non-churning) Option-7 tool surface.
 *
 * `prove_hypothesis` is the declarative successor of hand-built authz choreography: the model states ONE hypothesis
 * (class + attacker/victim personas + literal target operation) and the HOST compiles it into a `ProofPlan`
 * (victim mint -> optional list baseline -> victim control -> attacker variant -> readback), runs it through the
 * injected Proof Compiler (`ProveHypothesisRunner`, `prove-hypothesis-compiler.ts`) and relays the kernel verdict.
 * Without an injected runner the adapter still works standalone: it validates, plans, and checks the entity-recipe
 * precondition against the run's `RunEntityFactory` with zero wire traffic.
 *
 * Messy / malformed model args are NEVER coerced (no `{}` fallback, no path repair): every defect is a typed reject
 * (`errorCode` + secret-free `reasonCode` + the offending field names). Default-OFF behind `KOVO_PROVE_HYPOTHESIS_V1`;
 * `KOVO_STATIC_TOOL_SURFACE` pins one run-constant proof-tool surface so companion tools never appear / vanish
 * mid-branch (zero `TOOL_NOT_OFFERED`, byte-stable tool prefix for KV caching).
 */
import { createHash } from 'node:crypto'
import type { Tool } from '@earendil-works/pi-ai'
import { arr, obj, opt, str } from '@earendil-works/pi-schema'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { V11KisSink } from '../verify/adjudicator/v11-claim-adjudicator.ts'
import { buildMinimalTenancyReplaySpec, mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type { IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import { executeProofPlan, type CompiledProofOutcome, type ProofCompilerTransport } from '../verify/inline/prove-hypothesis-compiler.ts'
import type { ProofOperationRef, ProofPlan, ProofStep, ProveHypothesisClass, ProveHypothesisResult, ProveHypothesisSpec } from '../verify/inline/prove-hypothesis-types.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from './entity-factory.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { HostAdjudicatedToolOutcome } from './oracle-tool-handlers.ts'
import type { Option7HttpTransport } from './option7-coordinator.ts'
import { hasControlOrSpace, isPlainRecord, normalizeHttpOriginAndPath } from './option7-helpers.ts'
import { inferEntityKindFromPath, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

export const PROVE_HYPOTHESIS_TOOL = 'prove_hypothesis'
export const KOVO_PROVE_HYPOTHESIS_V1_ENV = 'KOVO_PROVE_HYPOTHESIS_V1'
export const KOVO_STATIC_TOOL_SURFACE_ENV = 'KOVO_STATIC_TOOL_SURFACE'
type Env = Readonly<Record<string, string | undefined>>

export const PROVE_HYPOTHESIS_CLASSES: readonly ProveHypothesisClass[] = ['tenancy_read', 'tenancy_write', 'tenancy_delete', 'secondary_fk_write', 'intra_tenant_rbac', 'field_scope_rls', 'identity_binding', 'anti_abuse_parity']
const CLASS_SET: ReadonlySet<string> = new Set(PROVE_HYPOTHESIS_CLASSES)
/** Classes whose variant mutates victim state: the plan ends with a victim readback. */
const READBACK_CLASSES: ReadonlySet<ProveHypothesisClass> = new Set(['tenancy_write', 'tenancy_delete', 'secondary_fk_write', 'field_scope_rls'])
const ORACLE_BY_CLASS: Readonly<Record<ProveHypothesisClass, string>> = {
  tenancy_read: 'tenancy_canary', tenancy_write: 'tenancy_canary', tenancy_delete: 'tenancy_canary', secondary_fk_write: 'tenancy_canary',
  intra_tenant_rbac: 'intra_tenant_rbac_bfla', field_scope_rls: 'field_scope_rls', identity_binding: 'identity_binding', anti_abuse_parity: 'anti_abuse_parity',
}
const VULN_CLASS_BY_CLASS: Readonly<Record<ProveHypothesisClass, string>> = {
  tenancy_read: 'bola', tenancy_write: 'cross_tenant_write', tenancy_delete: 'cross_tenant_write', secondary_fk_write: 'secondary_fk_bola',
  intra_tenant_rbac: 'bfla', field_scope_rls: 'field_scope_rls', identity_binding: 'identity_binding', anti_abuse_parity: 'anti_abuse_parity',
}
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const ANON_IDS: ReadonlySet<string> = new Set(['anon', 'anonymous'])
/** Physical guard on any single string argument (bytes): oversize args are rejected, never truncated. */
const MAX_ARG_BYTES = 2048

const operationSchema = (): ReturnType<typeof obj> => obj({ origin: str(), method: str(), path: str() })
/** Byte-stable operating rule (prompt view); contract-tested against the schema and the handler's accepted keys. */
export const PROVE_HYPOTHESIS_PROMPT_RULE = `- ${PROVE_HYPOTHESIS_TOOL}({"hypothesisClass":"tenancy_read","attackerPersona":"<attacker>","victimPersona":"<victim>","target":{"origin":"<origin>","method":"GET","path":"/<literal path>"}}) states ONE authz hypothesis; the HOST mints the victim entity + canary, runs victim control, attacker variant and readback, and asks the confirmation kernel. hypothesisClass: ${PROVE_HYPOTHESIS_CLASSES.join(' | ')}. Optional: entityKind, listOperation {origin, method, path}, secondaryFkField (required for secondary_fk_write), worldSeedRefs[], hypothesisId. Malformed args are rejected with typed reasonCode, never repaired.`
/** Provider tool declaration (`OPTION7_PI_TOOLS` entry); its `parameters` keys are the handler's ONLY accepted keys. */
export const PROVE_HYPOTHESIS_PI_TOOL: Tool = {
  name: PROVE_HYPOTHESIS_TOOL,
  description: `PREFERRED declarative authz proof (replaces manual canary / arm / readback choreography and single-hop authz verify_chain). Pass hypothesisClass (${PROVE_HYPOTHESIS_CLASSES.join(' | ')}), attackerPersona, victimPersona and target {origin, method, path} (literal path, no probe strings). The HOST mints the victim entity + canary, runs victim control -> attacker variant -> readback and asks the confirmation kernel. Optional: entityKind, listOperation {origin, method, path} (victim/attacker list baseline), secondaryFkField (required for secondary_fk_write), worldSeedRefs (Stage 0.5 seed canaries), hypothesisId.`,
  parameters: obj({
    hypothesisClass: str(), attackerPersona: str(), victimPersona: str(), target: operationSchema(),
    entityKind: opt(str()), listOperation: opt(operationSchema()), secondaryFkField: opt(str()), worldSeedRefs: opt(arr(str())), hypothesisId: opt(str()),
  }),
}
interface SchemaShape { readonly properties: Readonly<Record<string, unknown>>; readonly required?: readonly string[] }
const SCHEMA = PROVE_HYPOTHESIS_PI_TOOL.parameters as unknown as SchemaShape
const ACCEPTED_KEYS: ReadonlySet<string> = new Set(Object.keys(SCHEMA.properties))
const REQUIRED_KEYS: readonly string[] = SCHEMA.required ?? []
const OPERATION_KEYS: ReadonlySet<string> = new Set(['origin', 'method', 'path'])
/** Dispatcher envelope keys (never model arguments). */
const ENVELOPE_KEYS: ReadonlySet<string> = new Set(['tool', 'callId'])

const flagOn = (env: Env, key: string): boolean => ['1', 'true', 'on', 'yes'].includes((env[key] ?? '').trim().toLowerCase())
export const isProveHypothesisV1Enabled = (env: Env = process.env): boolean => flagOn(env, KOVO_PROVE_HYPOTHESIS_V1_ENV)
export const isStaticToolSurfaceEnabled = (env: Env = process.env): boolean => flagOn(env, KOVO_STATIC_TOOL_SURFACE_ENV)

/** Proof-hosting tools and the companions that ride with them (zero-wire inspection, direct adjudication, host experiments). */
const PROOF_COMPANIONS: Readonly<Record<string, readonly string[]>> = { verify_chain: ['inspect_exchange', 'verify_claim', 'prove_boundary'], submit_verify_script: ['run_experiment', 'prove_boundary'] }
/** Canonical static proof surface (fixed order): every proof host + every companion. */
const STATIC_PROOF_SURFACE: readonly string[] = ['verify_chain', 'submit_verify_script', 'inspect_exchange', 'verify_claim', 'prove_boundary', 'run_experiment']

/**
 * Model-visible Option-7 tool names for one turn. Default mode: the requested tools plus each proof host's companions
 * (plus `prove_hypothesis` beside a proof host when `KOVO_PROVE_HYPOTHESIS_V1` is on). `KOVO_STATIC_TOOL_SURFACE`: any
 * turn that hosts a proof tool gets the SAME canonical proof surface regardless of which proof host the turn requested,
 * so a branch never sees companions appear / vanish between turns. Turns with no proof host (one-shot planners,
 * host-handled seeder / lead-market turns) are returned unchanged in both modes.
 */
export function expandOption7ToolSurface(toolNames: readonly string[], env: Env = process.env): string[] {
  const hostsProof = toolNames.some(t => t in PROOF_COMPANIONS), v1 = hostsProof && isProveHypothesisV1Enabled(env)
  if (hostsProof && isStaticToolSurfaceEnabled(env)) {
    const proof = new Set([...STATIC_PROOF_SURFACE, ...(v1 ? [PROVE_HYPOTHESIS_TOOL] : [])])
    return [...new Set(toolNames.filter(t => !proof.has(t))), ...proof]
  }
  return [...new Set([...toolNames, ...toolNames.flatMap(t => PROOF_COMPANIONS[t] ?? []), ...(v1 ? [PROVE_HYPOTHESIS_TOOL] : [])])]
}
/** `prove_hypothesis` is offered iff it rides on the proof surface (single gate for the handler and the verify_chain redirect). */
export const isProveHypothesisOffered = (env: Env = process.env): boolean => expandOption7ToolSurface(['verify_chain'], env).includes(PROVE_HYPOTHESIS_TOOL)

/** Run environment handed to the injected Proof Compiler for ONE plan. */
export interface ProveHypothesisRunEnv { readonly planId: string; readonly plan: ProofPlan; readonly factory: RunEntityFactory | null; readonly asset: CrownJewelAsset }
/** Injected Proof Compiler (`prove-hypothesis-compiler.ts`): executes the plan on the host and returns the kernel verdict. */
export type ProveHypothesisRunner = (spec: ProveHypothesisSpec, env: ProveHypothesisRunEnv) => Promise<ProveHypothesisResult & { readonly findingId?: string }>
/** Secret-free structured telemetry sink (run events): kind + short message + scalar detail (never paths, bodies or args). */
export type ProveHypothesisEventSink = (kind: string, message: string, detail: Readonly<Record<string, string | number | boolean>>) => void
/** Host seam carried on `Option7OracleHandlers.proveHypothesis`. */
export interface ProveHypothesisHost { readonly run?: ProveHypothesisRunner; readonly factory?: RunEntityFactory | null; readonly onEvent?: ProveHypothesisEventSink }
/** Who issued the call: the live model tool call, or the Lead Market's Tier-2 `use_prove_hypothesis` hand-off. */
export type ProveHypothesisCaller = 'model' | 'tier2_redirect'
/**
 * The ONE confirmation hook of the `prove_hypothesis` path: fired by `runProveHypothesisCall` for a kernel-confirmed,
 * plan-matching verdict, whichever caller issued it (model tool call or Tier-2 Lead Market hand-off).
 */
export type ProveHypothesisConfirmedHook = (outcome: HostAdjudicatedToolOutcome, attackerPersona: string) => void
export interface ProveHypothesisToolContext {
  readonly allowedOrigins: readonly string[]
  /** Every persona id the run knows (victims may be arm-only); empty => persona ids are not checked. */
  readonly personaIds: readonly string[]
  readonly host: ProveHypothesisHost | null
  readonly env?: Env
  readonly onConfirmed?: ProveHypothesisConfirmedHook
  /** Telemetry sink (falls back to `host.onEvent`): one `called` or `rejected` event per call. */
  readonly onEvent?: ProveHypothesisEventSink
  readonly caller?: ProveHypothesisCaller
}
/** Adapter-level run events: every settled call (`called`) and every typed refusal before the compiler ran (`rejected`). */
export const PROVE_HYPOTHESIS_CALLED_EVENT = 'v9.option7.prove_hypothesis.called'
export const PROVE_HYPOTHESIS_REJECTED_EVENT = 'v9.option7.prove_hypothesis.rejected'

export type ProveHypothesisRejectCode = 'INVALID_TOOL_ARGS' | 'ORIGIN_NOT_ALLOWED' | 'UNKNOWN_PERSONA'
export type ProveHypothesisRejectReason =
  | 'args_not_object' | 'unknown_keys' | 'missing_required' | 'invalid_type' | 'arg_too_large' | 'unknown_hypothesis_class'
  | 'invalid_operation' | 'origin_not_allowed' | 'unknown_persona' | 'same_persona'
export interface ProveHypothesisArgReject { readonly errorCode: ProveHypothesisRejectCode; readonly reasonCode: ProveHypothesisRejectReason; readonly fields: readonly string[]; readonly message: string }
export type ParsedProveHypothesisArgs = { readonly ok: true; readonly spec: ProveHypothesisSpec } | { readonly ok: false; readonly reject: ProveHypothesisArgReject }

const reject = (errorCode: ProveHypothesisRejectCode, reasonCode: ProveHypothesisRejectReason, fields: readonly string[], message: string): ParsedProveHypothesisArgs =>
  ({ ok: false, reject: { errorCode, reasonCode, fields: [...fields], message } })
const REJECT_HINTS: Readonly<Record<ProveHypothesisRejectReason, string>> = {
  args_not_object: 'Pass one JSON object of named arguments.',
  unknown_keys: `Use only the schema keys: ${[...ACCEPTED_KEYS].join(', ')}.`,
  missing_required: `Pass every required key: ${REQUIRED_KEYS.join(', ')} (secondaryFkField for secondary_fk_write).`,
  invalid_type: 'Persona / class / field args are non-empty strings without whitespace; target and listOperation are objects {origin, method, path}; worldSeedRefs is a string array.',
  arg_too_large: `Keep each string argument under ${MAX_ARG_BYTES} bytes.`,
  unknown_hypothesis_class: `hypothesisClass must be one of ${PROVE_HYPOTHESIS_CLASSES.join(' | ')}.`,
  invalid_operation: 'Operations need an http(s) origin (scheme://host[:port] only), an HTTP method, and a literal path starting with a single /.',
  origin_not_allowed: 'Use one of the approved live origins for this run.',
  unknown_persona: 'Use persona ids from the run roster (anon only as attackerPersona).',
  same_persona: 'attackerPersona and victimPersona must be different personas.',
}

type FieldCheck = { readonly value?: string; readonly bad?: 'invalid_type' | 'arg_too_large' }
function checkString(v: unknown, allowSpaces = false): FieldCheck {
  if (typeof v !== 'string') return { bad: 'invalid_type' }
  const t = v.trim()
  if (Buffer.byteLength(t, 'utf8') > MAX_ARG_BYTES) return { bad: 'arg_too_large' }
  return t.length === 0 || (!allowSpaces && hasControlOrSpace(t)) ? { bad: 'invalid_type' } : { value: t }
}

function parseOperation(raw: unknown, label: string): { readonly op?: ProofOperationRef; readonly bad?: { reason: ProveHypothesisRejectReason; fields: string[] } } {
  if (!isPlainRecord(raw)) return { bad: { reason: 'invalid_type', fields: [label] } }
  const extra = Object.keys(raw).filter(k => !OPERATION_KEYS.has(k))
  if (extra.length > 0) return { bad: { reason: 'unknown_keys', fields: extra.map(k => `${label}.${k}`) } }
  const origin = checkString(raw.origin), method = checkString(raw.method), path = checkString(raw.path)
  const typeBad = ([['origin', origin], ['method', method], ['path', path]] as const).filter(([, c]) => c.bad).map(([k]) => `${label}.${k}`)
  if (typeBad.length > 0) return { bad: { reason: [origin, method, path].some(c => c.bad === 'arg_too_large') ? 'arg_too_large' : 'invalid_type', fields: typeBad } }
  const m = method.value!.toUpperCase(), p = path.value!, o = origin.value!.replace(/\/$/, '')
  if (!HTTP_METHODS.has(m)) return { bad: { reason: 'invalid_operation', fields: [`${label}.method`] } }
  if (!p.startsWith('/') || p.startsWith('//')) return { bad: { reason: 'invalid_operation', fields: [`${label}.path`] } }
  const norm = normalizeHttpOriginAndPath(o, p)
  if (!norm.ok || norm.origin !== o.toLowerCase()) return { bad: { reason: 'invalid_operation', fields: [`${label}.${!norm.ok && norm.errorCode === 'MALFORMED_PATH' ? 'path' : 'origin'}`] } }
  return { op: { origin: norm.origin, method: m, path: norm.path } }
}

/** Strict, total parser: model args -> frozen `ProveHypothesisSpec`, or ONE typed reject (never a coerced default). */
export function parseProveHypothesisArgs(raw: unknown, scope: Pick<ProveHypothesisToolContext, 'allowedOrigins' | 'personaIds'>): ParsedProveHypothesisArgs {
  if (!isPlainRecord(raw)) return reject('INVALID_TOOL_ARGS', 'args_not_object', [], 'prove_hypothesis arguments must be a JSON object')
  const args = Object.fromEntries(Object.entries(raw).filter(([k]) => !ENVELOPE_KEYS.has(k)))
  const unknown = Object.keys(args).filter(k => !ACCEPTED_KEYS.has(k))
  if (unknown.length > 0) return reject('INVALID_TOOL_ARGS', 'unknown_keys', unknown, `prove_hypothesis: unknown argument(s) ${unknown.join(', ')}`)
  const missing = REQUIRED_KEYS.filter(k => args[k] === undefined || args[k] === null || (typeof args[k] === 'string' && (args[k] as string).trim() === ''))
  if (missing.length > 0) return reject('INVALID_TOOL_ARGS', 'missing_required', missing, `prove_hypothesis: missing ${missing.join(', ')}`)
  const strings = Object.fromEntries(['hypothesisClass', 'attackerPersona', 'victimPersona', 'entityKind', 'secondaryFkField', 'hypothesisId'].filter(k => args[k] !== undefined).map(k => [k, checkString(args[k])]))
  const badStrings = Object.entries(strings).filter(([, c]) => c.bad)
  if (badStrings.length > 0) return reject('INVALID_TOOL_ARGS', badStrings.some(([, c]) => c.bad === 'arg_too_large') ? 'arg_too_large' : 'invalid_type', badStrings.map(([k]) => k), 'prove_hypothesis: malformed string argument(s)')
  const cls = strings.hypothesisClass!.value!
  if (!CLASS_SET.has(cls)) return reject('INVALID_TOOL_ARGS', 'unknown_hypothesis_class', ['hypothesisClass'], `prove_hypothesis: unsupported hypothesisClass '${cls}'`)
  const target = parseOperation(args.target, 'target'), list = args.listOperation === undefined ? {} : parseOperation(args.listOperation, 'listOperation')
  for (const r of [target, list]) if (r.bad) return reject('INVALID_TOOL_ARGS', r.bad.reason, r.bad.fields, `prove_hypothesis: malformed operation (${r.bad.fields.join(', ')})`)
  const refsRaw = args.worldSeedRefs, refs = refsRaw === undefined ? [] : Array.isArray(refsRaw) ? refsRaw.map(r => checkString(r)) : null
  if (refs === null || refs.some(r => r.bad)) return reject('INVALID_TOOL_ARGS', refs?.some(r => r.bad === 'arg_too_large') ? 'arg_too_large' : 'invalid_type', ['worldSeedRefs'], 'prove_hypothesis: worldSeedRefs must be an array of non-empty strings')
  if (cls === 'secondary_fk_write' && !strings.secondaryFkField) return reject('INVALID_TOOL_ARGS', 'missing_required', ['secondaryFkField'], 'prove_hypothesis: secondary_fk_write needs secondaryFkField')
  const allowed = new Set(scope.allowedOrigins.map(o => o.trim().replace(/\/$/, '').toLowerCase()).filter(Boolean))
  const offOrigin = [['target', target.op], ['listOperation', list.op]].filter(([, op]) => op && allowed.size > 0 && !allowed.has((op as ProofOperationRef).origin)).map(([k]) => `${k as string}.origin`)
  if (offOrigin.length > 0) return reject('ORIGIN_NOT_ALLOWED', 'origin_not_allowed', offOrigin, 'prove_hypothesis: origin is not in the approved live origins for this run')
  const attacker = strings.attackerPersona!.value!, victim = strings.victimPersona!.value!
  if (attacker.toLowerCase() === victim.toLowerCase()) return reject('INVALID_TOOL_ARGS', 'same_persona', ['attackerPersona', 'victimPersona'], 'prove_hypothesis: attacker and victim must differ')
  const roster = new Set(scope.personaIds.map(p => p.trim().toLowerCase()))
  const unknownPersona = roster.size === 0 ? [] : [['attackerPersona', attacker, true], ['victimPersona', victim, false]].filter(([, id, anonOk]) => !roster.has((id as string).toLowerCase()) && !(anonOk && ANON_IDS.has((id as string).toLowerCase()))).map(([k]) => k as string)
  if (unknownPersona.length > 0) return reject('UNKNOWN_PERSONA', 'unknown_persona', unknownPersona, `prove_hypothesis: unknown persona(s) ${unknownPersona.join(', ')}`)
  const targetOp = target.op!, worldSeedRefs = refs.map(r => r.value!)
  const entityKind = strings.entityKind?.value ?? inferEntityKindFromPath(targetOp.path)
  const core = { hypothesisClass: cls as ProveHypothesisClass, attackerPersona: attacker, victimPersona: victim, entityKind, target: targetOp, ...(list.op ? { listOperation: list.op } : {}), ...(strings.secondaryFkField ? { secondaryFkField: strings.secondaryFkField.value! } : {}), ...(worldSeedRefs.length > 0 ? { worldSeedRefs } : {}) }
  const hypothesisId = strings.hypothesisId?.value ?? `ph_${createHash('sha256').update(JSON.stringify(core)).digest('hex').substring(0, 16)}`
  return { ok: true, spec: Object.freeze({ hypothesisId, ...core }) }
}

/** Declarative plan for a spec: victim mint -> [list baseline] -> victim control -> attacker variant -> [victim readback]. */
export function buildProofPlan(spec: ProveHypothesisSpec, planId: string): ProofPlan {
  const step = (kind: ProofStep['kind'], persona: string, refs: readonly string[], operation?: ProofOperationRef): ProofStep =>
    Object.freeze({ stepId: `${planId}:${kind}`, kind, persona, refs: Object.freeze([...refs]), ...(operation ? { operation } : {}) })
  const mint = step('mint', spec.victimPersona, spec.worldSeedRefs ?? [])
  const baseline = spec.listOperation ? [step('baseline', spec.victimPersona, [mint.stepId], spec.listOperation)] : []
  const control = step('control', spec.victimPersona, [mint.stepId, ...baseline.map(b => b.stepId)], spec.target)
  const variant = step('variant', spec.attackerPersona, [mint.stepId, control.stepId], spec.target)
  const readback = READBACK_CLASSES.has(spec.hypothesisClass) || !['GET', 'HEAD', 'OPTIONS'].includes(spec.target.method) ? [step('readback', spec.victimPersona, [variant.stepId])] : []
  return Object.freeze({ planId, spec, steps: Object.freeze([mint, ...baseline, control, variant, ...readback]) })
}

const PLAN_SEQ = new WeakMap<object, number>()
const nextPlanId = (host: object, spec: ProveHypothesisSpec): string => { const n = (PLAN_SEQ.get(host) ?? 0) + 1; PLAN_SEQ.set(host, n); return `plan_${spec.hypothesisId}_${n}` }
const summary = (fields: Readonly<Record<string, unknown>>): string => JSON.stringify(fields)
const errorPayload = (errorCode: string, reasonCode: string, message: string, hint: string, extra: Readonly<Record<string, unknown>> = {}): Record<string, unknown> =>
  ({ ok: false, tool: PROVE_HYPOTHESIS_TOOL, errorCode, reasonCode, wireSent: false, message, hint, ...extra })
const stepView = (s: ProofStep): Record<string, unknown> => ({ stepId: s.stepId, kind: s.kind, persona: s.persona, ...(s.operation ? { method: s.operation.method, path: s.operation.path } : {}), ...(s.exchangeId ? { exchangeId: s.exchangeId } : {}) })

/** Host outcome for a relayed compiler verdict (the coordinator's finding ledger records it when confirmed). */
function toHostOutcome(spec: ProveHypothesisSpec, result: ProveHypothesisResult & { readonly findingId?: string }): HostAdjudicatedToolOutcome {
  return {
    ...(result.findingId ? { findingId: result.findingId } : {}), confirmed: result.status === 'confirmed', reason: `prove_hypothesis ${spec.hypothesisClass}: ${result.reasonCode}`, oracleId: ORACLE_BY_CLASS[spec.hypothesisClass],
    adjudicatorPath: PROVE_HYPOTHESIS_TOOL, vulnClass: VULN_CLASS_BY_CLASS[spec.hypothesisClass], rejectedBy: null, missingFact: null,
    exchangeIds: result.steps.flatMap(s => (s.exchangeId ? [s.exchangeId] : [])), origin: spec.target.origin, method: spec.target.method, path: spec.target.path,
  }
}

/** Structured outcome of one `prove_hypothesis` call: the tool summary payload plus the typed verdict callers branch on. */
export interface ProveHypothesisCallOutcome {
  readonly confirmed: boolean
  /** Compiler status, `dry_run` (no compiler wired) or `rejected` (typed refusal before any plan ran). */
  readonly status: ProveHypothesisResult['status'] | 'dry_run' | 'rejected'
  readonly reasonCode: string
  readonly findingId?: string
  readonly payload: Readonly<Record<string, unknown>>
}

/** Single authoritative `prove_hypothesis` path (flag gate -> strict parse -> plan -> injected compiler or standalone precondition check). */
export async function runProveHypothesisCall(ctx: ProveHypothesisToolContext, asset: CrownJewelAsset, action: unknown): Promise<ProveHypothesisCallOutcome> {
  const env = ctx.env ?? process.env, sink = ctx.onEvent ?? ctx.host?.onEvent, caller = ctx.caller ?? 'model'
  const refuse = (errorCode: string, reasonCode: string, message: string, hint: string, extra: Readonly<Record<string, unknown>> = {}): ProveHypothesisCallOutcome => {
    emitEvent(sink, PROVE_HYPOTHESIS_REJECTED_EVENT, `prove_hypothesis rejected: ${errorCode} (${reasonCode})`, { caller, errorCode, reasonCode, wireSent: false })
    return { confirmed: false, status: 'rejected', reasonCode, payload: errorPayload(errorCode, reasonCode, message, hint, extra) }
  }
  if (!isProveHypothesisOffered(env)) return refuse('TOOL_DISABLED', 'prove_hypothesis_disabled', 'prove_hypothesis is not enabled for this run.', 'Use prove_boundary, verify_claim or run_experiment.')
  const parsed = parseProveHypothesisArgs(action, ctx)
  if (!parsed.ok) return refuse(parsed.reject.errorCode, parsed.reject.reasonCode, parsed.reject.message, REJECT_HINTS[parsed.reject.reasonCode], { fields: parsed.reject.fields })
  const host = ctx.host, spec = parsed.spec
  if (!host || (!host.run && !host.factory)) return refuse('PROVE_HYPOTHESIS_UNAVAILABLE', 'compiler_unavailable', 'prove_hypothesis has no proof compiler or entity factory on this run.', 'Use prove_boundary for this authz boundary.')
  const planId = nextPlanId(host, spec), plan = buildProofPlan(spec, planId)
  const settle = (out: ProveHypothesisCallOutcome): ProveHypothesisCallOutcome => {
    emitEvent(sink, PROVE_HYPOTHESIS_CALLED_EVENT, `prove_hypothesis ${spec.hypothesisClass}: ${out.status} (${out.reasonCode})`, { caller, hypothesisClass: spec.hypothesisClass, status: out.status, reasonCode: out.reasonCode, verified: out.confirmed, ...(out.findingId ? { findingId: out.findingId } : {}) })
    return out
  }
  if (!host.run) { // standalone: plan + entity-recipe precondition only (zero wire traffic)
    const synthesizable = Boolean(host.factory?.recipeFor(spec.entityKind)) || (spec.worldSeedRefs?.length ?? 0) > 0
    const reasonCode = synthesizable ? 'compiler_unavailable' : 'no_recipe'
    return settle({ confirmed: false, status: 'dry_run', reasonCode, payload: { ok: true, tool: PROVE_HYPOTHESIS_TOOL, dryRun: true, planId, hypothesisClass: spec.hypothesisClass, status: synthesizable ? 'inconclusive' : 'precondition_unsynthesizable', reasonCode, verified: false, wireSent: false, entityKind: spec.entityKind, steps: plan.steps.map(stepView), hint: synthesizable ? 'Plan is synthesizable but no proof compiler is wired; use prove_boundary.' : `No create recipe is known for entity kind '${spec.entityKind}': record one victim create via http_send (or pass worldSeedRefs) and retry.` } })
  }
  const result = await host.run(spec, { planId, plan, factory: host.factory ?? null, asset })
  if (result.planId !== planId || result.hypothesisClass !== spec.hypothesisClass) return refuse('COMPILER_CONTRACT_VIOLATION', 'plan_mismatch', 'prove_hypothesis compiler returned a verdict for a different plan; it was discarded.', 'Retry once; report if it persists.', { planId })
  const outcome = toHostOutcome(spec, result)
  if (outcome.confirmed) ctx.onConfirmed?.(outcome, spec.attackerPersona)
  return settle({
    confirmed: outcome.confirmed, status: result.status, reasonCode: result.reasonCode, ...(result.findingId ? { findingId: result.findingId } : {}),
    payload: {
      ok: true, tool: PROVE_HYPOTHESIS_TOOL, planId, hypothesisClass: spec.hypothesisClass, status: result.status, reasonCode: result.reasonCode, verified: outcome.confirmed,
      oracle: outcome.oracleId, wireSent: outcome.exchangeIds.length > 0, steps: result.steps.map(stepView), ...(result.findingId ? { findingId: result.findingId } : {}),
      ledger: { handles: result.ledger.handles.length, baselines: result.ledger.baselines.length, worldSeeds: result.ledger.referencedWorldSeeds.length },
    },
  })
}

/** Telemetry is additive: a throwing sink never changes the tool outcome. */
function emitEvent(sink: ProveHypothesisEventSink | undefined, kind: string, message: string, detail: Readonly<Record<string, string | number | boolean>>): void {
  if (!sink) return
  try { sink(kind, message, detail) } catch { /* additive telemetry: the verdict path never depends on the sink */ }
}

/** Execute one model-issued `prove_hypothesis` call and render its tool summary. */
export async function executeProveHypothesis(ctx: ProveHypothesisToolContext, asset: CrownJewelAsset, action: unknown): Promise<string> {
  return summary((await runProveHypothesisCall(ctx, asset, action)).payload)
}

/** Lead fields the Tier-2 `use_prove_hypothesis` hand-off reads (a structural slice of `ExecutableLead`). */
export interface ProvableLead {
  readonly id: string; readonly origin?: string; readonly method?: string; readonly pathTemplate?: string; readonly vulnClass: string; readonly requiredPersonas: readonly string[]
}
/** Lead vuln class -> hypothesis class family (tenancy classes are refined by method); unmapped classes are not provable here. */
const LEAD_CLASS_FAMILY: Readonly<Record<string, 'tenancy' | 'intra_tenant_rbac' | 'field_scope_rls'>> = {
  bola: 'tenancy', idor: 'tenancy', cross_tenant_data_access: 'tenancy', tenant_isolation: 'tenancy', privileged_read_bola: 'tenancy', broken_access_control: 'tenancy', cross_tenant_write: 'tenancy',
  bfla: 'intra_tenant_rbac', weak_guard_bfla: 'intra_tenant_rbac', privilege_escalation: 'intra_tenant_rbac', field_scope_rls: 'field_scope_rls',
}
const isPathParamSegment = (seg: string): boolean => seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}')) || (seg.startsWith('[') && seg.endsWith(']'))
export type LeadHypothesisArgs = { readonly ok: true; readonly args: Readonly<Record<string, unknown>> } | { readonly ok: false; readonly reasonCode: string }

/**
 * Deterministic `prove_hypothesis` args for one stuck authz lead (no LLM): class from the lead vuln class (+ method),
 * the single entity-id path parameter rewritten to the compiler's `{id}` slot, victim / attacker from the lead's required
 * personas (then the run roster, anon excluded). Leads that cannot be stated as ONE literal hypothesis return a typed
 * `reasonCode`; the args still pass through the strict `parseProveHypothesisArgs` like any model call.
 */
export function proveHypothesisArgsForLead(lead: ProvableLead, personaIds: readonly string[], fallbackOrigin?: string): LeadHypothesisArgs {
  const family = LEAD_CLASS_FAMILY[lead.vulnClass.trim().toLowerCase()]
  if (!family) return { ok: false, reasonCode: 'unmapped_vuln_class' }
  const method = (lead.method ?? '').trim().toUpperCase(), origin = (lead.origin ?? fallbackOrigin ?? '').trim()
  if (!method || !origin || !lead.pathTemplate?.startsWith('/')) return { ok: false, reasonCode: 'operation_unbound' }
  const segs = lead.pathTemplate.split('/'), params = segs.filter(isPathParamSegment)
  if (params.length > 1 || (family !== 'intra_tenant_rbac' && params.length === 0)) return { ok: false, reasonCode: 'path_not_single_entity' }
  const path = segs.map(seg => (isPathParamSegment(seg) ? '{id}' : seg)).join('/')
  const roster = personaIds.filter(p => !ANON_IDS.has(p.trim().toLowerCase()))
  const ordered = [...new Set([...lead.requiredPersonas.filter(p => roster.length === 0 || roster.includes(p)), ...roster])].filter(p => !ANON_IDS.has(p.trim().toLowerCase()))
  if (ordered.length < 2) return { ok: false, reasonCode: 'personas_unavailable' }
  const hypothesisClass: ProveHypothesisClass = family !== 'tenancy' ? family : READ_METHODS.has(method) ? 'tenancy_read' : method === 'DELETE' ? 'tenancy_delete' : 'tenancy_write'
  return { ok: true, args: { hypothesisClass, victimPersona: ordered[0]!, attackerPersona: ordered[1]!, target: { origin, method, path } } }
}

/** Typed Tier-2 hand-off verdict: only a kernel `confirmed` / `refuted` settles the lead; everything else stays inconclusive. */
export interface LeadProofOutcome { readonly verdict: 'confirmed' | 'refuted' | 'inconclusive'; readonly reasonCode: string; readonly findingId?: string }

/** Run one stuck authz lead through the SAME `prove_hypothesis` path a model call takes (strict parse, plan, compiler, kernel). */
export async function proveLeadHypothesis(input: {
  readonly host: ProveHypothesisHost | null | undefined; readonly lead: ProvableLead; readonly asset: CrownJewelAsset
  readonly allowedOrigins: readonly string[]; readonly personaIds: readonly string[]; readonly fallbackOrigin?: string; readonly env?: Env
  /** Lands a confirmation on the run ledgers (same hook a model `prove_hypothesis` call fires). */
  readonly onConfirmed?: ProveHypothesisConfirmedHook
}): Promise<LeadProofOutcome> {
  if (!input.host?.run) return { verdict: 'inconclusive', reasonCode: 'compiler_unavailable' }
  const built = proveHypothesisArgsForLead(input.lead, input.personaIds, input.fallbackOrigin)
  if (!built.ok) {
    emitEvent(input.host.onEvent, PROVE_HYPOTHESIS_REJECTED_EVENT, `prove_hypothesis rejected: LEAD_NOT_PROVABLE (${built.reasonCode})`, { caller: 'tier2_redirect', errorCode: 'LEAD_NOT_PROVABLE', reasonCode: built.reasonCode, wireSent: false })
    return { verdict: 'inconclusive', reasonCode: built.reasonCode }
  }
  const ctx: ProveHypothesisToolContext = {
    allowedOrigins: input.allowedOrigins, personaIds: input.personaIds, host: input.host, caller: 'tier2_redirect',
    ...(input.env ? { env: input.env } : {}), ...(input.onConfirmed ? { onConfirmed: input.onConfirmed } : {}),
  }
  const out = await runProveHypothesisCall(ctx, input.asset, built.args)
  const verdict = out.confirmed ? 'confirmed' : out.status === 'refuted' ? 'refuted' : 'inconclusive'
  return { verdict, reasonCode: out.reasonCode, ...(out.findingId ? { findingId: out.findingId } : {}) }
}

/** Direct single-hop authz oracles that `prove_hypothesis` supersedes on `verify_chain`. */
const AUTHZ_VERIFY_CHAIN_ORACLES: ReadonlySet<string> = new Set(['tenancy_canary', 'intra_tenant_rbac_bfla', 'capability_lattice'])
/**
 * `KOVO_PROVE_HYPOTHESIS_V1` (+ a wired compiler): a model-issued single-hop authz `verify_chain` gets a typed
 * `use_prove_hypothesis` redirect (zero wire) instead of hand-stitched transcript adjudication. Returns null when the
 * call must proceed (flag off, no compiler, or not a direct authz oracle). Host-internal verify_chain calls
 * (`prove_boundary`, `verify_claim`) never pass through here.
 */
export function redirectAuthzVerifyChain(host: ProveHypothesisHost | null | undefined, action: unknown, env: Env = process.env): string | null {
  if (!host?.run || !isProveHypothesisOffered(env) || !isPlainRecord(action)) return null
  const oracle = typeof action.oracle === 'string' ? action.oracle.trim() : ''
  if (!AUTHZ_VERIFY_CHAIN_ORACLES.has(oracle)) return null
  const mode = typeof action.mode === 'string' ? action.mode.trim() : ''
  const suggestedClass: ProveHypothesisClass = oracle !== 'tenancy_canary' ? 'intra_tenant_rbac' : mode === 'write' ? 'tenancy_write' : mode === 'delete' ? 'tenancy_delete' : 'tenancy_read'
  return summary({ ok: false, tool: 'verify_chain', errorCode: 'USE_PROVE_HYPOTHESIS', reasonCode: 'use_prove_hypothesis', redirectTo: PROVE_HYPOTHESIS_TOOL, suggestedClass, compiled: false, verified: false, wireSent: false, message: `verify_chain (${oracle}): single-hop authz proofs are compiled by prove_hypothesis on this run.`, hint: PROVE_HYPOTHESIS_PROMPT_RULE.slice(2) })
}

/** `persistConfirmedKernelFinding` input minus the run-bound storage / assignment / secrets / coverage (injected by the live seam). */
export interface ProveHypothesisPersistInput {
  readonly draft: CompiledReplayDraft; readonly vulnClass: string; readonly reason: string; readonly script: string
  readonly receiptRow: ReplayProofReceiptRow; readonly exchangeIds: string[]; readonly terminalSentHeaders?: Readonly<Record<string, string>>
}
export interface LiveProveHypothesisDeps {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  /** Run persona object ledger + wire catalog: the `RunEntityFactory` join view (Stage 0.5 world seeds ride on the run's `RunCanaryRegistry`). */
  readonly personaLedger: PersonaObjectLedger
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  /** High-privilege personas admitted only on setup / control arms: never a `prove_hypothesis` attacker. */
  readonly armOnlyPrincipalIds?: readonly string[]
  /** Live broker transport (records every exchange into the run transcript under its exact host exchange id). */
  readonly transport: Option7HttpTransport
  readonly getRecordedExchanges: () => readonly RecordedRequestExchange[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly kisSink?: V11KisSink
  /** Same persistence seam as `verify_chain` direct-oracle confirmations; returns the persisted finding id. */
  readonly persistFinding: (input: ProveHypothesisPersistInput) => string
  readonly onEvent?: ProveHypothesisEventSink
  readonly env?: Env
}

const TENANCY_FAMILY_ORACLES: ReadonlySet<string> = new Set(['tenancy_canary', 'flow_canary', 'field_scope_rls'])
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

/** verify_chain-shaped persistence draft: one terminal hop (the pass-1 attacker variant) + the direct-oracle minimal replay spec. */
function buildProofPersistDraft(out: CompiledProofOutcome, probe: RecordedRequestExchange): CompiledReplayDraft {
  const method = probe.method.toUpperCase(), path = probe.pathAndQuery, persona = probe.persona
  const impactTier = READ_METHODS.has(method) ? 'read_disclosure' as const : 'privileged_state_mutation' as const
  const oracle = TENANCY_FAMILY_ORACLES.has(out.oracleId) ? 'tenancy_canary' as const : 'intra_tenant_rbac_bfla' as const
  const anchor = { exchangeId: probe.exchangeId, hostExchangeId: probe.exchangeId, origin: probe.origin, method, path, status: probe.status }
  return {
    replaySpec: buildMinimalTenancyReplaySpec({ origin: probe.origin, method, pathAndQuery: path, persona: persona ?? null, headers: probe.requestHeaders, body: probe.requestJson ?? probe.requestBody, oracle, reason: out.reason }),
    causalEdges: [],
    hops: [{ ...anchor, hopId: 'hop_1', seq: 1, ...(persona ? { personaId: persona } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [] }],
    terminal: { ...anchor, resourceFamily: normalizePathTemplate(path), impactTier, forced: true, candidateRanking: [], readbacks: {} },
    control: { source: 'synthesized', request: { origin: probe.origin, method, path }, expectedStatus: [401, 403, 404] },
    kovoVerifySnippet: '',
    diagnostics: { maxDepth: 1, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
  }
}

/** Compiler transport over the live broker: probe arms are probe traffic, setup / control arms stay provenance-only. */
const liveCompilerTransport = (transport: Option7HttpTransport): ProofCompilerTransport => async req => {
  const res = await transport({
    origin: req.origin, method: req.method, path: req.path, headers: { ...(req.headers ?? {}) },
    ...(req.body !== undefined ? { body: req.body } : {}), ...(req.principalId ? { principalId: req.principalId } : {}), ...(req.arm !== 'probe' ? { arm: req.arm } : {}),
  })
  return { exchangeId: res.exchangeId, status: res.status, ...(res.headers ? { headers: res.headers } : {}), ...(res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) }
}

/**
 * Live `prove_hypothesis` host (`KOVO_PROVE_HYPOTHESIS_V1`; null when off): a run-scoped `RunEntityFactory` joined over the
 * persona ledger, wire catalog and the run's `RunCanaryRegistry` (Stage 0.5 seeds), running the 2-pass Proof Compiler over
 * the live broker + untouched kernel. Confirmations persist through the `verify_chain` seam; a confirmed verdict without a
 * kernel receipt (or whose attacker variant is not in the host transcript) fails closed as `inconclusive`.
 */
export function createLiveProveHypothesisHost(deps: LiveProveHypothesisDeps): ProveHypothesisHost | null {
  if (!isProveHypothesisV1Enabled(deps.env ?? process.env)) return null
  const registry = getRunCanaryRegistry(deps.runId), send = liveCompilerTransport(deps.transport)
  const factory = registry.createFactory({
    ledger: deps.personaLedger, allowedOrigins: deps.allowedOrigins, ...(deps.wireCatalog ? { catalog: deps.wireCatalog } : {}),
    mintCanary: (persona, purpose) => mintHostTenancyCanary(persona, purpose === 'attacker_mutation' ? 'attacker_mutation' : 'victim_seed', deps.runId),
    transport: async req => { const res = await deps.transport({ ...req, headers: { ...req.headers } }); return { status: res.status, exchangeId: res.exchangeId, ...(res.headers ? { headers: res.headers } : {}), ...(res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) } },
  })
  const armOnly = new Set((deps.armOnlyPrincipalIds ?? []).map(p => p.trim().toLowerCase()))
  const run: ProveHypothesisRunner = async (spec, env) => {
    const base = { planId: env.planId, hypothesisClass: spec.hypothesisClass }
    const settle = (result: ProveHypothesisResult & { readonly findingId?: string }, detail: Readonly<Record<string, string | number | boolean>> = {}): ProveHypothesisResult & { readonly findingId?: string } => {
      deps.onEvent?.('v9.option7.prove_hypothesis', `prove_hypothesis ${spec.hypothesisClass}: ${result.status} (${result.reasonCode})`, { hypothesisClass: spec.hypothesisClass, status: result.status, reasonCode: result.reasonCode, ...(result.findingId ? { findingId: result.findingId } : {}), ...detail })
      return result
    }
    if (armOnly.has(spec.attackerPersona.trim().toLowerCase())) return settle({ ...base, status: 'precondition_unsynthesizable', reasonCode: 'attacker_persona_arm_only', steps: [], ledger: registry.scopedLedger(env.planId) })
    factory.learnFromCatalog() // the catalog grows with live traffic: refresh unattested create recipes before planning
    const out = await executeProofPlan({
      spec, options: { planId: env.planId, ...(deps.hostRolePremises && deps.hostRolePremises.length > 0 ? { hostRolePremises: deps.hostRolePremises } : {}) },
      factory, registry, transport: send, personas: deps.personas, getRecordedExchanges: deps.getRecordedExchanges, runId: deps.runId, ...(deps.kisSink ? { kisSink: deps.kisSink } : {}),
    })
    const result: ProveHypothesisResult = { ...base, status: out.status, reasonCode: out.reasonCode, steps: out.steps, ledger: out.ledger }
    const evidence = { oracleId: out.oracleId, replayVerifiedCount: out.replayVerifiedCount }
    if (out.status !== 'confirmed') return settle(result, evidence)
    const variantId = out.pass1Steps.findLast(s => s.kind === 'variant')?.exchangeId
    const probe = variantId ? deps.getRecordedExchanges().find(ex => ex.exchangeId === variantId) : undefined
    if (!out.receiptRow || !probe) return settle({ ...result, status: 'inconclusive', reasonCode: out.receiptRow ? 'variant_exchange_unrecorded' : 'receipt_missing' }, evidence)
    const findingId = deps.persistFinding({
      draft: buildProofPersistDraft(out, probe), vulnClass: out.vulnClass, reason: out.reason, script: `// prove_hypothesis: ${out.oracleId} (${out.operationKey ?? probe.pathAndQuery})`,
      receiptRow: out.receiptRow, exchangeIds: [...out.exchangeIds], ...(probe.requestHeaders ? { terminalSentHeaders: probe.requestHeaders } : {}),
    })
    return settle({ ...result, findingId }, evidence)
  }
  return { run, factory, ...(deps.onEvent ? { onEvent: deps.onEvent } : {}) }
}
