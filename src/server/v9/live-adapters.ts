/**
 * V9-B2 Live Host Adapters — connects the Option 7 v9 engine to Kovo's real production services:
 * `providerPool` (LLM fallback ladder + prompt_cache_key + spend/budget/timeout caps),
 * `RequestBroker` (scoped HTTP egress + live persona credential injection, zero raw `fetch()`),
 * white-box mounted repo resolution (`projectReposDir` + `listMountedRepos`),
 * real confirmation-kernel verification (`compileTraceToKovoVerifyScript` + `runAgentScriptProof`),
 * and native `Store` persistence + terminal run closure.
 */
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { Finding, HttpMethod } from '../../domain.ts'
import type { PersonaAuthManager, PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas, type ResolvedPersona } from '../boundary/custody/vault.ts'
import { BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest, type Grant, type RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../persona-privilege.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { resolveAppAsset } from '../runtime/app-paths.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { VerifyScriptRequest, VerifyScriptResult, WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../store.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { agentProofAttribution, serializeCompositeProofReceiptRow } from '../verify/inline/exec-verify.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../verify/rpc/verify-rpc.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof } from '../verify/script/agent-script-proof.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import type { SecurityInvariant } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { HostTimeoutBreaker, sendThroughHostBreaker, type HostTimeoutBreakerOptions } from './host-timeout-breaker.ts'
import { normalizeOriginAllowlist, personaAllowsOrigin } from './broker-policy.ts'
import { assertV9BrokerAdmissible, buildV9Grant, markV9InvestigationPhase, recordV9OriginCoverage, seedV9BreakerFromPriorQuarantine, v9PersonaOriginScope, type V9PriorQuarantine } from './live-seam-helpers.ts'
import { createV9TurnDriver, type V9TurnTimeoutOverrides } from './live-turn-driver.ts'
import { attachRawCapture } from './option7-coordinator.ts'
import { buildDerivedCryptoVerifyScript, hasDuplicateJsonKey, matchHostExchangeIds } from './option7-helpers.ts'
import type {
  EngineHttpRequest, EngineHttpResponse, Option7FactRecord, Option7HttpTransport,
  Option7RaceTransport, Option7RunResult, Option7Verifier, RawResponseCapture,
} from './option7-coordinator.ts'
import type { GridPersonaPrincipal, GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { V9Option7ExecutionSeam } from './index.ts'

export { buildV9Grant, V9_STATE_CHANGE_DENIAL_CODE, type V9PriorQuarantine } from './live-seam-helpers.ts'

export type V9TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

export interface V9LiveMetrics {
  probesSent: number; costUsd: number; tokens: number
  confirmedPersisted: number; startedAt: number; terminationReason: V9TerminationReason
}

export interface V9LiveSeamHost {
  readonly storage: Store; readonly broker: RequestBroker; readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker; readonly backend?: WorkerBackend; readonly maxDurationMs: number
  readonly profiles: readonly ResolvedModelProfile[]; readonly signal: AbortSignal
  readonly permitted: (run: Run, origin: string) => boolean
  readonly turnTimeouts?: V9TurnTimeoutOverrides; readonly runCodeAudit?: (run: Run, signal: AbortSignal) => Promise<unknown>
  /** Per-host timeout breaker tuning (defaults: 12s per probe, quarantine after 2 consecutive timeouts). */
  readonly hostTimeouts?: HostTimeoutBreakerOptions
  /** Register the v9 worker as live-owned (claim registry) -> release. Only then is it marked `running`: an
   * unowned `running` row is reaped as "no live owner handle", so without this hook it stays `queued`. */
  readonly claimLiveAssignment?: (assignment: Assignment) => (() => void) | null
  /** Planner quarantine verdicts known before v9 starts (Phase-0 dead hosts): timeout-class ones pre-trip the breaker. */
  readonly priorQuarantine?: (run: Run) => readonly V9PriorQuarantine[]
}

const VALID_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READ_ONLY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const PERSONA_OWNED_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie'])
const STRIPPED_STATE_HDRS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'connection'])
const STRUCTURED_LEAF_RE = /[\d_\-.@:/]/
const UPPER_RE = /[A-Z]/
const LOWER_RE = /[a-z]/
const ENTITY_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,12}[_-][A-Za-z0-9_-]{2,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i
const VERSION_SEG_RE = /^v\d+$/i
const PRUNED_EX_RE = /pruned\s+[^\n"]*\bexchange\s+"([^"]+)"/
const CACHE_ST_EDGE_RE = /ch\.stateTransition\(\{\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",\s*entityId:\s*"cache:/g
const ST_EDGE_TO_RE = /ch\.stateTransition\(\{\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",[^}]*ablationExchange:\s*ctrl\s*\}\)/g
const DIGEST_EDGE_RE = /ch\.edge\(\{\s*kind:\s*"value_binding",\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",\s*valueDigest:\s*await _sha256\(v_\d+\)\s*\}\)/g
const STEP_LINE_RE = /step_(\d+)\s*=\s*await\s+(?:ch\.step|ctx\.http_send)\([^\n]+/g
const CTRL_LINE_RE = /ctrl\s*=\s*await\s+ch\.control\([^\n]+/
const AS_FIELD_RE = /\bas:\s*"([^"]+)"/
const SDK_DIR = resolveAppAsset('worker/kovo_verify', import.meta.url)

const isNamedPersona = (p?: string): p is string => Boolean(p && p.trim() && !/^(?:anon|anonymous)$/i.test(p.trim()))
/** Persona handle -> broker `originAllowlist` (`undefined` = unrestricted). Same admission semantics as the broker. */
export type V9PersonaOriginScopes = ReadonlyMap<string, readonly string[] | undefined>
/** Pre-compile policy hint: a verify_chain principal the broker is guaranteed to deny on the step's origin. */
export const V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST = 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST'
/** Request-shaped tokens in a generated verify script: keyed origin/url/method/persona fields and absolute-URL call targets. */
const SCRIPT_REQ_TOKEN_RE = /(?<![\w$."'`])(origin|url|method|as|persona):\s*(["`])((?:[^"`\\]|\\.)*)\2|\(\s*(["`])(https?:\/\/[^/"`\s?#]+)/g

/** `true` unless `persona` is a known grant persona whose broker `originAllowlist` excludes `origin` (anonymous/unknown always pass). */
export function v9PersonaAdmitsOrigin(scopes: V9PersonaOriginScopes | undefined, persona: string | undefined, origin: string): boolean {
  if (!scopes || !isNamedPersona(persona) || !scopes.has(persona.trim())) return true
  return personaAllowsOrigin(scopes.get(persona.trim()), origin)
}

/** Build the persona -> originAllowlist scope map from a run grant (the exact lists the broker enforces). */
export function v9PersonaOriginScopesFromGrant(grant: Pick<Grant, 'personas'>): V9PersonaOriginScopes {
  return new Map([...(grant.personas?.entries() ?? [])].map(([handle, p]) => [handle, p.originAllowlist] as const))
}

const urlOrigin = (raw: string): string | undefined => { try { return new URL(raw).origin } catch { return undefined } }

/**
 * Post-compile persona-scope guard for a generated `kovo_verify` script: every `as:`/`persona:` binding on a request
 * whose origin (explicit `origin:`/`url:`/absolute-URL target, else `runOrigin`) is outside that persona's broker
 * `originAllowlist` is stripped, so the request runs anonymously instead of being guaranteed a broker denial that
 * exits the whole proof script with zero claims. Requests are delimited per line by their single `method:` field.
 */
export function scopeV9ScriptPersonas(script: string, runOrigin: string, scopes: V9PersonaOriginScopes | undefined): { script: string; stripped: Array<{ persona: string; origin: string }> } {
  if (!scopes || scopes.size === 0) return { script, stripped: [] }
  const stripped: Array<{ persona: string; origin: string }> = []
  const lines = script.split('\n').map(line => {
    let pending: string | undefined, reqOrigin = runOrigin
    const drops: Array<[number, number]> = []
    for (const m of line.matchAll(SCRIPT_REQ_TOKEN_RE)) {
      const key = m[1], raw = m[3] ?? ''
      if (!key) { pending = urlOrigin(m[5] ?? '') ?? pending; continue }
      if (key === 'origin' || key === 'url') { pending = urlOrigin(raw.split('${')[0] ?? '') ?? pending; continue }
      if (key === 'method') { reqOrigin = pending ?? runOrigin; pending = undefined; continue }
      let persona = raw
      try { persona = JSON.parse(`"${raw}"`) as string } catch { /* keep raw literal */ }
      const origin = pending ?? reqOrigin
      if (v9PersonaAdmitsOrigin(scopes, persona, origin)) continue
      drops.push([m.index, m.index + m[0].length])
      if (!stripped.some(x => x.persona === persona && x.origin === origin)) stripped.push({ persona, origin })
    }
    let out = line
    for (const [start, end] of drops.reverse()) {
      const before = /,\s*$/.exec(out.slice(0, start)), after = /^\s*,\s*/.exec(out.slice(end))
      out = before ? out.slice(0, before.index) + out.slice(end) : after ? out.slice(0, start) + out.slice(end + after[0].length) : out.slice(0, start) + out.slice(end)
    }
    return out
  })
  return { script: lines.join('\n'), stripped }
}

/** Structured `ORIGIN_NOT_IN_PERSONA_ALLOWLIST` reason (handle, origin, and the persona's allowlist; no secrets). */
function originPolicyReason(persona: string, origin: string, scopes: V9PersonaOriginScopes | undefined): string {
  const allow = normalizeOriginAllowlist(scopes?.get(persona.trim())) ?? []
  return `${V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST}: principal "${persona}" is not admitted on ${origin} (originAllowlist: ${allow.join(', ') || 'none'}); verify this step with a persona allowlisted for ${origin} or anonymously`
}

const isKernelBindingLeaf = (raw: string): boolean => {
  const t = raw.trim()
  return t.length >= 16 || STRUCTURED_LEAF_RE.test(t) || (UPPER_RE.test(t) && LOWER_RE.test(t))
}

function readJsonDotPath(root: unknown, dotPath: string): unknown {
  let cur: unknown = root
  for (const part of dotPath.replace(/^\$\.?/, '').split('.')) {
    if (!part || !cur || typeof cur !== 'object') return undefined
    const bracket = part.indexOf('[')
    if (bracket >= 0) {
      const key = part.slice(0, bracket), idx = Number(part.slice(bracket + 1, part.indexOf(']')))
      const arr = key ? (cur as Record<string, unknown>)[key] : cur
      cur = Array.isArray(arr) && Number.isInteger(idx) ? arr[idx] : undefined
    } else cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}

function extractPathLiteralEntity(pathAndQuery: string): string | undefined {
  const segs = (pathAndQuery.split('?')[0] ?? '/').split('/').filter(Boolean)
  for (const seg of segs) {
    if (seg.length >= 3 && !VERSION_SEG_RE.test(seg) && ENTITY_ID_SEG_RE.test(seg)) return seg
  }
  return undefined
}

function buildSameActorStateTransitionScript(params: {
  mutEx: RecordedRequestExchange; termEx: RecordedRequestExchange; ctrlEx?: RecordedRequestExchange
  vulnClass: string; persona: string; runOrigin: string; title: string
}): string {
  const { mutEx, termEx, ctrlEx, vulnClass, persona, runOrigin, title } = params
  const cleanHdrs = (h?: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(Object.entries(h ?? {}).filter(([k]) => !STRIPPED_STATE_HDRS.has(k.toLowerCase())))
  const tgt = (ex: RecordedRequestExchange): string => {
    const pq = ex.pathAndQuery?.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery ?? ''}`
    return ex.origin.toLowerCase() === runOrigin.toLowerCase() ? JSON.stringify(pq) : `{ origin: ${JSON.stringify(ex.origin)}, path: ${JSON.stringify(pq)} }`
  }
  const bodyOf = (ex: RecordedRequestExchange): string | undefined => ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : undefined)
  const optsOf = (ex: RecordedRequestExchange, extra: string[]): string => {
    const hdrs = cleanHdrs(ex.requestHeaders), body = bodyOf(ex)
    return `{ ${[
      `method: ${JSON.stringify(ex.method.toUpperCase())}`, `as: ${JSON.stringify(persona)}`,
      ...(Object.keys(hdrs).length ? [`headers: ${JSON.stringify(hdrs)}`] : []),
      ...(body !== undefined ? [`body: ${JSON.stringify(body)}`] : []),
      ...extra,
    ].join(', ')} }`
  }
  const ctrlSrc = ctrlEx ?? termEx
  const entityId = extractPathLiteralEntity(mutEx.pathAndQuery) ?? extractPathLiteralEntity(termEx.pathAndQuery) ?? persona
  const impact = `Verified ${vulnClass} state transition (${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]} -> ${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}).`
  return [
    'export default async function (ctx) {',
    `  const ch = ctx.chain(${JSON.stringify(`v9-st-${vulnClass}`)}, ${JSON.stringify(vulnClass)})`,
    `  const ctrl = await ch.control(${tgt(ctrlSrc)}, ${optsOf(ctrlSrc, ['session: "ctrl_clean"'])})`,
    `  const step_1 = await ch.step(${tgt(mutEx)}, ${optsOf(mutEx, ['hopId: "step_1"', `entityId: ${JSON.stringify(entityId)}`, `claimedDelta: ${JSON.stringify(`${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]}`)}`])})`,
    `  const step_2 = await ch.step(${tgt(termEx)}, ${optsOf(termEx, ['hopId: "step_2"', `claimedDelta: ${JSON.stringify(`${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}`)}`])})`,
    `  ch.stateTransition({ fromHopId: "step_1", toHopId: "step_2", entityId: ${JSON.stringify(entityId)}, ablationExchange: ctrl })`,
    `  const proof = await ch.prove({ terminalHopId: "step_2", terminalExchange: step_2, control: ctrl, claimedImpact: ${JSON.stringify(impact)} })`,
    `  return ctx.result({ title: ${JSON.stringify(title.slice(0, 300))}, severity: "high", description: proof.reason || ${JSON.stringify(impact)} })`,
    '}',
  ].join('\n')
}

/**
 * Pre-compile persona-origin scoping for one verify_chain trace (broker `originAllowlist` semantics):
 * - a hop principal outside its origin's allowlist fails fast with {@link V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST} (no Docker
 *   boot that is guaranteed to exit 1 with zero claims) unless the recorded exchange proves the step works anonymously;
 * - recorded exchanges never carry a persona their origin does not admit (stripped to anonymous);
 * - the compiler's attacker pool keeps only personas admitted on the terminal origin.
 */
function scopeV9TraceInputs(p: {
  draft: CompiledReplayDraft; matched: { exchangeIds: string[]; terminalExchangeId?: string }
  compileExchanges: RecordedRequestExchange[]; allowedPersonas: string[]; scopes: V9PersonaOriginScopes | undefined
}): { compileExchanges: RecordedRequestExchange[]; allowedPersonas: string[] } | { reason: string } {
  const { draft, matched, scopes } = p
  if (!scopes || scopes.size === 0) return { compileExchanges: p.compileExchanges, allowedPersonas: p.allowedPersonas }
  const byId = new Map(p.compileExchanges.map(ex => [ex.exchangeId, ex] as const))
  const used = new Set([...matched.exchangeIds, ...(matched.terminalExchangeId ? [matched.terminalExchangeId] : [])])
  for (const hop of draft.hops) {
    if (!used.has(hop.exchangeId) || v9PersonaAdmitsOrigin(scopes, hop.personaId, hop.origin)) continue
    const rec = byId.get(hop.exchangeId)
    const worksAnonymously = rec !== undefined && !isNamedPersona(rec.persona) && rec.status >= 200 && rec.status < 400
    if (!worksAnonymously) return { reason: originPolicyReason(hop.personaId!, hop.origin, scopes) }
  }
  const compileExchanges = p.compileExchanges.map(ex => {
    if (v9PersonaAdmitsOrigin(scopes, ex.persona, ex.origin)) return ex
    const { persona: _dropped, ...anon } = ex
    return anon
  })
  return { compileExchanges, allowedPersonas: p.allowedPersonas.filter(h => v9PersonaAdmitsOrigin(scopes, h, draft.terminal.origin)) }
}

export function compileV9TraceScript(params: {
  draft: CompiledReplayDraft
  matched: { exchangeIds: string[]; terminalExchangeId?: string; controlExchangeId?: string; readbackExchangeId?: string }
  vulnClass: string
  compileExchanges: RecordedRequestExchange[]
  readbackExchangeId?: string
  allowedPersonas: string[]
  personaMetadata: readonly PersonaMetadataInput[]
  /** Grant persona -> broker `originAllowlist`; when set, no request is ever bound to a persona its origin does not admit. */
  personaOriginScopes?: V9PersonaOriginScopes
}): { script?: string; reason?: string } {
  const { draft, matched, vulnClass, readbackExchangeId, personaMetadata, personaOriginScopes: scopes } = params
  const termOrigin = draft.terminal.origin, admitsTerm = (p?: string): p is string => isNamedPersona(p) && v9PersonaAdmitsOrigin(scopes, p, termOrigin)
  const scoped = scopeV9TraceInputs({ draft, matched, compileExchanges: params.compileExchanges, allowedPersonas: params.allowedPersonas, scopes })
  if ('reason' in scoped) return { reason: scoped.reason }
  const { compileExchanges, allowedPersonas } = scoped
  const guard = (raw: string): string => scopeV9ScriptPersonas(raw, termOrigin, scopes).script
  const byId = new Map(compileExchanges.map(ex => [ex.exchangeId, ex] as const))
  const termHop = draft.hops[draft.hops.length - 1]
  const termUsesCap = (termHop?.consumedCapabilities.length ?? 0) > 0
  let effAttacker = (!termUsesCap && admitsTerm(termHop?.personaId))
    ? termHop.personaId
    : ([...draft.hops].reverse().find(h => admitsTerm(h.personaId))?.personaId
      ?? (admitsTerm(draft.control.request.personaId) ? draft.control.request.personaId : undefined))
  let curIds = [...matched.exchangeIds], ctrlExId = matched.controlExchangeId, resetCtrl = false
  const terminalId = matched.terminalExchangeId ?? curIds[curIds.length - 1]
  const title = `v9 ${vulnClass} on ${draft.terminal.method} ${draft.terminal.path}`
  const reproNotes = `Verified ${vulnClass} differential boundary on ${draft.terminal.origin} ${draft.terminal.method} ${draft.terminal.path} across ${draft.hops.length} causal hop(s).`

  for (let iter = 0; iter < Math.min(8, matched.exchangeIds.length + 2); iter += 1) {
    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title, reproNotes, vulnClass,
        ...(vulnClass === 'economic_conservation' ? { oracleFamily: 'economic_conservation' } : vulnClass === 'temporal_revocation' ? { oracleFamily: 'temporal_revocation' } : {}),
        exchangeIds: curIds, ...(effAttacker ? { attackerPersona: effAttacker } : {}),
        ...(terminalId ? { terminalExchangeId: terminalId } : {}), ...(ctrlExId ? { controlExchangeId: ctrlExId } : {}),
        ...(readbackExchangeId ? { readbackExchangeId } : {}),
      },
      exchanges: compileExchanges, allowedPersonas, personaMetadata, runOrigin: draft.terminal.origin,
    })
    if (!compiled.ok || !compiled.script) return { reason: `compile: ${compiled.uncompilableReasons.join('; ') || 'failed'}` }
    const script = guard(compiled.script)
    const prunedIds = new Set<string>()
    for (const w of compiled.warnings) { const m = PRUNED_EX_RE.exec(w); if (m?.[1]) prunedIds.add(m[1]) }
    const surviving = curIds.filter(id => !prunedIds.has(id) && id !== ctrlExId && id !== readbackExchangeId).map(id => byId.get(id)).filter((e): e is RecordedRequestExchange => Boolean(e))
    const stepMeta = new Map<number, { persona?: string; hasCap: boolean }>()
    for (const m of script.matchAll(STEP_LINE_RE)) {
      const idx = Number(m[1]), line = m[0]
      stepMeta.set(idx, { persona: AS_FIELD_RE.exec(line)?.[1], hasCap: line.includes('capability:') })
    }

    // 1) Reject unverifiable synthetic `cache:*` state transitions (actor discontinuity or read-only GET -> GET).
    let dropId: string | undefined
    for (const m of script.matchAll(CACHE_ST_EDGE_RE)) {
      const a = Number(m[1]), b = Number(m[2]), exA = surviving[a - 1], exB = surviving[b - 1]
      if (!exA || !exB || exA.exchangeId === terminalId) continue
      const pA = (stepMeta.get(a)?.persona ?? exA.persona ?? '').trim().toLowerCase()
      const pB = (stepMeta.get(b)?.persona ?? exB.persona ?? '').trim().toLowerCase()
      const bothRead = READ_ONLY_METHODS.has(exA.method.toUpperCase()) && READ_ONLY_METHODS.has(exB.method.toUpperCase())
      if (pA !== pB || bothRead) { dropId = exA.exchangeId; break }
    }
    // 2) Reject non-binding-leaf plain-slug `valueDigest: await _sha256(v_N)` edges (fails kernel isBindingLeafToken).
    if (!dropId) {
      for (const m of script.matchAll(DIGEST_EDGE_RE)) {
        const a = Number(m[1]), b = Number(m[2]), exA = surviving[a - 1]
        if (!exA || exA.exchangeId === terminalId) continue
        const binding = compiled.inferredBindings.find(ib => ib.fromStep === a && ib.toStep === b && ib.kind === 'var')
        if (!binding) continue
        const srcJson = exA.responseJson ?? tryJson(exA.responseBody)
        const val = readJsonDotPath(srcJson, binding.selector)
        if (typeof val === 'string' && !isKernelBindingLeaf(val)) { dropId = exA.exchangeId; break }
      }
    }
    if (dropId && curIds.length > 1) { curIds = curIds.filter(id => id !== dropId); continue }

    // 3) Enforce same-actor ablation control parity on state_transition_binding edges.
    if (!resetCtrl && script.includes('ch.stateTransition(')) {
      const ctrlPersona = (AS_FIELD_RE.exec(CTRL_LINE_RE.exec(script)?.[0] ?? '')?.[1] ?? '').trim().toLowerCase()
      let targetPersona: string | undefined
      for (const m of script.matchAll(ST_EDGE_TO_RE)) {
        const b = Number(m[2]), metaB = stepMeta.get(b)
        const pB = metaB?.persona?.trim()
        if (pB && !metaB?.hasCap && isNamedPersona(pB) && pB.toLowerCase() !== ctrlPersona) { targetPersona = pB; break }
      }
      if (targetPersona) { resetCtrl = true; ctrlExId = undefined; effAttacker = targetPersona; continue }
    }

    // 4) Preserve same-actor mutating prerequisite pruned when no shared path ID exists (e.g. role PATCH -> protected GET).
    if (!script.includes('ch.stateTransition(') && prunedIds.size > 0 && terminalId) {
      const termEx = byId.get(terminalId)
      const termP = termEx?.persona?.trim()
      if (termEx && isNamedPersona(termP) && !termUsesCap) {
        const mutEx = curIds
          .filter(id => prunedIds.has(id) && id !== terminalId)
          .map(id => byId.get(id))
          .find((ex): ex is RecordedRequestExchange => Boolean(
            ex && MUTATION_METHODS.has(ex.method.toUpperCase()) && ex.status >= 200 && ex.status < 300
            && ex.persona?.trim().toLowerCase() === termP.toLowerCase() && ex.timestampMs <= termEx.timestampMs,
          ))
        if (mutEx) {
          const ctrlEx = ctrlExId ? byId.get(ctrlExId) : undefined
          const safeCtrl = ctrlEx && ctrlEx.persona?.trim().toLowerCase() === termP.toLowerCase() ? ctrlEx : undefined
          return { script: guard(buildSameActorStateTransitionScript({ mutEx, termEx, ...(safeCtrl ? { ctrlEx: safeCtrl } : {}), vulnClass, persona: termP, runOrigin: draft.terminal.origin, title })) }
        }
      }
    }
    return { script }
  }
  return { reason: 'compile: exceeded sanitization iterations' }
}

const normalizeMethod = (raw?: string): HttpMethod => { const u = (raw ?? 'GET').trim().toUpperCase(); return (VALID_METHODS.has(u) ? u : 'GET') as HttpMethod }

function tryJson(raw?: string): unknown {
  const t = raw?.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try { return JSON.parse(t) } catch { return undefined }
}

function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const raw = typeof path === 'string' ? path.trim() : ''
  const base = raw.length === 0 ? '/' : (raw.startsWith('/') ? raw : `/${raw}`)
  if (base.startsWith('//')) throw new TypeError(`Invalid protocol-relative path: ${base.slice(0, 80)}`)
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local')
  for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v))
  return `${u.pathname}${u.search}`
}

function effectiveDurationMs(run: Run, fallbackMaxMs: number): number {
  const cap = Number((run as { maxDurationMs?: number }).maxDurationMs)
  return Number.isFinite(cap) && cap > 0 ? cap : (Number.isFinite(fallbackMaxMs) && fallbackMaxMs > 0 ? fallbackMaxMs : 30 * 60_000)
}

/** Clamp run turn budget (`workerMaxTurns`) into a balanced per-asset Option 7 turn allowance [18, 28]. */
function computeV9MaxTurnsPerBranch(run: Run): number {
  const raw = Number((run as { config?: { workerMaxTurns?: number } }).config?.workerMaxTurns ?? run.workerMaxTurns)
  return Math.max(18, Math.min(28, Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 24))
}

/** Reserve a 15s graceful shutdown margin when run duration >= 30s so Option 7 completes before external stop timers fire. */
export function computeV9DeadlineMs(startedAt: number, maxDurationMs: number): number {
  const effective = Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : 30 * 60_000
  return startedAt + (effective >= 30_000 ? Math.max(10_000, effective - 15_000) : effective)
}

function stripNamedSecrets(text: string, secrets: readonly NamedSecret[]): string {
  let out = text
  for (const s of secrets) if (s.value.length >= 6 && out.includes(s.value)) out = out.split(s.value).join(s.placeholder)
  return out
}

function checkRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): V9TerminationReason | null {
  if (host.signal.aborted) return (metrics.terminationReason = 'aborted')
  if (Date.now() >= deadlineMs) return (metrics.terminationReason = 'timed_out')
  if (host.storage.checkBudgetExceeded(runId)) return (metrics.terminationReason = 'budget_exhausted')
  return null
}

function assertRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): void {
  const reason = checkRunLimit(host, runId, metrics, deadlineMs)
  if (reason === 'budget_exhausted') throw new BudgetExceededError('Run spend or request budget exceeded.')
  if (reason === 'timed_out') throw new Error('Run duration limit reached.')
  if (reason === 'aborted') throw new Error('Run aborted.')
}

/** Resolve the mounted white-box repository directory for a project, if present. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try {
    const dir = projectReposDir(storage.directory, projectId)
    const mounted = listMountedRepos(dir)
    if (mounted.length === 0) return null
    if (mounted.length === 1) {
      const rel = mounted[0]!.startsWith('/repos/') ? mounted[0]!.slice('/repos/'.length) : mounted[0]!
      return join(dir, rel)
    }
    return dir
  } catch { return null }
}

function extractOpenApiSpecRoutes(storage: Store, run: Run, approvedOrigins: readonly string[]): GridRoute[] {
  const out: GridRoute[] = []
  let specs: ReturnType<Store['listProjectSpecsFull']> = []
  try { specs = storage.listProjectSpecsFull(run.projectId) } catch { return out }
  for (const spec of specs) {
    const parsed = tryJson(spec.content)
    const paths = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as { paths?: unknown }).paths : null
    const origin = (spec.origin && approvedOrigins.includes(spec.origin) ? spec.origin : approvedOrigins[0])?.toLowerCase()
    if (!origin || !paths || typeof paths !== 'object' || Array.isArray(paths)) continue
    for (const [pathTemplate, ops] of Object.entries(paths as Record<string, unknown>)) {
      if (!pathTemplate.startsWith('/') || !ops || typeof ops !== 'object' || Array.isArray(ops)) continue
      for (const verb of Object.keys(ops as Record<string, unknown>)) {
        const method = verb.toUpperCase()
        if (VALID_METHODS.has(method)) out.push({ routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true })
      }
    }
  }
  return out
}

/** Seed ProxyGrid routes from discovered storage endpoints, OpenAPI specs, and approved origins. */
export function bootstrapV9Routes(storage: Store, run: Run): GridRoute[] {
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const seen = new Set<string>()
  const routes: GridRoute[] = []
  const add = (r: GridRoute): void => { if (!seen.has(r.routeKey)) { seen.add(r.routeKey); routes.push(r) } }
  for (const ep of storage.listEndpoints(run.id, { limit: 400 })) {
    const origin = ep.origin.toLowerCase(), method = ep.method.toUpperCase()
    add({ routeKey: `${origin} ${method} ${ep.pathTemplate}`, origin, method, pathTemplate: ep.pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true })
  }
  for (const r of extractOpenApiSpecRoutes(storage, run, approvedOrigins)) add(r)
  const covered = new Set(routes.map(r => r.origin))
  for (const rawOrigin of approvedOrigins) {
    const origin = rawOrigin.toLowerCase()
    if (!covered.has(origin)) add({ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true })
  }
  return routes
}

function mapPrivilegeTier(p: ResolvedPersona, elevated: boolean, multiTenant: boolean): GridPrincipal['privilegeTier'] {
  const handle = p.handle.trim().toLowerCase()
  if (handle === 'anon' || handle === 'anonymous') return 'anon'
  if (multiTenant && !elevated) return 'low'
  return (p.privilege === 'admin' || p.privilege === 'owner' || elevated) ? 'high' : 'low'
}

function bootstrapV9Personas(host: V9LiveSeamHost, run: Run, assignmentId: string): {
  personas: Map<string, ResolvedPersona>; principals: GridPrincipal[]; scopePolicy: PrincipalScopePolicy
  secrets: NamedSecret[]; disposeClones: () => void
} {
  const resolved = resolveRunPersonas(host.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
  custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>(
    [...resolved.entries()].map(([handle, persona]) => {
      let usedUnscoped = false
      const cloned = cloneWorkerPersona(
        persona, assignmentId,
        (h, wid) => {
          const scoped = host.personaAuth.cloneSession(h, wid, run.id)
          if (scoped) return scoped
          const fb = host.personaAuth.cloneSession(h, wid)
          if (fb && !fb.runId) { usedUnscoped = true; return fb }
          fb?.dispose(); return null
        },
        h => host.personaAuth.sessions.session(h, run.id) ?? (usedUnscoped ? host.personaAuth.sessions.session(h) : null),
        run.id,
      )
      if (!cloned) return [handle, persona] as const
      clones.push(cloned.clone)
      return [handle, cloned.persona] as const
    }),
  )
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    return { id: p.handle, tenantId: p.tenantRef?.trim() || cls.tenants[0] || 'unresolved', role: p.roleLabel?.trim() || p.privilege || 'member', privilegeTier: mapPrivilegeTier(p, cls.elevated, cls.multiTenant), authState: cls.revokedStale ? 'revoked' : 'active', multiTenant: cls.multiTenant, ...v9PersonaOriginScope(p) }
  })
  const hasAnon = authPrincipals.some(p => { const id = p.id.toLowerCase(); return id === 'anon' || id === 'anonymous' })
  const principals: GridPrincipal[] = hasAnon ? authPrincipals : [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }, ...authPrincipals]
  const nonAdminAuthIds = authPrincipals.filter(p => p.authState === 'revoked' || p.multiTenant || p.privilegeTier !== 'high').map(p => p.id)
  const allowedPrincipalIds = [...new Set(['anon', 'anonymous', ...(nonAdminAuthIds.length > 0 ? nonAdminAuthIds : authPrincipals.map(p => p.id))])]
  return {
    personas, principals,
    scopePolicy: { allowedPrincipalIds, policyName: 'v9-live-run-scope', stage: 'option7' },
    secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody),
    disposeClones: () => { for (const c of clones) c.dispose() },
  }
}

interface V9EgressCtx {
  readonly host: V9LiveSeamHost; readonly run: Run; readonly assignmentId: string; readonly grant: Grant; readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics; readonly recordedExchanges: RecordedRequestExchange[]; readonly deadlineMs: number; readonly breaker: HostTimeoutBreaker }

/** Engine request -> broker request (persona injection by the broker; raw bytes only via the host-only hook). */
function toBrokerRequest(e: V9EgressCtx, req: EngineHttpRequest, onRaw: (raw: RawResponseCapture) => void, timeoutMs?: number): { brokerReq: BrokerHttpRequest; usePersona: boolean } {
  const usePersona = Boolean(req.principalId && !req.capabilityId && e.grant.personas?.has(req.principalId))
  const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !usePersona || !PERSONA_OWNED_HEADERS.has(k.toLowerCase())))
  assertV9BrokerAdmissible(e.grant.personas, req.origin, usePersona ? req.principalId : undefined, headers)
  return { usePersona, brokerReq: {
    origin: req.origin, method: normalizeMethod(req.method), pathAndQuery: buildPathAndQuery(req.path, req.query), headers, ...(req.body !== undefined ? { body: req.body } : {}),
    ...(usePersona && req.principalId ? { persona: req.principalId } : {}), ...(timeoutMs !== undefined && timeoutMs > 0 ? { timeoutMs } : {}),
    runId: e.run.id, assignmentId: e.assignmentId, scopeRevision: e.run.scopeRevision, secrets: e.secrets, onRawResponse: onRaw,
  } }
}

/** Persist one broker exchange; the engine-visible response carries ONLY broker-redacted body/headers. */
function recordV9Exchange(e: V9EgressCtx, req: EngineHttpRequest, usePersona: boolean, res: BrokerExchangeResult, raw: RawResponseCapture | null): EngineHttpResponse {
  const { host, run, assignmentId, secrets } = e; e.metrics.probesSent += 1
  const saved = host.storage.recordExchange({
    runId: run.id, assignmentId, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery,
    personaHandle: res.personaHandle ?? req.principalId ?? null, status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets,
  })
  host.storage.noteEndpointProbe({ runId: run.id, scopeRevision: run.scopeRevision, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, testedClass: 'v9_option7', source: 'surface_probe', status: res.status })
  // Host-only kernel trace keeps the raw capture (never model-visible); minting reads it via attachRawCapture.
  const traceBody = raw?.body ?? res.body, traceHeaders = { ...(raw?.headers ?? res.respHeaders) }
  const reqJson = hasDuplicateJsonKey(req.body) ? undefined : tryJson(req.body), respJson = tryJson(traceBody)
  const mergedReqHeaders = Object.fromEntries([...Object.entries(res.reqHeaders), ...Object.entries(req.headers)].map(([k, v]) => [k.toLowerCase(), v]))
  e.recordedExchanges.push({
    exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, ...(usePersona && req.principalId ? { persona: req.principalId } : {}), requestHeaders: mergedReqHeaders,
    ...(req.body !== undefined ? { requestBody: req.body } : {}), ...(reqJson !== undefined ? { requestJson: reqJson } : {}), status: res.status, mediaType: res.mediaType,
    responseHeaders: traceHeaders, responseBody: traceBody, ...(respJson !== undefined ? { responseJson: respJson } : {}), timestampMs: Date.now() })
  return attachRawCapture({ status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: stripNamedSecrets(res.body, secrets), durationMs: res.durationMs,
    stateMutated: MUTATION_METHODS.has(res.method.toUpperCase()) && res.status >= 200 && res.status < 300 }, raw)
}

/** Per-host timeout breaker around one live send (fail fast on quarantine; ONE `host.quarantined` event per trip). */
const viaHostBreaker = <T>(e: V9EgressCtx, origin: string, send: () => Promise<T>): Promise<T> => sendThroughHostBreaker(e.breaker, origin, { aborted: () => e.host.signal.aborted,
  emitQuarantined: (msg, detail) => { try { e.host.storage.event(e.run.id, 'host.quarantined', msg, { assignmentId: e.assignmentId, ...detail }) } catch { /* ignore if closed */ } } }, send)

const createV9BrokerTransport = (e: V9EgressCtx): Option7HttpTransport => async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
  assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
  let raw: RawResponseCapture | null = null
  const { brokerReq, usePersona } = toBrokerRequest(e, req, r => { raw = r }, e.breaker.requestTimeoutMs)
  const res = await viaHostBreaker(e, req.origin, () => e.host.broker.executeHttp(brokerReq, e.grant, e.host.signal))
  return recordV9Exchange(e, req, usePersona, res, raw)
}

/** Synchronized burst through broker `executeRaceBurst` (kill switch, scope, tier/approval, rps, audit) + up-front request-budget charge. */
const createV9BrokerRaceTransport = (e: V9EgressCtx): Option7RaceTransport => async req => {
  assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
  const fresh = e.host.storage.run(e.run.id)
  if (fresh.budgetRequests > 0 && fresh.spentRequests + req.count > fresh.budgetRequests) throw new BrokerDenied(`race_burst of ${req.count} request(s) would exceed the run request budget (${fresh.spentRequests}/${fresh.budgetRequests}).`)
  const raws: Array<RawResponseCapture | null> = Array.from({ length: req.count }, () => null)
  const built = raws.map((_, i) => toBrokerRequest(e, req, r => { raws[i] = r }, req.timeoutMs ?? e.breaker.requestTimeoutMs))
  const { results } = await viaHostBreaker(e, req.origin, () => e.host.broker.executeRaceBurst(built.map(b => b.brokerReq), e.grant, e.host.signal))
  return results.map((res, i) => recordV9Exchange(e, req, built[i]?.usePersona ?? false, res, raws[i] ?? null))
}

function makeLocalVerifyBackend(base: WorkerBackend | undefined, allowLocalLab: boolean): WorkerBackend | null {
  if (!allowLocalLab || process.env.KOVO_ALLOW_LOCAL_LAB !== '1') return base ?? null
  const emptyAst = (r: { engine: 'opengrep' | 'ast-grep'; repo: string; file: string; startLine: number; endLine: number }) =>
    ({ verified: false, engine: r.engine, repo: r.repo, file: r.file, startLine: r.startLine, endLine: r.endLine, matchedLines: [] as number[], codeExcerpt: '', matchCount: 0, durationMs: 1 })
  return {
    run: (job, sig, opts) => base ? base.run(job, sig, opts) : Promise.resolve({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
    async openSession(assignmentId, signal, opts) {
      const inner = base ? await base.openSession(assignmentId, signal, opts) : null
      if (inner?.verifyScript) return inner
      const mountDir = opts?.rpcMountDir?.trim()
      return {
        stage: inner ? inner.stage.bind(inner) : (async n => `/evidence/${n}`),
        exec: inner ? inner.exec.bind(inner) : (async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} })),
        analyze: inner ? inner.analyze.bind(inner) : (async () => ({ ok: true })),
        sast: inner ? inner.sast.bind(inner) : (async r => ({ repo: r.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 })),
        runScript: inner ? inner.runScript.bind(inner) : (async r => ({ runtime: r.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false })),
        verifyStaticAst: inner ? inner.verifyStaticAst.bind(inner) : (async r => emptyAst(r)),
        ...(mountDir ? {
          verifyScript: async (req: VerifyScriptRequest, opSignal: AbortSignal): Promise<VerifyScriptResult> => {
            const exec = await runCandidateLocally(
              { name: `${assignmentId}-v9.ts`, runtime: 'ts', code: req.code, ...(req.title ? { title: req.title } : {}) },
              { socketPath: join(mountDir, VERIFY_RPC_SOCKET_NAME), tokenPath: join(mountDir, VERIFY_RPC_TOKEN_NAME), contextPath: join(mountDir, VERIFY_RPC_CONTEXT_NAME), nonce: req.nonce, sdkDir: SDK_DIR, timeoutMs: req.timeoutMs ?? 60_000, signal: opSignal },
            )
            return { runtime: 'ts', exitCode: exec.exitCode, result: exec.result, stdout: exec.stdout, stderr: exec.stderr, durationMs: exec.durationMs, timedOut: exec.timedOut === true }
          },
        } : {}),
        close: inner ? inner.close.bind(inner) : (async () => undefined),
      }
    },
    verifyStaticAst: (id, req, sig) => base ? base.verifyStaticAst(id, req, sig) : Promise.resolve(emptyAst(req)),
  }
}

function vulnClassForInvariant(invariant: SecurityInvariant, draft: CompiledReplayDraft, isMultiTenantActor: boolean): string {
  if (draft.causalEdges.some(e => e.kind === 'derived_crypto_binding')) return 'webhook_forgery'
  if ((invariant.kind === 'tenant_isolation' || (invariant.kind === 'privilege_boundary' && draft.hops.length >= 2)) && isMultiTenantActor) return 'cross_tenant_data_access'
  if (invariant.kind === 'state_conservation') return 'economic_conservation'
  if (invariant.kind === 'credential_revocation') return 'temporal_revocation'
  if (invariant.kind === 'trust_boundary_forgery') return 'cryptographic_scope_replay'
  return draft.terminal.impactTier === 'privileged_state_mutation' ? 'privilege_escalation' : 'broken_access_control'
}

function persistConfirmedKernelFinding(input: {
  storage: Store; run: Run; assignment: Assignment; draft: CompiledReplayDraft; vulnClass: string
  reason: string; script: string; receiptRow: ReplayProofReceiptRow; exchangeIds: string[]; secrets: readonly NamedSecret[]
}): string {
  const { storage, run, assignment, draft, vulnClass, reason, script, receiptRow, exchangeIds, secrets } = input
  const origin = draft.terminal.origin
  const asset = run.candidates.find(c => c.origin.toLowerCase() === origin.toLowerCase()) ?? run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]!
  const findingId = randomUUID()
  const attribution = agentProofAttribution(vulnClass)
  const artifact = storage.addArtifact(
    run, assignment, 'replay', `v9 kernel-verified · ${draft.terminal.method} ${draft.terminal.path}`,
    JSON.stringify({ vulnClass, terminal: draft.terminal, causalEdges: draft.causalEdges, receipt: receiptRow, exchangeIds }, null, 2),
    `v9-verify:${findingId}`, secrets,
  )
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: createHash('sha256').update(script).digest('hex'), artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now(),
  }
  const origins = [...new Set([origin, ...draft.hops.map(h => h.origin)])]
  const specRow = storage.createReplaySpec(run, assignment, findingId, draft.replaySpec, origins, { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord })
  const finding: Finding = {
    id: findingId, origin, title: `${attribution.label} on ${draft.terminal.method} ${draft.terminal.path}`.slice(0, 200),
    status: 'confirmed', severity: draft.terminal.impactTier === 'privileged_state_mutation' ? 'high' : 'medium',
    reason: redact(reason, secrets), remediation: attribution.remediation, impact: attribution.impact,
    recheck: 'Re-run the persisted verification proof and re-validate its receipt.',
    category: attribution.category, cwe: attribution.cwe, confidence: 'high',
    verification: `ProofReceipt verified by confirmation kernel · ${reason.slice(0, 180)}`,
    verificationTier: 'runtime_confirmed', findingKind: draft.hops.length >= 2 ? 'multi_step_chain' : undefined,
    replaySpecId: specRow.id, exchangeIds: [...new Set(exchangeIds)].slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  storage.upsertChainFinding(run, asset.id, finding, specRow.id, origins)
  return findingId
}

function toSingleReceiptRow(
  r: { vulnClass: string; target: ReplayProofReceiptRow['receipt']['target']; exchangeIds: string[]; oobEventIds: string[]; browserTraceIds: string[]; claimedDelta: string },
  v: { confirmed: boolean; vulnClass: string; rule: string; reason: string; observed: string; expected: string },
): ReplayProofReceiptRow {
  return { receipt: { vulnClass: r.vulnClass, target: r.target, exchangeIds: r.exchangeIds, oobEventIds: r.oobEventIds, browserTraceIds: r.browserTraceIds, claimedDelta: r.claimedDelta }, verification: { confirmed: v.confirmed, vulnClass: v.vulnClass, rule: v.rule, reason: v.reason, observed: v.observed, expected: v.expected } }
}

function createV9KernelVerifier(
  host: V9LiveSeamHost, run: Run, assignment: Assignment, grant: Grant, secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics, recordedExchanges: RecordedRequestExchange[],
): Option7Verifier {
  const project = host.storage.project(run.projectId)
  const verifyBackend = makeLocalVerifyBackend(host.backend, project.environment === 'local-lab')
  const targetOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const personaMetadata: PersonaMetadataInput[] = [...(grant.personas?.values() ?? [])].map(p => ({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef }))
  const compositeOpts = buildCompositeVerifyOptionsFromGrant(grant)
  const allowedPersonas: string[] = [...new Set([...(compositeOpts?.attackerPersonas ?? [...(grant.personas?.keys() ?? [])]), ...(compositeOpts?.dualTenantAbacPersonas ?? [])])]
  const personaOriginScopes = v9PersonaOriginScopesFromGrant(grant)

  return async ({ draft, asset, invariant }) => {
    const actorHandle = draft.hops[draft.hops.length - 1]?.personaId
    const actorMeta = personaMetadata.find(p => p.handle === actorHandle)
    const isMultiTenant = actorMeta ? classifyPersonaMetadata(actorMeta).multiTenant : false
    let vulnClass = vulnClassForInvariant(invariant, draft, isMultiTenant)
    const matched = matchHostExchangeIds(draft, recordedExchanges, vulnClass)
    if (vulnClass === 'temporal_revocation' && !matched.revocationExchangeId) {
      vulnClass = draft.terminal.impactTier === 'privileged_state_mutation' ? 'privilege_escalation' : 'broken_access_control'
    }
    let scriptReason: string | undefined
    const clean = (raw?: string): string | undefined => (raw ? redact(raw, secrets).slice(0, 240) : undefined)
    const finish = (verified: boolean, rawReason: string, evidence?: Record<string, string | number | boolean>) => {
      const cleanReason = clean(rawReason) ?? 'no confirmed receipt', sReason = clean(scriptReason)
      const terminalExchangeId = matched.terminalExchangeId ?? draft.terminal.exchangeId
      try {
        host.storage.event(run.id, 'v9.option7.verify_result', `v9 verify_chain ${verified ? 'confirmed' : 'rejected'} on ${asset.assetId}: ${cleanReason}`, {
          assetId: asset.assetId, terminalExchangeId, verified, reason: cleanReason,
          ...(sReason ? { scriptReason: sReason } : {}),
          invariant: invariant.kind, hopCount: draft.hops.length,
        })
      } catch { /* ignore */ }
      return {
        verified,
        reason: verified ? rawReason : `Confirmation kernel rejected candidate draft (${cleanReason}).`,
        ...(sReason ? { scriptReason: sReason } : {}),
        ...(evidence ? { evidence } : {}),
      }
    }

    if (verifyBackend && recordedExchanges.length > 0 && matched.exchangeIds.length > 0) {
      const termAllowedPersonas = allowedPersonas.filter(h => v9PersonaAdmitsOrigin(personaOriginScopes, h, draft.terminal.origin))
      const derivedRaw = buildDerivedCryptoVerifyScript({ draft, recordedExchanges, matchedExchangeIds: matched.exchangeIds, controlExchangeId: matched.controlExchangeId, vulnClass, allowedPersonas: termAllowedPersonas })
      const derivedScript = derivedRaw ? scopeV9ScriptPersonas(derivedRaw, draft.terminal.origin, personaOriginScopes).script : null
      const termHopP = draft.hops[draft.hops.length - 1]?.personaId
      const attackerPersona = isNamedPersona(termHopP) ? termHopP : [...draft.hops].reverse().find(h => isNamedPersona(h.personaId))?.personaId
      let compileExchanges = recordedExchanges, readbackExchangeId = matched.readbackExchangeId
      if (!derivedScript && vulnClass === 'economic_conservation' && !readbackExchangeId) {
        const rbReq = draft.terminal.readbacks.postMutation?.request ?? draft.terminal.readbacks.preMutation?.request
        if (rbReq) {
          const existingRb = recordedExchanges.find(ex => ex.origin.toLowerCase() === rbReq.origin.toLowerCase() && ex.method.toUpperCase() === rbReq.method.toUpperCase() && ex.pathAndQuery.split('?')[0] === rbReq.path.split('?')[0] && ex.status >= 200 && ex.status < 300)
          if (existingRb) {
            readbackExchangeId = existingRb.exchangeId
          } else {
            readbackExchangeId = `v9-synth-rb-${randomUUID().slice(0, 8)}`
            compileExchanges = [...recordedExchanges, { exchangeId: readbackExchangeId, origin: rbReq.origin, method: rbReq.method, pathAndQuery: rbReq.path, ...(rbReq.personaId ?? attackerPersona ? { persona: rbReq.personaId ?? attackerPersona } : {}), status: 200, timestampMs: Date.now() }]
          }
        }
      }
      const compiled = derivedScript ? null : compileV9TraceScript({
        draft, matched, vulnClass, compileExchanges,
        ...(readbackExchangeId ? { readbackExchangeId } : {}),
        allowedPersonas, personaMetadata, personaOriginScopes,
      })
      const script = derivedScript ?? compiled?.script
      if (!script) scriptReason = compiled?.reason ?? 'compile: failed'
      else {
        try {
          const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
          const orderedOrigins = [draft.terminal.origin, ...targetOrigins.filter(o => o.toLowerCase() !== draft.terminal.origin.toLowerCase())]
          const proof = await runAgentScriptProof({
            script, runtime: 'ts', title: `v9 ${vulnClass}`, broker: host.broker, grant, backend: verifyBackend,
            runId: run.id, assignmentId: assignment.id, targetOrigins: orderedOrigins, signal: host.signal, canaryBroker: host.canaryBroker,
            capabilityVault: custody.vault, ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
          })
          const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
          const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
          if (proof.verdict.confirmed && (comp || single)) {
            const receiptRow = comp ? serializeCompositeProofReceiptRow(comp, single) : toSingleReceiptRow(single!.receipt, single!.verification)
            const reason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? 'Kernel confirmed.'
            const findingId = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, draft, vulnClass: comp?.receipt.terminalVulnClass ?? vulnClass, reason, script, receiptRow, exchangeIds: matched.exchangeIds, secrets })
            metrics.confirmedPersisted += 1; scriptReason = reason
            return finish(true, reason, { findingId, kernelConfirmed: true, composite: Boolean(comp) })
          }
          scriptReason = proof.compositeReceipt?.verification.reason ?? proof.receipt?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason
        } catch (err) {
          if (err instanceof BudgetExceededError || host.signal.aborted) throw err
          scriptReason = `script proof error: ${err instanceof Error ? err.message : String(err)}`
        }
      }
    } else scriptReason = !verifyBackend ? 'no verify backend' : recordedExchanges.length === 0 ? 'no recorded exchanges' : 'no matched host exchanges'

    // Single authoritative confirmation path: never bypass CompositeProofReceipt via legacy single-route floor recipes.
    return finish(false, scriptReason ?? 'no confirmed receipt')
  }
}

/** Build the complete live Option 7 v9 execution seam for an authorized `Execution` run. */
export function buildV9LiveSeam(host: V9LiveSeamHost, run: Run): V9Option7ExecutionSeam {
  const startedAt = Date.now(), maxDurationMs = effectiveDurationMs(run, host.maxDurationMs), deadlineMs = computeV9DeadlineMs(startedAt, maxDurationMs)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt, terminationReason: 'completed' }
  const pool = resolveProfilePoolForRole('tactical', host.profiles)
  if (pool.length === 0) return { storage: host.storage }
  markV9InvestigationPhase(host, run)

  const approvedOrigins = [...new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin.toLowerCase()))]
  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]
  const primaryOrigin = approvedOrigins[0] ?? primaryAsset?.origin ?? 'http://127.0.0.1'
  const assignment = host.storage.makeWorker(run, 'investigation', primaryAsset, 'Option 7 v9 Engine', 'Execute the v9 Option 7 dynamic asset triage, proxy grid, and confirmation-kernel verification sweep.')
  let releaseLiveClaim: (() => void) | null = null
  try { releaseLiveClaim = host.claimLiveAssignment?.(assignment) ?? null; if (releaseLiveClaim) host.storage.updateWorker(assignment.id, { status: 'running' }) } catch { /* ignore if closed */ }
  const { personas, principals, scopePolicy, secrets, disposeClones } = bootstrapV9Personas(host, run, assignment.id)
  const routes = bootstrapV9Routes(host.storage, run)
  const grant = buildV9Grant(host, run, assignment.id, personas, secrets)
  const recordedExchanges: RecordedRequestExchange[] = []
  const breaker = new HostTimeoutBreaker(host.hostTimeouts)
  try { seedV9BreakerFromPriorQuarantine(breaker, host.priorQuarantine?.(run) ?? [], approvedOrigins, (msg, detail) => host.storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail })) } catch { /* advisory */ }
  const egress: V9EgressCtx = { host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, deadlineMs, breaker }
  const v9Transport = createV9BrokerTransport(egress), v9RaceTransport = createV9BrokerRaceTransport(egress)
  const v9TurnDriver = createV9TurnDriver({
    storage: host.storage, signal: host.signal, run, pool, secrets, metrics, deadlineMs, maxDurationMs,
    ...(host.turnTimeouts ? { turnTimeouts: host.turnTimeouts } : {}),
    checkRunLimit: () => checkRunLimit(host, run.id, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(host, run.id, metrics, deadlineMs),
  })
  const v9Verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges)
  const v9RepoDir = resolveV9RepoDir(host.storage, run.projectId)

  const onFact = (fact: Option7FactRecord): void => {
    try {
      const origin = fact.origin.startsWith('http://') || fact.origin.startsWith('https://') ? fact.origin : primaryOrigin
      host.storage.addFact(run, assignment, { kind: fact.kind, origin, summary: fact.summary.slice(0, 320), ...(fact.data ? { data: fact.data } : {}), secrets })
    } catch { /* ignore if closed */ }
  }

  const finalizeRun = (result: Option7RunResult | null, failedError?: string): void => {
    try { disposeClones() } catch { /* ignore */ }
    try { host.personaAuth.stopRunRefreshers(run.id) } catch { /* ignore */ }
    const turns = result?.turnsExecuted ?? 0, hasProgress = metrics.probesSent > 0 || metrics.tokens > 0 || turns > 0
    const softStop = metrics.terminationReason === 'budget_exhausted' || metrics.terminationReason === 'timed_out'
    const markComplete = !failedError || softStop || hasProgress
    const outcome = !failedError ? `Option 7 v9 completed (${metrics.confirmedPersisted} confirmed finding(s), ${metrics.probesSent} probe(s), ${metrics.terminationReason}).`
      : markComplete ? `Option 7 v9 finished with partial progress (${metrics.confirmedPersisted} confirmed, ${metrics.probesSent} probe(s)): ${failedError.slice(0, 180)}` : failedError
    try {
      const existing = host.storage.worker(assignment.id)
      const alreadyTerminal = existing !== undefined && (existing.status === 'complete' || existing.status === 'failed' || existing.status === 'canceled')
      if (!alreadyTerminal) host.storage.updateWorker(assignment.id, { status: markComplete ? 'complete' : 'failed', lease: null, leaseExpiresAt: null, ...(turns > 0 ? { turnsUsed: turns } : {}), outcome })
      else if (turns > 0) host.storage.updateWorker(assignment.id, { turnsUsed: turns })
    } catch { /* ignore */ }
    try { releaseLiveClaim?.() } catch { /* ignore */ }
    try { recordV9OriginCoverage(host, run, assignment, breaker, secrets) } catch { /* ignore if closed */ }
    try {
      host.storage.transaction(() => {
        const fresh = host.storage.run(run.id)
        if (fresh.status !== 'running') return
        if (!markComplete) { host.storage.setStatus(fresh, 'failed'); host.storage.writeReport(host.storage.run(run.id), true); return }
        if (metrics.terminationReason === 'budget_exhausted') { host.storage.setStatus(fresh, 'budget_paused'); host.storage.writeReport(host.storage.run(run.id), true); return }
        host.storage.updateRun(run.id, { phase: 'complete' }); host.storage.setStatus(host.storage.run(run.id), 'complete'); host.storage.writeReport(host.storage.run(run.id), Boolean(failedError) || metrics.terminationReason !== 'completed')
      })
    } catch { /* ignore if closed */ }
  }
  return {
    storage: host.storage, v9TurnDriver, v9Transport, v9RaceTransport, v9Verifier, v9RepoDir, routes, allowedOrigins: approvedOrigins,
    maxTurnsPerBranch: computeV9MaxTurnsPerBranch(run), principals, principalScopePolicy: scopePolicy, signal: host.signal,
    deadlineMs,
    shouldStop: () => checkRunLimit(host, run.id, metrics, deadlineMs), onFact, getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - startedAt }),
    // Durable per-turn transcript in the worker's `agent-sessions/<sessionId>.sqlite` (opened/closed by `maybeRunV9Option7Engine`)
    // plus a live `turnsUsed` tick so the Workflow UI never shows "N turns ran, but no durable transcript was recorded".
    transcript: { directory: host.storage.directory, sessionId: assignment.sessionId, secrets },
    onTurn: record => { try { host.storage.updateWorker(assignment.id, { turnsUsed: record.turnsExecuted }) } catch { /* ignore if closed */ } },
    onComplete: result => finalizeRun(result), onError: err => finalizeRun(null, err instanceof Error ? err.message : String(err)),
  }
}
