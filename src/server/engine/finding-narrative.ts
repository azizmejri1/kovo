/**
 * Plain-English finding copy for v9 kernel-confirmed (composite / BOLA / access-control) findings, plus the
 * non-kernel display linkage that maps verify-transcript exchange IDs (`gx-*`) onto persisted `broker_exchanges` rows.
 *
 * Pure helpers (storage is injected as a callback). The kernel's own receipt/verification records are never altered:
 * the technical `CompositeProofReceipt` reason stays in `proofReceipt.verification.reason`, while the user-facing
 * `title` / `reason` / `impact` / `recheck` / `verification` describe what was sent, what came back, and why it matters.
 */
import { isAnonReplayPersona } from '../core/auth/replay-sentinel-header.ts'
import { isUnauthenticatedActor } from '../core/dedup/root-violation-edge.ts'
import { lookupVulnTaxonomy } from '../../vuln-taxonomy.ts'
import { redact, redactForExport, redactHeaders } from '../redact.ts'

/** Capitalize the first letter only (keeps acronyms such as "SQL" / "XFF" intact). */
export function sentenceCase(text: string): string {
  const t = text.trim()
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : t
}

/** Clamp `text` to `max` chars at a word boundary (never mid-token), appending an ellipsis when shortened. */
export function clampAtBoundary(text: string, max: number): string {
  const t = text.replace(/\s+/g, ' ').trim()
  if (t.length <= max) return t
  const cut = t.slice(0, Math.max(1, max - 1))
  const ws = cut.lastIndexOf(' ')
  return `${(ws >= max * 0.6 ? cut.slice(0, ws) : cut).replace(/[\s,;:(\-–>]+$/, '')}…`
}

const routeOf = (method: string, path: string): string => `${method.trim().toUpperCase()} ${(path.split('?')[0] ?? path) || '/'}`

/** Host-recorded verify-transcript exchange (structural subset of `VerifyTranscriptRecord` + body). */
export interface ReplayTranscriptExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly mediaType?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly body?: string | null
  readonly durationMs?: number | null
  readonly personaHandle?: string | null
  readonly sessionRole?: string | null
}

interface TranscriptRecordLike {
  readonly exchangeId: string
  readonly durationMs?: number
  readonly request?: { readonly origin: string; readonly method: string; readonly pathAndQuery: string; readonly headers?: Record<string, string>; readonly personaHandle?: string | null; readonly sessionRole?: string | null }
  readonly response?: { readonly status: number; readonly headers?: Record<string, string>; readonly mediaType?: string }
}

/** Flatten an agent-script proof's host transcript (records + host-signed entry bodies) into replay exchanges. */
export function replayTranscriptExchangesOf(proof: {
  readonly transcriptRecords?: readonly TranscriptRecordLike[] | null
  readonly hostTranscript?: { readonly entries?: readonly { readonly exchangeId: string; readonly step?: { readonly body?: string } }[] } | null
}): ReplayTranscriptExchange[] {
  const bodies = new Map((proof.hostTranscript?.entries ?? []).map(e => [e.exchangeId, typeof e.step?.body === 'string' ? e.step.body : undefined] as const))
  const out: ReplayTranscriptExchange[] = []
  for (const r of proof.transcriptRecords ?? []) {
    if (!r.request) continue // OOB / artifact-only records are not HTTP exchanges
    out.push({
      exchangeId: r.exchangeId, origin: r.request.origin, method: r.request.method, pathAndQuery: r.request.pathAndQuery,
      status: typeof r.response?.status === 'number' ? r.response.status : null, mediaType: r.response?.mediaType ?? null,
      requestHeaders: r.request.headers ?? null, responseHeaders: r.response?.headers ?? null, body: bodies.get(r.exchangeId) ?? null,
      durationMs: r.durationMs ?? null, personaHandle: r.request.personaHandle ?? null, sessionRole: r.request.sessionRole ?? null,
    })
  }
  return out
}

/**
 * Display linkage for verify-transcript IDs. Kernel receipts cite ephemeral `gx-*` transcript IDs that never exist in
 * `broker_exchanges`, so the UI rendered `— · — · —`. Each cited transcript exchange is persisted once via `persist`
 * (→ real `broker_exchanges` UUID) and the stored row's top-level `receipt.exchangeIds` is rewritten to those UUIDs
 * (control arms first, so the UI's [control, variant] pair is right). The original IDs are kept in
 * `transcriptExchangeIds` + `exchangeIdMap`; the nested kernel `compositeReceipt` record is left untouched.
 */
export function linkReceiptExchangeIds<T extends { receipt: { exchangeIds: string[] } }>(
  row: T,
  transcript: readonly ReplayTranscriptExchange[],
  persist: (ex: ReplayTranscriptExchange) => string | null,
): { row: T & { transcriptExchangeIds?: string[]; exchangeIdMap?: Record<string, string> }; persistedIds: string[] } {
  const byId = new Map(transcript.map(ex => [ex.exchangeId, ex]))
  const cited = row.receipt.exchangeIds
  const map: Record<string, string> = {}
  for (const id of cited) {
    const ex = byId.get(id)
    if (!ex || map[id]) continue
    let saved: string | null = null
    try { saved = persist(ex) } catch { saved = null }
    if (saved) map[id] = saved
  }
  const persistedIds = Object.values(map)
  if (persistedIds.length === 0) return { row, persistedIds }
  const rank = (id: string): number => (byId.get(id)?.sessionRole === 'control' ? 0 : 1)
  const ordered = cited.map((id, i) => ({ id, i })).sort((a, b) => rank(a.id) - rank(b.id) || a.i - b.i).map(x => map[x.id] ?? x.id)
  return {
    row: { ...row, receipt: { ...row.receipt, exchangeIds: [...new Set(ordered)] }, transcriptExchangeIds: [...cited], exchangeIdMap: map },
    persistedIds,
  }
}

/** Taxonomy entries whose findings are about who may reach a resource (every authz spelling resolves through `VULN_TAXONOMY`). */
const AUTHZ_TAXONOMY_IDS: ReadonlySet<string> = new Set(['bola', 'bfla', 'dual_tenant_abac', 'cross_tenant_data_access', 'auth_bypass', 'missing_authentication'])
const OBJECT_LEVEL_TAXONOMY_IDS: ReadonlySet<string> = new Set(['bola', 'dual_tenant_abac', 'cross_tenant_data_access'])

export function isAuthzVulnClass(vulnClass: string): boolean {
  return AUTHZ_TAXONOMY_IDS.has(lookupVulnTaxonomy(vulnClass)?.id ?? '')
}

export type KernelActorMode = 'unauthenticated' | 'cross_account' | 'single_actor'

export interface KernelFindingNarrativeInput {
  readonly vulnClass: string
  readonly attribution: { readonly label: string; readonly impact: string; readonly remediation: string }
  readonly method: string
  readonly path: string
  /** Per-hop actor persona handles in hop order (host `hopActors` preferred over draft persona IDs). */
  readonly hopActors: readonly (string | null | undefined)[]
  readonly hopCount: number
  readonly verifiedEdgeCount?: number
  readonly replayMode?: string | null
  /** Host-recorded replay exchanges (statuses / roles / personas). */
  readonly exchanges?: readonly ReplayTranscriptExchange[]
}

export interface KernelFindingNarrative {
  readonly title: string
  readonly reason: string
  readonly impact: string
  readonly remediation: string
  readonly recheck: string
  readonly verification: string
  readonly actorMode: KernelActorMode
}

const samePath = (a: string, b: string): boolean => (a.split('?')[0] ?? a).replace(/\/+$/, '') === (b.split('?')[0] ?? b).replace(/\/+$/, '')
const statusText = (s: number | null | undefined): string | null => (typeof s === 'number' && s >= 100 && s <= 599 ? `HTTP ${s}` : null)

const isNamedPersona = (p: string | null | undefined): p is string =>
  typeof p === 'string' && !isAnonReplayPersona(p) && !isUnauthenticatedActor(p)
/** An anonymous request the server rejected (401/403) is always a control arm, never the confirmed probe. */
const isRejectedAnonymous = (persona: string | null | undefined, status: number | null | undefined): boolean =>
  !isNamedPersona(persona) && (status === 401 || status === 403)
const ok2xx = (s: number | null | undefined): boolean => typeof s === 'number' && s >= 200 && s < 300

/**
 * Classify who performed the terminal request: no credentials at all, one account against another's object, or one actor.
 * BH2-04: a host-tagged probe exchange (`probe.sessionRole === 'probe'`) is authoritative for the attacker — a trailing
 * control / readback persona (e.g. the victim's `after_readback`) in `hopActors` never becomes the attacker.
 */
export function classifyKernelActors(
  hopActors: readonly (string | null | undefined)[], terminalExchangePersona?: string | null,
  probe?: Pick<ReplayTranscriptExchange, 'personaHandle' | 'sessionRole'> | null,
): { mode: KernelActorMode; attacker: string | null; victim: string | null } {
  const named = isNamedPersona
  const terminal = hopActors.length > 0 ? hopActors[hopActors.length - 1] : undefined
  const attacker = probe?.sessionRole === 'probe' ? (named(probe.personaHandle) ? probe.personaHandle : null)
    : named(terminal) ? terminal : named(terminalExchangePersona) ? terminalExchangePersona : null
  const others = [...new Set(hopActors.filter(named))].filter(p => p !== attacker)
  if (!attacker) return { mode: 'unauthenticated', attacker: null, victim: others[0] ?? null }
  if (others.length > 0) return { mode: 'cross_account', attacker, victim: others[0]! }
  return { mode: 'single_actor', attacker, victim: null }
}

/** The replayed terminal (probe) exchange on the finding's route, if the host recorded one
 *  (rejected anonymous controls never qualify). */
function terminalExchangeOf(exchanges: readonly ReplayTranscriptExchange[], method: string, path: string): ReplayTranscriptExchange | null {
  const onRoute = exchanges.filter(ex => ex.method.toUpperCase() === method.toUpperCase() && samePath(ex.pathAndQuery, path))
  const cands = onRoute.filter(ex => !isRejectedAnonymous(ex.personaHandle, ex.status)).reverse()
  return (
    cands.find(ex => ex.sessionRole === 'probe') ??
    cands.find(ex => ex.sessionRole !== 'control') ??
    cands.find(ex => isNamedPersona(ex.personaHandle) && ok2xx(ex.status)) ??
    null
  )
}

/** The control exchange quoted next to the probe: an on-route control (or rejected anonymous arm) first, else the last control. */
function controlExchangeOf(
  exchanges: readonly ReplayTranscriptExchange[],
  terminalEx: ReplayTranscriptExchange | null,
  method: string,
  path: string,
): ReplayTranscriptExchange | null {
  const controls = exchanges
    .filter(ex => ex !== terminalEx && (ex.sessionRole === 'control' || isRejectedAnonymous(ex.personaHandle, ex.status)))
    .reverse()
  return controls.find(ex => ex.method.toUpperCase() === method.toUpperCase() && samePath(ex.pathAndQuery, path)) ?? controls[0] ?? null
}

/** Host-recorded exchange cited by a live claim adjudication (structural subset of `RecordedRequestExchange`). */
export interface CitedClaimExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly persona?: string
}

/**
 * BH2-02: the claim field naming each v11 oracle's probe (receipt-target) exchange. Every claim kind carries an explicit
 * pointer, so a trailing same-path masked replay (`POST /graphql`) can never be mistaken for the probe by chronology.
 */
export const V11_CLAIM_PROBE_POINTER: Readonly<Record<string, string>> = Object.freeze({
  field_scope_rls: 'witnessExchangeId', identity_binding: 'selfReadExchangeId', anti_abuse_parity: 'validControlExchangeId',
  flow_canary: 'probeExchangeId', intra_tenant_rbac: 'probeExchangeId',
})

/** Explicit probe pointer named by an oracle claim (per v11 kind via `V11_CLAIM_PROBE_POINTER`, else `probeExchangeId`). */
export function claimProbeExchangeId(claim: object): string | null {
  const rec = claim as Record<string, unknown>
  const kind = typeof rec.oracle === 'string' && Object.hasOwn(V11_CLAIM_PROBE_POINTER, rec.oracle) ? rec.oracle : null
  const field = (kind ? V11_CLAIM_PROBE_POINTER[kind] : null) ?? 'probeExchangeId'
  const id = rec[field]
  return typeof id === 'string' && id.trim() ? id : null
}

/**
 * Role-tag the exchanges a live claim adjudication cited. The claim's explicit probe pointer always wins over chronology
 * (a same-path anonymous control recorded AFTER the cross-tenant probe must never become the probe); without one, the
 * last exchange on the receipt target that is not a rejected anonymous control is the probe. Everything else is a control.
 */
export function roleTaggedClaimSteps(
  cited: readonly CitedClaimExchange[],
  opts: { readonly probeExchangeId?: string | null; readonly targetPathAndQuery?: string | null },
): ReplayTranscriptExchange[] {
  const explicit = opts.probeExchangeId && cited.some(ex => ex.exchangeId === opts.probeExchangeId) ? opts.probeExchangeId : null
  const probeId =
    explicit ?? cited.findLast(ex => ex.pathAndQuery === opts.targetPathAndQuery && !isRejectedAnonymous(ex.persona, ex.status))?.exchangeId
  return cited.map(ex => ({
    exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, status: ex.status,
    personaHandle: ex.persona ?? null, sessionRole: ex.exchangeId === probeId ? 'probe' : 'control',
  }))
}

/** Replay-spec step roles: explicit host session roles when both arms are tagged, else first step control / rest probe. */
export function replayStepRoles(steps: readonly Pick<ReplayTranscriptExchange, 'sessionRole'>[]): ('control' | 'probe')[] {
  const explicit = steps.some(ex => ex.sessionRole === 'control') && steps.some(ex => ex.sessionRole !== 'control')
  return steps.map((ex, idx) => (explicit ? (ex.sessionRole === 'control' ? 'control' : 'probe') : idx === 0 ? 'control' : 'probe'))
}

/** Generic object-level authz fallbacks that presuppose an authenticated actor (taxonomy `bola`, `CWE-639`). */
const OBJECT_AUTHZ_FALLBACK_CLASSES: ReadonlySet<string> = new Set(['broken_access_control', 'bola', 'idor'])

/** Reporting class for an all-anonymous proof: taxonomy `missing_authentication` (`CWE-306`, `auth-identity`). */
export const UNAUTHENTICATED_PROOF_VULN_CLASS = 'missing_authentication'

/**
 * Reporting class for a kernel-confirmed finding. A generic object-level authz class is only accurate when an
 * authenticated actor (or another account's object) took part: a proof whose every hop ran with no credentials (or a
 * missing / synthetic-sentinel credential) and touched no named account's object is missing authentication for a
 * protected function (`missing_authentication`, `CWE-306`), not BOLA (`CWE-639`). Display/attribution only — never a
 * verification input.
 */
export function kernelFindingVulnClass(input: Pick<KernelFindingNarrativeInput, 'vulnClass' | 'hopActors' | 'method' | 'path' | 'exchanges'>): string {
  if (!OBJECT_AUTHZ_FALLBACK_CLASSES.has(input.vulnClass.trim().toLowerCase())) return input.vulnClass
  const terminalEx = terminalExchangeOf(input.exchanges ?? [], input.method, input.path)
  const { mode, victim } = classifyKernelActors(input.hopActors, terminalEx?.personaHandle, terminalEx)
  return mode === 'unauthenticated' && victim === null ? UNAUTHENTICATED_PROOF_VULN_CLASS : input.vulnClass
}

/** Human-readable title / reason / impact / remediation / recheck / verification for a kernel-confirmed finding. */
export function composeKernelFindingNarrative(input: KernelFindingNarrativeInput): KernelFindingNarrative {
  const route = routeOf(input.method, input.path)
  const exchanges = input.exchanges ?? []
  const terminalEx = terminalExchangeOf(exchanges, input.method, input.path)
  const controlEx = controlExchangeOf(exchanges, terminalEx, input.method, input.path)
  const { mode: rawMode, attacker, victim } = classifyKernelActors(input.hopActors, terminalEx?.personaHandle, terminalEx)
  const authz = isAuthzVulnClass(input.vulnClass)
  const mode: KernelActorMode = rawMode === 'unauthenticated' && !authz ? 'single_actor' : rawMode
  const objectLevel = OBJECT_LEVEL_TAXONOMY_IDS.has(lookupVulnTaxonomy(input.vulnClass)?.id ?? '')
  const rawLabel = input.attribution.label.trim()
  const label = rawLabel && rawLabel !== 'unclassified finding' ? rawLabel : authz ? 'broken access control' : rawLabel || 'security boundary violation'
  const got = statusText(terminalEx?.status) ? `the server answered ${statusText(terminalEx?.status)}` : 'the server returned a successful response'
  const ctrl = statusText(controlEx?.status) ? ` (the control request received ${statusText(controlEx?.status)})` : ''
  const chain = input.hopCount >= 2 ? `As the final step of a ${input.hopCount}-step request chain, ` : ''

  let title: string, reason: string, impact: string, remediation: string, recheck: string
  if (mode === 'unauthenticated') {
    title = `Missing authentication on ${route}`
    reason = `${chain}Kovo sent ${route} with no session or credentials${victim ? `, targeting an object that belongs to ${victim}` : ''}, and ${got}${ctrl}. An unauthenticated request to this endpoint should have been rejected with 401 or 403.`
    impact = `Anyone who can reach ${route} can use it without logging in: it returned a successful response to a request carrying no session or credentials. An attacker can read or change the data it exposes${victim ? `, including objects that belong to other users such as ${victim}` : ''}, or abuse the functionality anonymously.`
    remediation = `Require authentication on ${route} (reject requests without a valid session or token with 401), then enforce per-object authorization so each caller can only reach resources they own.`
    recheck = `Send ${route} without any session cookie or Authorization header and confirm the server responds 401 or 403 and returns no data.`
  } else if (mode === 'cross_account') {
    title = `${sentenceCase(label)} on ${route}`
    reason = `${chain}Kovo sent ${route} signed in as ${attacker}, targeting an object that belongs to ${victim}, and ${got}${ctrl}. A request for another account's object should have been denied (403 or 404).`
    impact = objectLevel
      ? `A signed-in user (${attacker}) can read or change an object that belongs to a different account (${victim}) just by referencing its identifier. Any registered user could access or tamper with other users' or tenants' data through ${route}.`
      : `${input.attribution.impact.trim()} Kovo confirmed this with ${attacker} acting on a resource that belongs to ${victim} through ${route}.`
    remediation = input.attribution.remediation
    recheck = `Sign in as ${attacker}, repeat ${route} against the object that belongs to ${victim}, and confirm the server responds 403 or 404 without returning or changing that object.`
  } else {
    title = `${sentenceCase(label)} on ${route}`
    reason = `${chain}Kovo replayed ${route}${attacker ? ` as ${attacker}` : ''} and ${got}${ctrl}; a fresh replay reproduced the ${label}.`
    impact = input.attribution.impact
    remediation = input.attribution.remediation
    recheck = `After deploying the fix, repeat ${route}${attacker ? ` as ${attacker}` : ''} and confirm the server rejects the request and no data or state changes.`
  }
  if (impact.trim().toLowerCase() === title.trim().toLowerCase()) impact = `${impact} This was confirmed by replaying the request against the live application.`
  const modeLabel = input.replayMode === 'one_shot_transcript' ? 'recorded-transcript check' : 'clean replay'
  const edges = input.verifiedEdgeCount && input.verifiedEdgeCount > 0 ? ` with ${input.verifiedEdgeCount} verified causal link${input.verifiedEdgeCount === 1 ? '' : 's'} between steps` : ''
  const verification = `Confirmed by Kovo's verification kernel from a fresh ${modeLabel} of ${input.hopCount} request step${input.hopCount === 1 ? '' : 's'}${edges}; the full proof receipt is attached.`
  // User-facing copy interpolates host routes, persona labels and attribution text: scrub credential shapes on the way out.
  return {
    title: clampAtBoundary(redactForExport(title), 200), reason: redactForExport(reason), impact: redactForExport(impact), remediation: redactForExport(remediation),
    recheck: redactForExport(recheck), verification: redactForExport(verification), actorMode: mode,
  }
}

/**
 * `Store.recordExchange` fields for one replayed transcript exchange (run/assignment/secrets are added by the caller).
 * Value-shape redaction runs here too (defense in depth; `recordExchange` re-applies it with the run's exact secrets).
 * Write-time `redact()` (not `redactForExport`): signed-URL query params must survive for the `signed_url_mint` oracle.
 */
export function brokerExchangeRowInput(ex: ReplayTranscriptExchange) {
  return {
    origin: ex.origin, finalOrigin: ex.origin, redirectOrigins: [] as string[], method: ex.method.toUpperCase(), pathAndQuery: redact(ex.pathAndQuery),
    personaHandle: ex.personaHandle ?? null, status: typeof ex.status === 'number' ? ex.status : 0, mediaType: ex.mediaType ?? '',
    reqHeaders: redactHeaders({ ...(ex.requestHeaders ?? {}) }), respHeaders: redactHeaders({ ...(ex.responseHeaders ?? {}) }),
    body: redact(ex.body ?? ''), durationMs: Math.max(0, Math.round(ex.durationMs ?? 0)),
  }
}

/**
 * Hop actors (host `hopActors` in composite hop order, else the draft's hop personas), hop count, verified causal-edge
 * count, and replay mode read defensively from a persisted kernel receipt row (single-hop or composite).
 */
export function kernelReceiptShape(row: unknown, draftHopPersonas: readonly (string | null | undefined)[]): Pick<KernelFindingNarrativeInput, 'hopActors' | 'hopCount' | 'verifiedEdgeCount' | 'replayMode'> {
  const r = (row ?? {}) as { hopActors?: Record<string, string | null>; compositeReceipt?: { hops?: { hopId?: string }[]; replayMode?: string }; compositeVerification?: { verifiedEdges?: unknown[]; hopCount?: number; replayMode?: string } }
  const hops = Array.isArray(r.compositeReceipt?.hops) ? r.compositeReceipt.hops : []
  const actors = r.hopActors && typeof r.hopActors === 'object' && hops.length > 0
    ? hops.map((h, i) => (h.hopId && h.hopId in r.hopActors! ? r.hopActors![h.hopId] : draftHopPersonas[i]))
    : [...draftHopPersonas]
  const hopCount = hops.length > 0 ? hops.length : Math.max(1, draftHopPersonas.length)
  const edges = Array.isArray(r.compositeVerification?.verifiedEdges) ? r.compositeVerification.verifiedEdges.length : 0
  return { hopActors: actors, hopCount, verifiedEdgeCount: edges, replayMode: r.compositeVerification?.replayMode ?? r.compositeReceipt?.replayMode ?? null }
}
