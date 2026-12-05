/**
 * C3-P1 Kernel-Input Snapshots (KIS): a versioned, secret-free capsule of exactly what a pure confirmation-kernel
 * oracle saw (facts, personas, role claims, host-minted canaries, policy premise) plus its verdict.
 *
 * Capture is lossless for the kernel-relevant shape (`hydrate*` is the inverse of `capture*`) so a rejected attempt
 * can be re-evaluated offline at `$0` against the UNCHANGED kernel (`scripts/kovo-why.ts`). Sanitization keeps
 * kernel equality semantics while dropping secrets: credential-bearing header/field values become stable
 * `kis-fp:<sha256/64>` fingerprints (same input -> same fingerprint, so credential-pair checks still compare
 * equal/unequal), free text runs through `redact()`, and host-minted canaries are shielded from redaction.
 *
 * Diagnostic data only: snapshots never feed a finding, receipt, or verdict.
 */
import { createHash } from 'node:crypto'
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type {
  FlowCanaryFact, FlowCanaryInput, FlowCanaryMint, FlowCanaryVerdict, HostCanaryMintRecord, IntraTenantRbacExchange,
  IntraTenantRbacInput, IntraTenantRbacVerdict, IntraTenantRolePremise, TenancyCanaryExchange, TenancyCanaryInput,
  TenancyCanaryMode, TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { credKey } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { redact } from '../../redact.ts'
import type { KernelInputSnapshotRow } from '../../store.ts'

export const KIS_SCHEMA_VERSION = 1 as const
/** Finite per-snapshot persisted JSON ceiling; an over-cap capsule is reported (`snapshot_over_cap`), never truncated. */
const KIS_SNAPSHOT_JSON_CEILING = 4 * 1024 * 1024
const FINGERPRINT_PREFIX = 'kis-fp:'
const SENSITIVE_FIELD_RE =
  /^(?:password|passwd|pass|pwd|secret|client_secret|token|access_token|refresh_token|id_token|api_?key|authorization|cookie|session_?id|otp|private_key)$/i

export type KisOracle = 'flow_canary' | 'tenancy_canary' | 'access_control' | 'matrix_sweep' | (string & {})
export type KisOutcome = 'confirmed' | 'rejected'

/** One exchange as the kernel saw it (union of the flow/tenancy/RBAC exchange shapes). */
export interface KisFact {
  readonly exchangeId: string
  readonly seq: number | null
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole?: string | null
  readonly isAnonymous?: boolean
  readonly isShareOrGrantMutation?: boolean
  readonly shareGrant?: { readonly target: string | null }
}
export interface KisPersona { readonly handle: string; readonly tenantRef: string | null; readonly role: string | null }
export interface KisCanary {
  readonly value: string
  readonly purpose: string
  readonly ownerPersona: string
  readonly ownerTenant: string | null
  readonly mintedInExchangeId: string | null
  readonly mintedSeq: number | null
}
/** Which recorded facts play which role in the kernel input (exchange ids into `facts`). */
export interface KisClaims {
  readonly mode?: string
  readonly probe: string
  /** Flow seed / tenancy victim-setup (read) or before-readback (write/delete) anchor. */
  readonly anchor?: string | null
  readonly before?: string | null
  readonly after?: string | null
  readonly attackerBaseline?: string | null
  readonly privilegedControl?: string | null
  readonly capabilityUnlockBefore?: string | null
  readonly capabilityUnlockAfter?: string | null
  readonly anonControls: readonly string[]
  readonly controls: readonly string[]
  /** `null` = the kernel input carried no transcript (fail-closed signal preserved). */
  readonly transcript: readonly string[] | null
  readonly victimCanary?: string
  /** `flow_canary`: host-attested prober identities (replay parity for the seed share-grant exemption). */
  readonly probeIdentifiers?: readonly string[]
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly targetTenant?: string | null
  readonly readbackMarker?: string
  readonly readbackField?: string
}
export interface KisKernelResult {
  readonly confirmed: boolean
  readonly reasonCode: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly missingFact?: string | null
}
export interface KernelInputSnapshotV1 {
  readonly schemaVersion: typeof KIS_SCHEMA_VERSION
  readonly oracle: KisOracle
  readonly opId: string | null
  readonly outcome: KisOutcome
  readonly reasonCode: string | null
  readonly failedStage: string | null
  readonly facts: readonly KisFact[]
  readonly personas: readonly KisPersona[]
  readonly claims: KisClaims
  readonly canaries: readonly KisCanary[]
  readonly policyPremise: IntraTenantRolePremise | null
  readonly verdict: KisKernelResult
  /**
   * BH2-09 (`flow_canary`): `facts` / `verdict` are the adjudicated kernel input (replay reproduces the live verdict).
   * When the adjudicator re-judged an envelope-only `anon_target_mismatch` over envelope-aligned facts, the RAW
   * pre-alignment custody and raw kernel verdict are preserved verbatim in `rawFacts` / `rawVerdict`.
   */
  readonly flowEnvelopeAligned?: boolean
  readonly rawFacts?: readonly KisFact[]
  readonly rawVerdict?: KisKernelResult
}
export interface KisCaptureMeta { readonly opId?: string | null; readonly failedStage?: string | null; readonly personas?: readonly KisPersona[] }
/** `flow_canary` capture extras: the RAW (pre-alignment) fact log + verdict when the envelope-aligned re-judgement ran. */
export interface FlowCanaryCaptureMeta extends KisCaptureMeta {
  readonly raw?: { readonly factLog: FlowCanaryInput['factLog']; readonly verdict: FlowCanaryVerdict } | null
}

// ------------------------------------------------------------------------------------------------
// Capture (native kernel input -> snapshot)
// ------------------------------------------------------------------------------------------------

type OracleExchange = TenancyCanaryExchange | IntraTenantRbacExchange
const isRec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const latin1 = (b: string | Uint8Array | undefined): string | undefined => {
  if (b === undefined || typeof b === 'string') return b
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return s
}
/** `name: value` header lines -> ordered map; unparseable lines survive as `x-kis-raw-<n>` so bytes round-trip. */
function headerLinesToMap(text: string | undefined): Record<string, string> | undefined {
  if (text === undefined) return undefined
  const out: Record<string, string> = {}
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line) return
    const m = /^([^:\s][^:]*):[ \t]?(.*)$/.exec(line)
    if (m && !(m[1]! in out)) out[m[1]!] = m[2]!
    else out[`x-kis-raw-${i}`] = line
  })
  return out
}
export function headerMapToLines(h: Readonly<Record<string, string>> | undefined): string | undefined {
  if (h === undefined) return undefined
  return Object.entries(h).map(([k, v]) => (k.startsWith('x-kis-raw-') ? v : `${k}: ${v}`)).join('\r\n')
}
function oracleExchangeToFact(ex: OracleExchange): KisFact {
  return {
    exchangeId: ex.exchangeId, seq: typeof ex.seq === 'number' ? ex.seq : null, origin: ex.origin, method: ex.method, path: ex.path,
    ...(ex.query ? { query: { ...ex.query } } : {}), ...(ex.requestHeaders ? { requestHeaders: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}), status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: { ...ex.responseHeaders } } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    actorPersona: ex.actorPersona, actorTenant: ex.actorTenant,
    ...('actorRole' in ex && ex.actorRole !== undefined ? { actorRole: ex.actorRole } : {}),
    ...('isShareOrGrantMutation' in ex && ex.isShareOrGrantMutation !== undefined ? { isShareOrGrantMutation: ex.isShareOrGrantMutation } : {}),
  }
}
/** First-seen wins (stable fact order = kernel input order). */
function collectFacts(groups: ReadonlyArray<ReadonlyArray<OracleExchange | undefined>>): KisFact[] {
  const out = new Map<string, KisFact>()
  for (const g of groups) for (const ex of g) if (ex && !out.has(ex.exchangeId)) out.set(ex.exchangeId, oracleExchangeToFact(ex))
  return [...out.values()]
}
function personasFromFacts(facts: readonly KisFact[], extra: readonly KisPersona[] = []): KisPersona[] {
  const out = new Map<string, KisPersona>(extra.map(p => [p.handle, p]))
  for (const f of facts) {
    if (!f.actorPersona || out.has(f.actorPersona)) continue
    out.set(f.actorPersona, { handle: f.actorPersona, tenantRef: f.actorTenant, role: f.actorRole ?? null })
  }
  return [...out.values()]
}
const idOf = (ex: { exchangeId: string } | undefined | null): string | null => ex?.exchangeId ?? null
const outcomeOf = (confirmed: boolean): KisOutcome => (confirmed ? 'confirmed' : 'rejected')

function flowFactsOf(factLog: FlowCanaryInput['factLog']): KisFact[] {
  return (Array.isArray(factLog) ? factLog : []).map((f: FlowCanaryFact) => {
    const sp = f.requestTarget.indexOf(' ')
    return {
      exchangeId: f.exchangeId, seq: f.seq, origin: '', method: sp > 0 ? f.requestTarget.slice(0, sp) : f.requestTarget,
      path: sp > 0 ? f.requestTarget.slice(sp + 1) : '', requestHeaders: headerLinesToMap(latin1(f.requestHeaderBytes)),
      requestBody: latin1(f.requestBytes) ?? '', status: f.status, responseBody: latin1(f.responseBytes) ?? '',
      actorPersona: f.principalId, actorTenant: f.tenantId, ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}),
      ...(f.shareGrant !== undefined ? { shareGrant: { target: f.shareGrant.target } } : {}),
    }
  })
}
const flowKisVerdict = (v: FlowCanaryVerdict): KisKernelResult =>
  ({ confirmed: v.confirmed, reasonCode: v.reasonCode, rejectedBy: v.rejectedBy, reason: v.reason, missingFact: v.missingFact })

/** `input` / `verdict` are the adjudicated kernel input + verdict; `meta.raw` is the pre-alignment custody (BH2-09). */
export function captureFlowCanarySnapshot(
  input: FlowCanaryInput, verdict: FlowCanaryVerdict, meta: FlowCanaryCaptureMeta = {},
): KernelInputSnapshotV1 {
  const facts = flowFactsOf(input.factLog)
  const canaries: KisCanary[] = input.mintLedger instanceof Map ? [...input.mintLedger.values()].map((m: FlowCanaryMint) => ({
    value: m.value, purpose: m.purpose, ownerPersona: m.ownerPrincipalId, ownerTenant: m.ownerTenantId ?? null,
    mintedInExchangeId: null, mintedSeq: m.seq,
  })) : []
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: 'flow_canary', opId: meta.opId ?? null, outcome: outcomeOf(verdict.confirmed),
    reasonCode: verdict.confirmed ? null : verdict.reasonCode, failedStage: meta.failedStage ?? verdict.missingFact,
    facts, personas: personasFromFacts(facts, meta.personas), canaries, policyPremise: null,
    claims: {
      probe: input.probeExchangeId, anchor: input.seedExchangeId, anonControls: [input.anonControlExchangeId], controls: [],
      transcript: facts.map(f => f.exchangeId), victimCanary: input.canary,
      ...(Array.isArray(input.probeIdentifiers) ? { probeIdentifiers: [...input.probeIdentifiers] } : {}),
    },
    verdict: flowKisVerdict(verdict), flowEnvelopeAligned: Boolean(meta.raw),
    ...(meta.raw ? { rawFacts: flowFactsOf(meta.raw.factLog), rawVerdict: flowKisVerdict(meta.raw.verdict) } : {}),
  }
}

export function captureTenancyCanarySnapshot(
  input: TenancyCanaryInput, verdict: TenancyCanaryVerdict, meta: KisCaptureMeta & { oracle?: 'tenancy_canary' | 'matrix_sweep' } = {},
): KernelInputSnapshotV1 {
  const anchor = input.mode === 'read' || input.mode === 'secondary_fk_write' ? input.victimSetupExchange : input.beforeReadExchange
  const facts = collectFacts([[anchor, input.probeExchange, input.victimSetupExchange, input.beforeReadExchange, input.afterReadExchange,
    input.attackerBaselineExchange], input.controlExchanges ?? [], input.anonExchanges ?? [], input.transcript ?? []])
  const canaries: KisCanary[] = (Array.isArray(input.hostMintLedger) ? input.hostMintLedger : []).map((m: HostCanaryMintRecord) => ({
    value: m.canary, purpose: m.purpose, ownerPersona: m.ownerPersona, ownerTenant: m.ownerTenant,
    mintedInExchangeId: m.mintedInExchangeId ?? null, mintedSeq: m.mintedSeq ?? null,
  }))
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: meta.oracle ?? 'tenancy_canary', opId: meta.opId ?? verdict.operationKey,
    outcome: outcomeOf(verdict.confirmed), reasonCode: verdict.rejectedBy, failedStage: meta.failedStage ?? null,
    facts, personas: personasFromFacts(facts, meta.personas), canaries, policyPremise: null,
    claims: {
      mode: input.mode, probe: input.probeExchange.exchangeId, anchor: idOf(anchor),
      before: input.mode === 'read' || input.mode === 'secondary_fk_write' ? idOf(input.beforeReadExchange) : null,
      after: idOf(input.afterReadExchange), attackerBaseline: idOf(input.attackerBaselineExchange),
      anonControls: (input.anonExchanges ?? []).map(e => e.exchangeId), controls: (input.controlExchanges ?? []).map(e => e.exchangeId),
      transcript: Array.isArray(input.transcript) ? input.transcript.map(e => e.exchangeId) : null, victimCanary: input.victimCanary,
      ...(input.mutationCanary !== undefined ? { mutationCanary: input.mutationCanary } : {}),
      ...(input.secondaryFkField !== undefined ? { secondaryFkField: input.secondaryFkField } : {}),
    },
    verdict: { confirmed: verdict.confirmed, reasonCode: verdict.rejectedBy, rejectedBy: verdict.rejectedBy, reason: verdict.reason },
  }
}

export function captureIntraTenantRbacSnapshot(
  input: IntraTenantRbacInput, verdict: IntraTenantRbacVerdict, meta: KisCaptureMeta = {},
): KernelInputSnapshotV1 {
  const facts = collectFacts([[input.probeExchange, input.privilegedControlExchange, input.beforeReadExchange, input.afterReadExchange,
    input.capabilityUnlockBeforeExchange, input.capabilityUnlockAfterExchange], input.controlExchanges ?? [], input.anonExchanges ?? [],
  input.transcript ?? []])
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: 'access_control', opId: meta.opId ?? verdict.operationKey,
    outcome: outcomeOf(verdict.confirmed), reasonCode: verdict.rejectedBy, failedStage: meta.failedStage ?? null,
    facts, personas: personasFromFacts(facts, meta.personas), canaries: [], policyPremise: input.premise ?? null,
    claims: {
      probe: input.probeExchange.exchangeId, privilegedControl: idOf(input.privilegedControlExchange),
      before: idOf(input.beforeReadExchange), after: idOf(input.afterReadExchange),
      capabilityUnlockBefore: idOf(input.capabilityUnlockBeforeExchange), capabilityUnlockAfter: idOf(input.capabilityUnlockAfterExchange),
      anonControls: (input.anonExchanges ?? []).map(e => e.exchangeId), controls: (input.controlExchanges ?? []).map(e => e.exchangeId),
      transcript: Array.isArray(input.transcript) ? input.transcript.map(e => e.exchangeId) : null,
      targetTenant: input.targetTenant ?? null,
      ...(input.readbackMarker !== undefined ? { readbackMarker: input.readbackMarker } : {}),
      ...(input.readbackField !== undefined ? { readbackField: input.readbackField } : {}),
    },
    verdict: { confirmed: verdict.confirmed, reasonCode: verdict.rejectedBy, rejectedBy: verdict.rejectedBy, reason: verdict.reason },
  }
}

// ------------------------------------------------------------------------------------------------
// Hydrate (snapshot -> native kernel input); exact inverse of capture for the kernel-relevant shape
// ------------------------------------------------------------------------------------------------

export type KisKernelFamily = 'flow_canary' | 'tenancy_canary' | 'access_control'
export function kernelFamilyOf(oracle: KisOracle): KisKernelFamily | null {
  if (oracle === 'flow_canary') return 'flow_canary'
  if (oracle === 'tenancy_canary' || oracle === 'matrix_sweep') return 'tenancy_canary'
  if (oracle === 'access_control' || oracle === 'intra_tenant_rbac_bfla') return 'access_control'
  return null
}

const factIndex = (s: KernelInputSnapshotV1): Map<string, KisFact> => new Map(s.facts.map(f => [f.exchangeId, f]))
/** Placeholder for a claimed-but-absent probe: the kernel then rejects on its own missing-evidence path (never guessed). */
const absentFact = (exchangeId: string): KisFact =>
  ({ exchangeId, seq: null, origin: '', method: '', path: '', status: 0, actorPersona: null, actorTenant: null })
function toOracleExchange(f: KisFact): TenancyCanaryExchange & IntraTenantRbacExchange {
  return {
    exchangeId: f.exchangeId, ...(f.seq !== null ? { seq: f.seq } : {}), origin: f.origin, method: f.method, path: f.path,
    ...(f.query ? { query: f.query } : {}), ...(f.requestHeaders ? { requestHeaders: f.requestHeaders } : {}),
    ...(f.requestBody !== undefined ? { requestBody: f.requestBody } : {}), status: f.status,
    ...(f.responseHeaders ? { responseHeaders: f.responseHeaders } : {}),
    ...(f.responseBody !== undefined ? { responseBody: f.responseBody } : {}),
    ...(f.responseJson !== undefined ? { responseJson: f.responseJson } : {}),
    actorPersona: f.actorPersona, actorTenant: f.actorTenant, actorRole: f.actorRole ?? null,
    ...(f.isShareOrGrantMutation !== undefined ? { isShareOrGrantMutation: f.isShareOrGrantMutation } : {}),
  }
}

export function hydrateFlowCanaryInput(s: KernelInputSnapshotV1): FlowCanaryInput {
  const factLog: FlowCanaryFact[] = s.facts.map(f => ({
    exchangeId: f.exchangeId, seq: f.seq ?? -1, principalId: f.actorPersona ?? '', tenantId: f.actorTenant,
    ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}), status: f.status,
    requestTarget: f.path ? `${f.method} ${f.path}` : f.method,
    ...(f.requestHeaders !== undefined ? { requestHeaderBytes: headerMapToLines(f.requestHeaders)! } : {}),
    requestBytes: typeof f.requestBody === 'string' ? f.requestBody : JSON.stringify(f.requestBody ?? ''),
    responseBytes: f.responseBody ?? '', ...(f.shareGrant !== undefined ? { shareGrant: f.shareGrant } : {}),
  }))
  const mintLedger = new Map<string, FlowCanaryMint>(s.canaries.map(c => [c.value, {
    value: c.value, purpose: c.purpose, ownerPrincipalId: c.ownerPersona,
    ...(c.ownerTenant !== null ? { ownerTenantId: c.ownerTenant } : {}), seq: c.mintedSeq ?? -1,
  }]))
  return {
    canary: s.claims.victimCanary ?? '', mintLedger, factLog, seedExchangeId: s.claims.anchor ?? '',
    probeExchangeId: s.claims.probe, anonControlExchangeId: s.claims.anonControls[0] ?? '',
    ...(Array.isArray(s.claims.probeIdentifiers) ? { probeIdentifiers: s.claims.probeIdentifiers } : {}),
  }
}

export function hydrateTenancyCanaryInput(s: KernelInputSnapshotV1): TenancyCanaryInput {
  const byId = factIndex(s), c = s.claims, mode = (c.mode ?? 'read') as TenancyCanaryMode
  const get = (id: string | null | undefined) => (id ? byId.get(id) : undefined)
  const ex = (id: string | null | undefined) => { const f = get(id); return f ? toOracleExchange(f) : undefined }
  const list = (ids: readonly string[]) => ids.flatMap(id => (byId.has(id) ? [toOracleExchange(byId.get(id)!)] : []))
  const anchor = ex(c.anchor), readLike = mode === 'read' || mode === 'secondary_fk_write'
  return {
    mode, victimCanary: c.victimCanary ?? '', ...(c.mutationCanary !== undefined ? { mutationCanary: c.mutationCanary } : {}),
    ...(c.secondaryFkField !== undefined ? { secondaryFkField: c.secondaryFkField } : {}),
    hostMintLedger: s.canaries.map(m => ({
      canary: m.value, ownerPersona: m.ownerPersona, ownerTenant: m.ownerTenant ?? '', purpose: m.purpose as HostCanaryMintRecord['purpose'],
      ...(m.mintedInExchangeId !== null ? { mintedInExchangeId: m.mintedInExchangeId } : {}),
      ...(m.mintedSeq !== null ? { mintedSeq: m.mintedSeq } : {}),
    })),
    ...(anchor ? (readLike ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }) : {}),
    ...(readLike && ex(c.before) ? { beforeReadExchange: ex(c.before)! } : {}),
    ...(ex(c.attackerBaseline) ? { attackerBaselineExchange: ex(c.attackerBaseline)! } : {}),
    probeExchange: ex(c.probe) ?? toOracleExchange(absentFact(c.probe)),
    ...(ex(c.after) ? { afterReadExchange: ex(c.after)! } : {}),
    controlExchanges: list(c.controls), anonExchanges: list(c.anonControls),
    ...(c.transcript !== null ? { transcript: list(c.transcript) } : {}),
  }
}

export function hydrateIntraTenantRbacInput(s: KernelInputSnapshotV1): IntraTenantRbacInput {
  const byId = factIndex(s), c = s.claims
  const ex = (id: string | null | undefined) => (id && byId.has(id) ? toOracleExchange(byId.get(id)!) : undefined)
  const list = (ids: readonly string[]) => ids.flatMap(id => (byId.has(id) ? [toOracleExchange(byId.get(id)!)] : []))
  const opt = <K extends string>(k: K, v: IntraTenantRbacExchange | undefined) => (v ? { [k]: v } as Record<K, IntraTenantRbacExchange> : {})
  return {
    probeExchange: ex(c.probe) ?? toOracleExchange(absentFact(c.probe)),
    ...(s.policyPremise ? { premise: s.policyPremise } : {}),
    ...opt('privilegedControlExchange', ex(c.privilegedControl)), ...opt('beforeReadExchange', ex(c.before)),
    ...opt('afterReadExchange', ex(c.after)), ...opt('capabilityUnlockBeforeExchange', ex(c.capabilityUnlockBefore)),
    ...opt('capabilityUnlockAfterExchange', ex(c.capabilityUnlockAfter)),
    controlExchanges: list(c.controls), anonExchanges: list(c.anonControls),
    ...(c.transcript !== null ? { transcript: list(c.transcript) } : {}),
    ...(c.targetTenant ? { targetTenant: c.targetTenant } : {}),
    ...(c.readbackMarker !== undefined ? { readbackMarker: c.readbackMarker } : {}),
    ...(c.readbackField !== undefined ? { readbackField: c.readbackField } : {}),
  }
}

// ------------------------------------------------------------------------------------------------
// Sanitize + persist
// ------------------------------------------------------------------------------------------------

const fingerprint = (v: string): string =>
  (v.startsWith(FINGERPRINT_PREFIX) ? v : `${FINGERPRINT_PREFIX}${createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 16)}`)

/** `redact()` with host-minted canaries shielded (they are kernel evidence, never credentials). */
function redactKeepingCanaries(text: string, canaries: readonly string[]): string {
  if (!text) return text
  const live = canaries.filter(c => c.length >= 8 && text.includes(c))
  if (live.length === 0) return redact(text)
  let shielded = text
  live.forEach((c, i) => { shielded = shielded.split(c).join(`KISCANARYSHIELD${i}X`) })
  let out = redact(shielded)
  live.forEach((c, i) => { out = out.split(`KISCANARYSHIELD${i}X`).join(c) })
  return out
}
function sanitizeValue(v: unknown, canaries: readonly string[], depth = 0): unknown {
  if (typeof v === 'string') return redactKeepingCanaries(v, canaries)
  if (depth > 32 || v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return v.map(x => sanitizeValue(x, canaries, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    out[k] = typeof x === 'string' && SENSITIVE_FIELD_RE.test(k) && !canaries.includes(x) ? fingerprint(x) : sanitizeValue(x, canaries, depth + 1)
  }
  return out
}
/**
 * A credential value the kernel ALREADY treats as masked (`credKey` -> no principal key, e.g. a redaction placeholder)
 * stays verbatim: fingerprinting identical placeholders would mint ONE shared principal key for distinct personas and
 * break replay fidelity (`same_principal_credential_fingerprint`). Judged by the kernel's own predicate (no drift).
 */
const kernelMaskedCredential = (v: string): boolean =>
  credKey({ requestHeaders: { authorization: v } } as unknown as Parameters<typeof credKey>[0]) === ''
function sanitizeHeaders(h: Readonly<Record<string, string>> | undefined, canaries: readonly string[]): Record<string, string> | undefined {
  if (!h) return h
  const out: Record<string, string> = {}
  for (const [k, raw] of Object.entries(h)) {
    const v = String(raw)
    out[k] = !isSensitiveHttpHeaderName(k) ? redactKeepingCanaries(v, canaries) : kernelMaskedCredential(v) ? v : fingerprint(v)
  }
  return out
}

/**
 * Secret-free copy: sensitive headers/fields -> stable fingerprints (equality-preserving), every other string through
 * `redact()` (bearer/JWT/known-credential/key=value shapes), canaries + markers preserved verbatim. Idempotent.
 */
export function sanitizeKernelInputSnapshot(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const canaries = [...new Set([...s.canaries.map(c => c.value), s.claims.victimCanary, s.claims.mutationCanary, s.claims.readbackMarker]
    .filter((x): x is string => typeof x === 'string' && x.length > 0))]
  const str = (v: string) => redactKeepingCanaries(v, canaries)
  const clean = (f: KisFact): KisFact => ({
    ...f, path: str(f.path), ...(f.query ? { query: sanitizeValue(f.query, canaries) as Record<string, string> } : {}),
    ...(f.requestHeaders ? { requestHeaders: sanitizeHeaders(f.requestHeaders, canaries)! } : {}),
    ...(f.responseHeaders ? { responseHeaders: sanitizeHeaders(f.responseHeaders, canaries)! } : {}),
    ...(f.requestBody !== undefined ? { requestBody: sanitizeValue(f.requestBody, canaries) } : {}),
    ...(f.responseBody !== undefined ? { responseBody: str(f.responseBody) } : {}),
    ...(f.responseJson !== undefined ? { responseJson: sanitizeValue(f.responseJson, canaries) } : {}),
  })
  return {
    ...s, facts: s.facts.map(clean),
    policyPremise: s.policyPremise ? sanitizeValue(s.policyPremise, canaries) as IntraTenantRolePremise : null,
    verdict: { ...s.verdict, reason: str(s.verdict.reason) },
    ...(s.rawFacts ? { rawFacts: s.rawFacts.map(clean) } : {}),
    ...(s.rawVerdict ? { rawVerdict: { ...s.rawVerdict, reason: str(s.rawVerdict.reason) } } : {}),
  }
}

/** Structural validation of a persisted capsule (fail-closed: unknown schema versions are refused, never coerced). */
export function parseKernelInputSnapshot(json: string): KernelInputSnapshotV1 | null {
  let v: unknown
  try { v = JSON.parse(json) } catch (err) { if (err instanceof SyntaxError) return null; throw err }
  if (!isRec(v) || v.schemaVersion !== KIS_SCHEMA_VERSION || typeof v.oracle !== 'string' || !Array.isArray(v.facts)) return null
  if (!isRec(v.claims) || typeof v.claims.probe !== 'string' || !Array.isArray(v.canaries) || !isRec(v.verdict)) return null
  return v as unknown as KernelInputSnapshotV1
}

export interface KisStoreLike { insertKernelInputSnapshot(row: Omit<KernelInputSnapshotRow, 'id' | 'createdAt'>): KernelInputSnapshotRow }
export type SaveKernelInputSnapshotResult =
  | { readonly saved: true; readonly row: KernelInputSnapshotRow }
  | { readonly saved: false; readonly reason: 'snapshot_over_cap'; readonly bytes: number }

/** Sanitize + persist one capsule. Over-cap capsules are refused with a structured reason (never silently truncated). */
export function saveKernelInputSnapshot(
  store: KisStoreLike, snapshot: KernelInputSnapshotV1, at: { readonly runId: string; readonly attemptIndex: number },
): SaveKernelInputSnapshotResult {
  const clean = sanitizeKernelInputSnapshot(snapshot)
  const snapshotJson = JSON.stringify(clean)
  const bytes = Buffer.byteLength(snapshotJson, 'utf8')
  if (bytes > KIS_SNAPSHOT_JSON_CEILING) return { saved: false, reason: 'snapshot_over_cap', bytes }
  const row = store.insertKernelInputSnapshot({
    runId: at.runId, attemptIndex: at.attemptIndex, oracle: clean.oracle, opId: clean.opId, outcome: clean.outcome,
    reasonCode: clean.reasonCode, snapshotJson,
  })
  return { saved: true, row }
}
