/**
 * Producer-side copy of a kernel-confirmed finding (C27 W1 CVSS cut-over, layer `verify`).
 *
 * `FindingSink.confirm` is the ONE severity / CVSS v3.1 writer: it calibrates every confirmed outcome through
 * `deriveVerifiedCvss31` from the host-verified receipt. Producers still owe a schema-valid `severity` on the replay
 * spec and finding copy they hand the sink; they read it here, from the SAME engine over the SAME receipt provenance
 * (verified class, terminal method, `requiredRole` / `resourceTenant`, host-custody `secret_disclosed`), so a persisted
 * replay spec never disagrees with its finding row and no producer hardcodes, guesses, or trusts a worker band.
 * Producers also thread host-attested static `file:line` sites (white-box guards, restricted-field bind sites) into the
 * finding's `codeLocations`, which the sink normalizes to repo-relative attribution.
 */
import type { CodeLocation, Finding, HttpMethod } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import { deriveVerifiedCvss31, type VerifiedCvss31 } from './cvss-v31.ts'
import type { NonAuthzCustodyRequest } from './inline/non-authz-dispatch.ts'

/** Band of a confirmed class with no registered CVSS v3.1 profile; the sink keeps it and attaches no score. */
export const UNCALIBRATED_CONFIRMED_SEVERITY: Finding['severity'] = 'medium'

type ReceiptProvenance = Partial<
  Pick<
    ReplayProofReceiptRow['receipt'],
    'target' | 'requiredRole' | 'resourceTenant' | 'oracleEvents'
  >
>

export interface ConfirmedSeverityInput {
  /** Outcome class (the receipt's verified class wins, exactly as in `FindingSink.confirm`). */
  readonly vulnClass: string
  /** Confirmed terminal method; absent when the producer claims no state-changing effect (scored as a read). */
  readonly method?: string
  readonly receipt?: {
    readonly receipt?: ReceiptProvenance
    readonly verification?: Partial<
      Pick<ReplayProofReceiptRow['verification'], 'confirmed' | 'vulnClass'>
    >
  }
  /** Host-built receipt (kernel / matrix custody): only then may its `secret_disclosed` event mark sensitive data. */
  readonly hostCustody: boolean
}

/** Deterministic CVSS v3.1 of a confirmed outcome, or `null` when its verified class has no calibrated profile. */
export function confirmedCvssOf(input: ConfirmedSeverityInput): VerifiedCvss31 | null {
  const provenance: ReceiptProvenance = input.receipt?.receipt ?? {}
  const verification = input.receipt?.verification
  const sensitive =
    input.hostCustody &&
    verification?.confirmed === true &&
    (provenance.oracleEvents ?? []).includes('secret_disclosed')
  return deriveVerifiedCvss31({
    vulnClass: verification?.vulnClass || input.vulnClass,
    method: provenance.target?.method || input.method || 'GET',
    authenticatedActor: Boolean(provenance.requiredRole || provenance.resourceTenant),
    crossTenant: Boolean(provenance.resourceTenant),
    ...(sensitive ? { effectDataClass: 'sensitive' as const } : {}),
  })
}

/** Severity band a producer hands `FindingSink.confirm` (identical to the band the sink calibrates). */
export function calibratedConfirmedSeverity(input: ConfirmedSeverityInput): Finding['severity'] {
  return confirmedCvssOf(input)?.severity ?? UNCALIBRATED_CONFIRMED_SEVERITY
}

/** Host custody verdict of one confirmed operation, as a kernel producer records it. */
export interface KernelCustodyReceiptInput {
  readonly vulnClass: string
  readonly target: ReplayProofReceiptRow['receipt']['target']
  readonly exchangeIds: readonly string[]
  readonly confirmed: boolean
  readonly rule: string
  /** Redacted kernel reason (also the receipt's claimed delta). */
  readonly reason: string
  readonly observed: string
}

/** Host-built receipt row of a kernel custody verdict (no OOB / browser custody; expected outcome `confirmed`). */
export function kernelCustodyReceiptRow(input: KernelCustodyReceiptInput): ReplayProofReceiptRow {
  const { vulnClass, reason } = input
  return {
    receipt: {
      vulnClass,
      target: input.target,
      exchangeIds: [...input.exchangeIds],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: reason,
    },
    verification: {
      confirmed: input.confirmed,
      vulnClass,
      rule: input.rule,
      reason,
      observed: input.observed,
      expected: 'confirmed',
    },
  }
}

/** Witness-replayed tenancy / RBAC confirmation: tenancy provenance, calibrated band, and guard code sites. */
export function witnessConfirmedCopy(input: {
  readonly receipt: ReplayProofReceiptRow
  readonly vulnClass: string
  readonly tenants: TenantProvenance
  readonly rolePremises: readonly IntraTenantRolePremise[]
  readonly operationKey: string | null
  readonly siblingGuard?: { readonly file: string; readonly line: number; readonly symbol: string }
}): {
  receipt: ReplayProofReceiptRow
  severity: Finding['severity']
  codeLocations: CodeLocation[]
} {
  const receipt = withTenantProvenance(input.receipt, input.tenants)
  const guard = input.siblingGuard
  return {
    receipt,
    severity: calibratedConfirmedSeverity({
      vulnClass: input.vulnClass,
      receipt,
      hostCustody: true,
    }),
    codeLocations: staticSiteCodeLocations([
      ...targetGuardSinkSites(input.rolePremises, input.operationKey),
      guard
        ? { file: guard.file, line: guard.line, label: `sibling role guard ${guard.symbol}` }
        : null,
    ]),
  }
}

/** Kernel-verdict tenancy evidence a producer already holds (named tenants of both sides, operation role floor). */
export interface TenantProvenance {
  readonly victimTenant?: string | null
  readonly attackerTenant?: string | null
  readonly requiredRole?: string | null
}

const sameTenant = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase()

/**
 * Bind the structural tenancy facts of a confirmed verdict onto its receipt row: `resourceTenant` (the victim tenant)
 * only when both tenants are named and differ, `requiredRole` only when the verdict names one. Existing receipt
 * provenance is never overwritten.
 */
export function withTenantProvenance(
  row: ReplayProofReceiptRow,
  tenants: TenantProvenance,
): ReplayProofReceiptRow {
  const victim = tenants.victimTenant?.trim() ?? ''
  const attacker = tenants.attackerTenant?.trim() ?? ''
  const role = tenants.requiredRole?.trim() ?? ''
  const crossTenant = Boolean(victim && attacker && !sameTenant(victim, attacker))
  const receipt = {
    ...row.receipt,
    ...(crossTenant && !row.receipt.resourceTenant ? { resourceTenant: victim } : {}),
    ...(role && !row.receipt.requiredRole ? { requiredRole: role } : {}),
  }
  return { ...row, receipt }
}

/** Host-attested static site of a confirmed finding (workspace-qualified `repo/path` file, 1-based line). */
export interface StaticSinkSite {
  readonly file: string
  readonly line: number
  readonly label: string
}

/**
 * `sinkFile:sinkLine` sites -> finding `codeLocations` (deduplicated, invalid lines dropped). The first path segment
 * names the mounted repo; the sink's repo-relative normalization handles `local/<repo>/` mounts.
 */
export function staticSiteCodeLocations(
  sites: readonly (StaticSinkSite | null | undefined)[],
): CodeLocation[] {
  const out: CodeLocation[] = []
  const seen = new Set<string>()
  for (const site of sites) {
    if (!site || !Number.isInteger(site.line) || site.line < 1) continue
    const file = site.file.trim().split('\\').join('/')
    const repo = file.split('/').find(Boolean) ?? ''
    const key = `${file}:${site.line}`
    if (!repo || repo === file || seen.has(key)) continue
    seen.add(key)
    out.push({ repo, file, startLine: site.line, endLine: site.line, label: site.label })
  }
  return out
}

/** Target-handler white-box guard sites the kernel bound for `operationKey` (the guarded handler's own line). */
export function targetGuardSinkSites(
  premises: readonly IntraTenantRolePremise[],
  operationKey: string | null,
): StaticSinkSite[] {
  if (!operationKey) return []
  return premises.flatMap(p =>
    p.kind === 'whitebox_guard' && p.scope === 'target' && p.operationKey === operationKey
      ? [{ file: p.file, line: p.line, label: `role-guarded handler ${p.symbol}` }]
      : [],
  )
}

/**
 * Static sites of the host-rederived restricted-field premise a confirmed mass-assignment custody request carries:
 * the request-to-model bind site, the declared restriction / read-only schema line, or the privileged sibling guard.
 */
export function restrictedFieldSinkSites(req: NonAuthzCustodyRequest): StaticSinkSite[] {
  if (req.family !== 'protocol_state' || req.input.oracle !== 'authority_twin_mass_assign')
    return []
  const premise = req.input.input.restrictedFieldPremise
  if (!premise) return []
  switch (premise.kind) {
    case 'schema_read_only':
      return [
        { file: premise.file, line: premise.line, label: `read-only field ${premise.schemaRef}` },
      ]
    case 'whitebox_declared_restriction':
      return [{ file: premise.file, line: premise.line, label: 'declared field restriction' }]
    case 'whitebox_server_managed':
      return [
        { ...premise.bindSite, label: 'request body bound to model' },
        { ...premise.managedSite, label: 'server-managed field' },
      ]
    case 'privileged_sibling_writer': {
      const guard = premise.rolePremise
      return guard.kind === 'whitebox_guard'
        ? [{ file: guard.file, line: guard.line, label: `privileged writer ${guard.symbol}` }]
        : []
    }
    default:
      return []
  }
}

/** Copy of a confirmed single-operation proof (the probe plus its same-request control replay step). */
export interface ConfirmedProbeSpecInput {
  readonly origin: string
  readonly method: HttpMethod
  readonly pathAndQuery: string
  readonly stepDescription: string
  readonly title: string
  readonly category: DeclarativeReplaySpec['category']
  readonly cwe: string
  readonly severity: Finding['severity']
  readonly severityRationale: string
  readonly impact: string
  readonly remediation: string
  readonly recheckInstructions: string
}

/** Two-step `http_chain` replay spec of a host-confirmed single-operation proof (shared by kernel custody producers). */
export function buildConfirmedProbeReplaySpec(
  input: ConfirmedProbeSpecInput,
): DeclarativeReplaySpec {
  const { origin, method, pathAndQuery } = input
  const step = {
    id: 'proof_1',
    role: 'probe' as const,
    description: input.stepDescription,
    request: { origin, method, pathAndQuery, followRedirects: false },
  }
  return {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin,
    title: input.title,
    category: input.category,
    cwe: input.cwe,
    severity: input.severity,
    severityRationale: input.severityRationale,
    impact: input.impact,
    remediation: input.remediation,
    recheckInstructions: input.recheckInstructions,
    steps: [step, { ...step, id: 'proof_2', role: 'control' as const }],
  }
}
