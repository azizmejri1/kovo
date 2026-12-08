/**
 * FindingSink — the ONE confirmed-finding persistence seam (layer `verify`), shared by `agentic` and `--no-llm`.
 *
 * Every kernel-confirmed outcome (v9 `verify_chain` + C11 `prove_hypothesis` kernel receipts, `submit_verify_script` /
 * `verify_claim` / `run_experiment` script proofs, v10 matrix-sweep tenancy/RBAC verdicts, and modern-SaaS corroborated
 * verdicts) is persisted by `FindingSink.confirm`, which:
 *   1. short-circuits idempotent kinds (deterministic matrix / corroborated ids) as `created: false`;
 *   2. binds the canonical endpoint attribution (endpoint-inventory row, redacted template, `method`, deterministic
 *      `fingerprintHash`, clean repo-relative `codeLocations`) — never a concrete minted id, never `endpoint: "/"`;
 *   3. writes the receipt artifact + inline-verified replay spec, then calls `Store.upsertChainFinding` exactly once;
 *   4. reports the route to the run coverage ledger and bumps ONE truthful `confirmedPersisted` counter only when a
 *      NEW confirmed row was created (repeat confirms and canonical-dedupe merges never re-count);
 *   5. supersedes every open C19 `verification_leads` row on the same `(run, origin, operationKey)`.
 * Confirmed-only: a non-`confirmed` finding copy is a fail-closed `InvariantError` (unverified candidates are leads).
 */
import { createHash, randomUUID } from 'node:crypto'
import type { CodeLocation, Finding, HttpMethod } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
  normalizeOrigin,
} from '../core/dedup/finding-fingerprint.ts'
import {
  mintOperationKey,
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
  type CanonicalOperationKey,
} from '../protocol/operation-key.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import {
  InvariantError,
  type AgentScriptProofRecord,
  type Assignment,
  type Run,
  type Store,
} from '../store.ts'
import type { SeamTrace } from '../core/ports/run-graph.ts'
import { deriveVerifiedCvss31, type EffectDataClass } from './cvss-v31.ts'

export type ConfirmedOutcomeKind = 'kernel' | 'script_proof' | 'matrix_tenancy' | 'corroborated'

/**
 * Producer-owned finding copy; the sink owns id, origin, attribution, spec/evidence binding and scope revision.
 * `status` is the literal `'confirmed'`: the sink persists kernel-confirmed outcomes only.
 */
type ConfirmedFindingCopy = Omit<
  Finding,
  | 'id'
  | 'origin'
  | 'endpointId'
  | 'endpoint'
  | 'method'
  | 'fingerprintHash'
  | 'replaySpecId'
  | 'evidenceIds'
  | 'scopeRevision'
  | 'status'
> & { readonly status: 'confirmed' }

/** Receipt-derived proof identity handed to replay-spec builders that cite the persisted receipt artifact. */
interface ConfirmedProofBinding {
  readonly artifactId: string
  readonly receiptSha256: string
  readonly confirmedAt: number
}

interface ConfirmedOutcomeBase {
  /** Terminal route the finding is attributed to (`path` may carry a query; attribution strips it). */
  readonly origin: string
  readonly method: string
  readonly path: string
  /**
   * Multiplexed protocol opId (`gql:…`, `next-action:…`, `trpc:…`, `jsonrpc:…`, `msg:…`) of the confirmed operation.
   * Falls back to a protocol `#<opId>` suffix on `path`; REST outcomes omit it (keys stay byte-identical).
   */
  readonly opId?: string
  readonly vulnClass: string
  readonly sourceOrigins: readonly string[]
  readonly finding: ConfirmedFindingCopy
  /** Durable receipt artifact (JSON-serialized by the sink under a per-kind `<prefix>:<findingId>` key). */
  readonly artifact: { readonly title: string; readonly payload: unknown }
  readonly receipt: ReplayProofReceiptRow
  /** Proof script digest; defaults to the serialized-receipt digest (host-adjudicated proofs carry no script). */
  readonly scriptSha256?: string
  readonly replaySpec:
    | DeclarativeReplaySpec
    | ((proof: ConfirmedProofBinding) => DeclarativeReplaySpec)
}

/** Tagged union of every kernel-confirmed outcome the host persists. */
export type ConfirmedOutcome =
  | (ConfirmedOutcomeBase & {
      readonly kind: 'kernel' | 'script_proof'
      /** Pre-minted id (the confirm-veto judge records it before persistence); a fresh UUID otherwise. */
      readonly findingId?: string
    })
  | (ConfirmedOutcomeBase & {
      readonly kind: 'matrix_tenancy' | 'corroborated'
      /** Deterministic per-(run, oracle, route) id: a repeat confirm is a no-op `created: false`. */
      readonly findingId: string
    })

export interface ConfirmedFindingRef {
  /** The PERSISTED row id (canonical dedupe may merge into an earlier row). */
  readonly findingId: string
  /** True only when this confirm created a new finding row. */
  readonly created: boolean
}

interface FindingCoverageLedger {
  report(entry: {
    origin: string
    category: string
    status: 'reported'
    summary: string
    linkedFindingId: string
    route: string
    exchangeIds: string[]
  }): void
}

type FindingSinkStorage = Pick<
  Store,
  | 'addArtifact'
  | 'createReplaySpec'
  | 'upsertChainFinding'
  | 'queryFindings'
  | 'listEndpoints'
  | 'upsertEndpoint'
  | 'supersedeVerificationLeadByOperation'
>

interface FindingSinkDeps {
  readonly storage: FindingSinkStorage
  readonly run: Run
  readonly assignment: Assignment
  readonly secrets: readonly NamedSecret[]
  readonly coverage?: FindingCoverageLedger
  /** Live run metrics the counter writes through to (`getMetrics()` / worker outcome text). */
  readonly metrics?: { confirmedPersisted: number }
  /** Run seam trace: counts `finding.cvss_v31.calibrated` (snapshotted on `seam.session.closed`). */
  readonly trace?: Pick<SeamTrace, 'count'>
  /** C19 W1: every confirmed operation suppresses the run's review leads on it (`RunSession` escrow). */
  readonly onConfirmedOperation?: (
    origin: string,
    method: string,
    path: string,
    opId?: string,
  ) => void
}

export interface FindingSink {
  confirm(outcome: ConfirmedOutcome): ConfirmedFindingRef
  /** Fold a confirm persisted by a seam that owns its own sink instance (corroborated verifier hook) into this counter. */
  adoptPersisted(ref: ConfirmedFindingRef): void
  readonly confirmedPersisted: number
}

const ARTIFACT_KEY_PREFIX: Readonly<Record<ConfirmedOutcomeKind, string>> = {
  kernel: 'v9-verify',
  script_proof: 'v10-script-verify',
  matrix_tenancy: 'v10-matrix',
  corroborated: 'v9-corroborated',
}

const VALID_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
])
const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

/** `local/<hash>/` workspace-mount prefix (uploaded local repos mount as owner `local`, repo `<hash>`). */
const LOCAL_MOUNT_PREFIX_RE = /^local\/([^/]+)\/(?=.)/
const LEADING_REL_RE = /^(?:\.\/|\/)+/

/**
 * Repo-relative code location: strips a `local/<hash>/` mount prefix (re-homing it onto repo `local/<hash>`), an
 * `<owner>/<repo>/` prefix that repeats a qualified repo id, and leading `./` or `/`. Traversal or empty paths -> `null`.
 */
export function toRepoRelativeCodeLocation(loc: CodeLocation): CodeLocation | null {
  let repo = loc.repo.trim().replace(/^\/+|\/+$/g, '')
  let file = loc.file.trim().replace(/\\/g, '/').replace(LEADING_REL_RE, '')
  const local = LOCAL_MOUNT_PREFIX_RE.exec(file)
  if (local) {
    file = file.slice(local[0].length)
    if (!repo || repo === 'local' || repo === `local/${local[1]}`) repo = `local/${local[1]}`
  } else if (repo.includes('/') && file.startsWith(`${repo}/`)) file = file.slice(repo.length + 1)
  file = file.replace(LEADING_REL_RE, '')
  if (!repo || !file || file.split('/').some(seg => seg === '..')) return null
  return { ...loc, repo, file }
}

/** Page size for the run endpoint-inventory scan; the scan pages until exhausted (no silent truncation). */
const ENDPOINT_SCAN_PAGE = 500

/**
 * Resolve the run endpoint-inventory row of a confirmed terminal: an exact `(origin, method, pathTemplate)` row first,
 * then any row whose template shape matches the concrete path (`/surveys/:surveyId` ≡ `/surveys/<cuid>`), else register
 * a `surface_probe` row under the normalized template. Never returns without an endpoint id.
 */
function resolveFindingEndpoint(
  storage: Pick<Store, 'listEndpoints' | 'upsertEndpoint'>,
  run: Pick<Run, 'id' | 'scopeRevision'>,
  target: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly vulnClass: string
  },
): {
  readonly endpointId: string
  readonly method: HttpMethod
  readonly pathTemplate: string
  readonly codeLocation: CodeLocation | null
} {
  const upper = target.method.toUpperCase()
  const method = (VALID_METHODS.has(upper) ? upper : 'GET') as HttpMethod
  const rawPath = (target.path.split(/[?#]/, 1)[0] ?? '') || '/'
  const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  const origin = normalizeOrigin(target.origin)
  const shape = normalizeEndpointTemplate(path)
  let shapeMatch:
    | {
        readonly id: string
        readonly pathTemplate: string
        readonly codeLocation: CodeLocation | null
      }
    | undefined
  for (let offset = 0; ; offset += ENDPOINT_SCAN_PAGE) {
    const page = storage.listEndpoints(run.id, {
      method,
      orderBy: 'updated',
      limit: ENDPOINT_SCAN_PAGE,
      offset,
    })
    for (const ep of page) {
      if (normalizeOrigin(ep.origin) !== origin) continue
      if (ep.pathTemplate === path) {
        return {
          endpointId: ep.id,
          method,
          pathTemplate: ep.pathTemplate,
          codeLocation: ep.codeLocation ?? null,
        }
      }
      if (!shapeMatch && normalizeEndpointTemplate(ep.pathTemplate) === shape) shapeMatch = ep
    }
    if (page.length < ENDPOINT_SCAN_PAGE) break
  }
  if (shapeMatch) {
    const { id, pathTemplate, codeLocation } = shapeMatch
    return { endpointId: id, method, pathTemplate, codeLocation: codeLocation ?? null }
  }
  const row = storage.upsertEndpoint({
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin: target.origin,
    method,
    pathTemplate: normalizeEndpointTemplate(path, { preserveCase: true }),
    source: 'surface_probe',
    testedClasses: [target.vulnClass],
  })
  return {
    endpointId: row.id,
    method,
    pathTemplate: row.pathTemplate,
    codeLocation: row.codeLocation ?? null,
  }
}

/** Protocol opId of a confirmed outcome: explicit `opId` first, else a protocol `#<opId>` suffix on `path`, else `''`. */
function confirmedOpIdOf(outcome: Pick<ConfirmedOutcomeBase, 'opId' | 'path'>): string {
  return protocolOpIdOf(outcome.opId) || protocolOpIdOf(splitOperationSuffix(outcome.path).opId)
}

/** Canonical attribution fields persisted on the finding row JSON next to the `Finding` contract fields. */
interface FindingAttribution extends Pick<Finding, 'fingerprintHash' | 'codeLocations'> {
  readonly endpointId: string
  readonly endpoint: string
  readonly method: HttpMethod
}

/**
 * Canonical endpoint attribution: endpoint-inventory row, redacted template, clean code locations (producer-supplied
 * handler locations win over the inventory row's), and the `(origin, template, method, cwe)` fingerprint shared with
 * dedup + SARIF partial fingerprints.
 */
function resolveFindingAttribution(
  deps: Pick<FindingSinkDeps, 'storage' | 'run' | 'secrets'>,
  outcome: ConfirmedOutcome,
): {
  readonly attribution: FindingAttribution
  /** Minted from the resolved inventory template (never a producer-supplied raw key). */
  readonly operationKey: CanonicalOperationKey
  readonly opId: string
} {
  const resolved = resolveFindingEndpoint(deps.storage, deps.run, outcome)
  const opId = confirmedOpIdOf(outcome)
  // Multiplexed transports (one `/graphql`, one page receiving several Server Actions) key on the opId so distinct
  // confirmed operations never collapse or supersede each other's leads; REST keeps the legacy `METHOD path` key.
  const operationKey = mintOperationKey({
    method: resolved.method,
    endpoint: withOperationSuffix(resolved.pathTemplate, opId),
  })
  const endpoint = redact(resolved.pathTemplate, deps.secrets)
  const { cwe, category } = outcome.finding
  const fingerprintHash = computeFindingFingerprint({
    origin: outcome.origin,
    ...(cwe !== undefined ? { cwe } : {}),
    ...(category !== undefined ? { category } : {}),
    endpoint,
    method: resolved.method,
    ...(opId ? { opId } : {}),
  }).hash
  const raw = outcome.finding.codeLocations?.length
    ? outcome.finding.codeLocations
    : resolved.codeLocation
      ? [resolved.codeLocation]
      : []
  const codeLocations = raw.flatMap(loc => toRepoRelativeCodeLocation(loc) ?? [])
  const attribution: FindingAttribution = {
    endpointId: resolved.endpointId,
    endpoint,
    method: resolved.method,
    fingerprintHash,
    ...(codeLocations.length > 0 ? { codeLocations } : {}),
  }
  return { attribution, operationKey, opId }
}

/** Host-custody outcome kinds: their receipt rows are built by host confirmers, never copied from worker claims. */
const HOST_CUSTODY_OUTCOME_KINDS: ReadonlySet<ConfirmedOutcome['kind']> = new Set([
  'kernel',
  'matrix_tenancy',
  'corroborated',
])

/**
 * Structural data class of a confirmed effect, read from the live receipt only: a host-custody outcome whose
 * host-confirmed receipt carries the closed-enum `secret_disclosed` oracle event is `sensitive`. Worker-built
 * (`script_proof`) or unconfirmed receipts yield `undefined` (the verified-class default applies), so worker
 * assertions can never raise a score. Exact enum-code membership only; no word-list matching.
 */
function effectDataClassOf(outcome: ConfirmedOutcome): EffectDataClass | undefined {
  if (!HOST_CUSTODY_OUTCOME_KINDS.has(outcome.kind)) return undefined
  if (outcome.receipt.verification?.confirmed !== true) return undefined
  const events = outcome.receipt.receipt?.oracleEvents ?? []
  return events.includes('secret_disclosed') ? 'sensitive' : undefined
}

/**
 * C27-E01: attach the deterministic CVSS v3.1 vector/score of a confirmed outcome and calibrate its severity to the
 * CVSS band. Inputs are host-verified only (kernel class, terminal method, receipt role/tenant provenance, typed
 * effect data class); an unmapped class keeps the producer severity uncalibrated.
 */
function calibrateFindingCvss(
  outcome: ConfirmedOutcome,
  trace: Pick<SeamTrace, 'count'> | undefined,
): ConfirmedFindingCopy {
  // Untyped producers may hand a partial receipt: absent provenance falls back to the outcome's own route/class.
  const receipt: Partial<ReplayProofReceiptRow['receipt']> = outcome.receipt.receipt ?? {}
  const verification: Partial<ReplayProofReceiptRow['verification']> =
    outcome.receipt.verification ?? {}
  const effectDataClass = effectDataClassOf(outcome)
  const cvss = deriveVerifiedCvss31({
    vulnClass: verification.vulnClass || outcome.vulnClass,
    method: receipt.target?.method || outcome.method,
    authenticatedActor: Boolean(receipt.requiredRole || receipt.resourceTenant),
    crossTenant: Boolean(receipt.resourceTenant),
    ...(effectDataClass ? { effectDataClass } : {}),
  })
  if (!cvss) return outcome.finding
  trace?.count('finding.cvss_v31.calibrated')
  return {
    ...outcome.finding,
    severity: cvss.severity,
    cvssScore: cvss.score,
    cvssVector: cvss.vector,
    cvssComponents: cvss.components,
  }
}

/** Build the run-bound sink every confirmer persists through (one per live seam / `--no-llm` sweep). */
export function createFindingSink(deps: FindingSinkDeps): FindingSink {
  const { storage, run, assignment, secrets } = deps
  let confirmedPersisted = 0
  const count = (ref: ConfirmedFindingRef): void => {
    if (!ref.created) return
    confirmedPersisted += 1
    if (deps.metrics) deps.metrics.confirmedPersisted += 1
  }
  const confirm = (outcome: ConfirmedOutcome): ConfirmedFindingRef => {
    // Runtime guard for untyped producers: anything but `confirmed` belongs in `verification_leads`, never here.
    const status: string = outcome.finding.status
    if (status !== 'confirmed') {
      throw new InvariantError(
        'invariant.finding_sink_confirmed_only',
        `FindingSink.confirm persists confirmed outcomes only (got status "${status}").`,
      )
    }
    const findingId = outcome.findingId ?? randomUUID()
    const idempotent = outcome.kind === 'matrix_tenancy' || outcome.kind === 'corroborated'
    // BH1-13: direct `(run_id, id)` lookup incl. superseded rows (never the 500-row default page).
    if (
      idempotent &&
      storage.queryFindings(run.id, { id: findingId, includeSuperseded: true, limit: 1 }).length > 0
    ) {
      return { findingId, created: false }
    }
    const { attribution, operationKey, opId } = resolveFindingAttribution(deps, outcome)
    const artifact = storage.addArtifact(
      run,
      assignment,
      'replay',
      outcome.artifact.title,
      JSON.stringify(outcome.artifact.payload, null, 2),
      `${ARTIFACT_KEY_PREFIX[outcome.kind]}:${findingId}`,
      secrets,
    )
    const receiptSha256 = sha256Hex(JSON.stringify(outcome.receipt))
    const confirmedAt = Date.now()
    const proof: AgentScriptProofRecord = {
      replaySpecId: '',
      findingId,
      verdict: 'confirmed',
      runtime: 'ts',
      scriptSha256: outcome.scriptSha256 ?? receiptSha256,
      artifactId: artifact.id,
      receipt: outcome.receipt,
      createdAt: confirmedAt,
    }
    const spec =
      typeof outcome.replaySpec === 'function'
        ? outcome.replaySpec({ artifactId: artifact.id, receiptSha256, confirmedAt })
        : outcome.replaySpec
    const origins = [...new Set(outcome.sourceOrigins)]
    const specRow = storage.createReplaySpec(run, assignment, findingId, spec, origins, {
      initialAttemptCount: 1,
      verifiedInline: true,
      proof,
    })
    const finding: Finding & FindingAttribution = {
      ...calibrateFindingCvss(outcome, deps.trace),
      id: findingId,
      origin: outcome.origin,
      ...attribution,
      replaySpecId: specRow.id,
      evidenceIds: [artifact.id],
      scopeRevision: run.scopeRevision,
    }
    const lowerOrigin = outcome.origin.toLowerCase()
    const asset =
      run.candidates?.find(c => c.origin.toLowerCase() === lowerOrigin) ??
      run.candidates?.find(c => run.approved?.includes(c.id)) ??
      run.candidates?.[0]
    const assetId = asset?.id ?? assignment.assetId ?? outcome.origin
    // Canonical attribution dedupes same (origin, template, method, cwe) terminals into one row: keep the PERSISTED id.
    const stored = storage.upsertChainFinding(run, assetId, finding, specRow.id, origins)
    const persistedId = stored?.id ?? findingId
    deps.coverage?.report({
      origin: outcome.origin,
      category: finding.category ?? outcome.vulnClass,
      status: 'reported',
      summary: finding.title,
      linkedFindingId: persistedId,
      route: `${outcome.method.toUpperCase()} ${outcome.path.split('?')[0]}`,
      exchangeIds: [...(finding.exchangeIds ?? [])],
    })
    // BH16-04: the repository matches the minted key and its canonical lead form (`:id` params, `#<opId>` kept).
    storage.supersedeVerificationLeadByOperation(run.id, outcome.origin, operationKey, persistedId)
    deps.onConfirmedOperation?.(outcome.origin, outcome.method, outcome.path, opId || undefined)
    const ref = { findingId: persistedId, created: persistedId === findingId }
    count(ref)
    return ref
  }
  return {
    confirm,
    adoptPersisted: count,
    get confirmedPersisted() {
      return confirmedPersisted
    },
  }
}
