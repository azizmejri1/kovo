/**
 * Canonical endpoint attribution for host-kernel-confirmed findings (`verify_chain` adjudication and the C11
 * `prove_hypothesis` Proof Compiler both persist through `persistConfirmedKernelFinding`).
 *
 * Every confirmed finding is bound to its run endpoint-inventory row through the SAME resolver the matrix sweep uses
 * (`resolveMatrixTenancyEndpoint`: exact template -> template-shape match -> registered `surface_probe` row), so exports
 * carry the parameterized `endpoint` template (never a concrete minted id, never `"/"`), its `endpointId`, `method`, a
 * deterministic `fingerprintHash`, and clean repo-relative `codeLocations`. Without it SARIF fell back to `endpoint: "/"`
 * and every kernel finding on one origin collided on a single logical location.
 */
import { createHash, randomUUID } from 'node:crypto'
import type { CodeLocation, Finding, HttpMethod } from '../../domain.ts'
import { preserveAnonSentinelOnProbeSteps } from '../../replay-spec.ts'
import { computeFindingFingerprint } from '../core/dedup/finding-fingerprint.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../store.ts'
import { agentProofAttribution } from '../verify/inline/exec-verify.ts'
import { resolveMatrixTenancyEndpoint } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds, type ReplayTranscriptExchange } from './finding-narrative.ts'
import type { V9CoverageLedger } from './live-seam-helpers.ts'

/** `local/<hash>/` workspace-mount prefix (uploaded local repos mount as owner `local`, repo `<hash>`). */
const LOCAL_MOUNT_PREFIX_RE = /^local\/([^/]+)\/(?=.)/
const LEADING_REL_RE = /^(?:\.\/|\/)+/

/**
 * Repo-relative code location: strips a `local/<hash>/` mount prefix (re-homing it onto repo `local/<hash>`), an
 * `<owner>/<repo>/` prefix that repeats a qualified repo id, and leading `./` or `/`. Traversal or empty paths -> `null`.
 */
export function toRepoRelativeCodeLocation(loc: CodeLocation): CodeLocation | null {
  let repo = loc.repo.trim().replace(/^\/+|\/+$/g, ''), file = loc.file.trim().replace(/\\/g, '/').replace(LEADING_REL_RE, '')
  const local = LOCAL_MOUNT_PREFIX_RE.exec(file)
  if (local) {
    file = file.slice(local[0].length)
    if (!repo || repo === 'local' || repo === `local/${local[1]}`) repo = `local/${local[1]}`
  } else if (repo.includes('/') && file.startsWith(`${repo}/`)) file = file.slice(repo.length + 1)
  file = file.replace(LEADING_REL_RE, '')
  if (!repo || !file || file.split('/').some(seg => seg === '..')) return null
  return { ...loc, repo, file }
}

export interface KernelFindingAttribution {
  readonly endpointId: string
  readonly endpoint: string
  readonly method: HttpMethod
  readonly fingerprintHash: string
  readonly codeLocations?: CodeLocation[]
}

/**
 * Resolve the canonical endpoint attribution of one kernel-confirmed terminal: endpoint-inventory row (registering a
 * normalized `surface_probe` template when recon never saw the route), redacted template, clean code location, and the
 * `(origin, template, method, cwe)` fingerprint shared with dedup + SARIF partial fingerprints.
 */
export function resolveKernelFindingAttribution(input: {
  readonly storage: Pick<Store, 'listEndpoints' | 'upsertEndpoint'>
  readonly run: Pick<Run, 'id' | 'scopeRevision'>
  readonly origin: string; readonly method: string; readonly path: string
  readonly vulnClass: string; readonly cwe?: string; readonly category?: string
  readonly secrets: readonly NamedSecret[]
}): KernelFindingAttribution {
  const resolved = resolveMatrixTenancyEndpoint(input.storage, input.run, { origin: input.origin, method: input.method, path: input.path, vulnClass: input.vulnClass })
  const endpoint = redact(resolved.pathTemplate, input.secrets)
  const fingerprintHash = computeFindingFingerprint({ origin: input.origin, cwe: input.cwe, category: input.category, endpoint, method: resolved.method }).hash
  const codeLocation = resolved.codeLocation ? toRepoRelativeCodeLocation(resolved.codeLocation) : null
  return { endpointId: resolved.endpointId, endpoint, method: resolved.method, fingerprintHash, ...(codeLocation ? { codeLocations: [codeLocation] } : {}) }
}

/** Persist one kernel-confirmed v9 finding (replay spec + proof receipt + artifact) with its canonical endpoint attribution. */
export function persistConfirmedKernelFinding(input: {
  storage: Store; run: Run; assignment: Assignment; draft: CompiledReplayDraft; vulnClass: string
  reason: string; script: string; receiptRow: ReplayProofReceiptRow; exchangeIds: string[]; secrets: readonly NamedSecret[]; coverage: V9CoverageLedger
  /** D4: host-recorded request headers of the terminal probe hop (restores the exact anon sentinel on the persisted probe step). */
  terminalSentHeaders?: Readonly<Record<string, string>>
  /** Kernel replay transcript: cited `gx-*` exchanges are persisted to `broker_exchanges` and the receipt display IDs remapped. */
  transcript?: readonly ReplayTranscriptExchange[]
}): string {
  const { storage, run, assignment, draft, script, secrets } = input
  const origin = draft.terminal.origin, shape = kernelReceiptShape(input.receiptRow, draft.hops.map(h => h.personaId)) // all-anonymous proof → missing_authentication (CWE-306), never BOLA
  const vulnClass = kernelFindingVulnClass({ vulnClass: input.vulnClass, hopActors: shape.hopActors, method: draft.terminal.method, path: draft.terminal.path, exchanges: input.transcript ?? [] })
  const asset = run.candidates.find(c => c.origin.toLowerCase() === origin.toLowerCase()) ?? run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]!
  const findingId = randomUUID()
  const attribution = agentProofAttribution(vulnClass), located = resolveKernelFindingAttribution({ storage, run, origin, method: draft.terminal.method, path: draft.terminal.path, vulnClass, cwe: attribution.cwe, category: attribution.category, secrets })
  const linked = linkReceiptExchangeIds(input.receiptRow, input.transcript ?? [], ex => storage.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(ex), secrets }).id)
  const receiptRow = linked.row, exchangeIds = [...new Set([...receiptRow.receipt.exchangeIds.filter(id => linked.persistedIds.includes(id)), ...input.exchangeIds])] // replay pair (control first), then exploration
  const story = composeKernelFindingNarrative({ vulnClass, attribution, method: draft.terminal.method, path: draft.terminal.path, ...shape, exchanges: input.transcript ?? [] })
  const artifact = storage.addArtifact(run, assignment, 'replay', `v9 kernel-verified · ${draft.terminal.method} ${draft.terminal.path}`,
    JSON.stringify({ vulnClass, terminal: draft.terminal, causalEdges: draft.causalEdges, receipt: receiptRow, exchangeIds, kernelReason: input.reason }, null, 2), `v9-verify:${findingId}`, secrets)
  const proofRecord: AgentScriptProofRecord = { replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: createHash('sha256').update(script).digest('hex'), artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now() }
  const origins = [...new Set([origin, ...draft.hops.map(h => h.origin)])]
  const terminalStepId = draft.hops[draft.hops.length - 1]?.hopId
  const replaySpec = terminalStepId && input.terminalSentHeaders
    ? preserveAnonSentinelOnProbeSteps(draft.replaySpec, new Map([[terminalStepId, input.terminalSentHeaders]]))
    : draft.replaySpec
  const specRow = storage.createReplaySpec(run, assignment, findingId, replaySpec, origins, { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord })
  const finding: Finding = {
    id: findingId, origin, ...located, title: story.title, status: 'confirmed', severity: draft.terminal.impactTier === 'privileged_state_mutation' ? 'high' : 'medium',
    reason: redact(story.reason, secrets), remediation: redact(story.remediation, secrets), impact: redact(story.impact, secrets), recheck: redact(story.recheck, secrets),
    category: attribution.category, cwe: attribution.cwe, confidence: 'high', verification: story.verification,
    verificationTier: 'runtime_confirmed', findingKind: draft.hops.length >= 2 ? 'multi_step_chain' : undefined,
    replaySpecId: specRow.id, exchangeIds: exchangeIds.slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision, // kovo-cap: render:finding evidence list (full set on the receipt artifact)
  }
  // Canonical attribution dedupes same (origin, template, method, cwe) terminals into one row: return the PERSISTED id.
  const persistedId = storage.upsertChainFinding(run, asset.id, finding, specRow.id, origins)?.id ?? findingId
  input.coverage.report({ origin, category: attribution.category, status: 'reported', summary: finding.title, linkedFindingId: persistedId,
    route: `${draft.terminal.method.toUpperCase()} ${draft.terminal.path.split('?')[0]}`, exchangeIds: finding.exchangeIds ?? [] })
  return persistedId
}
