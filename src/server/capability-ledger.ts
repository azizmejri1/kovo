/**
 * CapabilityLedger — v8 stateful causal attack graph backed by SQLite WAL.
 *
 * Enforces:
 * 1. Zero raw secrets: opaque `cap:hop_<id>:<slot>` handles + SHA-256 digests.
 * 2. Strict `capability_only` quarantine: `opaque_object_ref`, `policy_asymmetry`,
 *    `write_sink_handle`, and intermediate nodes fail closed in `assertPromotable`.
 * 3. Causal DAG integrity: 4 typed bindings, cycle rejection, monotonic timestamps.
 * 4. Attacker-origin lineage: `traceProvenanceToAttacker` rejects privileged shortcuts.
 * 5. Negative-edge 2-strike branch pruning & bounded `<= 2 KB` hop-checkpoint briefs.
 *
 * Facade over `storage/capability-ledger-*.ts` (vocabulary + types, brief helpers, row codecs, and
 * the read-side layer); this file keeps the connection, every SQLite write, and the brief finalizer.
 */
import { randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { scrubProofDraftPersonaCarryover } from './core/proof-draft-sanitize.ts'; import { scanSecrets } from './redact.ts'
import {
  ALWAYS_QUARANTINED_KINDS, BINDING_SET, canonicalPreconditionKey, DERIVED_CAPABILITY_HANDLE_RE,
  DERIVED_HANDLE_GLOBAL_RE, fail, KIND_SET, NEGATIVE_REASON_SET, PROMOTION_SET, PROVENANCE_SET, SURFACE_SET,
  TEMPORAL_SET,
} from './storage/capability-ledger-types.ts'
import type {
  AddCapabilityInput, AddCausalEdgeInput, CapabilityKind, CapabilityLedgerOptions, CapabilityNode,
  CapabilityProvenance, CapabilitySurface, CapabilityTemporalState, CausalActorContext, CausalEdge,
  CausalEdgeBindingKind, CompactCheckpointHop, HopCheckpointBrief, HopCheckpointBriefOptions, HopProofDraft,
  NegativeEdge, NegativeEdgeReason, PromotionStatus, RecordNegativeEdgeInput,
} from './storage/capability-ledger-types.ts'
import {
  BRIEF_TRIM_STAGES, compactBriefScalars, compactSpineHops, EXTRA_SECRET_PATTERNS, primaryHopSpine,
  sanitizeCheckpointHandleRef, sanitizeCheckpointText, sanitizeWorkflowNotebook, scrubNotebookItem,
  truncateBriefText, truncateUtf8Bytes,
} from './storage/capability-ledger-brief.ts'
import { dedupeStrings, reqEnum, reqSha256, reqStr, reqTimestamp, rowToNode } from './storage/capability-ledger-rows.ts'
import type { DbRow } from './storage/capability-ledger-rows.ts'
import { CapabilityLedgerReadLayer } from './storage/capability-ledger-read-layer.ts'

export {
  ALWAYS_QUARANTINED_KINDS, CAPABILITY_KINDS, CAPABILITY_PROVENANCES, CAPABILITY_SURFACES, CAPABILITY_TEMPORAL_STATES,
  CapabilityLedgerError, canonicalPreconditionKey, CAUSAL_EDGE_BINDING_KINDS, computeArtifactDigest,
  DERIVED_CAPABILITY_HANDLE_RE, formatDerivedCapabilityHandle, NEGATIVE_EDGE_REASONS, PROMOTION_STATUSES,
} from './storage/capability-ledger-types.ts'
export type {
  AddCapabilityInput, AddCausalEdgeInput, AttackerProvenanceResult, AttackerProvenanceViolation, CapabilityKind,
  CapabilityLedgerErrorCode, CapabilityLedgerOptions, CapabilityLedgerStats, CapabilityNode, CapabilityProvenance,
  CapabilitySurface, CapabilityTemporalState, CausalActorContext, CausalEdge, CausalEdgeBindingKind,
  CompactCheckpointHop, ContinuationParentContext, ContinuationParentContextInput, HopCheckpointBrief,
  HopCheckpointBriefOptions, HopCheckpointNextGoal, HopProofDraft, HopWorkflowNotebook, NearMissProofInput,
  NegativeEdge, NegativeEdgeReason, PredictedHopRef, PromotionStatus, RecordNegativeEdgeInput,
} from './storage/capability-ledger-types.ts'
export {
  sanitizeCheckpointHandleRef, sanitizeCheckpointText, sanitizeWorkflowNotebook, truncateBriefText,
} from './storage/capability-ledger-brief.ts'

export const DEFAULT_PRUNE_STRIKE_THRESHOLD = 2
export const DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES = 2048
const MIN_CHECKPOINT_BRIEF_MAX_BYTES = 512

/** Sanitize + bound a `HopProofDraft`; returns `undefined` when nothing actionable remains. */
export function sanitizeProofDraft(draft?: HopProofDraft | null, options: { stripPersonaBindings?: boolean } = {}): HopProofDraft | undefined {
  if (!draft || typeof draft !== 'object') return undefined
  const cleanText = (v: string, maxLen: number) => scrubNotebookItem(scrubProofDraftPersonaCarryover(v, { stripControlArm: options.stripPersonaBindings }), maxLen)
  const list = (items: unknown, maxItems: number, maxLen: number): string[] => Array.isArray(items)
    ? [...new Set(items.map(v => cleanText(String(v ?? ''), maxLen)).filter(Boolean))].slice(0, maxItems) : []
  const rejectedBy = typeof draft.rejectedBy === 'string' ? cleanText(draft.rejectedBy, 120) : ''
  const missingEvidence = list(draft.missingEvidence, 6, 110)
  const orderedHops = Array.isArray(draft.orderedHops) ? draft.orderedHops.map(v => cleanText(String(v ?? ''), 88)).filter(Boolean).slice(0, 8) : []
  const scriptSkeleton = typeof draft.scriptSkeleton === 'string' ? draft.scriptSkeleton.split('\n').map(l => cleanText(l, 100)).filter(Boolean).join('\n').slice(0, 560) : ''
  if (!rejectedBy && !missingEvidence.length && !orderedHops.length && !scriptSkeleton) return undefined
  return { ...(rejectedBy ? { rejectedBy } : {}), ...(missingEvidence.length ? { missingEvidence } : {}), ...(orderedHops.length ? { orderedHops } : {}), ...(scriptSkeleton ? { scriptSkeleton } : {}) }
}

/**
 * Strictly bound a canonical `v8.hop_checkpoint.v1` brief to `<= maxBytes` UTF-8 (default 2 KB),
 * preserving the root-to-terminal verified hop spine (see `BRIEF_TRIM_STAGES`).
 */
export function finalizeHopCheckpointBrief(rawBrief: HopCheckpointBrief, maxBytes = DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES): { brief: HopCheckpointBrief; checkpointJson: string; checkpointBytes: number } {
  const cap = Math.max(256, Math.min(DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, Math.floor(maxBytes)))
  const workflowNotebook = sanitizeWorkflowNotebook(rawBrief.workflowNotebook)
  const proofDraft = sanitizeProofDraft(rawBrief.proofDraft)
  const brief: HopCheckpointBrief = {
    ...rawBrief, schema: 'v8.hop_checkpoint.v1', verifiedHops: rawBrief.verifiedHops.map(h => ({ ...h })),
    capabilityHandles: [...rawBrief.capabilityHandles], nextGoal: { ...rawBrief.nextGoal },
    ...(rawBrief.prunedBranches ? { prunedBranches: rawBrief.prunedBranches.map(p => ({ ...p })) } : {}),
    ...(workflowNotebook ? { workflowNotebook } : {}), ...(proofDraft ? { proofDraft } : {}),
    doNotRediscover: true,
  }
  if (!workflowNotebook) delete brief.workflowNotebook
  if (!proofDraft) delete brief.proofDraft
  const measure = () => { const json = JSON.stringify(brief); return { json, bytes: Buffer.byteLength(json, 'utf8') } }
  let m = measure()
  if (m.bytes <= cap) return { brief, checkpointJson: m.json, checkpointBytes: m.bytes }
  brief.truncated = true
  for (const stage of BRIEF_TRIM_STAGES) {
    while (m.bytes > cap && stage(brief)) m = measure()
  }
  if (m.bytes > cap) { compactBriefScalars(brief); m = measure() }
  if (m.bytes > cap) { brief.nextGoal.goal = truncateUtf8Bytes(brief.nextGoal.goal, 12); brief.nextGoal.targetSurfaceKey = truncateUtf8Bytes(brief.nextGoal.targetSurfaceKey, 16); m = measure() }
  if (m.bytes > cap) compactSpineHops(brief, () => (m = measure()).bytes > cap)
  return { brief, checkpointJson: m.json, checkpointBytes: m.bytes }
}

export const isDerivedCapabilityHandle = (value: string): boolean => DERIVED_CAPABILITY_HANDLE_RE.test(value)

const SENSITIVE_KEY_RE =
  /^(?:raw[_-].*|password|passwd|secret|signing[_-]?(?:key|salt)|hmac[_-]?(?:key|secret)|private[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|bearer|jwt|cookie|set[_-]?cookie|authorization|auth[_-]?header|session[_-]?(?:id|token|cookie|value)|client[_-]?secret|token|credential)$/i
const HANDLE_KEY_RE = /(?:^|[_-])handle$|Handle$/

function assertNoRawSecretsInString(text: string, fieldPath: string): void {
  if (!text) return
  const masked = text.replace(DERIVED_HANDLE_GLOBAL_RE, '[cap_handle]')
  const redactHits = scanSecrets(masked, { jsonPaths: false, maxMatches: 1 })
  if (redactHits.length > 0) fail('RAW_SECRET_REJECTED', `Raw secret (${redactHits[0]!.kind}) rejected in ${fieldPath}; use cap:hop_<id>:<slot> + SHA-256 digest.`)
  for (const { kind, pattern } of EXTRA_SECRET_PATTERNS) {
    if (pattern.test(masked)) fail('RAW_SECRET_REJECTED', `Raw secret (${kind}) rejected in ${fieldPath}; use cap:hop_<id>:<slot> + SHA-256 digest.`)
  }
}

function assertNoRawSecretsInMetadata(value: unknown, fieldPath: string, depth = 0): void {
  if (depth > 8) fail('INVALID_ARGUMENT', `Metadata depth limit exceeded at ${fieldPath}.`)
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return
  if (typeof value === 'string') { assertNoRawSecretsInString(value, fieldPath); return }
  if (Array.isArray(value)) { value.forEach((v, i) => assertNoRawSecretsInMetadata(v, `${fieldPath}[${i}]`, depth + 1)); return }
  if (typeof value !== 'object') fail('INVALID_ARGUMENT', `Unsupported metadata value at ${fieldPath}.`)
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const childPath = `${fieldPath}.${key}`
    if (HANDLE_KEY_RE.test(key) && typeof entry === 'string' && entry.length > 0) {
      if (!DERIVED_CAPABILITY_HANDLE_RE.test(entry)) fail('RAW_SECRET_REJECTED', `Handle field ${childPath} requires cap:hop_<id>:<slot>.`)
      continue
    }
    if (SENSITIVE_KEY_RE.test(key)) {
      if (typeof entry === 'string' && DERIVED_CAPABILITY_HANDLE_RE.test(entry)) continue
      if (entry !== null && entry !== undefined && entry !== '') fail('RAW_SECRET_REJECTED', `Raw value rejected under sensitive key ${childPath}; use cap:hop_<id>:<slot>.`)
      continue
    }
    assertNoRawSecretsInMetadata(entry, childPath, depth + 1)
  }
}

/** Idempotently initializes the v8 CapabilityLedger SQLite tables and indexes. */
export function initCapabilityLedgerSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS capability_nodes (
      run_id TEXT NOT NULL DEFAULT 'default', cap_id TEXT NOT NULL, kind TEXT NOT NULL,
      promotion_status TEXT NOT NULL DEFAULT 'capability_only',
      terminal_impact_oracle_verified INTEGER NOT NULL DEFAULT 0,
      provenance TEXT NOT NULL, tenant_scope TEXT NOT NULL, actor_persona TEXT NOT NULL,
      service_origin TEXT NOT NULL, surface TEXT NOT NULL,
      temporal_state TEXT NOT NULL DEFAULT 'active', validity_ttl_ms INTEGER,
      parent_hop_receipt_ids_json TEXT NOT NULL DEFAULT '[]', artifact_digest TEXT NOT NULL,
      artifact_summary TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, cap_id),
      CHECK (promotion_status IN ('capability_only', 'terminal_eligible')),
      CHECK (kind NOT IN ('opaque_object_ref', 'policy_asymmetry', 'write_sink_handle') OR promotion_status = 'capability_only'),
      CHECK (promotion_status = 'capability_only' OR terminal_impact_oracle_verified = 1)
    );
    CREATE INDEX IF NOT EXISTS capability_nodes_run_kind ON capability_nodes (run_id, kind, temporal_state);
    CREATE INDEX IF NOT EXISTS capability_nodes_run_tenant_actor ON capability_nodes (run_id, tenant_scope, actor_persona);

    CREATE TABLE IF NOT EXISTS capability_causal_edges (
      run_id TEXT NOT NULL DEFAULT 'default', edge_id TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, actor_context_json TEXT NOT NULL,
      hop_receipt_id TEXT NOT NULL, edge_binding_kind TEXT NOT NULL,
      postcondition_cap_id TEXT, terminal_impact TEXT,
      source_timestamp_ms INTEGER NOT NULL, target_timestamp_ms INTEGER NOT NULL,
      binding_digest TEXT, metadata_json TEXT NOT NULL DEFAULT '{}', created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, edge_id),
      CHECK (source_timestamp_ms <= target_timestamp_ms),
      CHECK (postcondition_cap_id IS NOT NULL OR terminal_impact IS NOT NULL),
      CHECK (edge_binding_kind IN ('value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding')),
      FOREIGN KEY (run_id, postcondition_cap_id) REFERENCES capability_nodes(run_id, cap_id)
    );
    CREATE INDEX IF NOT EXISTS capability_causal_edges_post ON capability_causal_edges (run_id, postcondition_cap_id);
    CREATE INDEX IF NOT EXISTS capability_causal_edges_hop ON capability_causal_edges (run_id, hop_receipt_id);

    CREATE TABLE IF NOT EXISTS capability_negative_edges (
      run_id TEXT NOT NULL DEFAULT 'default', precondition_key TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, target_surface_key TEXT NOT NULL,
      hypothesis_class TEXT NOT NULL, falsified_by_exchange_ids_json TEXT NOT NULL,
      reason TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 1,
      pruned INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, precondition_key, target_surface_key, hypothesis_class),
      CHECK (reason IN ('invariant_enforced_hardened', 'control_blocked_cleanly', 'decoy_guard_verified')),
      CHECK (attempt_count >= 1), CHECK (pruned IN (0, 1))
    );
    CREATE INDEX IF NOT EXISTS capability_negative_edges_pruned ON capability_negative_edges (run_id, pruned, target_surface_key);
  `)
}

export class CapabilityLedger extends CapabilityLedgerReadLayer {
  readonly db: DatabaseSync
  readonly runId: string
  readonly pruneStrikeThreshold: number
  private readonly ownsClient: boolean

  constructor(dbOrPath: DatabaseSync | string, options: CapabilityLedgerOptions = {}) {
    super()
    this.runId = reqStr(options.runId ?? 'default', 'runId')
    const threshold = options.pruneStrikeThreshold ?? DEFAULT_PRUNE_STRIKE_THRESHOLD
    if (!Number.isInteger(threshold) || threshold < 1) fail('INVALID_ARGUMENT', 'pruneStrikeThreshold must be an integer >= 1.')
    this.pruneStrikeThreshold = threshold

    if (typeof dbOrPath === 'string') {
      const target = reqStr(dbOrPath, 'dbPath')
      if (target !== ':memory:') mkdirSync(dirname(resolve(target)), { recursive: true, mode: 0o700 })
      this.db = new DatabaseSync(target, { timeout: 5000 })
      this.ownsClient = true
      if (target !== ':memory:') this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;')
    } else {
      this.db = dbOrPath
      this.ownsClient = false
    }
    this.db.exec('PRAGMA foreign_keys = ON;')
    initCapabilityLedgerSchema(this.db)
  }

  close(): void { if (this.ownsClient) this.db.close() }

  addCapability(input: AddCapabilityInput): CapabilityNode {
    const capId = reqStr(input.capId, 'capId')
    if (!DERIVED_CAPABILITY_HANDLE_RE.test(capId)) fail('INVALID_HANDLE', `Capability ID '${capId}' must match cap:hop_<id>:<slot>.`)
    const kind = reqEnum<CapabilityKind>(input.kind, KIND_SET, 'kind')
    const provenance = reqEnum<CapabilityProvenance>(input.provenance, PROVENANCE_SET, 'provenance')
    const surface = reqEnum<CapabilitySurface>(input.surface, SURFACE_SET, 'surface')
    const temporalState = reqEnum<CapabilityTemporalState>(input.temporalState ?? 'active', TEMPORAL_SET, 'temporalState')
    const requestedStatus = reqEnum<PromotionStatus>(input.promotionStatus ?? 'capability_only', PROMOTION_SET, 'promotionStatus')

    let promotionStatus: PromotionStatus = 'capability_only'
    let oracleVerified = false
    if (ALWAYS_QUARANTINED_KINDS.has(kind)) {
      if (requestedStatus === 'terminal_eligible') fail('QUARANTINED_KIND', `Kind '${kind}' is permanently quarantined as 'capability_only'.`)
    } else if (requestedStatus === 'terminal_eligible') {
      if (input.terminalImpactOracleVerified !== true) fail('UNVERIFIED_TERMINAL_PROMOTION', `Capability '${capId}' requires terminalImpactOracleVerified=true.`)
      promotionStatus = 'terminal_eligible'
      oracleVerified = true
    } else {
      oracleVerified = input.terminalImpactOracleVerified === true
    }

    const tenantScope = reqStr(input.tenantScope, 'tenantScope')
    const actorPersona = reqStr(input.actorPersona, 'actorPersona')
    const serviceOrigin = reqStr(input.serviceOrigin, 'serviceOrigin')
    const artifactDigest = reqSha256(input.artifactDigest, 'artifactDigest')
    const artifactSummary = (input.artifactSummary ?? '').trim()
    const metadata = input.metadata ?? {}
    const parentHopReceiptIds = dedupeStrings(input.parentHopReceiptIds, 'parentHopReceiptIds')
    const validityTtlMs = input.validityTtlMs ?? null
    if (validityTtlMs !== null && (!Number.isInteger(validityTtlMs) || validityTtlMs < 0)) fail('INVALID_ARGUMENT', 'validityTtlMs must be a non-negative integer or null.')

    assertNoRawSecretsInString(tenantScope, 'tenantScope')
    assertNoRawSecretsInString(actorPersona, 'actorPersona')
    assertNoRawSecretsInString(serviceOrigin, 'serviceOrigin')
    assertNoRawSecretsInString(artifactSummary, 'artifactSummary')
    assertNoRawSecretsInMetadata(metadata, 'metadata')

    const createdAtMs = reqTimestamp(input.createdAtMs ?? Date.now(), 'createdAtMs')
    if (this.getCapability(capId)) fail('DUPLICATE_CAPABILITY', `Capability '${capId}' already exists.`)
    // Canonical dedup: a re-sealed plain object ref (same kind/artifact/tenant/actor/origin) IS the existing node — never one quarantined row per hop.
    const canonical = kind === 'opaque_object_ref' ? this.db.prepare('SELECT * FROM capability_nodes WHERE run_id = ? AND kind = ? AND artifact_digest = ? AND tenant_scope = ? AND actor_persona = ? AND service_origin = ? ORDER BY created_at_ms ASC, cap_id ASC LIMIT 1').get(this.runId, kind, artifactDigest, tenantScope, actorPersona, serviceOrigin) as DbRow | undefined : undefined
    if (canonical) return rowToNode(canonical)

    this.db.prepare(`
      INSERT INTO capability_nodes (
        run_id, cap_id, kind, promotion_status, terminal_impact_oracle_verified,
        provenance, tenant_scope, actor_persona, service_origin, surface,
        temporal_state, validity_ttl_ms, parent_hop_receipt_ids_json,
        artifact_digest, artifact_summary, metadata_json, created_at_ms, updated_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      this.runId, capId, kind, promotionStatus, oracleVerified ? 1 : 0,
      provenance, tenantScope, actorPersona, serviceOrigin, surface,
      temporalState, validityTtlMs, JSON.stringify(parentHopReceiptIds),
      artifactDigest, artifactSummary, JSON.stringify(metadata), createdAtMs, createdAtMs,
    )
    return this.getCapability(capId)!
  }

  updateTemporalState(capId: string, temporalState: CapabilityTemporalState, updatedAtMs = Date.now()): CapabilityNode {
    const state = reqEnum<CapabilityTemporalState>(temporalState, TEMPORAL_SET, 'temporalState')
    const ts = reqTimestamp(updatedAtMs, 'updatedAtMs')
    if (!this.getCapability(capId)) fail('CAPABILITY_NOT_FOUND', `Capability '${capId}' not found.`)
    this.db.prepare('UPDATE capability_nodes SET temporal_state = ?, updated_at_ms = ? WHERE run_id = ? AND cap_id = ?').run(state, ts, this.runId, capId)
    return this.getCapability(capId)!
  }

  markTerminalEligible(capId: string, oracleVerificationRef: string, updatedAtMs = Date.now()): CapabilityNode {
    const ref = reqStr(oracleVerificationRef, 'oracleVerificationRef')
    assertNoRawSecretsInString(ref, 'oracleVerificationRef')
    const ts = reqTimestamp(updatedAtMs, 'updatedAtMs')
    const existing = this.getCapability(capId) ?? fail('CAPABILITY_NOT_FOUND', `Capability '${capId}' not found.`)
    if (ALWAYS_QUARANTINED_KINDS.has(existing.kind)) fail('QUARANTINED_KIND', `Capability '${capId}' (${existing.kind}) is locked as 'capability_only'.`)
    this.db.prepare(`
      UPDATE capability_nodes
      SET promotion_status = 'terminal_eligible', terminal_impact_oracle_verified = 1, metadata_json = ?, updated_at_ms = ?
      WHERE run_id = ? AND cap_id = ?
    `).run(JSON.stringify({ ...existing.metadata, terminalOracleRef: ref }), ts, this.runId, capId)
    return this.getCapability(capId)!
  }

  addCausalEdge(input: AddCausalEdgeInput): CausalEdge {
    const edgeId = reqStr(input.edgeId ?? `edge_${randomUUID()}`, 'edgeId')
    const preconditionCapIds = dedupeStrings(input.preconditionCapIds, 'preconditionCapIds')
    if (preconditionCapIds.length === 0) fail('INVALID_ARGUMENT', 'preconditionCapIds must be non-empty.')
    const hopReceiptId = reqStr(input.hopReceiptId, 'hopReceiptId')
    const edgeBindingKind = reqEnum<CausalEdgeBindingKind>(input.edgeBindingKind, BINDING_SET, 'edgeBindingKind')
    const postconditionCapId = input.postconditionCapId ? reqStr(input.postconditionCapId, 'postconditionCapId') : null
    const terminalImpact = input.terminalImpact ? reqStr(input.terminalImpact, 'terminalImpact') : null
    if (!postconditionCapId && !terminalImpact) fail('INVALID_ARGUMENT', 'Causal edge must specify postconditionCapId or terminalImpact.')

    const actorContext: CausalActorContext = {
      persona: reqStr(input.actorContext?.persona, 'actorContext.persona'),
      ...(input.actorContext.tenantScope ? { tenantScope: reqStr(input.actorContext.tenantScope, 'actorContext.tenantScope') } : {}),
      ...(input.actorContext.roleLabel ? { roleLabel: reqStr(input.actorContext.roleLabel, 'actorContext.roleLabel') } : {}),
      ...(input.actorContext.serviceOrigin ? { serviceOrigin: reqStr(input.actorContext.serviceOrigin, 'actorContext.serviceOrigin') } : {}),
    }

    const sourceTimestampMs = reqTimestamp(input.sourceTimestampMs, 'sourceTimestampMs')
    const targetTimestampMs = reqTimestamp(input.targetTimestampMs, 'targetTimestampMs')
    if (sourceTimestampMs > targetTimestampMs) fail('NON_MONOTONIC_TIMESTAMP', `Edge '${edgeId}' has sourceTimestampMs > targetTimestampMs.`)

    const bindingDigest = input.bindingDigest ? reqSha256(input.bindingDigest, 'bindingDigest') : null
    const metadata = input.metadata ?? {}
    assertNoRawSecretsInString(hopReceiptId, 'hopReceiptId')
    if (terminalImpact) assertNoRawSecretsInString(terminalImpact, 'terminalImpact')
    assertNoRawSecretsInMetadata(actorContext, 'actorContext')
    assertNoRawSecretsInMetadata(metadata, 'metadata')

    for (const preId of preconditionCapIds) if (!this.getCapability(preId)) fail('CAPABILITY_NOT_FOUND', `Precondition '${preId}' not found.`)
    if (postconditionCapId && !this.getCapability(postconditionCapId)) fail('CAPABILITY_NOT_FOUND', `Postcondition '${postconditionCapId}' not found.`)
    if (this.getCausalEdge(edgeId)) fail('DUPLICATE_EDGE', `Causal edge '${edgeId}' already exists.`)

    const allEdges = this.listCausalEdges()
    // Check DAG acyclicity before cross-hop timestamps so back-edges always report CYCLE_DETECTED.
    if (postconditionCapId) {
      if (preconditionCapIds.includes(postconditionCapId)) fail('CYCLE_DETECTED', `Self-loop rejected on '${postconditionCapId}'.`)
      const preSet = new Set(preconditionCapIds)
      const adj = new Map<string, string[]>()
      for (const e of allEdges) {
        if (!e.postconditionCapId) continue
        for (const pre of e.preconditionCapIds) { const list = adj.get(pre) ?? []; list.push(e.postconditionCapId); adj.set(pre, list) }
      }
      const visited = new Set<string>([postconditionCapId])
      const queue = [postconditionCapId]
      while (queue.length > 0) {
        for (const next of adj.get(queue.shift()!) ?? []) {
          if (preSet.has(next)) fail('CYCLE_DETECTED', `Edge '${edgeId}' would introduce a cycle via '${next}'.`)
          if (!visited.has(next)) { visited.add(next); queue.push(next) }
        }
      }
    }

    for (const edge of allEdges) {
      if (edge.postconditionCapId && preconditionCapIds.includes(edge.postconditionCapId) && edge.targetTimestampMs > sourceTimestampMs) {
        fail('NON_MONOTONIC_TIMESTAMP', `Edge '${edgeId}' (${sourceTimestampMs}) precedes upstream '${edge.edgeId}' (${edge.targetTimestampMs}).`)
      }
      if (postconditionCapId && edge.preconditionCapIds.includes(postconditionCapId) && targetTimestampMs > edge.sourceTimestampMs) {
        fail('NON_MONOTONIC_TIMESTAMP', `Edge '${edgeId}' (${targetTimestampMs}) follows downstream '${edge.edgeId}' (${edge.sourceTimestampMs}).`)
      }
    }

    const createdAtMs = reqTimestamp(input.createdAtMs ?? Date.now(), 'createdAtMs')
    this.db.prepare(`
      INSERT INTO capability_causal_edges (
        run_id, edge_id, precondition_cap_ids_json, actor_context_json,
        hop_receipt_id, edge_binding_kind, postcondition_cap_id, terminal_impact,
        source_timestamp_ms, target_timestamp_ms, binding_digest, metadata_json, created_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      this.runId, edgeId, JSON.stringify(preconditionCapIds), JSON.stringify(actorContext),
      hopReceiptId, edgeBindingKind, postconditionCapId, terminalImpact,
      sourceTimestampMs, targetTimestampMs, bindingDigest, JSON.stringify(metadata), createdAtMs,
    )
    return this.getCausalEdge(edgeId)!
  }

  recordNegativeEdge(input: RecordNegativeEdgeInput): NegativeEdge {
    const preconditionCapIds = dedupeStrings(input.preconditionCapIds, 'preconditionCapIds').sort()
    const preconditionKey = canonicalPreconditionKey(preconditionCapIds)
    const targetSurfaceKey = reqStr(input.targetSurfaceKey, 'targetSurfaceKey')
    const hypothesisClass = reqStr(input.hypothesisClass, 'hypothesisClass')
    const reason = reqEnum<NegativeEdgeReason>(input.reason, NEGATIVE_REASON_SET, 'reason')
    const exchangeIds = dedupeStrings(input.falsifiedByExchangeIds, 'falsifiedByExchangeIds')
    if (exchangeIds.length === 0) fail('INVALID_ARGUMENT', 'falsifiedByExchangeIds must be non-empty.')
    const notes = (input.notes ?? '').trim()
    assertNoRawSecretsInString(targetSurfaceKey, 'targetSurfaceKey')
    assertNoRawSecretsInString(hypothesisClass, 'hypothesisClass')
    assertNoRawSecretsInString(notes, 'notes')
    const ts = reqTimestamp(input.timestampMs ?? Date.now(), 'timestampMs')

    const existing = this.getNegativeEdge(preconditionCapIds, targetSurfaceKey, hypothesisClass)
    if (!existing) {
      const pruned = input.forcePrune === true || 1 >= this.pruneStrikeThreshold
      this.db.prepare(`
        INSERT INTO capability_negative_edges (
          run_id, precondition_key, precondition_cap_ids_json, target_surface_key,
          hypothesis_class, falsified_by_exchange_ids_json, reason, attempt_count,
          pruned, notes, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
      `).run(
        this.runId, preconditionKey, JSON.stringify(preconditionCapIds), targetSurfaceKey,
        hypothesisClass, JSON.stringify(exchangeIds), reason, pruned ? 1 : 0, notes, ts, ts,
      )
    } else {
      const nextCount = existing.attemptCount + 1
      const pruned = existing.pruned || input.forcePrune === true || nextCount >= this.pruneStrikeThreshold
      const merged = [...new Set([...existing.falsifiedByExchangeIds, ...exchangeIds])]
      this.db.prepare(`
        UPDATE capability_negative_edges
        SET falsified_by_exchange_ids_json = ?, reason = ?, attempt_count = ?, pruned = ?, notes = ?, updated_at_ms = ?
        WHERE run_id = ? AND precondition_key = ? AND target_surface_key = ? AND hypothesis_class = ?
      `).run(
        JSON.stringify(merged), reason, nextCount, pruned ? 1 : 0, notes || existing.notes, ts,
        this.runId, preconditionKey, targetSurfaceKey, hypothesisClass,
      )
    }
    return this.getNegativeEdge(preconditionCapIds, targetSurfaceKey, hypothesisClass)!
  }

  /** Exports the canonical `v8.hop_checkpoint.v1` brief (`<= maxBytes`, default 2048 B) from SQLite. */
  buildHopCheckpointBrief(capId: string, maxBytes = DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, options: HopCheckpointBriefOptions = {}): HopCheckpointBrief {
    if (!Number.isInteger(maxBytes) || maxBytes < MIN_CHECKPOINT_BRIEF_MAX_BYTES) fail('INVALID_ARGUMENT', `maxBytes must be >= ${MIN_CHECKPOINT_BRIEF_MAX_BYTES}.`)
    const targetNode = this.getCapability(capId) ?? fail('CAPABILITY_NOT_FOUND', `Capability '${capId}' not found.`)
    const incomingByPost = new Map<string, CausalEdge[]>()
    for (const edge of this.listCausalEdges()) {
      if (!edge.postconditionCapId) continue
      const list = incomingByPost.get(edge.postconditionCapId) ?? []
      list.push(edge); incomingByPost.set(edge.postconditionCapId, list)
    }
    const ancestorCaps = new Set<string>([capId]), lineageEdgeMap = new Map<string, CausalEdge>(), depthByCap = new Map<string, number>([[capId, 0]]), queue = [capId]
    let maxDepth = 0
    while (queue.length > 0) {
      const curr = queue.shift()!, currDist = depthByCap.get(curr) ?? 0
      for (const edge of incomingByPost.get(curr) ?? []) {
        lineageEdgeMap.set(edge.edgeId, edge)
        for (const preId of edge.preconditionCapIds) {
          const nextDist = currDist + 1; maxDepth = Math.max(maxDepth, nextDist); ancestorCaps.add(preId)
          if (nextDist > (depthByCap.get(preId) ?? -1)) { depthByCap.set(preId, nextDist); queue.push(preId) }
        }
      }
    }
    const orderedEdges = [...lineageEdgeMap.values()].sort((a, b) => a.sourceTimestampMs - b.sourceTimestampMs || a.edgeId.localeCompare(b.edgeId))
    const prunedRelevant = this.listNegativeEdges({ prunedOnly: true }).filter(neg => neg.preconditionCapIds.some(id => ancestorCaps.has(id)))
    const orderedHandles = [...ancestorCaps].sort((a, b) => (depthByCap.get(b) ?? 0) - (depthByCap.get(a) ?? 0) || a.localeCompare(b))
    const incomingEdgeByCap = new Map<string, CausalEdge>()
    for (const edge of orderedEdges) if (edge.postconditionCapId) incomingEdgeByCap.set(edge.postconditionCapId, edge)
    const spine = primaryHopSpine(capId, incomingEdgeByCap)
    const verifiedHops: CompactCheckpointHop[] = orderedHandles.map((id, idx) => {
      const node = this.getCapability(id), edge = incomingEdgeByCap.get(id)
      return {
        hop: idx + 1, receiptId: sanitizeCheckpointHandleRef(edge?.hopReceiptId ?? node?.parentHopReceiptIds[0] ?? `hop:${idx + 1}`, `hop:${idx + 1}`),
        capId: sanitizeCheckpointHandleRef(id, `cap:redacted:${idx + 1}`), kind: node?.kind ?? targetNode.kind, surface: node?.surface ?? targetNode.surface,
        service: truncateBriefText(node?.serviceOrigin ?? targetNode.serviceOrigin, 48), tenant: truncateBriefText(node?.tenantScope ?? targetNode.tenantScope, 36),
        actor: truncateBriefText(edge?.actorContext.persona ?? node?.actorPersona ?? targetNode.actorPersona, 36),
        ...(edge?.actorContext.roleLabel ? { role: truncateBriefText(edge.actorContext.roleLabel, 28) } : {}),
        ...(edge ? { binding: edge.edgeBindingKind } : {}), ...(spine.has(id) ? {} : { offSpine: true as const }),
      }
    })
    const ng = options.nextGoal, endpoint = sanitizeCheckpointText(ng?.endpoint ?? (typeof targetNode.metadata.endpoint === 'string' ? targetNode.metadata.endpoint : '/'), 96)
    const service = truncateBriefText(ng?.service ?? targetNode.serviceOrigin, 48), surface = ng?.surface ?? targetNode.surface
    return finalizeHopCheckpointBrief({
      schema: 'v8.hop_checkpoint.v1', branchKey: truncateBriefText(options.branchKey ?? capId, 64), depth: maxDepth, targetHop: Math.min(6, maxDepth + 1),
      mode: options.mode ?? (options.fuseWithBranchKey ? 'fuse' : 'pivot'), evi: Number((options.evi ?? 1).toFixed(6)), verifiedHops,
      capabilityHandles: orderedHandles.map((h, i) => sanitizeCheckpointHandleRef(h, `cap:redacted:${i + 1}`)),
      ...(options.fuseWithBranchKey ? { fuseWithBranchKey: truncateBriefText(options.fuseWithBranchKey, 64) } : {}),
      nextGoal: {
        targetSurfaceKey: truncateBriefText(ng?.targetSurfaceKey ?? `${service}|${surface}|${endpoint}`, 80), surface, service, endpoint,
        ...(ng?.method ? { method: ng.method.toUpperCase() } : {}), hypothesisClass: truncateBriefText(ng?.hypothesisClass ?? targetNode.kind, 48),
        ...(ng?.expectedBinding ? { expectedBinding: ng.expectedBinding } : {}),
        ...(ng?.targetTenant ? { targetTenant: truncateBriefText(ng.targetTenant, 36) } : {}),
        ...(ng?.targetRole ? { targetRole: truncateBriefText(ng.targetRole, 32) } : {}),
        goal: sanitizeCheckpointText(ng?.goal ?? (targetNode.artifactSummary || `Pivot from ${capId}`), 180),
      },
      ...(prunedRelevant.length > 0 ? { prunedBranches: prunedRelevant.map(n => ({ surface: truncateBriefText(n.targetSurfaceKey, 64), hypothesis: truncateBriefText(n.hypothesisClass, 48), reason: n.reason })) } : {}),
      ...(options.workflowNotebook ? { workflowNotebook: options.workflowNotebook } : {}),
      ...(options.proofDraft ? { proofDraft: options.proofDraft } : {}),
      truncated: false, doNotRediscover: true,
    }, maxBytes).brief
  }
}

/** Parse a persisted `v8.hop_checkpoint.v1` brief (object or JSON string); `null` when malformed. */
export function parseHopCheckpointBriefJson(raw: unknown): HopCheckpointBrief | null {
  if (!raw) return null
  let obj: unknown = raw
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed.startsWith('{')) return null
    try { obj = JSON.parse(trimmed) } catch { return null }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null
  const rec = obj as Record<string, unknown>
  if (rec.schema !== 'v8.hop_checkpoint.v1' || typeof rec.branchKey !== 'string' || !rec.nextGoal || typeof rec.nextGoal !== 'object') return null
  return rec as unknown as HopCheckpointBrief
}
