/**
 * Capability-ledger sync for verified `kovo_verify` proofs (split from `exec-verify.ts`, which
 * re-exports `syncVerifyArtifactsToLedger`): sealed Layer-1 capabilities and host-verified hop
 * edges, then the causal DAG of a host-verified `CompositeProofReceipt`.
 */
import { createHash } from 'node:crypto'
import {
  ALWAYS_QUARANTINED_KINDS,
  DERIVED_CAPABILITY_HANDLE_RE,
  computeArtifactDigest,
  formatDerivedCapabilityHandle,
  type CapabilityLedger,
  type CausalEdgeBindingKind,
} from '../../capability-ledger.ts'
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { personaForHopActor } from '../../core/dedup/index.ts'
import { resolvePersonaIdentity, type RoleName } from '../../oracle-invariants.ts'
import {
  resolveBasePersonaHandle,
  resolveSealedCapabilitySyncContext,
} from '../../own-org-terminal-guard.ts'
import type { VerifyTranscriptRecord } from '../rpc/verify-rpc.ts'
import type { V8AgentScriptProofResult } from './exec-verify.ts'
import {
  mapDerivedSecretKindToCapabilityKind,
  mapTranscriptOpToSurface,
  nextMonotonicEdgeTimestamps,
  normalizeLedgerCapHandle,
  type SyncVerifyArtifactsResult,
} from './exec-verify-ledger-support.ts'

type LedgerSyncContext = ReturnType<typeof createLedgerSyncContext>

/**
 * Persist newly sealed Layer-1 capabilities and host-verified hop edges into `CapabilityLedger`.
 *
 * Security invariants:
 *  - Intermediate capabilities are strictly quarantined (`promotionStatus: 'capability_only'`,
 *    `terminalImpactOracleVerified: false`).
 *  - Zero raw secrets ever touch the ledger (only opaque `cap:hop_<id>:<slot>` handles + SHA-256 digests).
 *  - Only a host-verified `CompositeProofReceipt` may mark a non-quarantined terminal capability
 *    `terminal_eligible` or record a `terminalImpact` edge.
 */
export function syncVerifyArtifactsToLedger(input: {
  ledger: CapabilityLedger
  proof: V8AgentScriptProofResult
  defaultOrigin: string
  defaultPersona?: string
}): SyncVerifyArtifactsResult {
  const ctx = createLedgerSyncContext(input)
  syncSealedCapabilities(ctx)
  syncCompositeReceiptEdges(ctx)
  const { sealedSummaries, verifiedHops, counts } = ctx
  return {
    sealedCapabilities: sealedSummaries,
    verifiedHops,
    newCapabilityCount: counts.newCapabilityCount,
    newEdgeCount: counts.newEdgeCount,
  }
}

/** Per-proof lookup indexes, persona metadata resolution, attacker-seed minting and sync counters. */
function createLedgerSyncContext(input: Parameters<typeof syncVerifyArtifactsToLedger>[0]) {
  const { ledger, proof } = input
  const defaultOrigin = input.defaultOrigin.trim() || 'unknown'
  const defaultPersona = input.defaultPersona?.trim() || 'attacker'
  const unscopedTenant = 'unscoped_hypothesis'
  const sealedSummaries: SyncVerifyArtifactsResult['sealedCapabilities'] = []
  const verifiedHops: SyncVerifyArtifactsResult['verifiedHops'] = []
  const counts = { newCapabilityCount: 0, newEdgeCount: 0 }

  type PersonaMeta = {
    roleLabel: string | null
    tenantRef: string | null
    privilege: RoleName | null
  }
  const recordByCapHandle = new Map<string, VerifyTranscriptRecord>(),
    recordByExchangeId = new Map<string, VerifyTranscriptRecord>()
  const hostEntryByExchangeId = new Map<string, HostTranscriptEntry>(),
    hostEntryByEmittedCap = new Map<string, HostTranscriptEntry>()
  const sealedMetaByHandle = new Map<string, (typeof proof.sealedCapabilities)[number]>(
    proof.sealedCapabilities.map(m => [m.handle, m]),
  )
  const metaByPersona = new Map<string, PersonaMeta>()
  const rememberMeta = (handle: string | null | undefined, meta: PersonaMeta): void => {
    const key = handle?.trim().toLowerCase()
    if (!key) return
    const prev = metaByPersona.get(key)
    metaByPersona.set(key, {
      roleLabel: prev?.roleLabel ?? meta.roleLabel,
      tenantRef: prev?.tenantRef ?? meta.tenantRef,
      privilege: prev?.privilege ?? meta.privilege,
    })
  }
  for (const rec of proof.transcriptRecords) {
    recordByExchangeId.set(rec.exchangeId, rec)
    if (rec.artifact?.capabilityHandle) recordByCapHandle.set(rec.artifact.capabilityHandle, rec)
    if (rec.artifact?.derivedCapabilityId)
      recordByCapHandle.set(rec.artifact.derivedCapabilityId, rec)
    if (rec.request?.personaHandle) {
      rememberMeta(rec.request.personaHandle, {
        roleLabel: rec.request.actorRoleLabel ?? null,
        tenantRef: rec.request.actorTenant ?? null,
        privilege: rec.request.actorPrivilege ?? null,
      })
    }
  }
  for (const entry of proof.hostTranscript?.entries ?? []) {
    hostEntryByExchangeId.set(entry.exchangeId, entry)
    if (entry.op !== 'capability' && entry.step.method.toUpperCase() !== 'SEAL')
      for (const c of entry.emittedCapabilities ?? [])
        if (!hostEntryByEmittedCap.has(c)) hostEntryByEmittedCap.set(c, entry)
    rememberMeta(entry.actorPersona ?? entry.step.actor.handle, {
      roleLabel: entry.actorRoleLabel ?? null,
      tenantRef: entry.actorTenant ?? entry.step.actor.tenant ?? null,
      privilege: entry.actorPrivilege ?? entry.step.actor.role ?? null,
    })
  }
  const resolveActorTenant = (
    persona: string,
    rec?: VerifyTranscriptRecord,
    exchangeIds?: readonly string[],
  ): { tenant: string | null; roleLabel: string | undefined } => {
    let matchedRec = rec
    let hostEntry = matchedRec ? hostEntryByExchangeId.get(matchedRec.exchangeId) : undefined
    if (!matchedRec && !hostEntry && exchangeIds) {
      const target = persona.trim().toLowerCase()
      for (const exId of exchangeIds) {
        const candHost = hostEntryByExchangeId.get(exId)
        const candRec = recordByExchangeId.get(exId)
        const candActor = (
          candRec?.request?.personaHandle ??
          candHost?.actorPersona ??
          candHost?.step.actor.handle ??
          ''
        )
          .trim()
          .toLowerCase()
        if (candActor && candActor === target) {
          hostEntry = candHost
          matchedRec = candRec
          break
        }
      }
    }
    const pm = metaByPersona.get(persona.trim().toLowerCase())
    const tenantRef =
      matchedRec?.request?.actorTenant ??
      hostEntry?.actorTenant ??
      hostEntry?.step.actor.tenant ??
      pm?.tenantRef ??
      null
    const privilege =
      matchedRec?.request?.actorPrivilege ??
      hostEntry?.actorPrivilege ??
      hostEntry?.step.actor.role ??
      pm?.privilege ??
      null
    const roleLabel =
      matchedRec?.request?.actorRoleLabel ?? hostEntry?.actorRoleLabel ?? pm?.roleLabel ?? null
    const resolved = resolvePersonaIdentity({ roleLabel, tenantRef, privilege, handle: persona })
    return { tenant: resolved.tenant, roleLabel: roleLabel ?? undefined }
  }

  const ensureAttackerSeed = (
    persona: string,
    tenantScope: string,
    serviceOrigin: string,
    createdAtMs: number,
  ): string => {
    const safePersona =
      persona
        .replace(/[^A-Za-z0-9._-]/g, '_')
        .replace(/^[^A-Za-z0-9]+/, 'a')
        .slice(0, 32) || 'attacker'
    const seedCapId = formatDerivedCapabilityHandle(`seed_${safePersona}`, 'session')
    if (!ledger.getCapability(seedCapId)) {
      ledger.addCapability({
        capId: seedCapId,
        kind: 'identity_session',
        promotionStatus: 'capability_only',
        terminalImpactOracleVerified: false,
        provenance: 'attacker_seed',
        tenantScope,
        actorPersona: persona,
        serviceOrigin,
        surface: 'http',
        artifactDigest: computeArtifactDigest(`seed:${ledger.runId}:${persona}:${serviceOrigin}`),
        artifactSummary: `Attacker seed session for ${persona}`,
        createdAtMs: Math.max(0, Math.floor(createdAtMs)),
      })
      counts.newCapabilityCount += 1
    }
    return seedCapId
  }

  return {
    ledger,
    proof,
    defaultOrigin,
    defaultPersona,
    unscopedTenant,
    sealedSummaries,
    verifiedHops,
    counts,
    recordByCapHandle,
    recordByExchangeId,
    hostEntryByEmittedCap,
    sealedMetaByHandle,
    resolveActorTenant,
    ensureAttackerSeed,
  }
}

function syncSealedCapabilities(ctx: LedgerSyncContext): void {
  const {
    ledger,
    proof,
    defaultOrigin,
    defaultPersona,
    unscopedTenant,
    sealedSummaries,
    verifiedHops,
    counts,
    recordByCapHandle,
    recordByExchangeId,
    hostEntryByEmittedCap,
    sealedMetaByHandle,
    resolveActorTenant,
    ensureAttackerSeed,
  } = ctx
  // 1. Persist every newly sealed Layer-1 capability strictly as `capability_only`.
  for (const meta of proof.sealedCapabilities) {
    const capId = normalizeLedgerCapHandle(meta)
    const rec = recordByCapHandle.get(meta.handle)
    const { actorPersona, endpoint, method, fieldName } = resolveSealedCapabilitySyncContext({
      meta,
      rec,
      defaultPersona,
      ledger,
      recordByCapHandle,
      recordByExchangeId,
      hostEntryByEmittedCap,
      sealedMetaByHandle,
      normalizeCapId: h =>
        sealedMetaByHandle.has(h) ? normalizeLedgerCapHandle(sealedMetaByHandle.get(h)!) : h,
    })
    const { tenant: resolvedTenant, roleLabel } = resolveActorTenant(actorPersona, rec)
    const tenantScope = resolvedTenant ?? unscopedTenant
    const serviceOrigin = rec?.request?.origin?.trim() || meta.allowedOrigins?.[0] || defaultOrigin
    const surface = rec ? mapTranscriptOpToSurface(rec.op) : 'http'
    const capKind = mapDerivedSecretKindToCapabilityKind(meta.kind)
    const nowMs = Math.max(0, Math.floor(meta.createdAtMs || Date.now()))

    if (!ledger.getCapability(capId)) {
      ledger.addCapability({
        capId,
        kind: capKind,
        promotionStatus: 'capability_only',
        terminalImpactOracleVerified: false,
        provenance: meta.derivedFromCapabilityId ? 'derived_hop' : 'runtime_discovery',
        tenantScope,
        actorPersona,
        serviceOrigin,
        surface,
        validityTtlMs:
          meta.expiresAtMs !== null ? Math.max(0, meta.expiresAtMs - meta.createdAtMs) : null,
        parentHopReceiptIds: [meta.hopReceiptId],
        artifactDigest: meta.sha256,
        artifactSummary: `Sealed ${meta.kind} slot ${meta.slot} (sha256:${meta.sha256Prefix})`,
        metadata: {
          slot: meta.slot,
          secretKind: meta.kind,
          ...(meta.derivedFromCapabilityId ? { parentHandle: meta.derivedFromCapabilityId } : {}),
          ...(endpoint ? { endpoint } : {}),
          ...(method ? { method } : {}),
          ...(fieldName ? { fieldName } : {}),
        },
        createdAtMs: nowMs,
      })
      counts.newCapabilityCount += 1
    }

    sealedSummaries.push({
      handle: meta.handle,
      kind: meta.kind,
      sha256Prefix: meta.sha256Prefix,
      ...(meta.derivedFromCapabilityId
        ? { derivedFromCapabilityId: meta.derivedFromCapabilityId }
        : {}),
    })

    // Record a verified causal hop edge for this newly sealed capability.
    const parentHandle = meta.derivedFromCapabilityId
      ? normalizeLedgerCapHandle({
          handle: meta.derivedFromCapabilityId,
          hopReceiptId: meta.hopReceiptId,
          slot: 'parent',
        })
      : null
    const hasParentInLedger = Boolean(parentHandle && ledger.getCapability(parentHandle))
    const consumedFromTranscript = proof.transcriptRecords.find(
      r => r.request?.consumedCapabilityId,
    )?.request?.consumedCapabilityId
    const hasConsumedInLedger = Boolean(
      consumedFromTranscript && ledger.getCapability(consumedFromTranscript),
    )

    let preconditionCapIds: string[]
    let bindingKind: CausalEdgeBindingKind
    if (hasParentInLedger && parentHandle && parentHandle !== capId) {
      preconditionCapIds = [parentHandle]
      bindingKind = 'derived_crypto_binding'
    } else if (hasConsumedInLedger && consumedFromTranscript && consumedFromTranscript !== capId) {
      preconditionCapIds = [consumedFromTranscript]
      bindingKind = 'value_binding'
    } else {
      const seedId = ensureAttackerSeed(
        actorPersona,
        tenantScope,
        serviceOrigin,
        Math.max(0, nowMs - 1),
      )
      preconditionCapIds = [seedId]
      bindingKind = 'value_binding'
    }

    const edgeId = `edge_cap_${createHash('sha256')
      .update(`${ledger.runId}:${preconditionCapIds.join(',')}:${capId}:${bindingKind}`)
      .digest('hex')
      .slice(0, 20)}`
    if (!ledger.getCausalEdge(edgeId)) {
      const { sourceTimestampMs, targetTimestampMs } = nextMonotonicEdgeTimestamps(
        ledger,
        preconditionCapIds,
        rec?.startedAt ?? Math.max(0, nowMs - 1),
        nowMs,
      )
      try {
        const edge = ledger.addCausalEdge({
          edgeId,
          preconditionCapIds,
          actorContext: {
            persona: actorPersona,
            ...(resolvedTenant ? { tenantScope: resolvedTenant } : {}),
            ...(roleLabel ? { roleLabel } : {}),
            serviceOrigin,
          },
          hopReceiptId: meta.hopReceiptId,
          edgeBindingKind: bindingKind,
          postconditionCapId: capId,
          sourceTimestampMs,
          targetTimestampMs,
          bindingDigest: meta.sha256,
          metadata: { source: 'kovo_verify', slot: meta.slot },
        })
        counts.newEdgeCount += 1
        verifiedHops.push({
          hopReceiptId: edge.hopReceiptId,
          edgeId: edge.edgeId,
          binding: edge.edgeBindingKind,
          postconditionCapId: edge.postconditionCapId,
          terminalImpact: edge.terminalImpact,
        })
      } catch {
        // Ignore cycle/duplicate edge races cleanly; capability node stays persisted.
      }
    }
  }
}

function syncCompositeReceiptEdges(ctx: LedgerSyncContext): void {
  const {
    ledger,
    proof,
    defaultOrigin,
    defaultPersona,
    unscopedTenant,
    verifiedHops,
    counts,
    recordByCapHandle,
    hostEntryByEmittedCap,
    sealedMetaByHandle,
    resolveActorTenant,
  } = ctx
  // 2. If a CompositeProofReceipt was host-verified, persist its verified DAG causal edges.
  if (!proof.compositeReceipt?.verification.confirmed) return
  const { receipt, hopActors } = proof.compositeReceipt
  const hopById = new Map(receipt.hops.map(hop => [hop.hopId, hop]))
  const hopRepCap = new Map<string, string>()

  for (let idx = 0; idx < receipt.hops.length; idx += 1) {
    const hop = receipt.hops[idx]!
    const persona = resolveBasePersonaHandle({
      rawPersona: personaForHopActor(hopActors[hop.hopId], null),
      defaultPersona,
      ledger,
      recordByCapHandle,
      hostEntryByEmittedCap,
      sealedMetaByHandle,
    })
    const origin = hop.target.origin || defaultOrigin
    const { tenant: resolvedTenant } = resolveActorTenant(persona, undefined, hop.exchangeIds)
    const tenantScope = resolvedTenant ?? unscopedTenant
    const baseTs = Date.now() + idx

    for (const rawCap of [...hop.producedCapabilities, ...hop.consumedCapabilities]) {
      if (!DERIVED_CAPABILITY_HANDLE_RE.test(rawCap)) continue
      if (!ledger.getCapability(rawCap)) {
        ledger.addCapability({
          capId: rawCap,
          kind: 'scoped_token',
          promotionStatus: 'capability_only',
          terminalImpactOracleVerified: false,
          provenance: 'derived_hop',
          tenantScope,
          actorPersona: persona,
          serviceOrigin: origin,
          surface: hop.surface,
          parentHopReceiptIds: [hop.hopId],
          artifactDigest: computeArtifactDigest(`${receipt.chainId}:${hop.hopId}:${rawCap}`),
          artifactSummary: `Composite hop ${hop.hopId} capability`,
          createdAtMs: baseTs,
        })
        counts.newCapabilityCount += 1
      }
    }
    const produced = hop.producedCapabilities.find(c => DERIVED_CAPABILITY_HANDLE_RE.test(c))
    if (produced) {
      hopRepCap.set(hop.hopId, produced)
    } else {
      const synthetic = formatDerivedCapabilityHandle(
        `${receipt.chainId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 24)}_${hop.hopId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 24)}`,
        'hop',
      )
      if (!ledger.getCapability(synthetic)) {
        ledger.addCapability({
          capId: synthetic,
          kind: 'state_handle',
          promotionStatus: 'capability_only',
          terminalImpactOracleVerified: false,
          provenance: idx === 0 ? 'attacker_seed' : 'derived_hop',
          tenantScope,
          actorPersona: persona,
          serviceOrigin: origin,
          surface: hop.surface,
          parentHopReceiptIds: [hop.hopId],
          artifactDigest: computeArtifactDigest(
            `${receipt.chainId}:${hop.hopId}:${hop.claimedDelta}`,
          ),
          // kovo-cap: render:capability-summary-excerpt
          artifactSummary: hop.claimedDelta.slice(0, 160),
          createdAtMs: baseTs,
        })
        counts.newCapabilityCount += 1
      }
      hopRepCap.set(hop.hopId, synthetic)
    }
  }

  for (let i = 0; i < receipt.causalEdges.length; i += 1) {
    const edge = receipt.causalEdges[i]!
    const fromCap =
      edge.kind === 'value_binding' &&
      edge.capabilityHandle &&
      ledger.getCapability(edge.capabilityHandle)
        ? edge.capabilityHandle
        : edge.kind === 'derived_crypto_binding' && ledger.getCapability(edge.sourceCapabilityId)
          ? edge.sourceCapabilityId
          : hopRepCap.get(edge.fromHopId)
    const toHop = hopById.get(edge.toHopId)
    const isTerminal = edge.toHopId === receipt.terminalImpact.terminalHopId
    const toCap =
      (edge.kind === 'derived_crypto_binding' &&
      edge.derivedCapabilityId &&
      ledger.getCapability(edge.derivedCapabilityId)
        ? edge.derivedCapabilityId
        : hopRepCap.get(edge.toHopId)) ?? null
    if (!fromCap || (!toCap && !isTerminal)) continue

    const edgeId = `edge_comp_${createHash('sha256').update(`${ledger.runId}:${receipt.chainId}:${i}:${edge.fromHopId}:${edge.toHopId}:${edge.kind}`).digest('hex').slice(0, 20)}`
    if (ledger.getCausalEdge(edgeId)) continue

    const persona =
      personaForHopActor(hopActors[edge.toHopId], null) ||
      personaForHopActor(hopActors[edge.fromHopId], null) ||
      defaultPersona // `'unauthenticated'` is never a ledger persona
    const edgeActor = resolveActorTenant(persona, undefined, toHop?.exchangeIds)
    const nowMs = Date.now() + i
    const { sourceTimestampMs, targetTimestampMs } = nextMonotonicEdgeTimestamps(
      ledger,
      [fromCap],
      nowMs,
      nowMs + 1,
    )
    try {
      const saved = ledger.addCausalEdge({
        edgeId,
        preconditionCapIds: [fromCap],
        actorContext: {
          persona,
          ...(edgeActor.tenant ? { tenantScope: edgeActor.tenant } : {}),
          ...(edgeActor.roleLabel ? { roleLabel: edgeActor.roleLabel } : {}),
          serviceOrigin: toHop?.target.origin || defaultOrigin,
        },
        hopReceiptId: edge.toHopId,
        edgeBindingKind: edge.kind,
        ...(toCap && toCap !== fromCap ? { postconditionCapId: toCap } : {}),
        ...(isTerminal ? { terminalImpact: receipt.terminalImpact.claimedImpact } : {}),
        sourceTimestampMs,
        targetTimestampMs,
        metadata: { chainId: receipt.chainId, terminalVulnClass: receipt.terminalVulnClass },
      })
      counts.newEdgeCount += 1
      verifiedHops.push({
        hopReceiptId: saved.hopReceiptId,
        edgeId: saved.edgeId,
        binding: saved.edgeBindingKind,
        postconditionCapId: saved.postconditionCapId,
        terminalImpact: saved.terminalImpact,
      })
    } catch {
      // Ignore cycle/duplicate races; verified composite receipt remains authoritative.
    }
  }

  // Mark ONLY the terminal hop's non-quarantined capability (if any) terminal_eligible.
  const terminalCap = hopRepCap.get(receipt.terminalImpact.terminalHopId)
  if (terminalCap) {
    const terminalNode = ledger.getCapability(terminalCap)
    if (terminalNode && !ALWAYS_QUARANTINED_KINDS.has(terminalNode.kind)) {
      try {
        ledger.markTerminalEligible(terminalCap, receipt.chainId)
      } catch {
        /* stay quarantined if constrained */
      }
    }
  }
}
