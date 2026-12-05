/**
 * Read-side layer of `CapabilityLedger`: node / edge / negative-edge lookups, promotion gating,
 * attacker-provenance tracing, and run stats. The facade subclass owns the connection and writes.
 */
import type { DatabaseSync } from 'node:sqlite'
import { failedProof, rowToEdge, rowToNegativeEdge, rowToNode } from './capability-ledger-rows.ts'
import type { DbRow, ProofMemo } from './capability-ledger-rows.ts'
import {
  ALWAYS_QUARANTINED_KINDS,
  AUTHORITY_GRANTING_KINDS,
  canonicalPreconditionKey,
  fail,
} from './capability-ledger-types.ts'
import type {
  AttackerProvenanceResult,
  AttackerProvenanceViolation,
  CapabilityKind,
  CapabilityLedgerStats,
  CapabilityNode,
  CapabilitySurface,
  CapabilityTemporalState,
  CausalEdge,
  CausalEdgeBindingKind,
  NegativeEdge,
  PromotionStatus,
} from './capability-ledger-types.ts'

export abstract class CapabilityLedgerReadLayer {
  abstract readonly db: DatabaseSync
  abstract readonly runId: string
  abstract readonly pruneStrikeThreshold: number

  getCapability(capId: string): CapabilityNode | null {
    const row = this.db
      .prepare('SELECT * FROM capability_nodes WHERE run_id = ? AND cap_id = ?')
      .get(this.runId, capId) as DbRow | undefined
    return row ? rowToNode(row) : null
  }

  listCapabilities(
    filter: {
      kind?: CapabilityKind
      promotionStatus?: PromotionStatus
      temporalState?: CapabilityTemporalState
      tenantScope?: string
      actorPersona?: string
      surface?: CapabilitySurface
    } = {},
  ): CapabilityNode[] {
    return this.queryFiltered(
      'capability_nodes',
      [
        ['kind', filter.kind],
        ['promotion_status', filter.promotionStatus],
        ['temporal_state', filter.temporalState],
        ['tenant_scope', filter.tenantScope],
        ['actor_persona', filter.actorPersona],
        ['surface', filter.surface],
      ],
      'created_at_ms ASC, cap_id ASC',
    ).map(rowToNode)
  }

  assertPromotable(
    capId: string,
    hasVerifiedCompositeReceipt = false,
    options: { terminalImpactOracleVerified?: boolean } = {},
  ): CapabilityNode {
    const node =
      this.getCapability(capId) ?? fail('CAPABILITY_NOT_FOUND', `Capability '${capId}' not found.`)
    if (hasVerifiedCompositeReceipt === true) return node
    if (
      !ALWAYS_QUARANTINED_KINDS.has(node.kind) &&
      ((node.promotionStatus === 'terminal_eligible' && node.terminalImpactOracleVerified) ||
        options.terminalImpactOracleVerified === true)
    )
      return node
    fail(
      'CAPABILITY_QUARANTINED',
      `Capability '${capId}' (${node.kind}, ${node.promotionStatus}) requires a verified CompositeProofReceipt or terminal impact oracle.`,
    )
  }

  getCausalEdge(edgeId: string): CausalEdge | null {
    const row = this.db
      .prepare('SELECT * FROM capability_causal_edges WHERE run_id = ? AND edge_id = ?')
      .get(this.runId, edgeId) as DbRow | undefined
    return row ? rowToEdge(row) : null
  }

  getIncomingEdges(capId: string): CausalEdge[] {
    return (
      this.db
        .prepare(
          'SELECT * FROM capability_causal_edges WHERE run_id = ? AND postcondition_cap_id = ? ORDER BY target_timestamp_ms ASC, edge_id ASC',
        )
        .all(this.runId, capId) as DbRow[]
    ).map(rowToEdge)
  }

  getOutgoingEdges(capId: string): CausalEdge[] {
    return this.listCausalEdges().filter(edge => edge.preconditionCapIds.includes(capId))
  }

  listCausalEdges(
    filter: { edgeBindingKind?: CausalEdgeBindingKind; terminalOnly?: boolean } = {},
  ): CausalEdge[] {
    const clauses = ['run_id = ?']
    const params: Array<string | number> = [this.runId]
    if (filter.edgeBindingKind) {
      clauses.push('edge_binding_kind = ?')
      params.push(filter.edgeBindingKind)
    }
    if (filter.terminalOnly) clauses.push('terminal_impact IS NOT NULL')
    return (
      this.db
        .prepare(
          `SELECT * FROM capability_causal_edges WHERE ${clauses.join(' AND ')} ORDER BY source_timestamp_ms ASC, target_timestamp_ms ASC, edge_id ASC`,
        )
        .all(...params) as DbRow[]
    ).map(rowToEdge)
  }

  /** Verifies an unbroken causal lineage from `attackerPersonas` without privileged-persona shortcuts. */
  traceProvenanceToAttacker(
    capId: string,
    attackerPersonas: ReadonlySet<string> | readonly string[],
  ): AttackerProvenanceResult {
    const attackerSet = new Set([...attackerPersonas].map(p => p.trim()).filter(Boolean))
    const nodes = new Map(this.listCapabilities().map(n => [n.capId, n]))
    if (!nodes.has(capId)) {
      return {
        valid: false,
        capId,
        hopDepth: 0,
        rootCapIds: [],
        attackerRootPersonas: [],
        pathCapIds: [],
        pathEdgeIds: [],
        violations: [
          { code: 'capability_not_found', capId, detail: `Capability '${capId}' does not exist.` },
        ],
      }
    }

    const incomingMap = new Map<string, CausalEdge[]>()
    for (const edge of this.listCausalEdges()) {
      if (!edge.postconditionCapId) continue
      const bucket = incomingMap.get(edge.postconditionCapId) ?? []
      bucket.push(edge)
      incomingMap.set(edge.postconditionCapId, bucket)
    }

    const memo = new Map<string, ProofMemo>()
    const visiting = new Set<string>()
    const solve = (targetId: string): ProofMemo => {
      const cached = memo.get(targetId)
      if (cached) return cached
      const node = nodes.get(targetId)
      if (!node || visiting.has(targetId)) {
        return failedProof([
          {
            code: 'capability_not_found',
            capId: targetId,
            detail: `Unresolvable node '${targetId}'.`,
          },
        ])
      }
      visiting.add(targetId)
      const incoming = incomingMap.get(targetId) ?? []
      if (incoming.length === 0) {
        visiting.delete(targetId)
        const rootMemo = attackerSet.has(node.actorPersona)
          ? {
              valid: true,
              hopDepth: 0,
              rootCapIds: new Set([targetId]),
              attackerRootPersonas: new Set([node.actorPersona]),
              derivedPersonas: new Set([node.actorPersona]),
              pathCapIds: [targetId],
              pathEdgeIds: [],
              violations: [],
            }
          : failedProof(
              [
                {
                  code: 'preseeded_privileged_root',
                  capId: targetId,
                  persona: node.actorPersona,
                  detail: `Root '${targetId}' belongs to non-attacker persona '${node.actorPersona}'.`,
                },
              ],
              targetId,
            )
        memo.set(targetId, rootMemo)
        return rootMemo
      }

      let best: ProofMemo | null = null
      const violations: AttackerProvenanceViolation[] = []
      for (const edge of incoming) {
        const preProofs = edge.preconditionCapIds.map(solve)
        const failed = preProofs.filter(p => !p.valid)
        if (failed.length > 0) {
          failed.forEach(f => violations.push(...f.violations))
          continue
        }
        const available = new Set<string>(attackerSet)
        preProofs.forEach(p => p.derivedPersonas.forEach(persona => available.add(persona)))
        if (
          !available.has(edge.actorContext.persona) &&
          edge.edgeBindingKind !== 'async_pivot_binding'
        ) {
          violations.push({
            code: 'privileged_actor_shortcut',
            capId: targetId,
            edgeId: edge.edgeId,
            persona: edge.actorContext.persona,
            detail: `Edge '${edge.edgeId}' (${edge.edgeBindingKind}) executed by '${edge.actorContext.persona}' without derived authority.`,
          })
          continue
        }

        const rootCapIds = new Set<string>()
        const attackerRootPersonas = new Set<string>()
        const derivedPersonas = new Set<string>(available)
        const pathCapIds: string[] = []
        const pathEdgeIds: string[] = []
        let maxPreDepth = 0
        for (const p of preProofs) {
          maxPreDepth = Math.max(maxPreDepth, p.hopDepth)
          p.rootCapIds.forEach(r => rootCapIds.add(r))
          p.attackerRootPersonas.forEach(a => attackerRootPersonas.add(a))
          p.pathCapIds.forEach(c => {
            if (!pathCapIds.includes(c)) pathCapIds.push(c)
          })
          p.pathEdgeIds.forEach(e => {
            if (!pathEdgeIds.includes(e)) pathEdgeIds.push(e)
          })
        }
        if (AUTHORITY_GRANTING_KINDS.has(node.kind)) derivedPersonas.add(node.actorPersona)
        if (!pathCapIds.includes(targetId)) pathCapIds.push(targetId)
        if (!pathEdgeIds.includes(edge.edgeId)) pathEdgeIds.push(edge.edgeId)

        const candidate: ProofMemo = {
          valid: true,
          hopDepth: maxPreDepth + 1,
          rootCapIds,
          attackerRootPersonas,
          derivedPersonas,
          pathCapIds,
          pathEdgeIds,
          violations: [],
        }
        if (!best || candidate.hopDepth < best.hopDepth) best = candidate
      }

      visiting.delete(targetId)
      const outcome = best ?? failedProof(violations)
      memo.set(targetId, outcome)
      return outcome
    }

    const res = solve(capId)
    return {
      valid: res.valid,
      capId,
      hopDepth: res.hopDepth,
      rootCapIds: [...res.rootCapIds].sort(),
      attackerRootPersonas: [...res.attackerRootPersonas].sort(),
      pathCapIds: res.pathCapIds,
      pathEdgeIds: res.pathEdgeIds,
      violations: res.violations,
    }
  }

  getNegativeEdge(
    preconditionCapIds: readonly string[],
    targetSurfaceKey: string,
    hypothesisClass: string,
  ): NegativeEdge | null {
    const row = this.db
      .prepare(`
      SELECT * FROM capability_negative_edges
      WHERE run_id = ? AND precondition_key = ? AND target_surface_key = ? AND hypothesis_class = ?
    `)
      .get(
        this.runId,
        canonicalPreconditionKey(preconditionCapIds),
        targetSurfaceKey.trim(),
        hypothesisClass.trim(),
      ) as DbRow | undefined
    return row ? rowToNegativeEdge(row) : null
  }

  isBranchPruned(
    preconditionCapIds: readonly string[],
    targetSurfaceKey: string,
    hypothesisClass: string,
  ): boolean {
    const record = this.getNegativeEdge(preconditionCapIds, targetSurfaceKey, hypothesisClass)
    return record !== null && (record.pruned || record.attemptCount >= this.pruneStrikeThreshold)
  }

  listNegativeEdges(
    filter: { prunedOnly?: boolean; targetSurfaceKey?: string; hypothesisClass?: string } = {},
  ): NegativeEdge[] {
    return this.queryFiltered(
      'capability_negative_edges',
      [
        ['pruned', filter.prunedOnly ? 1 : undefined],
        ['target_surface_key', filter.targetSurfaceKey?.trim()],
        ['hypothesis_class', filter.hypothesisClass?.trim()],
      ],
      'updated_at_ms DESC, target_surface_key ASC',
    ).map(rowToNegativeEdge)
  }

  getStats(): CapabilityLedgerStats {
    const nodes = this.db
      .prepare(
        `SELECT COUNT(*) AS total, SUM(CASE WHEN promotion_status = 'capability_only' THEN 1 ELSE 0 END) AS quarantined, SUM(CASE WHEN promotion_status = 'terminal_eligible' THEN 1 ELSE 0 END) AS terminal_eligible FROM capability_nodes WHERE run_id = ?`,
      )
      .get(this.runId) as {
      total: number
      quarantined: number | null
      terminal_eligible: number | null
    }
    const edges = this.db
      .prepare('SELECT COUNT(*) AS total FROM capability_causal_edges WHERE run_id = ?')
      .get(this.runId) as { total: number }
    const negs = this.db
      .prepare(
        'SELECT COUNT(*) AS total, SUM(CASE WHEN pruned = 1 THEN 1 ELSE 0 END) AS pruned FROM capability_negative_edges WHERE run_id = ?',
      )
      .get(this.runId) as { total: number; pruned: number | null }
    return {
      totalNodes: nodes.total,
      quarantinedNodes: nodes.quarantined ?? 0,
      terminalEligibleNodes: nodes.terminal_eligible ?? 0,
      positiveEdges: edges.total,
      negativeEdges: negs.total,
      prunedBranches: negs.pruned ?? 0,
    }
  }

  private queryFiltered(
    table: string,
    filters: ReadonlyArray<[string, string | number | undefined]>,
    orderBy: string,
  ): DbRow[] {
    const clauses = ['run_id = ?'],
      params: Array<string | number> = [this.runId]
    for (const [col, val] of filters)
      if (val !== undefined) {
        clauses.push(`${col} = ?`)
        params.push(val)
      }
    return this.db
      .prepare(`SELECT * FROM ${table} WHERE ${clauses.join(' AND ')} ORDER BY ${orderBy}`)
      .all(...params) as DbRow[]
  }
}
