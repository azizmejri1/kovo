/**
 * Kill-switch state model: public state/option types, the typed trip error, and the
 * scope-normalization primitives shared by the in-memory switch and its external snapshots.
 */
import type { DatabaseSync } from 'node:sqlite'

export interface KillSwitchState {
  active: boolean
  reason: string | null
  trippedBy: string | null
  trippedAt: number | null
  /** `null` means global (all tenants halted); non-null halts only that tenant. */
  tenantId: string | null
  generation: number
}

export interface KillSwitchTripInput {
  reason: string
  trippedBy?: string
  tenantId?: string | null
  now?: number
}

export interface KillSwitchOptions {
  /** Optional path to an owner-only (0600) JSON backing file for cross-process trips. */
  filePath?: string
  /** Optional SQLite DatabaseSync handle for DB-backed persistence. */
  db?: DatabaseSync
  /** Minimum interval between external file/DB polls when in-memory state is inactive (ms). Default 25 ms. */
  pollIntervalMs?: number
  /** Optional injectable clock for deterministic tests. */
  now?: () => number
}

export class KillSwitchTrippedError extends Error {
  readonly code = 'KILL_SWITCH_TRIPPED'
  readonly trippedAt: number
  readonly reason: string
  readonly tenantId: string | null

  constructor(state: KillSwitchState) {
    const scope = state.tenantId ? `tenant "${state.tenantId}"` : 'global'
    const reason = state.reason || 'Operator triggered emergency kill switch.'
    super(`Kill switch active (${scope}): ${reason}`)
    this.name = 'KillSwitchTrippedError'
    this.trippedAt = state.trippedAt ?? Date.now()
    this.reason = reason
    this.tenantId = state.tenantId
  }
}

export interface RegisteredController {
  controller: AbortController
  tenantId: string | null
}

export function normalizeTenantId(tenantId?: string | null): string | null {
  if (typeof tenantId !== 'string') return null
  const trimmed = tenantId.trim()
  return trimmed.length > 0 ? trimmed : null
}

export function emptyState(generation = 0, tenantId: string | null = null): KillSwitchState {
  return {
    active: false,
    reason: null,
    trippedBy: null,
    trippedAt: null,
    tenantId,
    generation,
  }
}

export interface ExternalKillSwitchSnapshot {
  global: KillSwitchState
  tenants: Map<string, KillSwitchState>
  generation: number
}
