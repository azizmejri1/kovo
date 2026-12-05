/**
 * External kill-switch snapshots: parse the 0600 JSON file payload and the SQLite rows into
 * `ExternalKillSwitchSnapshot`s, and merge snapshots monotonically by generation (`H-2`).
 */
import type { DatabaseSync } from 'node:sqlite'
import {
  emptyState,
  type ExternalKillSwitchSnapshot,
  type KillSwitchState,
  normalizeTenantId,
} from './kill-switch-state.ts'

/** Parsed shape of the JSON backing file (current multi-tenant layout plus legacy single-slot). */
export type KillSwitchFilePayload = Partial<KillSwitchState> & {
  globalGeneration?: number
  tenants?: Record<string, unknown>
}

function parseKillSwitchEntry(
  raw: unknown,
  fallbackTenantId: string | null,
  fallbackGeneration: number,
): KillSwitchState | null {
  if (!raw || typeof raw !== 'object') return null
  const parsed = raw as Partial<KillSwitchState>
  if (typeof parsed.active !== 'boolean') return null
  return {
    active: parsed.active,
    reason: typeof parsed.reason === 'string' ? parsed.reason : null,
    trippedBy: typeof parsed.trippedBy === 'string' ? parsed.trippedBy : null,
    trippedAt: typeof parsed.trippedAt === 'number' ? parsed.trippedAt : null,
    tenantId: fallbackTenantId ?? normalizeTenantId(parsed.tenantId),
    generation: typeof parsed.generation === 'number' ? parsed.generation : fallbackGeneration,
  }
}

/**
 * Monotonic generation merge for a single scope (global or tenant) (`H-2`).
 * Higher `generation` always wins; equal generations fail closed (`active === true` wins).
 */
function mergeKillSwitchEntry(
  local: KillSwitchState | undefined,
  incoming: KillSwitchState,
): KillSwitchState {
  if (!local) return { ...incoming }
  if (incoming.generation > local.generation) return { ...incoming }
  if (incoming.generation < local.generation) return { ...local }
  if (incoming.active && !local.active) return { ...incoming }
  return { ...local }
}

export function mergeExternalSnapshots(
  base: ExternalKillSwitchSnapshot,
  incoming: ExternalKillSwitchSnapshot,
): ExternalKillSwitchSnapshot {
  const global = mergeKillSwitchEntry(base.global, { ...incoming.global, tenantId: null })
  const tenants = new Map<string, KillSwitchState>()
  let maxGen = Math.max(base.generation, incoming.generation, global.generation)
  for (const [tid, st] of base.tenants) {
    tenants.set(tid, { ...st, tenantId: tid })
    if (st.generation > maxGen) maxGen = st.generation
  }
  for (const [tid, st] of incoming.tenants) {
    const merged = mergeKillSwitchEntry(tenants.get(tid), { ...st, tenantId: tid })
    tenants.set(tid, merged)
    if (merged.generation > maxGen) maxGen = merged.generation
  }
  return { global, tenants, generation: maxGen }
}

/**
 * Convert a parsed JSON backing-file payload into a snapshot. `currentGeneration` is the
 * in-memory generation, used (+1) when the payload carries no generation. Returns `null` when the
 * payload has no boolean `active` slot. Throws (like the inline original) on a non-object payload.
 */
export function parseFileSnapshotPayload(
  parsed: KillSwitchFilePayload,
  currentGeneration: number,
): ExternalKillSwitchSnapshot | null {
  const topGen = typeof parsed.generation === 'number' ? parsed.generation : currentGeneration + 1
  const globalGen = typeof parsed.globalGeneration === 'number' ? parsed.globalGeneration : topGen
  const tenants = new Map<string, KillSwitchState>()
  let maxGen = Math.max(topGen, globalGen)
  if (parsed.tenants && typeof parsed.tenants === 'object' && !Array.isArray(parsed.tenants)) {
    for (const [rawKey, rawVal] of Object.entries(parsed.tenants)) {
      const key = normalizeTenantId(rawKey)
      if (!key) continue
      const entry = parseKillSwitchEntry(rawVal, key, topGen)
      if (entry) {
        tenants.set(key, entry)
        if (entry.generation > maxGen) maxGen = entry.generation
      }
    }
  }
  if (typeof parsed.active === 'boolean') {
    const topTenant = normalizeTenantId(parsed.tenantId)
    // Backwards compatibility: legacy single-slot tenant file must not overwrite global state.
    if (topTenant && parsed.active) {
      if (!tenants.has(topTenant)) {
        tenants.set(topTenant, {
          active: true,
          reason: typeof parsed.reason === 'string' ? parsed.reason : null,
          trippedBy: typeof parsed.trippedBy === 'string' ? parsed.trippedBy : null,
          trippedAt: typeof parsed.trippedAt === 'number' ? parsed.trippedAt : null,
          tenantId: topTenant,
          generation: topGen,
        })
      }
      return { global: emptyState(0), tenants, generation: maxGen }
    }
    return {
      global: {
        active: parsed.active,
        reason: typeof parsed.reason === 'string' ? parsed.reason : null,
        trippedBy: typeof parsed.trippedBy === 'string' ? parsed.trippedBy : null,
        trippedAt: typeof parsed.trippedAt === 'number' ? parsed.trippedAt : null,
        tenantId: null,
        generation: globalGen,
      },
      tenants,
      generation: maxGen,
    }
  }
  return null
}

/** Read the global + per-tenant kill-switch rows from SQLite (`null` when absent/uninitialized). */
export function readDbSnapshot(db: DatabaseSync): ExternalKillSwitchSnapshot | null {
  try {
    const row = db
      .prepare(
        'SELECT active, reason, tripped_by, tripped_at, tenant_id, generation FROM kill_switch_state WHERE id = 1',
      )
      .get() as
      | {
          active: number
          reason: string | null
          tripped_by: string | null
          tripped_at: number | null
          tenant_id: string | null
          generation: number
        }
      | undefined
    const tenantRows = (() => {
      try {
        return db
          .prepare(
            'SELECT tenant_id, active, reason, tripped_by, tripped_at, generation FROM kill_switch_tenants',
          )
          .all() as Array<{
          tenant_id: string
          active: number
          reason: string | null
          tripped_by: string | null
          tripped_at: number | null
          generation: number
        }>
      } catch {
        return []
      }
    })()
    if (row || tenantRows.length > 0) {
      const tenants = new Map<string, KillSwitchState>()
      let maxGen = row?.generation ?? 0
      for (const tr of tenantRows) {
        const key = normalizeTenantId(tr.tenant_id)
        if (!key) continue
        if (tr.generation > maxGen) maxGen = tr.generation
        tenants.set(key, {
          active: tr.active === 1,
          reason: tr.reason,
          trippedBy: tr.tripped_by,
          trippedAt: tr.tripped_at,
          tenantId: key,
          generation: tr.generation,
        })
      }
      const legacyTenant = normalizeTenantId(row?.tenant_id)
      if (row && legacyTenant && row.active === 1) {
        if (!tenants.has(legacyTenant)) {
          tenants.set(legacyTenant, {
            active: true,
            reason: row.reason,
            trippedBy: row.tripped_by,
            trippedAt: row.tripped_at,
            tenantId: legacyTenant,
            generation: row.generation,
          })
        }
        return { global: emptyState(0), tenants, generation: maxGen }
      }
      return {
        global: row
          ? {
              active: row.active === 1,
              reason: row.reason,
              trippedBy: row.tripped_by,
              trippedAt: row.tripped_at,
              tenantId: null,
              generation: row.generation,
            }
          : emptyState(0),
        tenants,
        generation: maxGen,
      }
    }
  } catch {
    // Table not initialized yet or DB closed.
  }
  return null
}
