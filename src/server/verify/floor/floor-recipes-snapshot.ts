/**
 * Floor recipes — pre-baseline snapshot lookup for `persisted_mutation` state restores: finds the
 * owner's original record in a readback body and derives the restore body. Split out of
 * `floor-recipes.ts`.
 */
import type { PersistedMutationArgs } from './floor-recipes-types.ts'
import { pathOnly } from './floor-recipes-core.ts'

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function trailingResourceId(pathAndQuery: string): string | null {
  const segments = pathOnly(pathAndQuery).split('/').filter(Boolean)
  return segments.length > 0 ? segments[segments.length - 1]! : null
}

function findSnapshotRecord(
  json: unknown,
  targetKeys: readonly string[],
  resourceId: string | null,
): Record<string, unknown> | null {
  const hasAnyKey = (obj: Record<string, unknown>) =>
    targetKeys.some(key => Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined)

  if (Array.isArray(json)) {
    const records = json.filter(isPlainRecord)
    if (resourceId) {
      const matched = records.find(
        rec =>
          String(rec.id ?? rec._id ?? rec.uuid ?? rec.slug ?? '') === resourceId && hasAnyKey(rec),
      )
      if (matched) return matched
    }
    if (records.length === 1 && hasAnyKey(records[0]!)) return records[0]!
    return null
  }
  if (!isPlainRecord(json)) return null
  if (hasAnyKey(json)) return json
  for (const wrapperKey of ['data', 'item', 'record', 'result']) {
    const nested = findSnapshotRecord(json[wrapperKey], targetKeys, resourceId)
    if (nested) return nested
  }
  for (const value of Object.values(json)) {
    if (Array.isArray(value)) {
      const nested = findSnapshotRecord(value, targetKeys, resourceId)
      if (nested) return nested
    }
  }
  return null
}

export function deriveBaselineRestoreBody(
  baselineWrite: NonNullable<PersistedMutationArgs['baselineWrite']>,
  probeBody: Record<string, unknown>,
  pathAndQuery: string,
  snapshots: readonly unknown[],
): Record<string, unknown> {
  if (baselineWrite.restoreBody) return { ...baselineWrite.restoreBody }
  const targetKeys = [
    ...new Set([
      ...(baselineWrite.field ? [baselineWrite.field] : []),
      ...Object.keys(probeBody),
      ...Object.keys(baselineWrite.body),
    ]),
  ]
  const resourceId = trailingResourceId(pathAndQuery)
  for (const snapshot of snapshots) {
    if (snapshot === undefined) continue
    const record = findSnapshotRecord(snapshot, targetKeys, resourceId)
    if (!record) continue
    const restored: Record<string, unknown> = { ...baselineWrite.body }
    let applied = false
    for (const key of targetKeys) {
      if (Object.prototype.hasOwnProperty.call(record, key) && record[key] !== undefined) {
        restored[key] = record[key]
        applied = true
      }
    }
    if (applied) return restored
  }
  return { ...baselineWrite.body }
}
