/**
 * Durable crash-recovery state record files for lab runs (path derivation, atomic owner-only
 * writes, idempotent removal). Re-exported unchanged from `container-supervisor.ts`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { validateLabRunId } from '../../lab-proxy.ts'
import type { LabRunRecord } from './container-supervisor-contract.ts'

function labRunRecordFileName(runId: string): string {
  const slug = runId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 96)
  const digest = createHash('sha256').update(runId).digest('hex').slice(0, 8)
  return `${slug}-${digest}.json`
}

export function labRunRecordPath(stateDir: string, runId: string): string {
  validateLabRunId(runId)
  return join(stateDir, labRunRecordFileName(runId))
}

export function writeLabRunRecord(stateDir: string, record: LabRunRecord): void {
  validateLabRunId(record.runId)
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  chmodSync(stateDir, 0o700)
  const target = labRunRecordPath(stateDir, record.runId)
  const tmpPath = join(stateDir, `.${basename(target)}.${randomUUID()}.tmp`)
  writeFileSync(
    tmpPath,
    `${JSON.stringify({ ...record, version: 1, updatedAt: Date.now() }, null, 2)}\n`,
    {
      encoding: 'utf8',
      mode: 0o600,
    },
  )
  try {
    renameSync(tmpPath, target)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export function removeLabRunRecord(stateDir: string, runId: string): void {
  try {
    unlinkSync(labRunRecordPath(stateDir, runId))
  } catch {
    // Idempotent: no record is a success.
  }
}
