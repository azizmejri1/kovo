/**
 * Row <-> domain mapping for the OOB relay: stable callback ids and SQLite row decoding.
 */
import { createHash } from 'node:crypto'
import type {
  OobCallbackRow as CallbackRow,
  OobSubscriptionRow as SubscriptionRow,
} from './repos/oob-relay-repo.ts'
import type { OobCallback, OobCallbackInput, OobSubscription } from './oob-relay-types.ts'

export function deriveCallbackId(input: OobCallbackInput): string {
  if (input.callbackId && input.callbackId.trim()) return input.callbackId.trim().slice(0, 128)
  const digest = createHash('sha256')
    .update(input.token)
    .update('|')
    .update(input.protocol ?? 'http')
    .update('|')
    .update(input.method ?? 'GET')
    .update('|')
    .update(input.path ?? '')
    .update('|')
    .update(input.query ?? '')
    .update('|')
    .update(input.sourceIp ?? '')
    .update('|')
    .update(input.artifact ?? '')
    .digest('hex')
    .slice(0, 24)
  return `oobc_${digest}`
}

export function subscriptionFromRow(row: SubscriptionRow): OobSubscription {
  let allowlist: string[] = []
  if (row.allowlist) {
    try {
      const parsed = JSON.parse(row.allowlist)
      if (Array.isArray(parsed))
        allowlist = parsed.filter((entry): entry is string => typeof entry === 'string')
    } catch {
      /* ignore malformed allowlist */
    }
  }
  return {
    id: row.id,
    runId: row.run_id,
    assignmentId: row.assignment_id,
    canaryId: row.canary_id,
    token: row.token,
    artifact: row.artifact,
    protocol: row.protocol === 'dns' || row.protocol === 'smtp' ? row.protocol : 'http',
    status: row.status === 'promoted' || row.status === 'expired' ? row.status : 'pending',
    createdAt: row.created_at,
    immediateMs: row.immediate_ms,
    windowMs: row.window_ms,
    expiresAt: row.expires_at,
    promotedAt: row.promoted_at,
    callbackId: row.callback_id,
    allowlist,
  }
}

export function callbackFromRow(row: CallbackRow): OobCallback {
  let detail: Record<string, unknown> | null = null
  if (row.detail) {
    try {
      const parsed = JSON.parse(row.detail)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
        detail = parsed as Record<string, unknown>
    } catch {
      /* ignore malformed detail */
    }
  }
  return {
    callbackId: row.callback_id,
    token: row.token,
    protocol: row.protocol === 'dns' || row.protocol === 'smtp' ? row.protocol : 'http',
    sourceIp: row.source_ip || row.remote_ip,
    method: row.method,
    path: row.path,
    query: row.query ?? '',
    artifact: row.artifact,
    runId: row.run_id,
    assignmentId: row.assignment_id,
    canaryId: row.canary_id,
    receivedAt: row.received_at,
    claimedBy: row.claimed_by,
    detail,
  }
}
