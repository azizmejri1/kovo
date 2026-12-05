/**
 * Context message types and deterministic KV-prefix hash used across C17 swarm workers and
 * turn drivers.
 */
import { createHash } from 'node:crypto'

export type ContextMessageRole = 'system' | 'user' | 'assistant' | 'tool'

export interface ContextMessage {
  readonly role: ContextMessageRole
  readonly content: string
  readonly name?: string
}

export type ForkBranchStatus = 'active' | 'pruned' | 'completed'

export interface ForkBranch {
  readonly branchId: string
  readonly parentBranchId: string | null
  readonly assetId: string
  readonly depth: number
  status: ForkBranchStatus
  readonly directive: string
  readonly forkReason: string | null
  readonly prefixMessages: readonly ContextMessage[]
  readonly prefixHash: string
  readonly createdAt: number
  deltaMessages: ContextMessage[]
}

export type ForkRejectionCode =
  | 'parent_not_found'
  | 'parent_terminal'
  | 'depth_exceeded'
  | 'concurrency_exceeded'
  | 'branch_not_found'
  | 'branch_terminal'

export type ForkBranchResult =
  | { readonly ok: true; readonly branch: ForkBranch }
  | { readonly ok: false; readonly code: ForkRejectionCode; readonly message: string }

export interface ForkBranchOptions {
  readonly reason: string
  readonly directive: string
  readonly branchId?: string
}

/** Deterministic SHA-256 digest over the serialized message sequence (byte-identity contract). */
export function hashContextPrefix(messages: readonly ContextMessage[]): string {
  const serialized = JSON.stringify(
    messages.map(message => [message.role, message.name ?? '', message.content]),
  )
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}
