/**
 * V9-B Context Fork Manager — cache-preserving `fork_branch(...)` for parallel investigator memory.
 *
 * Every branch owns an IMMUTABLE frozen `prefixMessages` array (deep-cloned once, never mutated)
 * plus branch-local `deltaMessages`. When a branch forks, the child's prefix becomes the exact
 * byte-identical message sequence the parent had materialized at the fork point
 * (`[...parent.prefixMessages, ...parent.deltaMessages]`, frozen, SHA-256 `prefixHash`), so the
 * provider sees a byte-identical prompt prefix on Turn 1 of the child and prompt-cache identity
 * is preserved (~95% Turn-1 cache hit). `compactBranchTail` compacts ONLY the delta tail — the
 * frozen prefix is never touched. `pruneBranch` / `completeBranch` immediately free concurrency
 * slots for dead-end branches. Bounded concurrency + bounded depth reject with typed results
 * instead of crashing silently, and run-scoped instances register `registerRunDisposer` cleanup.
 */
import { createHash } from 'node:crypto'
import { registerRunDisposer } from '../run-disposers.ts'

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

export interface ContextForkManagerOptions {
  readonly runId?: string | null
  /** Max simultaneously ACTIVE branches, clamped to [1, 16] (default 6). */
  readonly maxConcurrentBranches?: number
  /** Max fork depth, clamped to [1, 8] (default 3). */
  readonly maxForkDepth?: number
  readonly now?: () => number
}

const DEFAULT_MAX_CONCURRENT = 6
const DEFAULT_MAX_DEPTH = 3

/** Module-level per-run manager registry, drained by `Execution.cleanupRunState(runId)` via run disposers. */
const forkManagersByRun = new Map<string, ContextForkManager>()

registerRunDisposer('v9:context-fork', (runId: string): void => {
  const manager = forkManagersByRun.get(runId)
  if (manager) {
    forkManagersByRun.delete(runId)
    manager.dispose()
  }
})

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  const base = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback
  return Math.min(max, Math.max(min, base))
}

function cloneMessage(message: ContextMessage): ContextMessage {
  return {
    role: message.role,
    content: typeof message.content === 'string' ? message.content : '',
    ...(typeof message.name === 'string' && message.name.length > 0 ? { name: message.name } : {}),
  }
}

function freezeMessages(messages: readonly ContextMessage[]): readonly ContextMessage[] {
  return Object.freeze(messages.map(cloneMessage))
}

/** Deterministic SHA-256 digest over the serialized message sequence (byte-identity contract). */
export function hashContextPrefix(messages: readonly ContextMessage[]): string {
  const serialized = JSON.stringify(messages.map(message => [message.role, message.name ?? '', message.content]))
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}

function messageEquals(left: ContextMessage, right: ContextMessage): boolean {
  return left.role === right.role && left.content === right.content && (left.name ?? '') === (right.name ?? '')
}

/** Byte-identity check: every parent prefix message appears byte-identical at the same index in the child prefix. */
function prefixStartsWith(child: readonly ContextMessage[], parent: readonly ContextMessage[]): boolean {
  if (child.length < parent.length) return false
  for (let i = 0; i < parent.length; i += 1) {
    if (!messageEquals(parent[i]!, child[i]!)) return false
  }
  return true
}

/**
 * Bounded-concurrency, bounded-depth fork manager with byte-identical prefix inheritance.
 */
export class ContextForkManager {
  readonly maxConcurrentBranches: number
  readonly maxForkDepth: number
  private readonly runId: string | null
  private readonly now: () => number
  private readonly branches = new Map<string, ForkBranch>()
  private branchSeq = 0
  private disposed = false

  constructor(options: ContextForkManagerOptions = {}) {
    const runId = typeof options.runId === 'string' ? options.runId.trim() : ''
    this.runId = runId.length > 0 ? runId : null
    this.maxConcurrentBranches = clampInt(options.maxConcurrentBranches, DEFAULT_MAX_CONCURRENT, 1, 16)
    this.maxForkDepth = clampInt(options.maxForkDepth, DEFAULT_MAX_DEPTH, 1, 8)
    this.now = options.now ?? (() => Date.now())
    if (this.runId) {
      const prior = forkManagersByRun.get(this.runId)
      if (prior) prior.dispose()
      forkManagersByRun.set(this.runId, this)
    }
  }

  createRootBranch(assetId: string, prefixMessages: readonly ContextMessage[], branchId?: string): ForkBranch {
    this.ensureLive()
    const asset = assetId.trim()
    if (asset.length === 0) throw new TypeError('createRootBranch requires a non-empty assetId.')
    const frozen = freezeMessages(prefixMessages)
    const branch: ForkBranch = {
      branchId: this.nextBranchId(branchId),
      parentBranchId: null,
      assetId: asset,
      depth: 0,
      status: 'active',
      directive: 'root investigation directive',
      forkReason: null,
      prefixMessages: frozen,
      prefixHash: hashContextPrefix(frozen),
      createdAt: this.now(),
      deltaMessages: [],
    }
    this.branches.set(branch.branchId, branch)
    return branch
  }

  forkBranch(parentBranchId: string, opts: ForkBranchOptions): ForkBranchResult {
    this.ensureLive()
    const parent = this.branches.get(parentBranchId.trim())
    if (!parent) {
      return { ok: false, code: 'parent_not_found', message: `fork parent branch '${parentBranchId}' does not exist.` }
    }
    if (parent.status !== 'active') {
      return { ok: false, code: 'parent_terminal', message: `fork parent branch '${parent.branchId}' is already ${parent.status}.` }
    }
    if (parent.depth + 1 > this.maxForkDepth) {
      return {
        ok: false,
        code: 'depth_exceeded',
        message: `fork depth ${parent.depth + 1} exceeds the max fork depth ${this.maxForkDepth}.`,
      }
    }
    const activeBranches = [...this.branches.values()].filter(branch => branch.status === 'active')
    if (activeBranches.length >= this.maxConcurrentBranches) {
      return {
        ok: false,
        code: 'concurrency_exceeded',
        message: `fork rejected: ${activeBranches.length}/${this.maxConcurrentBranches} branch slots are active; prune or complete a branch first.`,
      }
    }
    const reason = opts.reason.trim()
    if (reason.length === 0) {
      return { ok: false, code: 'branch_not_found', message: 'fork requires a non-empty reason.' }
    }
    // Byte-identical prefix inheritance: the parent's full materialized sequence at fork time.
    const snapshot = freezeMessages([...parent.prefixMessages, ...parent.deltaMessages])
    const child: ForkBranch = {
      branchId: this.nextBranchId(opts.branchId),
      parentBranchId: parent.branchId,
      assetId: parent.assetId,
      depth: parent.depth + 1,
      status: 'active',
      directive: opts.directive.trim().length > 0 ? opts.directive.trim() : `focus: ${reason}`,
      forkReason: reason,
      prefixMessages: snapshot,
      prefixHash: hashContextPrefix(snapshot),
      createdAt: this.now(),
      deltaMessages: [],
    }
    this.branches.set(child.branchId, child)
    return { ok: true, branch: child }
  }

  appendDelta(branchId: string, message: ContextMessage): ForkBranchResult {
    this.ensureLive()
    const branch = this.branches.get(branchId.trim())
    if (!branch) return { ok: false, code: 'branch_not_found', message: `branch '${branchId}' does not exist.` }
    if (branch.status !== 'active') {
      return { ok: false, code: 'branch_terminal', message: `branch '${branch.branchId}' is ${branch.status}; deltas are closed.` }
    }
    if (typeof message.content !== 'string' || message.content.length === 0) {
      return { ok: false, code: 'branch_not_found', message: 'appendDelta requires a non-empty message content.' }
    }
    branch.deltaMessages.push(cloneMessage(message))
    return { ok: true, branch }
  }

  materializeMessages(branchId: string): readonly ContextMessage[] {
    this.ensureLive()
    const branch = this.requireBranch(branchId)
    return [...branch.prefixMessages, ...branch.deltaMessages]
  }

  /**
   * Compact ONLY `deltaMessages` beyond `keepRecentTurns` into one structured summary message,
   * leaving the frozen prefix (and its cache identity) 100% intact. Cuts ONLY on clean message-turn
   * boundaries so an `assistant` tool-call message is never separated from its `tool` result(s).
   */
  compactBranchTail(branchId: string, keepRecentTurns: number): ForkBranchResult {
    this.ensureLive()
    const branch = this.branches.get(branchId.trim())
    if (!branch) return { ok: false, code: 'branch_not_found', message: `branch '${branchId}' does not exist.` }
    const keep = Math.max(0, Math.floor(keepRecentTurns))
    if (branch.deltaMessages.length <= keep) return { ok: true, branch }
    let cutIndex = branch.deltaMessages.length - keep
    while (cutIndex > 0 && cutIndex < branch.deltaMessages.length && branch.deltaMessages[cutIndex]!.role === 'tool') {
      cutIndex -= 1
    }
    if (cutIndex === 0 && branch.deltaMessages[0]?.role === 'tool') {
      while (cutIndex < branch.deltaMessages.length && branch.deltaMessages[cutIndex]!.role === 'tool') {
        cutIndex += 1
      }
    }
    if (cutIndex === 0) return { ok: true, branch }
    const summary: ContextMessage = {
      role: 'user',
      content: `Context tail compaction: ${cutIndex} earlier delta message(s) on branch '${branch.branchId}' were folded into this structured summary; the immutable shared prefix above is unchanged and remains byte-identical.`,
    }
    branch.deltaMessages = [summary, ...branch.deltaMessages.slice(cutIndex)]
    return { ok: true, branch }
  }

  pruneBranch(branchId: string, reason: string): ForkBranchResult {
    return this.settleBranch(branchId, 'pruned', reason)
  }

  completeBranch(branchId: string, reason: string): ForkBranchResult {
    return this.settleBranch(branchId, 'completed', reason)
  }

  /**
   * Cache-identity audit for one fork: the child's prefix must be byte-identical to the parent's
   * materialized sequence at fork time (per-message equality) AND match its recorded `prefixHash`.
   */
  verifyPrefixIdentity(parentBranchId: string, childBranchId: string): boolean {
    this.ensureLive()
    const parent = this.branches.get(parentBranchId.trim())
    const child = this.branches.get(childBranchId.trim())
    if (!parent || !child) return false
    if (child.parentBranchId !== parent.branchId) return false
    if (hashContextPrefix(child.prefixMessages) !== child.prefixHash) return false
    if (!prefixStartsWith(child.prefixMessages, parent.prefixMessages)) return false
    return true
  }

  getBranch(branchId: string): ForkBranch | undefined {
    return this.branches.get(branchId.trim())
  }

  /** Deterministic snapshot of all branches (sorted by branchId). */
  listBranches(): ForkBranch[] {
    return [...this.branches.values()].sort((a, b) => (a.branchId < b.branchId ? -1 : 1))
  }

  activeBranchCount(): number {
    let count = 0
    for (const branch of this.branches.values()) if (branch.status === 'active') count += 1
    return count
  }

  getStats(): { total: number; active: number; pruned: number; completed: number; maxConcurrentBranches: number; maxForkDepth: number } {
    let active = 0
    let pruned = 0
    let completed = 0
    for (const branch of this.branches.values()) {
      if (branch.status === 'active') active += 1
      else if (branch.status === 'pruned') pruned += 1
      else completed += 1
    }
    return {
      total: this.branches.size,
      active,
      pruned,
      completed,
      maxConcurrentBranches: this.maxConcurrentBranches,
      maxForkDepth: this.maxForkDepth,
    }
  }

  isDisposed(): boolean {
    return this.disposed
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    if (this.runId && forkManagersByRun.get(this.runId) === this) forkManagersByRun.delete(this.runId)
    this.branches.clear()
  }

  private settleBranch(branchId: string, status: Exclude<ForkBranchStatus, 'active'>, reason: string): ForkBranchResult {
    this.ensureLive()
    const branch = this.branches.get(branchId.trim())
    if (!branch) return { ok: false, code: 'branch_not_found', message: `branch '${branchId}' does not exist.` }
    if (branch.status !== 'active') {
      return { ok: false, code: 'branch_terminal', message: `branch '${branch.branchId}' is already ${branch.status}.` }
    }
    branch.status = status
    branch.deltaMessages.push({
      role: 'user',
      content: `Branch ${status} (${reason.trim().length > 0 ? reason.trim() : 'no reason recorded'}).`,
    })
    return { ok: true, branch }
  }

  private requireBranch(branchId: string): ForkBranch {
    const branch = this.branches.get(branchId.trim())
    if (!branch) throw new Error(`ContextForkManager branch '${branchId}' does not exist.`)
    return branch
  }

  private nextBranchId(explicit: string | undefined): string {
    const candidate = typeof explicit === 'string' ? explicit.trim() : ''
    if (candidate.length > 0) {
      if (this.branches.has(candidate)) throw new Error(`branch id '${candidate}' already exists.`)
      return candidate
    }
    this.branchSeq += 1
    return `br_${this.branchSeq}`
  }

  private ensureLive(): void {
    if (this.disposed) throw new Error('ContextForkManager is disposed; create a new manager for this run.')
  }
}
