/**
 * Per-origin FIFO queue for v9 `verify_chain` (Cycle 4 dogfood: concurrent v9 workers verifying against the same
 * origin tripped the broker's hard per-origin synchronized-burst lock and surfaced as `BrokerDenied`).
 *
 * The broker lock stays the authoritative invariant; this layer only makes v9 callers wait their turn instead of
 * racing into it. Keys are the sorted, unique, normalized origins a compiled draft touches (`__default__` when none
 * parse). Multi-origin chains acquire keys in canonical sorted order, so `(A, B)` and `(B, A)` can never deadlock.
 * Locks are always released in `finally` (success, rejection, abort), and an aborted waiter leaves the queue
 * immediately without ever holding a lock.
 */
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import type { Option7Verifier } from './option7-coordinator.ts'

export const DEFAULT_ORIGIN_QUEUE_KEY = '__default__'

interface Waiter { readonly grant: () => void }
interface KeyState { held: boolean; readonly waiters: Waiter[] }

const abortReason = (signal: AbortSignal): unknown =>
  signal.reason ?? new DOMException('verify_chain origin queue wait aborted', 'AbortError')

/** FIFO async mutex per string key. Released keys with no waiters are dropped (no unbounded growth). */
export class OriginFifoQueue {
  private readonly keys = new Map<string, KeyState>()

  /** Number of keys currently held (diagnostics/tests). */
  get heldCount(): number { return [...this.keys.values()].filter(s => s.held).length }

  private acquireOne(key: string, signal?: AbortSignal, onContended?: () => void): Promise<() => void> {
    if (signal?.aborted) return Promise.reject(abortReason(signal))
    let state = this.keys.get(key)
    if (state === undefined) { state = { held: false, waiters: [] }; this.keys.set(key, state) }
    const st = state
    let released = false
    const release = (): void => {
      if (released) return
      released = true
      const next = st.waiters.shift()
      if (next !== undefined) { next.grant(); return }
      st.held = false
      if (this.keys.get(key) === st) this.keys.delete(key)
    }
    if (!st.held) { st.held = true; return Promise.resolve(release) }
    onContended?.()
    return new Promise<() => void>((resolve, reject) => {
      const onAbort = (): void => {
        const idx = st.waiters.indexOf(waiter)
        if (idx >= 0) st.waiters.splice(idx, 1)
        reject(abortReason(signal!))
      }
      // Ownership is handed over directly (st.held stays true) so no third caller can barge in between.
      const waiter: Waiter = { grant: () => { signal?.removeEventListener('abort', onAbort); resolve(release) } }
      st.waiters.push(waiter)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  /**
   * Acquire every key in canonical sorted order; on abort mid-way, already-held keys are released.
   * `contended` is true when at least one key was held by another caller at request time.
   */
  async acquire(keys: readonly string[], signal?: AbortSignal): Promise<{ readonly release: () => void; readonly contended: boolean }> {
    const ordered = canonicalQueueKeys(keys)
    const releases: Array<() => void> = []
    const releaseAll = (): void => { for (const r of releases.splice(0).reverse()) r() }
    let contended = false
    try {
      for (const key of ordered) releases.push(await this.acquireOne(key, signal, () => { contended = true }))
    } catch (err) {
      releaseAll()
      throw err
    }
    return { release: releaseAll, contended }
  }

  async run<T>(keys: readonly string[], fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    const { release } = await this.acquire(keys, signal)
    try { return await fn() } finally { release() }
  }
}

/** Sorted unique keys; `__default__` when empty. */
export function canonicalQueueKeys(keys: readonly string[]): string[] {
  const uniq = [...new Set(keys.filter(k => k.length > 0))].sort()
  return uniq.length > 0 ? uniq : [DEFAULT_ORIGIN_QUEUE_KEY]
}

function normalizeOrigin(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string' || raw.trim().length === 0) return undefined
  try {
    const origin = new URL(raw.trim()).origin
    return origin === 'null' ? undefined : origin.toLowerCase()
  } catch { return undefined }
}

/** Normalized origins a compiled draft will replay against (hops, terminal, control, readbacks). */
export function verifyDraftOriginKeys(draft: Pick<CompiledReplayDraft, 'hops' | 'terminal' | 'control'>): string[] {
  const raw: Array<string | undefined> = [
    draft.terminal?.origin, draft.control?.request?.origin,
    draft.terminal?.readbacks?.preMutation?.request?.origin, draft.terminal?.readbacks?.postMutation?.request?.origin,
    ...(draft.hops ?? []).map(h => h.origin),
  ]
  return canonicalQueueKeys(raw.map(normalizeOrigin).filter((o): o is string => o !== undefined))
}

/** Process-wide queue: the broker's burst lock is per-origin across every worker, so the queue must be too. */
const sharedVerifyOriginQueue = new OriginFifoQueue()

export interface VerifyOriginQueueOptions {
  readonly signal?: AbortSignal
  readonly queue?: OriginFifoQueue
  /** Telemetry hook fired after a call had to wait for another in-flight verify on an overlapping origin. */
  readonly onQueued?: (detail: { readonly origins: readonly string[]; readonly waitedMs: number }) => void
}

/** Wrap a v9 verifier so concurrent `verify_chain` calls on overlapping origins run one at a time (FIFO). */
export function serializeVerifierByOrigin(verifier: Option7Verifier, options: VerifyOriginQueueOptions = {}): Option7Verifier {
  const queue = options.queue ?? sharedVerifyOriginQueue
  return async request => {
    const origins = verifyDraftOriginKeys(request.draft)
    const startedAt = Date.now()
    const { release, contended } = await queue.acquire(origins, options.signal)
    try {
      if (contended) options.onQueued?.({ origins, waitedMs: Date.now() - startedAt })
      return await verifier(request)
    } finally {
      release()
    }
  }
}
