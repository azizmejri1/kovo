/**
 * Effect-Lite `RunScope` — structured teardown over native `AsyncDisposableStack` + `AbortController`.
 *
 * - Teardown runs in LIFO order; every registered cleanup runs even if an earlier one throws
 *   (multiple failures surface as a native `SuppressedError` chain).
 * - Disposing aborts `signal` first so in-flight work observes cancellation before resources close.
 * - A parent `AbortSignal` (or parent scope via `child()`) propagates abort downward.
 * - Registration after disposal fails closed with a `scope_disposed` boundary error.
 */
import { boundaryError, type KovoBoundaryError } from './result.ts'

type Cleanup = () => void | Promise<void>

function scopeDisposedError(action: string): Error & KovoBoundaryError {
  const message = `RunScope: cannot ${action} after the scope was disposed`
  return Object.assign(new Error(message), boundaryError('scope_disposed', message))
}

export class RunScope implements AsyncDisposable {
  readonly #stack = new AsyncDisposableStack()
  readonly #controller = new AbortController()
  #disposal: Promise<void> | null = null

  constructor(parentSignal?: AbortSignal) {
    if (!parentSignal) return
    if (parentSignal.aborted) {
      this.#controller.abort(parentSignal.reason)
      return
    }
    const onParentAbort = () => { this.#controller.abort(parentSignal.reason) }
    parentSignal.addEventListener('abort', onParentAbort, { once: true })
    this.#stack.defer(() => { parentSignal.removeEventListener('abort', onParentAbort) })
  }

  /** Aborted when the scope (or any ancestor) is disposed or aborted. */
  get signal(): AbortSignal {
    return this.#controller.signal
  }

  /** True as soon as disposal has started. */
  get disposed(): boolean {
    return this.#disposal !== null
  }

  /** Register a LIFO teardown callback. Throws `scope_disposed` once disposal has started. */
  defer(fn: Cleanup): void {
    if (this.disposed) throw scopeDisposedError('defer cleanup')
    this.#stack.defer(fn)
  }

  /** Adopt a native (async) disposable into this scope's LIFO teardown. */
  use<T extends AsyncDisposable | Disposable>(resource: T): T {
    if (this.disposed) throw scopeDisposedError('use a resource')
    return this.#stack.use(resource)
  }

  /**
   * Open a resource and register `close` for LIFO teardown. If the scope is disposed while
   * `open` is pending, the freshly opened resource is closed immediately (fail-closed).
   */
  async acquire<T>(open: () => Promise<T> | T, close: (res: T) => Promise<void> | void): Promise<T> {
    if (this.disposed) throw scopeDisposedError('acquire a resource')
    const res = await open()
    if (this.disposed) {
      await close(res)
      throw scopeDisposedError('acquire a resource')
    }
    this.#stack.adopt(res, close)
    return res
  }

  /** Create a child scope: aborts with this scope and is disposed (LIFO) when this scope is. */
  child(): RunScope {
    if (this.disposed) throw scopeDisposedError('create a child scope')
    const child = new RunScope(this.signal)
    this.#stack.defer(() => child.dispose())
    return child
  }

  /**
   * Idempotent: concurrent and repeated calls share a single disposal. `abortReason` (first call only)
   * becomes `signal.reason`; it defaults to a `scope_disposed` boundary error.
   */
  dispose(abortReason?: unknown): Promise<void> {
    if (!this.#disposal) {
      this.#controller.abort(abortReason ?? scopeDisposedError('continue work'))
      this.#disposal = this.#stack.disposeAsync()
    }
    return this.#disposal
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.dispose()
  }

  /** Run `fn` inside a fresh scope that is always disposed on return or throw. */
  static async run<T>(fn: (scope: RunScope) => Promise<T>, parentSignal?: AbortSignal): Promise<T> {
    await using scope = new RunScope(parentSignal)
    return await fn(scope)
  }
}
