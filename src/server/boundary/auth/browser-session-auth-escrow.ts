/**
 * Server-side capture escrow and the interactive capture registry (split from `browser-session-auth.ts`).
 *
 * Completed `BrowserStorageBundle` secrets stay in a process-local, TTL-bounded, single-use escrow so raw
 * cookies, localStorage values, and Authorization headers never leave the server during interactive login
 * capture. The facade keeps the exported TTL/size tunables, the constant-time token comparison, and the
 * guarded `startInteractiveLoginCapture` entry point, and binds them here once at load through
 * {@link bindCaptureEscrowHost}.
 */
import { randomBytes } from 'node:crypto'
import type { BrowserStorageBundle } from '../custody/vault.ts'
import type { StartInteractiveCaptureOptions } from './browser-session-auth.ts'
import { summarizeBrowserStorageBundle } from './browser-session-auth-interactive.ts'
import type {
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
} from './browser-session-auth-types.ts'

/** Facade-owned tunables and guards the escrow and capture registry read at call time. */
export interface CaptureEscrowHost {
  readonly DEFAULT_CAPTURE_ESCROW_TTL_MS: number
  readonly MAX_CAPTURE_ESCROW_TTL_MS: number
  readonly MAX_CAPTURE_ESCROW_ENTRIES: number
  readonly CAPTURE_TOKEN_PREFIX: string
  readonly MAX_CONCURRENT_CAPTURES: number
  readonly constantTimeStringEqual: (a: string, b: string) => boolean
  readonly startInteractiveLoginCapture: (
    options: StartInteractiveCaptureOptions,
  ) => Promise<InteractiveLoginCaptureSession>
}

let boundCaptureEscrowHost: CaptureEscrowHost | undefined

/** Bound exactly once by the `browser-session-auth.ts` facade at module load. */
export function bindCaptureEscrowHost(host: CaptureEscrowHost): void {
  boundCaptureEscrowHost = host
}

function captureEscrowHost(): CaptureEscrowHost {
  if (!boundCaptureEscrowHost) {
    throw new Error(
      'Capture escrow host is not bound; import it through boundary/auth/browser-session-auth.ts.',
    )
  }
  return boundCaptureEscrowHost
}

interface CaptureEscrowRecord {
  readonly projectId: string
  readonly bundle: BrowserStorageBundle
  readonly metadata: InteractiveCaptureMetadata
  readonly createdAt: number
  readonly expiresAt: number
  readonly timer: ReturnType<typeof setTimeout>
}

/**
 * Process-local server-side escrow holding completed `BrowserStorageBundle` secrets so raw
 * cookies, localStorage values, and Authorization headers NEVER leave the server during
 * interactive login capture.
 */
export class CaptureEscrowStore {
  private readonly entries = new Map<string, CaptureEscrowRecord>()
  private readonly defaultTtlMs: number
  private readonly maxEntries: number
  private readonly now: () => number

  constructor(options: { ttlMs?: number; maxEntries?: number; now?: () => number } = {}) {
    const { MAX_CAPTURE_ESCROW_TTL_MS, DEFAULT_CAPTURE_ESCROW_TTL_MS, MAX_CAPTURE_ESCROW_ENTRIES } =
      captureEscrowHost()
    this.defaultTtlMs = Math.max(
      1_000,
      Math.min(
        MAX_CAPTURE_ESCROW_TTL_MS,
        Math.floor(options.ttlMs ?? DEFAULT_CAPTURE_ESCROW_TTL_MS),
      ),
    )
    this.maxEntries = Math.max(1, Math.floor(options.maxEntries ?? MAX_CAPTURE_ESCROW_ENTRIES))
    this.now = options.now ?? Date.now
  }

  private deleteKey(token: string): void {
    const existing = this.entries.get(token)
    if (!existing) return
    clearTimeout(existing.timer)
    this.entries.delete(token)
  }

  pruneExpired(): number {
    const currentMs = this.now()
    let removed = 0
    for (const [token, record] of this.entries) {
      if (record.expiresAt <= currentMs) {
        this.deleteKey(token)
        removed += 1
      }
    }
    return removed
  }

  get size(): number {
    this.pruneExpired()
    return this.entries.size
  }

  has(captureToken: string): boolean {
    this.pruneExpired()
    const entry = this.entries.get(captureToken)
    return Boolean(entry && entry.expiresAt > this.now())
  }

  store(params: {
    projectId: string
    bundle: BrowserStorageBundle
    metadata?: Partial<InteractiveCaptureMetadata>
    ttlMs?: number
  }): EscrowedCapture {
    const { MAX_CAPTURE_ESCROW_TTL_MS, CAPTURE_TOKEN_PREFIX } = captureEscrowHost()
    const projectId = params.projectId.trim()
    if (!projectId) {
      throw new Error('projectId is required to escrow a captured browser session.')
    }
    this.pruneExpired()
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.deleteKey(oldest)
    }

    const ttlMs = Math.max(
      1_000,
      Math.min(MAX_CAPTURE_ESCROW_TTL_MS, Math.floor(params.ttlMs ?? this.defaultTtlMs)),
    )
    const createdAt = this.now()
    const expiresAt = createdAt + ttlMs
    const captureToken = `${CAPTURE_TOKEN_PREFIX}${randomBytes(32).toString('hex')}`
    const timer = setTimeout(() => {
      this.deleteKey(captureToken)
    }, ttlMs)
    timer.unref?.()

    const summary = summarizeBrowserStorageBundle(params.bundle, params.metadata)
    const metadata: InteractiveCaptureMetadata = {
      verifyOrigin: summary.verifyOrigin,
      verifyPath: summary.verifyPath,
      capturedAppOrigins: summary.capturedAppOrigins,
      capturedIdpOrigins: summary.capturedIdpOrigins,
    }

    this.entries.set(captureToken, {
      projectId,
      bundle: params.bundle,
      metadata,
      createdAt,
      expiresAt,
      timer,
    })

    return {
      captureToken,
      projectId,
      expiresAt,
      summary,
    }
  }

  redeemWithMetadata(
    captureToken: string,
    projectId: string,
  ): { bundle: BrowserStorageBundle; metadata: InteractiveCaptureMetadata } {
    const { constantTimeStringEqual } = captureEscrowHost()
    this.pruneExpired()
    const token = captureToken.trim()
    const requestedProjectId = projectId.trim()
    if (!/^cap_tok_[a-f0-9]{64}$/.test(token)) {
      throw new Error(
        'Captured browser session token is invalid, already used, or expired. Sign in again.',
      )
    }
    const entry = this.entries.get(token)
    if (!entry || entry.expiresAt <= this.now()) {
      this.deleteKey(token)
      throw new Error(
        'Captured browser session token is invalid, already used, or expired. Sign in again.',
      )
    }
    if (!requestedProjectId || !constantTimeStringEqual(entry.projectId, requestedProjectId)) {
      throw new Error('Captured browser session token does not belong to this project.')
    }
    // Single-use: delete immediately before returning the bundle.
    this.deleteKey(token)
    return { bundle: entry.bundle, metadata: entry.metadata }
  }

  redeem(captureToken: string, projectId: string): BrowserStorageBundle {
    return this.redeemWithMetadata(captureToken, projectId).bundle
  }

  clear(): void {
    for (const token of [...this.entries.keys()]) {
      this.deleteKey(token)
    }
  }
}

const CAPTURE_ESCROW_SYMBOL = Symbol.for('kovo.authCaptureEscrowStore')

/**
 * Process-wide shared escrow singleton (bridging `scripts/serve.ts` and `build/server/server.js`).
 */
export function getCaptureEscrowStore(): CaptureEscrowStore {
  const g = globalThis as Record<symbol, CaptureEscrowStore | undefined>
  let store = g[CAPTURE_ESCROW_SYMBOL]
  if (!store) {
    store = new CaptureEscrowStore()
    g[CAPTURE_ESCROW_SYMBOL] = store
  }
  return store
}

// ---------------------------------------------------------------------------
// Capture Registry (Single-Use IDs, Bounded Concurrency, Guaranteed Cleanup)
// ---------------------------------------------------------------------------

export class BrowserCaptureManager {
  private readonly sessions = new Map<string, InteractiveLoginCaptureSession>()
  private readonly maxConcurrent: number
  readonly escrow: CaptureEscrowStore

  constructor(options: { maxConcurrent?: number; escrow?: CaptureEscrowStore } = {}) {
    const { MAX_CONCURRENT_CAPTURES } = captureEscrowHost()
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? MAX_CONCURRENT_CAPTURES)
    this.escrow = options.escrow ?? getCaptureEscrowStore()
  }

  get activeCount(): number {
    this.pruneInactive()
    return this.sessions.size
  }

  private pruneInactive(): void {
    for (const [id, session] of this.sessions) {
      if (session.state !== 'active') this.sessions.delete(id)
    }
  }

  async startCapture(
    options: Omit<StartInteractiveCaptureOptions, 'onClosed'>,
  ): Promise<InteractiveLoginCaptureSession> {
    const { startInteractiveLoginCapture } = captureEscrowHost()
    this.pruneInactive()
    if (this.sessions.size >= this.maxConcurrent) {
      throw new Error(
        `Maximum concurrent browser sign-in sessions (${this.maxConcurrent}) reached. Close an existing capture first.`,
      )
    }
    const session = await startInteractiveLoginCapture({
      ...options,
      onClosed: id => {
        this.sessions.delete(id)
      },
    })
    this.sessions.set(session.id, session)
    return session
  }

  get(id: string): InteractiveLoginCaptureSession | null {
    this.pruneInactive()
    const session = this.sessions.get(id)
    if (!session || session.state !== 'active') {
      this.sessions.delete(id)
      return null
    }
    return session
  }

  async complete(id: string): Promise<BrowserStorageBundle> {
    const session = this.get(id)
    if (!session) throw new Error('Capture session not found or already closed.')
    // Remove immediately to guarantee single-use semantics even under concurrent calls.
    this.sessions.delete(id)
    return await session.completeCapture()
  }

  async completeToEscrow(id: string, options?: { ttlMs?: number }): Promise<EscrowedCapture> {
    const session = this.get(id)
    if (!session) throw new Error('Capture session not found or already closed.')
    const projectId = session.projectId
    // Remove immediately to guarantee single-use semantics even under concurrent calls.
    this.sessions.delete(id)
    const bundle = await session.completeCapture()
    const metadata = session.captureMetadata()
    return this.escrow.store({
      projectId,
      bundle,
      metadata,
      ...(options?.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    })
  }

  async cancel(id: string): Promise<boolean> {
    const session = this.sessions.get(id)
    if (!session) return false
    this.sessions.delete(id)
    await session.cancelCapture()
    return true
  }

  async disposeAll(): Promise<void> {
    const active = [...this.sessions.values()]
    this.sessions.clear()
    await Promise.all(active.map(s => s.dispose().catch(() => undefined)))
  }
}
