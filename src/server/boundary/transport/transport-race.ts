/** Race barrier for synchronized HTTP/2 bursts (split from `transport.ts`). */

// ---------------------------------------------------------------------------
// Race barrier (single-connection synchronized burst)
// ---------------------------------------------------------------------------

/**
 * A one-shot barrier that releases every waiting HTTP/2 stream at the same event-loop turn.
 *
 * The broker creates one per `executeRaceBurst` with `capacity === requests.length`. Every
 * transport call either arrives (h2) or skips (fallback / pre-transport failure). A short
 * watchdog prevents a lost participant from hanging the rest of the burst; the broker's DNS and
 * approval preflight happen *before* this barrier, so the window only covers header emission.
 */
export class RaceBarrier {
  private readonly capacity: number
  private readonly watchdogMs: number
  private arrivals = 0
  private skips = 0
  private isReleased = false
  private resolveAll: (() => void) | undefined
  private readonly promise: Promise<void>
  private watchdog: ReturnType<typeof setTimeout> | undefined
  readonly releasedAt: number[] = []

  constructor(capacity: number, watchdogMs = 1_000) {
    this.capacity = Math.max(1, capacity)
    this.watchdogMs = watchdogMs
    this.promise = new Promise<void>(resolve => {
      this.resolveAll = resolve
    })
    this.watchdog = setTimeout(() => this.release('watchdog'), watchdogMs)
    this.watchdog.unref?.()
  }

  get released(): boolean {
    return this.isReleased
  }

  get participantCount(): number {
    return this.arrivals + this.skips
  }

  /** Wait until the whole burst is assembled, then return in the same turn as every peer. */
  arrive(): Promise<void> {
    if (this.isReleased) return Promise.resolve()
    this.arrivals += 1
    this.maybeRelease()
    return this.promise
  }

  /** A participant that cannot use the gated connection (fallback/error) must not block peers. */
  skip(): void {
    if (this.isReleased) return
    this.skips += 1
    this.maybeRelease()
  }

  private maybeRelease(): void {
    if (this.arrivals + this.skips >= this.capacity) this.release('capacity')
  }

  release(reason: 'capacity' | 'watchdog' | 'manual' = 'manual'): void {
    if (this.isReleased) return
    this.isReleased = true
    if (this.watchdog) clearTimeout(this.watchdog)
    this.watchdog = undefined
    this.releasedAt.push(Date.now())
    void reason
    this.resolveAll?.()
  }
}
