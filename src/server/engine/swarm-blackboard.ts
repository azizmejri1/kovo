/**
 * C17 Flash Swarm shared blackboard (Move 4, seam C17-E10 / C17-E12).
 *
 * One run-scoped, in-memory board that every swarm worker (World & Auth Scout, Hunter-Verifiers,
 * Sibling-Sweep workers) and the background `$0`-LLM matrix sweep read and write concurrently:
 *
 *   - host-attested app tenant IDs (never model claims: callers pass IDs the host attested on the wire);
 *   - discovered entity-creation wire recipes (so one worker's setup knowledge is reusable by all);
 *   - route / module work claims with lease expiry (no duplicate effort; per-origin coverage accounting);
 *   - kernel-confirmed findings + failed-attempt antipattern summaries (negative knowledge);
 *   - passive structured observations ingested from the request broker and the matrix sweep.
 *
 * Lock-free by construction: every mutation is a synchronous check-and-set on the single JS event loop
 * (no `await` inside a critical section), so two workers racing for one claim resolve deterministically.
 * Every collection is bounded; drops are counted in `snapshot().truncated` and announced once per kind
 * through a `truncated` event (never silent). Listener failures are isolated and reported once.
 */

export interface SwarmWireRecipe {
  readonly entity: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  /** Field of the creation response that carries the minted entity ID (structured, never a raw body). */
  readonly producedIdField?: string
  readonly discoveredBy: string
}

export interface SwarmWorkClaim {
  readonly key: string
  readonly origin: string
  readonly module: string
  readonly workerId: string
  readonly claimedAtMs: number
  readonly leaseMs: number
}

/** Confirmation is decided by the kernel; the board only records and fans out kernel verdicts. */
export interface SwarmConfirmedFinding {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly oracle: string
  readonly summary: string
  readonly workerId: string
}

export interface SwarmAntipattern {
  readonly key: string
  readonly summary: string
  readonly count: number
}

export interface SwarmObservation {
  readonly source: 'request_broker' | 'matrix_sweep' | 'worker'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly status?: number
  readonly note?: string
}

export type SwarmTruncationKind =
  | 'recipes'
  | 'findings'
  | 'antipatterns'
  | 'observations'
  | 'tenants'

export type SwarmBlackboardEvent =
  | { readonly kind: 'tenant_attested'; readonly tenantId: string }
  | { readonly kind: 'recipe_recorded'; readonly recipe: SwarmWireRecipe }
  | { readonly kind: 'work_claimed'; readonly claim: SwarmWorkClaim }
  | { readonly kind: 'work_released'; readonly claim: SwarmWorkClaim; readonly outcome: string }
  | { readonly kind: 'finding_confirmed'; readonly finding: SwarmConfirmedFinding }
  | { readonly kind: 'antipattern_recorded'; readonly antipattern: SwarmAntipattern }
  | { readonly kind: 'observation_ingested'; readonly observation: SwarmObservation }
  | { readonly kind: 'truncated'; readonly collection: SwarmTruncationKind; readonly limit: number }

export const DEFAULT_SWARM_BLACKBOARD_LIMITS = Object.freeze({
  maxTenants: 256,
  maxRecipes: 512,
  maxFindings: 1_000,
  maxAntipatterns: 512,
  maxObservations: 4_000,
})
export type SwarmBlackboardLimits = {
  readonly [K in keyof typeof DEFAULT_SWARM_BLACKBOARD_LIMITS]: number
}
export const DEFAULT_SWARM_CLAIM_LEASE_MS = 10 * 60_000
const MAX_SUMMARY_CHARS = 240 // kovo-cap: render:blackboard-summary-excerpt

export interface SwarmBlackboardOptions {
  readonly limits?: Partial<SwarmBlackboardLimits>
  readonly now?: () => number
  /** Called at most once with a concise note when a listener throws (later failures are dropped). */
  readonly onListenerError?: (note: string) => void
}

export interface SwarmBlackboardSnapshot {
  readonly tenantIds: readonly string[]
  readonly recipes: number
  readonly activeClaims: number
  readonly confirmedFindings: number
  readonly antipatterns: number
  readonly observations: number
  readonly originsVisited: readonly string[]
  readonly truncated: Readonly<Partial<Record<SwarmTruncationKind, number>>>
}

/** First static path segment (`/api/v1/orders/{id}` -> `api/v1/orders`), the swarm's work-claim module. */
export function routeModuleOf(pathTemplate: string): string {
  const segs = pathTemplate.split('?')[0].split('/').filter(Boolean)
  const out: string[] = []
  for (const seg of segs) {
    if (seg.startsWith('{') || seg.startsWith(':') || seg.startsWith('[') || /^\d+$/.test(seg))
      break
    out.push(seg.toLowerCase())
    if (!isPrefixSegment(seg.toLowerCase()) || out.length >= 3) break
  }
  return out.length > 0 ? out.join('/') : '/'
}

const isVersionLike = (seg: string): boolean => /^v\d+$/.test(seg)
const isPrefixSegment = (seg: string): boolean => seg === 'api' || isVersionLike(seg)

/** Bounded, string-only error excerpt for structured tool errors and telemetry. */
export function swarmErrorText(err: unknown, maxChars = 200): string {
  const text: string = err instanceof Error ? err.message : String(err)
  return text.slice(0, maxChars)
}

export const swarmClaimKey = (origin: string, module: string): string => `${origin}::${module}`
const clip = (value: string): string =>
  value.length > MAX_SUMMARY_CHARS ? `${value.slice(0, MAX_SUMMARY_CHARS)}…` : value

export interface SwarmWorkUnit {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
}

/** One unit per (origin, module), interleaved round-robin across origins (route-less origins get `/`). */
export function planSwarmWorkUnits(
  origins: readonly string[],
  routes: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>,
): SwarmWorkUnit[] {
  const perOrigin = new Map<string, string[]>(origins.map(o => [o, []]))
  for (const r of routes) {
    const mods = perOrigin.get(r.origin)
    const mod = routeModuleOf(r.pathTemplate)
    if (mods && !mods.includes(mod)) mods.push(mod)
  }
  const lists = [...perOrigin.entries()].map(
    ([o, mods]) => [o, mods.length ? mods : ['/']] as const,
  )
  const units: SwarmWorkUnit[] = []
  for (let i = 0; lists.some(([, mods]) => i < mods.length); i += 1) {
    for (const [origin, mods] of lists) {
      if (i < mods.length)
        units.push({ origin, module: mods[i], claimKey: swarmClaimKey(origin, mods[i]) })
    }
  }
  return units
}

export class SwarmBlackboard {
  private readonly limits: SwarmBlackboardLimits
  private readonly now: () => number
  private readonly tenants = new Set<string>()
  private readonly recipes = new Map<string, SwarmWireRecipe>()
  private readonly claims = new Map<string, SwarmWorkClaim>()
  private readonly findings = new Map<string, SwarmConfirmedFinding>()
  private readonly antipatterns = new Map<string, SwarmAntipattern>()
  private readonly observations: SwarmObservation[] = []
  private readonly visited = new Set<string>()
  private readonly truncated: Partial<Record<SwarmTruncationKind, number>> = {}
  private readonly listeners = new Set<(event: SwarmBlackboardEvent) => void>()
  private readonly findingListeners = new Set<(finding: SwarmConfirmedFinding) => void>()
  private listenerFailed = false

  private readonly options: SwarmBlackboardOptions

  constructor(options: SwarmBlackboardOptions = {}) {
    this.options = options
    this.limits = { ...DEFAULT_SWARM_BLACKBOARD_LIMITS, ...options.limits }
    this.now = options.now ?? Date.now
  }

  /** Subscribe to every board event; returns an unsubscribe function. */
  onEvent(cb: (event: SwarmBlackboardEvent) => void): () => void {
    this.listeners.add(cb)
    return () => this.listeners.delete(cb)
  }

  /** C17-E12: fires synchronously once per newly recorded kernel-confirmed finding. */
  onConfirmedFinding(cb: (finding: SwarmConfirmedFinding) => void): () => void {
    this.findingListeners.add(cb)
    return () => this.findingListeners.delete(cb)
  }

  attestTenant(tenantId: string): boolean {
    const id = tenantId.trim()
    if (!id || this.tenants.has(id) || !this.admit('tenants', this.tenants.size, 'maxTenants')) {
      return false
    }
    this.tenants.add(id)
    this.emit({ kind: 'tenant_attested', tenantId: id })
    return true
  }

  tenantIds(): readonly string[] {
    return [...this.tenants]
  }

  /** Record an entity-creation recipe (first writer wins per entity + operation). */
  recordRecipe(recipe: SwarmWireRecipe): boolean {
    const key = `${recipe.entity}|${recipe.origin}|${recipe.method.toUpperCase()}|${recipe.pathTemplate}`
    if (this.recipes.has(key) || !this.admit('recipes', this.recipes.size, 'maxRecipes')) {
      return false
    }
    const stored = { ...recipe, method: recipe.method.toUpperCase() }
    this.recipes.set(key, stored)
    this.emit({ kind: 'recipe_recorded', recipe: stored })
    return true
  }

  recipesFor(entity?: string): readonly SwarmWireRecipe[] {
    const all = [...this.recipes.values()]
    return entity ? all.filter(r => r.entity === entity) : all
  }

  /**
   * Atomic claim of one origin/module work unit. Returns the claim, or `null` while another worker holds
   * an unexpired lease. Re-claiming by the holder refreshes the lease. Claiming marks the origin visited.
   */
  tryClaim(input: {
    origin: string
    module: string
    workerId: string
    leaseMs?: number
  }): SwarmWorkClaim | null {
    const key = swarmClaimKey(input.origin, input.module)
    const nowMs = this.now()
    const held = this.claims.get(key)
    if (held && held.workerId !== input.workerId && nowMs - held.claimedAtMs < held.leaseMs) {
      return null
    }
    const claim: SwarmWorkClaim = {
      key,
      origin: input.origin,
      module: input.module,
      workerId: input.workerId,
      claimedAtMs: nowMs,
      leaseMs: input.leaseMs ?? DEFAULT_SWARM_CLAIM_LEASE_MS,
    }
    this.claims.set(key, claim)
    this.visited.add(input.origin)
    this.emit({ kind: 'work_claimed', claim })
    return claim
  }

  /** Release a claim held by `workerId` (no-op for a foreign or missing claim). */
  releaseClaim(key: string, workerId: string, outcome: string): boolean {
    const held = this.claims.get(key)
    if (!held || held.workerId !== workerId) return false
    this.claims.delete(key)
    this.emit({ kind: 'work_released', claim: held, outcome: clip(outcome) })
    return true
  }

  activeClaims(): readonly SwarmWorkClaim[] {
    const nowMs = this.now()
    return [...this.claims.values()].filter(c => nowMs - c.claimedAtMs < c.leaseMs)
  }

  markOriginVisited(origin: string): void {
    this.visited.add(origin)
  }

  originsVisited(): readonly string[] {
    return [...this.visited]
  }

  /** Record a kernel-confirmed finding (dedupe by `findingId`) and fan it out to finding listeners. */
  recordConfirmedFinding(finding: SwarmConfirmedFinding): boolean {
    if (this.findings.has(finding.findingId)) return false
    if (!this.admit('findings', this.findings.size, 'maxFindings')) return false
    const stored = { ...finding, summary: clip(finding.summary) }
    this.findings.set(finding.findingId, stored)
    this.visited.add(finding.origin)
    this.emit({ kind: 'finding_confirmed', finding: stored })
    for (const cb of this.findingListeners) this.safely(() => cb(stored))
    return true
  }

  confirmedFindings(): readonly SwarmConfirmedFinding[] {
    return [...this.findings.values()]
  }

  /** Count a failed-attempt pattern so other workers skip it (summary is clipped, structured only). */
  recordAntipattern(key: string, summary: string): SwarmAntipattern | null {
    const prev = this.antipatterns.get(key)
    if (!prev && !this.admit('antipatterns', this.antipatterns.size, 'maxAntipatterns')) return null
    const next = { key, summary: clip(summary), count: (prev?.count ?? 0) + 1 }
    this.antipatterns.set(key, next)
    this.emit({ kind: 'antipattern_recorded', antipattern: next })
    return next
  }

  antipatternList(): readonly SwarmAntipattern[] {
    return [...this.antipatterns.values()].sort((a, b) => b.count - a.count)
  }

  /** Passive broker / matrix-sweep observation (bounded ring: the oldest entry is evicted). */
  ingestObservation(observation: SwarmObservation): void {
    if (this.observations.length >= this.limits.maxObservations) {
      this.observations.shift()
      this.noteTruncation('observations', this.limits.maxObservations)
    }
    const stored = observation.note ? { ...observation, note: clip(observation.note) } : observation
    this.observations.push(stored)
    this.visited.add(observation.origin)
    this.emit({ kind: 'observation_ingested', observation: stored })
  }

  observationsFor(origin?: string): readonly SwarmObservation[] {
    return origin ? this.observations.filter(o => o.origin === origin) : [...this.observations]
  }

  snapshot(): SwarmBlackboardSnapshot {
    return {
      tenantIds: this.tenantIds(),
      recipes: this.recipes.size,
      activeClaims: this.activeClaims().length,
      confirmedFindings: this.findings.size,
      antipatterns: this.antipatterns.size,
      observations: this.observations.length,
      originsVisited: this.originsVisited(),
      truncated: { ...this.truncated },
    }
  }

  /** Compact model-visible digest (bounded; structured fields only, never raw bodies). */
  renderDigest(maxChars = 2_400): string {
    const lines = [
      `tenants attested: ${this.tenants.size}; recipes: ${this.recipes.size}; ` +
        `confirmed: ${this.findings.size}; active claims: ${this.activeClaims().length}`,
    ]
    for (const f of this.findings.values()) {
      lines.push(`confirmed ${f.oracle} ${f.method} ${f.origin}${f.pathTemplate}`)
    }
    for (const r of this.recipes.values()) {
      lines.push(`recipe ${r.entity}: ${r.method} ${r.origin}${r.pathTemplate}`)
    }
    for (const c of this.activeClaims()) lines.push(`claimed ${c.key} by ${c.workerId}`)
    for (const a of this.antipatternList()) {
      lines.push(`avoid (${a.count}x) ${a.key}: ${a.summary}`)
    }
    let out = ''
    for (const line of lines) {
      if (out.length + line.length + 1 > maxChars) return `${out}…[digest truncated]`
      out += (out ? '\n' : '') + line
    }
    return out
  }

  private admit(
    kind: SwarmTruncationKind,
    size: number,
    limit: keyof SwarmBlackboardLimits,
  ): boolean {
    if (size < this.limits[limit]) return true
    this.noteTruncation(kind, this.limits[limit])
    return false
  }

  private noteTruncation(kind: SwarmTruncationKind, limit: number): void {
    const first = this.truncated[kind] === undefined
    this.truncated[kind] = (this.truncated[kind] ?? 0) + 1
    if (first) this.emit({ kind: 'truncated', collection: kind, limit })
  }

  private emit(event: SwarmBlackboardEvent): void {
    for (const cb of this.listeners) this.safely(() => cb(event))
  }

  private safely(fn: () => void): void {
    try {
      fn()
    } catch (err) {
      if (this.listenerFailed) return
      this.listenerFailed = true
      const note = swarmErrorText(err, 160)
      try {
        this.options.onListenerError?.(`swarm blackboard listener error: ${note}`)
      } catch {
        /* diagnostics must never throw into a worker loop */
      }
    }
  }
}
