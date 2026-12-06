/**
 * C24 W0-B: stratified multi-persona browser harvest (Autorize-style pairing input).
 *
 * Drives a {@link ScopedBrowser}-shaped `visitPages` port through one {@link SpaStateExplorer}:
 *   1. `primary` personas (owner / admin): full novelty-driven crawl seeded with static router paths, in
 *      `safe_interactive` harvest mode at Tier >= 2 (navigation, tabs, modals, bounded benign form submits;
 *      DELETE and session-destructive operations are hard-aborted by the WireTap);
 *   2. every other persona (`peer_tenant`, `low_priv`, `anonymous`): read-only context bootstrap over the seed
 *      paths plus the states the primary pass reached, so the shared {@link PairedAccessLedger} can pair the
 *      same routes across identities. Bootstrap passes never expand links and never submit forms.
 *
 * The optional harvest wall clock is split into per-pass slices proportional to each pass's page budget (unused time
 * rolls forward), so a slow primary crawl ends its own pass with `budget` and never starves the paired bootstrap
 * passes; only the run signal aborts the whole harvest.
 *
 * Captured wire frames and JS chunks are forwarded through structural callback ports; this module never imports
 * the engine layer. Counters are emitted as `autorize.harvest.*` names through `onCounter`.
 */
import { BrowserLaunchUnavailableError } from '../../boundary/browser/scoped-browser-launch-guards.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type {
  BrowserCapturedFrame,
  BrowserHarvestMode,
  BrowserJsChunk,
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../../boundary/browser/scoped-browser-types.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import type { OperationLedgerRow } from '../../core/discovery/operation-ledger-types.ts'
import { AUTORIZE_HARVEST_NAV_BUDGET } from '../../run-safety-budgets.ts'
import { SpaStateExplorer } from './spa-state-explorer.ts'
import type { ExplorerItem } from './spa-state-explorer.ts'

export const AUTORIZE_HARVEST_COUNTERS = {
  personasCrawled: 'autorize.harvest.personas_crawled',
  ownerStatesVisited: 'autorize.harvest.owner_states_visited',
  bootstrapStatesVisited: 'autorize.harvest.bootstrap_states_visited',
  wireFramesCaptured: 'autorize.harvest.wire_frames_captured',
  jsChunksCaptured: 'autorize.harvest.js_chunks_captured',
  formsSubmitted: 'autorize.harvest.forms_submitted',
  visitFailures: 'autorize.harvest.visit_failures',
  /** Document 3xx handed to Chromium and followed natively to an in-origin landing page (redirect truth). */
  documentRedirectPassthrough: 'autorize.harvest.document_redirect_passthrough',
} as const

export type AutorizeHarvestCounter =
  (typeof AUTORIZE_HARVEST_COUNTERS)[keyof typeof AUTORIZE_HARVEST_COUNTERS]

export type AutorizePersonaStratum = 'primary' | 'peer_tenant' | 'low_priv' | 'anonymous'

export interface AutorizeHarvestPersona {
  /** Persona handle; `undefined` only for the `anonymous` stratum. */
  readonly persona: string | undefined
  readonly stratum: AutorizePersonaStratum
}

export interface AutorizeHarvestContext {
  readonly persona: string | undefined
  readonly stratum: AutorizePersonaStratum
}

/** Structural ports (no engine imports): the browser, the run ledger, and the capture / telemetry sinks. */
export interface AutorizeHarvestPorts {
  visitPages(
    requests: readonly BrowserVisitRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]>
  /** Run OperationLedger rows (novelty signal for the explorer). */
  readonly ledgerRows?: () => readonly OperationLedgerRow[]
  readonly onCounter?: (name: AutorizeHarvestCounter, delta: number) => void
  readonly onCapturedFrame?: (frame: BrowserCapturedFrame, ctx: AutorizeHarvestContext) => void
  readonly onJsChunk?: (chunk: BrowserJsChunk, ctx: AutorizeHarvestContext) => void
}

export interface AutorizeHarvestOptions {
  readonly origin: string
  readonly runId: string
  readonly assignmentId?: string
  readonly grant: Grant
  readonly personas: readonly AutorizeHarvestPersona[]
  /** Static unparameterized routes: a fallback queued only after `/` and its depth-1 links (never ahead of them). */
  readonly seedPaths?: readonly string[]
  readonly maxDepth?: number
  /** Navigation budgets (physical request guards) per primary persona / per bootstrap persona. */
  readonly pageBudget?: { readonly primary?: number; readonly bootstrap?: number }
  readonly maxClicks?: number
  readonly maxFormSubmits?: number
  readonly assetOrigins?: readonly string[]
  /** Same-origin path sanitizer (defaults to a strict same-origin, non-static-asset filter). */
  readonly clean?: (raw: string) => string | null
  /** Run signal: aborting it halts every pass. */
  readonly signal: AbortSignal
  /** Harvest wall clock (ms) split into per-pass slices; expiry ends a pass with `budget`, never the harvest. */
  readonly wallClockMs?: number
}

export interface AutorizePersonaSummary {
  readonly persona: string | undefined
  readonly stratum: AutorizePersonaStratum
  readonly harvestMode: BrowserHarvestMode
  readonly statesVisited: number
  readonly visitedPaths: readonly string[]
  readonly framesCaptured: number
  readonly formsSubmitted: number
  readonly stoppedReason: AutorizeStopReason
  /** The pass's wall-clock slice expired (`stoppedReason: 'budget'`). */
  readonly wallClockExpired?: true
}

export type AutorizeStopReason =
  | 'exhausted'
  | 'budget'
  | 'aborted'
  | 'denied'
  | 'circuit_open'
  | 'scope_revoked'
  | 'browser_unavailable'

export interface AutorizeHarvestResult {
  readonly personas: readonly AutorizePersonaSummary[]
  readonly counters: Readonly<Record<AutorizeHarvestCounter, number>>
  readonly statesExplored: number
  readonly starvedPersonas: number
  /** Paired-proof `role_restricted` access keys on the harvested origin. */
  readonly roleRestrictedKeys: readonly string[]
  readonly stoppedReason: AutorizeStopReason
  /** Sanitized (secret-free, <=200 chars) message of the most recent page-visit failure, when any. */
  readonly lastFailureReason?: string
}

const FAILURE_REASON_MAX_CHARS = 200

/** True when a visit error means the browser itself cannot start, so every further page would fail identically. */
function isFatalBrowserLaunchError(err: unknown): boolean {
  return (
    err instanceof BrowserLaunchUnavailableError ||
    (err as NodeJS.ErrnoException | null)?.code === 'ENOENT'
  )
}

/** First line of an error message with credential-shaped values redacted, capped at 200 chars. */
function sanitizeHarvestFailureReason(err: unknown): string {
  const raw = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
  const firstLine = raw.split(/\r?\n/).find(line => line.trim().length > 0) ?? raw
  const redacted = firstLine
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [redacted]')
    .replace(/=[^\s,;&"']+/g, '=[redacted]')
    .replace(/[A-Za-z0-9_\-]{32,}/g, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim()
  return redacted.length > FAILURE_REASON_MAX_CHARS
    ? `${redacted.slice(0, FAILURE_REASON_MAX_CHARS - 1)}…`
    : redacted
}

/** Navigation-only extras on top of the shared static-asset extensions (downloads, never crawlable pages). */
const nonNavigableExtensions = new Set(['pdf', 'zip'])

/**
 * Depth at which static unparameterized seed paths join the frontier: behind `/` (depth 0) and the links it
 * yields after redirect (depth 1), while still leaving one expansion level under the default max depth.
 */
const FALLBACK_SEED_DEPTH = 2

/** Strict same-origin path sanitizer: http(s) only, no static assets; returns `path?query#hash`. */
export function sameOriginHarvestPath(raw: string, origin: string): string | null {
  let url: URL
  try {
    url = new URL(raw, origin)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (url.origin !== new URL(origin).origin) return null
  const lastSegment = url.pathname.split('/').pop() ?? ''
  const dot = lastSegment.lastIndexOf('.')
  if (hasStaticAssetExtension(url.pathname)) return null
  if (dot > 0 && nonNavigableExtensions.has(lastSegment.substring(dot + 1).toLowerCase()))
    return null
  if (/[\r\n\0]/.test(url.pathname) || url.pathname.startsWith('//')) return null
  return `${url.pathname}${url.search}${url.hash}`
}

type PassOutcome = { summary: AutorizePersonaSummary; haltAll: boolean }

class HarvestRun {
  readonly counters = Object.fromEntries(
    Object.values(AUTORIZE_HARVEST_COUNTERS).map(name => [name, 0]),
  ) as Record<AutorizeHarvestCounter, number>
  readonly explorer: SpaStateExplorer
  readonly origin: string
  lastFailureReason: string | undefined
  readonly opts: AutorizeHarvestOptions
  readonly ports: AutorizeHarvestPorts
  private readonly clean: (raw: string) => string | null

  constructor(opts: AutorizeHarvestOptions, ports: AutorizeHarvestPorts) {
    this.opts = opts
    this.ports = ports
    this.origin = new URL(opts.origin).origin
    const clean = opts.clean ?? ((raw: string) => sameOriginHarvestPath(raw, this.origin))
    this.clean = clean
    this.explorer = new SpaStateExplorer({
      origin: this.origin,
      maxDepth: opts.maxDepth ?? AUTORIZE_HARVEST_NAV_BUDGET.maxDepth,
      clean,
      ...(ports.ledgerRows ? { ledgerRows: ports.ledgerRows } : {}),
    })
  }

  bump(name: AutorizeHarvestCounter, delta = 1): void {
    if (delta <= 0) return
    this.counters[name] += delta
    try {
      this.ports.onCounter?.(name, delta)
    } catch {
      /* telemetry sinks never break the harvest */
    }
  }

  private visitRequest(
    item: ExplorerItem,
    who: AutorizeHarvestPersona,
    harvestMode: BrowserHarvestMode,
    tally: { frames: number },
  ): BrowserVisitRequest {
    const ctx: AutorizeHarvestContext = { persona: who.persona, stratum: who.stratum }
    const { ports, opts } = this
    const interactive = harvestMode === 'safe_interactive'
    return {
      origin: this.origin,
      pathAndQuery: item.pathAndQuery,
      ...(who.persona ? { persona: who.persona } : {}),
      runId: opts.runId,
      ...(opts.assignmentId ? { assignmentId: opts.assignmentId } : {}),
      harvestMode,
      readOnlyMode: !interactive,
      interactiveTraversal: interactive
        ? {
            ...(opts.maxClicks !== undefined ? { maxClicks: opts.maxClicks } : {}),
            ...(opts.maxFormSubmits !== undefined ? { maxFormSubmits: opts.maxFormSubmits } : {}),
          }
        : false,
      ...(opts.assetOrigins ? { assetOrigins: opts.assetOrigins } : {}),
      onCapturedFrame: frame => {
        tally.frames += 1
        this.bump(AUTORIZE_HARVEST_COUNTERS.wireFramesCaptured)
        try {
          ports.onCapturedFrame?.(frame, ctx)
        } catch {
          /* capture sinks never break the harvest */
        }
      },
      onJsChunk: chunk => {
        this.bump(AUTORIZE_HARVEST_COUNTERS.jsChunksCaptured)
        try {
          ports.onJsChunk?.(chunk, ctx)
        } catch {
          /* capture sinks never break the harvest */
        }
      },
    }
  }

  /**
   * Expand a novel primary state: links, GET form actions, and traversal URLs (the explorer adds the latter).
   * Relative links resolve against the post-redirect page (`visit.finalUrl`), so `/` redirecting into the
   * authenticated app expands the app's own links.
   */
  private expand(item: ExplorerItem, visit: BrowserVisitResult): void {
    if (item.depth >= this.maxDepth()) return
    const base = this.pageBase(item, visit)
    const targets = [
      ...visit.links,
      ...visit.forms.filter(f => f.method.toUpperCase() === 'GET' && f.action).map(f => f.action),
    ]
    for (const raw of targets) this.explorer.enqueue(this.resolveAgainst(raw, base), item.depth + 1)
  }

  private maxDepth(): number {
    return this.opts.maxDepth ?? AUTORIZE_HARVEST_NAV_BUDGET.maxDepth
  }

  /** Navigation budget (pages) of one primary / bootstrap pass. */
  pageBudget(primary: boolean): number {
    const { pageBudget } = this.opts
    return Math.max(
      0,
      primary
        ? (pageBudget?.primary ?? AUTORIZE_HARVEST_NAV_BUDGET.primaryPages)
        : (pageBudget?.bootstrap ?? AUTORIZE_HARVEST_NAV_BUDGET.bootstrapPages),
    )
  }

  /** Broker redirect truth: the navigation answered 3xx and Chromium landed on a different in-origin page. */
  private noteRedirectPassthrough(item: ExplorerItem, visit: BrowserVisitResult): void {
    const nav = visit.exchanges.find(
      ex =>
        ex.origin === this.origin &&
        ex.method.toUpperCase() === 'GET' &&
        ex.pathAndQuery === item.pathAndQuery,
    )
    if (!nav || nav.status < 300 || nav.status >= 400) return
    if (this.pageBase(item, visit) !== `${this.origin}${item.pathAndQuery}`)
      this.bump(AUTORIZE_HARVEST_COUNTERS.documentRedirectPassthrough)
  }

  /** Same-origin URL of the page whose links were collected (the final post-redirect URL when available). */
  private pageBase(item: ExplorerItem, visit: BrowserVisitResult): string {
    const requested = `${this.origin}${item.pathAndQuery}`
    if (!visit.finalUrl) return requested
    try {
      const final = new URL(visit.finalUrl, requested)
      return final.origin === this.origin ? final.href : requested
    } catch {
      return requested
    }
  }

  private resolveAgainst(raw: string, base: string): string {
    try {
      return new URL(raw, base).href
    } catch {
      return raw
    }
  }

  /**
   * One persona pass. Structural frontier order (no path wordlists): `/` first, then `leads` (states another
   * persona already reached), then — only once `/` has been visited and its post-redirect links queued at depth 1 —
   * the `fallback` seeds (static unparameterized routes) at depth {@link FALLBACK_SEED_DEPTH}. The FIFO frontier
   * therefore drains every link discovered from `/` before any fallback seed, so public pages can never starve an
   * authenticated persona that `/` redirects into its dashboard.
   */
  async pass(
    who: AutorizeHarvestPersona,
    frontier: { readonly leads: readonly string[]; readonly fallback: readonly string[] },
    primary: boolean,
    sliceMs?: number,
  ): Promise<PassOutcome> {
    const { opts } = this
    const harvestMode: BrowserHarvestMode =
      primary && (opts.grant.tier ?? 1) >= 2 ? 'safe_interactive' : 'read_only'
    const budget = this.pageBudget(primary)
    const deadline = sliceMs !== undefined ? AbortSignal.timeout(Math.max(1, sliceMs)) : null
    const visitSignal = deadline ? AbortSignal.any([opts.signal, deadline]) : opts.signal
    const sliceExpired = (): boolean => Boolean(deadline?.aborted) && !opts.signal.aborted
    let wallClockExpired = false
    this.explorer.beginPersona(who.persona, frontier.leads)
    let fallback: readonly string[] | null = frontier.fallback.length > 0 ? frontier.fallback : null
    let rootConsumed = false
    const flushFallback = (): boolean => {
      if (!fallback) return false
      const depth = Math.min(FALLBACK_SEED_DEPTH, this.maxDepth())
      for (const seed of fallback) this.explorer.enqueue(seed, depth)
      fallback = null
      return true
    }
    const visitedPaths: string[] = []
    const tally = { frames: 0 }
    let formsSubmitted = 0
    let stoppedReason: AutorizeStopReason = 'exhausted'
    let haltAll = false
    while (true) {
      if (opts.signal.aborted) {
        stoppedReason = 'aborted'
        haltAll = true
        break
      }
      if (!opts.grant.canRead(this.origin)) {
        stoppedReason = 'scope_revoked'
        haltAll = true
        break
      }
      if (visitedPaths.length >= budget || sliceExpired()) {
        stoppedReason = 'budget'
        wallClockExpired = sliceExpired()
        break
      }
      // The root item has been fully processed (visited + expanded, or failed): release the fallback seeds.
      if (rootConsumed) flushFallback()
      const item = this.explorer.next()
      if (!item) {
        if (flushFallback()) continue
        break
      }
      rootConsumed = true
      let visit: BrowserVisitResult | undefined
      try {
        const visits = await this.ports.visitPages(
          [this.visitRequest(item, who, harvestMode, tally)],
          opts.grant,
          visitSignal,
        )
        visit = visits[0]
      } catch (err) {
        // The pass's own wall-clock slice ended the in-flight visit: a budget stop, not a page failure.
        if (sliceExpired()) {
          stoppedReason = 'budget'
          wallClockExpired = true
          break
        }
        this.bump(AUTORIZE_HARVEST_COUNTERS.visitFailures)
        this.lastFailureReason = sanitizeHarvestFailureReason(err)
        if (isFatalBrowserLaunchError(err)) {
          stoppedReason = 'browser_unavailable'
          haltAll = true
          break
        }
        if (err instanceof BrokerCircuitOpen && err.scope !== 'route') {
          stoppedReason = 'circuit_open'
          haltAll = true
          break
        }
        if (err instanceof BrokerDenied) {
          stoppedReason = 'denied'
          break
        }
        continue
      }
      if (!visit) {
        stoppedReason = 'browser_unavailable'
        haltAll = true
        break
      }
      visitedPaths.push(item.pathAndQuery)
      this.noteRedirectPassthrough(item, visit)
      this.bump(
        primary
          ? AUTORIZE_HARVEST_COUNTERS.ownerStatesVisited
          : AUTORIZE_HARVEST_COUNTERS.bootstrapStatesVisited,
      )
      const submitted = visit.interactiveTraversal?.formsSubmitted ?? 0
      formsSubmitted += submitted
      this.bump(AUTORIZE_HARVEST_COUNTERS.formsSubmitted, submitted)
      const expand = this.explorer.observe(item, visit)
      if (primary && expand) this.expand(item, visit)
    }
    if (visitedPaths.length > 0) this.bump(AUTORIZE_HARVEST_COUNTERS.personasCrawled)
    return {
      summary: {
        persona: who.persona,
        stratum: who.stratum,
        harvestMode,
        statesVisited: visitedPaths.length,
        visitedPaths,
        framesCaptured: tally.frames,
        formsSubmitted,
        stoppedReason,
        ...(wallClockExpired ? { wallClockExpired: true as const } : {}),
      },
      haltAll,
    }
  }

  cleanSeeds(raw: readonly string[]): string[] {
    const out: string[] = []
    const seen = new Set<string>()
    for (const candidate of raw) {
      const clean = this.clean(candidate)
      if (!clean || seen.has(clean)) continue
      seen.add(clean)
      out.push(clean)
    }
    return out
  }
}

/**
 * Per-pass wall-clock slices in pass order: each pass gets the remaining time weighted by its page budget over the
 * remaining passes' pages (the last pass takes everything left), so time a fast pass leaves unused rolls forward.
 */
function wallClockSlicer(
  wallClockMs: number | undefined,
  passPages: readonly number[],
): () => number | undefined {
  if (wallClockMs === undefined) return () => undefined
  const deadlineAt = Date.now() + Math.max(1, wallClockMs)
  let next = 0
  return () => {
    const pages = passPages[next] ?? 0
    const remainingPages = passPages.slice(next).reduce((sum, n) => sum + n, 0)
    next += 1
    const share = remainingPages > 0 ? pages / remainingPages : 1
    return Math.max(1, Math.floor((deadlineAt - Date.now()) * share))
  }
}

/**
 * Run the stratified harvest: every `primary` persona first (full interactive harvest), then every other persona
 * as a read-only bootstrap over the primary-reached states, then the fallback seed paths.
 */
export async function runAutorizeHarvest(
  opts: AutorizeHarvestOptions,
  ports: AutorizeHarvestPorts,
): Promise<AutorizeHarvestResult> {
  const run = new HarvestRun(opts, ports)
  const fallback = run.cleanSeeds(opts.seedPaths ?? [])
  const primaries = opts.personas.filter(p => p.stratum === 'primary' && p.persona)
  const bootstraps = opts.personas.filter(p => p.stratum !== 'primary')
  const summaries: AutorizePersonaSummary[] = []
  const reached: string[] = []
  let stoppedReason: AutorizeStopReason = 'exhausted'
  let halted = false
  const slice = wallClockSlicer(opts.wallClockMs, [
    ...primaries.map(() => run.pageBudget(true)),
    ...bootstraps.map(() => run.pageBudget(false)),
  ])

  for (const who of primaries) {
    const outcome = await run.pass(who, { leads: [], fallback }, true, slice())
    summaries.push(outcome.summary)
    reached.push(...outcome.summary.visitedPaths)
    if (outcome.haltAll) {
      stoppedReason = outcome.summary.stoppedReason
      halted = true
      break
    }
  }
  if (!halted) {
    // Primary-reached states (authenticated dashboards) lead; static seeds stay a fallback behind them.
    const leads = run.cleanSeeds(reached)
    const seen = new Set(leads)
    const bootstrapFallback = fallback.filter(seed => !seen.has(seed))
    for (const who of bootstraps) {
      const outcome = await run.pass(who, { leads, fallback: bootstrapFallback }, false, slice())
      summaries.push(outcome.summary)
      if (outcome.haltAll) {
        stoppedReason = outcome.summary.stoppedReason
        break
      }
    }
  }

  if (!halted && summaries.some(s => s.wallClockExpired)) stoppedReason = 'budget'
  const explorerSummary = run.explorer.summary()
  return {
    personas: summaries,
    counters: { ...run.counters },
    statesExplored: explorerSummary.statesExplored,
    starvedPersonas: explorerSummary.starvedPersonas,
    roleRestrictedKeys: [...run.explorer.roleRestrictedKeys(run.origin)],
    stoppedReason,
    ...(run.lastFailureReason ? { lastFailureReason: run.lastFailureReason } : {}),
  }
}
