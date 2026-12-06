/**
 * C24 Pass 1: Lean static-obligation sweep fallback for headless / API-only targets (`layer: engine`).
 *
 * When a target served zero HTML (`htmlResponsesObserved === 0`) or the browser harvest captured zero
 * replayable wire frames, this lean sweep seeds concrete owner exchanges from static routes, white-box
 * `DataAccessObligation`s, and `MissingRoleGuardLead`s into `CapturedWireVault` + `PersonaObjectLedger`
 * so the exact same `$0` `executeAutorizeReplay` + `confirmAutorizeAnomalies` pipeline runs seamlessly.
 */
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { NamedSecret } from '../redact.ts'
import type { AutorizeReplayTransport } from './autorize-replay.ts'
import { resolveMatrixSweepActors } from './matrix-sweep-confirm.ts'
import { materializeMultiParamPath } from './matrix-sweep-protocol-slots.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export interface StaticObligationSweepDeps {
  readonly vault: CapturedWireVaultPort
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly transport: AutorizeReplayTransport
  readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly secrets?: readonly NamedSecret[]
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly now?: () => number
}

export interface StaticObligationSweepResult {
  readonly activated: boolean
  readonly requestsSent: number
  readonly framesCaptured: number
  readonly elapsedMs: number
}

const PARAM_SEG_RE =
  /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const STATIC_ASSET_EXTS = new Set([
  'js',
  'mjs',
  'cjs',
  'css',
  'map',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'webp',
  'ico',
  'woff',
  'woff2',
  'ttf',
  'eot',
  'pdf',
])

function isStaticAssetPath(pathname: string): boolean {
  const clean = pathname.split('?')[0] ?? pathname
  const dot = clean.lastIndexOf('.')
  if (dot < 0 || dot < clean.lastIndexOf('/')) return false
  return STATIC_ASSET_EXTS.has(clean.slice(dot + 1).toLowerCase())
}
const MAX_FALLBACK_REQUESTS = 48 // kovo-cap: physical:HEADLESS_FALLBACK_REQUEST_CEILING

const is2xx = (status: number): boolean => status >= 200 && status < 300
const normOrigin = (v: string): string => v.trim().toLowerCase()
const normTenant = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')

interface SeedTarget {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly prio: number
}

function collectHeadlessSeedTargets(
  routes: readonly GridRoute[],
  policyLeads: readonly MissingRoleGuardLead[],
  allowed: ReadonlySet<string>,
  defaultOrigin: string,
): SeedTarget[] {
  const out: SeedTarget[] = []
  const seen = new Set<string>()
  const add = (origin: string, method: string, path: string, prio: number): void => {
    const o = normOrigin(origin)
    const m = method.toUpperCase()
    const p = (path.split('#')[0] ?? '').trim()
    if (!allowed.has(o) || m !== 'GET' || !p.startsWith('/') || p === '/' || isStaticAssetPath(p))
      return
    const key = `${o}|${m}|${p}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ origin: o, method: m, path: p, prio })
  }

  for (const lead of policyLeads) {
    const raw = lead.routeHint?.trim() ?? ''
    const m = /^GET\s+(\/\S+)/i.exec(raw)
    if (m && !PARAM_SEG_RE.test(m[1]!)) add(defaultOrigin, 'GET', m[1]!, 0)
  }

  for (const r of routes) {
    if (r.isAuthInfra || r.isMutation || r.method.toUpperCase() !== 'GET') continue
    const clean = (r.pathTemplate.split('?')[0] ?? '').trim()
    if (!PARAM_SEG_RE.test(clean)) {
      add(r.origin, 'GET', clean, clean.startsWith('/api/') ? 1 : 2)
    }
  }

  return out.sort(
    (a, b) => a.prio - b.prio || a.path.localeCompare(b.path) || a.origin.localeCompare(b.origin),
  )
}

/**
 * Headless API-only fallback: when `vault.listReplayable().length === 0`, performs bounded owner-persona GET
 * discovery on static collection routes + materialized detail routes and records every 2xx response into
 * `CapturedWireVault` + `PersonaObjectLedger`. No-op whenever the vault already holds replayable frames.
 */
export async function runStaticObligationSweep(
  deps: StaticObligationSweepDeps,
): Promise<StaticObligationSweepResult> {
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  if (deps.vault.listReplayable().length > 0) {
    return { activated: false, requestsSent: 0, framesCaptured: 0, elapsedMs: 0 }
  }
  const actors = resolveMatrixSweepActors(deps.principals)
  const victimOwner = actors.victimOwner
  const allowed = new Set(deps.allowedOrigins.map(normOrigin).filter(Boolean))
  const defaultOrigin = [...allowed][0] ?? ''
  if (!victimOwner || !defaultOrigin) {
    return { activated: true, requestsSent: 0, framesCaptured: 0, elapsedMs: 0 }
  }
  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)
  const headers: Readonly<Record<string, string>> = { accept: 'application/json' }
  let requestsSent = 0
  let framesCaptured = 0

  const probeOwner = async (origin: string, method: string, path: string): Promise<void> => {
    if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) return
    requestsSent += 1
    const res = await deps.transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      persona: victimOwner.id,
    })
    if (!res || !is2xx(res.status)) return
    const frame = deps.vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: victimOwner.id,
      hostExchangeId: res.hostExchangeId,
      ...(deps.secrets ? { secrets: deps.secrets } : {}),
    })
    if (frame) {
      framesCaptured += 1
      deps.personaLedger?.ingestCapturedFrame(frame, deps.secrets)
    }
  }

  // Pass 1: static collection GETs to capture list anchors + harvest entity IDs.
  const collections = collectHeadlessSeedTargets(
    deps.routes,
    deps.policyLeads ?? [],
    allowed,
    defaultOrigin,
  )
  for (const target of collections) {
    if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) break
    await probeOwner(target.origin, target.method, target.path)
  }

  // Pass 2: materialize parameterized GET detail routes using harvested victim entity IDs.
  const victimEntries = (deps.personaLedger?.list() ?? []).filter(
    e => normTenant(e.tenant) === normTenant(victimOwner.tenant),
  )
  if (victimEntries.length > 0 && !stopped()) {
    const detailSeen = new Set<string>()
    for (const r of deps.routes) {
      if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) break
      if (r.isAuthInfra || r.isMutation || r.method.toUpperCase() !== 'GET') continue
      const o = normOrigin(r.origin)
      if (!allowed.has(o) || !PARAM_SEG_RE.test(r.pathTemplate)) continue
      const segs = (r.pathTemplate.split('?')[0] ?? '').split('/').filter(Boolean)
      const noun = (
        segs
          .slice(0, -1)
          .reverse()
          .find(s => !PARAM_SEG_RE.test(s) && s !== 'api' && !/^v\d+$/i.test(s)) ?? ''
      )
        .toLowerCase()
        .replace(/s$/, '')
      const matched =
        victimEntries.find(e => e.entityKind.toLowerCase().replace(/s$/, '') === noun) ??
        victimEntries[0]
      const concrete = materializeMultiParamPath(
        r.pathTemplate,
        matched?.resourceId ?? null,
        victimEntries,
      )
      if (!concrete) continue
      const key = `${o}|GET|${concrete}`
      if (detailSeen.has(key)) continue
      detailSeen.add(key)
      await probeOwner(o, 'GET', concrete)
    }
  }

  return {
    activated: true,
    requestsSent,
    framesCaptured,
    elapsedMs: Math.max(0, now() - startedAt),
  }
}
