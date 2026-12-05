/**
 * V10 General Header-Carried Tenant Context Swapping (`x-team-id`, `x-org-id`, `x-organization-id`,
 * `x-workspace-id`, `x-tenant-id`, `x-environment-id`, `x-project-id`, `x-account-id`).
 *
 * Host capability for any header-scoped multi-tenant app:
 *   1. `extractStaticTenantHeaders(repoDir)` performs a bounded scan of source directories for
 *      explicit tenant-context header reads (TS/JS/RB/PY) and adjacent route hints.
 *   2. `planTenantHeaderSwapSlots(input)` pairs distinct victim vs. attacker tenant header values
 *      (observed on wire or derived from matching ledger entities) with candidate read/tRPC/REST
 *      routes to produce bounded `MatrixSweepSlot`s (`<= 12`, capped by remaining `maxSlots`)
 *      adjudicated by the untouched `tenancy_canary` confirmation oracle.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { extname, join, relative, sep } from 'node:path'
import { isPathInRelRoots } from '../discovery/route-ir/walker.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import type { MatrixSweepPersona, MatrixSweepSlot } from './matrix-sweep.ts'
import { isTrpcPath, materializeMultiParamPath } from './matrix-sweep-protocol-slots.ts'
import {
  TENANT_CONTEXT_HEADER_RE, TENANT_HEADER_TO_ENTITY_KINDS,
  type ObservedTenantHeader, type PersonaObjectEntry, type PersonaObjectLedger,
} from './persona-object-ledger.ts'
import type { GridRoute } from './proxy-grid.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

export interface StaticTenantHeaderHint { readonly headerName: string; readonly files: readonly string[]; readonly routeHints: readonly string[] }
export interface StaticTenantHeaderScanResult { readonly headers: readonly string[]; readonly hints: readonly StaticTenantHeaderHint[]; readonly filesScanned: number }
export interface TenantHeaderSwapMeta { readonly headerName: string; readonly victimValue: string; readonly attackerValue: string }
export interface PlanTenantHeaderSwapInput {
  readonly ledger?: PersonaObjectLedger | null; readonly exemplars?: readonly WireExemplar[]; readonly routes?: readonly GridRoute[]
  readonly victimOwner: MatrixSweepPersona | undefined; readonly attackerOwner: MatrixSweepPersona | undefined
  readonly repoDir?: string | null; readonly staticHeaders?: readonly string[]; readonly staticHints?: readonly StaticTenantHeaderHint[]
  readonly victimEntries?: readonly PersonaObjectEntry[]; readonly maxSlots?: number
  /** Deployed workspace scope (repo-relative roots, `resolveDeployedWorkspaceScope`); `null` / absent scans every unit. */
  readonly allowedRelRoots?: readonly string[] | null
}

export const MAX_TENANT_HEADER_SLOTS = 12

const SCAN_ROOTS: readonly string[] = ['src', 'packages', 'apps']
const SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt', 'coverage', 'vendor',
  'tmp', '__pycache__', '.venv', 'test', 'tests', '__tests__', 'spec', 'fixtures',
])
const SCAN_EXTS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.rb', '.py'])
// kovo-cap: physical:TENANT_HEADER_SCAN_OOM_GUARD
const MAX_SCAN_FILES = 10_000
const MAX_SCAN_DEPTH = 8
const MAX_FILE_BYTES = 64 * 1024

const QUICK_TENANT_HDR_RE = /(?:x-(?:team|org|organization|organisation|workspace|tenant|environment|project|account)-id|HTTP_X_(?:TEAM|ORG|ORGANIZATION|ORGANISATION|WORKSPACE|TENANT|ENVIRONMENT|PROJECT|ACCOUNT)_ID)/i
const QUOTED_TENANT_HDR_RE = /['"`](x-(?:team|org|organization|organisation|workspace|tenant|environment|project|account)-id)['"`]/gi
const CGI_TENANT_HDR_RE = /\bHTTP_(X_(?:TEAM|ORG|ORGANIZATION|ORGANISATION|WORKSPACE|TENANT|ENVIRONMENT|PROJECT|ACCOUNT)_ID)\b/g
const ADJACENT_ROUTE_RE = /['"`](\/(?:api\/)?(?:trpc\/[A-Za-z0-9_.-]+|[A-Za-z0-9_/:.-]{2,96}))['"`]/g
const TEMPLATE_PARAM_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const AUTH_OR_INFRA_PATH_RE = /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|oauth|register|health|healthz|ready|readyz|metrics|favicon|static|_next|assets)(?:\/|$)/i
const STATIC_ASSET_EXT_RE = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf)(?:\?|$)/i
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

const normTenant = (raw: string): string => raw.trim().toLowerCase().replace(/_/g, '-')

function collectScanFiles(repoDir: string, allowedRelRoots?: readonly string[] | null): string[] {
  const existingRoots = SCAN_ROOTS.map(d => join(repoDir, d)).filter(p => {
    try { return existsSync(p) && statSync(p).isDirectory() } catch { return false }
  })
  const roots = existingRoots.length > 0 ? existingRoots : [repoDir]
  const out: string[] = []
  const walk = (dir: string, depth: number): void => {
    if (depth > MAX_SCAN_DEPTH || out.length >= MAX_SCAN_FILES) return
    let names: string[]
    try { names = readdirSync(dir).sort() } catch { return }
    for (const name of names) {
      if (out.length >= MAX_SCAN_FILES) break
      if (SKIP_DIRS.has(name) || name.startsWith('.')) continue
      const full = join(dir, name)
      let st
      try { st = statSync(full) } catch { continue }
      if (allowedRelRoots && !isPathInRelRoots(relative(repoDir, full).split(sep).join('/'), allowedRelRoots, st.isDirectory())) continue
      if (st.isDirectory()) walk(full, depth + 1)
      else if (st.isFile() && SCAN_EXTS.has(extname(name).toLowerCase())) out.push(full)
    }
  }
  for (const root of roots) walk(root, 0)
  return out
}

function extractAdjacentRoutes(text: string): string[] {
  const routes = new Set<string>()
  ADJACENT_ROUTE_RE.lastIndex = 0
  for (let m = ADJACENT_ROUTE_RE.exec(text); m && routes.size < 6; m = ADJACENT_ROUTE_RE.exec(text)) {
    const p = m[1]!
    if (p.length >= 3 && !AUTH_OR_INFRA_PATH_RE.test(p) && !STATIC_ASSET_EXT_RE.test(p)) routes.add(p)
  }
  return [...routes].sort()
}

/**
 * Lightweight, bounded static scan of `src/` / `packages/` / `apps/` TS/JS/RB/PY files for explicit
 * tenant-context header reads (`x-team-id`, `x-org-id`, `x-workspace-id`, `x-tenant-id`, etc.).
 */
export function extractStaticTenantHeaders(
  repoDir: string | null | undefined,
  allowedRelRoots?: readonly string[] | null,
): StaticTenantHeaderScanResult {
  if (!repoDir || !repoDir.trim() || !existsSync(repoDir)) return { headers: [], hints: [], filesScanned: 0 }
  const files = collectScanFiles(repoDir, allowedRelRoots)
  const byHeader = new Map<string, { files: Set<string>; routes: Set<string> }>()
  for (const absPath of files) {
    let text: string
    try { text = readFileSync(absPath, 'utf8').slice(0, MAX_FILE_BYTES) } catch { continue }
    if (!QUICK_TENANT_HDR_RE.test(text)) continue
    const foundInFile = new Set<string>()
    QUOTED_TENANT_HDR_RE.lastIndex = 0
    for (let m = QUOTED_TENANT_HDR_RE.exec(text); m; m = QUOTED_TENANT_HDR_RE.exec(text)) {
      const h = m[1]!.toLowerCase()
      if (TENANT_CONTEXT_HEADER_RE.test(h)) foundInFile.add(h)
    }
    CGI_TENANT_HDR_RE.lastIndex = 0
    for (let m = CGI_TENANT_HDR_RE.exec(text); m; m = CGI_TENANT_HDR_RE.exec(text)) {
      const h = m[1]!.toLowerCase().replace(/_/g, '-')
      if (TENANT_CONTEXT_HEADER_RE.test(h)) foundInFile.add(h)
    }
    if (foundInFile.size === 0) continue
    const rel = relative(repoDir, absPath).replace(/\\/g, '/')
    const adjacentRoutes = extractAdjacentRoutes(text)
    for (const h of foundInFile) {
      let entry = byHeader.get(h)
      if (!entry) { entry = { files: new Set(), routes: new Set() }; byHeader.set(h, entry) }
      if (entry.files.size < 16) entry.files.add(rel)
      for (const r of adjacentRoutes) if (entry.routes.size < 12) entry.routes.add(r)
    }
  }
  const headers = [...byHeader.keys()].sort()
  const hints: StaticTenantHeaderHint[] = headers.map(headerName => {
    const entry = byHeader.get(headerName)!
    return { headerName, files: [...entry.files].sort(), routeHints: [...entry.routes].sort() }
  })
  return { headers, hints, filesScanned: files.length }
}

export type StaticTenantHeaderSources = Pick<PlanTenantHeaderSwapInput, 'repoDir' | 'staticHeaders' | 'staticHints' | 'allowedRelRoots'>

/**
 * ONE static tenant-header resolver for every mode: the `--no-llm` slot planner and the agentic Turn-1 briefing both read
 * header names + route/file hints here (explicit static inputs merged with the bounded repo scan), so neither mode can
 * silently see a header slot the other misses. Names are normalized + allowlisted; output order is stable.
 */
export function resolveStaticTenantHeaderSurface(input: StaticTenantHeaderSources): StaticTenantHeaderScanResult {
  const scanned = input.repoDir ? extractStaticTenantHeaders(input.repoDir, input.allowedRelRoots) : null
  const byHeader = new Map<string, { files: Set<string>; routes: Set<string> }>()
  const entry = (raw: string): { files: Set<string>; routes: Set<string> } | null => {
    const name = raw.trim().toLowerCase()
    if (!TENANT_CONTEXT_HEADER_RE.test(name)) return null
    const cur = byHeader.get(name) ?? { files: new Set<string>(), routes: new Set<string>() }
    byHeader.set(name, cur)
    return cur
  }
  for (const h of [...(input.staticHeaders ?? []), ...(scanned?.headers ?? [])]) entry(h)
  for (const hint of [...(input.staticHints ?? []), ...(scanned?.hints ?? [])]) {
    const cur = entry(hint.headerName)
    if (!cur) continue
    for (const f of hint.files) cur.files.add(f)
    for (const r of hint.routeHints) cur.routes.add(r)
  }
  const headers = [...byHeader.keys()].sort()
  const hints = headers.map(headerName => {
    const cur = byHeader.get(headerName)!
    return { headerName, files: [...cur.files].sort(), routeHints: [...cur.routes].sort() }
  })
  return { headers, hints, filesScanned: scanned?.filesScanned ?? 0 }
}

function resolveActorHeaderValue(
  allHeaders: readonly ObservedTenantHeader[], actor: MatrixSweepPersona, headerName: string,
): string | null {
  const actorIdLower = actor.persona.trim().toLowerCase()
  const actorTenant = normTenant(actor.tenant)
  const exact = allHeaders.find(h => h.headerName === headerName && h.personaId.trim().toLowerCase() === actorIdLower)
  if (exact) return exact.value
  return allHeaders.find(h => h.headerName === headerName && normTenant(h.tenant) === actorTenant)?.value ?? null
}

interface CandidateRoute {
  readonly method: string; readonly path: string; readonly pathTemplate: string
  readonly headers: Readonly<Record<string, string>>; readonly hasVictimEntityId: boolean
}

function isEligibleReadPath(path: string): boolean {
  const clean = (path.split('?')[0] ?? '').trim()
  return clean.startsWith('/') && clean !== '/' && !AUTH_OR_INFRA_PATH_RE.test(clean) && !STATIC_ASSET_EXT_RE.test(clean)
}

function collectCandidateRoutes(
  routes: readonly GridRoute[], exemplars: readonly WireExemplar[], victimEntries: readonly PersonaObjectEntry[],
): CandidateRoute[] {
  const out: CandidateRoute[] = [], seen = new Set<string>()
  const push = (cand: CandidateRoute): void => {
    const key = `${cand.method}|${cand.path}`
    if (!seen.has(key)) { seen.add(key); out.push(cand) }
  }
  for (const ex of exemplars) {
    const method = ex.method.toUpperCase()
    if (MUTATING_METHODS.has(method) || !isEligibleReadPath(ex.path)) continue
    const headers: Record<string, string> = {}
    if (ex.protocolHeaders.xTrpcSource) headers['x-trpc-source'] = ex.protocolHeaders.xTrpcSource
    if (ex.protocolHeaders.accept) headers.accept = ex.protocolHeaders.accept
    push({ method, path: ex.path, pathTemplate: ex.pathTemplate, headers, hasVictimEntityId: victimEntries.some(e => ex.path.includes(e.resourceId)) })
  }
  for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))) {
    const method = r.method.toUpperCase()
    if (r.isAuthInfra || r.isMutation || MUTATING_METHODS.has(method) || !isEligibleReadPath(r.pathTemplate)) continue
    if (TEMPLATE_PARAM_RE.test(r.pathTemplate)) {
      const segs = r.pathTemplate.split('/').filter(Boolean)
      const parentSeg = [...segs].reverse().find(s => !TEMPLATE_PARAM_RE.test(s))?.toLowerCase().replace(/s$/, '') ?? ''
      const preferred = victimEntries.find(e => e.entityKind.toLowerCase() === parentSeg) ?? victimEntries[0]
      const materialized = materializeMultiParamPath(r.pathTemplate, preferred?.resourceId ?? null, victimEntries)
      if (!materialized || !isEligibleReadPath(materialized)) continue
      push({ method, path: materialized, pathTemplate: r.pathTemplate, headers: {}, hasVictimEntityId: true })
    } else {
      push({ method, path: r.pathTemplate, pathTemplate: r.pathTemplate, headers: {}, hasVictimEntityId: false })
    }
  }
  return out
}

function candidatePriority(cand: CandidateRoute, headerName: string, hintRoutes: ReadonlySet<string>): number {
  const lowerPath = cand.pathTemplate.toLowerCase()
  const nouns = TENANT_HEADER_TO_ENTITY_KINDS[headerName] ?? []
  const matchesHint = hintRoutes.has(cand.pathTemplate) || hintRoutes.has(cand.path)
  const matchesNoun = nouns.some(n => lowerPath.includes(n))
  if (matchesHint || (matchesNoun && cand.hasVictimEntityId)) return 0
  if (isTrpcPath(cand.path)) return 1
  if (matchesNoun) return 2
  if (cand.hasVictimEntityId && lowerPath.startsWith('/api/')) return 3
  if (lowerPath.startsWith('/api/')) return 4
  return 5
}

export function harvestExemplarTenantHeaders(
  ledger: PersonaObjectLedger | null | undefined, exemplars: readonly WireExemplar[],
): void {
  if (!ledger || exemplars.length === 0) return
  for (const ex of exemplars) {
    const withHdrs = ex as WireExemplar & { readonly requestHeaders?: Readonly<Record<string, string>> }
    if (withHdrs.requestHeaders) ledger.recordObservedTenantHeaders(ex.personaLabel, withHdrs.requestHeaders, { source: 'wire_exemplar' })
    if (ex.protocolHeaders && typeof ex.protocolHeaders === 'object') {
      ledger.recordObservedTenantHeaders(ex.personaLabel, ex.protocolHeaders as Readonly<Record<string, unknown>>, { source: 'wire_exemplar' })
    }
  }
}

export function buildTenantHeaderBaselineHeaders(
  wireHeaders: Readonly<Record<string, string>>, swap: TenantHeaderSwapMeta,
): Record<string, string> {
  const out: Record<string, string> = { ...wireHeaders }
  for (const k of Object.keys(out)) if (k.toLowerCase() === swap.headerName) delete out[k]
  out[swap.headerName] = swap.attackerValue
  return out
}

export function planTenantHeaderSwapSlots(input: PlanTenantHeaderSwapInput): MatrixSweepSlot[] {
  const { victimOwner, attackerOwner } = input
  if (!victimOwner || !attackerOwner || victimOwner.anonymous || attackerOwner.anonymous) return []
  if (normTenant(victimOwner.tenant) === normTenant(attackerOwner.tenant)) return []
  const cap = Math.max(0, Math.min(MAX_TENANT_HEADER_SLOTS, Math.floor(input.maxSlots ?? MAX_TENANT_HEADER_SLOTS)))
  if (cap === 0) return []

  const statics = resolveStaticTenantHeaderSurface(input)
  const staticNames = new Set(statics.headers)
  const hintsByHeader = new Map(statics.hints.map(h => [h.headerName, new Set(h.routeHints)] as const))

  const allLedgerHeaders = input.ledger ? input.ledger.listTenantHeaders(undefined, { staticHeaderNames: [...staticNames] }) : []
  const candidateHeaderNames = [...new Set([...allLedgerHeaders.map(h => h.headerName), ...staticNames])].sort()
  const pairs: TenantHeaderSwapMeta[] = []
  for (const headerName of candidateHeaderNames) {
    const victimVal = resolveActorHeaderValue(allLedgerHeaders, victimOwner, headerName)
    const attackerVal = resolveActorHeaderValue(allLedgerHeaders, attackerOwner, headerName)
    if (!victimVal || !attackerVal || victimVal.trim().toLowerCase() === attackerVal.trim().toLowerCase()) continue
    pairs.push({ headerName, victimValue: victimVal, attackerValue: attackerVal })
  }
  if (pairs.length === 0) return []

  const victimEntries = input.victimEntries ?? (input.ledger?.list().filter(e => normTenant(e.tenant) === normTenant(victimOwner.tenant)) ?? [])
  const candidates = collectCandidateRoutes(input.routes ?? [], input.exemplars ?? [], victimEntries)
  if (candidates.length === 0) return []

  const slots: MatrixSweepSlot[] = [], seen = new Set<string>()
  for (const pair of pairs) {
    if (slots.length >= cap) break
    const hintRoutes = hintsByHeader.get(pair.headerName) ?? new Set<string>()
    const ranked = [...candidates].sort((a, b) =>
      candidatePriority(a, pair.headerName, hintRoutes) - candidatePriority(b, pair.headerName, hintRoutes)
      || a.path.localeCompare(b.path) || a.method.localeCompare(b.method),
    )
    for (const cand of ranked) {
      if (slots.length >= cap) break
      const dedup = `${pair.headerName}|${cand.method}|${cand.path}`
      if (seen.has(dedup)) continue
      seen.add(dedup)
      const headers: Record<string, string> = { ...cand.headers, [pair.headerName]: pair.victimValue }
      const decoded = decodeProtocolRequest({ method: cand.method, path: cand.path, headers })
      slots.push({
        slotId: `cross_tenant_primary_id:tenant_hdr:${pair.headerName}:${attackerOwner.persona}:${cand.method}:${cand.path}`,
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: attackerOwner.persona, victimPersona: victimOwner.persona,
        attackerTenant: attackerOwner.tenant, victimTenant: victimOwner.tenant,
        request: { transport: decoded.transport, method: cand.method, path: cand.path, pathTemplate: cand.pathTemplate, operationKey: decoded.operationKey, headers },
        tenantHeaderSwap: pair, canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `tenant-context header swap (${pair.headerName}: ${attackerOwner.tenant} -> ${victimOwner.tenant}) on ${cand.method} ${cand.pathTemplate}`,
      })
    }
  }
  return slots
}
