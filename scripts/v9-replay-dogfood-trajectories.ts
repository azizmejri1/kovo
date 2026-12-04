#!/usr/bin/env node
/**
 * V9 0-LLM Sanitized Trajectory & Seam Replay Harness (defensive QA inner loop, ~seconds at $0 LLM).
 *
 * Stops spending 20-minute live LLM runs to rediscover deterministic plumbing bugs. Two modes:
 *
 *   --mode diagnose  Reads ONLY structured metadata from a Kovo SQLite run DB (read-only) and prints a
 *                    Seam Funnel Report: per-origin probe counts, `verify_chain` / `verify_corroborated`
 *                    rejection taxonomy, unbound repos, anon-sentinel probe presence, white-box pipeline
 *                    telemetry, and explicit `passed` / `failed` seam assertions.
 *   --mode replay    Re-executes the live production seams against a local repos dir at $0 LLM:
 *                    `detectRepoLayout` -> `correlateRepoOrigins` -> `buildWorkspaceAuditMatrix` ->
 *                    `discoverAppAuditUnits` -> `runWhiteBoxPipeline` (stub 0-LLM planner turn; its
 *                    deterministic `promoteDeterministicHypotheses` lane still runs) -> `promoteDeterministicHypotheses`
 *                    (direct, over the promoted leads) -> `createV9CorroboratedVerifier` SCA-lead resolution
 *                    + `resolveSignedUrlHandlerFromRepo` bucket-allowlist resolution. Proves whether seams like
 *                    `host_sca_lead_not_found`, `signed_url_missing_bucket_allowlist`, or unbound origins now PASS.
 *                    With `--db` it also maps every seam code the live run hit to its replay status.
 *
 * Data hygiene (hard invariants): never selects `body_preview`, `resp_headers`, `secret_matches`, or body
 * artifacts; `req_headers` is parsed in-process only to compute `hasSentinelHeader` (never emitted); paths are
 * query-stripped and templated; free-text reasons are reduced to a sanitized taxonomy key. Zero network.
 *
 * Usage:
 *   node scripts/v9-replay-dogfood-trajectories.ts --mode diagnose --db <kovo.sqlite> [--run-id <uuid>] [--out <path>.json]
 *   node scripts/v9-replay-dogfood-trajectories.ts --mode replay --repos-dir <dir> [--db <kovo.sqlite> --run-id <uuid>]
 *        [--origins <o1,o2>] [--seams <seams.json>] [--out <path>.json] [--no-fail]
 *
 * `--seams` is an optional JSON array of explicit seam probes (structured identifiers only):
 *   { "kind": "sca_corroborated_cve", "advisoryId": "...", "packageName": "...", "expectedRoutePattern"?: "/..." }
 *   { "kind": "signed_url_upload_policy", "handlerFile": "...", "handlerSymbol": "...", "method"?: "POST", "path"?: "/..." }
 *
 * Exit codes: 0 all hard assertions passed (or --no-fail), 1 a hard seam assertion failed, 2 usage / input error.
 */
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'
import type { Assignment, Run, Store } from '../src/server/store.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/engine/broker-policy.ts'
import { createV9CorroboratedVerifier, resolveSignedUrlHandlerFromRepo } from '../src/server/engine/corroborated-verify.ts'
import type { V9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { buildWorkspaceAuditMatrix, correlateRepoOrigins, detectRepoLayout } from '../src/server/engine/multirepo-layout.ts'
import type { Option7TurnDriver } from '../src/server/engine/option7-coordinator.ts'
import { discoverAppAuditUnits, promoteDeterministicHypotheses, type CodeGuidedHypothesis, type ScaLeadSummary } from '../src/server/engine/whitebox-app-auditor.ts'
import { runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'

export const HARNESS_VERSION = 1

// ---------------------------------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------------------------------

/** Structured broker exchange tuple (no bodies, no header values, query-stripped templated path). */
export interface ExchangeTuple {
  readonly method: string; readonly origin: string; readonly path: string; readonly status: number
  readonly persona: string; readonly hasSentinelHeader: boolean
}
export interface EndpointMeta { readonly origin: string; readonly method: string; readonly pathTemplate: string; readonly source: string; readonly authRequirement: string | null }
export interface VerifyChainCall { readonly assetId: string; readonly invariant: string; readonly hopCount: number; readonly verified: boolean; readonly reasonKey: string; readonly scriptReasonKey?: string }
export interface CorroboratedCall { readonly oracleId: string; readonly confirmed: boolean; readonly rejectedBy: string | null; readonly exchangeCount: number }
export interface RunMetadata {
  readonly runId: string; readonly status: string | null; readonly phase: string | null; readonly sourceMode: string | null
  readonly approvedOrigins: readonly string[]
  readonly endpoints: readonly EndpointMeta[]
  readonly wbPlan: Readonly<Record<string, number | boolean | string | Readonly<Record<string, number>>>> | null
  readonly wbStaticMatrix: Readonly<Record<string, number | boolean | string | Readonly<Record<string, number>>>> | null
  readonly verifyChain: readonly VerifyChainCall[]
  readonly corroborated: readonly CorroboratedCall[]
  readonly exchanges: readonly ExchangeTuple[]
}
export type AssertionStatus = 'passed' | 'failed' | 'skipped'
/** `hard` failures flip the overall verdict; `advisory` ones are surfaced but never fail CI on their own. */
export interface SeamAssertion { readonly id: string; readonly status: AssertionStatus; readonly severity: 'hard' | 'advisory'; readonly detail: string }
export interface HarnessReport {
  readonly tool: 'v9-replay-dogfood-trajectories'; readonly version: number; readonly mode: 'diagnose' | 'replay'
  readonly elapsedMs: number; readonly passed: boolean
  readonly summary: { readonly passed: number; readonly failed: number; readonly skipped: number; readonly hardFailed: number }
  readonly assertions: readonly SeamAssertion[]
  readonly [key: string]: unknown
}

// ---------------------------------------------------------------------------------------------------------------------
// Sanitizers (structured metadata only; never raw bodies, header values, queries, or probe strings)
// ---------------------------------------------------------------------------------------------------------------------

const SAFE_SEGMENT_RE = /^[A-Za-z0-9._~-]{1,48}$/
const TEMPLATE_SEGMENT_RE = /^(\{[A-Za-z0-9_]{1,32}\}|:[A-Za-z0-9_]{1,32}|\[{1,2}(\.\.\.)?[A-Za-z0-9_]{1,32}\]{1,2}|\*{1,2})$/
const OPAQUE_SEGMENT_RE = /^(\d+|[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
const TOKEN_RUN_RE = /[A-Za-z0-9+/_=-]{24,}/g
/** Credential-shaped run: >=24 chars mixing letters and digits, or any >=40-char run (snake_case codes stay readable). */
const isTokenish = (run: string): boolean => run.length >= 40 || (/[0-9]/.test(run) && /[A-Za-z]/.test(run))
const hasTokenish = (s: string): boolean => (s.match(TOKEN_RUN_RE) ?? []).some(isTokenish)
const MAX_PATH_SEGMENTS = 12

/** Query/fragment-stripped path with opaque or non-identifier segments replaced by `{param}` (no probe strings survive). */
export function sanitizePath(raw: string): string {
  const s = String(raw ?? '')
  let path = s.split('#')[0]!.split('?')[0]!
  if (/^https?:\/\//i.test(path)) { try { path = new URL(path).pathname } catch { path = '/' } }
  const segs = path.split('/').filter(Boolean)
  const out = segs.slice(0, MAX_PATH_SEGMENTS).map(seg => {
    if (TEMPLATE_SEGMENT_RE.test(seg)) return seg
    if (!SAFE_SEGMENT_RE.test(seg) || OPAQUE_SEGMENT_RE.test(seg)) return '{param}'
    return seg
  })
  return `/${out.join('/')}${segs.length > MAX_PATH_SEGMENTS ? '/{truncated}' : ''}`
}

/** Canonical lowercase `scheme://host[:port]`, or null when the value is not an http(s) origin. */
export function sanitizeOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.trim()) return null
  try {
    const u = new URL(raw.trim())
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    return `${u.protocol}//${u.host}`.toLowerCase()
  } catch { return null }
}

/** Short identifier (persona handle, asset id, oracle id, rejection code); anything else collapses to `{redacted}`. */
export function sanitizeIdent(raw: unknown, fallback = ''): string {
  if (typeof raw !== 'string') return fallback
  const s = raw.trim()
  if (!s) return fallback
  return /^[A-Za-z0-9._:@/-]{1,64}$/.test(s) && !hasTokenish(s) ? s : '{redacted}'
}

/** Reduce a free-text kernel/script reason to a stable taxonomy key: literals, URLs, paths, and token-like runs removed. */
export function reasonKey(raw: unknown): string {
  if (typeof raw !== 'string' || !raw.trim()) return 'unspecified'
  const key = raw
    .replace(/"[^"]*"|'[^']*'|`[^`]*`/g, ' ')
    .replace(/https?:\/\/\S+/gi, ' ')
    .replace(/(^|\s)\/\S*/g, ' ')
    .replace(TOKEN_RUN_RE, run => (isTokenish(run) ? ' ' : run))
    .replace(/\d+/g, '#')
    .replace(/[^A-Za-z#_ .,()-]/g, ' ')
    .replace(/\(\s*[^)]*\)/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .slice(0, 96)
  return key || 'unspecified'
}

function parseJsonObject(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== 'string' || !raw) return null
  try { const v: unknown = JSON.parse(raw); return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null } catch { return null }
}
function parseJsonArray(raw: unknown): unknown[] {
  if (typeof raw !== 'string' || !raw) return []
  try { const v: unknown = JSON.parse(raw); return Array.isArray(v) ? v : [] } catch { return [] }
}

/** True when the broker-observed request carried the single allowed anon synthetic sentinel bearer (value never emitted). */
export function hasSentinelAuthorization(reqHeadersJson: unknown): boolean {
  const headers = parseJsonObject(reqHeadersJson)
  if (!headers) return false
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== 'authorization') continue
    const vals = Array.isArray(v) ? v : [v]
    if (vals.some(x => typeof x === 'string' && x.trim().toLowerCase() === `bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`)) return true
  }
  return false
}

/** Numeric / boolean / short-identifier telemetry only (drops free text and nested arrays). */
function pickTelemetry(detail: Record<string, unknown> | null): Record<string, number | boolean | string | Record<string, number>> | null {
  if (!detail) return null
  const out: Record<string, number | boolean | string | Record<string, number>> = {}
  for (const [k, v] of Object.entries(detail)) {
    if (typeof v === 'number' && Number.isFinite(v)) out[k] = v
    else if (typeof v === 'boolean') out[k] = v
    else if (k === 'error' && typeof v === 'string') out[k] = reasonKey(v)
    else if (k === 'mode' || k === 'trivyStatus') out[k] = sanitizeIdent(v)
    else if (v && typeof v === 'object' && !Array.isArray(v)) {
      const counts: Record<string, number> = {}
      for (const [ck, cv] of Object.entries(v as Record<string, unknown>)) if (typeof cv === 'number' && Number.isFinite(cv)) counts[sanitizeIdent(ck, '{key}')] = cv
      if (Object.keys(counts).length > 0) out[k] = counts
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Read-only run DB extraction
// ---------------------------------------------------------------------------------------------------------------------

const MAX_EXCHANGES = 50_000, MAX_EVENTS = 20_000, MAX_ENDPOINTS = 20_000

function tableColumns(db: DatabaseSync, table: string): Set<string> {
  try { return new Set((db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map(r => r.name)) } catch { return new Set() }
}

/**
 * Resolve `runs.approved` to origins. Kovo stores either direct origin URLs or candidate UUIDs referencing
 * `runs.candidates[].id` (`[{ id, origin, ... }]`). UUID entries resolve via the candidate table; when any entry stays
 * unresolved (or nothing resolves), the latest `scope.approved` event's `approved` origin list is unioned in.
 */
export function resolveApprovedOrigins(approvedRaw: unknown, candidatesRaw: unknown, scopeApprovedDetail?: unknown): string[] {
  const candidateOrigins = new Map<string, string>()
  for (const c of parseJsonArray(candidatesRaw)) {
    if (!c || typeof c !== 'object' || Array.isArray(c)) continue
    const { id, origin } = c as Record<string, unknown>
    const o = sanitizeOrigin(origin)
    if (typeof id === 'string' && id.trim() && o) candidateOrigins.set(id.trim(), o)
  }
  const out = new Set<string>()
  let unresolved = 0
  for (const entry of parseJsonArray(approvedRaw)) {
    const key = typeof entry === 'string' ? entry.trim() : ''
    const o = candidateOrigins.get(key) ?? sanitizeOrigin(entry)
      ?? (entry && typeof entry === 'object' && !Array.isArray(entry) ? sanitizeOrigin((entry as Record<string, unknown>).origin) : null)
    if (o) out.add(o)
    else unresolved += 1
  }
  if (unresolved > 0 || out.size === 0) {
    const detail = parseJsonObject(scopeApprovedDetail)
    for (const origin of Array.isArray(detail?.approved) ? detail.approved : []) {
      const o = sanitizeOrigin(origin)
      if (o) out.add(o)
    }
  }
  return [...out]
}

/** Open a Kovo SQLite DB read-only and extract structured run metadata (latest run when `runId` is omitted). */
export function readRunMetadata(dbPath: string, runId?: string): RunMetadata {
  if (!existsSync(dbPath)) throw new Error(`run DB not found: ${dbPath}`)
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    const runCols = tableColumns(db, 'runs')
    if (runCols.size === 0) throw new Error('DB has no `runs` table (not a Kovo run database)')
    const pick = ['id', 'status', 'phase', 'source_mode', 'approved', 'candidates'].filter(c => runCols.has(c)).join(', ')
    const run = (runId
      ? db.prepare(`SELECT ${pick} FROM runs WHERE id = ?`).get(runId)
      : db.prepare(`SELECT ${pick} FROM runs ORDER BY created_at DESC LIMIT 1`).get()) as Record<string, unknown> | undefined
    if (!run) throw new Error(runId ? `run not found: ${runId}` : 'DB contains no runs')
    const id = String(run.id)
    const scopeApproved = tableColumns(db, 'events').has('kind')
      ? (db.prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'scope.approved' ORDER BY id DESC LIMIT 1`).get(id) as { detail?: unknown } | undefined)?.detail
      : undefined
    const approvedOrigins = resolveApprovedOrigins(run.approved, run.candidates, scopeApproved)

    const endpoints: EndpointMeta[] = []
    const epCols = tableColumns(db, 'endpoints')
    if (epCols.has('path_template')) {
      const rows = db.prepare(`SELECT origin, method, path_template, source${epCols.has('auth_requirement') ? ', auth_requirement' : ''} FROM endpoints WHERE run_id = ? LIMIT ${MAX_ENDPOINTS}`).all(id) as Array<Record<string, unknown>>
      for (const r of rows) {
        const origin = sanitizeOrigin(r.origin)
        if (!origin) continue
        endpoints.push({
          origin, method: sanitizeIdent(String(r.method ?? '').toUpperCase(), 'GET'), pathTemplate: sanitizePath(String(r.path_template ?? '/')),
          source: sanitizeIdent(r.source, 'unknown'), authRequirement: typeof r.auth_requirement === 'string' ? sanitizeIdent(r.auth_requirement) : null,
        })
      }
    }

    // Exchanges: only the structured tuple columns + req_headers (parsed in-process for the sentinel boolean only).
    const exchanges: ExchangeTuple[] = []
    const exCols = tableColumns(db, 'broker_exchanges')
    if (exCols.has('path_and_query')) {
      const hdr = exCols.has('req_headers') ? ', req_headers' : ''
      const rows = db.prepare(`SELECT method, origin, path_and_query, status, persona_handle${hdr} FROM broker_exchanges WHERE run_id = ? ORDER BY created_at LIMIT ${MAX_EXCHANGES}`).all(id) as Array<Record<string, unknown>>
      for (const r of rows) {
        exchanges.push({
          method: sanitizeIdent(String(r.method ?? '').toUpperCase(), 'GET'), origin: sanitizeOrigin(r.origin) ?? '{invalid-origin}',
          path: sanitizePath(String(r.path_and_query ?? '/')), status: Number(r.status) || 0,
          persona: sanitizeIdent(r.persona_handle, 'anon'), hasSentinelHeader: hasSentinelAuthorization(r.req_headers),
        })
      }
    }

    const events = (tableColumns(db, 'events').has('kind')
      ? db.prepare(`SELECT kind, detail FROM events WHERE run_id = ? AND kind IN ('v9.option7.wb_plan', 'v9.option7.wb_static_matrix', 'v9.option7.verify_result', 'v9.option7.corroborated_verify') ORDER BY id LIMIT ${MAX_EVENTS}`).all(id)
      : []) as Array<{ kind: string; detail: string }>
    let wbPlan: RunMetadata['wbPlan'] = null, wbStaticMatrix: RunMetadata['wbStaticMatrix'] = null
    const verifyChain: VerifyChainCall[] = [], corroborated: CorroboratedCall[] = []
    for (const ev of events) {
      const d = parseJsonObject(ev.detail)
      if (ev.kind === 'v9.option7.wb_plan') wbPlan = pickTelemetry(d)
      else if (ev.kind === 'v9.option7.wb_static_matrix') wbStaticMatrix = pickTelemetry(d)
      else if (ev.kind === 'v9.option7.verify_result' && d) {
        verifyChain.push({
          assetId: sanitizeIdent(d.assetId, 'unknown'), invariant: sanitizeIdent(d.invariant, 'unknown'), hopCount: Number(d.hopCount) || 0,
          verified: d.verified === true, reasonKey: reasonKey(d.reason), ...(typeof d.scriptReason === 'string' ? { scriptReasonKey: reasonKey(d.scriptReason) } : {}),
        })
      } else if (ev.kind === 'v9.option7.corroborated_verify' && d) {
        corroborated.push({
          oracleId: sanitizeIdent(d.oracleId, 'unknown'), confirmed: d.confirmed === true,
          rejectedBy: typeof d.rejectedBy === 'string' ? sanitizeIdent(d.rejectedBy) : null,
          exchangeCount: Array.isArray(d.exchangeIds) ? d.exchangeIds.length : 0,
        })
      }
    }
    return {
      runId: id, status: typeof run.status === 'string' ? run.status : null, phase: typeof run.phase === 'string' ? run.phase : null,
      sourceMode: typeof run.source_mode === 'string' ? run.source_mode : null,
      approvedOrigins, endpoints, wbPlan, wbStaticMatrix, verifyChain, corroborated, exchanges,
    }
  } finally {
    db.close()
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Diagnose: Seam Funnel Report
// ---------------------------------------------------------------------------------------------------------------------

/** Corroborated-oracle rejection codes that indicate a host-side plumbing seam (not a target-behaviour verdict). */
export const SEAM_REJECTION_CODES: Readonly<Record<string, string>> = {
  host_sca_lead_not_found: 'Host SCA x config lead resolution missed the (advisoryId, packageName) the worker cited; replay with --repos-dir to check lead extraction.',
  host_handler_not_found: 'Host AST could not resolve the cited signed-URL handler (file/symbol/route binding); replay with a --seams signed_url probe.',
  signed_url_missing_bucket_allowlist: 'Handler resolved but no bucket allowlist was bound (const/env-fallback/var binding gap); replay with a --seams signed_url probe.',
  host_exchange_not_found: 'Worker cited exchange ids the host never recorded (id plumbing / custody seam).',
}

const inc = (m: Record<string, number>, k: string, by = 1): void => { m[k] = (m[k] ?? 0) + by }
const sortCounts = (m: Record<string, number>): Record<string, number> => Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)))

export function buildSeamFunnel(meta: RunMetadata): { report: Record<string, unknown>; assertions: SeamAssertion[] } {
  const approved = new Set(meta.approvedOrigins)
  const perOrigin: Record<string, { exchanges: number; endpoints: number; sentinelProbes: number; anonProbes: number; distinctRoutes: number; statusClasses: Record<string, number>; personas: Record<string, number> }> = {}
  const ensure = (o: string) => (perOrigin[o] ??= { exchanges: 0, endpoints: 0, sentinelProbes: 0, anonProbes: 0, distinctRoutes: 0, statusClasses: {}, personas: {} })
  for (const o of meta.approvedOrigins) ensure(o)
  const routesByOrigin = new Map<string, Set<string>>()
  const outOfScope: Record<string, number> = {}
  for (const ex of meta.exchanges) {
    if (!approved.has(ex.origin)) inc(outOfScope, ex.origin)
    const row = ensure(ex.origin)
    row.exchanges += 1
    inc(row.statusClasses, ex.status > 0 ? `${Math.floor(ex.status / 100)}xx` : 'none')
    inc(row.personas, ex.persona)
    const anon = ex.persona === 'anon' || ex.persona === 'anonymous'
    if (anon) row.anonProbes += 1
    if (ex.hasSentinelHeader) row.sentinelProbes += 1
    const set = routesByOrigin.get(ex.origin) ?? new Set<string>(); set.add(`${ex.method} ${ex.path}`); routesByOrigin.set(ex.origin, set)
  }
  for (const ep of meta.endpoints) ensure(ep.origin).endpoints += 1
  for (const [o, set] of routesByOrigin) ensure(o).distinctRoutes = set.size

  const chainTaxonomy: Record<string, number> = {}
  for (const c of meta.verifyChain) if (!c.verified) inc(chainTaxonomy, c.reasonKey)
  const corroTaxonomy: Record<string, number> = {}
  for (const c of meta.corroborated) if (!c.confirmed) inc(corroTaxonomy, `${c.oracleId}:${c.rejectedBy ?? 'unspecified'}`)
  const seamHits: Record<string, number> = {}
  for (const c of meta.corroborated) if (!c.confirmed && c.rejectedBy && c.rejectedBy in SEAM_REJECTION_CODES) inc(seamHits, c.rejectedBy)

  const num = (o: RunMetadata['wbPlan'], k: string): number | undefined => (o && typeof o[k] === 'number' ? o[k] as number : undefined)
  const reposDetected = num(meta.wbPlan, 'reposDetected'), repoBindings = num(meta.wbPlan, 'repoOriginBindings')
  const unboundRepos = reposDetected !== undefined && repoBindings !== undefined ? Math.max(0, reposDetected - repoBindings) : null
  const sentinelTotal = meta.exchanges.filter(e => e.hasSentinelHeader).length
  const headerGuardSignals = (num(meta.wbStaticMatrix, 'siblingAnomalies') ?? 0) > 0
  const scaConfirmedLeads = num(meta.wbStaticMatrix, 'scaConfirmedLeads') ?? 0

  const diagnostics: Array<{ seam: string; count: number; action: string }> = []
  for (const [code, count] of Object.entries(seamHits)) diagnostics.push({ seam: code, count, action: SEAM_REJECTION_CODES[code]! })
  const unprobed = meta.approvedOrigins.filter(o => (perOrigin[o]?.exchanges ?? 0) === 0)
  if (unprobed.length > 0) diagnostics.push({ seam: 'origin_never_probed', count: unprobed.length, action: 'Approved origin(s) received zero broker exchanges: check repo->origin binding and origin queueing.' })
  if (unboundRepos) diagnostics.push({ seam: 'unbound_repos', count: unboundRepos, action: 'Repos without a live-origin binding: replay correlateRepoOrigins with --repos-dir to see which signals are missing.' })
  if (Object.keys(outOfScope).length > 0) diagnostics.push({ seam: 'out_of_scope_exchanges', count: Object.values(outOfScope).reduce((a, b) => a + b, 0), action: 'Exchanges recorded against origins outside scope.approved.' })
  if (headerGuardSignals && sentinelTotal === 0) diagnostics.push({ seam: 'sentinel_probe_missing', count: 1, action: 'Sibling-guard anomalies exist but no anon sentinel differential was ever sent.' })
  if (scaConfirmedLeads > 0 && (seamHits.host_sca_lead_not_found ?? 0) > 0) diagnostics.push({ seam: 'sca_lead_resolution_mismatch', count: seamHits.host_sca_lead_not_found!, action: 'Pipeline found confirmed SCA leads but verify_corroborated could not resolve them on the host.' })
  const wbError = (meta.wbPlan?.error ?? meta.wbStaticMatrix?.error) as string | undefined
  if (wbError) diagnostics.push({ seam: 'whitebox_pipeline_error', count: 1, action: `White-box pipeline reported an error (${wbError}).` })

  const assertions: SeamAssertion[] = [
    { id: 'approved_origins_present', status: meta.approvedOrigins.length > 0 ? 'passed' : 'failed', severity: 'hard', detail: `${meta.approvedOrigins.length} approved origin(s)` },
    { id: 'all_approved_origins_probed', status: meta.approvedOrigins.length === 0 ? 'skipped' : unprobed.length === 0 ? 'passed' : 'failed', severity: 'hard', detail: unprobed.length === 0 ? 'every approved origin received >=1 exchange' : `${unprobed.length} approved origin(s) never probed: ${unprobed.join(', ')}` },
    { id: 'no_out_of_scope_exchanges', status: Object.keys(outOfScope).length === 0 ? 'passed' : 'failed', severity: 'hard', detail: `${Object.keys(outOfScope).length} out-of-scope origin(s)` },
    ...['host_sca_lead_not_found', 'host_handler_not_found', 'signed_url_missing_bucket_allowlist'].map((code): SeamAssertion => {
      const relevant = meta.corroborated.length > 0
      return { id: `no_${code}`, status: !relevant ? 'skipped' : (seamHits[code] ?? 0) === 0 ? 'passed' : 'failed', severity: 'hard', detail: relevant ? `${seamHits[code] ?? 0} rejection(s)` : 'no verify_corroborated calls recorded' }
    }),
    { id: 'no_host_exchange_not_found', status: meta.corroborated.length === 0 ? 'skipped' : (seamHits.host_exchange_not_found ?? 0) === 0 ? 'passed' : 'failed', severity: 'advisory', detail: `${seamHits.host_exchange_not_found ?? 0} rejection(s)` },
    { id: 'repos_bound', status: unboundRepos === null ? 'skipped' : unboundRepos === 0 ? 'passed' : 'failed', severity: 'advisory', detail: unboundRepos === null ? 'no multi-repo telemetry' : `${repoBindings}/${reposDetected} repo(s) bound` },
    { id: 'sentinel_probe_present', status: !headerGuardSignals ? 'skipped' : sentinelTotal > 0 ? 'passed' : 'failed', severity: 'advisory', detail: `${sentinelTotal} anon sentinel probe(s); siblingAnomalies=${num(meta.wbStaticMatrix, 'siblingAnomalies') ?? 0}` },
    { id: 'whitebox_pipeline_no_error', status: meta.wbPlan === null && meta.wbStaticMatrix === null ? 'skipped' : wbError ? 'failed' : 'passed', severity: 'advisory', detail: wbError ?? 'no pipeline error' },
  ]
  const report = {
    run: { runId: meta.runId, status: meta.status, phase: meta.phase, sourceMode: meta.sourceMode },
    funnel: {
      approvedOrigins: meta.approvedOrigins.length, endpoints: meta.endpoints.length, exchanges: meta.exchanges.length, sentinelProbes: sentinelTotal,
      verifyChainCalls: meta.verifyChain.length, verifyChainConfirmed: meta.verifyChain.filter(c => c.verified).length,
      corroboratedCalls: meta.corroborated.length, corroboratedConfirmed: meta.corroborated.filter(c => c.confirmed).length,
    },
    perOrigin: Object.fromEntries(Object.entries(perOrigin).sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([o, r]) => [o, { ...r, statusClasses: sortCounts(r.statusClasses), personas: sortCounts(r.personas), inScope: approved.has(o) }])),
    verifyChainRejections: sortCounts(chainTaxonomy),
    verifyCorroboratedRejections: sortCounts(corroTaxonomy),
    seamRejectionCodes: sortCounts(seamHits),
    whitebox: { plan: meta.wbPlan, staticMatrix: meta.wbStaticMatrix, unboundRepos },
    diagnostics,
  }
  return { report, assertions }
}

// ---------------------------------------------------------------------------------------------------------------------
// Replay: re-execute live production seams against a local repos dir (0 LLM, 0 network)
// ---------------------------------------------------------------------------------------------------------------------

export type SeamProbe =
  | { readonly kind: 'sca_corroborated_cve'; readonly advisoryId: string; readonly packageName: string; readonly expectedRoutePattern?: string; readonly source?: string }
  | { readonly kind: 'signed_url_upload_policy'; readonly handlerFile: string; readonly handlerSymbol: string; readonly method?: string; readonly path?: string; readonly source?: string }

export function parseSeamProbes(raw: unknown): SeamProbe[] {
  if (!Array.isArray(raw)) throw new Error('--seams must be a JSON array')
  const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v.trim() : undefined)
  return raw.map((p, i): SeamProbe => {
    const o = (p && typeof p === 'object' ? p : {}) as Record<string, unknown>
    if (o.kind === 'sca_corroborated_cve' && str(o.advisoryId) && str(o.packageName)) {
      return { kind: 'sca_corroborated_cve', advisoryId: str(o.advisoryId)!, packageName: str(o.packageName)!, ...(str(o.expectedRoutePattern) ? { expectedRoutePattern: str(o.expectedRoutePattern)! } : {}), source: 'seams_file' }
    }
    if (o.kind === 'signed_url_upload_policy' && str(o.handlerFile) && str(o.handlerSymbol)) {
      return { kind: 'signed_url_upload_policy', handlerFile: str(o.handlerFile)!, handlerSymbol: str(o.handlerSymbol)!, ...(str(o.method) ? { method: str(o.method)!.toUpperCase() } : {}), ...(str(o.path) ? { path: str(o.path)! } : {}), source: 'seams_file' }
    }
    throw new Error(`--seams entry ${i} is not a valid sca_corroborated_cve / signed_url_upload_policy probe`)
  })
}

/** Deterministic 0-LLM planner turn: always yields an empty plan so only deterministic lanes produce hypotheses. */
export const ZERO_LLM_TURN_DRIVER: Option7TurnDriver = async () => [{ tool: 'complete', summary: '[]' }]

export interface ReplayInput {
  readonly reposDir: string
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
  readonly seamProbes?: readonly SeamProbe[]
  /** Live run metadata (from `--db`): maps every seam code the live run hit to its replay status. */
  readonly liveRun?: RunMetadata
}

function replayHostStubs(runId: string): { storage: Store; run: Run; assignment: Assignment; coverage: V9CoverageLedger; events: Array<{ kind: string; detail: Record<string, unknown> }> } {
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  // Rejections only call `storage.event`; a confirmation would need real persistence and is never reached without
  // host-recorded exchanges (the replay records none), so any other method access is a loud harness bug.
  const storage = new Proxy({ event: (_run: string, kind: string, _msg: string, detail: Record<string, unknown>) => { events.push({ kind, detail }) } }, {
    get(target, prop) {
      if (prop in target) return (target as Record<PropertyKey, unknown>)[prop]
      if (prop === 'then') return undefined
      throw new Error(`replay harness: unexpected Store.${String(prop)} access (replay must stay read-only)`)
    },
  }) as unknown as Store
  const coverage: V9CoverageLedger = { report: () => { /* replay never confirms */ }, closeSweep: () => 0 }
  return { storage, run: { id: runId } as unknown as Run, assignment: { id: `${runId}-assignment` } as unknown as Assignment, coverage, events }
}

const timed = async <T>(timings: Record<string, number>, name: string, fn: () => T | Promise<T>): Promise<T> => {
  const t0 = performance.now()
  try { return await fn() } finally { timings[name] = Math.round(performance.now() - t0) }
}

export async function runReplay(input: ReplayInput): Promise<{ report: Record<string, unknown>; assertions: SeamAssertion[] }> {
  const reposDir = resolve(input.reposDir)
  if (!existsSync(reposDir) || !statSync(reposDir).isDirectory()) throw new Error(`--repos-dir is not a directory: ${input.reposDir}`)
  const allowedOrigins = [...new Set(input.allowedOrigins.map(sanitizeOrigin).filter((o): o is string => o !== null))]
  const liveRoutes = input.liveRoutes ?? []
  const timings: Record<string, number> = {}
  const assertions: SeamAssertion[] = []

  // 1. Repo layout + repo -> origin correlation (live production primitives).
  const layout = await timed(timings, 'detectRepoLayout', () => detectRepoLayout(reposDir))
  const bindings = await timed(timings, 'correlateRepoOrigins', () => correlateRepoOrigins({ rootDir: reposDir, layout, allowedOrigins, ...(liveRoutes.length > 0 ? { liveRoutes } : {}) }))
  const boundKeys = new Set(bindings.map(b => b.repoKey))
  const unboundRepos = layout.kind === 'repo_parent' ? layout.repos.filter(r => !boundKeys.has(r.key)).map(r => r.key) : []

  // 2. Workspace static audit matrix.
  const matrix = await timed(timings, 'buildWorkspaceAuditMatrix', () => buildWorkspaceAuditMatrix(reposDir, { layout }))

  // 3. App audit units + their origin binding.
  const units = await timed(timings, 'discoverAppAuditUnits', () => discoverAppAuditUnits({ repoDir: reposDir, allowedOrigins, layout, bindings, ...(liveRoutes.length > 0 ? { liveRoutes } : {}) }))
  const undiscriminated = allowedOrigins.length > 1 ? units.filter(u => (u.origins?.length ?? 0) === 0 || (u.origins?.length ?? 0) >= allowedOrigins.length).map(u => u.appId) : []

  // 4. Full white-box pipeline with a 0-LLM planner turn (deterministic sibling-diff / SCA promotion still runs).
  const pipeline = await timed(timings, 'runWhiteBoxPipeline', () => runWhiteBoxPipeline({
    repoDir: reposDir, allowedOrigins, allowedPersonas: ['anon'], turnDriver: ZERO_LLM_TURN_DRIVER, trivy: 'off',
    ...(liveRoutes.length > 0 ? { liveRoutes: liveRoutes.map(r => ({ origin: r.origin, pathTemplate: r.pathTemplate })) } : {}),
    env: { ...process.env, KOVO_LLM_CASSETTE_RECORD: undefined, KOVO_LLM_CASSETTE_PLAYBACK: undefined },
  }))
  const hyps: readonly CodeGuidedHypothesis[] = pipeline.hypotheses
  const deterministic = hyps.filter(h => h.evidenceSource === 'sibling_diff' || h.evidenceSource === 'sca_config')
  const unboundHyps = hyps.filter(h => !h.origin || !allowedOrigins.includes(h.origin.toLowerCase()))

  // 4b. Direct promotion over the SCA leads the pipeline surfaced: proves the promotion primitive binds each to an in-scope origin.
  const scaLeadsForPromotion: ScaLeadSummary[] = deterministic.filter(h => h.evidenceSource === 'sca_config' && h.packageName).map(h => ({
    ...(h.appId ? { appId: h.appId } : {}), packageName: h.packageName!, ...(h.advisoryId ? { advisoryId: h.advisoryId } : {}),
    severity: 'high', matchKind: 'confirmed_config_match', file: h.file ?? '', ...(h.routeOrAction ? { routes: [h.routeOrAction] } : {}), summary: 'replay',
  }))
  const promoted = await timed(timings, 'promoteDeterministicHypotheses', () => promoteDeterministicHypotheses({ units, scaLeads: scaLeadsForPromotion, allowedOrigins }))

  // 5. Corroborated-verifier seams (host-side lead / handler resolution only; no exchanges, so nothing can confirm).
  const probes: SeamProbe[] = [...(input.seamProbes ?? [])]
  const seenSca = new Set(probes.filter(p => p.kind === 'sca_corroborated_cve').map(p => `${p.advisoryId.toLowerCase()}|${p.packageName.toLowerCase()}`))
  for (const h of deterministic) {
    if (h.evidenceSource !== 'sca_config' || !h.packageName || !h.advisoryId) continue
    const k = `${h.advisoryId.toLowerCase()}|${h.packageName.toLowerCase()}`
    if (seenSca.has(k)) continue
    seenSca.add(k)
    probes.push({ kind: 'sca_corroborated_cve', advisoryId: h.advisoryId, packageName: h.packageName, ...(h.pathTemplate ? { expectedRoutePattern: h.pathTemplate } : {}), source: 'pipeline_sca_lead' })
  }
  const stubs = replayHostStubs('replay-harness')
  const verifier = createV9CorroboratedVerifier({
    storage: stubs.storage, run: stubs.run, assignment: stubs.assignment, secrets: [], coverage: stubs.coverage,
    inScopeOrigins: allowedOrigins, recordedExchanges: [], exchangeMeta: new Map(), repoDir: reposDir,
  })
  const seamResults: Array<Record<string, unknown>> = []
  await timed(timings, 'corroboratedSeams', async () => {
    for (const p of probes) {
      if (p.kind === 'sca_corroborated_cve') {
        const res = await verifier({
          kind: 'sca_corroborated_cve', advisoryId: p.advisoryId, packageName: p.packageName,
          liveExchangeId: 'replay-missing-live', negativeControlExchangeId: 'replay-missing-control',
          ...(p.expectedRoutePattern ? { expectedRoutePattern: p.expectedRoutePattern } : {}),
        })
        // With no recorded exchanges the only stage that can pass is host lead resolution: `host_exchange_not_found` == lead resolved.
        const leadResolved = res.rejectedBy !== 'host_sca_lead_not_found'
        seamResults.push({ kind: p.kind, source: p.source, advisoryId: sanitizeIdent(p.advisoryId), packageName: sanitizeIdent(p.packageName), stage: 'host_sca_lead_resolution', rejectedBy: res.rejectedBy, passed: leadResolved })
        assertions.push({ id: `sca_lead_resolves:${sanitizeIdent(p.packageName)}:${sanitizeIdent(p.advisoryId)}`, status: leadResolved ? 'passed' : 'failed', severity: 'hard', detail: leadResolved ? `host lead resolved (next stage: ${res.rejectedBy ?? 'confirmed'})` : 'host_sca_lead_not_found' })
      } else {
        const rec = resolveSignedUrlHandlerFromRepo(reposDir, p.handlerFile, p.handlerSymbol, p.method, p.path)
        const code = !rec ? 'host_handler_not_found' : rec.allowedBuckets.length === 0 ? 'signed_url_missing_bucket_allowlist' : null
        seamResults.push({
          kind: p.kind, source: p.source, handlerFile: sanitizePath(p.handlerFile).slice(1), stage: 'host_signed_url_handler_resolution',
          handlerResolved: rec !== null, allowedBuckets: rec ? rec.allowedBuckets.length : 0, missingSizeBoundInSource: rec?.missingSizeBoundInSource ?? null, rejectedBy: code, passed: code === null,
        })
        assertions.push({ id: `signed_url_handler_resolves:${sanitizePath(p.handlerFile).slice(1)}`, status: code === null ? 'passed' : 'failed', severity: 'hard', detail: code ?? `handler resolved with ${rec!.allowedBuckets.length} bucket(s) in allowlist` })
      }
    }
  })

  assertions.unshift(
    { id: 'allowed_origins_present', status: allowedOrigins.length > 0 ? 'passed' : 'failed', severity: 'hard', detail: `${allowedOrigins.length} allowed origin(s)` },
    { id: 'repos_bound', status: layout.kind !== 'repo_parent' ? 'skipped' : unboundRepos.length === 0 ? 'passed' : 'failed', severity: 'advisory', detail: layout.kind !== 'repo_parent' ? 'single-repo layout' : unboundRepos.length === 0 ? `${bindings.length}/${layout.repos.length} repo(s) bound` : `unbound: ${unboundRepos.join(', ')}` },
    { id: 'app_units_discovered', status: units.length > 0 ? 'passed' : 'failed', severity: 'hard', detail: `${units.length} app unit(s)` },
    { id: 'deterministic_hypotheses_bound', status: deterministic.length === 0 ? 'skipped' : deterministic.every(h => h.origin && allowedOrigins.includes(h.origin.toLowerCase())) ? 'passed' : 'failed', severity: 'hard', detail: `${deterministic.filter(h => h.origin && allowedOrigins.includes(h.origin.toLowerCase())).length}/${deterministic.length} deterministic lead(s) bound to an in-scope origin` },
    { id: 'whitebox_pipeline_no_error', status: pipeline.matrixStats.error ? 'failed' : 'passed', severity: 'advisory', detail: pipeline.matrixStats.error ? reasonKey(pipeline.matrixStats.error) : 'no pipeline error' },
  )

  // 6. Live-run regression map: every seam code the live run hit -> covered by replay? now passing?
  let liveSeamStatus: Array<Record<string, unknown>> | undefined
  if (input.liveRun) {
    const liveHits: Record<string, number> = {}
    for (const c of input.liveRun.corroborated) if (!c.confirmed && c.rejectedBy && c.rejectedBy in SEAM_REJECTION_CODES) inc(liveHits, c.rejectedBy)
    liveSeamStatus = Object.entries(liveHits).map(([code, liveCount]) => {
      const covering = seamResults.filter(r => (code === 'host_sca_lead_not_found' && r.kind === 'sca_corroborated_cve')
        || ((code === 'host_handler_not_found' || code === 'signed_url_missing_bucket_allowlist') && r.kind === 'signed_url_upload_policy'))
      const status = covering.length === 0 ? 'not_covered' : covering.every(r => r.passed === true) ? 'now_passing' : 'still_failing'
      assertions.push({ id: `live_seam_fixed:${code}`, status: status === 'now_passing' ? 'passed' : status === 'still_failing' ? 'failed' : 'skipped', severity: status === 'not_covered' ? 'advisory' : 'hard', detail: `${liveCount} live rejection(s); replay ${status}${status === 'not_covered' ? ' (add a --seams probe)' : ''}` })
      return { seam: code, liveRejections: liveCount, replayProbes: covering.length, status }
    })
  }

  const report = {
    reposDir: '{repos-dir}',
    allowedOrigins,
    layout: { kind: layout.kind, repos: layout.kind === 'repo_parent' ? layout.repos.length : 1 },
    repoOriginBindings: bindings.map(b => ({ repoKey: sanitizeIdent(b.repoKey, '{repo}'), origins: b.origins, score: b.score, signals: b.signals.map(s => sanitizeIdent(s, '{signal}')) })),
    unboundRepos: unboundRepos.map(k => sanitizeIdent(k, '{repo}')),
    staticMatrix: { apps: matrix.apps.length, routes: matrix.routes.length, siblingAnomalies: matrix.anomalies.length, truncatedApps: matrix.truncatedApps.length, workspaceTruncated: matrix.workspaceTruncated },
    appUnits: units.map(u => ({ appId: sanitizeIdent(u.appId, '{app}'), origins: (u.origins ?? []).map(o => sanitizeOrigin(o) ?? '{invalid-origin}'), basePaths: (u.basePaths ?? []).map(sanitizePath) })),
    undiscriminatedUnits: undiscriminated.map(a => sanitizeIdent(a, '{app}')),
    pipeline: {
      mode: pipeline.matrixStats.mode, hypotheses: hyps.length, deterministic: deterministic.length,
      byEvidenceSource: sortCounts(hyps.reduce<Record<string, number>>((m, h) => { inc(m, h.evidenceSource); return m }, {})),
      unboundHypotheses: unboundHyps.length, scaConfirmedLeads: pipeline.matrixStats.scaConfirmedLeads, siblingAnomalies: pipeline.matrixStats.siblingAnomalies,
      leads: deterministic.slice(0, 50).map(h => ({ evidenceSource: h.evidenceSource, appId: sanitizeIdent(h.appId, ''), origin: h.origin ?? null, method: h.method ?? null, path: h.pathTemplate ? sanitizePath(h.pathTemplate) : null, ...(h.packageName ? { packageName: sanitizeIdent(h.packageName) } : {}), ...(h.advisoryId ? { advisoryId: sanitizeIdent(h.advisoryId) } : {}) })),
    },
    directPromotion: { scaLeadsIn: scaLeadsForPromotion.length, promoted: promoted.length, bound: promoted.filter(h => h.origin && allowedOrigins.includes(h.origin.toLowerCase())).length },
    corroboratedSeams: seamResults,
    verifierEvents: stubs.events.length,
    ...(liveSeamStatus ? { liveSeamStatus } : {}),
    timingsMs: timings,
  }
  return { report, assertions }
}

// ---------------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------------

export interface CliOptions { mode: 'diagnose' | 'replay'; db?: string; runId?: string; reposDir?: string; origins?: string[]; seams?: string; out?: string; noFail: boolean }

export function parseArgs(argv: readonly string[]): CliOptions {
  const opts: Partial<CliOptions> & { noFail: boolean } = { noFail: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!, next = (): string => { const v = argv[++i]; if (v === undefined || v.startsWith('--')) throw new Error(`${a} requires a value`); return v }
    if (a === '--mode') { const m = next(); if (m !== 'diagnose' && m !== 'replay') throw new Error(`unknown --mode ${m}`); opts.mode = m }
    else if (a === '--db') opts.db = next()
    else if (a === '--run-id') opts.runId = next()
    else if (a === '--repos-dir') opts.reposDir = next()
    else if (a === '--origins') opts.origins = next().split(',').map(s => s.trim()).filter(Boolean)
    else if (a === '--seams') opts.seams = next()
    else if (a === '--out') opts.out = next()
    else if (a === '--no-fail') opts.noFail = true
    else if (a === '-h' || a === '--help') throw new Error('help')
    else throw new Error(`unknown argument ${a}`)
  }
  if (!opts.mode) throw new Error('--mode diagnose|replay is required')
  if (opts.mode === 'diagnose' && !opts.db) throw new Error('--mode diagnose requires --db')
  if (opts.mode === 'replay' && !opts.reposDir) throw new Error('--mode replay requires --repos-dir')
  if (opts.mode === 'replay' && !opts.db && (!opts.origins || opts.origins.length === 0)) throw new Error('--mode replay requires --db or --origins')
  return opts as CliOptions
}

function finalize(mode: 'diagnose' | 'replay', startedAt: number, body: Record<string, unknown>, assertions: readonly SeamAssertion[]): HarnessReport {
  const failed = assertions.filter(a => a.status === 'failed'), hardFailed = failed.filter(a => a.severity === 'hard')
  return {
    tool: 'v9-replay-dogfood-trajectories', version: HARNESS_VERSION, mode, elapsedMs: Math.round(performance.now() - startedAt),
    passed: hardFailed.length === 0,
    summary: { passed: assertions.filter(a => a.status === 'passed').length, failed: failed.length, skipped: assertions.filter(a => a.status === 'skipped').length, hardFailed: hardFailed.length },
    assertions, ...body,
  }
}

export async function runHarness(opts: CliOptions): Promise<HarnessReport> {
  const startedAt = performance.now()
  const meta = opts.db ? readRunMetadata(resolve(opts.db), opts.runId) : undefined
  if (opts.mode === 'diagnose') {
    const { report, assertions } = buildSeamFunnel(meta!)
    return finalize('diagnose', startedAt, report, assertions)
  }
  let seamProbes: SeamProbe[] = []
  if (opts.seams) {
    seamProbes = parseSeamProbes(JSON.parse(readFileSync(resolve(opts.seams), 'utf8')))
  }
  const allowedOrigins = opts.origins && opts.origins.length > 0 ? opts.origins : meta?.approvedOrigins ?? []
  const liveRoutes = meta?.endpoints.map(e => ({ origin: e.origin, pathTemplate: e.pathTemplate })) ?? []
  const { report, assertions } = await runReplay({ reposDir: opts.reposDir!, allowedOrigins, liveRoutes, seamProbes, ...(meta ? { liveRun: meta } : {}) })
  return finalize('replay', startedAt, { ...(meta ? { run: { runId: meta.runId, status: meta.status } } : {}), ...report }, assertions)
}

const USAGE = [
  'Usage:',
  '  node scripts/v9-replay-dogfood-trajectories.ts --mode diagnose --db <kovo.sqlite> [--run-id <uuid>] [--out <path>.json] [--no-fail]',
  '  node scripts/v9-replay-dogfood-trajectories.ts --mode replay --repos-dir <dir> (--db <kovo.sqlite> [--run-id <uuid>] | --origins <o1,o2>)',
  '       [--seams <seams.json>] [--out <path>.json] [--no-fail]',
].join('\n')

export async function main(argv: readonly string[]): Promise<number> {
  let opts: CliOptions
  try { opts = parseArgs(argv) } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    process.stderr.write(`${msg === 'help' ? '' : `v9-replay: ${msg}\n`}${USAGE}\n`)
    return msg === 'help' ? 0 : 2
  }
  let report: HarnessReport
  try { report = await runHarness(opts) } catch (err) {
    process.stderr.write(`v9-replay: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const json = `${JSON.stringify(report, null, 2)}\n`
  if (opts.out) {
    writeFileSync(resolve(opts.out), json)
    process.stdout.write(`v9-replay: ${report.mode} ${report.passed ? 'PASS' : 'FAIL'} (${report.summary.passed} passed, ${report.summary.failed} failed [${report.summary.hardFailed} hard], ${report.summary.skipped} skipped) in ${report.elapsedMs}ms -> ${opts.out}\n`)
  } else {
    process.stdout.write(json)
  }
  return report.passed || opts.noFail ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code }, err => { process.stderr.write(`v9-replay: ${String(err)}\n`); process.exitCode = 2 })
}
