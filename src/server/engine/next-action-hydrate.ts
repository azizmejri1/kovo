/**
 * V10 General Next.js App Router Server Action Discovery & Body/Secondary-FK Hydration (`layer: v9`).
 * Zero app-specific heuristics, zero dev-only deps, static regexes only.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { extname, join, relative, sep } from 'node:path'
import { materializeAppRouterRoute, type ChunkMapTruncationSink } from '../discovery/nextjs-server-actions.ts'
import { DISCOVERY_PARSE_CEILINGS, resolveNextChunkFetchBudget } from '../run-safety-budgets.ts'
import type { PersonaObjectEntry } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'

export interface ExtractedServerActionRef { readonly actionId: string; readonly actionName: string }
export type ServerActionParamKind = 'object' | 'positional' | 'none'
export interface ServerActionPositionalParam { readonly name: string; readonly isObject: boolean; readonly objectFields?: readonly string[] }
export interface ServerActionParamShape {
  readonly actionName: string; readonly file: string; readonly paramKind: ServerActionParamKind
  readonly paramNames: readonly string[]; readonly positionalParams?: readonly ServerActionPositionalParam[]
  readonly fkFields: readonly string[]; readonly stringFields: readonly string[]
  readonly isMutating: boolean; readonly inferredPagePath?: string
  /** Parameterized App Router page template (`/:envId/settings`) for actions colocated under `[param]` segments. */
  readonly inferredPageTemplate?: string
}
export interface HydrateServerActionBodyOptions {
  readonly canary?: string; readonly overrideFk?: { readonly field: string; readonly value: string }; readonly mode?: 'secondary_fk' | 'intra_rbac'
}
export interface HydratedServerActionBody {
  readonly body: string; readonly secondaryFkField?: string; readonly victimEntityKind?: string; readonly victimFkId?: string
}

/** Run-level chunk fetch ceiling across every Next.js page of a sweep. */
export const MAX_NEXT_CHUNK_FETCHES = resolveNextChunkFetchBudget()
/** Structured `v10.matrix_sweep.truncation` sink for the Next.js chunk ceilings (HTML scan, per-page and per-run budgets). */
export type NextChunkTruncationSink = ChunkMapTruncationSink
type MatrixEventSink = (kind: string, message: string, detail: Record<string, unknown>) => void
export const nextChunkTruncationSink = (onEvent?: MatrixEventSink): NextChunkTruncationSink =>
  (category, cap, observed) => onEvent?.('v10.matrix_sweep.truncation', `Matrix sweep ${category} capped at ${cap}`, { category, cap, observed })
/**
 * Deduplicated `(page, chunk)` fetch plan across every Next.js page of a sweep, bounded by the run-level
 * {@link MAX_NEXT_CHUNK_FETCHES} ceiling; every ceiling hit (HTML scan, per-page, per-run) is reported to `onTruncate`.
 */
export function planNextChunkFetches<P extends { readonly html: string; readonly origin: string }>(
  pages: readonly P[], onTruncate?: NextChunkTruncationSink,
): Array<{ readonly page: P; readonly chunkPath: string }> {
  const plan: Array<{ readonly page: P; readonly chunkPath: string }> = [], seen = new Set<string>()
  for (const page of pages) for (const chunkPath of extractNextChunkUrlsFromHtml(page.html, page.origin, onTruncate)) {
    const key = `${page.origin} ${chunkPath}`; if (seen.has(key)) continue
    if (plan.length >= MAX_NEXT_CHUNK_FETCHES) {
      onTruncate?.('next_chunk_fetches_per_run', MAX_NEXT_CHUNK_FETCHES, plan.length + 1); return plan
    }
    seen.add(key); plan.push({ page, chunkPath })
  }
  return plan
}
const MAX_JS_SCAN_CHARS = 2_000_000, MAX_EXTRACTED_REFS = 128, MAX_REPO_FILES_SCAN = 2_500, MAX_SERVER_FILE_BYTES = 131_072, MAX_CALL_ARG_WINDOW = 420
const HEX_ACTION_ID_RE = /^[0-9a-f]{40,42}$/i, JS_IDENT_RE = /^[A-Za-z_$][\w$]{0,127}$/
const SERVER_REF_TOKEN_RE = /\b(createServerReference|registerServerReference)\b/g
// NAH-1: chunk URLs are found by a linear token scan (split on delimiters, then indexOf) — never an unbounded
// backtracking regex, which went quadratic on adversarial `/_next/static/chunks/` repetitions.
const CHUNK_TOKEN_SPLIT_RE = /["'`<>\\\s]+/, CHUNK_MARKER = '/_next/static/chunks/'
const VENDOR_CHUNK_RE = /\/_next\/static\/chunks\/(?:webpack|framework|main(?:-app)?|polyfills|turbopack|vendors?|react|next(?:-devtools)?)[-.]/i
const CHUNK_APP_ROUTE_RE = /\/_next\/static\/chunks\/app\/(.+?)\/(?:page|layout)-[A-Za-z0-9_-]+\.js$/i
const USE_SERVER_DIRECTIVE_RE = /^\s*(?:\/\*[\s\S]*?\*\/|\/\/[^\n]*\n|\s)*["']use server["']/
const SOURCE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs'])
const SKIP_DIRS = new Set(['node_modules', '.git', '.next', 'dist', 'build', 'coverage', 'out', '.turbo', 'tests', '__tests__', 'benchmarks'])
const EXPORT_FN_RE = /export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>{]*>)?\s*\(/g
const EXPORT_ARROW_RE = /export\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(/g
const EXPORT_CONST_HEAD_RE = /export\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*([A-Za-z_$][\w$]*)/g
const SCHEMA_LINK_NAMES: ReadonlySet<string> = new Set(['schema', 'inputSchema', 'input'])
const MAX_WRAPPER_CHAIN_LINKS = 8 // kovo-cap: physical:SAFE_ACTION_WRAPPER_CHAIN_PARSE
const MAX_WRAPPER_LINK_ARGS = 4_096 // kovo-cap: physical:SAFE_ACTION_WRAPPER_CHAIN_PARSE
const MUTATING_PREFIX_RE = /^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove|destroy|assign|invite|transfer|revoke|rotate|enable|disable|toggle|archive|restore|move|copy|duplicate|clone|link|unlink|attach|detach|grant|promote|demote|save|submit|publish|unpublish|reset|regenerate)/i
const MUTATING_INNER_RE = /(?:Create|Update|Delete|Remove|Assign|Invite|Transfer|Revoke|Rotate|Attach|Detach)/
const READ_PREFIX_RE = /^(?:get|fetch|load|read|list|find|check|verify|search|count|has|is)[A-Z]/
const AUTH_SKIP_RE = /(?:^|_)(?:login|logout|signin|signout|signup|register|resetpassword|forgotpassword|verifyemail|oauth|callback|csrf|health)(?:$|_)/i
const NON_PAGE_ROUTE_RE = /^\/(?:api|v\d+|graphql|gql|metadata|trpc|rest|_next|auth|login|logout|signin|signup)(?:\/|$)/i
const ROUTE_PARAM_RE = /(?::[A-Za-z_]|\[|\{)/
const PRIMARY_ID_NORM = new Set(['id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])
const SECONDARY_FK_PRIORITY: ReadonlyArray<readonly [string, string]> = [
  ['environment', 'environmentId'], ['project', 'projectId'], ['team', 'teamId'], ['workspace', 'workspaceId'],
  ['organization', 'organizationId'], ['folder', 'folderId'], ['document', 'documentId'],
  ['account', 'accountId'], ['company', 'companyId'], ['space', 'spaceId'], ['channel', 'channelId'],
  ['group', 'groupId'], ['member', 'memberId'], ['tenant', 'tenantId'],
]
const FK_NORM_TO_ENTITY = new Map<string, string>([
  ...SECONDARY_FK_PRIORITY.map(([e, f]) => [f.toLowerCase(), e] as const),
  ['orgid', 'organization'], ['organisationid', 'organization'], ['envid', 'environment'], ['projid', 'project'],
  ['prjid', 'project'], ['wsid', 'workspace'], ['docid', 'document'], ['acctid', 'account'],
])
const ENTITY_ALIASES: Readonly<Record<string, string>> = {
  org: 'organization', organisation: 'organization', env: 'environment', proj: 'project', prj: 'project',
  doc: 'document', ws: 'workspace', acct: 'account', tm: 'team', fld: 'folder',
}
/** Structural foreign-key field shape (`<entity>Id`, `<entity>_id`, `<entity>ID`): any schema field naming another entity. */
const STRUCTURAL_FK_RE = /^[A-Za-z][A-Za-z0-9]{1,63}?(?:Id|_id|ID|_ID)$/

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const singularize = (raw: string): string => {
  const s = raw.trim().toLowerCase().replace(/[^a-z0-9]/g, '')
  if (!s) return ''; if (s === 'people') return 'person'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  return s.endsWith('ses') && s.length > 4 ? s.slice(0, -2) : (s.endsWith('s') && !s.endsWith('ss') && s.length > 3 ? s.slice(0, -1) : s)
}
const canonicalEntity = (raw: string): string => ENTITY_ALIASES[singularize(raw)] ?? singularize(raw)
export const isSecondaryFkName = (raw: string): boolean => {
  const n = normKey(raw)
  return FK_NORM_TO_ENTITY.has(n) || (!PRIMARY_ID_NORM.has(n) && STRUCTURAL_FK_RE.test(raw.trim()))
}
export const entityForFkName = (raw: string): string => FK_NORM_TO_ENTITY.get(normKey(raw)) ?? canonicalEntity(raw.replace(/_?id$/i, ''))
export const isMutatingActionName = (name: string): boolean => { const n = name.trim(); return Boolean(n && !AUTH_SKIP_RE.test(n) && !READ_PREFIX_RE.test(n) && (MUTATING_PREFIX_RE.test(n) || MUTATING_INNER_RE.test(n))) }
export const inferActionChildResource = (name: string): string => canonicalEntity(name.trim().replace(/^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove|destroy|assign|invite|transfer|revoke|rotate|generate)/i, '').replace(/(?:ServerAction|Action|Mutation|Handler)$/i, ''))
function readBalancedGroup(src: string, openIdx: number, openChar: string, closeChar: string, maxChars: number): string | null {
  if (src[openIdx] !== openChar) return null
  let depth = 0, quote: string | null = null
  for (let i = openIdx, limit = Math.min(src.length, openIdx + maxChars); i < limit; i += 1) {
    const ch = src[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = null; continue }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if (ch === openChar) depth += 1
    else if (ch === closeChar && --depth === 0) return src.slice(openIdx + 1, i)
  }
  return null
}
function splitTopLevelCommas(text: string): string[] {
  const out: string[] = []; let p = 0, b = 0, k = 0, a = 0, quote: string | null = null, start = 0
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = null; continue }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if (ch === '(') p += 1; else if (ch === ')') p = Math.max(0, p - 1)
    else if (ch === '{') b += 1; else if (ch === '}') b = Math.max(0, b - 1)
    else if (ch === '[') k += 1; else if (ch === ']') k = Math.max(0, k - 1)
    else if (ch === '<') a += 1; else if (ch === '>' && text[i - 1] !== '=') a = Math.max(0, a - 1)
    else if (ch === ',' && p === 0 && b === 0 && k === 0 && a === 0) { out.push(text.slice(start, i).trim()); start = i + 1 }
  }
  const tail = text.slice(start).trim(); if (tail) out.push(tail)
  return out
}
function unquoteStringLiteral(raw: string): string | null {
  const t = raw.trim(); if (t.length < 2) return null
  const q = t[0]!; if ((q !== '"' && q !== "'") || t[t.length - 1] !== q) return null
  const inner = t.slice(1, -1); return inner.includes(q) && !inner.includes(`\\${q}`) ? null : inner.replace(/\\(["'])/g, '$1')
}

/** Extract Next.js Server Action `{ actionId, actionName }` pairs from client JS chunks (webpack/turbopack). */
export function extractServerActionRefsFromJs(jsSource: string): ExtractedServerActionRef[] {
  if (!jsSource || (!jsSource.includes('createServerReference') && !jsSource.includes('registerServerReference'))) return []
  const src = jsSource.length > MAX_JS_SCAN_CHARS ? jsSource.slice(0, MAX_JS_SCAN_CHARS) : jsSource
  const out: ExtractedServerActionRef[] = [], seen = new Set<string>()
  SERVER_REF_TOKEN_RE.lastIndex = 0
  for (let m = SERVER_REF_TOKEN_RE.exec(src); m && out.length < MAX_EXTRACTED_REFS; m = SERVER_REF_TOKEN_RE.exec(src)) {
    let idx = m.index + m[1]!.length
    while (idx < src.length && /\s/.test(src[idx]!)) idx += 1
    if (src[idx] === ')') { idx += 1; while (idx < src.length && /\s/.test(src[idx]!)) idx += 1 }
    const inner = src[idx] === '(' ? readBalancedGroup(src, idx, '(', ')', MAX_CALL_ARG_WINDOW) : null
    if (!inner) continue
    const args = splitTopLevelCommas(inner); if (args.length < 2) continue
    let actionId: string | null = null, actionName: string | null = null
    if (m[1] === 'createServerReference') {
      const first = unquoteStringLiteral(args[0]!); if (first && HEX_ACTION_ID_RE.test(first)) actionId = first.toLowerCase()
      for (let i = args.length - 1; i >= 1; i -= 1) { const s = unquoteStringLiteral(args[i]!); if (s && JS_IDENT_RE.test(s)) { actionName = s; break } }
    } else {
      for (const arg of args) { const s = unquoteStringLiteral(arg); if (!s) continue; if (!actionId && HEX_ACTION_ID_RE.test(s)) actionId = s.toLowerCase(); else if (actionId && !actionName && JS_IDENT_RE.test(s)) { actionName = s; break } }
    }
    if (actionId && actionName && !seen.has(actionId)) { seen.add(actionId); out.push({ actionId, actionName }) }
  }
  return out
}

/**
 * O(n) equivalent of `(?:https?://[^delims]+)?/_next/static/chunks/[^delims]+\.js(?:\?[^delims]*)?` (case-insensitive):
 * within one delimiter-free token the greedy match runs from the earliest scheme (or marker) to the token's last
 * `.js`, plus the whole remainder when a `?` query follows it.
 */
export function scanChunkUrlTokens(scan: string): string[] {
  const out: string[] = []
  for (const token of scan.split(CHUNK_TOKEN_SPLIT_RE)) {
    if (token.length <= CHUNK_MARKER.length) continue
    const lower = token.toLowerCase(), marker = lower.indexOf(CHUNK_MARKER)
    if (marker < 0) continue
    const jsAt = lower.lastIndexOf('.js')
    if (jsAt < marker + CHUNK_MARKER.length + 1) continue
    let start = marker
    for (const scheme of ['http://', 'https://']) {
      const at = lower.indexOf(scheme)
      if (at >= 0 && at + scheme.length < marker && at < start) start = at
    }
    const end = token.charAt(jsAt + 3) === '?' ? token.length : jsAt + 3
    out.push(token.slice(start, end))
  }
  return out
}

/** Extract same-origin app-relevant `/_next/static/chunks/*.js` paths from Next.js HTML (bounded & prioritized). */
export function extractNextChunkUrlsFromHtml(html: string, baseOrigin: string, onTruncate?: NextChunkTruncationSink): string[] {
  if (!html || !html.includes('/_next/static/chunks/')) return []
  const scanCap = DISCOVERY_PARSE_CEILINGS.nextHtmlChunkScanChars
  if (html.length > scanCap) onTruncate?.('next_html_chunk_scan', scanCap, html.length)
  const normBase = baseOrigin.trim().toLowerCase().replace(/\/+$/, ''), scan = html.slice(0, scanCap)
  const appChunks: string[] = [], otherChunks: string[] = [], seen = new Set<string>()
  for (const raw of scanChunkUrlTokens(scan)) {
    let pathOnly = raw
    if (/^https?:\/\//i.test(pathOnly)) { try { const u = new URL(pathOnly); if (u.origin.toLowerCase() !== normBase) continue; pathOnly = `${u.pathname}${u.search}` } catch { continue } }
    const cleanPath = pathOnly.split('?')[0] ?? pathOnly
    if (!cleanPath.startsWith('/_next/static/chunks/') || seen.has(cleanPath)) continue
    if (VENDOR_CHUNK_RE.test(cleanPath) && !cleanPath.includes('/chunks/app/')) continue
    seen.add(cleanPath); (cleanPath.includes('/chunks/app/') ? appChunks : otherChunks).push(cleanPath)
  }
  const ordered = [...appChunks, ...otherChunks], budget = resolveNextChunkFetchBudget(ordered.length)
  if (ordered.length > budget) onTruncate?.('next_chunk_fetch_budget', budget, ordered.length)
  return ordered.slice(0, budget)
}

/**
 * Infer a static Next.js App Router page path from a chunk URL (`/chunks/app/dashboard/page-x.js` -> `/dashboard`).
 * A chunk under a dynamic `[param]` segment has no static path: `null`, so callers keep the concrete page URL that
 * loaded it (dropping the segment would POST the action to a different page).
 */
export function inferPagePathFromChunkUrl(chunkPath: string): string | null {
  const m = CHUNK_APP_ROUTE_RE.exec(chunkPath.split('?')[0] ?? chunkPath); if (!m) return null
  const raw = m[1]!.split('/').map(s => { try { return decodeURIComponent(s) } catch { return s } })
  if (raw.some(s => s.startsWith('['))) return null
  const segs = raw.filter(s => s && !s.startsWith('(') && !s.startsWith('@'))
  return segs.length > 0 ? `/${segs.join('/')}` : null
}

/** Resolve the POST page route for a Server Action using action metadata, repo shape, or non-API POST page routes. */
export function resolveNextActionPagePath(
  action: Pick<RuntimeServerAction, 'pagePath' | 'pageRoute'>, shape: ServerActionParamShape | undefined, routes: readonly GridRoute[],
  ids: readonly PersonaObjectEntry[],
): string {
  const raw = (action.pagePath ?? action.pageRoute ?? '').trim()
  // `:param` / `[param]` page templates are materialized from persona-ledger ids; an unbound template is never POSTed.
  const concrete = (route: string): string | undefined => (ROUTE_PARAM_RE.test(route) ? materializeAppRouterRoute(route, { ids }) : route)
  const rawPath = raw && raw !== '/' ? concrete(raw.startsWith('/') ? raw : `/${raw}`) : undefined
  if (rawPath) return rawPath
  if (shape?.inferredPagePath && shape.inferredPagePath !== '/') return shape.inferredPagePath
  const fromTemplate = shape?.inferredPageTemplate ? concrete(shape.inferredPageTemplate) : undefined
  if (fromTemplate) return fromTemplate
  return routes.find(r => !r.isAuthInfra && r.method.toUpperCase() === 'POST' && r.pathTemplate.startsWith('/') && r.pathTemplate !== '/' && !NON_PAGE_ROUTE_RE.test(r.pathTemplate) && !ROUTE_PARAM_RE.test(r.pathTemplate))?.pathTemplate ?? '/'
}

/** App Router page of a colocated `"use server"` file: a static path, or a `:param` template under `[param]` segments. */
function inferPageFromRelFile(relFile: string): { path?: string; template?: string } {
  const norm = relFile.split(sep).join('/'), idx = norm.search(/(?:^|\/)app\//); if (idx < 0) return {}
  const segs = norm.slice(idx).replace(/^\/?app\//, '').split('/').slice(0, -1)
    .filter(s => s && !s.startsWith('(') && !s.startsWith('@') && !s.startsWith('_'))
  if (segs.length === 0) return {}
  if (!segs.some(s => s.startsWith('['))) return { path: `/${segs.join('/')}` }
  if (segs.some(s => s.startsWith('[['))) return {}
  return { template: `/${segs.map(s => (s.startsWith('[') ? `:${s.replace(/^\[(?:\.\.\.)?/, '').replace(/\]$/, '')}` : s)).join('/')}` }
}
function extractObjectKeysFromBlock(block: string): string[] {
  const keys: string[] = [], seen = new Set<string>()
  for (const part of splitTopLevelCommas(block.replace(/[;\r\n]+/g, ','))) {
    const m = /^\s*(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*(?:\??\s*:|=|\s*$)/.exec(part)
    if (m && !seen.has(m[1]!)) { seen.add(m[1]!); keys.push(m[1]!) }
  }
  return keys
}
function collectNamedObjectDefs(src: string): Map<string, string[]> {
  const defs = new Map<string, string[]>()
  for (const re of [/\b(?:interface|type)\s+([A-Za-z_$][\w$]*)\s*(?:=\s*)?\{/g, /\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*z\.(?:object|strictObject|looseObject)\s*\(\s*\{/g]) {
    for (const m of src.matchAll(re)) { const b = readBalancedGroup(src, m.index! + m[0].length - 1, '{', '}', 2_048); if (b) defs.set(m[1]!, extractObjectKeysFromBlock(b)) }
  }
  for (const m of src.matchAll(/\btype\s+([A-Za-z_$][\w$]*)\s*=\s*z\.infer<\s*typeof\s+([A-Za-z_$][\w$]*)\s*>/g)) { const t = defs.get(m[2]!); if (t) defs.set(m[1]!, t) }
  return defs
}

function parseParamSpec(raw: string, defs: ReadonlyMap<string, string[]>, bodySnippet: string): ServerActionPositionalParam | null {
  const trimmed = raw.trim().replace(/^\.\.\./, ''); if (!trimmed) return null
  if (trimmed.startsWith('{')) return { name: 'input', isObject: true, objectFields: extractObjectKeysFromBlock(readBalancedGroup(trimmed, 0, '{', '}', 1_024) ?? '') }
  const colonIdx = trimmed.indexOf(':'), eqIdx = trimmed.indexOf('=')
  const name = trimmed.slice(0, colonIdx >= 0 ? colonIdx : eqIdx >= 0 ? eqIdx : trimmed.length).replace(/\?$/, '').trim()
  if (!JS_IDENT_RE.test(name)) return null
  const typePart = colonIdx >= 0 ? trimmed.slice(colonIdx + 1, eqIdx > colonIdx ? eqIdx : undefined).trim() : ''
  if (typePart.startsWith('{')) return { name, isObject: true, objectFields: extractObjectKeysFromBlock(readBalancedGroup(typePart, 0, '{', '}', 1_024) ?? '') }
  const typeIdent = /^([A-Za-z_$][\w$]*)/.exec(typePart)?.[1]
  if (typeIdent && defs.has(typeIdent)) return { name, isObject: true, objectFields: defs.get(typeIdent)! }
  const propSet = new Set<string>(), destrIdx = bodySnippet.indexOf(`= ${name}`)
  if (destrIdx > 0) {
    const before = bodySnippet.slice(Math.max(0, destrIdx - 240), destrIdx), open = before.lastIndexOf('{')
    for (const k of extractObjectKeysFromBlock((open >= 0 ? readBalancedGroup(before, open, '{', '}', 240) : null) ?? '')) propSet.add(k)
  }
  for (let pfx = `${name}.`, idx = bodySnippet.indexOf(pfx); idx >= 0 && propSet.size < 24; idx = bodySnippet.indexOf(pfx, idx + pfx.length)) {
    const pm = /^([A-Za-z_$][\w$]*)/.exec(bodySnippet.slice(idx + pfx.length, idx + pfx.length + 64))
    if (pm && pm[1] !== 'length' && pm[1] !== 'trim' && pm[1] !== 'toLowerCase') propSet.add(pm[1]!)
  }
  return propSet.size > 0 && !isSecondaryFkName(name) && !PRIMARY_ID_NORM.has(normKey(name)) ? { name, isObject: true, objectFields: [...propSet] } : { name, isObject: false }
}

/**
 * Walk a safe-action client wrapper chain (`client.metadata({...}).schema(z.object({...})).action(...)`, any order,
 * multi-line) from just after its root identifier; returns the `.schema/.inputSchema/.input(...)` argument text.
 */
function wrappedActionSchemaArg(src: string, from: number): string | undefined {
  let i = from
  for (let link = 0; link < MAX_WRAPPER_CHAIN_LINKS; link += 1) {
    while (i < src.length && /\s/.test(src[i]!)) i += 1
    if (src[i] === '(') {
      const g = readBalancedGroup(src, i, '(', ')', MAX_WRAPPER_LINK_ARGS); if (g === null) return undefined
      i += g.length + 2; continue
    }
    if (src[i] !== '.') return undefined
    i += 1; while (i < src.length && /\s/.test(src[i]!)) i += 1
    const name = /^[A-Za-z_$][\w$]*/.exec(src.slice(i, i + 64))?.[0]; if (!name) return undefined
    i += name.length; while (i < src.length && /\s/.test(src[i]!)) i += 1
    if (src[i] !== '(') continue
    const args = readBalancedGroup(src, i, '(', ')', MAX_WRAPPER_LINK_ARGS); if (args === null) return undefined
    if (SCHEMA_LINK_NAMES.has(name)) return args.trim() || undefined
    i += args.length + 2
  }
  return undefined
}

function parseServerActionShapesFromSource(src: string, relFile: string): ServerActionParamShape[] {
  if (!USE_SERVER_DIRECTIVE_RE.test(src)) return []
  const defs = collectNamedObjectDefs(src), page = inferPageFromRelFile(relFile)
  const out: ServerActionParamShape[] = [], seen = new Set<string>()
  const pushShape = (actionName: string, params: readonly ServerActionPositionalParam[]): void => {
    if (!actionName || seen.has(actionName)) return; seen.add(actionName)
    const paramKind: ServerActionParamKind = params.length === 0 ? 'none' : (params.length === 1 && params[0]!.isObject) ? 'object' : 'positional'
    const paramNames = paramKind === 'object' ? [...(params[0]!.objectFields ?? [])] : params.flatMap(p => (p.isObject && p.objectFields?.length ? [p.name, ...p.objectFields] : [p.name]))
    const allFields = paramKind === 'object' ? paramNames : params.flatMap(p => (p.isObject ? (p.objectFields ?? []) : [p.name]))
    out.push({ actionName, file: relFile, paramKind, paramNames, ...(paramKind === 'positional' ? { positionalParams: params } : {}),
      fkFields: [...new Set(allFields.filter(isSecondaryFkName))],
      stringFields: [...new Set(allFields.filter(f => !isSecondaryFkName(f) && !PRIMARY_ID_NORM.has(normKey(f))))],
      isMutating: isMutatingActionName(actionName),
      ...(page.path ? { inferredPagePath: page.path } : {}), ...(page.template ? { inferredPageTemplate: page.template } : {}) })
  }
  for (const re of [EXPORT_FN_RE, EXPORT_ARROW_RE]) {
    re.lastIndex = 0
    for (let m = re.exec(src); m; m = re.exec(src)) {
      const openParen = m.index + m[0].length - 1, paramBlock = readBalancedGroup(src, openParen, '(', ')', 2_048); if (paramBlock === null) continue
      const bodySnippet = src.slice(openParen + paramBlock.length + 2, openParen + paramBlock.length + 1_200)
      pushShape(m[1]!, splitTopLevelCommas(paramBlock).map(p => parseParamSpec(p, defs, bodySnippet)).filter((p): p is ServerActionPositionalParam => p !== null))
    }
  }
  EXPORT_CONST_HEAD_RE.lastIndex = 0
  for (let m = EXPORT_CONST_HEAD_RE.exec(src); m; m = EXPORT_CONST_HEAD_RE.exec(src)) {
    if (seen.has(m[1]!)) continue
    const schemaArg = wrappedActionSchemaArg(src, m.index + m[0].length); if (!schemaArg) continue
    const inlineObj = schemaArg.match(/z\.(?:object|strictObject|looseObject)\s*\(\s*\{/)
    const blk = inlineObj ? readBalancedGroup(schemaArg, inlineObj.index! + inlineObj[0].length - 1, '{', '}', 2_048) : null
    // Named schema (`ZInput`), optionally composed (`ZInput.extend({ ... })` / `.merge(...)`): base keys + inline keys.
    const baseKeys = defs.get(/^([A-Za-z_$][\w$]*)/.exec(schemaArg)?.[1] ?? '') ?? []
    const extendAt = inlineObj ? -1 : schemaArg.search(/\.(?:extend|merge)\s*\(\s*\{/)
    const extBlock = extendAt >= 0 ? readBalancedGroup(schemaArg, schemaArg.indexOf('{', extendAt), '{', '}', 2_048) : null
    const extKeys = extBlock ? extractObjectKeysFromBlock(extBlock) : []
    const keys = blk ? extractObjectKeysFromBlock(blk) : [...new Set([...baseKeys, ...extKeys])]
    if (keys.length > 0) pushShape(m[1]!, [{ name: 'input', isObject: true, objectFields: keys }])
  }
  return out
}

/** Scan `"use server"` TS/JS files in `repoDir` to extract exported Server Action parameter shapes. */
export function extractServerActionParamShapesFromRepo(repoDir: string): ServerActionParamShape[] {
  if (!repoDir || !existsSync(repoDir)) return []
  const shapes: ServerActionParamShape[] = []; let scanned = 0
  const walk = (dir: string): void => {
    if (scanned >= MAX_REPO_FILES_SCAN) return
    let entries; try { entries = readdirSync(dir, { withFileTypes: true }) } catch { return }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const e of entries) {
      if (scanned >= MAX_REPO_FILES_SCAN || e.isSymbolicLink()) continue
      const full = join(dir, e.name)
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full); continue }
      if (!e.isFile() || !SOURCE_EXTS.has(extname(e.name).toLowerCase()) || e.name.endsWith('.d.ts')) continue
      scanned += 1
      try { const st = statSync(full); if (st.size === 0 || st.size > MAX_SERVER_FILE_BYTES) continue; const text = readFileSync(full, 'utf8'); if (text.includes('use server')) shapes.push(...parseServerActionShapesFromSource(text, relative(repoDir, full).split(sep).join('/'))) } catch { /* unreadable */ }
    }
  }
  walk(repoDir); return shapes
}

function pickEntryForField(fieldName: string, entries: readonly PersonaObjectEntry[]): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  const fNorm = normKey(fieldName), exact = entries.find(e => normKey(e.fieldName) === fNorm); if (exact) return exact
  const entity = entityForFkName(fieldName)
  return entity ? (entries.find(e => canonicalEntity(e.entityKind) === entity && PRIMARY_ID_NORM.has(normKey(e.fieldName))) ?? entries.find(e => canonicalEntity(e.entityKind) === entity || canonicalEntity(normKey(e.fieldName).replace(/id$/, '')) === entity)) : undefined
}
function placeholderForField(fieldName: string, canary?: string, mode?: 'secondary_fk' | 'intra_rbac'): unknown {
  const lower = fieldName.toLowerCase()
  if (canary && /(?:label|name|title|description|note|summary|text|message|slug|key|value)/i.test(lower)) return canary
  if (lower.includes('email')) return 'kovo-qa-probe@example.test'
  if (/(?:url|endpoint|webhook|callback)/i.test(lower)) return 'https://kovo-qa.example.test/webhook'
  if (lower.includes('role')) return mode === 'intra_rbac' ? 'owner' : 'member'
  if (lower.includes('label')) return canary ?? 'kovo_qa_key'
  return /^(?:is|has|can|enable|active)/i.test(fieldName) ? true : (/(?:count|limit|port|index|order|amount|price|quota)/i.test(lower) ? 1 : (canary ?? 'kovo_qa_probe'))
}
/** Synthesize an object-arg shape for black-box mutating Server Actions when no repo source is available. */
export function synthesizeBlackBoxActionShape(actionName: string, victimEntries: readonly PersonaObjectEntry[]): ServerActionParamShape | null {
  if (!isMutatingActionName(actionName) || victimEntries.length === 0) return null
  const childEntity = inferActionChildResource(actionName), lower = actionName.toLowerCase()
  let chosenFk: string | null = null
  for (const [parentEntity, defaultField] of [...SECONDARY_FK_PRIORITY].sort(([a], [b]) => (lower.includes(b) ? 1 : 0) - (lower.includes(a) ? 1 : 0))) {
    if (parentEntity === childEntity) continue
    const hit = pickEntryForField(defaultField, victimEntries)
    if (hit) { chosenFk = isSecondaryFkName(hit.fieldName) ? hit.fieldName : defaultField; break }
  }
  if (!chosenFk) return null
  const extra = /key|token|secret/i.test(actionName) ? ['label', 'name'] : /webhook/i.test(actionName) ? ['url', 'name'] : /invite|member/i.test(actionName) ? ['email', 'role'] : ['name', 'title']
  return { actionName, file: '<runtime>', paramKind: 'object', paramNames: [chosenFk, ...extra], fkFields: [chosenFk], stringFields: extra, isMutating: true }
}

/** Hydrate a valid Next.js Server Action JSON-array body (`[...]`), binding victim secondary-FKs & attacker primary IDs. */
export function hydrateServerActionBody(
  shape: ServerActionParamShape | null | undefined, victimEntries: readonly PersonaObjectEntry[],
  attackerEntries: readonly PersonaObjectEntry[] = [], opts?: HydrateServerActionBodyOptions,
): HydratedServerActionBody {
  const mode = opts?.mode ?? 'secondary_fk'
  let secondaryFkField = opts?.overrideFk?.field, victimFkId = opts?.overrideFk?.value
  let victimEntityKind = secondaryFkField ? entityForFkName(secondaryFkField) : undefined
  if (!secondaryFkField && shape) {
    for (const fk of shape.fkFields) { const hit = pickEntryForField(fk, victimEntries); if (hit) { secondaryFkField = fk; victimFkId = hit.resourceId; victimEntityKind = entityForFkName(fk) || canonicalEntity(hit.entityKind); break } }
  }
  const meta = { ...(secondaryFkField ? { secondaryFkField } : {}), ...(victimEntityKind ? { victimEntityKind } : {}), ...(victimFkId ? { victimFkId } : {}) }
  if (!shape || shape.paramKind === 'none') return secondaryFkField && victimFkId ? { body: JSON.stringify([{ [secondaryFkField]: victimFkId, label: opts?.canary ?? 'kovo_qa_key', name: opts?.canary ?? 'kovo_qa_probe' }]), ...meta } : { body: '[]' }
  const hydrateVal = (field: string): unknown => {
    if (secondaryFkField && victimFkId && normKey(field) === normKey(secondaryFkField)) return victimFkId
    if (PRIMARY_ID_NORM.has(normKey(field))) {
      const att = attackerEntries.find(e => PRIMARY_ID_NORM.has(normKey(e.fieldName))) ?? attackerEntries[0], vic = victimEntries.find(e => PRIMARY_ID_NORM.has(normKey(e.fieldName))) ?? victimEntries[0]
      return (secondaryFkField ? (att ?? vic) : (vic ?? att))?.resourceId ?? 'kovo_qa_id'
    }
    return isSecondaryFkName(field) ? ((pickEntryForField(field, victimEntries) ?? pickEntryForField(field, attackerEntries))?.resourceId ?? 'kovo_qa_id') : placeholderForField(field, opts?.canary, mode)
  }
  const ensureCanary = (obj: Record<string, unknown>): void => { if (opts?.canary && !Object.values(obj).some(v => typeof v === 'string' && v.includes(opts.canary!))) { if (!('label' in obj)) obj.label = opts.canary; if (!('name' in obj)) obj.name = opts.canary } }
  if (shape.paramKind === 'object') {
    const obj: Record<string, unknown> = {}; for (const f of shape.paramNames) obj[f] = hydrateVal(f)
    if (secondaryFkField && victimFkId && !(secondaryFkField in obj)) obj[secondaryFkField] = victimFkId
    ensureCanary(obj); return { body: JSON.stringify([obj]), ...meta }
  }
  const args: unknown[] = []; let canaryPlaced = false
  for (const p of shape.positionalParams ?? []) {
    if (p.isObject) { const obj: Record<string, unknown> = {}; for (const f of p.objectFields ?? []) obj[f] = hydrateVal(f); if (opts?.canary && !canaryPlaced) { ensureCanary(obj); canaryPlaced = true }; args.push(obj) }
    else { const v = hydrateVal(p.name); if (opts?.canary && typeof v === 'string' && v.includes(opts.canary)) canaryPlaced = true; args.push(v) }
  }
  if (opts?.canary && !canaryPlaced && args.length > 0) args.push({ label: opts.canary, name: opts.canary })
  return { body: JSON.stringify(args), ...meta }
}

/** Deduplicate and merge runtime/bundle-discovered Server Actions by normalized `actionId`. */
export function mergeServerActions(...lists: readonly (readonly RuntimeServerAction[] | undefined)[]): RuntimeServerAction[] {
  const byId = new Map<string, RuntimeServerAction>()
  for (const list of lists) for (const a of list ?? []) {
    const id = a.actionId.trim().toLowerCase(); if (!id) continue
    const ex = byId.get(id); if (!ex) { byId.set(id, a); continue }
    byId.set(id, {
      origin: ex.origin || a.origin, actionId: ex.actionId,
      ...(ex.exportName || a.exportName ? { exportName: ex.exportName || a.exportName } : {}),
      ...(ex.pagePath && ex.pagePath !== '/' ? { pagePath: ex.pagePath } : a.pagePath ? { pagePath: a.pagePath } : ex.pagePath ? { pagePath: ex.pagePath } : {}),
      ...(ex.pageRoute && ex.pageRoute !== '/' ? { pageRoute: ex.pageRoute } : a.pageRoute ? { pageRoute: a.pageRoute } : ex.pageRoute ? { pageRoute: ex.pageRoute } : {}),
    })
  }
  return [...byId.values()]
}

const routeBundleActions = new WeakMap<readonly GridRoute[], readonly RuntimeServerAction[]>()
const routeActionShapes = new WeakMap<readonly GridRoute[], readonly ServerActionParamShape[]>()
export const attachDiscoveredServerActions = (routes: readonly GridRoute[], actions: readonly RuntimeServerAction[]): void => { if (actions.length > 0) routeBundleActions.set(routes, mergeServerActions(routeBundleActions.get(routes), actions)) }
export const getDiscoveredServerActions = (routes: readonly GridRoute[]): readonly RuntimeServerAction[] => routeBundleActions.get(routes) ?? []
export const attachServerActionShapes = (routes: readonly GridRoute[], shapes: readonly ServerActionParamShape[]): void => { if (shapes.length > 0) routeActionShapes.set(routes, shapes) }
export const getServerActionShapes = (routes: readonly GridRoute[]): readonly ServerActionParamShape[] => routeActionShapes.get(routes) ?? []
