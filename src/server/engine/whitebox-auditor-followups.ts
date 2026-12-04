/**
 * White-box per-app auditor follow-up tools: the LLM maps ANY stack's routing / resolver / procedure entrypoints and
 * auth guards itself via `read_app_files` / `read_source` (jailed file windows) and `grep_source` (jailed literal
 * search) instead of the host shipping per-framework route parsers. v10: every call is jailed to the REPO ROOT (not the
 * app root) so imports into the app's workspace dependency closure (`../packages/trpc`, `libs/*`, Python sub-packages,
 * Go internal packages) and root-level shared code resolve; absolute paths, traversal outside the repo root, escaping
 * symlinks, secret / credential files (`.env*`, keys, PATs), and OTHER workspace units outside the app's dependency
 * closure (sibling apps are audited by their own shards) stay denied. Calls are bounded
 * per turn and replayed into the shard history as a paired assistant tool call + tool result so no provider ever sees
 * an orphaned tool call. Strictly defensive QA framing; zero raw `fetch()`.
 */
import { existsSync } from 'node:fs'
import { join, posix } from 'node:path'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'
import type { ContextMessage } from './context-fork.ts'
import type { InvestigatorAction } from './option7-coordinator.ts'
import { formatRepoBashToolResult, REPO_BASH_TOOL_NAME, repoBashPromptRule, toRepoBashRequest, type RepoBashExecutor, type RepoBashRequest } from './repo-bash.ts'
import { executeGrepSource, readJailedSourceWindow } from './source-tools.ts'
import { detectWorkspaceApps } from './workspace-apps.ts'
import { parseJsonTolerant, PLANNER_TOOL_NAME } from './whitebox-plan-json.ts'

export const READ_APP_FILES_TOOL_NAME = 'read_app_files'
export const GREP_SOURCE_TOOL_NAME = 'grep_source'
/** Source tools the auditor exposes on every non-final turn (each must be registered in `OPTION7_PI_TOOLS`). */
export const AUDITOR_FOLLOWUP_TOOL_NAMES: readonly string[] = [READ_APP_FILES_TOOL_NAME, 'read_source', GREP_SOURCE_TOOL_NAME]
export const MAX_FILES_PER_FOLLOWUP = 6
export const MAX_GREPS_PER_FOLLOWUP = 4
export const MAX_REPO_BASH_PER_FOLLOWUP = 4
/** Static routes at or below this count are only a seed hint: the LLM must map real entrypoints from source. */
export const SPARSE_STATIC_ROUTE_THRESHOLD = 5
const MAX_FOLLOWUP_RESPONSE_CHARS = 24_000, MAX_GREP_RESPONSE_CHARS = 6_000
const JAIL_ERROR_CODES: ReadonlySet<string> = new Set(['INVALID_PATH', 'PATH_NOT_FOUND', 'PATH_OUTSIDE_REPO', 'PATH_TRAVERSAL', 'SYMLINK_ESCAPE', 'SECRET_FILE', 'OUTSIDE_DEPENDENCY_CLOSURE'])

export interface FollowUpFileRequest { readonly path: string; readonly startLine?: number; readonly endLine?: number; readonly maxLines?: number }
export interface FollowUpGrepRequest { readonly query: string; readonly pathPrefix?: string; readonly maxMatches?: number }
export interface FollowUpRequests {
  readonly reads: readonly FollowUpFileRequest[]; readonly greps: readonly FollowUpGrepRequest[]
  /** Native `repo_bash` calls (only fulfilled when the shard was given a `repo_bash` executor). */
  readonly bashes?: readonly RepoBashRequest[]
}
export interface FulfilledFollowUps {
  /** Paired assistant tool call + tool result messages to append to the shard history. */
  readonly messages: readonly ContextMessage[]
  readonly filesRead: readonly string[]; readonly deniedPaths: readonly string[]; readonly grepQueries: number
}

const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
const finiteInt = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? Math.floor(v) : undefined)

/** Options for repo-root-jailed follow-ups (workspace unit roots are always unioned with the repo's detected layout). */
export interface FollowUpJailOptions {
  /** Known workspace unit / repo roots (apps AND packages); other units are readable only through `closureRoots`. */
  readonly workspaceUnitRoots?: readonly string[]
  /** Workspace packages this unit imports (its dependency closure): readable from this shard. */
  readonly closureRoots?: readonly string[]
}

const workspaceRootsMemo = new Map<string, readonly string[]>()
/** Workspace unit roots of `repoRoot` (memoized per run-sized LRU; `''` = single-unit repo, never a boundary). */
function detectedUnitRoots(repoRoot: string): readonly string[] {
  let roots = workspaceRootsMemo.get(repoRoot)
  if (!roots) {
    try { roots = detectWorkspaceApps(repoRoot).apps.map(a => a.relRoot).filter(r => r.length > 0) } catch { roots = [] }
    if (workspaceRootsMemo.size >= 64) workspaceRootsMemo.clear()
    workspaceRootsMemo.set(repoRoot, roots)
  }
  return roots
}

/** Repo root for an app shard: `appAbsRoot` minus its repo-relative `unitRelRoot` suffix. */
function repoRootOf(appAbsRoot: string, unitRelRoot: string): string {
  const norm = appAbsRoot.split('\\').join('/').replace(/\/+$/, '')
  return unitRelRoot && norm.endsWith(`/${unitRelRoot}`) ? norm.slice(0, norm.length - unitRelRoot.length - 1) || '/' : norm
}

type RepoRelResolution = { readonly rel: string } | { readonly deny: { readonly code: string; readonly message: string } }

/**
 * Resolve an LLM path citation to a repo-root-relative path: workspace-relative (`apps/web/src/x.ts`,
 * `packages/trpc/src/root.ts`), app-relative (`src/x.ts`), or an import-style `../` hop (`../packages/trpc`,
 * `../../libs/db`). Escapes above the repo root are denied; absolute paths fall through to the jail (denied there).
 */
export function resolveRepoRelPath(raw: string, unitRelRoot: string, repoRoot: string): RepoRelResolution {
  let rel = raw.trim().split('\\').join('/')
  while (rel.startsWith('./')) rel = rel.slice(2)
  if (rel === '.' || rel === '') return { rel: unitRelRoot }
  if (rel.startsWith('/') || (rel.length >= 2 && rel[1] === ':')) return { rel }
  const hasDotDot = rel.split('/').includes('..')
  if (!hasDotDot && unitRelRoot && (rel === unitRelRoot || rel.startsWith(`${unitRelRoot}/`))) return { rel }
  const appRel = posix.normalize(posix.join(unitRelRoot || '.', rel))
  const escapes = appRel === '..' || appRel.startsWith('../')
  let stripped = rel
  while (stripped.startsWith('../')) stripped = stripped.slice(3)
  const candidates = [
    ...(!escapes ? [appRel === '.' ? '' : appRel] : []),
    ...(rel.startsWith('../') && !stripped.split('/').includes('..') ? [stripped] : []),
    ...(!hasDotDot ? [rel] : []),
  ]
  for (const c of candidates) if (existsSync(join(repoRoot, c))) return { rel: c }
  // An escaping hop is only rescued by an existing workspace package (`../packages/trpc` -> `packages/trpc`).
  if (escapes) return { deny: { code: 'PATH_TRAVERSAL', message: `Path traversal above the repository root is forbidden: '${raw.slice(0, 80)}'.` } }
  return { rel: candidates[0] ?? rel }
}

const underRoot = (rel: string, root: string): boolean => root.length > 0 && (rel === root || rel.startsWith(`${root}/`))

interface JailPolicy { readonly unitRelRoot: string; readonly unitRoots: readonly string[]; readonly closure: readonly string[] }

function jailPolicy(repoRoot: string, unitRelRoot: string, opts: FollowUpJailOptions): JailPolicy {
  const unitRoots = [...new Set([...(opts.workspaceUnitRoots ?? []), ...detectedUnitRoots(repoRoot)])].filter(r => r.length > 0).sort((a, b) => b.length - a.length)
  return { unitRelRoot, unitRoots, closure: opts.closureRoots ?? [] }
}

/** Secret / credential files and other workspace units outside this app's dependency closure are never readable. */
function policyDenial(rel: string, p: JailPolicy): { code: string; message: string } | undefined {
  if (isSecretWorkspacePath(rel)) return { code: 'SECRET_FILE', message: 'Secret / credential files are never readable.' }
  const other = p.unitRoots.find(r => r !== p.unitRelRoot && !underRoot(p.unitRelRoot, r) && underRoot(rel, r))
  if (!other || p.closure.some(c => c === other || underRoot(rel, c))) return undefined
  return { code: 'OUTSIDE_DEPENDENCY_CLOSURE', message: `'${other}' is another workspace unit outside this app's dependency closure (sibling apps are audited by their own shards).` }
}

function parseFollowUpItem(raw: unknown): FollowUpFileRequest | null {
  if (typeof raw === 'string' && raw.trim().length > 0) return { path: raw.trim() }
  if (!isPlainRecord(raw)) return null
  const path = nonEmptyStr(raw.path) ?? nonEmptyStr(raw.file)
  if (!path) return null
  const startLine = finiteInt(raw.startLine), endLine = finiteInt(raw.endLine), maxLines = finiteInt(raw.maxLines)
  return { path, ...(startLine !== undefined ? { startLine } : {}), ...(endLine !== undefined ? { endLine } : {}), ...(maxLines !== undefined ? { maxLines } : {}) }
}

function parseGrepItem(raw: unknown): FollowUpGrepRequest | null {
  if (!isPlainRecord(raw)) return null
  const query = nonEmptyStr(raw.query) ?? nonEmptyStr(raw.pattern)
  if (!query) return null
  const pathPrefix = nonEmptyStr(raw.pathPrefix) ?? nonEmptyStr(raw.path), maxMatches = finiteInt(raw.maxMatches)
  return { query, ...(pathPrefix ? { pathPrefix } : {}), ...(maxMatches !== undefined ? { maxMatches } : {}) }
}

/** Collect bounded, de-duplicated read + grep follow-up requests from native tool calls or JSON-in-text fallbacks. */
export function extractFollowUpRequests(actions: readonly InvestigatorAction[]): FollowUpRequests {
  const reads: FollowUpFileRequest[] = [], greps: FollowUpGrepRequest[] = [], bashes: RepoBashRequest[] = [], seen = new Set<string>()
  const pushRead = (req: FollowUpFileRequest | null): void => {
    if (!req || reads.length >= MAX_FILES_PER_FOLLOWUP) return
    const key = `r|${req.path}|${req.startLine ?? ''}|${req.endLine ?? ''}`
    if (!seen.has(key)) { seen.add(key); reads.push(req) }
  }
  const pushGrep = (req: FollowUpGrepRequest | null): void => {
    if (!req || greps.length >= MAX_GREPS_PER_FOLLOWUP) return
    const key = `g|${req.query.toLowerCase()}|${req.pathPrefix ?? ''}`
    if (!seen.has(key)) { seen.add(key); greps.push(req) }
  }
  const readList = (rec: Record<string, unknown>): unknown[] | undefined =>
    Array.isArray(rec.files) ? rec.files : Array.isArray(rec.paths) ? rec.paths : undefined
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    if (rec.tool === READ_APP_FILES_TOOL_NAME) {
      const list = readList(rec) ?? (Array.isArray(rec.arguments) ? rec.arguments : undefined)
      if (list) for (const entry of list) pushRead(parseFollowUpItem(entry))
      else if (typeof rec.arguments === 'string') {
        const parsed = parseJsonTolerant(rec.arguments)
        if (isPlainRecord(parsed)) for (const entry of readList(parsed) ?? []) pushRead(parseFollowUpItem(entry))
      }
      continue
    }
    if (rec.tool === 'read_source') { pushRead(parseFollowUpItem(rec)); continue }
    if (rec.tool === GREP_SOURCE_TOOL_NAME) { pushGrep(parseGrepItem(rec)); continue }
    if (rec.tool === REPO_BASH_TOOL_NAME) {
      const req = toRepoBashRequest(rec), key = req ? `b|${req.cwd ?? ''}|${req.command}` : ''
      if (req && bashes.length < MAX_REPO_BASH_PER_FOLLOWUP && !seen.has(key)) { seen.add(key); bashes.push(req) }
      continue
    }
    for (const field of [rec.summary, rec.text, rec.content]) {
      if (typeof field !== 'string' || field.trim().length === 0) continue
      const parsed = parseJsonTolerant(field)
      if (!isPlainRecord(parsed)) continue
      const list = Array.isArray(parsed.read_app_files) ? parsed.read_app_files : (parsed.action === READ_APP_FILES_TOOL_NAME ? readList(parsed) : undefined)
      if (list) for (const entry of list) pushRead(parseFollowUpItem(entry))
      const grepRaw = parsed[GREP_SOURCE_TOOL_NAME] ?? (parsed.action === GREP_SOURCE_TOOL_NAME ? parsed : undefined)
      for (const entry of Array.isArray(grepRaw) ? grepRaw : [grepRaw]) pushGrep(parseGrepItem(entry))
    }
  }
  return { reads, greps, ...(bashes.length > 0 ? { bashes } : {}) }
}

function runJailedGrep(repoRoot: string, unitRelRoot: string, req: FollowUpGrepRequest, policyCtx: JailPolicy): { text: string; denied: boolean } {
  const resolved = resolveRepoRelPath(req.pathPrefix ?? '', unitRelRoot, repoRoot)
  if ('deny' in resolved) return { text: JSON.stringify({ ok: false, tool: GREP_SOURCE_TOOL_NAME, errorCode: resolved.deny.code, message: resolved.deny.message }), denied: true }
  const policy = resolved.rel ? policyDenial(resolved.rel, policyCtx) : undefined
  if (policy) return { text: JSON.stringify({ ok: false, tool: GREP_SOURCE_TOOL_NAME, errorCode: policy.code, message: policy.message }), denied: true }
  const raw = executeGrepSource(repoRoot, { query: req.query, ...(resolved.rel ? { pathPrefix: resolved.rel } : {}), ...(req.maxMatches !== undefined ? { maxMatches: req.maxMatches } : {}) })
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { parsed = undefined }
  if (!isPlainRecord(parsed) || parsed.ok !== true) {
    return { text: raw.slice(0, MAX_GREP_RESPONSE_CHARS), denied: isPlainRecord(parsed) && typeof parsed.errorCode === 'string' && JAIL_ERROR_CODES.has(parsed.errorCode) }
  }
  // Matches are already repo-root-relative (`path:line: snippet`); drop secret files and sibling app roots.
  const all = (Array.isArray(parsed.matches) ? parsed.matches : []).filter((m): m is string => typeof m === 'string')
  const matches = all.filter(m => { const file = m.slice(0, m.indexOf(':') > 0 ? m.indexOf(':') : m.length); return !policyDenial(file, policyCtx) })
  const text = JSON.stringify({ ...parsed, matches, ...(matches.length < all.length ? { policyFiltered: all.length - matches.length } : {}) })
  return { text: text.length > MAX_GREP_RESPONSE_CHARS ? `${text.slice(0, MAX_GREP_RESPONSE_CHARS)}…(truncated)` : text, denied: false }
}

/**
 * Execute follow-up reads + greps jailed to the repo root of `appAbsRoot` (app-relative, workspace-relative, and
 * `../packages/*` citations all resolve) and render them as paired tool-call / tool-result messages.
 */
export function fulfillFollowUps(appAbsRoot: string, unitRelRoot: string, reqs: FollowUpRequests, turnTag: string, opts: FollowUpJailOptions = {}): FulfilledFollowUps {
  const repoRoot = repoRootOf(appAbsRoot, unitRelRoot), policyCtx = jailPolicy(repoRoot, unitRelRoot, opts)
  const messages: ContextMessage[] = [], filesRead: string[] = [], deniedPaths: string[] = []
  const pair = (callId: string, tool: string, args: Record<string, unknown>, result: string): void => {
    messages.push({ role: 'assistant', name: callId, content: JSON.stringify({ tool, arguments: args }) })
    messages.push({ role: 'tool', name: callId, content: result })
  }
  if (reqs.reads.length > 0) {
    const blocks: string[] = []
    let usedChars = 0
    for (const req of reqs.reads.slice(0, MAX_FILES_PER_FOLLOWUP)) {
      const resolved = resolveRepoRelPath(req.path, unitRelRoot, repoRoot)
      const policy = 'deny' in resolved ? resolved.deny : policyDenial(resolved.rel, policyCtx)
      const read = policy ? { ok: false as const, errorCode: policy.code, message: policy.message } : readJailedSourceWindow(repoRoot, 'rel' in resolved ? resolved.rel : req.path, { startLine: req.startLine, endLine: req.endLine, maxLines: req.maxLines ?? 200 })
      if (!read.ok) { deniedPaths.push(req.path); blocks.push(`=== DENIED: ${req.path} (${read.errorCode}: ${read.message}) ===`); continue }
      // The jail canonicalizes symlinks; re-check policy on the real path so a link can never reach a secret / sibling app.
      const realPolicy = policyDenial(read.relPath, policyCtx)
      if (realPolicy) { deniedPaths.push(req.path); blocks.push(`=== DENIED: ${req.path} (${realPolicy.code}: ${realPolicy.message}) ===`); continue }
      const wsRel = read.relPath
      const block = `=== FOLLOW-UP FILE: ${wsRel} (lines ${read.startLine}-${read.endLine}/${read.totalLines}) ===\n${read.content}`
      if (blocks.length > 0 && usedChars + block.length > MAX_FOLLOWUP_RESPONSE_CHARS) break
      filesRead.push(wsRel); blocks.push(block); usedChars += block.length + 2
    }
    pair(`call_${turnTag}_read`, READ_APP_FILES_TOOL_NAME, { files: reqs.reads.map(r => r.path) }, blocks.join('\n\n') || '(No readable files returned.)')
  }
  reqs.greps.slice(0, MAX_GREPS_PER_FOLLOWUP).forEach((req, i) => {
    const res = runJailedGrep(repoRoot, unitRelRoot, req, policyCtx)
    if (res.denied && req.pathPrefix) deniedPaths.push(req.pathPrefix)
    pair(`call_${turnTag}_grep${i + 1}`, GREP_SOURCE_TOOL_NAME, { query: req.query, ...(req.pathPrefix ? { pathPrefix: req.pathPrefix } : {}) }, res.text)
  })
  return { messages, filesRead, deniedPaths, grepQueries: Math.min(reqs.greps.length, MAX_GREPS_PER_FOLLOWUP) }
}

/**
 * Run a turn's `repo_bash` calls concurrently on the bounded read-only session pool (cwd defaults to the app root,
 * `/repos/<unitRelRoot>`), replayed in request order as paired tool call + tool result messages.
 */
export async function fulfillRepoBashFollowUps(executor: RepoBashExecutor, unitRelRoot: string, bashes: readonly RepoBashRequest[], turnTag: string): Promise<{ readonly messages: readonly ContextMessage[]; readonly calls: number }> {
  const selected = bashes.slice(0, MAX_REPO_BASH_PER_FOLLOWUP).map(req => (req.cwd === undefined && unitRelRoot ? { ...req, cwd: unitRelRoot } : req))
  const results = await Promise.all(selected.map(req => executor(req)))
  const messages: ContextMessage[] = selected.flatMap((req, i) => {
    const callId = `call_${turnTag}_bash${i + 1}`
    return [
      { role: 'assistant' as const, name: callId, content: JSON.stringify({ tool: REPO_BASH_TOOL_NAME, arguments: req }) },
      { role: 'tool' as const, name: callId, content: formatRepoBashToolResult(results[i]!) },
    ]
  })
  return { messages, calls: selected.length }
}

/** Auditor system-prompt rule for `repo_bash` (cwd defaults to the app root). */
export function buildRepoBashAuditorRule(unitRelRoot: string): string {
  return `${repoBashPromptRule(unitRelRoot || undefined)} "cwd" is relative to the /repos workspace root (max ${MAX_REPO_BASH_PER_FOLLOWUP} calls/turn).`
}

/** Untraced work that forbids finalizing on turn 1: unsatisfied data-access obligations and unmapped logical routers. */
export interface PendingTraceWork { readonly obligations: number; readonly unmappedRouters: readonly string[] }

/** True when the shard must trace before finalizing (the planner tool is withheld on turn 1). */
export const mustTraceBeforeFinalize = (maxFollowUpTurns: number, pending?: PendingTraceWork): boolean =>
  maxFollowUpTurns > 0 && !!pending && (pending.obligations > 0 || pending.unmappedRouters.length > 0)

/** System-prompt rule describing the bounded follow-up source tools (or the single-turn instruction). */
export function buildFollowUpRule(maxFollowUpTurns: number, pending?: PendingTraceWork): string {
  if (maxFollowUpTurns <= 0) return `- Call "${PLANNER_TOOL_NAME}" directly on this turn with your structured hypotheses.`
  const mustTrace = mustTraceBeforeFinalize(maxFollowUpTurns, pending)
  const work = pending ? [pending.obligations > 0 ? `${pending.obligations} unsatisfied data-access obligation(s)` : '', pending.unmappedRouters.length > 0 ? `unmapped ${pending.unmappedRouters.join('/')} router(s)` : ''].filter(Boolean).join(' and ') : ''
  return [
    `- Multi-file tracing: you have up to ${maxFollowUpTurns} follow-up turn(s), jailed to the repository root (this app's workspace dependency closure such as ../packages/* and libs/* is readable; other apps are not), BEFORE calling "${PLANNER_TOOL_NAME}".`,
    `Call "${GREP_SOURCE_TOOL_NAME}" ({ "query": "literal substring", "pathPrefix": "src" }, max ${MAX_GREPS_PER_FOLLOWUP}/turn) to locate route / resolver / procedure / controller registrations, auth middleware, guards, decorators, and tenant scoping,`,
    `then "${READ_APP_FILES_TOOL_NAME}" ({ "files": ["rel/path.ts", ...] }, max ${MAX_FILES_PER_FOLLOWUP} files/turn) or "read_source" for exact windows.`,
    mustTrace
      ? `Do NOT finalize on turn 1: ${work} must be traced first (entrypoint -> guard -> data-access site). "${PLANNER_TOOL_NAME}" unlocks from turn 2.`
      : `If you already have enough context, call "${PLANNER_TOOL_NAME}" immediately on turn 1.`,
  ].join(' ')
}

/**
 * User-prompt hint when static extraction cannot be trusted as the route map: few routes (<= {@link SPARSE_STATIC_ROUTE_THRESHOLD})
 * OR logical routers (GraphQL / tRPC / server actions / Django / Rails / Spring) that the static matrix did not map.
 */
export function sparseRouteHint(staticRouteCount: number, maxFollowUpTurns: number, unmappedRouters: readonly string[] = []): string {
  if (maxFollowUpTurns <= 0 || (staticRouteCount > SPARSE_STATIC_ROUTE_THRESHOLD && unmappedRouters.length === 0)) return ''
  return [
    unmappedRouters.length > 0
      ? `## Unmapped Logical Routers (${unmappedRouters.join(', ')}; ${staticRouteCount} static route(s) extracted)`
      : `## Sparse Static Route Map (${staticRouteCount} route(s) extracted)`,
    `Static route extraction only acts as a seed hint for this app — its framework (e.g. GraphQL resolvers, tRPC procedures, NestJS controllers, Rails/Go/Python routers, file-system routing) is likely not fully parsed.`,
    `Use "${GREP_SOURCE_TOOL_NAME}" and "read_source" / "${READ_APP_FILES_TOOL_NAME}" to discover this framework's real routing / resolver / procedure entrypoints and its auth middleware / guards directly from source before you submit hypotheses.`,
  ].join('\n')
}

/** User message closing one follow-up turn with the remaining-turn budget. */
export function followUpTurnGuidance(turn: number, maxFollowUpTurns: number, remaining: number, fulfilled: FulfilledFollowUps): string {
  return [
    `## Follow-Up Source Result (Turn ${turn}/${maxFollowUpTurns}): ${fulfilled.filesRead.length} file(s) read, ${fulfilled.grepQueries} grep(s), ${fulfilled.deniedPaths.length} denied.`,
    remaining > 0
      ? `You may issue at most ${remaining} more "${GREP_SOURCE_TOOL_NAME}" / "${READ_APP_FILES_TOOL_NAME}" / "read_source" turn(s) or call "${PLANNER_TOOL_NAME}" now.`
      : `Final turn: call "${PLANNER_TOOL_NAME}" now with your complete CodeGuidedHypothesis dossiers.`,
  ].join('\n\n')
}
