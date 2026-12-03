/**
 * White-box per-app auditor follow-up tools: the LLM maps ANY stack's routing / resolver / procedure entrypoints and
 * auth guards itself via `read_app_files` / `read_source` (jailed file windows) and `grep_source` (jailed literal
 * search) instead of the host shipping per-framework route parsers. Every call is strictly jailed to the app unit's
 * own root (`../`, absolute paths, and escaping symlinks are denied), bounded per turn, and replayed into the shard
 * history as a paired assistant tool call + tool result so no provider ever sees an orphaned tool call.
 * Strictly defensive QA framing; zero raw `fetch()`, zero `RegExp`.
 */
import type { ContextMessage } from './context-fork.ts'
import type { InvestigatorAction } from './option7-coordinator.ts'
import { formatRepoBashToolResult, REPO_BASH_TOOL_NAME, repoBashPromptRule, toRepoBashRequest, type RepoBashExecutor, type RepoBashRequest } from './repo-bash.ts'
import { executeGrepSource, readJailedSourceWindow } from './source-tools.ts'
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
const JAIL_ERROR_CODES: ReadonlySet<string> = new Set(['INVALID_PATH', 'PATH_NOT_FOUND', 'PATH_OUTSIDE_REPO', 'PATH_TRAVERSAL', 'SYMLINK_ESCAPE'])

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

/** Strip `./` and a workspace-relative app prefix so app-relative and workspace-relative citations both resolve. */
function toAppRel(raw: string, unitRelRoot: string): string {
  let rel = raw.trim().split('\\').join('/')
  while (rel.startsWith('./')) rel = rel.slice(2)
  const prefix = unitRelRoot ? `${unitRelRoot}/` : ''
  if (prefix && rel.startsWith(prefix)) rel = rel.slice(prefix.length)
  else if (unitRelRoot && rel === unitRelRoot) rel = ''
  return rel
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

function runJailedGrep(appAbsRoot: string, unitRelRoot: string, req: FollowUpGrepRequest): { text: string; denied: boolean } {
  const appPrefix = toAppRel(req.pathPrefix ?? '', unitRelRoot)
  const raw = executeGrepSource(appAbsRoot, { query: req.query, ...(appPrefix ? { pathPrefix: appPrefix } : {}), ...(req.maxMatches !== undefined ? { maxMatches: req.maxMatches } : {}) })
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { parsed = undefined }
  if (!isPlainRecord(parsed) || parsed.ok !== true) {
    return { text: raw.slice(0, MAX_GREP_RESPONSE_CHARS), denied: isPlainRecord(parsed) && typeof parsed.errorCode === 'string' && JAIL_ERROR_CODES.has(parsed.errorCode) }
  }
  // Matches are app-relative; re-root to workspace-relative so citations line up with the packed source headers.
  const toWs = (p: string): string => (unitRelRoot ? (p ? `${unitRelRoot}/${p}` : unitRelRoot) : p)
  const matches = (Array.isArray(parsed.matches) ? parsed.matches : []).filter((m): m is string => typeof m === 'string').map(m => toWs(m))
  const text = JSON.stringify({ ...parsed, pathPrefix: toWs(typeof parsed.pathPrefix === 'string' ? parsed.pathPrefix : ''), matches })
  return { text: text.length > MAX_GREP_RESPONSE_CHARS ? `${text.slice(0, MAX_GREP_RESPONSE_CHARS)}…(truncated)` : text, denied: false }
}

/** Execute follow-up reads + greps jailed to `appAbsRoot` and render them as paired tool-call / tool-result messages. */
export function fulfillFollowUps(appAbsRoot: string, unitRelRoot: string, reqs: FollowUpRequests, turnTag: string): FulfilledFollowUps {
  const messages: ContextMessage[] = [], filesRead: string[] = [], deniedPaths: string[] = []
  const pair = (callId: string, tool: string, args: Record<string, unknown>, result: string): void => {
    messages.push({ role: 'assistant', name: callId, content: JSON.stringify({ tool, arguments: args }) })
    messages.push({ role: 'tool', name: callId, content: result })
  }
  if (reqs.reads.length > 0) {
    const blocks: string[] = []
    let usedChars = 0
    for (const req of reqs.reads.slice(0, MAX_FILES_PER_FOLLOWUP)) {
      const read = readJailedSourceWindow(appAbsRoot, toAppRel(req.path, unitRelRoot), { startLine: req.startLine, endLine: req.endLine, maxLines: req.maxLines ?? 200 })
      if (!read.ok) { deniedPaths.push(req.path); blocks.push(`=== DENIED: ${req.path} (${read.errorCode}: ${read.message}) ===`); continue }
      const wsRel = unitRelRoot ? `${unitRelRoot}/${read.relPath}` : read.relPath
      const block = `=== FOLLOW-UP FILE: ${wsRel} (lines ${read.startLine}-${read.endLine}/${read.totalLines}) ===\n${read.content}`
      if (blocks.length > 0 && usedChars + block.length > MAX_FOLLOWUP_RESPONSE_CHARS) break
      filesRead.push(wsRel); blocks.push(block); usedChars += block.length + 2
    }
    pair(`call_${turnTag}_read`, READ_APP_FILES_TOOL_NAME, { files: reqs.reads.map(r => r.path) }, blocks.join('\n\n') || '(No readable files returned.)')
  }
  reqs.greps.slice(0, MAX_GREPS_PER_FOLLOWUP).forEach((req, i) => {
    const res = runJailedGrep(appAbsRoot, unitRelRoot, req)
    if (res.denied && req.pathPrefix) deniedPaths.push(req.pathPrefix)
    pair(`call_${turnTag}_grep${i + 1}`, GREP_SOURCE_TOOL_NAME, { query: req.query, ...(req.pathPrefix ? { pathPrefix: req.pathPrefix } : {}) }, res.text)
  })
  return { messages, filesRead, deniedPaths, grepQueries: Math.min(reqs.greps.length, MAX_GREPS_PER_FOLLOWUP) }
}

/**
 * Run a turn's `repo_bash` calls sequentially (the shared worker session serializes anyway) in the app root by default
 * (`/repos/<unitRelRoot>`), replayed as paired tool call + tool result messages.
 */
export async function fulfillRepoBashFollowUps(executor: RepoBashExecutor, unitRelRoot: string, bashes: readonly RepoBashRequest[], turnTag: string): Promise<{ readonly messages: readonly ContextMessage[]; readonly calls: number }> {
  const messages: ContextMessage[] = [], selected = bashes.slice(0, MAX_REPO_BASH_PER_FOLLOWUP)
  for (const [i, req] of selected.entries()) {
    const effective: RepoBashRequest = req.cwd === undefined && unitRelRoot ? { ...req, cwd: unitRelRoot } : req
    const callId = `call_${turnTag}_bash${i + 1}`
    messages.push({ role: 'assistant', name: callId, content: JSON.stringify({ tool: REPO_BASH_TOOL_NAME, arguments: effective }) })
    messages.push({ role: 'tool', name: callId, content: formatRepoBashToolResult(await executor(effective)) })
  }
  return { messages, calls: selected.length }
}

/** Auditor system-prompt rule for `repo_bash` (cwd defaults to the app root). */
export function buildRepoBashAuditorRule(unitRelRoot: string): string {
  return `${repoBashPromptRule(unitRelRoot || undefined)} "cwd" is relative to the /repos workspace root (max ${MAX_REPO_BASH_PER_FOLLOWUP} calls/turn).`
}

/** System-prompt rule describing the bounded follow-up source tools (or the single-turn instruction). */
export function buildFollowUpRule(maxFollowUpTurns: number): string {
  if (maxFollowUpTurns <= 0) return `- Call "${PLANNER_TOOL_NAME}" directly on this turn with your structured hypotheses.`
  return [
    `- Multi-file tracing: you have up to ${maxFollowUpTurns} follow-up turn(s), strictly inside this app root, BEFORE calling "${PLANNER_TOOL_NAME}".`,
    `Call "${GREP_SOURCE_TOOL_NAME}" ({ "query": "literal substring", "pathPrefix": "src" }, max ${MAX_GREPS_PER_FOLLOWUP}/turn) to locate route / resolver / procedure / controller registrations, auth middleware, guards, decorators, and tenant scoping,`,
    `then "${READ_APP_FILES_TOOL_NAME}" ({ "files": ["rel/path.ts", ...] }, max ${MAX_FILES_PER_FOLLOWUP} files/turn) or "read_source" for exact windows.`,
    `If you already have enough context, call "${PLANNER_TOOL_NAME}" immediately on turn 1.`,
  ].join(' ')
}

/** User-prompt hint when static extraction found few routes: the stack's real entrypoints must be mapped from source. */
export function sparseRouteHint(staticRouteCount: number, maxFollowUpTurns: number): string {
  if (maxFollowUpTurns <= 0 || staticRouteCount > SPARSE_STATIC_ROUTE_THRESHOLD) return ''
  return [
    `## Sparse Static Route Map (${staticRouteCount} route(s) extracted)`,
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
