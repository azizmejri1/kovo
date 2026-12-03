/**
 * V9 sandboxed `repo_bash`: a read-only shell over the white-box repository for the sharded white-box auditor and the
 * live Option 7 investigators.
 *
 * Every command runs inside ONE lazily opened `LinuxWorkerBackend` worker session (Docker `--network none --read-only
 * --cap-drop ALL --user 10001:10001`) whose `just-bash` interpreter sees `/repos` as a read-only `OverlayFs` over the
 * `stageReadableReposTree` snapshot (`.git`, `node_modules`, symlinks, and secret files are stripped). `just-bash` runs
 * with `python: false` / `javascript: false` and has no network builtins, so `repo_bash` can map routes, guards, and
 * tenant filters with `rg` / `grep` / `find` / `jq` / `awk` / `sed` pipelines, but it cannot write to the repo, reach
 * the network, or spawn interpreters.
 *
 * The session is shared by all app shards and investigators of a run (open calls are coalesced), the worker session
 * serializes its own NDJSON requests, and the seam owner MUST call `close()` when the run ends (see
 * `maybeRunV9Option7Engine`).
 */
import { join } from 'node:path'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { LinuxWorkerBackend, type WorkerBackend, type WorkerSession } from '../runtime/sandbox/worker-backend.ts'
import type { Store } from '../store.ts'
import type { Option7BrowserLaunch } from './option7-coordinator.ts'

export const REPO_BASH_TOOL_NAME = 'repo_bash'
export const REPO_BASH_MAX_OUTPUT_BYTES = 16 * 1024
export const REPO_BASH_MAX_COMMAND_CHARS = 8_000
export const REPO_BASH_MIN_TIMEOUT_MS = 1_000
export const REPO_BASH_MAX_TIMEOUT_MS = 30_000
export const REPO_BASH_DEFAULT_TIMEOUT_MS = 15_000
export const REPO_BASH_MAX_CWD_CHARS = 256
export const REPO_BASH_ASSIGNMENT_ID = 'v9-repo-bash'
export const REPO_BASH_TRUNCATION_MARKER = '\n...[output truncated at 16 KiB]'
/** Opt-in for the Option 7 browser discovery seam on live runs (default OFF until the Layer-1/Layer-2 dogfood gates pass). */
export const V9_BROWSER_DISCOVERY_ENV = 'KOVO_V9_BROWSER_DISCOVERY'

const REPOS_ROOT = '/repos'
const INVALID_CWD_ERROR = 'invalid_cwd: must be a relative path inside /repos'
const MAX_ERROR_CHARS = 240
const MAX_BROWSER_ENTRY_URLS = 8

export interface RepoBashRequest { readonly command: string; readonly cwd?: string; readonly timeoutMs?: number }
export interface RepoBashResult {
  readonly ok: boolean; readonly exitCode: number; readonly stdout: string; readonly stderr: string
  readonly truncated: boolean; readonly timedOut: boolean; readonly error?: string
}
export type RepoBashExecutor = (req: RepoBashRequest) => Promise<RepoBashResult>
export interface RepoBashHandle { readonly exec: RepoBashExecutor; readonly close: () => Promise<void> }

export interface WorkerRepoBashOptions {
  readonly backend: WorkerBackend; readonly reposDir: string; readonly runId: string
  /** Relative directory under `/repos` used when a request omits `cwd`. */
  readonly defaultCwd?: string
  readonly signal?: AbortSignal
  /** Diagnostic sink for session open/exec/close failures (the failure is also returned to the caller). */
  readonly onError?: (message: string) => void
}

const failure = (exitCode: number, error: string): RepoBashResult =>
  ({ ok: false, exitCode, stdout: '', stderr: '', truncated: false, timedOut: false, error })

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err)).slice(0, MAX_ERROR_CHARS)

/** `repo_bash` needs real worker sessions; replay-only (`local-jq`) and fake backends never get the tool. */
export function isRepoBashSupportedBackend(backend: WorkerBackend | undefined | null): boolean {
  return backend instanceof LinuxWorkerBackend
}

/** POSIX single-quote escaping (`'` -> `'\''`). */
export function shellSingleQuote(value: string): string {
  return `'${value.split("'").join(`'\\''`)}'`
}

/** Resolve a relative `cwd` to `/repos` or `/repos/<rel>`; `null` for absolute, traversal, NUL, backslash, or overlong input. */
export function resolveRepoBashCwd(rel: string | undefined): string | null {
  if (rel === undefined) return REPOS_ROOT
  if (typeof rel !== 'string' || rel.length > REPO_BASH_MAX_CWD_CHARS) return null
  if (rel.startsWith('/') || rel.includes('\\') || rel.includes('\0')) return null
  const segments: string[] = []
  for (const seg of rel.split('/')) {
    if (seg === '..') return null
    if (seg === '' || seg === '.') continue
    segments.push(seg)
  }
  return segments.length === 0 ? REPOS_ROOT : `${REPOS_ROOT}/${segments.join('/')}`
}

/** Clamp a requested timeout to `[1s, 30s]` (default 15s; non-finite input uses the default). */
export function clampRepoBashTimeoutMs(timeoutMs: unknown): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs)) return REPO_BASH_DEFAULT_TIMEOUT_MS
  return Math.max(REPO_BASH_MIN_TIMEOUT_MS, Math.min(REPO_BASH_MAX_TIMEOUT_MS, Math.trunc(timeoutMs)))
}

/** `cd` into the quoted repo path, then run the command as a brace group so `exit N` and syntax errors keep their status. */
export function buildRepoBashScript(cwdPath: string, command: string): string {
  return `cd ${shellSingleQuote(cwdPath)} && {\n${command}\n}`
}

function truncateUtf8(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return ''
  const buf = Buffer.from(text, 'utf8')
  if (buf.length <= maxBytes) return text
  // A cut in the middle of a multi-byte sequence decodes to U+FFFD; drop that partial character.
  return buf.subarray(0, maxBytes).toString('utf8').replace(/�+$/u, '')
}

/** Cap combined stdout + stderr to `REPO_BASH_MAX_OUTPUT_BYTES` (stdout first), marking the trimmed stream. */
export function capRepoBashOutput(stdout: string, stderr: string, maxBytes = REPO_BASH_MAX_OUTPUT_BYTES): { stdout: string; stderr: string; truncated: boolean } {
  const outBytes = Buffer.byteLength(stdout, 'utf8'), errBytes = Buffer.byteLength(stderr, 'utf8')
  if (outBytes + errBytes <= maxBytes) return { stdout, stderr, truncated: false }
  if (outBytes >= maxBytes) return { stdout: truncateUtf8(stdout, maxBytes) + REPO_BASH_TRUNCATION_MARKER, stderr: '', truncated: true }
  return { stdout, stderr: truncateUtf8(stderr, maxBytes - outBytes) + REPO_BASH_TRUNCATION_MARKER, truncated: true }
}

/**
 * One lazily opened, run-shared `repo_bash` worker session. Concurrent first calls coalesce onto one `openSession`; a
 * session that fails mid-command is dropped so the next call reopens; `close()` is idempotent and never throws.
 */
export function createWorkerRepoBashHandle(opts: WorkerRepoBashOptions): RepoBashHandle {
  const sessionSignal = opts.signal ?? new AbortController().signal
  let session: WorkerSession | null = null
  let opening: Promise<WorkerSession> | null = null
  let closed = false
  let closing: Promise<void> | null = null
  const report = (message: string): void => { try { opts.onError?.(message) } catch { /* diagnostics must never break the tool call */ } }

  const open = (): Promise<WorkerSession> => {
    if (session) return Promise.resolve(session)
    if (opening) return opening
    const pending: Promise<WorkerSession> = opts.backend.openSession(REPO_BASH_ASSIGNMENT_ID, sessionSignal, { reposDir: opts.reposDir, runId: opts.runId })
      .then(async opened => {
        if (opening === pending) opening = null
        if (closed) {
          // `close()` won the race: tear the late session down here so no worker container leaks.
          await opened.close().catch(err => report(`repo_bash late session close failed: ${errorText(err)}`))
          throw new Error('repo_bash handle is closed')
        }
        session = opened
        return opened
      }, (err: unknown) => {
        if (opening === pending) opening = null
        throw err
      })
    opening = pending
    return pending
  }

  const exec: RepoBashExecutor = async req => {
    if (closed) return failure(1, 'repo_bash_closed')
    const command = typeof req?.command === 'string' ? req.command : ''
    if (command.trim().length === 0 || command.length > REPO_BASH_MAX_COMMAND_CHARS) return failure(2, 'invalid_command')
    const cwdPath = resolveRepoBashCwd(req.cwd ?? opts.defaultCwd)
    if (cwdPath === null) return failure(2, INVALID_CWD_ERROR)
    if (opts.signal?.aborted) return failure(130, 'aborted')
    const timeoutMs = clampRepoBashTimeoutMs(req.timeoutMs)
    let active: WorkerSession
    try {
      active = await open()
    } catch (err) {
      if (closed) return failure(1, 'repo_bash_closed')
      const message = `session_open_failed: ${errorText(err)}`
      report(`repo_bash ${message}`)
      return failure(1, message)
    }
    try {
      const res = await active.exec(buildRepoBashScript(cwdPath, command), [], sessionSignal, timeoutMs)
      const timedOut = res.timedOut === true
      const capped = capRepoBashOutput(res.stdout, res.stderr)
      return { ok: res.exitCode === 0 && !timedOut, exitCode: res.exitCode, ...capped, timedOut, ...(timedOut ? { error: `timed_out after ${timeoutMs}ms` } : {}) }
    } catch (err) {
      // The worker session closes itself on host-side timeouts, aborts, and crashes: forget it so the next call reopens.
      if (session === active) {
        session = null
        await active.close().catch(closeErr => report(`repo_bash session close after failure failed: ${errorText(closeErr)}`))
      }
      if (opts.signal?.aborted) return failure(130, 'aborted')
      const message = `session_error: ${errorText(err)}`
      report(`repo_bash ${message}`)
      return failure(1, message)
    }
  }

  const close = (): Promise<void> => {
    if (closing) return closing
    closed = true
    closing = (async () => {
      const pending = opening
      if (pending) await pending.then(() => undefined, () => undefined) // the open callback closes a late session itself
      const current = session
      session = null
      if (current) await current.close().catch(err => report(`repo_bash session close failed: ${errorText(err)}`))
    })()
    return closing
  }

  return { exec, close }
}

/** Parse one LLM `repo_bash` tool call (`{ command, cwd?, timeoutMs? }`); `null` when `command` is not a string. */
export function toRepoBashRequest(raw: unknown): RepoBashRequest | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null
  const rec = raw as Record<string, unknown>
  if (typeof rec.command !== 'string') return null
  return {
    command: rec.command,
    ...(typeof rec.cwd === 'string' && rec.cwd.trim().length > 0 ? { cwd: rec.cwd.trim() } : {}),
    ...(typeof rec.timeoutMs === 'number' && Number.isFinite(rec.timeoutMs) ? { timeoutMs: rec.timeoutMs } : {}),
  }
}

/** Concise structured tool result for the model. */
export function formatRepoBashToolResult(result: RepoBashResult): string {
  return JSON.stringify({
    tool: REPO_BASH_TOOL_NAME, ok: result.ok, exit_code: result.exitCode, timed_out: result.timedOut, truncated: result.truncated,
    ...(result.error ? { error: result.error } : {}), stdout: result.stdout, stderr: result.stderr,
  })
}

/** Option 7 dispatch: run one investigator `repo_bash` call (the caller has already charged the source budget). */
export async function executeRepoBashTool(executor: RepoBashExecutor | null | undefined, action: unknown): Promise<string> {
  if (!executor) {
    return JSON.stringify({ ok: false, tool: REPO_BASH_TOOL_NAME, errorCode: 'SOURCE_TOOLS_UNAVAILABLE', message: 'repo_bash is not available on this run.', hint: 'Use read_source / grep_source or live http_send.' })
  }
  const req = toRepoBashRequest(action)
  return formatRepoBashToolResult(req ? await executor(req) : failure(2, 'invalid_command'))
}

/** Prompt copy shared by the white-box auditor and the Option 7 investigator. */
export function repoBashPromptRule(defaultCwd?: string): string {
  return [
    `- "${REPO_BASH_TOOL_NAME}" ({ "command": "...", "cwd": "rel/dir" }) runs read-only bash in /repos${defaultCwd ? ` (default cwd: ${defaultCwd})` : ''}`,
    'with rg, grep, find, jq, awk, sed, head, tail, wc, sort, uniq, cut, tree, pipes, and loops (no network, no repo writes, no python/node; 16 KiB output, 30s max).',
    'Use it to map decorators, controllers, routers, middleware, GraphQL resolvers, auth guards, and tenant filters instead of guessing file paths.',
  ].join(' ')
}

/** Resolve the run's white-box repo root: the single mounted repo directly, else the multi-repo `<owner>/<repo>` parent. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try {
    const dir = projectReposDir(storage.directory, projectId)
    const mounted = listMountedRepos(dir)
    if (mounted.length === 0) return null
    if (mounted.length === 1) {
      const rel = mounted[0]!.startsWith('/repos/') ? mounted[0]!.slice('/repos/'.length) : mounted[0]!
      return join(dir, rel)
    }
    return dir
  } catch { return null }
}

const isTruthyFlag = (raw: string | undefined): boolean => raw === '1' || raw?.trim().toLowerCase() === 'true'

/** Browser discovery launch for the Option 7 seam: `null` unless explicitly enabled and at least one http(s) origin is approved. */
export function buildLiveOption7BrowserLaunch(input: { readonly enabled: boolean; readonly allowedOrigins: readonly string[] }): Option7BrowserLaunch | null {
  if (!input.enabled) return null
  const origins: string[] = []
  for (const raw of input.allowedOrigins) {
    try {
      const url = new URL(raw)
      if ((url.protocol === 'http:' || url.protocol === 'https:') && !origins.includes(url.origin)) origins.push(url.origin)
    } catch { /* non-URL scope entries are not browsable */ }
  }
  if (origins.length === 0) return null
  return { allowedOrigins: origins, entryUrls: origins.slice(0, MAX_BROWSER_ENTRY_URLS).map(o => `${o}/`) }
}

/**
 * Live seam extras: `repo_bash` (white-box repo + real worker backend only) and the opt-in browser discovery launch.
 * Building the handle is free: no container starts until the first `repo_bash` call.
 */
export function buildV9LiveRepoBashAndBrowserSeam(input: {
  readonly backend?: WorkerBackend; readonly repoDir: string | null; readonly runId: string; readonly signal?: AbortSignal
  readonly browserDiscovery?: boolean; readonly allowedOrigins: readonly string[]; readonly onError?: (message: string) => void
  readonly env?: NodeJS.ProcessEnv
}): { repoBash?: RepoBashExecutor; closeRepoBash?: () => Promise<void>; browser?: Option7BrowserLaunch } {
  const browser = buildLiveOption7BrowserLaunch({ enabled: input.browserDiscovery ?? isTruthyFlag((input.env ?? process.env)[V9_BROWSER_DISCOVERY_ENV]), allowedOrigins: input.allowedOrigins })
  const out: { repoBash?: RepoBashExecutor; closeRepoBash?: () => Promise<void>; browser?: Option7BrowserLaunch } = browser ? { browser } : {}
  if (!input.repoDir || !input.backend || !isRepoBashSupportedBackend(input.backend)) return out
  const handle = createWorkerRepoBashHandle({
    backend: input.backend, reposDir: input.repoDir, runId: input.runId,
    ...(input.signal ? { signal: input.signal } : {}), ...(input.onError ? { onError: input.onError } : {}),
  })
  return { ...out, repoBash: handle.exec, closeRepoBash: handle.close }
}
