// `kovo mcp` — zero-dependency Model Context Protocol server over stdio.
//
// Transport: JSON-RPC 2.0, one JSON message per line on stdin/stdout. stdout carries protocol
// messages ONLY; every diagnostic goes to stderr. Tools are thin wrappers over Kovo's real
// production Web-RPC server functions (see rpc.mjs) and every tool result is secret-redacted.
import { createInterface } from 'node:readline'
import { getRunData, listWorkspace, resolveConnection, resolveHome, retestFinding, triageFinding } from './rpc.mjs'
import { readState } from './stack.mjs'
import {
  SEVERITY_RANK,
  effectiveSeverity,
  findReplaySpec,
  findingDetail,
  formatFixPrompt,
  isReportableFinding,
  redactText,
  retestHistory,
  summarizeFinding,
} from './fix-prompt.mjs'
import { CliError } from './util.mjs'
import { CLI_VERSION } from './version.mjs'

export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(['2025-06-18', '2025-03-26', '2024-11-05'])
export const DEFAULT_PROTOCOL_VERSION = '2024-11-05'
/** Real operator triage vocabulary (`operatorTriageStatuses` in src/server/core/dedup/finding-codec.ts). */
export const TRIAGE_STATUSES = Object.freeze(['open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed'])
export const SEVERITY_FILTERS = Object.freeze(['critical', 'high', 'medium', 'low'])
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const FINDING_ID_RE = /^[A-Za-z0-9_.:-]{1,200}$/
const MAX_LINE_BYTES = 4 * 1024 * 1024
const FIND_RUN_SEARCH_LIMIT = 15
const VERIFY_DEFAULT_TIMEOUT_SEC = 180
const VERIFY_MAX_TIMEOUT_SEC = 900
const FAILED_WORKER_STATUSES = new Set(['failed', 'canceled'])

export const ERR = Object.freeze({ PARSE: -32700, INVALID_REQUEST: -32600, METHOD_NOT_FOUND: -32601, INVALID_PARAMS: -32602, INTERNAL: -32603 })

const uuidProp = description => ({ type: 'string', description, pattern: UUID_RE.source })
const findingIdProp = { type: 'string', description: 'Kovo finding id (from kovo_list_findings).', minLength: 1, maxLength: 200 }

export const TOOLS = Object.freeze([
  {
    name: 'kovo_list_findings',
    description: 'List security findings Kovo verified against your app. Defaults to confirmed findings from the given run, the latest run of the given project, or the most recent run in the workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        runId: uuidProp('Run id. Omit to use the latest run of projectId, or the most recent run overall.'),
        projectId: uuidProp('Project id; its latest run is used when runId is omitted.'),
        severity: { type: 'string', enum: [...SEVERITY_FILTERS], description: 'Minimum severity to include (after operator overrides).' },
        status: { type: 'string', enum: ['confirmed', 'all'], default: 'confirmed', description: '"confirmed" = runtime- or statically-verified findings only; "all" also includes unverified leads (never confirmed).' },
        limit: { type: 'integer', minimum: 1, maximum: 500, default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'kovo_get_finding',
    description: 'Get one finding with code locations, structured proof, a secret-redacted cURL reproduction, retest history, and a ready-to-use Markdown fix brief.',
    inputSchema: {
      type: 'object',
      properties: {
        findingId: findingIdProp,
        runId: uuidProp('Run id that contains the finding (recommended; otherwise recent runs are searched).'),
      },
      required: ['findingId'],
      additionalProperties: false,
    },
  },
  {
    name: 'kovo_verify_fix',
    description: 'Ask Kovo to re-run the finding\'s recorded replay spec server-side (Verify Fix) and report whether the vulnerability still reproduces. Deploy your fix to the scanned environment first.',
    inputSchema: {
      type: 'object',
      properties: {
        findingId: findingIdProp,
        runId: uuidProp('Run id that contains the finding (recommended).'),
        wait: { type: 'boolean', default: true, description: 'Wait for the retest verdict (default true).' },
        timeoutSec: { type: 'integer', minimum: 5, maximum: VERIFY_MAX_TIMEOUT_SEC, default: VERIFY_DEFAULT_TIMEOUT_SEC },
      },
      required: ['findingId'],
      additionalProperties: false,
    },
  },
  {
    name: 'kovo_triage_finding',
    description: 'Set the operator triage status (and optional note) of a finding in Kovo.',
    inputSchema: {
      type: 'object',
      properties: {
        findingId: findingIdProp,
        status: { type: 'string', enum: [...TRIAGE_STATUSES] },
        note: { type: 'string', maxLength: 4000, description: 'Optional triage note (replaces the existing note).' },
        runId: uuidProp('Run id that contains the finding (recommended).'),
      },
      required: ['findingId', 'status'],
      additionalProperties: false,
    },
  },
])

/** A tool-level failure reported as `{ isError: true }` content (the model sees it; the session continues). */
class ToolError extends Error {}

function rpcError(id, code, message, data) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data !== undefined ? { data } : {}) } }
}

function textResult(text, structured, isError = false) {
  return {
    content: [{ type: 'text', text }],
    ...(structured !== undefined ? { structuredContent: structured } : {}),
    ...(isError ? { isError: true } : {}),
  }
}

function jsonBlock(value) {
  return `\`\`\`json\n${JSON.stringify(value, null, 2)}\n\`\`\``
}

// --- Argument validation --------------------------------------------------------------------------

function args(raw, allowed) {
  if (raw === undefined || raw === null) return {}
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new ToolError('Tool arguments must be a JSON object.')
  const unknown = Object.keys(raw).filter(k => !allowed.includes(k))
  if (unknown.length) throw new ToolError(`Unknown argument(s): ${unknown.join(', ')}. Allowed: ${allowed.join(', ')}.`)
  return raw
}

function optUuid(value, name) {
  if (value === undefined || value === null || value === '') return undefined
  if (typeof value !== 'string' || !UUID_RE.test(value)) throw new ToolError(`${name} must be a UUID.`)
  return value
}

function reqFindingId(value) {
  if (typeof value !== 'string' || !FINDING_ID_RE.test(value.trim())) throw new ToolError('findingId is required (a Kovo finding id from kovo_list_findings).')
  return value.trim()
}

function optEnum(value, name, allowed, fallback) {
  if (value === undefined || value === null) return fallback
  if (!allowed.includes(value)) throw new ToolError(`${name} must be one of: ${allowed.join(', ')} (got ${JSON.stringify(value)}).`)
  return value
}

function optInt(value, name, min, max, fallback) {
  if (value === undefined || value === null) return fallback
  if (!Number.isInteger(value) || value < min || value > max) throw new ToolError(`${name} must be an integer between ${min} and ${max}.`)
  return value
}

function optBool(value, name, fallback) {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'boolean') throw new ToolError(`${name} must be a boolean.`)
  return value
}

// --- Run / finding resolution ---------------------------------------------------------------------

async function resolveRunId(ctx, conn, { runId, projectId }) {
  if (runId) return runId
  const ws = await listWorkspace(ctx, conn)
  if (projectId) {
    const project = ws.projects.find(p => p?.id === projectId)
    if (!project) throw new ToolError(`Project ${projectId} was not found in this Kovo workspace.`)
    const latest = project.latestRun?.id ?? ws.recentRuns.find(r => r?.projectId === projectId)?.id
    if (!latest) throw new ToolError(`Project ${projectId} has no runs yet. Start one with \`kovo scan --project ${projectId}\`.`)
    return latest
  }
  const latest = ws.recentRuns[0]?.id
  if (!latest) throw new ToolError('This Kovo workspace has no runs yet. Start one with `kovo scan --origin <url>`.')
  return latest
}

/** Load `{ runId, data, finding }`; without `runId`, search the most recent runs. */
async function loadFinding(ctx, conn, findingId, runId) {
  if (runId) {
    const data = await getRunData(ctx, conn, runId)
    const finding = (data?.findings ?? []).find(f => f?.id === findingId)
    if (!finding) throw new ToolError(`Finding ${findingId} was not found in run ${runId}.`)
    return { runId, data, finding }
  }
  const ws = await listWorkspace(ctx, conn)
  // Default run selection keys on `confirmedCount` (runs with confirmed findings first); `findings`
  // also counts unverified leads, so it only orders the fallback pass and never implies confirmation.
  const recent = ws.recentRuns.slice(0, FIND_RUN_SEARCH_LIMIT).filter(run => run?.id)
  const confirmedRuns = recent.filter(run => Number(run.confirmedCount ?? 0) > 0)
  const leadRuns = recent.filter(run => !(Number(run.confirmedCount ?? 0) > 0) && Number(run.findings ?? 1) > 0)
  for (const run of [...confirmedRuns, ...leadRuns]) {
    const data = await getRunData(ctx, conn, run.id)
    const finding = (data?.findings ?? []).find(f => f?.id === findingId)
    if (finding) return { runId: run.id, data, finding }
  }
  throw new ToolError(`Finding ${findingId} was not found in the ${FIND_RUN_SEARCH_LIMIT} most recent runs; pass runId.`)
}

// --- Tools ----------------------------------------------------------------------------------------

async function toolListFindings(ctx, conn, raw) {
  const a = args(raw, ['runId', 'projectId', 'severity', 'status', 'limit'])
  const minSeverity = optEnum(a.severity, 'severity', SEVERITY_FILTERS, undefined)
  const status = optEnum(a.status, 'status', ['confirmed', 'all'], 'confirmed')
  const limit = optInt(a.limit, 'limit', 1, 500, 50)
  const runId = await resolveRunId(ctx, conn, { runId: optUuid(a.runId, 'runId'), projectId: optUuid(a.projectId, 'projectId') })
  const data = await getRunData(ctx, conn, runId)
  const all = Array.isArray(data?.findings) ? data.findings.filter(Boolean) : []
  const threshold = minSeverity ? SEVERITY_RANK[minSeverity] : -1
  const matching = all
    // BH1-03: superseded duplicates never list; default mode also drops operator-suppressed rows (run headline set).
    .filter(f => (status === 'all' ? !f.supersededByFindingId : isReportableFinding(f)))
    .filter(f => SEVERITY_RANK[effectiveSeverity(f)] >= threshold)
    .sort((x, y) => SEVERITY_RANK[effectiveSeverity(y)] - SEVERITY_RANK[effectiveSeverity(x)])
  const findings = matching.slice(0, limit).map(f => summarizeFinding(f, data, runId))
  const run = data?.run ?? {}
  const result = {
    run: { id: runId, project: data?.project?.name ?? null, status: run.status ?? null, phase: run.phase ?? null },
    filters: { status, severity: minSeverity ?? null, limit },
    total: matching.length,
    returned: findings.length,
    findings,
  }
  const header = `Run ${runId}${result.run.project ? ` (${redactText(result.run.project, { max: 120 })})` : ''} · ${run.status ?? 'unknown'}: ${matching.length} ${status === 'all' ? '' : 'confirmed '}finding(s)${minSeverity ? ` at ${minSeverity}+` : ''}${matching.length > findings.length ? `, showing ${findings.length}` : ''}.`
  const lines = findings.map(f => `- [${f.severity.toUpperCase()}] ${f.title} — ${f.endpoint ?? f.origin ?? ''} (id ${f.id}, triage ${f.triageStatus}${f.cwe ? `, ${f.cwe}` : ''})`)
  const next = findings.length ? '\nUse kovo_get_finding with a finding id for proof, a redacted cURL repro, and a fix brief.' : ''
  return textResult(`${header}\n${lines.join('\n')}${next}\n\n${jsonBlock(result)}`, result)
}

async function toolGetFinding(ctx, conn, raw) {
  const a = args(raw, ['findingId', 'runId'])
  const { runId, data, finding } = await loadFinding(ctx, conn, reqFindingId(a.findingId), optUuid(a.runId, 'runId'))
  const detail = findingDetail(finding, data, runId)
  const fixPrompt = formatFixPrompt(detail)
  return {
    content: [
      { type: 'text', text: fixPrompt },
      { type: 'text', text: jsonBlock(detail) },
    ],
    structuredContent: { ...detail, fixPrompt },
  }
}

function verdictToResult(verdict) {
  if (verdict === 'fixed') return { fixed: true, status: 'fixed' }
  if (verdict === 'reproduced') return { fixed: false, status: 'still_vulnerable' }
  return { fixed: null, status: 'inconclusive' }
}

async function toolVerifyFix(ctx, conn, raw) {
  const a = args(raw, ['findingId', 'runId', 'wait', 'timeoutSec'])
  const findingId = reqFindingId(a.findingId)
  const wait = optBool(a.wait, 'wait', true)
  const timeoutSec = optInt(a.timeoutSec, 'timeoutSec', 5, VERIFY_MAX_TIMEOUT_SEC, VERIFY_DEFAULT_TIMEOUT_SEC)
  const { runId, data, finding } = await loadFinding(ctx, conn, findingId, optUuid(a.runId, 'runId'))
  if (!finding.replaySpecId && !findReplaySpec(data, finding)) {
    throw new ToolError(`Finding ${findingId} has no declarative replay spec, so Verify Fix cannot replay it. Re-scan the origin after deploying the fix instead.`)
  }
  const before = new Set(retestHistory(data, findingId).map(r => r.id))
  const started = ctx.now()
  await retestFinding(ctx, conn, { runId, findingId })
  const base = { findingId, runId, title: redactText(finding.title, { max: 300 }) }
  if (!wait) {
    const result = { ...base, fixed: null, status: 'queued', elapsedMs: ctx.now() - started }
    return textResult(`Queued Kovo Verify Fix retest for ${findingId}. Call kovo_verify_fix again later or kovo_get_finding to read the verdict.\n\n${jsonBlock(result)}`, result)
  }
  const deadline = started + timeoutSec * 1000
  const pollMs = ctx.pollMs ?? 3_000
  for (;;) {
    await ctx.sleep(Math.max(1, Math.min(pollMs, deadline - ctx.now())))
    const now = await getRunData(ctx, conn, runId)
    const fresh = retestHistory(now, findingId).find(r => !before.has(r.id))
    if (fresh) {
      const result = { ...base, ...verdictToResult(fresh.verdict), verdict: fresh.verdict, summary: redactText(fresh.summary, { max: 1_000 }), elapsedMs: ctx.now() - started }
      const line = result.fixed === true
        ? `FIXED: Kovo's replay no longer reproduces "${base.title}". Consider kovo_triage_finding with status "fixed".`
        : result.fixed === false
          ? `STILL VULNERABLE: Kovo's replay still reproduces "${base.title}".`
          : `INCONCLUSIVE: Kovo could not decide whether "${base.title}" is fixed (the target may be unreachable or changed).`
      return textResult(`${line}\n${result.summary}\n\n${jsonBlock(result)}`, result)
    }
    const worker = (Array.isArray(now?.assignments) ? now.assignments : [])
      .filter(w => w && w.phase === 'retest' && w.stepId === findingId && Number(w.createdAt ?? 0) >= started - 5_000)
      .sort((x, y) => Number(y.createdAt ?? 0) - Number(x.createdAt ?? 0))[0]
    if (worker && FAILED_WORKER_STATUSES.has(worker.status)) {
      const result = { ...base, fixed: null, status: 'failed', summary: redactText(worker.outcome ?? `Retest worker ${worker.status}.`, { max: 600 }), elapsedMs: ctx.now() - started }
      return textResult(`Kovo Verify Fix retest ${worker.status} for ${findingId}: ${result.summary}\n\n${jsonBlock(result)}`, result, true)
    }
    if (ctx.now() >= deadline) {
      const result = { ...base, fixed: null, status: 'pending', summary: `No verdict within ${timeoutSec}s; the retest is still queued or running on the Kovo server.`, elapsedMs: ctx.now() - started }
      return textResult(`${result.summary} Call kovo_get_finding later to read the verdict (retests[]).\n\n${jsonBlock(result)}`, result)
    }
  }
}

async function toolTriageFinding(ctx, conn, raw) {
  const a = args(raw, ['findingId', 'status', 'note', 'runId'])
  const findingId = reqFindingId(a.findingId)
  if (a.status === undefined) throw new ToolError(`status is required: one of ${TRIAGE_STATUSES.join(', ')}.`)
  const status = optEnum(a.status, 'status', TRIAGE_STATUSES)
  if (a.note !== undefined && (typeof a.note !== 'string' || a.note.length > 4000)) throw new ToolError('note must be a string of at most 4000 characters.')
  let runId = optUuid(a.runId, 'runId')
  if (!runId) runId = (await loadFinding(ctx, conn, findingId, undefined)).runId
  const updated = await triageFinding(ctx, conn, { runId, findingId, status, ...(a.note !== undefined ? { notes: a.note } : {}) })
  const triage = updated?.operatorTriage ?? {}
  const result = {
    findingId,
    runId,
    triageStatus: triage.status ?? status,
    note: redactText(triage.notes ?? a.note ?? '', { max: 4_000 }),
    severityOverride: triage.severityOverride ?? null,
    updatedAt: triage.updatedAt ? new Date(Number(triage.updatedAt)).toISOString() : null,
  }
  return textResult(`Finding ${findingId} triage status is now "${result.triageStatus}".\n\n${jsonBlock(result)}`, result)
}

const TOOL_HANDLERS = Object.freeze({
  kovo_list_findings: toolListFindings,
  kovo_get_finding: toolGetFinding,
  kovo_verify_fix: toolVerifyFix,
  kovo_triage_finding: toolTriageFinding,
})

// --- JSON-RPC dispatch ----------------------------------------------------------------------------

/**
 * Create an MCP session bound to a Kovo connection. `handle(message)` resolves to a JSON-RPC
 * response object, or `null` for notifications.
 */
export function createMcpServer({ ctx, conn, log = () => {} }) {
  let initialized = false

  async function callTool(params) {
    if (!params || typeof params !== 'object' || typeof params.name !== 'string') {
      return { error: [ERR.INVALID_PARAMS, 'tools/call requires params.name.'] }
    }
    const handler = Object.hasOwn(TOOL_HANDLERS, params.name) ? TOOL_HANDLERS[params.name] : undefined
    if (!handler) return { error: [ERR.INVALID_PARAMS, `Unknown tool: ${params.name}. Available: ${Object.keys(TOOL_HANDLERS).join(', ')}.`] }
    try {
      return { result: await handler(ctx, conn, params.arguments) }
    } catch (error) {
      if (error instanceof ToolError || error instanceof CliError) {
        const hint = error instanceof CliError && error.hint ? `\nHint: ${error.hint}` : ''
        return { result: textResult(`${redactText(error.message, { max: 1_000 })}${hint}`, undefined, true) }
      }
      log(`kovo mcp: ${params.name} failed: ${redactText(error?.stack ?? error?.message ?? error, { max: 2_000 })}`)
      return { result: textResult(`Kovo tool ${params.name} failed: ${redactText(error?.message ?? error, { max: 500 })}`, undefined, true) }
    }
  }

  async function dispatch(method, params) {
    switch (method) {
      case 'initialize': {
        const requested = params?.protocolVersion
        initialized = true
        return {
          result: {
            protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : DEFAULT_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'kovo', version: CLI_VERSION },
            instructions: 'Kovo security findings for your app: list verified findings, fetch a fix brief with a redacted reproduction, verify a fix by server-side replay, and update triage.',
          },
        }
      }
      case 'ping':
        return { result: {} }
      case 'tools/list':
        return { result: { tools: TOOLS } }
      case 'tools/call':
        return callTool(params)
      default:
        return { error: [ERR.METHOD_NOT_FOUND, `Method not found: ${method}`] }
    }
  }

  async function handle(message) {
    if (!message || typeof message !== 'object' || Array.isArray(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      const id = message && typeof message === 'object' && !Array.isArray(message) && (typeof message.id === 'string' || typeof message.id === 'number') ? message.id : null
      // Responses to server-initiated requests (we send none) are ignored rather than answered.
      if (message && typeof message === 'object' && !Array.isArray(message) && message.jsonrpc === '2.0' && !('method' in message) && ('result' in message || 'error' in message)) return null
      return rpcError(id, ERR.INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request.')
    }
    const isNotification = !('id' in message)
    if (isNotification) {
      if (message.method === 'notifications/initialized') log('kovo mcp: client initialized')
      return null
    }
    if (typeof message.id !== 'string' && typeof message.id !== 'number') return rpcError(null, ERR.INVALID_REQUEST, 'JSON-RPC id must be a string or number.')
    if (message.params !== undefined && (typeof message.params !== 'object' || message.params === null)) {
      return rpcError(message.id, ERR.INVALID_PARAMS, 'params must be an object.')
    }
    try {
      const out = await dispatch(message.method, message.params)
      if (out.error) return rpcError(message.id, out.error[0], out.error[1])
      return { jsonrpc: '2.0', id: message.id, result: out.result }
    } catch (error) {
      log(`kovo mcp: internal error: ${redactText(error?.stack ?? error?.message ?? error, { max: 2_000 })}`)
      return rpcError(message.id, ERR.INTERNAL, 'Internal error.')
    }
  }

  return { handle, get initialized() { return initialized } }
}

/**
 * Serve MCP over newline-delimited JSON on `input`/`output` until `input` ends. Requests are handled
 * concurrently (a long `kovo_verify_fix` wait never blocks `ping`); each response is one line.
 */
export function serveStdio({ ctx, conn, input = process.stdin, output = process.stdout, log = line => process.stderr.write(`${line}\n`) }) {
  const server = createMcpServer({ ctx, conn, log })
  const write = msg => { if (msg) output.write(`${JSON.stringify(msg)}\n`) }
  const pending = new Set()
  const rl = createInterface({ input, crlfDelay: Infinity })
  rl.on('line', line => {
    if (!line.trim()) return
    if (Buffer.byteLength(line) > MAX_LINE_BYTES) {
      write(rpcError(null, ERR.INVALID_REQUEST, 'Message exceeds the 4 MiB limit.'))
      return
    }
    let parsed
    try {
      parsed = JSON.parse(line)
    } catch {
      write(rpcError(null, ERR.PARSE, 'Parse error: invalid JSON.'))
      return
    }
    const task = (Array.isArray(parsed)
      ? (parsed.length
        ? Promise.all(parsed.map(m => server.handle(m))).then(all => all.filter(Boolean)).then(all => (all.length ? all : null))
        : Promise.resolve(rpcError(null, ERR.INVALID_REQUEST, 'Empty JSON-RPC batch.')))
      : server.handle(parsed))
      .then(write)
      .catch(error => log(`kovo mcp: ${redactText(error?.message ?? error, { max: 500 })}`))
      .finally(() => pending.delete(task))
    pending.add(task)
  })
  return new Promise(resolve => {
    rl.on('close', async () => {
      await Promise.allSettled([...pending])
      resolve(0)
    })
  })
}

/** `kovo mcp`: resolve the Kovo connection (fail fast on a malformed token / insecure session file) and serve stdio. */
export async function cmdMcp(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const state = readState(home)
  const fallback = state.port
    ? { url: `http://${state.bind && !['0.0.0.0', '::', 'localhost'].includes(state.bind) ? state.bind : '127.0.0.1'}:${state.port}`, origin: `http://127.0.0.1:${state.port}` }
    : undefined
  const conn = resolveConnection(ctx, { url: flags.url, token: flags.token, home, fallback })
  // A client that disconnects mid-write must not crash the server with an unhandled EPIPE.
  process.stdout.on('error', error => ctx.err(`kovo mcp: stdout closed (${redactText(error?.code ?? error?.message ?? error, { max: 200 })})`))
  ctx.err(`kovo mcp ${CLI_VERSION}: serving MCP on stdio for ${conn.url} (session: ${conn.token ? conn.tokenSource : 'none — run `kovo login`'})`)
  // KOVO_MCP_POLL_MS tunes the Verify Fix poll interval (bounded 10ms..60s; default 3s).
  const pollRaw = Number.parseInt(String(ctx.env.KOVO_MCP_POLL_MS ?? ''), 10)
  const pollMs = ctx.pollMs ?? (Number.isFinite(pollRaw) ? Math.min(60_000, Math.max(10, pollRaw)) : undefined)
  return serveStdio({ ctx: { ...ctx, pollMs }, conn, output: { write: s => ctx.write(s) }, log: line => ctx.err(line) })
}
