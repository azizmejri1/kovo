// `kovo runs ...` and `kovo scan ...` — headless scans driven entirely over Kovo's Web-RPC.
// Never runs an in-process scanner: every step is a server function call on the running server.
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, resolve } from 'node:path'
import { effectiveSeverity, isReportableFinding } from './fix-prompt.mjs'
import { resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { readState } from './stack.mjs'
import { CliError, parseIntOption, parseNumberOption, table } from './util.mjs'

export const SEVERITY_ORDER = Object.freeze({ informational: 0, low: 1, medium: 2, high: 3, critical: 4 })
export const FAIL_ON_LEVELS = Object.freeze(['critical', 'high', 'medium', 'low'])
export const TERMINAL_STATUSES = Object.freeze(['complete', 'failed', 'stopped', 'paused', 'budget_paused'])
export const DEFAULT_GOAL = 'Find, verify, and report exploitable security vulnerabilities in the approved origins.'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Reportable = confirmed + static advisory, never superseded or operator-suppressed (`projectRunFindings` buckets). */
export function isVerified(finding) {
  return isReportableFinding(finding)
}

/**
 * Reportable results of an emitted Kovo SARIF log (`tierSection` confirmed / static advisory, never
 * suppressed). BH1-02: `kovo scan` gates CI on exactly this set so the exit code always agrees with SARIF.
 */
export function sarifReportableFindings(sarifContent) {
  let log
  try {
    log = typeof sarifContent === 'string' ? JSON.parse(sarifContent) : sarifContent
  } catch {
    throw new CliError('The SARIF export is not valid JSON; cannot compute the scan result.')
  }
  const out = []
  for (const run of Array.isArray(log?.runs) ? log.runs : []) {
    for (const r of Array.isArray(run?.results) ? run.results : []) {
      const k = r?.properties?.kovo
      if (r?.suppressions?.length || (k?.tierSection !== 'confirmed' && k?.tierSection !== 'static_advisory')) continue
      const status = k.tierSection === 'confirmed' ? 'confirmed' : 'static_verified'
      out.push({ id: String(k.findingId ?? ''), severity: String(k.effectiveSeverity ?? k.severity ?? 'medium'), status })
    }
  }
  return out
}

/** 0 = complete & clean, 2 = verified findings >= threshold (effective severity), 1 = incomplete run. */
export function determineExitCode(findings, failOn, runStatus) {
  const threshold = SEVERITY_ORDER[failOn] ?? SEVERITY_ORDER.high
  if ((findings ?? []).some(f => isVerified(f) && (SEVERITY_ORDER[effectiveSeverity(f)] ?? 0) >= threshold)) return 2
  if (runStatus && runStatus !== 'complete') return 1
  return 0
}

export function severityBreakdown(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 }
  for (const f of findings ?? []) if (isVerified(f)) counts[effectiveSeverity(f)] += 1
  return counts
}

function requireRunId(raw) {
  if (!raw || !UUID_RE.test(String(raw))) throw new CliError('A run id (UUID) is required, e.g. `kovo runs inspect <run-id>`.')
  return String(raw)
}

function connect(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const state = readState(home)
  const fallback = state.port ? { url: `http://${state.bind && !['0.0.0.0', '::', 'localhost'].includes(state.bind) ? state.bind : '127.0.0.1'}:${state.port}`, origin: `http://127.0.0.1:${state.port}` } : undefined
  return resolveConnection(ctx, { url: flags.url, token: flags.token, home, fallback })
}

/** Compact, stable summary of `runData` (no raw HTTP exchanges or evidence bodies). */
export function summarizeRun(data, reportable) {
  const run = data?.run ?? {}
  const findings = Array.isArray(data?.findings) ? data.findings : []
  const byId = new Map(findings.map(f => [f?.id, f]))
  // `reportable` (from SARIF) wins; its severity is already effective and its status the reportable tier.
  const verified = reportable
    ? reportable.map(r => {
      const f = byId.get(r.id)
      return { id: r.id, severity: r.severity, status: r.status, title: f?.title, origin: f?.origin, cwe: f?.cwe }
    })
    : findings.filter(isVerified)
  return {
    id: run.id,
    projectId: run.projectId,
    project: data?.project?.name,
    goal: run.goal,
    status: run.status,
    phase: run.phase,
    capabilityTier: run.capabilityTier,
    budgetUsd: run.budgetUsd,
    spentUsd: run.spentUsd ?? run.costUsd,
    totals: data?.projection?.totals,
    findings: {
      total: findings.length,
      verified: verified.length,
      bySeverity: severityBreakdown(verified),
      byStatus: findings.reduce((acc, f) => ({ ...acc, [f.status]: (acc[f.status] ?? 0) + 1 }), {}),
    },
    verifiedFindings: verified
      .sort((a, b) => (SEVERITY_ORDER[effectiveSeverity(b)] ?? 0) - (SEVERITY_ORDER[effectiveSeverity(a)] ?? 0))
      .map(f => ({ id: f.id, severity: effectiveSeverity(f), status: f.status, title: f.title, origin: f.origin, cwe: f.cwe ?? null })),
    reports: (Array.isArray(data?.reports) ? data.reports : []).map(r => ({ id: r.id, version: r.version })),
  }
}

function printSummary(ctx, s) {
  ctx.out(`Run       : ${s.id}`)
  if (s.project) ctx.out(`Project   : ${s.project}`)
  ctx.out(`Status    : ${s.status} (phase: ${s.phase})`)
  if (s.goal) ctx.out(`Goal      : ${String(s.goal).split('\n')[0].slice(0, 120)}`)
  const sev = s.findings.bySeverity
  ctx.out(`Findings  : ${s.findings.verified} verified of ${s.findings.total} (critical ${sev.critical}, high ${sev.high}, medium ${sev.medium}, low ${sev.low}, info ${sev.informational})`)
  if (s.verifiedFindings.length) {
    ctx.out('')
    ctx.out(table(s.verifiedFindings.map(f => [f.severity.toUpperCase(), f.status, f.origin ?? '', f.title ?? '']), ['SEVERITY', 'STATUS', 'ORIGIN', 'TITLE']))
  }
}

function writeOutput(ctx, path, content) {
  const target = isAbsolute(path) ? path : resolve(ctx.cwd, path)
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, content, { mode: 0o600 })
  return target
}

export async function cmdRunsList(ctx, flags) {
  const conn = connect(ctx, flags)
  const limit = parseIntOption('limit', flags.limit ?? '20', { min: 1, max: 1000 })
  if (flags.project && !UUID_RE.test(flags.project)) throw new CliError('--project must be a project id (UUID).')
  const workspace = await rpcCall(ctx, conn, 'workspaceData', undefined)
  let runs = (workspace?.recentRuns ?? []).map(r => ({ ...r, createdAt: r.startedAt }))
  if (runs.length) {
    // The run-shell index lists every run in the workspace (newest first), not just the recent 15.
    const shell = await rpcCall(ctx, conn, 'runShellData', { runId: runs[0].id })
    if (Array.isArray(shell?.runs) && shell.runs.length) runs = shell.runs
  }
  if (flags.project) runs = runs.filter(r => r.projectId === flags.project)
  runs = runs.slice(0, limit)
  if (flags.json) {
    ctx.out(JSON.stringify(runs.map(r => ({ id: r.id, projectId: r.projectId, projectName: r.projectName, status: r.status, phase: r.phase, findings: r.findings, createdAt: r.createdAt, goal: r.goal })), null, 2))
    return 0
  }
  if (!runs.length) {
    ctx.out('No runs yet. Start one with `kovo scan --origin <url>`.')
    return 0
  }
  ctx.out(table(runs.map(r => [r.id, r.status, r.phase, r.findings ?? '', r.projectName ?? '', r.createdAt ? new Date(r.createdAt).toISOString() : '']),
    ['RUN', 'STATUS', 'PHASE', 'FINDINGS', 'PROJECT', 'CREATED']))
  return 0
}

export async function cmdRunsInspect(ctx, flags, positionals) {
  const runId = requireRunId(positionals[0])
  const conn = connect(ctx, flags)
  const summary = summarizeRun(await rpcCall(ctx, conn, 'runData', { runId }))
  if (flags.json) ctx.out(JSON.stringify(summary, null, 2))
  else printSummary(ctx, summary)
  return 0
}

async function exportReport(ctx, conn, runId, format, data) {
  if (format === 'json') {
    const summary = summarizeRun(data ?? await rpcCall(ctx, conn, 'runData', { runId }))
    return { filename: `kovo-run-${runId.slice(0, 8)}.json`, content: `${JSON.stringify(summary, null, 2)}\n` }
  }
  if (format === 'sarif') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    const res = await rpcCall(ctx, conn, 'exportSarifAction', latest?.id ? { runId, reportId: latest.id } : { runId })
    return { filename: res.filename, content: res.content }
  }
  if (format === 'markdown') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    if (!latest?.id) throw new CliError(`Run ${runId} has no report yet; Markdown export needs a completed report.`)
    const res = await rpcCall(ctx, conn, 'downloadReportMarkdown', { runId, reportId: latest.id })
    return { filename: res.filename, content: res.content }
  }
  throw new CliError(`--format must be sarif, markdown, or json (got "${format}").`)
}

export async function cmdRunsExport(ctx, flags, positionals) {
  const runId = requireRunId(positionals[0])
  const format = flags.format ?? 'sarif'
  if (!['sarif', 'markdown', 'json'].includes(format)) throw new CliError(`--format must be sarif, markdown, or json (got "${format}").`)
  const conn = connect(ctx, flags)
  const report = await exportReport(ctx, conn, runId, format)
  if (flags.out) {
    const path = writeOutput(ctx, flags.out, report.content)
    ctx.err(`[kovo] Wrote ${format} report to ${path}`)
  } else {
    ctx.write(report.content.endsWith('\n') ? report.content : `${report.content}\n`)
  }
  return 0
}

function normalizeOrigin(raw) {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`--origin must be an absolute http(s) URL (got "${raw}").`)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new CliError('--origin must use http:// or https://.')
  return parsed.origin
}

function hostLabel(origin) {
  try {
    return new URL(origin).host
  } catch {
    return origin
  }
}

export async function cmdScan(ctx, flags) {
  const origins = [...new Set((flags.origin ?? []).map(normalizeOrigin))]
  if (!origins.length && !flags.project) throw new CliError('Provide at least one --origin <url> (or --project <id>).', { hint: 'kovo scan --origin https://staging.example.com' })
  if (flags.project && !UUID_RE.test(flags.project)) throw new CliError('--project must be a project id (UUID).')
  const failOn = flags['fail-on'] ?? 'high'
  if (!FAIL_ON_LEVELS.includes(failOn)) throw new CliError(`--fail-on must be one of ${FAIL_ON_LEVELS.join('|')} (got "${failOn}").`)
  const tierRaw = parseIntOption('tier', flags.tier, { min: 0, max: 3 })
  const budgetUsd = parseNumberOption('budget-usd', flags['budget-usd'], { min: 0.1, max: 500 })
  const maxRps = parseIntOption('max-rps', flags['max-rps'], { min: 1, max: 1000 })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '3600', { min: 10, max: 7 * 24 * 3600 })
  const pollMs = ctx.pollMs ?? 5_000
  const log = flags.json ? () => {} : ctx.err
  const conn = connect(ctx, flags)

  // 1. Project: reuse --project (adding any new --origin as first-party assets) or create one.
  let projectId = flags.project
  if (projectId) {
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId })
    const known = new Set((detail?.assets ?? []).map(a => a.origin))
    for (const origin of origins.filter(o => !known.has(o))) {
      await rpcCall(ctx, conn, 'addProjectAsset', { requestId: randomUUID(), projectId, origin, source: 'kovo CLI', thirdParty: false })
    }
  } else {
    const name = (flags.name ?? `CLI scan · ${origins.map(hostLabel).join(', ')}`).slice(0, 160)
    const project = await rpcCall(ctx, conn, 'createProject', { requestId: randomUUID(), name, seeds: origins, environment: 'public' })
    projectId = project?.id
    if (!projectId) throw new CliError('createProject returned no project id.')
    log(`[kovo] Created project ${projectId} (${name})`)
  }

  // 2. Run (createRun auto-starts discovery and moves to scope review).
  const goalParts = [flags.goal ?? DEFAULT_GOAL]
  if (flags.repo) goalParts.push(`Source repository for context: ${flags.repo}`)
  const runInput = {
    requestId: randomUUID(),
    projectId,
    goal: goalParts.join('\n\n').slice(0, 8000),
    sourceMode: 'public',
    ...(tierRaw !== undefined ? { capabilityTier: tierRaw } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd } : {}),
    ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
  }
  const created = await rpcCall(ctx, conn, 'createRun', runInput)
  const runId = created?.id
  if (!runId) throw new CliError('createRun returned no run id.')
  log(`[kovo] Created run ${runId}; waiting for discovery to finish ...`)

  // 3. Approve scope once discovery lands in review (bounded wait).
  const deadline = ctx.now() + timeoutSec * 1000
  let data = await rpcCall(ctx, conn, 'runData', { runId })
  while (!(data?.run?.phase === 'review' && data?.run?.status === 'waiting' && !data?.subdomainDiscoveryPending)) {
    if (data?.run && !['consent', 'discovery', 'review'].includes(data.run.phase)) break
    if (TERMINAL_STATUSES.includes(data?.run?.status) && data?.run?.phase !== 'review') break
    if (ctx.now() >= deadline) throw new CliError(`Timed out waiting for run ${runId} discovery.`)
    await ctx.sleep(Math.min(pollMs, 2_000))
    data = await rpcCall(ctx, conn, 'runData', { runId })
  }
  if (data?.run?.phase === 'review') {
    const candidates = Array.isArray(data.run.candidates) ? data.run.candidates : []
    const wanted = new Set(origins)
    let assetIds = candidates.filter(c => !c.thirdParty && wanted.has(c.origin)).map(c => c.id)
    if (!assetIds.length && !origins.length) {
      assetIds = Array.isArray(data.recommendedScopeAssetIds) && data.recommendedScopeAssetIds.length
        ? data.recommendedScopeAssetIds
        : candidates.filter(c => !c.thirdParty).map(c => c.id)
    }
    if (!assetIds.length) throw new CliError(`None of the requested origins are scannable candidates for run ${runId}.`)
    await rpcCall(ctx, conn, 'commandRun', {
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds,
      expectedScopeRevision: Number(data.run.scopeRevision ?? 0),
      consent: true,
      ...(tierRaw !== undefined ? { capabilityTier: tierRaw } : {}),
      ...(budgetUsd !== undefined ? { budgetUsd } : {}),
      ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
    })
    log(`[kovo] Approved ${assetIds.length} origin(s); scan started.`)
  }

  if (flags.wait === false) {
    if (flags.json) ctx.out(JSON.stringify({ runId, projectId, url: `${conn.origin}/runs/${runId}` }, null, 2))
    else ctx.out(runId)
    return 0
  }

  // 4. Wait for a terminal status.
  let lastLine = ''
  data = await rpcCall(ctx, conn, 'runData', { runId })
  while (!TERMINAL_STATUSES.includes(data?.run?.status)) {
    const line = `${data?.run?.phase}/${data?.run?.status}`
    if (line !== lastLine) {
      log(`[kovo] ${runId.slice(0, 8)} ${line}`)
      lastLine = line
    }
    if (ctx.now() >= deadline) {
      await rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'stop' }).catch(() => {})
      throw new CliError(`Scan timed out after ${timeoutSec}s; run ${runId} was stopped.`, { hint: `Inspect it with \`kovo runs inspect ${runId}\`.` })
    }
    await ctx.sleep(pollMs)
    data = await rpcCall(ctx, conn, 'runData', { runId })
  }

  // 5. Reports + exit code.
  const written = {}
  const sarif = await exportReport(ctx, conn, runId, 'sarif', data)
  if (flags.sarif) written.sarif = writeOutput(ctx, flags.sarif, sarif.content)
  if (flags.markdown) {
    try {
      written.markdown = writeOutput(ctx, flags.markdown, (await exportReport(ctx, conn, runId, 'markdown', data)).content)
    } catch (error) {
      log(`[kovo] Markdown export skipped: ${error.message}`)
    }
  }
  const reportable = sarifReportableFindings(sarif.content)
  const summary = summarizeRun(data, reportable)
  const exitCode = determineExitCode(reportable, failOn, data?.run?.status)
  if (flags.json) {
    ctx.out(JSON.stringify({ ...summary, failOn, exitCode, url: `${conn.origin}/runs/${runId}`, reports: written }, null, 2))
  } else {
    printSummary(ctx, summary)
    ctx.out('')
    for (const [kind, path] of Object.entries(written)) ctx.out(`${kind.padEnd(9)} : ${path}`)
    ctx.out(`View      : ${conn.origin}/runs/${runId}`)
    ctx.out(`Result    : ${exitCode === 0 ? 'PASS' : exitCode === 2 ? `FAIL (verified findings >= ${failOn})` : `INCOMPLETE (run ${summary.status})`}`)
  }
  return exitCode
}
