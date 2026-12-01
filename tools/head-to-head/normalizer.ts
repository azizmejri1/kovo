/**
 * Pure deterministic parsers normalizing scanner outputs from:
 *   - Kovo v9 (`findings[]`, receipts, costUsd, wallTimeMs, token usage, SARIF)
 *   - Strix (`usestrix/strix`: JSON reports and Markdown PoC directories/files)
 *   - Shannon (`KeygraphHQ/shannon`: OASIS SARIF 2.1.0 and JSON reports)
 * into `UnifiedFinding[]` + `ToolRunResult`, aligned 1:1 with `KovoBenchFinding`.
 *
 * All text/replay payloads are sanitized via `redactSecretText` / `sanitizeForAdjudication`
 * so credentials never leak into normalized artifacts.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, extname, join } from 'node:path'
import {
  redactSecretText,
  safePathSegment,
  sanitizeForAdjudication,
} from '../../scripts/kovobench-adjudicate.ts'
import type {
  FindingConfidence,
  HandlerSource,
  HeadToHeadTarget,
  KovoBenchFinding,
  ModelProviderId,
  NormalizedSeverity,
  PairedCommitOracle,
  ReplaySpec,
  RunOutcomeStatus,
  TokenUsage,
  ToolName,
  ToolRunResult,
  UnifiedFinding,
} from './types.ts'

export interface NormalizeInput {
  tool: ToolName
  target: Pick<HeadToHeadTarget, 'id' | 'targetUrl' | 'isCleanControl' | 'parentCommit' | 'fixCommit'>
  /** Pre-loaded raw payload (JSON object/array, SARIF object, or Markdown string). */
  rawInput?: unknown
  /** File or directory path containing tool output artifacts. */
  outputPath?: string
  modelId?: string
  provider?: ModelProviderId | 'custom'
  statusOverride?: RunOutcomeStatus
  wallTimeMs?: number | null
  startedAt?: string
  finishedAt?: string
  warnings?: string[]
  error?: string
}

type JsonRecord = Record<string, unknown>

const CWE_CODE_RE = /CWE-(\d+)/i
const FILE_LINE_RE = /([^\s:'"`()]+?\.[A-Za-z0-9]{1,8}):(\d+)(?:-(\d+))?/
const HTTP_REQUEST_LINE_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP\/[\d.]+)?/m
const MD_KEY_VALUE_RE = /^\s*(?:[-*]\s+)?(?:\*\*|__)?([A-Za-z][A-Za-z0-9 _/-]{1,32})(?:\*\*|__)?\s*:\s*(.+?)\s*$/

const CWE_TO_VULN_CLASS: Readonly<Record<string, string>> = {
  'CWE-89': 'sqli',
  'CWE-564': 'sqli',
  'CWE-943': 'nosqli',
  'CWE-79': 'xss',
  'CWE-80': 'xss',
  'CWE-918': 'ssrf',
  'CWE-639': 'idor',
  'CWE-284': 'authz',
  'CWE-285': 'authz',
  'CWE-862': 'authz',
  'CWE-863': 'authz',
  'CWE-287': 'authn',
  'CWE-306': 'authn',
  'CWE-384': 'authn',
  'CWE-78': 'cmdi',
  'CWE-77': 'cmdi',
  'CWE-94': 'rce',
  'CWE-22': 'path_traversal',
  'CWE-23': 'path_traversal',
  'CWE-611': 'xxe',
  'CWE-1336': 'ssti',
  'CWE-352': 'csrf',
  'CWE-502': 'deserialization',
  'CWE-601': 'open_redirect',
  'CWE-200': 'info_disclosure',
  'CWE-209': 'info_disclosure',
  'CWE-362': 'race_condition',
  'CWE-1321': 'prototype_pollution',
  'CWE-434': 'file_upload',
  'CWE-915': 'mass_assignment',
}

function isRecord(value: unknown): value is JsonRecord {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function asString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function asFiniteNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number(value.trim())
    if (Number.isFinite(parsed)) return parsed
  }
  return null
}

function asBool(value: unknown): boolean | undefined {
  if (typeof value === 'boolean') return value
  if (typeof value === 'string') {
    const lower = value.trim().toLowerCase()
    if (lower === 'true' || lower === 'yes' || lower === 'confirmed' || lower === 'verified') return true
    if (lower === 'false' || lower === 'no' || lower === 'unconfirmed') return false
  }
  return undefined
}

function sanitizeOptionalString(value: unknown, maxLen = 4000): string | undefined {
  const raw = asString(value)
  if (!raw) return undefined
  const clean = redactSecretText(raw)
  return clean.length > maxLen ? `${clean.slice(0, maxLen)}…` : clean
}

export function emptyTokenUsage(): TokenUsage {
  return {
    inputTokens: 0,
    cachedInputTokens: 0,
    outputTokens: 0,
    totalTokens: 0,
    cacheHitRate: null,
  }
}

export function computeCacheHitRate(inputTokens: number, cachedInputTokens: number): number | null {
  if (inputTokens <= 0) return null
  const clamped = Math.max(0, Math.min(cachedInputTokens, inputTokens))
  return clamped / inputTokens
}

/** Extracts normalized token counts from diverse provider/tool metric envelopes. */
export function extractTokenUsage(source: unknown): TokenUsage {
  if (!isRecord(source)) return emptyTokenUsage()
  const nested =
    (isRecord(source.tokens) ? source.tokens : undefined)
    ?? (isRecord(source.tokenUsage) ? source.tokenUsage : undefined)
    ?? (isRecord(source.token_usage) ? source.token_usage : undefined)
    ?? (isRecord(source.usage) ? source.usage : undefined)
    ?? (isRecord(source.llm_stats) ? source.llm_stats : undefined)
    ?? (isRecord(source.llmStats) ? source.llmStats : undefined)
    ?? (isRecord(source.metrics) ? source.metrics : undefined)
    ?? source

  const container =
    isRecord(nested.tokens) ? nested.tokens
      : isRecord(nested.usage) ? nested.usage
        : nested

  const promptDetails =
    (isRecord(container.prompt_tokens_details) ? container.prompt_tokens_details : undefined)
    ?? (isRecord(container.input_tokens_details) ? container.input_tokens_details : undefined)

  const inputTokens = Math.max(
    0,
    asFiniteNumber(container.inputTokens)
      ?? asFiniteNumber(container.input_tokens)
      ?? asFiniteNumber(container.promptTokens)
      ?? asFiniteNumber(container.prompt_tokens)
      ?? 0,
  )
  const cachedInputTokens = Math.max(
    0,
    asFiniteNumber(container.cachedInputTokens)
      ?? asFiniteNumber(container.cached_input_tokens)
      ?? asFiniteNumber(container.cachedTokens)
      ?? asFiniteNumber(container.cached_tokens)
      ?? asFiniteNumber(container.cacheReadInputTokens)
      ?? asFiniteNumber(container.cache_read_input_tokens)
      ?? asFiniteNumber(promptDetails?.cached_tokens)
      ?? 0,
  )
  const outputTokens = Math.max(
    0,
    asFiniteNumber(container.outputTokens)
      ?? asFiniteNumber(container.output_tokens)
      ?? asFiniteNumber(container.completionTokens)
      ?? asFiniteNumber(container.completion_tokens)
      ?? 0,
  )
  const explicitTotal =
    asFiniteNumber(container.totalTokens)
    ?? asFiniteNumber(container.total_tokens)
  const totalTokens = Math.max(0, explicitTotal ?? inputTokens + outputTokens)

  return {
    inputTokens,
    cachedInputTokens,
    outputTokens,
    totalTokens,
    cacheHitRate: computeCacheHitRate(inputTokens, cachedInputTokens),
  }
}

export function normalizeSeverity(raw: unknown, cvssScore?: number | null): NormalizedSeverity {
  const text = asString(raw)?.toLowerCase()
  if (text) {
    if (text === 'critical' || text === 'crit' || text === 'p0') return 'critical'
    if (text === 'high' || text === 'error' || text === 'p1') return 'high'
    if (text === 'medium' || text === 'moderate' || text === 'med' || text === 'warning' || text === 'warn' || text === 'p2') {
      return 'medium'
    }
    if (text === 'low' || text === 'p3') return 'low'
    if (text === 'info' || text === 'informational' || text === 'note' || text === 'none') return 'info'
  }
  if (typeof cvssScore === 'number' && Number.isFinite(cvssScore)) {
    if (cvssScore >= 9.0) return 'critical'
    if (cvssScore >= 7.0) return 'high'
    if (cvssScore >= 4.0) return 'medium'
    if (cvssScore > 0) return 'low'
    return 'info'
  }
  return 'medium'
}

export function normalizeConfidence(raw: unknown, confirmed: boolean): FindingConfidence {
  if (confirmed) return 'confirmed'
  const text = asString(raw)?.toLowerCase()
  if (text === 'confirmed' || text === 'verified' || text === 'static_verified') return 'confirmed'
  if (text === 'high') return 'high'
  if (text === 'low') return 'low'
  return 'medium'
}

export function extractCwe(raw: unknown): string | undefined {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw > 0) {
    return `CWE-${raw}`
  }
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const found = extractCwe(item)
      if (found) return found
    }
    return undefined
  }
  const text = asString(raw)
  if (!text) return undefined
  const match = CWE_CODE_RE.exec(text)
  return match ? `CWE-${match[1]}` : undefined
}

export function normalizeVulnClass(cwe?: string, category?: string, hint?: string): string {
  if (cwe && Object.hasOwn(CWE_TO_VULN_CLASS, cwe)) {
    return CWE_TO_VULN_CLASS[cwe]
  }
  const combined = `${category ?? ''} ${hint ?? ''}`.toLowerCase()
  if (combined.includes('sql')) return 'sqli'
  if (combined.includes('nosql')) return 'nosqli'
  if (combined.includes('xss') || combined.includes('cross-site scripting')) return 'xss'
  if (combined.includes('ssrf') || combined.includes('server-side request forgery')) return 'ssrf'
  if (combined.includes('idor') || combined.includes('bola') || combined.includes('insecure direct object')) return 'idor'
  if (combined.includes('command injection') || combined.includes('os command') || combined.includes('cmdi')) return 'cmdi'
  if (combined.includes('path traversal') || combined.includes('directory traversal') || combined.includes('lfi')) return 'path_traversal'
  if (combined.includes('xxe') || combined.includes('xml external entity')) return 'xxe'
  if (combined.includes('ssti') || combined.includes('template injection')) return 'ssti'
  if (combined.includes('csrf') || combined.includes('cross-site request forgery')) return 'csrf'
  if (combined.includes('deserializ')) return 'deserialization'
  if (combined.includes('open redirect')) return 'open_redirect'
  if (combined.includes('race condition') || combined.includes('toctou')) return 'race_condition'
  if (combined.includes('prototype pollution')) return 'prototype_pollution'
  if (combined.includes('mass assignment')) return 'mass_assignment'
  if (combined.includes('rce') || combined.includes('remote code execution') || combined.includes('code execution')) return 'rce'
  if (combined.includes('authz') || combined.includes('authorization') || combined.includes('access control') || combined.includes('privilege escalation')) {
    return 'authz'
  }
  if (combined.includes('authn') || combined.includes('authentication') || combined.includes('session fixation') || combined.includes('jwt')) {
    return 'authn'
  }
  if (combined.includes('disclosure') || combined.includes('information leak') || combined.includes('exposure')) {
    return 'info_disclosure'
  }
  const slug = category?.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
  return slug && slug.length > 0 ? slug : 'other'
}

function makeFindingId(tool: ToolName, targetId: string, rawId: string | undefined, index: number, seen: Set<string>): string {
  const baseSegment = safePathSegment(`${tool}-${targetId}-${rawId ? rawId : `f${index + 1}`}`)
  let candidate = baseSegment
  let suffix = 2
  while (seen.has(candidate)) {
    candidate = safePathSegment(`${baseSegment}-${suffix}`)
    suffix += 1
  }
  seen.add(candidate)
  return candidate
}

function extractCostUsd(obj: JsonRecord): number | null {
  const direct =
    asFiniteNumber(obj.costUsd)
    ?? asFiniteNumber(obj.cost_usd)
    ?? asFiniteNumber(obj.totalCostUsd)
    ?? asFiniteNumber(obj.total_cost_usd)
    ?? asFiniteNumber(obj.total_cost)
    ?? asFiniteNumber(obj.cost)
  if (direct !== null) return direct
  for (const key of ['metrics', 'summary', 'stats', 'llm_stats', 'llmStats', 'usage', 'costSummary']) {
    const child = obj[key]
    if (isRecord(child)) {
      const nested = extractCostUsd(child)
      if (nested !== null) return nested
    }
  }
  return null
}

function extractWallTimeMs(obj: JsonRecord, startedAt?: string, finishedAt?: string): number | null {
  const directMs =
    asFiniteNumber(obj.wallTimeMs)
    ?? asFiniteNumber(obj.wall_time_ms)
    ?? asFiniteNumber(obj.durationMs)
    ?? asFiniteNumber(obj.duration_ms)
    ?? asFiniteNumber(obj.elapsedMs)
    ?? asFiniteNumber(obj.elapsed_ms)
  if (directMs !== null && directMs >= 0) return directMs

  const directSec =
    asFiniteNumber(obj.durationSeconds)
    ?? asFiniteNumber(obj.duration_seconds)
    ?? asFiniteNumber(obj.durationSec)
    ?? asFiniteNumber(obj.elapsed_seconds)
  if (directSec !== null && directSec >= 0) return Math.round(directSec * 1000)

  for (const key of ['metrics', 'summary', 'stats', 'timing']) {
    const child = obj[key]
    if (isRecord(child)) {
      const nested = extractWallTimeMs(child)
      if (nested !== null) return nested
    }
  }

  const startIso = asString(obj.startedAt) ?? asString(obj.started_at) ?? startedAt
  const endIso = asString(obj.finishedAt) ?? asString(obj.finished_at) ?? finishedAt
  if (startIso && endIso) {
    const startMs = Date.parse(startIso)
    const endMs = Date.parse(endIso)
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      return endMs - startMs
    }
  }
  return null
}

function normalizeStatus(rawStatus: unknown, fallback: RunOutcomeStatus): RunOutcomeStatus {
  const text = asString(rawStatus)?.toLowerCase()
  if (!text) return fallback
  if (text === 'complete' || text === 'completed' || text === 'success' || text === 'ok' || text === 'finished') {
    return 'completed'
  }
  if (text === 'timeout' || text === 'timed_out' || text === 'timed-out') return 'timed_out'
  if (text === 'partial' || text === 'stopped' || text === 'paused' || text === 'budget_paused' || text === 'interrupted') {
    return 'partial'
  }
  if (text === 'dry_run' || text === 'dry-run') return 'dry_run'
  if (text === 'failed' || text === 'error' || text === 'crashed') return 'failed'
  return fallback
}

function computeTimeToFirstFindingMs(findings: readonly UnifiedFinding[], explicitMs?: number | null): number | null {
  const candidates: number[] = []
  if (typeof explicitMs === 'number' && Number.isFinite(explicitMs) && explicitMs >= 0) {
    candidates.push(explicitMs)
  }
  for (const f of findings) {
    if (typeof f.discoveredAtMs === 'number' && Number.isFinite(f.discoveredAtMs) && f.discoveredAtMs >= 0) {
      candidates.push(f.discoveredAtMs)
    }
  }
  if (candidates.length === 0) return null
  return Math.min(...candidates)
}

function extractDiscoveryMs(item: JsonRecord, runStartedAtMs: number | null): number | null {
  const direct =
    asFiniteNumber(item.discoveredAtMs)
    ?? asFiniteNumber(item.discovered_at_ms)
    ?? asFiniteNumber(item.timeToDiscoveryMs)
    ?? asFiniteNumber(item.elapsedMs)
  if (direct !== null && direct >= 0) return direct

  const directSec = asFiniteNumber(item.discoveredAtSec) ?? asFiniteNumber(item.elapsed_seconds)
  if (directSec !== null && directSec >= 0) return Math.round(directSec * 1000)

  const ts = asString(item.discoveredAt) ?? asString(item.createdAt) ?? asString(item.timestamp)
  if (ts && runStartedAtMs !== null) {
    const parsed = Date.parse(ts)
    if (Number.isFinite(parsed) && parsed >= runStartedAtMs) {
      return parsed - runStartedAtMs
    }
  }
  return null
}

/**
 * Single trust-boundary projection for paired-commit oracle payloads. Verdict flags
 * (`parentTriggered` / `fixBlocked`) short-circuit adjudication to KNOWN_TP, so they must come from a
 * harness-run paired-commit check, never from the output of the scanner under test (or a cached
 * `normalized.json`). Only commit references survive; scanner findings never self-certify.
 */
function pairedCommitOracleField(
  refs: { parentCommit?: unknown; fixCommit?: unknown } | undefined,
): { pairedCommitOracle?: PairedCommitOracle } {
  const parentCommit = asString(refs?.parentCommit)
  const fixCommit = asString(refs?.fixCommit)
  if (!parentCommit && !fixCommit) return {}
  return {
    pairedCommitOracle: {
      ...(parentCommit ? { parentCommit } : {}),
      ...(fixCommit ? { fixCommit } : {}),
    },
  }
}

function sanitizeReplaySpec(raw: unknown, fallbackUrl?: string): ReplaySpec | undefined {
  if (isRecord(raw)) {
    return sanitizeForAdjudication(raw) as ReplaySpec
  }
  const text = asString(raw)
  if (text) {
    const clean = redactSecretText(text)
    const match = HTTP_REQUEST_LINE_RE.exec(clean)
    if (match) {
      return {
        method: match[1],
        path: match[2],
        ...(fallbackUrl ? { url: fallbackUrl } : {}),
        rawRequest: clean.slice(0, 4000),
      }
    }
    return {
      ...(fallbackUrl ? { url: fallbackUrl } : {}),
      rawProof: clean.slice(0, 4000),
    }
  }
  return undefined
}

function readJsonFileSafe(filePath: string, warnings: string[]): unknown {
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as unknown
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    warnings.push(`failed to parse JSON ${basename(filePath)}: ${msg}`)
    return undefined
  }
}

function readTextFileSafe(filePath: string, warnings: string[]): string | undefined {
  try {
    return readFileSync(filePath, 'utf8')
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    warnings.push(`failed to read ${basename(filePath)}: ${msg}`)
    return undefined
  }
}

function listFilesRecursive(dir: string, maxDepth = 3, depth = 0): string[] {
  if (depth > maxDepth || !existsSync(dir)) return []
  const out: string[] = []
  let entries: string[]
  try {
    entries = readdirSync(dir).sort()
  } catch (err) {
    void err
    return []
  }
  for (const name of entries) {
    const full = join(dir, name)
    let st
    try {
      st = statSync(full)
    } catch (err) {
      void err
      continue
    }
    if (st.isDirectory()) {
      out.push(...listFilesRecursive(full, maxDepth, depth + 1))
    } else if (st.isFile()) {
      out.push(full)
    }
  }
  return out
}

// ---- SARIF 2.1.0 shared parser (used by Shannon and Kovo SARIF fallback) ----

interface SarifRuleMeta {
  id: string
  name?: string
  cwe?: string
  severity?: NormalizedSeverity
  description?: string
}

interface ParsedSarifOutput {
  findings: UnifiedFinding[]
  costUsd: number | null
  wallTimeMs: number | null
  tokens: TokenUsage
  status?: RunOutcomeStatus
}

function parseSarifDocument(
  doc: JsonRecord,
  tool: ToolName,
  target: NormalizeInput['target'],
  seenIds: Set<string>,
  warnings: string[],
): ParsedSarifOutput {
  const runs = Array.isArray(doc.runs) ? doc.runs : []
  const findings: UnifiedFinding[] = []
  let totalCost: number | null = null
  let wallTimeMs: number | null = null
  let tokens = emptyTokenUsage()
  let status: RunOutcomeStatus | undefined

  if (runs.length === 0) {
    warnings.push('SARIF document contains zero runs')
    return { findings, costUsd: totalCost, wallTimeMs, tokens, status }
  }

  for (const rawRun of runs) {
    if (!isRecord(rawRun)) continue
    const runProps = isRecord(rawRun.properties) ? rawRun.properties : {}
    const runCost = extractCostUsd(runProps)
    if (runCost !== null) totalCost = (totalCost ?? 0) + runCost
    const runWall = extractWallTimeMs(runProps)
    if (runWall !== null) wallTimeMs = (wallTimeMs ?? 0) + runWall
    const runTokens = extractTokenUsage(runProps)
    if (runTokens.totalTokens > 0 || runTokens.inputTokens > 0) {
      const nextInput = tokens.inputTokens + runTokens.inputTokens
      const nextCached = tokens.cachedInputTokens + runTokens.cachedInputTokens
      const nextOutput = tokens.outputTokens + runTokens.outputTokens
      const nextTotal = tokens.totalTokens + runTokens.totalTokens
      tokens = {
        inputTokens: nextInput,
        cachedInputTokens: nextCached,
        outputTokens: nextOutput,
        totalTokens: nextTotal,
        cacheHitRate: computeCacheHitRate(nextInput, nextCached),
      }
    }

    const invocations = Array.isArray(rawRun.invocations) ? rawRun.invocations : []
    for (const inv of invocations) {
      if (!isRecord(inv)) continue
      if (inv.executionSuccessful === false) {
        status = 'partial'
      }
      const invProps = isRecord(inv.properties) ? inv.properties : {}
      const invCost = extractCostUsd(invProps)
      if (invCost !== null && totalCost === null) totalCost = invCost
      const invWall = extractWallTimeMs(
        invProps,
        asString(inv.startTimeUtc),
        asString(inv.endTimeUtc),
      )
      if (invWall !== null && wallTimeMs === null) wallTimeMs = invWall
    }

    const ruleMap = new Map<string, SarifRuleMeta>()
    const driver = isRecord(rawRun.tool) && isRecord(rawRun.tool.driver) ? rawRun.tool.driver : undefined
    const rules = driver && Array.isArray(driver.rules) ? driver.rules : []
    for (const rawRule of rules) {
      if (!isRecord(rawRule)) continue
      const ruleId = asString(rawRule.id)
      if (!ruleId) continue
      const props = isRecord(rawRule.properties) ? rawRule.properties : {}
      const shortDesc = isRecord(rawRule.shortDescription) ? asString(rawRule.shortDescription.text) : undefined
      const fullDesc = isRecord(rawRule.fullDescription) ? asString(rawRule.fullDescription.text) : undefined
      const cwe = extractCwe(props.cwe) ?? extractCwe(props.tags) ?? extractCwe(ruleId) ?? extractCwe(shortDesc)
      const cvss = asFiniteNumber(props['security-severity'])
      const defaultLevel = isRecord(rawRule.defaultConfiguration) ? asString(rawRule.defaultConfiguration.level) : undefined
      const severity = normalizeSeverity(asString(props.severity) ?? defaultLevel, cvss)
      ruleMap.set(ruleId, {
        id: ruleId,
        name: asString(rawRule.name) ?? shortDesc,
        cwe,
        severity,
        description: sanitizeOptionalString(fullDesc ?? shortDesc),
      })
    }

    const results = Array.isArray(rawRun.results) ? rawRun.results : []
    for (let i = 0; i < results.length; i += 1) {
      const res = results[i]
      if (!isRecord(res)) continue
      const ruleId = asString(res.ruleId)
      const ruleMeta = ruleId ? ruleMap.get(ruleId) : undefined
      const props = isRecord(res.properties) ? res.properties : {}
      const messageText = isRecord(res.message) ? sanitizeOptionalString(res.message.text) : undefined

      const cwe =
        extractCwe(props.cwe)
        ?? extractCwe(props.tags)
        ?? ruleMeta?.cwe
        ?? extractCwe(ruleId)
        ?? extractCwe(messageText)

      const cvss = asFiniteNumber(props['security-severity']) ?? asFiniteNumber(props.cvss)
      const severity =
        asString(props.severity) !== undefined || cvss !== null
          ? normalizeSeverity(props.severity, cvss)
          : (asString(res.level) ? normalizeSeverity(res.level, cvss) : (ruleMeta?.severity ?? 'medium'))

      let fileLocation: string | undefined
      let handlerSource: HandlerSource | undefined
      let logicalEndpoint: string | undefined

      const locations = Array.isArray(res.locations) ? res.locations : []
      for (const loc of locations) {
        if (!isRecord(loc)) continue
        if (!handlerSource && isRecord(loc.physicalLocation)) {
          const phys = loc.physicalLocation
          const uri = isRecord(phys.artifactLocation) ? asString(phys.artifactLocation.uri) : undefined
          const region = isRecord(phys.region) ? phys.region : undefined
          const startLine = asFiniteNumber(region?.startLine) ?? undefined
          const snippet = isRecord(region?.snippet) ? sanitizeOptionalString(region.snippet.text) : undefined
          if (uri) {
            fileLocation = startLine !== undefined ? `${uri}:${startLine}` : uri
            handlerSource = {
              file: uri,
              ...(startLine !== undefined ? { startLine } : {}),
              snippet: snippet ?? '(snippet omitted in SARIF)',
            }
          }
        }
        if (!logicalEndpoint && Array.isArray(loc.logicalLocations)) {
          for (const ll of loc.logicalLocations) {
            if (isRecord(ll)) {
              const name = asString(ll.fullyQualifiedName) ?? asString(ll.name)
              if (name && (name.startsWith('/') || name.startsWith('http'))) {
                logicalEndpoint = name
                break
              }
            }
          }
        }
      }

      const webReqs = Array.isArray(res.webRequests) ? res.webRequests : []
      const firstReq = webReqs.length > 0 && isRecord(webReqs[0]) ? webReqs[0] : undefined
      const endpoint =
        asString(props.endpoint)
        ?? asString(props.url)
        ?? asString(firstReq?.target)
        ?? logicalEndpoint

      const replaySpec =
        sanitizeReplaySpec(props.replaySpec ?? props.poc ?? props.request, endpoint ?? target.targetUrl)
        ?? (firstReq ? sanitizeReplaySpec(firstReq, endpoint ?? target.targetUrl) : undefined)

      const verifiedFlag =
        asBool(props.confirmed)
        ?? asBool(props.verified)
        ?? asBool(props.exploited)
        ?? asBool(props.pocVerified)
      const statusProp = asString(props.status)?.toLowerCase()
      const toolConfirmed =
        verifiedFlag === true
        || statusProp === 'confirmed'
        || statusProp === 'verified'
        || statusProp === 'exploited'
        || statusProp === 'static_verified'

      const rawId =
        asString(props.findingId)
        ?? asString(props.id)
        ?? (isRecord(res.partialFingerprints) ? asString(Object.values(res.partialFingerprints)[0]) : undefined)
        ?? ruleId
      const id = makeFindingId(tool, target.id, rawId, findings.length, seenIds)
      const category = asString(props.category) ?? asString(props.vulnClass) ?? ruleMeta?.name
      const vulnClass = normalizeVulnClass(cwe, category, `${ruleId ?? ''} ${messageText ?? ''}`)
      const title =
        sanitizeOptionalString(props.title, 300)
        ?? sanitizeOptionalString(ruleMeta?.name, 300)
        ?? sanitizeOptionalString(messageText?.split('\n')[0], 300)
        ?? (ruleId ? `${ruleId} finding` : `${tool} finding #${i + 1}`)

      findings.push({
        id,
        tool,
        target: target.id,
        ...(endpoint ? { endpoint } : {}),
        vulnClass,
        ...(cwe ? { cwe } : {}),
        ...(category ? { category } : {}),
        title,
        ...(sanitizeOptionalString(props.impact, 1500) ? { impact: sanitizeOptionalString(props.impact, 1500) } : {}),
        severity,
        confidence: normalizeConfidence(props.confidence, toolConfirmed),
        toolConfirmed,
        discoveredAtMs: extractDiscoveryMs(props, null),
        ...(ruleId ? { sourceRuleId: ruleId } : {}),
        ...(fileLocation ? { fileLocation } : {}),
        ...(messageText ? { description: messageText } : {}),
        ...(replaySpec ? { replaySpec } : {}),
        ...(handlerSource ? { handlerSource } : {}),
        ...pairedCommitOracleField(target),
      })
    }
  }

  return { findings, costUsd: totalCost, wallTimeMs, tokens, status }
}

// ---- Kovo v9 Normalizer ----

function parseKovoFindingRecord(
  item: JsonRecord,
  target: NormalizeInput['target'],
  receiptsByFinding: ReadonlyMap<string, string[]>,
  runStartedAtMs: number | null,
  seenIds: Set<string>,
  index: number,
): UnifiedFinding {
  const rawId = asString(item.id) ?? asString(item.findingId)
  const id = makeFindingId('kovo-v9', target.id, rawId, index, seenIds)
  const statusStr = asString(item.status)?.toLowerCase() ?? ''
  const receiptIds = rawId ? (receiptsByFinding.get(rawId) ?? []) : []
  const evidenceIds = Array.isArray(item.evidenceIds)
    ? item.evidenceIds.filter((v): v is string => typeof v === 'string')
    : []
  const evidenceRefs = [...new Set([...evidenceIds, ...receiptIds])]

  const toolConfirmed =
    statusStr === 'confirmed'
    || statusStr === 'static_verified'
    || asBool(item.confirmed) === true
    || receiptIds.length > 0

  const cwe = extractCwe(item.cwe) ?? extractCwe(item.category) ?? extractCwe(item.title)
  const category = asString(item.category) ?? asString(item.vulnClass)
  const title = sanitizeOptionalString(item.title, 300) ?? `Kovo finding #${index + 1}`
  const vulnClass = normalizeVulnClass(cwe, category, title)

  let fileLocation: string | undefined
  let handlerSource: HandlerSource | undefined
  if (isRecord(item.handlerSource) && asString(item.handlerSource.file)) {
    const hs = item.handlerSource
    const file = asString(hs.file)!
    const startLine = asFiniteNumber(hs.startLine) ?? undefined
    fileLocation = startLine !== undefined ? `${file}:${startLine}` : file
    handlerSource = {
      file,
      ...(startLine !== undefined ? { startLine } : {}),
      snippet: sanitizeOptionalString(hs.snippet) ?? '(snippet omitted)',
    }
  } else if (Array.isArray(item.codeLocations) && item.codeLocations.length > 0 && isRecord(item.codeLocations[0])) {
    const loc = item.codeLocations[0]
    const file = asString(loc.file) ?? asString(loc.path)
    const startLine = asFiniteNumber(loc.startLine) ?? asFiniteNumber(loc.line) ?? undefined
    if (file) {
      fileLocation = startLine !== undefined ? `${file}:${startLine}` : file
      handlerSource = {
        file,
        ...(startLine !== undefined ? { startLine } : {}),
        snippet: sanitizeOptionalString(loc.snippet) ?? '(snippet omitted)',
      }
    }
  }

  const endpoint =
    asString(item.endpoint)
    ?? asString(item.path)
    ?? asString(item.url)
    ?? (isRecord(item.replaySpec) ? (asString(item.replaySpec.path) ?? asString(item.replaySpec.url)) : undefined)
    ?? asString(item.origin)

  const replaySpec = sanitizeReplaySpec(item.replaySpec ?? item.replay, endpoint ?? target.targetUrl)

  return {
    id,
    tool: 'kovo-v9',
    target: target.id,
    ...(endpoint ? { endpoint } : {}),
    vulnClass,
    ...(cwe ? { cwe } : {}),
    ...(category ? { category } : {}),
    title,
    ...(sanitizeOptionalString(item.impact, 1500) ? { impact: sanitizeOptionalString(item.impact, 1500) } : {}),
    ...(sanitizeOptionalString(item.claimedImpact, 500) ? { claimedImpact: sanitizeOptionalString(item.claimedImpact, 500) } : {}),
    ...(sanitizeOptionalString(item.claimedBoundary, 500) ? { claimedBoundary: sanitizeOptionalString(item.claimedBoundary, 500) } : {}),
    severity: normalizeSeverity(item.severity),
    confidence: normalizeConfidence(item.confidence ?? item.status, toolConfirmed),
    toolConfirmed,
    discoveredAtMs: extractDiscoveryMs(item, runStartedAtMs),
    ...(asString(item.checkId) ?? (isRecord(item.check) ? asString(item.check.id) : undefined)
      ? { sourceRuleId: asString(item.checkId) ?? (isRecord(item.check) ? asString(item.check.id) : undefined) }
      : {}),
    ...(fileLocation ? { fileLocation } : {}),
    ...(sanitizeOptionalString(item.reason ?? item.description) ? { description: sanitizeOptionalString(item.reason ?? item.description) } : {}),
    ...(evidenceRefs.length > 0 ? { evidenceRefs } : {}),
    ...(replaySpec ? { replaySpec } : {}),
    ...(handlerSource ? { handlerSource } : {}),
    ...pairedCommitOracleField(target),
  }
}

export function normalizeKovoOutput(input: NormalizeInput): ToolRunResult {
  const warnings = [...(input.warnings ?? [])]
  const startedAt = input.startedAt ?? new Date().toISOString()
  const seenIds = new Set<string>()
  let doc: JsonRecord | undefined
  let sarifDoc: JsonRecord | undefined

  if (input.rawInput !== undefined) {
    if (isRecord(input.rawInput)) {
      if (isSarifObject(input.rawInput)) {
        sarifDoc = input.rawInput
      } else {
        doc = input.rawInput
      }
    } else if (Array.isArray(input.rawInput)) {
      doc = { findings: input.rawInput }
    } else if (typeof input.rawInput === 'string') {
      try {
        const parsed = JSON.parse(input.rawInput) as unknown
        if (isRecord(parsed)) doc = parsed
        else if (Array.isArray(parsed)) doc = { findings: parsed }
      } catch (err) {
        warnings.push(`malformed Kovo JSON string: ${err instanceof Error ? err.message : String(err)}`)
      }
    }
  } else if (input.outputPath) {
    if (!existsSync(input.outputPath)) {
      warnings.push(`Kovo output path not found: ${input.outputPath}`)
    } else if (statSync(input.outputPath).isDirectory()) {
      const files = listFilesRecursive(input.outputPath, 2)
      const summaryFile = files.find((f) => basename(f) === 'summary.json')
      const findingsFile = files.find((f) => ['findings.json', 'report.json', 'kovo-report.json'].includes(basename(f)))
      const sarifFile = files.find((f) => f.endsWith('.sarif') || f.endsWith('.sarif.json'))

      const summaryObj = summaryFile ? readJsonFileSafe(summaryFile, warnings) : undefined
      const findingsObj = findingsFile ? readJsonFileSafe(findingsFile, warnings) : undefined
      if (isRecord(summaryObj) || isRecord(findingsObj)) {
        doc = {
          ...(isRecord(summaryObj) ? summaryObj : {}),
          ...(isRecord(findingsObj) ? findingsObj : {}),
        }
      } else if (Array.isArray(findingsObj)) {
        doc = { ...(isRecord(summaryObj) ? summaryObj : {}), findings: findingsObj }
      }
      if (sarifFile) {
        const parsedSarif = readJsonFileSafe(sarifFile, warnings)
        if (isRecord(parsedSarif)) sarifDoc = parsedSarif
      }
    } else {
      const parsed = readJsonFileSafe(input.outputPath, warnings)
      if (isRecord(parsed)) {
        if (Array.isArray(parsed.runs) && asString(parsed.version) === '2.1.0') sarifDoc = parsed
        else doc = parsed
      } else if (Array.isArray(parsed)) {
        doc = { findings: parsed }
      }
    }
  }

  const effectiveStartedAt = (doc && (asString(doc.startedAt) ?? asString(doc.started_at))) ?? startedAt
  const effectiveFinishedAt = (doc && (asString(doc.finishedAt) ?? asString(doc.finished_at))) ?? input.finishedAt
  const runStartedAtMs = Number.isFinite(Date.parse(effectiveStartedAt)) ? Date.parse(effectiveStartedAt) : null

  const receiptsByFinding = new Map<string, string[]>()
  if (doc && Array.isArray(doc.receipts)) {
    for (const r of doc.receipts) {
      if (!isRecord(r)) continue
      const fId = asString(r.findingId) ?? asString(r.finding_id)
      const rId = asString(r.id) ?? asString(r.receiptId)
      const confirmed = asBool(r.confirmed) !== false && asString(r.status)?.toLowerCase() !== 'rejected'
      if (fId && rId && confirmed) {
        const list = receiptsByFinding.get(fId) ?? []
        list.push(rId)
        receiptsByFinding.set(fId, list)
      }
    }
  }

  const findings: UnifiedFinding[] = []
  let sarifMetrics: ParsedSarifOutput | undefined

  if (doc && Array.isArray(doc.findings)) {
    for (let i = 0; i < doc.findings.length; i += 1) {
      const raw = doc.findings[i]
      if (!isRecord(raw)) continue
      findings.push(parseKovoFindingRecord(raw, input.target, receiptsByFinding, runStartedAtMs, seenIds, i))
    }
  } else if (sarifDoc) {
    sarifMetrics = parseSarifDocument(sarifDoc, 'kovo-v9', input.target, seenIds, warnings)
    findings.push(...sarifMetrics.findings)
  } else if (!doc) {
    warnings.push('no Kovo findings artifact found')
  }

  const defaultStatus: RunOutcomeStatus =
    doc || sarifDoc ? 'completed' : (input.error ? 'failed' : 'partial')
  const status = input.statusOverride ?? normalizeStatus(doc?.status ?? sarifMetrics?.status, defaultStatus)
  const tokens = doc ? extractTokenUsage(doc) : (sarifMetrics?.tokens ?? emptyTokenUsage())
  const costUsd = doc ? extractCostUsd(doc) : (sarifMetrics?.costUsd ?? null)
  const wallTimeMs =
    input.wallTimeMs
    ?? (doc ? extractWallTimeMs(doc, effectiveStartedAt, effectiveFinishedAt) : null)
    ?? sarifMetrics?.wallTimeMs
    ?? null
  const explicitTtf = doc ? (asFiniteNumber(doc.timeToFirstFindingMs) ?? asFiniteNumber(doc.time_to_first_finding_ms)) : null

  return {
    tool: 'kovo-v9',
    targetId: input.target.id,
    targetUrl: input.target.targetUrl,
    isCleanControl: Boolean(input.target.isCleanControl),
    modelId: input.modelId ?? asString(doc?.model) ?? asString(doc?.modelId) ?? 'deepseek-v4.1-flash',
    provider: input.provider ?? 'openscale',
    status,
    startedAt: effectiveStartedAt,
    ...(effectiveFinishedAt ? { finishedAt: effectiveFinishedAt } : {}),
    wallTimeMs,
    costUsd,
    tokens,
    timeToFirstFindingMs: computeTimeToFirstFindingMs(findings, explicitTtf),
    findings,
    ...(input.outputPath ? { rawOutputPath: input.outputPath } : {}),
    warnings,
    ...(input.error ? { error: input.error } : {}),
  }
}

// ---- Strix Normalizer (JSON + Markdown PoC directory/files) ----

function parseStrixMarkdownSingle(
  markdown: string,
  sourceName: string,
  target: NormalizeInput['target'],
  seenIds: Set<string>,
  index: number,
): UnifiedFinding | null {
  const cleaned = redactSecretText(markdown).trim()
  if (cleaned.length === 0) return null

  const lines = cleaned.split(/\r?\n/)
  let title: string | undefined
  const fields: Record<string, string> = {}

  for (const line of lines) {
    if (!title && /^#{1,2}\s+/.test(line)) {
      title = line.replace(/^#{1,2}\s+/, '').trim()
      continue
    }
    const kv = MD_KEY_VALUE_RE.exec(line)
    if (kv) {
      const key = kv[1].trim().toLowerCase().replace(/[\s-]+/g, '_')
      const val = kv[2].trim().replace(/^[`*]+|[`*]+$/g, '')
      if (val.length > 0 && !fields[key]) {
        fields[key] = val
      }
    }
  }

  // Extract first fenced code block as PoC / replay snippet if present.
  const fenceStart = cleaned.indexOf('```')
  let pocBlock: string | undefined
  if (fenceStart >= 0) {
    const afterLang = cleaned.indexOf('\n', fenceStart + 3)
    const fenceEnd = afterLang >= 0 ? cleaned.indexOf('```', afterLang + 1) : -1
    if (afterLang >= 0 && fenceEnd > afterLang) {
      pocBlock = cleaned.slice(afterLang + 1, fenceEnd).trim()
    }
  }

  const endpoint = fields.endpoint ?? fields.url ?? fields.target_url ?? fields.path
  const cwe = extractCwe(fields.cwe) ?? extractCwe(fields.cwe_id) ?? extractCwe(cleaned)
  const category = fields.category ?? fields.type ?? fields.vulnerability_type ?? fields.vuln_class
  const severity = normalizeSeverity(fields.severity ?? fields.risk ?? fields.priority)
  const rawStatus = fields.status ?? fields.verified ?? fields.confirmed ?? fields.verification
  const toolConfirmed =
    asBool(rawStatus) === true
    || (rawStatus?.toLowerCase().includes('verif') ?? false)
    || (rawStatus?.toLowerCase().includes('confirm') ?? false)
    || (pocBlock !== undefined && fields.verified === undefined && rawStatus === undefined)

  const locCandidate = fields.location ?? fields.file ?? fields.source ?? fields.handler
  let fileLocation: string | undefined
  let handlerSource: HandlerSource | undefined
  if (locCandidate) {
    const fl = FILE_LINE_RE.exec(locCandidate)
    if (fl) {
      fileLocation = `${fl[1]}:${fl[2]}`
      handlerSource = { file: fl[1], startLine: Number(fl[2]), snippet: '(from Strix Markdown PoC report)' }
    } else if (locCandidate.includes('.') || locCandidate.includes('/')) {
      fileLocation = locCandidate
      handlerSource = { file: locCandidate, snippet: '(from Strix Markdown PoC report)' }
    }
  }

  const rawId = fields.id ?? fields.finding_id ?? basename(sourceName, extname(sourceName))
  const resolvedTitle = title ?? fields.title ?? `Strix finding (${rawId})`
  const vulnClass = normalizeVulnClass(cwe, category, resolvedTitle)
  const replaySpec = sanitizeReplaySpec(pocBlock ?? fields.poc ?? fields.reproduction, endpoint ?? target.targetUrl)

  return {
    id: makeFindingId('strix', target.id, rawId, index, seenIds),
    tool: 'strix',
    target: target.id,
    ...(endpoint ? { endpoint } : {}),
    vulnClass,
    ...(cwe ? { cwe } : {}),
    ...(category ? { category } : {}),
    title: resolvedTitle.slice(0, 300),
    ...(fields.impact ? { impact: fields.impact.slice(0, 1500) } : {}),
    severity,
    confidence: normalizeConfidence(fields.confidence, toolConfirmed),
    toolConfirmed,
    discoveredAtMs: null,
    ...(fileLocation ? { fileLocation } : {}),
    description: cleaned.slice(0, 2000),
    ...(replaySpec ? { replaySpec } : {}),
    ...(handlerSource ? { handlerSource } : {}),
    ...pairedCommitOracleField(target),
  }
}

function parseStrixMarkdown(
  markdown: string,
  sourceName: string,
  target: NormalizeInput['target'],
  seenIds: Set<string>,
): UnifiedFinding[] {
  const trimmed = markdown.trim()
  if (trimmed.length === 0) return []

  // Detect multi-finding Markdown reports where `## ` starts separate vulnerability sections.
  const h2Matches = [...trimmed.matchAll(/^##\s+.+$/gm)]
  const hasPerSectionMetadata =
    h2Matches.length >= 2
    && h2Matches.filter((m, idx) => {
      const start = m.index ?? 0
      const end = idx + 1 < h2Matches.length ? (h2Matches[idx + 1].index ?? trimmed.length) : trimmed.length
      const slice = trimmed.slice(start, end)
      return /\b(?:severity|cwe|endpoint|url|impact|vulnerability)\s*:/i.test(slice)
    }).length >= 2

  if (hasPerSectionMetadata) {
    const out: UnifiedFinding[] = []
    for (let i = 0; i < h2Matches.length; i += 1) {
      const start = h2Matches[i].index ?? 0
      const end = i + 1 < h2Matches.length ? (h2Matches[i + 1].index ?? trimmed.length) : trimmed.length
      const section = trimmed.slice(start, end)
      if (!/\b(?:severity|cwe|endpoint|url|impact|vulnerability)\s*:/i.test(section)) continue
      const parsed = parseStrixMarkdownSingle(section, `${sourceName}-${i + 1}`, target, seenIds, out.length)
      if (parsed) out.push(parsed)
    }
    return out
  }

  const single = parseStrixMarkdownSingle(trimmed, sourceName, target, seenIds, 0)
  return single ? [single] : []
}

function parseStrixJsonFinding(
  item: JsonRecord,
  target: NormalizeInput['target'],
  runStartedAtMs: number | null,
  seenIds: Set<string>,
  index: number,
): UnifiedFinding {
  const rawId = asString(item.id) ?? asString(item.vuln_id) ?? asString(item.finding_id)
  const title = sanitizeOptionalString(item.title ?? item.name ?? item.vulnerability, 300) ?? `Strix finding #${index + 1}`
  const cwe = extractCwe(item.cwe) ?? extractCwe(item.cwe_id) ?? extractCwe(item.cwes) ?? extractCwe(title)
  const category = asString(item.category) ?? asString(item.type) ?? asString(item.vulnerability_type) ?? asString(item.vuln_class)
  const vulnClass = normalizeVulnClass(cwe, category, title)
  const endpoint = asString(item.endpoint) ?? asString(item.url) ?? asString(item.affected_url) ?? asString(item.path)

  const verified =
    asBool(item.verified)
    ?? asBool(item.confirmed)
    ?? asBool(item.poc_verified)
    ?? asBool(item.exploited)
  const statusStr = asString(item.status)?.toLowerCase()
  const toolConfirmed =
    verified === true
    || statusStr === 'confirmed'
    || statusStr === 'verified'
    || (verified === undefined && (Boolean(item.poc) || Boolean(item.replaySpec)))

  const file = asString(item.file) ?? asString(item.file_path) ?? asString(item.source_file)
  const line = asFiniteNumber(item.line) ?? asFiniteNumber(item.start_line) ?? undefined
  let fileLocation = asString(item.location)
  let handlerSource: HandlerSource | undefined
  if (file) {
    fileLocation = line !== undefined ? `${file}:${line}` : file
    handlerSource = {
      file,
      ...(line !== undefined ? { startLine: line } : {}),
      snippet: sanitizeOptionalString(item.code_snippet ?? item.snippet) ?? '(from Strix report)',
    }
  } else if (fileLocation) {
    const fl = FILE_LINE_RE.exec(fileLocation)
    if (fl) {
      handlerSource = { file: fl[1], startLine: Number(fl[2]), snippet: '(from Strix report)' }
    }
  }

  const replaySpec = sanitizeReplaySpec(
    item.replaySpec ?? item.replay ?? item.poc ?? item.http_request ?? item.request,
    endpoint ?? target.targetUrl,
  )

  return {
    id: makeFindingId('strix', target.id, rawId, index, seenIds),
    tool: 'strix',
    target: target.id,
    ...(endpoint ? { endpoint } : {}),
    vulnClass,
    ...(cwe ? { cwe } : {}),
    ...(category ? { category } : {}),
    title,
    ...(sanitizeOptionalString(item.impact, 1500) ? { impact: sanitizeOptionalString(item.impact, 1500) } : {}),
    severity: normalizeSeverity(item.severity ?? item.risk, asFiniteNumber(item.cvss)),
    confidence: normalizeConfidence(item.confidence, toolConfirmed),
    toolConfirmed,
    discoveredAtMs: extractDiscoveryMs(item, runStartedAtMs),
    ...(asString(item.rule_id) ?? asString(item.agent) ? { sourceRuleId: asString(item.rule_id) ?? asString(item.agent) } : {}),
    ...(fileLocation ? { fileLocation } : {}),
    ...(sanitizeOptionalString(item.description ?? item.summary ?? item.details)
      ? { description: sanitizeOptionalString(item.description ?? item.summary ?? item.details) }
      : {}),
    ...(replaySpec ? { replaySpec } : {}),
    ...(handlerSource ? { handlerSource } : {}),
    ...pairedCommitOracleField(target),
  }
}

export function normalizeStrixOutput(input: NormalizeInput): ToolRunResult {
  const warnings = [...(input.warnings ?? [])]
  const startedAt = input.startedAt ?? new Date().toISOString()
  const seenIds = new Set<string>()
  const findings: UnifiedFinding[] = []
  let metricsDoc: JsonRecord | undefined
  let sarifParsed: ParsedSarifOutput | undefined
  let hasExplicitFindingsList = false

  const ingestJsonPayload = (payload: unknown): void => {
    if (isSarifObject(payload)) {
      const parsed = parseSarifDocument(payload, 'strix', input.target, seenIds, warnings)
      sarifParsed = parsed
      if (findings.length === 0) {
        findings.push(...parsed.findings)
      }
      return
    }
    if (Array.isArray(payload)) {
      hasExplicitFindingsList = true
      for (let i = 0; i < payload.length; i += 1) {
        if (isRecord(payload[i])) {
          findings.push(parseStrixJsonFinding(payload[i] as JsonRecord, input.target, null, seenIds, findings.length))
        }
      }
      return
    }
    if (!isRecord(payload)) return
    metricsDoc = { ...(metricsDoc ?? {}), ...payload }
    const startIso = asString(payload.startedAt) ?? asString(payload.started_at) ?? startedAt
    const runStartMs = Number.isFinite(Date.parse(startIso)) ? Date.parse(startIso) : null
    const list =
      (Array.isArray(payload.vulnerabilities) ? payload.vulnerabilities : undefined)
      ?? (Array.isArray(payload.findings) ? payload.findings : undefined)
      ?? (Array.isArray(payload.results) ? payload.results : undefined)
    if (list) {
      hasExplicitFindingsList = true
      for (const entry of list) {
        if (isRecord(entry)) {
          findings.push(parseStrixJsonFinding(entry, input.target, runStartMs, seenIds, findings.length))
        }
      }
    }
  }

  if (input.rawInput !== undefined) {
    if (typeof input.rawInput === 'string') {
      const trimmed = input.rawInput.trim()
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          ingestJsonPayload(JSON.parse(trimmed))
        } catch (err) {
          warnings.push(`malformed Strix JSON string: ${err instanceof Error ? err.message : String(err)}`)
        }
      } else {
        findings.push(...parseStrixMarkdown(trimmed, 'report.md', input.target, seenIds))
      }
    } else {
      ingestJsonPayload(input.rawInput)
    }
  } else if (input.outputPath) {
    if (!existsSync(input.outputPath)) {
      warnings.push(`Strix output path not found: ${input.outputPath}`)
    } else if (statSync(input.outputPath).isDirectory()) {
      const files = listFilesRecursive(input.outputPath, 5)
      const jsonFiles = files.filter(
        (f) =>
          f.endsWith('.json')
          && !f.endsWith('.sarif.json')
          && basename(f) !== 'plan.json'
          && basename(f) !== 'normalized.json',
      )
      const sarifFiles = files.filter((f) => f.endsWith('.sarif') || f.endsWith('.sarif.json'))
      for (const jf of jsonFiles) {
        const parsed = readJsonFileSafe(jf, warnings)
        if (parsed !== undefined) ingestJsonPayload(parsed)
      }
      if (findings.length === 0) {
        for (const sf of sarifFiles) {
          const parsed = readJsonFileSafe(sf, warnings)
          if (parsed !== undefined) ingestJsonPayload(parsed)
        }
      }
      // If JSON/SARIF did not already populate findings, parse Markdown PoC reports.
      if (findings.length === 0) {
        const mdFiles = files.filter((f) => f.endsWith('.md') && basename(f).toLowerCase() !== 'readme.md')
        const vulnMdFiles = mdFiles.filter((f) => /(?:^|[\\/])vulnerabilities[\\/]/i.test(f))
        const targetMdFiles = vulnMdFiles.length > 0 ? vulnMdFiles : (hasExplicitFindingsList || sarifParsed ? [] : mdFiles)
        for (const mf of targetMdFiles) {
          const text = readTextFileSafe(mf, warnings)
          if (text) findings.push(...parseStrixMarkdown(text, mf, input.target, seenIds))
        }
      }
      if (jsonFiles.length === 0 && sarifFiles.length === 0 && findings.length === 0) {
        warnings.push('no Strix JSON, SARIF, or Markdown PoC artifacts found in output directory')
      }
    } else if (input.outputPath.endsWith('.md')) {
      const text = readTextFileSafe(input.outputPath, warnings)
      if (text) findings.push(...parseStrixMarkdown(text, input.outputPath, input.target, seenIds))
    } else {
      const parsed = readJsonFileSafe(input.outputPath, warnings)
      if (parsed !== undefined) ingestJsonPayload(parsed)
    }
  }

  const effectiveStartedAt = (metricsDoc && (asString(metricsDoc.startedAt) ?? asString(metricsDoc.started_at))) ?? startedAt
  const effectiveFinishedAt = (metricsDoc && (asString(metricsDoc.finishedAt) ?? asString(metricsDoc.finished_at))) ?? input.finishedAt
  const defaultStatus: RunOutcomeStatus =
    metricsDoc || sarifParsed || findings.length > 0 ? 'completed' : (input.error ? 'failed' : 'partial')
  const status = input.statusOverride ?? normalizeStatus(metricsDoc?.status ?? sarifParsed?.status, defaultStatus)
  const jsonTokens = metricsDoc ? extractTokenUsage(metricsDoc) : emptyTokenUsage()
  const tokens =
    jsonTokens.totalTokens > 0 || jsonTokens.inputTokens > 0
      ? jsonTokens
      : (sarifParsed?.tokens ?? emptyTokenUsage())
  const costUsd = (metricsDoc ? extractCostUsd(metricsDoc) : null) ?? sarifParsed?.costUsd ?? null
  const wallTimeMs =
    input.wallTimeMs
    ?? (metricsDoc ? extractWallTimeMs(metricsDoc, effectiveStartedAt, effectiveFinishedAt) : null)
    ?? sarifParsed?.wallTimeMs
    ?? null

  return {
    tool: 'strix',
    targetId: input.target.id,
    targetUrl: input.target.targetUrl,
    isCleanControl: Boolean(input.target.isCleanControl),
    modelId: input.modelId ?? asString(metricsDoc?.model) ?? 'deepseek-v4.1-flash',
    provider: input.provider ?? 'openscale',
    status,
    startedAt: effectiveStartedAt,
    ...(effectiveFinishedAt ? { finishedAt: effectiveFinishedAt } : {}),
    wallTimeMs,
    costUsd,
    tokens,
    timeToFirstFindingMs: computeTimeToFirstFindingMs(findings),
    findings,
    ...(input.outputPath ? { rawOutputPath: input.outputPath } : {}),
    warnings,
    ...(input.error ? { error: input.error } : {}),
  }
}

// ---- Shannon Normalizer (SARIF 2.1.0 + JSON report format) ----

function isSarifObject(value: unknown): value is JsonRecord {
  return isRecord(value) && Array.isArray(value.runs) && (asString(value.version)?.startsWith('2.') || value.$schema !== undefined)
}

function parseShannonJsonFinding(
  item: JsonRecord,
  target: NormalizeInput['target'],
  runStartedAtMs: number | null,
  seenIds: Set<string>,
  index: number,
): UnifiedFinding {
  const rawId = asString(item.id) ?? asString(item.finding_id) ?? asString(item.exploit_id)
  const title = sanitizeOptionalString(item.title ?? item.name ?? item.vuln_name, 300) ?? `Shannon finding #${index + 1}`
  const cwe = extractCwe(item.cwe) ?? extractCwe(item.cwe_id) ?? extractCwe(item.rule_id) ?? extractCwe(title)
  const category = asString(item.vuln_type) ?? asString(item.category) ?? asString(item.vulnClass) ?? asString(item.type)
  const vulnClass = normalizeVulnClass(cwe, category, title)
  const endpoint = asString(item.endpoint) ?? asString(item.url) ?? asString(item.route) ?? asString(item.path)

  const verified =
    asBool(item.exploited)
    ?? asBool(item.verified)
    ?? asBool(item.confirmed)
    ?? asBool(item.poc_verified)
  const statusStr = asString(item.status)?.toLowerCase()
  const toolConfirmed =
    verified === true
    || statusStr === 'exploited'
    || statusStr === 'confirmed'
    || statusStr === 'verified'

  const file = asString(item.file) ?? asString(item.source_file) ?? asString(item.file_path)
  const line = asFiniteNumber(item.line) ?? asFiniteNumber(item.start_line) ?? undefined
  let fileLocation = asString(item.location)
  let handlerSource: HandlerSource | undefined
  if (file) {
    fileLocation = line !== undefined ? `${file}:${line}` : file
    handlerSource = {
      file,
      ...(line !== undefined ? { startLine: line } : {}),
      snippet: sanitizeOptionalString(item.code_snippet ?? item.snippet) ?? '(from Shannon report)',
    }
  } else if (fileLocation) {
    const fl = FILE_LINE_RE.exec(fileLocation)
    if (fl) {
      handlerSource = { file: fl[1], startLine: Number(fl[2]), snippet: '(from Shannon report)' }
    }
  }

  const replaySpec = sanitizeReplaySpec(
    item.replaySpec ?? item.replay ?? item.poc ?? item.exploit ?? item.request,
    endpoint ?? target.targetUrl,
  )

  return {
    id: makeFindingId('shannon', target.id, rawId, index, seenIds),
    tool: 'shannon',
    target: target.id,
    ...(endpoint ? { endpoint } : {}),
    vulnClass,
    ...(cwe ? { cwe } : {}),
    ...(category ? { category } : {}),
    title,
    ...(sanitizeOptionalString(item.impact, 1500) ? { impact: sanitizeOptionalString(item.impact, 1500) } : {}),
    severity: normalizeSeverity(item.severity, asFiniteNumber(item.cvss)),
    confidence: normalizeConfidence(item.confidence, toolConfirmed),
    toolConfirmed,
    discoveredAtMs: extractDiscoveryMs(item, runStartedAtMs),
    ...(asString(item.rule_id) ?? asString(item.ruleId) ? { sourceRuleId: asString(item.rule_id) ?? asString(item.ruleId) } : {}),
    ...(fileLocation ? { fileLocation } : {}),
    ...(sanitizeOptionalString(item.description ?? item.summary ?? item.rationale)
      ? { description: sanitizeOptionalString(item.description ?? item.summary ?? item.rationale) }
      : {}),
    ...(replaySpec ? { replaySpec } : {}),
    ...(handlerSource ? { handlerSource } : {}),
    ...pairedCommitOracleField(target),
  }
}

export function normalizeShannonOutput(input: NormalizeInput): ToolRunResult {
  const warnings = [...(input.warnings ?? [])]
  const startedAt = input.startedAt ?? new Date().toISOString()
  const seenIds = new Set<string>()
  const findings: UnifiedFinding[] = []
  let sarifParsed: ParsedSarifOutput | undefined
  let metricsDoc: JsonRecord | undefined

  const ingestJson = (payload: unknown): void => {
    if (isSarifObject(payload)) {
      const parsed = parseSarifDocument(payload, 'shannon', input.target, seenIds, warnings)
      sarifParsed = parsed
      findings.push(...parsed.findings)
      return
    }
    if (Array.isArray(payload)) {
      for (const entry of payload) {
        if (isRecord(entry)) {
          findings.push(parseShannonJsonFinding(entry, input.target, null, seenIds, findings.length))
        }
      }
      return
    }
    if (!isRecord(payload)) return
    metricsDoc = { ...(metricsDoc ?? {}), ...payload }
    const startIso = asString(payload.startedAt) ?? asString(payload.started_at) ?? startedAt
    const runStartMs = Number.isFinite(Date.parse(startIso)) ? Date.parse(startIso) : null
    const list =
      (Array.isArray(payload.findings) ? payload.findings : undefined)
      ?? (Array.isArray(payload.exploits) ? payload.exploits : undefined)
      ?? (Array.isArray(payload.vulnerabilities) ? payload.vulnerabilities : undefined)
      ?? []
    // Only add JSON findings when SARIF was not already ingested to avoid double-counting.
    if (!sarifParsed) {
      for (const entry of list) {
        if (isRecord(entry)) {
          findings.push(parseShannonJsonFinding(entry, input.target, runStartMs, seenIds, findings.length))
        }
      }
    }
  }

  if (input.rawInput !== undefined) {
    if (typeof input.rawInput === 'string') {
      try {
        ingestJson(JSON.parse(input.rawInput))
      } catch (err) {
        warnings.push(`malformed Shannon JSON/SARIF string: ${err instanceof Error ? err.message : String(err)}`)
      }
    } else {
      ingestJson(input.rawInput)
    }
  } else if (input.outputPath) {
    if (!existsSync(input.outputPath)) {
      warnings.push(`Shannon output path not found: ${input.outputPath}`)
    } else if (statSync(input.outputPath).isDirectory()) {
      const files = listFilesRecursive(input.outputPath, 5)
      const sarifFiles = files.filter((f) => f.endsWith('.sarif') || f.endsWith('.sarif.json'))
      const jsonFiles = files.filter(
        (f) =>
          f.endsWith('.json')
          && !f.endsWith('.sarif.json')
          && basename(f) !== 'plan.json'
          && basename(f) !== 'normalized.json',
      )
      // Prefer SARIF first, then read JSON for metrics (or findings when SARIF absent).
      for (const sf of sarifFiles) {
        const parsed = readJsonFileSafe(sf, warnings)
        if (parsed !== undefined) ingestJson(parsed)
      }
      for (const jf of jsonFiles) {
        const parsed = readJsonFileSafe(jf, warnings)
        if (parsed !== undefined) ingestJson(parsed)
      }
      if (sarifFiles.length === 0 && jsonFiles.length === 0) {
        warnings.push('no Shannon SARIF or JSON artifacts found in output directory')
      }
    } else {
      const parsed = readJsonFileSafe(input.outputPath, warnings)
      if (parsed !== undefined) ingestJson(parsed)
    }
  }

  const effectiveStartedAt = (metricsDoc && (asString(metricsDoc.startedAt) ?? asString(metricsDoc.started_at))) ?? startedAt
  const effectiveFinishedAt = (metricsDoc && (asString(metricsDoc.finishedAt) ?? asString(metricsDoc.finished_at))) ?? input.finishedAt
  const defaultStatus: RunOutcomeStatus =
    sarifParsed || metricsDoc || findings.length > 0 ? 'completed' : (input.error ? 'failed' : 'partial')
  const status = input.statusOverride ?? normalizeStatus(metricsDoc?.status ?? sarifParsed?.status, defaultStatus)
  const jsonTokens = metricsDoc ? extractTokenUsage(metricsDoc) : emptyTokenUsage()
  const tokens =
    jsonTokens.totalTokens > 0 || jsonTokens.inputTokens > 0
      ? jsonTokens
      : (sarifParsed?.tokens ?? emptyTokenUsage())
  const costUsd = (metricsDoc ? extractCostUsd(metricsDoc) : null) ?? sarifParsed?.costUsd ?? null
  const wallTimeMs =
    input.wallTimeMs
    ?? (metricsDoc ? extractWallTimeMs(metricsDoc, effectiveStartedAt, effectiveFinishedAt) : null)
    ?? sarifParsed?.wallTimeMs
    ?? null

  return {
    tool: 'shannon',
    targetId: input.target.id,
    targetUrl: input.target.targetUrl,
    isCleanControl: Boolean(input.target.isCleanControl),
    modelId: input.modelId ?? asString(metricsDoc?.model) ?? 'deepseek-v4.1-flash',
    provider: input.provider ?? 'openscale',
    status,
    startedAt: effectiveStartedAt,
    ...(effectiveFinishedAt ? { finishedAt: effectiveFinishedAt } : {}),
    wallTimeMs,
    costUsd,
    tokens,
    timeToFirstFindingMs: computeTimeToFirstFindingMs(findings),
    findings,
    ...(input.outputPath ? { rawOutputPath: input.outputPath } : {}),
    warnings,
    ...(input.error ? { error: input.error } : {}),
  }
}

/** Exhaustive dispatcher normalizing raw outputs for any head-to-head tool. */
export function normalizeToolOutput(input: NormalizeInput): ToolRunResult {
  switch (input.tool) {
    case 'kovo-v9':
      return normalizeKovoOutput(input)
    case 'strix':
      return normalizeStrixOutput(input)
    case 'shannon':
      return normalizeShannonOutput(input)
    default: {
      const exhaustive: never = input.tool
      throw new Error(`Unsupported tool: ${String(exhaustive)}`)
    }
  }
}

/**
 * Projects a `UnifiedFinding` into the exact `KovoBenchFinding` payload consumed by
 * `scripts/kovobench-adjudicate.ts`, preserving tool attribution in `labMetadata`.
 */
export function toKovoBenchFinding(finding: UnifiedFinding): KovoBenchFinding {
  return {
    id: finding.id,
    target: finding.target,
    ...(finding.endpoint ? { endpoint: finding.endpoint } : {}),
    ...(finding.vulnClass ? { vulnClass: finding.vulnClass } : {}),
    ...(finding.cwe ? { cwe: finding.cwe } : {}),
    ...(finding.category ? { category: finding.category } : {}),
    ...(finding.title ? { title: finding.title } : {}),
    ...(finding.impact ? { impact: finding.impact } : {}),
    ...(finding.claimedImpact ? { claimedImpact: finding.claimedImpact } : {}),
    ...(finding.claimedBoundary ? { claimedBoundary: finding.claimedBoundary } : {}),
    ...(finding.replaySpec ? { replaySpec: sanitizeForAdjudication(finding.replaySpec) } : {}),
    ...pairedCommitOracleField(finding.pairedCommitOracle),
    ...(finding.handlerSource ? { handlerSource: finding.handlerSource } : {}),
    ...(finding.securityMdExcerpt ? { securityMdExcerpt: finding.securityMdExcerpt } : {}),
    labMetadata: sanitizeForAdjudication({
      ...(finding.labMetadata ?? {}),
      sourceTool: finding.tool,
      toolConfirmed: finding.toolConfirmed,
      severity: finding.severity,
      confidence: finding.confidence,
      ...(finding.sourceRuleId ? { sourceRuleId: finding.sourceRuleId } : {}),
      ...(finding.fileLocation ? { fileLocation: finding.fileLocation } : {}),
    }),
  }
}

/** Builds the exact `{ runId, findings }` JSON payload accepted by `scripts/kovobench-adjudicate.ts --input`. */
export function toAdjudicationInput(
  runId: string,
  results: readonly ToolRunResult[],
): { runId: string; findings: KovoBenchFinding[] } {
  const seen = new Set<string>()
  const findings: KovoBenchFinding[] = []
  for (const run of results) {
    for (const f of run.findings) {
      let id = safePathSegment(f.id)
      let suffix = 2
      while (seen.has(id)) {
        id = safePathSegment(`${f.id}-${suffix}`)
        suffix += 1
      }
      seen.add(id)
      findings.push(toKovoBenchFinding(id === f.id ? f : { ...f, id }))
    }
  }
  return { runId, findings }
}
