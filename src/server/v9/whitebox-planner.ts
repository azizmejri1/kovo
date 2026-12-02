/**
 * V9-C1 Chunked Structured Tool-Call White-Box Chain Planner — collects highest-signal
 * source files from a `realpathSync(repoDir)`-jailed repo, partitions packed source into
 * <=28 KB service/module-grouped chunks with a compact <=2 KB cross-service route/file index,
 * runs up to 4 chunks in parallel through `Option7TurnDriver` requesting structured
 * `submit_whitebox_hypotheses` tool calls (with fenced/trailing-comma/truncated JSON text
 * fallback and explicit per-chunk telemetry), and merges deduplicated multi-hop `CodeAuditHypothesis[]` under a
 * repo-scaled cap with a per-repo fair-share floor (`selectWithPerKeyFloor`). Zero raw `fetch()`, zero `RegExp`, zero prose regexes.
 */
import { readFileSync } from 'node:fs'
import { basename, dirname, extname } from 'node:path'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import { renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { correlateServiceOrigins } from './prompt-views.ts'
import {
  correlateRepoOrigins, detectRepoLayout, interleaveFairShare, multiRepoPackBudget, repoForRelPath, type RepoLayout, type RepoOriginBinding,
} from './multirepo-layout.ts'
import { collectJailedSourceFiles, type CandidateFile } from './whitebox-source-walk.ts'
import { resolveWhiteBoxHypothesisCap, selectWithPerKeyFloor } from '../run-safety-budgets.ts'

export type WhiteBoxPlanChunkStatus = 'ok' | 'recovered_truncated' | 'parse_error' | 'driver_error' | 'aborted'
export type WhiteBoxPlanExtractSource = 'tool_call' | 'json_text' | 'recovered_truncated_json' | 'empty' | 'parse_error'

export interface WhiteBoxPlanChunkResult {
  readonly chunkIndex: number; readonly files: readonly string[]; readonly sourceChars: number; readonly promptChars: number
  readonly status: WhiteBoxPlanChunkStatus; readonly source?: WhiteBoxPlanExtractSource
  readonly hypothesesCount: number; readonly elapsedMs: number; readonly error?: string
}

export interface WhiteBoxPlanStats {
  readonly filesPacked: number; readonly sourceChars: number; readonly hypothesesCount: number; readonly elapsedMs: number
  readonly chunksTotal?: number; readonly chunksSucceeded?: number; readonly parseFailures?: number
  readonly chunkResults?: readonly WhiteBoxPlanChunkResult[]; readonly error?: string
  /** Multi-repo telemetry: repo roots detected, repos with >=1 packed file, repo->origin bindings, walk-cap truncation. */
  readonly reposDetected?: number; readonly reposPacked?: number; readonly repoOriginBindings?: number; readonly walkTruncated?: boolean
  /** Selection telemetry: resolved cap, deduped candidates before the cap, selected hypotheses per repo key. */
  readonly hypothesisCap?: number; readonly candidateHypotheses?: number; readonly hypothesesPerRepo?: Readonly<Record<string, number>>; readonly reposWithHypotheses?: number
}

export interface WhiteBoxPlanResult extends WhiteBoxPlanStats {
  readonly hypotheses: readonly CodeAuditHypothesis[]
  readonly chunksTotal: number; readonly chunksSucceeded: number; readonly parseFailures: number
  readonly chunkResults: readonly WhiteBoxPlanChunkResult[]
}
export type WhiteboxPlanResult = WhiteBoxPlanResult

export interface WhiteBoxPlanInput {
  readonly repoDir: string; readonly authXRay?: AuthXRayReport | null
  readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  /** Live discovered routes (used to correlate multi-repo `<owner>/<repo>` roots with their live origin). */
  readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
  readonly turnDriver: Option7TurnDriver; readonly signal?: AbortSignal
  readonly maxSourceChars?: number; readonly maxChunkChars?: number; readonly maxParallelChunks?: number
  readonly onStats?: (stats: WhiteBoxPlanStats) => void
  /** Explicit hypothesis cap / run USD budget bounding the repo-scaled cap (`resolveWhiteBoxHypothesisCap`). */
  readonly maxHypotheses?: number; readonly budgetUsd?: number
}

interface PackedFileBlock { readonly relPath: string; readonly clusterKey: string; readonly score: number; readonly block: string; readonly routeHints: readonly string[] }
interface PlannerChunk { readonly index: number; readonly files: readonly string[]; readonly packedSource: string }
interface ActionExtractResult { readonly items: readonly unknown[]; readonly source: WhiteBoxPlanExtractSource; readonly parseFailure?: string }
interface RankedCandidate { readonly hypothesis: CodeAuditHypothesis; readonly hopCount: number; readonly routeSignature?: string }

const PLANNER_TOOL_NAME = 'submit_whitebox_hypotheses'
const DEFAULT_MAX_SOURCE_CHARS = 120_000, MAX_SOURCE_CHARS_CAP = 200_000, MAX_PER_FILE_CHARS = 16_000
const DEFAULT_MAX_CHUNK_CHARS = 28_000, MIN_CHUNK_CHARS = 6_000, DEFAULT_MAX_PARALLEL_CHUNKS = 4
const MAX_CROSS_INDEX_CHARS = 2_000, MAX_XRAY_BRIEF_CHARS = 2_400, MAX_REPO_BINDING_CHARS = 1_600, MAX_SERVICE_MAP_CHARS = 2_400
// Banner + instruction framing around packed source (banner file list is capped so it always fits).
const MAX_BANNER_FILES_CHARS = 360, PROMPT_FRAME_RESERVE_CHARS = 720
const MAX_PACKED_FILES = 32, MAX_LINE_CHARS = 240
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const ROUTE_CALL_MARKERS: readonly string[] = ['.get(', '.post(', '.put(', '.patch(', '.delete(', '.all(']
const INVARIANT_TO_SINK: Readonly<Record<string, string>> = {
  trust_boundary_forgery: 'webhook', credential_revocation: 'auth_config', documents_storage: 'upload_storage', compute_deploy: 'outbound_fetch',
}

const normRel = (raw: string): string => { let s = raw.trim().split('\\').join('/'); while (s.startsWith('./')) s = s.slice(2); return s }
const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
const tryJsonParse = (raw: string): unknown => { try { return JSON.parse(raw) } catch { return undefined } }

function isLikelyBinary(buf: Buffer): boolean {
  for (let i = 0, limit = Math.min(buf.length, 4096); i < limit; i += 1) if (buf[i] === 0) return true
  return false
}

function countCharDelta(line: string, openCh: string, closeCh: string): number {
  let delta = 0
  for (let i = 0; i < line.length; i += 1) { if (line[i] === openCh) delta += 1; else if (line[i] === closeCh) delta -= 1 }
  return delta
}

function isPureTypeDeclStart(trimmed: string): boolean {
  const s = trimmed.startsWith('export ') ? trimmed.slice(7).trimStart() : trimmed
  return s.startsWith('interface ') || s.startsWith('type ')
}

function isPureCssBlockStart(trimmed: string): boolean {
  const lower = trimmed.toLowerCase()
  return (lower.includes('css`') || lower.includes('styles = `') || lower.includes('style = `')) && !trimmed.endsWith('`')
}

function compactBoilerplateLineIndices(rawLines: readonly string[]): number[] {
  const kept: number[] = []
  let inBlockComment = false, inTypeBlock = false, typeBraceDepth = 0, inCssTemplate = false
  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = (rawLines[i] ?? '').trim()
    if (inBlockComment) { if (trimmed.includes('*/')) inBlockComment = false; continue }
    if (inCssTemplate) { if (trimmed.includes('`')) inCssTemplate = false; continue }
    if (inTypeBlock) { typeBraceDepth += countCharDelta(trimmed, '{', '}'); if (typeBraceDepth <= 0) { inTypeBlock = false; typeBraceDepth = 0 }; continue }
    if (trimmed.length === 0 || trimmed.startsWith('//') || trimmed.startsWith('# ') || trimmed === '#') continue
    if (trimmed.startsWith('/*')) { if (!trimmed.includes('*/')) inBlockComment = true; continue }
    if (trimmed.startsWith('* ') || trimmed === '*') continue
    if (isPureCssBlockStart(trimmed)) { inCssTemplate = true; continue }
    if (isPureTypeDeclStart(trimmed)) { const d = countCharDelta(trimmed, '{', '}'); if (d > 0) { inTypeBlock = true; typeBraceDepth = d }; continue }
    kept.push(i)
  }
  if (kept.length > 0) return kept
  const nonBlank: number[] = []
  for (let i = 0; i < rawLines.length; i += 1) if ((rawLines[i] ?? '').trim().length > 0) nonBlank.push(i)
  return nonBlank
}

function selectLineIndices(rawLines: readonly string[], focusLines: readonly number[], budget: number, allowedIndices?: readonly number[]): readonly number[] {
  const baseIndices = allowedIndices ?? Array.from({ length: rawLines.length }, (_, i) => i)
  let fullLen = 0
  for (const idx of baseIndices) fullLen += Math.min((rawLines[idx] ?? '').length, MAX_LINE_CHARS) + 8
  if (fullLen <= budget || focusLines.length === 0) return baseIndices
  const allowedSet = allowedIndices ? new Set(allowedIndices) : null
  const chosen = new Set<number>()
  for (let k = 0; k < Math.min(baseIndices.length, 24); k += 1) chosen.add(baseIndices[k]!)
  for (const ln of focusLines) {
    for (let i = Math.max(0, ln - 13), end = Math.min(rawLines.length - 1, ln + 17); i <= end; i += 1) {
      if (!allowedSet || allowedSet.has(i)) chosen.add(i)
    }
  }
  return [...chosen].sort((a, b) => a - b)
}

function allocateFileBudgets(estLens: readonly number[], maxTotalChars: number, perFileCap: number): number[] {
  const n = estLens.length
  if (n === 0) return []
  const caps = estLens.map(l => Math.min(perFileCap, l))
  if (caps.reduce((a, b) => a + b, 0) <= maxTotalChars) return caps
  const alloc = new Array<number>(n).fill(0)
  const active = new Set<number>(Array.from({ length: n }, (_, i) => i))
  let remaining = maxTotalChars
  while (active.size > 0 && remaining > 0) {
    const share = Math.floor(remaining / active.size)
    if (share <= 0) break
    let satisfiedAny = false
    for (const idx of [...active]) {
      const need = caps[idx]! - alloc[idx]!
      if (need <= share) { alloc[idx] = caps[idx]!; remaining -= need; active.delete(idx); satisfiedAny = true }
    }
    if (!satisfiedAny) { for (const idx of active) alloc[idx] = alloc[idx]! + share; break }
  }
  return alloc
}

/** Service key for a workspace-relative path; multi-repo `<owner>/<repo>/...` paths key on the repo, never the owner. */
function inferServiceKeyFromPath(relPath: string, layout?: RepoLayout): string | null {
  const repo = repoForRelPath(layout, relPath)
  if (repo) return `service:${repo.key}`
  const segs = normRel(relPath).toLowerCase().split('/').filter(Boolean)
  if (segs.length < 2) return null
  const first = segs[0]!
  const svc = (first === 'services' || first === 'apps' || first === 'packages' || first === 'src') && segs.length >= 3 ? segs[1]! : first
  return svc.length >= 2 && svc !== 'lib' && svc !== 'shared' && svc !== 'common' && svc !== 'utils' ? `service:${svc}` : null
}

function inferClusterKey(relPath: string, layout?: RepoLayout): string {
  const svc = inferServiceKeyFromPath(relPath, layout)
  if (svc) return svc
  const norm = normRel(relPath).toLowerCase(), base = basename(norm, extname(norm))
  for (const prefix of ['service-', 'service_', 'svc-', 'svc_', 'routes-', 'routes_']) {
    if (base.startsWith(prefix) && base.length > prefix.length) {
      const rest = base.slice(prefix.length), dash = rest.indexOf('-'), under = rest.indexOf('_')
      const cut = dash > 0 && under > 0 ? Math.min(dash, under) : dash > 0 ? dash : under > 0 ? under : rest.length
      if (cut >= 2) return `service:${rest.slice(0, cut)}`
    }
  }
  const dir = dirname(norm)
  return dir && dir !== '.' ? `dir:${dir}` : 'cluster:root'
}

function extractRouteHintsFromLines(lines: readonly string[]): string[] {
  const out: string[] = []
  for (const line of lines) {
    if (out.length >= 6) break
    const lower = line.toLowerCase()
    for (const marker of ROUTE_CALL_MARKERS) {
      const idx = lower.indexOf(marker)
      if (idx < 0) continue
      const after = line.slice(idx + marker.length).trimStart(), quote = after[0]
      if (quote !== '\'' && quote !== '"' && quote !== '`') continue
      const end = after.indexOf(quote, 1)
      if (end <= 1) continue
      const path = after.slice(1, end).trim()
      if (!path.startsWith('/') || path.includes(' ') || path.length > 80) continue
      const entry = `${marker.slice(1, -1).toUpperCase()} ${path}`
      if (!out.includes(entry)) out.push(entry)
    }
  }
  return out
}

function packFileBlocks(
  files: readonly CandidateFile[],
  maxSourceChars: number,
  perFileCap: number,
  maxPackedFiles: number = MAX_PACKED_FILES,
  layout?: RepoLayout,
): { blocks: PackedFileBlock[]; filesPacked: number; sourceChars: number; packedPaths: string[] } {
  const loaded: Array<{ file: CandidateFile; rawLines: string[]; header: string; rawLen: number }> = []
  let totalRawChars = 0
  for (const file of files) {
    if (loaded.length >= maxPackedFiles) break
    let buf: Buffer
    try { buf = readFileSync(file.fullPath) } catch { continue }
    if (isLikelyBinary(buf)) continue
    const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
    const header = `=== FILE: ${file.relPath} (${rawLines.length} lines) ===\n`
    totalRawChars += header.length + buf.length + rawLines.length * 6
    loaded.push({ file, rawLines, header, rawLen: header.length + buf.length + rawLines.length * 6 })
  }
  if (loaded.length === 0) return { blocks: [], filesPacked: 0, sourceChars: 0, packedPaths: [] }
  const compactMode = totalRawChars > maxSourceChars
  const prepared = loaded.map(item => {
    const indices = compactMode ? compactBoilerplateLineIndices(item.rawLines) : Array.from({ length: item.rawLines.length }, (_, i) => i)
    let estBody = 0
    for (const idx of indices) estBody += Math.min((item.rawLines[idx] ?? '').length, MAX_LINE_CHARS) + 8
    return { ...item, indices, estBody: Math.max(200, estBody) }
  })
  const overhead = prepared.reduce((acc, p) => acc + p.header.length + 12, 0)
  const bodyBudgets = allocateFileBudgets(prepared.map(p => p.estBody), Math.max(1_000, maxSourceChars - overhead), Math.min(MAX_PER_FILE_CHARS, perFileCap))
  const blocks: PackedFileBlock[] = [], packedPaths: string[] = []
  let used = 0
  for (let fIdx = 0; fIdx < prepared.length; fIdx += 1) {
    const item = prepared[fIdx]!
    if (blocks.length >= maxPackedFiles || maxSourceChars - used < 280) break
    const budget = Math.min(bodyBudgets[fIdx] ?? MAX_PER_FILE_CHARS, maxSourceChars - used - item.header.length - 16)
    if (budget < 180) break
    const rendered: string[] = []
    let bodyLen = 0, prevIdx = -1
    for (const idx of selectLineIndices(item.rawLines, item.file.focusLines, budget, compactMode ? item.indices : undefined)) {
      if (prevIdx >= 0 && idx > prevIdx + 1) { if (bodyLen + 4 > budget) break; rendered.push('...'); bodyLen += 4 }
      const raw = item.rawLines[idx] ?? ''
      const lineText = `${idx + 1}: ${raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw}`
      if (bodyLen + lineText.length + 1 > budget) break
      rendered.push(lineText); bodyLen += lineText.length + 1; prevIdx = idx
    }
    if (rendered.length === 0) continue
    const block = `${item.header}${rendered.join('\n')}`
    blocks.push({ relPath: item.file.relPath, clusterKey: inferClusterKey(item.file.relPath, layout), score: item.file.score, block, routeHints: extractRouteHintsFromLines(rendered) })
    packedPaths.push(item.file.relPath); used += block.length + 2
  }
  const sourceChars = blocks.reduce((acc, b, idx) => acc + b.block.length + (idx > 0 ? 2 : 0), 0)
  return { blocks, filesPacked: blocks.length, sourceChars, packedPaths }
}

function buildCrossServiceIndex(blocks: readonly PackedFileBlock[], authXRay?: AuthXRayReport | null): string {
  const byCluster = new Map<string, PackedFileBlock[]>()
  for (const b of blocks) byCluster.set(b.clusterKey, [...(byCluster.get(b.clusterKey) ?? []), b])
  const lines: string[] = []
  for (const [cluster, cBlocks] of [...byCluster.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const hints = [...new Set(cBlocks.flatMap(b => b.routeHints))].slice(0, 6)
    lines.push(`- ${cluster}: ${cBlocks.map(b => b.relPath).join(', ')}${hints.length > 0 ? ` | routes: ${hints.join(', ')}` : ''}`)
  }
  if (authXRay && authXRay.routes.length > 0) {
    lines.push(`- xray_routes: ${authXRay.routes.slice(0, 24).map(r => `${r.method} ${r.path} (${r.service})`).join('; ')}`)
  }
  if (authXRay && authXRay.secretEdges.length > 0) {
    lines.push(`- secret_edges: ${authXRay.secretEdges.slice(0, 8).map(e => `${e.identifier}[${e.services.join('->')}]`).join(', ')}`)
  }
  let out = ''
  for (const line of lines) {
    const next = out ? `${out}\n${line}` : line
    if (next.length > MAX_CROSS_INDEX_CHARS) { if (!out) out = line.slice(0, MAX_CROSS_INDEX_CHARS); break }
    out = next
  }
  return out
}

function splitOversizedBlock(block: PackedFileBlock, maxChars: number): PackedFileBlock[] {
  if (block.block.length <= maxChars) return [block]
  const lines = block.block.split('\n'), header = lines[0] ?? `=== FILE: ${block.relPath} ===`, parts: PackedFileBlock[] = []
  let current: string[] = [header], len = header.length
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i]!
    if (len + line.length + 1 > maxChars && current.length > 1) {
      parts.push({ ...block, block: current.join('\n') })
      current = [`${header} (part ${parts.length + 1})`, line]; len = current[0]!.length + line.length + 1
    } else { current.push(line); len += line.length + 1 }
  }
  if (current.length > 1) parts.push({ ...block, block: current.join('\n') })
  return parts.length > 0 ? parts : [{ ...block, block: block.block.slice(0, maxChars) }]
}

function groupBlocksIntoChunks(blocks: readonly PackedFileBlock[], chunkSourceCap: number): PlannerChunk[] {
  const expanded = blocks.flatMap(b => splitOversizedBlock(b, chunkSourceCap))
  if (expanded.reduce((acc, b, idx) => acc + b.block.length + (idx > 0 ? 2 : 0), 0) <= chunkSourceCap) {
    return [{ index: 1, files: [...new Set(expanded.map(b => b.relPath))], packedSource: expanded.map(b => b.block).join('\n\n') }]
  }
  const byCluster = new Map<string, PackedFileBlock[]>()
  for (const b of expanded) byCluster.set(b.clusterKey, [...(byCluster.get(b.clusterKey) ?? []), b])
  const ordered = [...byCluster.entries()]
    .map(([key, items]) => ({
      key, items, maxScore: items.reduce((m, it) => Math.max(m, it.score), -Infinity),
      totalChars: items.reduce((acc, it, idx) => acc + it.block.length + (idx > 0 ? 2 : 0), 0),
    }))
    .sort((a, b) => b.maxScore - a.maxScore || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
  const bins: Array<{ blocks: PackedFileBlock[]; chars: number }> = []
  const pushBlock = (bin: { blocks: PackedFileBlock[]; chars: number }, it: PackedFileBlock): void => {
    bin.chars += (bin.blocks.length > 0 ? 2 : 0) + it.block.length; bin.blocks.push(it)
  }
  for (const cluster of ordered) {
    const fit = bins.find(bin => bin.chars + (bin.blocks.length > 0 ? 2 : 0) + cluster.totalChars <= chunkSourceCap)
    if (fit) { for (const it of cluster.items) pushBlock(fit, it); continue }
    if (cluster.totalChars <= chunkSourceCap) {
      const bin = { blocks: [] as PackedFileBlock[], chars: 0 }
      for (const it of cluster.items) pushBlock(bin, it)
      bins.push(bin); continue
    }
    let cur = bins.length > 0 ? bins[bins.length - 1]! : null
    for (const it of cluster.items) {
      if (cur && cur.chars + (cur.blocks.length > 0 ? 2 : 0) + it.block.length <= chunkSourceCap) {
        pushBlock(cur, it); continue
      }
      const existing = bins.find(bin => bin.chars + (bin.blocks.length > 0 ? 2 : 0) + it.block.length <= chunkSourceCap)
      if (existing) { cur = existing; pushBlock(existing, it); continue }
      cur = { blocks: [], chars: 0 }; bins.push(cur); pushBlock(cur, it)
    }
  }
  return bins.map((bin, idx) => ({ index: idx + 1, files: [...new Set(bin.blocks.map(b => b.relPath))], packedSource: bin.blocks.map(b => b.block).join('\n\n') }))
}

/** Pure character scanner removing trailing commas before `]` or `}` outside JSON strings. */
function stripTrailingCommas(raw: string): string {
  let out = '', inStr = false, esc = false
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (inStr) { out += ch; if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue }
    if (ch === '"') { inStr = true; out += ch; continue }
    if (ch === ',') {
      let j = i + 1
      while (j < raw.length && (raw[j] === ' ' || raw[j] === '\t' || raw[j] === '\n' || raw[j] === '\r')) j += 1
      if (raw[j] === ']' || raw[j] === '}') continue
    }
    out += ch
  }
  return out
}

function tryJsonWithCleanup(raw: string): unknown {
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const direct = tryJsonParse(trimmed)
  if (direct !== undefined) return direct
  const cleaned = stripTrailingCommas(trimmed)
  return cleaned !== trimmed ? tryJsonParse(cleaned) : undefined
}

function extractCodeFenceBodies(raw: string): string[] {
  const out: string[] = []
  let pos = 0
  while (pos < raw.length) {
    const start = raw.indexOf('```', pos)
    if (start < 0) break
    const afterOpen = raw.indexOf('\n', start + 3), bodyStart = afterOpen >= 0 ? afterOpen + 1 : start + 3
    const end = raw.indexOf('```', bodyStart)
    if (end < 0) { const tail = raw.slice(bodyStart).trim(); if (tail.length > 0) out.push(tail); break }
    const body = raw.slice(bodyStart, end).trim()
    if (body.length > 0) out.push(body)
    pos = end + 3
  }
  return out
}

function parseJsonTolerant(raw: string): unknown {
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const direct = tryJsonWithCleanup(trimmed)
  if (direct !== undefined) return direct
  for (const body of extractCodeFenceBodies(trimmed)) { const p = tryJsonWithCleanup(body); if (p !== undefined) return p }
  for (const [open, close] of [['[', ']'], ['{', '}']] as const) {
    const start = trimmed.indexOf(open), end = trimmed.lastIndexOf(close)
    if (start >= 0 && end > start) { const s = tryJsonWithCleanup(trimmed.slice(start, end + 1)); if (s !== undefined) return s }
  }
  return undefined
}

function unwrapArray(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value
  if (!isPlainRecord(value)) return null
  const inner = value.hypotheses ?? value.items ?? value.chains ?? value.plans
  return Array.isArray(inner) ? inner : null
}

/** Recover complete hypothesis objects before cutoff in truncated JSON arrays or wrapper objects. */
function recoverCompleteJsonObjects(raw: string): unknown[] {
  for (const src of [raw, ...extractCodeFenceBodies(raw)]) {
    const recovered: unknown[] = []
    let inStr = false, esc = false, depth = 0, objStart = -1, insideArray = false
    for (let i = 0; i < src.length; i += 1) {
      const ch = src[i]!
      if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue }
      if (ch === '"') { inStr = true; continue }
      if (ch === '[' && depth === 0) { insideArray = true; continue }
      if (ch === '{') {
        if (depth === 0) {
          const nextBracket = src.indexOf('[', i + 1), nextClose = src.indexOf('}', i + 1)
          const prefix = src.slice(i, Math.min(src.length, i + 48)).toLowerCase()
          if (!insideArray && nextBracket > i && (nextClose < 0 || nextBracket < nextClose)
            && (prefix.includes('"hypotheses"') || prefix.includes('"items"') || prefix.includes('"chains"') || prefix.includes('"plans"'))) continue
          objStart = i
        }
        depth += 1
      } else if (ch === '}' && depth > 0) {
        depth -= 1
        if (depth === 0 && objStart >= 0) {
          const parsed = tryJsonWithCleanup(src.slice(objStart, i + 1)); objStart = -1
          if (isPlainRecord(parsed)) {
            const inner = unwrapArray(parsed)
            if (inner) recovered.push(...inner)
            else if (nonEmptyStr(parsed.title) || nonEmptyStr(parsed.summary)) recovered.push(parsed)
          }
        }
      }
    }
    if (recovered.length > 0) return recovered
  }
  return []
}

function extractFromCandidateValue(candidate: unknown): ActionExtractResult | null {
  const direct = unwrapArray(candidate)
  if (direct !== null) return { items: direct, source: 'tool_call' }
  if (typeof candidate === 'string' && candidate.trim().length > 0) {
    const parsed = unwrapArray(parseJsonTolerant(candidate))
    if (parsed !== null) return { items: parsed, source: 'json_text' }
    const recovered = recoverCompleteJsonObjects(candidate)
    if (recovered.length > 0) {
      return { items: recovered, source: 'recovered_truncated_json', parseFailure: `Recovered ${recovered.length} complete hypothesis object(s) from truncated JSON text` }
    }
  }
  return null
}

function extractHypothesesFromActions(actions: readonly InvestigatorAction[]): ActionExtractResult {
  if (actions.length === 0) return { items: [], source: 'empty', parseFailure: 'turnDriver returned zero actions' }
  let sawToolCallFailure: string | undefined, sawNonEmptyText = false, textLen = 0
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    if (rec.tool !== PLANNER_TOOL_NAME) continue
    for (const c of [rec.hypotheses, rec.arguments, rec.items, rec.chains, rec.plans, rec]) {
      const extracted = extractFromCandidateValue(c)
      if (extracted) return extracted.source === 'json_text' ? { ...extracted, source: 'tool_call' } : extracted
    }
    sawToolCallFailure = `${PLANNER_TOOL_NAME} tool call did not contain a valid hypotheses array`
  }
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    for (const c of [rec.hypotheses, rec.items, rec.chains, rec.plans, rec.arguments, rec.summary, rec.text, rec.content, rec.hypothesis, rec.directive, rec]) {
      if (typeof c === 'string' && c.trim().length > 0) { sawNonEmptyText = true; textLen = Math.max(textLen, c.trim().length) }
      const extracted = extractFromCandidateValue(c)
      if (extracted) return extracted
    }
  }
  return {
    items: [], source: 'parse_error',
    parseFailure: sawToolCallFailure ?? (sawNonEmptyText ? `Unparseable non-JSON planner response (${textLen} chars)` : 'Planner response contained no structured hypotheses or JSON text'),
  }
}

function parseRouteToken(rawRoute: string): { method?: string; pathTemplate?: string; origin?: string } {
  let method: string | undefined, pathTemplate: string | undefined, origin: string | undefined
  for (const part of rawRoute.trim().split(' ').map(s => s.trim()).filter(Boolean)) {
    const upper = part.toUpperCase()
    if (!method && HTTP_METHODS.has(upper)) { method = upper; continue }
    if (part.startsWith('/')) { pathTemplate = normalizePathTemplate(part); break }
    if (part.startsWith('http://') || part.startsWith('https://')) {
      try { const u = new URL(part); origin = u.origin.toLowerCase(); pathTemplate = normalizePathTemplate(u.pathname); break } catch { /* ignore */ }
    }
  }
  return { ...(method ? { method } : {}), ...(pathTemplate ? { pathTemplate } : {}), ...(origin ? { origin } : {}) }
}

function parseSourceFileRef(raw: string): { file?: string; line?: number } {
  const cleaned = normRel(raw)
  if (!cleaned) return {}
  const colon = cleaned.lastIndexOf(':')
  if (colon > 0) {
    const maybeLine = Number(cleaned.slice(colon + 1))
    if (Number.isInteger(maybeLine) && maybeLine > 0) return { file: cleaned.slice(0, colon), line: maybeLine }
  }
  return { file: cleaned }
}

function resolveServiceOriginHints(input: {
  explicit?: Readonly<Record<string, readonly string[]>>; allowedOrigins: readonly string[]
  authXRay?: AuthXRayReport | null; packedPaths: readonly string[]; layout?: RepoLayout; bindings?: readonly RepoOriginBinding[]
}): Record<string, readonly string[]> {
  const normOrigins = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]
  if (normOrigins.length === 0) return {}
  const base: Record<string, readonly string[]> = { ...correlateServiceOrigins({ allowedOrigins: normOrigins, liveRoutes: [], authXRay: input.authXRay }) }
  // Repo -> origin bindings: bind the repo key and narrow any ambiguous (all-origin) X-ray service under that repo.
  const bound = new Map((input.bindings ?? []).map(b => [b.repoKey, b.origins.filter(o => normOrigins.includes(o))] as const))
  for (const key of Object.keys(base)) {
    const svc = key.slice('service:'.length)
    const repoKey = [...bound.keys()].filter(k => svc === k || svc.startsWith(`${k}/`)).sort((a, b) => b.length - a.length)[0]
    const origins = repoKey ? bound.get(repoKey) : undefined
    if (origins && origins.length > 0 && (base[key]?.length ?? 0) >= normOrigins.length) base[key] = origins
  }
  for (const [repoKey, origins] of bound) if (origins.length > 0) base[`service:${repoKey}`] = origins
  Object.assign(base, input.explicit ?? {})
  for (const rel of input.packedPaths) {
    const key = inferServiceKeyFromPath(rel, input.layout)
    if (!key || (base[key] && base[key]!.length > 0)) continue
    const svcName = key.slice('service:'.length)
    const hostMatched = normOrigins.filter(o => { try { return new URL(o).hostname.toLowerCase().includes(svcName) } catch { return false } })
    base[key] = hostMatched.length > 0 ? hostMatched : normOrigins
  }
  return base
}

function normalizeAssetKey(raw?: string): string | undefined {
  if (!raw) return undefined
  let out = '', prev = false
  for (const ch of raw.trim().toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) { out += ch; prev = false }
    else if (!prev && out.length > 0) { out += '_'; prev = true }
  }
  while (out.endsWith('_')) out = out.slice(0, -1)
  return out.length > 0 ? out : undefined
}

interface MergedHypothesisSelection { readonly hypotheses: CodeAuditHypothesis[]; readonly candidateCount: number; readonly perRepo: Readonly<Record<string, number>> }

function normalizeAndMergeHypotheses(
  rawItems: readonly unknown[],
  allowedOrigins: readonly string[],
  serviceOriginMap: Readonly<Record<string, readonly string[]>>,
  layout: RepoLayout | undefined,
  cap: number,
): MergedHypothesisSelection {
  const candidates: RankedCandidate[] = [], byTitle = new Map<string, number>(), byRouteSig = new Map<string, number>()
  const normOrigins = allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://'))
  for (const item of rawItems) {
    if (!isPlainRecord(item)) continue
    const title = nonEmptyStr(item.title) ?? nonEmptyStr(item.summary)
    if (!title) continue
    const routes = Array.isArray(item.routes) ? item.routes.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const steps = Array.isArray(item.steps) ? item.steps.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const sourceFiles = Array.isArray(item.sourceFiles) ? item.sourceFiles.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const parsedRoute = routes.length > 0 ? parseRouteToken(routes[0]!) : {}
    const parsedFile = sourceFiles.length > 0 ? parseSourceFileRef(sourceFiles[0]!) : {}
    const stepsLower = steps.join(' ').toLowerCase(), svcKey = parsedFile.file ? inferServiceKeyFromPath(parsedFile.file, layout) : null
    const svcOrigin = svcKey ? serviceOriginMap[svcKey]?.find(o => normOrigins.includes(o.toLowerCase()))?.toLowerCase() : undefined
    const origin = parsedRoute.origin && normOrigins.includes(parsedRoute.origin) ? parsedRoute.origin : (normOrigins.find(o => stepsLower.includes(o)) ?? svcOrigin ?? normOrigins[0])
    const priority = Math.max(1, Math.min(100, typeof item.priority === 'number' && Number.isFinite(item.priority) ? Math.floor(item.priority) : 90))
    const invariant = nonEmptyStr(item.invariant), assetKey = normalizeAssetKey(nonEmptyStr(item.assetKey) ?? nonEmptyStr(item.category))
    const sinkKind = (invariant ? INVARIANT_TO_SINK[invariant.toLowerCase()] : undefined) ?? (assetKey ? INVARIANT_TO_SINK[assetKey.toLowerCase()] : undefined)
    const routeOrAction = parsedRoute.pathTemplate ? `${parsedRoute.method ?? 'GET'} ${parsedRoute.pathTemplate}` : routes[0]
    const extraRoutes = routes.length > 1 ? `Routes: ${routes.join(' -> ')}` : ''
    const repo = parsedFile.file ? repoForRelPath(layout, parsedFile.file) : undefined
    const repoTag = repo && origin ? `[repo ${repo.relRoot} -> ${origin}]` : ''
    const detail = [title, repoTag, invariant ? `[${invariant}]` : '', extraRoutes, steps.length > 0 ? steps.join(' ') : ''].filter(Boolean).join(' — ').slice(0, 600)
    const hopCount = Math.max(routes.length, steps.length, 1)
    const routeSignature = parsedRoute.pathTemplate && invariant ? `${origin ?? ''}|${parsedRoute.method ?? 'GET'}|${parsedRoute.pathTemplate}|${invariant.toLowerCase()}` : undefined
    const hyp: CodeAuditHypothesis = {
      id: 'wb_plan_tmp', ...(origin ? { origin } : {}), ...(parsedRoute.method ? { method: parsedRoute.method } : {}),
      ...(parsedRoute.pathTemplate ? { pathTemplate: parsedRoute.pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}),
      ...(parsedFile.file ? { file: parsedFile.file } : {}), ...(parsedFile.line !== undefined ? { line: parsedFile.line } : {}),
      ...(sinkKind ? { sinkKind } : {}), ...(assetKey ? { assetKey, category: assetKey } : {}), priority, summary: title.slice(0, 200), detail,
    }
    const candidate: RankedCandidate = { hypothesis: hyp, hopCount, ...(routeSignature ? { routeSignature } : {}) }
    const titleKey = title.toLowerCase()
    const existingIdx = byTitle.get(titleKey) ?? (routeSignature ? byRouteSig.get(routeSignature) : undefined)
    if (existingIdx !== undefined) {
      const prev = candidates[existingIdx]!
      const better = (hyp.priority ?? 0) > (prev.hypothesis.priority ?? 0)
        || ((hyp.priority ?? 0) === (prev.hypothesis.priority ?? 0) && (hopCount > prev.hopCount || (hyp.detail?.length ?? 0) > (prev.hypothesis.detail?.length ?? 0)))
      if (better) candidates[existingIdx] = candidate
      continue
    }
    const idx = candidates.length
    candidates.push(candidate); byTitle.set(titleKey, idx)
    if (routeSignature) byRouteSig.set(routeSignature, idx)
  }
  candidates.sort((a, b) =>
    (b.hypothesis.priority ?? 0) - (a.hypothesis.priority ?? 0) || ((b.hopCount >= 2 ? 1 : 0) - (a.hopCount >= 2 ? 1 : 0))
    || b.hopCount - a.hopCount || (a.hypothesis.summary < b.hypothesis.summary ? -1 : a.hypothesis.summary > b.hypothesis.summary ? 1 : 0),
  )
  // Multi-repo: per-repo fair-share floor (no represented repo starved while repoCount <= cap), then priority fill.
  const repoKeyOf = (c: RankedCandidate): string | undefined => (c.hypothesis.file ? repoForRelPath(layout, c.hypothesis.file)?.key : undefined)
  const selected = layout?.kind === 'repo_parent' ? selectWithPerKeyFloor(candidates, cap, repoKeyOf) : candidates.slice(0, cap)
  const perRepo: Record<string, number> = {}
  for (const c of selected) { const k = repoKeyOf(c); if (k) perRepo[k] = (perRepo[k] ?? 0) + 1 }
  return { hypotheses: selected.map((c, idx) => ({ ...c.hypothesis, id: `wb_plan_${idx + 1}` })), candidateCount: candidates.length, perRepo }
}

function buildPlannerMetadata(input: {
  allowedOrigins: readonly string[]; allowedPersonas: readonly string[]
  serviceOriginMap: Readonly<Record<string, readonly string[]>>; authXRay?: AuthXRayReport | null; crossServiceIndex: string
  bindings?: readonly RepoOriginBinding[]; repoKeys?: readonly string[]
}): string {
  const xrayBrief = input.authXRay ? renderAuthXRayBrief(input.authXRay).slice(0, MAX_XRAY_BRIEF_CHARS) : ''
  // Multi-repo: drop `<repo>/<module>` entries that repeat their repo's mapping and collapse unbound all-origin
  // entries; the section is char-capped in every mode so service-key count never crowds source out of a chunk.
  const repoKeys = input.repoKeys ?? [], multiRepo = repoKeys.length > 0, map = input.serviceOriginMap
  const sameSet = (a: readonly string[] = [], b: readonly string[] = []): boolean => a.length === b.length && a.every(o => b.includes(o))
  const redundant = (svc: string, origins: readonly string[]): boolean => {
    const name = svc.slice('service:'.length), parent = repoKeys.filter(k => name.startsWith(`${k}/`)).sort((a, b) => b.length - a.length)[0]
    return parent !== undefined && sameSet(origins, map[`service:${parent}`])
  }
  const anyOrigin = (origins: readonly string[]): boolean => multiRepo && origins.length > 1 && origins.length >= input.allowedOrigins.length
  const svcEntries = Object.entries(map).filter(([svc, origins]) => !multiRepo || !redundant(svc, origins))
    .sort(([a, ao], [b, bo]) => (multiRepo ? Number(anyOrigin(ao)) - Number(anyOrigin(bo)) : 0) || (a < b ? -1 : a > b ? 1 : 0))
  const svcLines: string[] = []
  let svcChars = 0
  for (const [svc, origins] of svcEntries) {
    const line = `- ${svc} -> ${anyOrigin(origins) ? '(any allowed origin; unbound)' : origins.join(' | ')}`
    if (svcChars + line.length + 1 > MAX_SERVICE_MAP_CHARS) { svcLines.push(`- (+${svcEntries.length - svcLines.length} more service mappings omitted)`); break }
    svcLines.push(line); svcChars += line.length + 1
  }
  let repoLines = ''
  for (const b of input.bindings ?? []) {
    const line = `- ${b.relRoot} (service:${b.repoKey}) -> ${b.origins.join(' | ')} [${b.signals.join(', ')}]`
    if (repoLines.length + line.length + 1 > MAX_REPO_BINDING_CHARS) break
    repoLines = repoLines ? `${repoLines}\n${line}` : line
  }
  return [
    `Allowed Live Origins: ${input.allowedOrigins.join(', ') || '(none)'}`,
    `Allowed Personas: ${input.allowedPersonas.join(', ') || '(none)'}`,
    ...(repoLines ? [`## Repo-to-Origin Bindings (test each repo's routes against its bound origin)\n${repoLines}`] : []),
    ...(svcLines.length > 0 ? [`## Service-to-Origin Mapping\n${svcLines.join('\n')}`] : []),
    ...(input.crossServiceIndex ? [`## Cross-Service File & Route Index\n${input.crossServiceIndex}`] : []),
    ...(xrayBrief ? ['## Auth X-Ray Static Summary', xrayBrief] : []),
  ].join('\n\n')
}

function buildChunkPrompts(metadataHeader: string, chunk: PlannerChunk, totalChunks: number): { systemPrompt: string; userPrompt: string } {
  const maxPerChunk = totalChunks > 1 ? 5 : 8
  const systemPrompt = [
    '# White-Box Verification Planner (Defensive Security QA)',
    'You are an authorized defensive security QA planner inspecting source code for an authorized target.',
    `Identify up to ${maxPerChunk} concrete multi-step verification hypotheses covering: authorization boundaries, cross-tenant isolation, privilege escalation, credential/token revocation, trust-boundary or webhook signing forgery, JSON parser-differential / duplicate-key inconsistencies, cache-bleed, and concurrent state-conservation races.`,
    'STRICT RULES:',
    '- Use ONLY the provided Allowed Live Origins (mapped via Service-to-Origin Mapping) and Allowed Personas in every step. Never invent hostnames, external URLs, or unlisted personas.',
    '- Cite exact METHOD /path routes, exact live origin URLs, exact persona IDs (such as member_a, member_b, dual_member, revoked_or_demoted when listed), and relative sourceFiles:line visible in the packed source below.',
    `- ALWAYS submit your findings by calling the "${PLANNER_TOOL_NAME}" tool with { "hypotheses": [...] }.`,
    '- If tool calls are unavailable, respond with ONLY a raw JSON array (no markdown prose) matching:',
    '[{"title":"...","assetKey":"financial_ledger|secrets_vault|identity_access|documents_storage|compute_deploy","priority":95,"routes":["METHOD /path"],"steps":["1. as <persona> call METHOD <origin/path> ..."],"invariant":"tenant_isolation|privilege_boundary|credential_revocation|state_conservation|trust_boundary_forgery|input_execution_safety","sourceFiles":["path/to/file.ts:42"]}]',
  ].join('\n')
  let fileList = ''
  for (const [idx, f] of chunk.files.entries()) {
    const next = fileList ? `${fileList}, ${f}` : f
    if (next.length > MAX_BANNER_FILES_CHARS) { fileList = `${fileList} (+${chunk.files.length - idx} more)`; break }
    fileList = next
  }
  const banner = totalChunks > 1 ? `## Packed Application Source (Chunk ${chunk.index}/${totalChunks}: ${fileList})` : '## Packed Application Source'
  const userPrompt = [
    metadataHeader, banner, chunk.packedSource,
    `Call "${PLANNER_TOOL_NAME}" now with up to ${maxPerChunk} concrete multi-step defensive verification hypotheses for this chunk (cross-service hops referencing sibling files in the index above are encouraged).`,
  ].join('\n\n')
  return { systemPrompt, userPrompt }
}

async function runBoundedParallel<T, R>(items: readonly T[], concurrency: number, worker: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let nextIdx = 0
  const runWorker = async (): Promise<void> => {
    while (nextIdx < items.length) { const idx = nextIdx; nextIdx += 1; results[idx] = await worker(items[idx]!) }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, () => runWorker()))
  return results
}

/**
 * Pack repo-jailed source into <=28 KB service/module-grouped chunks and run parallel structured
 * tool-call turns (`submit_whitebox_hypotheses`) with resilient text fallback and explicit
 * per-chunk error/parse telemetry (never silently swallowing parse or driver failures).
 */
export async function planWhiteBoxHypothesesDetailed(input: WhiteBoxPlanInput): Promise<WhiteBoxPlanResult> {
  const startedAt = Date.now()
  const finish = (res: Omit<WhiteBoxPlanResult, 'elapsedMs'>): WhiteBoxPlanResult => {
    const full: WhiteBoxPlanResult = { ...res, elapsedMs: Date.now() - startedAt }
    try {
      // Stats are every result field except the hypotheses themselves (no hand-copied field list to drift).
      const { hypotheses: _hypotheses, ...stats } = full
      input.onStats?.(stats)
    } catch { /* ignore */ }
    return full
  }
  if (input.signal?.aborted) {
    return finish({ hypotheses: [], filesPacked: 0, sourceChars: 0, hypothesesCount: 0, chunksTotal: 0, chunksSucceeded: 0, parseFailures: 0, chunkResults: [], error: 'aborted' })
  }
  const explicitSourceChars = typeof input.maxSourceChars === 'number' && Number.isFinite(input.maxSourceChars)
    ? Math.max(1_000, Math.min(MAX_SOURCE_CHARS_CAP, Math.floor(input.maxSourceChars))) : undefined
  const maxChunkChars = typeof input.maxChunkChars === 'number' && Number.isFinite(input.maxChunkChars)
    ? Math.max(MIN_CHUNK_CHARS, Math.min(DEFAULT_MAX_CHUNK_CHARS, Math.floor(input.maxChunkChars))) : DEFAULT_MAX_CHUNK_CHARS
  const maxParallel = typeof input.maxParallelChunks === 'number' && Number.isFinite(input.maxParallelChunks)
    ? Math.max(1, Math.min(6, Math.floor(input.maxParallelChunks))) : DEFAULT_MAX_PARALLEL_CHUNKS
  // Multi-repo `<owner>/<repo>` parents: per-repo fair-share walk, repo->origin binding, round-robin packing.
  const layout = detectRepoLayout(input.repoDir), multiRepo = layout.kind === 'repo_parent'
  const walk = collectJailedSourceFiles(input.repoDir, input.authXRay, layout)
  const repoKeyOf = (rel: string): string => repoForRelPath(layout, rel)?.key ?? ''
  const repoRoutePaths = new Map<string, string[]>()
  if (multiRepo) for (const r of input.authXRay?.routes ?? []) { const k = repoKeyOf(r.file); if (k) repoRoutePaths.set(k, [...(repoRoutePaths.get(k) ?? []), r.path]) }
  const bindings = multiRepo ? correlateRepoOrigins({ rootDir: input.repoDir, layout, allowedOrigins: input.allowedOrigins, repoRoutePaths, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) }) : []
  const reposWithFiles = new Set(walk.files.map(f => repoKeyOf(f.relPath))).size
  const packBudget = multiRepo ? multiRepoPackBudget(reposWithFiles, MAX_PACKED_FILES, DEFAULT_MAX_SOURCE_CHARS, MAX_SOURCE_CHARS_CAP) : { maxFiles: MAX_PACKED_FILES, maxChars: DEFAULT_MAX_SOURCE_CHARS }
  const maxSourceChars = explicitSourceChars ?? packBudget.maxChars
  const orderedFiles = multiRepo
    ? interleaveFairShare(walk.files, f => repoKeyOf(f.relPath), f => f.score, new Map(bindings.map(b => [b.repoKey, b.score] as const)))
    : walk.files
  const { blocks, filesPacked, sourceChars, packedPaths } = packFileBlocks(orderedFiles, maxSourceChars, Math.max(4_000, maxChunkChars - 4_000), packBudget.maxFiles, layout)
  const repoStats = multiRepo
    ? { reposDetected: layout.repos.length, reposPacked: new Set(packedPaths.map(repoKeyOf).filter(Boolean)).size, repoOriginBindings: bindings.length, walkTruncated: walk.truncated }
    : (walk.truncated ? { walkTruncated: true } : {})
  if (filesPacked === 0 || sourceChars === 0) {
    return finish({ hypotheses: [], filesPacked: 0, sourceChars: 0, hypothesesCount: 0, chunksTotal: 0, chunksSucceeded: 0, parseFailures: 0, chunkResults: [], ...repoStats })
  }
  const serviceOriginMap = resolveServiceOriginHints({ explicit: input.serviceOriginMap, allowedOrigins: input.allowedOrigins, authXRay: input.authXRay, packedPaths, layout, bindings })
  const metadataHeader = buildPlannerMetadata({
    allowedOrigins: input.allowedOrigins, allowedPersonas: input.allowedPersonas, serviceOriginMap,
    authXRay: input.authXRay, crossServiceIndex: buildCrossServiceIndex(blocks, input.authXRay), bindings, repoKeys: layout.repos.map(r => r.key),
  })
  const chunks = groupBlocksIntoChunks(blocks, Math.max(4_000, maxChunkChars - (metadataHeader.length + PROMPT_FRAME_RESERVE_CHARS)))
  const plannerAsset: CrownJewelAsset = {
    assetId: 'asset_whitebox_planner', category: 'whitebox_planner', title: 'White-box multi-step verification planner',
    origins: [...input.allowedOrigins], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [],
    asymmetryCount: input.authXRay?.summary.asymmetryCount ?? 0, score: 0,
  }
  const outcomes = await runBoundedParallel(chunks, maxParallel, async chunk => {
    const chunkStart = Date.now()
    const { systemPrompt, userPrompt } = buildChunkPrompts(metadataHeader, chunk, chunks.length)
    const abortResult = () => ({
      rawItems: [] as readonly unknown[],
      result: { chunkIndex: chunk.index, files: chunk.files, sourceChars: chunk.packedSource.length, promptChars: userPrompt.length, status: 'aborted' as const, hypothesesCount: 0, elapsedMs: Date.now() - chunkStart, error: 'aborted' },
    })
    if (input.signal?.aborted) return abortResult()
    try {
      const actions = await input.turnDriver({
        asset: plannerAsset, branchId: chunks.length === 1 ? 'wb_plan_root' : `wb_plan_chunk_${chunk.index}`, turn: chunk.index,
        messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }], toolNames: [PLANNER_TOOL_NAME],
      })
      if (input.signal?.aborted) return abortResult()
      const extracted = extractHypothesesFromActions(actions)
      const status: WhiteBoxPlanChunkStatus = extracted.source === 'recovered_truncated_json' ? 'recovered_truncated'
        : (extracted.source === 'parse_error' || extracted.source === 'empty') ? 'parse_error' : 'ok'
      return {
        rawItems: extracted.items,
        result: {
          chunkIndex: chunk.index, files: chunk.files, sourceChars: chunk.packedSource.length, promptChars: userPrompt.length,
          status, source: extracted.source, hypothesesCount: extracted.items.length, elapsedMs: Date.now() - chunkStart,
          ...(extracted.parseFailure ? { error: extracted.parseFailure } : {}),
        },
      }
    } catch (err) {
      return {
        rawItems: [] as readonly unknown[],
        result: {
          chunkIndex: chunk.index, files: chunk.files, sourceChars: chunk.packedSource.length, promptChars: userPrompt.length,
          status: 'driver_error' as const, hypothesesCount: 0, elapsedMs: Date.now() - chunkStart,
          error: (err instanceof Error ? err.message : String(err)).slice(0, 220),
        },
      }
    }
  })
  const chunkResults = outcomes.map(o => o.result)
  const chunksSucceeded = chunkResults.filter(r => r.status === 'ok' || r.status === 'recovered_truncated').length
  const parseFailures = chunkResults.filter(r => r.status === 'parse_error').length
  const failed = chunkResults.filter(r => r.status === 'parse_error' || r.status === 'driver_error' || r.status === 'aborted')
  const error = failed.length > 0
    ? `${failed.length}/${chunks.length} chunk(s) failed: ${failed.map(c => `chunk ${c.chunkIndex} (${c.status}${c.error ? `: ${c.error}` : ''})`).join('; ')}`.slice(0, 400)
    : undefined
  const hypothesisCap = resolveWhiteBoxHypothesisCap({ repoCount: multiRepo ? layout.repos.length : 1, budgetUsd: input.budgetUsd, explicit: input.maxHypotheses })
  const { hypotheses, candidateCount, perRepo } = normalizeAndMergeHypotheses(outcomes.flatMap(o => o.rawItems), input.allowedOrigins, serviceOriginMap, layout, hypothesisCap)
  return finish({
    hypotheses, filesPacked, sourceChars, hypothesesCount: hypotheses.length, hypothesisCap, candidateHypotheses: candidateCount,
    ...(multiRepo ? { hypothesesPerRepo: perRepo, reposWithHypotheses: Object.keys(perRepo).length } : {}),
    chunksTotal: chunks.length, chunksSucceeded, parseFailures, chunkResults, ...repoStats, ...(error ? { error } : {}),
  })
}

/**
 * Pack repo-jailed source files into <=28 KB chunks and run parallel structured turns through
 * `turnDriver` to plan Wave-1 white-box verification hypotheses. Fails closed to `[]` while
 * reporting explicit per-chunk outcomes & parse errors through `onStats`.
 */
export async function planWhiteBoxHypotheses(input: WhiteBoxPlanInput): Promise<CodeAuditHypothesis[]> {
  return [...(await planWhiteBoxHypothesesDetailed(input)).hypotheses]
}
