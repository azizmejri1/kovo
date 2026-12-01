/**
 * V9-B8 Fast Native White-Box Chain Planner — collects the highest-signal application source
 * files from a strictly `realpathSync(repoDir)`-jailed repository (prioritized by Auth X-Ray
 * routes, guard asymmetries, and cross-service secret edges), packs compact numbered slices up
 * to `maxSourceChars`, and runs ONE structured turn through the run's existing `Option7TurnDriver`
 * (reusing ProviderCircuitBreakerRouter failover) to emit typed `CodeAuditHypothesis[]`.
 * Zero raw `fetch()`, zero `RegExp`, zero prose regexes; fails closed to `[]` on malformed output.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, extname, join, relative, sep } from 'node:path'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import { renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { correlateServiceOrigins } from './prompt-views.ts'

export interface WhiteBoxPlanStats {
  readonly filesPacked: number; readonly sourceChars: number; readonly hypothesesCount: number; readonly elapsedMs: number
}

export interface WhiteBoxPlanInput {
  readonly repoDir: string; readonly authXRay?: AuthXRayReport | null
  readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  readonly turnDriver: Option7TurnDriver; readonly signal?: AbortSignal
  readonly maxSourceChars?: number; readonly onStats?: (stats: WhiteBoxPlanStats) => void
}

interface CandidateFile { readonly relPath: string; readonly fullPath: string; readonly score: number; readonly focusLines: readonly number[] }

const DEFAULT_MAX_SOURCE_CHARS = 56_000, SNAPPY_COMPACT_THRESHOLD_CHARS = 56_000, MAX_SOURCE_CHARS_CAP = 200_000, MAX_PER_FILE_CHARS = 12_000
const MAX_FILE_BYTES = 160 * 1024, MAX_WALK_FILES = 400, MAX_PACKED_FILES = 32
const MAX_LINE_CHARS = 240, MAX_HYPOTHESES = 8, MAX_XRAY_BRIEF_CHARS = 3200
const EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.cache', 'vendor', '__pycache__',
  'tests', 'test', '__tests__', 'spec', 'specs', 'fixtures', 'docs', '.venv', 'venv', 'target', 'out',
])
const SOURCE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs', '.php', '.cs', '.sql', '.graphql', '.gql', '.prisma',
])
const SKIP_BASENAMES: ReadonlySet<string> = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'poetry.lock', 'cargo.lock', 'gemfile.lock', 'go.sum', 'composer.lock',
])
const SKIP_SUFFIXES: readonly string[] = [
  '.test.ts', '.test.tsx', '.test.js', '.test.jsx', '.spec.ts', '.spec.tsx', '.spec.js', '.spec.jsx', '_test.go', '_test.py', '_spec.rb', '.d.ts', '.min.js', '.map',
  '.styles.ts', '.styles.tsx', '.css.ts', '.types.ts',
]
const PATH_SIGNAL_TOKENS: readonly string[] = ['route', 'handler', 'controller', 'auth', 'middleware', 'server', 'api', 'webhook', 'worker', 'idp', 'edge', 'gateway', 'service', 'policy', 'billing', 'vault', 'cdn']
const LOW_SIGNAL_PATH_TOKENS: readonly string[] = ['types', 'styles', 'style', 'css', 'theme', 'constants', 'mock', 'mocks', 'seed', 'seeds', 'fixture', 'generated', 'schema']
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const INVARIANT_TO_SINK: Readonly<Record<string, string>> = {
  trust_boundary_forgery: 'webhook', credential_revocation: 'auth_config', documents_storage: 'upload_storage', compute_deploy: 'outbound_fetch',
}

const isInsideRoot = (root: string, candidate: string): boolean => candidate === root || candidate.startsWith(`${root}${sep}`)
const toPosixRel = (root: string, full: string): string => { const r = relative(root, full); return sep === '/' ? r : r.split(sep).join('/') }
const normRel = (raw: string): string => { let s = raw.trim().split('\\').join('/'); while (s.startsWith('./')) s = s.slice(2); return s }
const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
const tryJsonParse = (raw: string): unknown => { try { return JSON.parse(raw) } catch { return undefined } }

function isLikelyBinary(buf: Buffer): boolean {
  for (let i = 0, limit = Math.min(buf.length, 4096); i < limit; i += 1) if (buf[i] === 0) return true
  return false
}

function isApplicationSourceFile(relPath: string): boolean {
  const lower = relPath.toLowerCase()
  return !SKIP_BASENAMES.has(basename(lower)) && !SKIP_SUFFIXES.some(sfx => lower.endsWith(sfx)) && SOURCE_EXTENSIONS.has(extname(lower))
}

function buildXRayPriorityIndex(authXRay?: AuthXRayReport | null): { scores: Map<string, number>; lines: Map<string, Set<number>> } {
  const scores = new Map<string, number>(), lines = new Map<string, Set<number>>()
  const bump = (rawFile: string, weight: number, line?: number): void => {
    const file = normRel(rawFile)
    if (!file) return
    scores.set(file, (scores.get(file) ?? 0) + weight)
    if (typeof line === 'number' && Number.isFinite(line) && line > 0) {
      let set = lines.get(file)
      if (!set) { set = new Set(); lines.set(file, set) }
      set.add(Math.floor(line))
    }
  }
  if (!authXRay) return { scores, lines }
  for (const a of authXRay.asymmetries) bump(a.file, a.severity === 'high' ? 140 : 100, a.line)
  for (const edge of authXRay.secretEdges) {
    const w = edge.crossService ? 90 : 40
    for (const f of edge.files) bump(f, w)
    for (const ep of [...edge.producers, ...edge.consumers]) bump(ep.file, w, ep.line)
  }
  const routeHits = new Map<string, number>()
  for (const r of authXRay.routes) {
    const file = normRel(r.file), count = routeHits.get(file) ?? 0
    if (count < 6) { routeHits.set(file, count + 1); bump(file, r.methodFamily === 'write' ? 35 : 20, r.line) }
    else if (r.line > 0) bump(file, 0, r.line)
  }
  return { scores, lines }
}

function collectJailedSourceFiles(repoDir: string, authXRay?: AuthXRayReport | null): CandidateFile[] {
  let canonicalRoot: string
  try {
    canonicalRoot = realpathSync(repoDir)
    if (!statSync(canonicalRoot).isDirectory()) return []
  } catch { return [] }
  const { scores, lines } = buildXRayPriorityIndex(authXRay)
  const visitedDirs = new Set<string>([canonicalRoot]), queue: string[] = [canonicalRoot], found: CandidateFile[] = []
  while (queue.length > 0 && found.length < MAX_WALK_FILES) {
    const dir = queue.shift()!
    let entries: string[]
    try { entries = readdirSync(dir).sort() } catch { continue }
    for (const name of entries) {
      if (found.length >= MAX_WALK_FILES) break
      if (EXCLUDED_DIRS.has(name.toLowerCase())) continue
      const candidate = join(dir, name)
      let real: string, st: ReturnType<typeof statSync>
      try { lstatSync(candidate); real = realpathSync(candidate); if (!isInsideRoot(canonicalRoot, real)) continue; st = statSync(real) } catch { continue }
      if (st.isDirectory()) { if (!visitedDirs.has(real)) { visitedDirs.add(real); queue.push(real) }; continue }
      if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) continue
      const relPath = toPosixRel(canonicalRoot, real)
      if (!isApplicationSourceFile(relPath)) continue
      const lower = relPath.toLowerCase()
      const xrayScore = scores.get(relPath) ?? 0
      const pathBonus = PATH_SIGNAL_TOKENS.reduce((acc, tok) => acc + (lower.includes(tok) ? 10 : 0), 0)
      const boilerplatePenalty = xrayScore === 0 && LOW_SIGNAL_PATH_TOKENS.some(tok => lower.includes(tok)) ? -20 : 0
      found.push({ relPath, fullPath: real, score: xrayScore + pathBonus + boilerplatePenalty, focusLines: [...(lines.get(relPath) ?? [])].sort((a, b) => a - b) })
    }
  }
  return found.sort((a, b) => b.score - a.score || a.relPath.length - b.relPath.length || (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0))
}

function countCharDelta(line: string, openCh: string, closeCh: string): number {
  let delta = 0
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (ch === openCh) delta += 1
    else if (ch === closeCh) delta -= 1
  }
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

/** Trim pure blank/comment/type/CSS boilerplate lines while preserving original 0-based line indices. */
function compactBoilerplateLineIndices(rawLines: readonly string[]): number[] {
  const kept: number[] = []
  let inBlockComment = false
  let inTypeBlock = false
  let typeBraceDepth = 0
  let inCssTemplate = false
  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = (rawLines[i] ?? '').trim()
    if (inBlockComment) {
      if (trimmed.includes('*/')) inBlockComment = false
      continue
    }
    if (inCssTemplate) {
      if (trimmed.includes('`')) inCssTemplate = false
      continue
    }
    if (inTypeBlock) {
      typeBraceDepth += countCharDelta(trimmed, '{', '}')
      if (typeBraceDepth <= 0) { inTypeBlock = false; typeBraceDepth = 0 }
      continue
    }
    if (trimmed.length === 0 || trimmed.startsWith('//') || trimmed.startsWith('# ') || trimmed === '#') continue
    if (trimmed.startsWith('/*')) {
      if (!trimmed.includes('*/')) inBlockComment = true
      continue
    }
    if (trimmed.startsWith('* ') || trimmed === '*') continue
    if (isPureCssBlockStart(trimmed)) { inCssTemplate = true; continue }
    if (isPureTypeDeclStart(trimmed)) {
      const delta = countCharDelta(trimmed, '{', '}')
      if (delta > 0) { inTypeBlock = true; typeBraceDepth = delta }
      continue
    }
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
  const totalNeed = caps.reduce((a, b) => a + b, 0)
  if (totalNeed <= maxTotalChars) return caps
  const alloc = new Array<number>(n).fill(0)
  const active = new Set<number>(Array.from({ length: n }, (_, i) => i))
  let remaining = maxTotalChars
  while (active.size > 0 && remaining > 0) {
    const share = Math.floor(remaining / active.size)
    if (share <= 0) break
    let satisfiedAny = false
    for (const idx of [...active]) {
      const need = caps[idx]! - alloc[idx]!
      if (need <= share) {
        alloc[idx] = caps[idx]!
        remaining -= need
        active.delete(idx)
        satisfiedAny = true
      }
    }
    if (!satisfiedAny) {
      for (const idx of active) alloc[idx] = alloc[idx]! + share
      remaining -= share * active.size
      break
    }
  }
  return alloc
}

function packNumberedSource(files: readonly CandidateFile[], maxSourceChars: number): { packed: string; filesPacked: number; sourceChars: number; packedPaths: string[] } {
  const loaded: Array<{ file: CandidateFile; rawLines: string[]; header: string; rawLen: number }> = []
  let totalRawChars = 0
  for (const file of files) {
    if (loaded.length >= MAX_PACKED_FILES) break
    let buf: Buffer
    try { buf = readFileSync(file.fullPath) } catch { continue }
    if (isLikelyBinary(buf)) continue
    const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
    const header = `=== FILE: ${file.relPath} (${rawLines.length} lines) ===\n`
    const rawLen = header.length + buf.length + rawLines.length * 6
    totalRawChars += rawLen
    loaded.push({ file, rawLines, header, rawLen })
  }
  if (loaded.length === 0) return { packed: '', filesPacked: 0, sourceChars: 0, packedPaths: [] }

  const compactMode = totalRawChars > SNAPPY_COMPACT_THRESHOLD_CHARS || totalRawChars > maxSourceChars
  const prepared = loaded.map(item => {
    const indices = compactMode ? compactBoilerplateLineIndices(item.rawLines) : Array.from({ length: item.rawLines.length }, (_, i) => i)
    let estBody = 0
    for (const idx of indices) estBody += Math.min((item.rawLines[idx] ?? '').length, MAX_LINE_CHARS) + 8
    return { ...item, indices, estBody: Math.max(200, estBody) }
  })
  const overhead = prepared.reduce((acc, p) => acc + p.header.length + 12, 0)
  const bodyBudgets = allocateFileBudgets(prepared.map(p => p.estBody), Math.max(1_000, maxSourceChars - overhead), MAX_PER_FILE_CHARS)

  const chunks: string[] = [], packedPaths: string[] = []
  let used = 0, filesPacked = 0
  for (let fIdx = 0; fIdx < prepared.length; fIdx += 1) {
    const item = prepared[fIdx]!
    if (filesPacked >= MAX_PACKED_FILES || maxSourceChars - used < 280) break
    const remainingBudget = maxSourceChars - used - item.header.length - 16
    const budget = Math.min(bodyBudgets[fIdx] ?? MAX_PER_FILE_CHARS, remainingBudget)
    if (budget < 180) break
    const rendered: string[] = []
    let bodyLen = 0, prevIdx = -1
    for (const idx of selectLineIndices(item.rawLines, item.file.focusLines, budget, compactMode ? item.indices : undefined)) {
      if (prevIdx >= 0 && idx > prevIdx + 1) {
        if (bodyLen + 4 > budget) break
        rendered.push('...'); bodyLen += 4
      }
      const raw = item.rawLines[idx] ?? ''
      const lineText = `${idx + 1}: ${raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw}`
      if (bodyLen + lineText.length + 1 > budget) break
      rendered.push(lineText); bodyLen += lineText.length + 1; prevIdx = idx
    }
    if (rendered.length === 0) continue
    const block = `${item.header}${rendered.join('\n')}`
    chunks.push(block); packedPaths.push(item.file.relPath); used += block.length + 2; filesPacked += 1
  }
  const packed = chunks.join('\n\n')
  return { packed, filesPacked, sourceChars: packed.length, packedPaths }
}

function parseJsonTolerant(raw: string): unknown {
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const direct = tryJsonParse(trimmed)
  if (direct !== undefined) return direct
  const fenceStart = trimmed.indexOf('```')
  if (fenceStart >= 0) {
    const afterOpen = trimmed.indexOf('\n', fenceStart + 3)
    const bodyStart = afterOpen >= 0 ? afterOpen + 1 : fenceStart + 3
    const fenceEnd = trimmed.lastIndexOf('```')
    if (fenceEnd > bodyStart) {
      const fenced = tryJsonParse(trimmed.slice(bodyStart, fenceEnd).trim())
      if (fenced !== undefined) return fenced
    }
  }
  for (const [open, close] of [['[', ']'], ['{', '}']] as const) {
    const start = trimmed.indexOf(open), end = trimmed.lastIndexOf(close)
    if (start >= 0 && end > start) {
      const sliced = tryJsonParse(trimmed.slice(start, end + 1))
      if (sliced !== undefined) return sliced
    }
  }
  return undefined
}

function unwrapArray(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value
  if (!isPlainRecord(value)) return null
  const inner = value.hypotheses ?? value.items ?? value.chains ?? value.plans
  return Array.isArray(inner) ? inner : null
}

function extractRawHypothesisItems(actions: readonly InvestigatorAction[]): unknown[] {
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    const candidates: unknown[] = [
      rec.summary, rec.text, rec.content, rec.hypotheses, rec.items, rec.chains, rec.plans, rec.hypothesis, rec.directive, rec.arguments, rec,
    ]
    for (const candidate of candidates) {
      const direct = unwrapArray(candidate)
      if (direct && direct.length > 0) return direct
      if (typeof candidate === 'string' && candidate.trim().length > 0) {
        const parsed = unwrapArray(parseJsonTolerant(candidate))
        if (parsed && parsed.length > 0) return parsed
      }
    }
  }
  return []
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

function inferServiceKeyFromPath(relPath: string): string | null {
  const segs = normRel(relPath).toLowerCase().split('/').filter(Boolean)
  if (segs.length < 2) return null
  const first = segs[0]!
  const svc = (first === 'services' || first === 'apps' || first === 'packages' || first === 'src') && segs.length >= 3 ? segs[1]! : first
  return svc.length >= 2 && svc !== 'lib' && svc !== 'shared' && svc !== 'common' && svc !== 'utils' ? `service:${svc}` : null
}

function resolveServiceOriginHints(input: {
  explicit?: Readonly<Record<string, readonly string[]>>
  allowedOrigins: readonly string[]
  authXRay?: AuthXRayReport | null
  packedPaths: readonly string[]
}): Record<string, readonly string[]> {
  const normOrigins = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]
  if (normOrigins.length === 0) return {}
  const base: Record<string, readonly string[]> = {
    ...correlateServiceOrigins({ allowedOrigins: normOrigins, liveRoutes: [], authXRay: input.authXRay }),
    ...(input.explicit ?? {}),
  }
  for (const rel of input.packedPaths) {
    const key = inferServiceKeyFromPath(rel)
    if (!key || (base[key] && base[key]!.length > 0)) continue
    const svcName = key.slice('service:'.length)
    const hostMatched = normOrigins.filter(o => { try { return new URL(o).hostname.toLowerCase().includes(svcName) } catch { return false } })
    base[key] = hostMatched.length > 0 ? hostMatched : normOrigins
  }
  return base
}

function normalizeHypotheses(
  rawItems: readonly unknown[],
  allowedOrigins: readonly string[],
  serviceOriginMap: Readonly<Record<string, readonly string[]>>,
): CodeAuditHypothesis[] {
  const out: CodeAuditHypothesis[] = [], seenTitles = new Set<string>()
  const normOrigins = allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://'))
  for (const item of rawItems) {
    if (out.length >= MAX_HYPOTHESES || !isPlainRecord(item)) continue
    const title = nonEmptyStr(item.title) ?? nonEmptyStr(item.summary)
    if (!title || seenTitles.has(title.toLowerCase())) continue
    seenTitles.add(title.toLowerCase())
    const routes = Array.isArray(item.routes) ? item.routes.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const steps = Array.isArray(item.steps) ? item.steps.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const sourceFiles = Array.isArray(item.sourceFiles) ? item.sourceFiles.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
    const parsedRoute = routes.length > 0 ? parseRouteToken(routes[0]!) : {}
    const parsedFile = sourceFiles.length > 0 ? parseSourceFileRef(sourceFiles[0]!) : {}
    const stepsLower = steps.join(' ').toLowerCase()
    const svcKey = parsedFile.file ? inferServiceKeyFromPath(parsedFile.file) : null
    const svcOrigin = svcKey ? serviceOriginMap[svcKey]?.find(o => normOrigins.includes(o.toLowerCase()))?.toLowerCase() : undefined
    const origin = parsedRoute.origin && normOrigins.includes(parsedRoute.origin) ? parsedRoute.origin : (normOrigins.find(o => stepsLower.includes(o)) ?? svcOrigin ?? normOrigins[0])
    const priority = Math.max(1, Math.min(100, typeof item.priority === 'number' && Number.isFinite(item.priority) ? Math.floor(item.priority) : 90))
    const invariant = nonEmptyStr(item.invariant), assetKey = nonEmptyStr(item.assetKey) ?? nonEmptyStr(item.category)
    const sinkKind = (invariant ? INVARIANT_TO_SINK[invariant.toLowerCase()] : undefined) ?? (assetKey ? INVARIANT_TO_SINK[assetKey.toLowerCase()] : undefined)
    const routeOrAction = parsedRoute.pathTemplate ? `${parsedRoute.method ?? 'GET'} ${parsedRoute.pathTemplate}` : routes[0]
    const detail = [title, invariant ? `[${invariant}]` : '', steps.length > 0 ? steps.join(' ') : ''].filter(Boolean).join(' — ').slice(0, 600)
    out.push({
      id: `wb_plan_${out.length + 1}`, ...(origin ? { origin } : {}), ...(parsedRoute.method ? { method: parsedRoute.method } : {}),
      ...(parsedRoute.pathTemplate ? { pathTemplate: parsedRoute.pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}),
      ...(parsedFile.file ? { file: parsedFile.file } : {}), ...(parsedFile.line !== undefined ? { line: parsedFile.line } : {}),
      ...(sinkKind ? { sinkKind } : {}), ...(assetKey ? { category: assetKey } : {}), priority, summary: title.slice(0, 200), detail,
    })
  }
  return out
}

function buildPlannerPrompts(input: {
  allowedOrigins: readonly string[]
  allowedPersonas: readonly string[]
  serviceOriginMap: Readonly<Record<string, readonly string[]>>
  authXRay?: AuthXRayReport | null
  packedSource: string
}): { systemPrompt: string; userPrompt: string } {
  const systemPrompt = [
    '# White-Box Verification Planner (Defensive Security QA)',
    'You are an authorized defensive security QA planner inspecting source code for an authorized target.',
    'Identify up to 8 concrete multi-step verification hypotheses covering: authorization boundaries, cross-tenant isolation, privilege escalation, credential/token revocation, trust-boundary or webhook signing forgery, JSON parser-differential / duplicate-key inconsistencies, cache-bleed, and concurrent state-conservation races.',
    'STRICT RULES:',
    '- Use ONLY the provided Allowed Live Origins (mapped via Service-to-Origin Mapping) and Allowed Personas in every step. Never invent hostnames, external URLs, or unlisted personas.',
    '- Cite exact METHOD /path routes, exact live origin URLs, exact persona IDs (such as member_a, member_b, dual_member, revoked_or_demoted when listed), and relative sourceFiles:line visible in the packed source below.',
    '- Output ONLY a raw JSON array (no markdown prose or extra text) matching:',
    '[{"title":"...","assetKey":"financial_ledger|secrets_vault|identity_access|documents_storage|compute_deploy","priority":95,"routes":["METHOD /path"],"steps":["1. as <persona> call METHOD <origin/path> ..."],"invariant":"tenant_isolation|privilege_boundary|credential_revocation|state_conservation|trust_boundary_forgery|input_execution_safety","sourceFiles":["path/to/file.ts:42"]}]',
  ].join('\n')
  const xrayBrief = input.authXRay ? renderAuthXRayBrief(input.authXRay).slice(0, MAX_XRAY_BRIEF_CHARS) : ''
  const svcLines = Object.entries(input.serviceOriginMap)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([svc, origins]) => `- ${svc} -> ${origins.join(' | ')}`)
  const userPrompt = [
    `Allowed Live Origins: ${input.allowedOrigins.join(', ') || '(none)'}`,
    `Allowed Personas: ${input.allowedPersonas.join(', ') || '(none)'}`,
    ...(svcLines.length > 0 ? [`## Service-to-Origin Mapping\n${svcLines.join('\n')}`] : []),
    ...(xrayBrief ? ['## Auth X-Ray Static Summary', xrayBrief] : []),
    '## Packed Application Source', input.packedSource,
    'Respond now with ONLY the valid JSON array of up to 8 defensive multi-step verification hypotheses.',
  ].join('\n\n')
  return { systemPrompt, userPrompt }
}

/**
 * Pack repo-jailed source files and run one fast structured turn through `turnDriver` to plan
 * Wave-1 white-box verification hypotheses. Fails closed to `[]` on empty repo, abort, or malformed output.
 */
export async function planWhiteBoxHypotheses(input: WhiteBoxPlanInput): Promise<CodeAuditHypothesis[]> {
  const startedAt = Date.now()
  const emit = (filesPacked: number, sourceChars: number, hypothesesCount: number): void => {
    try { input.onStats?.({ filesPacked, sourceChars, hypothesesCount, elapsedMs: Date.now() - startedAt }) } catch { /* ignore */ }
  }
  if (input.signal?.aborted) { emit(0, 0, 0); return [] }
  const maxSourceChars = typeof input.maxSourceChars === 'number' && Number.isFinite(input.maxSourceChars)
    ? Math.max(1_000, Math.min(MAX_SOURCE_CHARS_CAP, Math.floor(input.maxSourceChars))) : DEFAULT_MAX_SOURCE_CHARS
  const { packed, filesPacked, sourceChars, packedPaths } = packNumberedSource(collectJailedSourceFiles(input.repoDir, input.authXRay), maxSourceChars)
  if (filesPacked === 0 || sourceChars === 0) { emit(0, 0, 0); return [] }
  const serviceOriginMap = resolveServiceOriginHints({
    explicit: input.serviceOriginMap, allowedOrigins: input.allowedOrigins, authXRay: input.authXRay, packedPaths,
  })
  const { systemPrompt, userPrompt } = buildPlannerPrompts({
    allowedOrigins: input.allowedOrigins, allowedPersonas: input.allowedPersonas, serviceOriginMap, authXRay: input.authXRay, packedSource: packed,
  })
  const plannerAsset: CrownJewelAsset = {
    assetId: 'asset_whitebox_planner', category: 'whitebox_planner', title: 'White-box multi-step verification planner',
    origins: [...input.allowedOrigins], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [],
    asymmetryCount: input.authXRay?.summary.asymmetryCount ?? 0, score: 0,
  }
  try {
    const actions = await input.turnDriver({
      asset: plannerAsset, branchId: 'wb_plan_root', turn: 1,
      messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }],
      toolNames: [],
    })
    if (input.signal?.aborted) { emit(filesPacked, sourceChars, 0); return [] }
    const hypotheses = normalizeHypotheses(extractRawHypothesisItems(actions), input.allowedOrigins, serviceOriginMap)
    emit(filesPacked, sourceChars, hypotheses.length)
    return hypotheses
  } catch {
    emit(filesPacked, sourceChars, 0)
    return []
  }
}
