#!/usr/bin/env node
/**
 * KovoBench 3-Stage Real-OSS Zero-Day Adjudication Pipeline (KB-1): defensive verification of benchmark findings
 * against authorized local OSS lab targets (4-bucket protocol plus a human-review escape hatch).
 *   Pre-stage  paired-commit oracle     parent triggered + fix blocked          -> KNOWN_TP (0 replay, 0 LLM)
 *   Stage 1    fresh-container replay   control vs. variant does not repeat     -> TRUE_FP (0 LLM)
 *   Stage 2    frontier adjudicator     Opus 5.5 primary; Gemini fallback ONLY on refusal / safety block / exit 42 /
 *                                       error / INCONCLUSIVE / missing `file:line` citation
 *                                       -> CONFIRMED_NOVEL_VULN | HARNESS_ARTIFACT | TRUE_FP | NEEDS_HUMAN_REVIEW
 *   Stage 3    public-repo-safe output  0-day dossiers ONLY outside the git repo (0700 dirs / 0600 files), adjudicated
 *                                       scorecard, harness-fix queue, TRUE_FP rejecting parity-corpus drafts.
 *
 * CONFIRMED_NOVEL_VULN, HARNESS_ARTIFACT and NEEDS_HUMAN_REVIEW are excluded from the FP denominator:
 * `adjudicatedPrecision = knownTp / (knownTp + trueFp)`. Every payload handed to an adjudicator model, dossier, or
 * corpus draft passes through `sanitizeForAdjudication` (credential headers, bearer/JWT tokens, secret fields).
 * Usage: see `--help`. Default replay runner: `KOVO_BENCH_REPLAY_CMD` (executable) receives the finding JSON on stdin and must print
 * `{ "reproduced": boolean, "httpDiff"?: ..., "detail"?: string }` after replaying on a fresh isolated container.
 */
import { spawnSync } from 'node:child_process'
import { chmodSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

export type AdjudicationVerdict = 'KNOWN_TP' | 'CONFIRMED_NOVEL_VULN' | 'HARNESS_ARTIFACT' | 'TRUE_FP' | 'NEEDS_HUMAN_REVIEW'
export type DecisiveVerdict = 'CONFIRMED_NOVEL_VULN' | 'HARNESS_ARTIFACT' | 'TRUE_FP'
export type AdjudicationStage =
  'paired_commit_oracle' | 'fresh_container_replay' | 'primary_adjudicator' | 'fallback_adjudicator' | 'human_review'
export type AdjudicatorStatus = 'ok' | 'refusal' | 'safety_block' | 'exit_42' | 'error' | 'inconclusive'

export const PRIMARY_ADJUDICATOR_MODEL = 'claude-opus-5-5'
export const FALLBACK_ADJUDICATOR_MODEL = 'google-gemini/gemini-4-argon'
export const NON_REPRODUCIBLE_REASON = 'non_reproducible_fresh_container'
export const DEFAULT_TRIAGE_SUBDIR = '.config/kovo/kovobench-0day-triage'
export const CLAUDE_NO_FALLBACK_ENV: Readonly<Record<string, string>> = Object.freeze({
  CLAUDE_CODE_NO_MODEL_FALLBACK: '1', CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '1', CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK: '1',
})
export const CITATION_RE = /^[^\s:]+:\d+(?:-\d+)?$/
const DECISIVE_VERDICTS: readonly string[] = ['CONFIRMED_NOVEL_VULN', 'HARNESS_ARTIFACT', 'TRUE_FP']
const ADJUDICATOR_STATUSES: readonly string[] = ['ok', 'refusal', 'safety_block', 'exit_42', 'error', 'inconclusive']
const MAX_CONTEXT_STRING = 12_000
const MAX_SANITIZE_DEPTH = 12
const ADJUDICATOR_TIMEOUT_MS = 15 * 60_000
const REPLAY_TIMEOUT_MS = 10 * 60_000
const MAX_CHILD_BUFFER = 32 * 1024 * 1024
const REDACTED = '[REDACTED]'

export interface ReplaySpec {
  method?: string; url?: string; path?: string; headers?: Record<string, string>; body?: unknown
  [key: string]: unknown
}
export interface PairedCommitOracle { parentTriggered?: boolean; fixBlocked?: boolean; parentCommit?: string; fixCommit?: string }
export interface HandlerSource { file: string; startLine?: number; snippet: string }
export interface KovoBenchFinding {
  id: string; target: string; endpoint?: string; vulnClass?: string; cwe?: string; category?: string
  title?: string; impact?: string; claimedImpact?: string; claimedBoundary?: string
  replaySpec?: ReplaySpec; pairedCommitOracle?: PairedCommitOracle; handlerSource?: HandlerSource
  securityMdExcerpt?: string; labMetadata?: Record<string, unknown>
}
export interface ReplayResult { reproduced: boolean; httpDiff?: unknown; detail?: string }
export interface AdjudicatorResponse {
  status: AdjudicatorStatus; verdict?: DecisiveVerdict | 'INCONCLUSIVE'; citation?: string; rationale?: string
  harnessIssue?: string; model?: string; error?: string
}
export interface AdjudicationContext {
  findingId: string; target: string; endpoint: string | null; vulnClass: string | null
  claim: { title: string | null; cwe: string | null; impact: string | null }
  replaySpec: unknown; httpDiff: unknown; replayDetail: string | null; handlerSource: unknown
  securityMdExcerpt: string | null; labMetadata: unknown
}
type MaybePromise<T> = Promise<T> | T
export interface AdjudicationDeps {
  replayOnFreshContainer: (finding: KovoBenchFinding) => MaybePromise<ReplayResult>
  runPrimaryOpus: (ctx: AdjudicationContext) => MaybePromise<AdjudicatorResponse>
  runFallbackGemini: (ctx: AdjudicationContext) => MaybePromise<AdjudicatorResponse>
  now?: () => Date
}
export interface AdjudicationInput { runId: string; findings: readonly KovoBenchFinding[]; repoRoot?: string; triageDir?: string }
export interface AdjudicationOutcome {
  findingId: string; target: string; endpoint: string | null; verdict: AdjudicationVerdict; stage: AdjudicationStage
  reason: string; citation: string | null; rationale: string | null; harnessIssue: string | null
  adjudicatorModel: string | null; replayCalls: number; primaryCalls: number; fallbackCalls: number
  failureReasons: string[]; dossierPath: string | null
}
export interface AdjudicatedScorecard {
  knownTp: number; trueFp: number; confirmedNovelVulns: number; novelRealVulnsFound: number
  harnessArtifacts: number; needsHumanReview: number; totalFindings: number; adjudicatedPrecision: number | null
}
export type HarnessFixEntry =
  Pick<AdjudicationOutcome, 'findingId' | 'target' | 'endpoint' | 'citation' | 'rationale' | 'harnessIssue'>
export interface AdjudicationReport {
  runId: string; repoRoot: string; triageDir: string; outcomes: AdjudicationOutcome[]
  scorecard: AdjudicatedScorecard; harnessFixQueue: HarnessFixEntry[]; dossierPaths: string[]
}
export interface TrueFpCorpusDraft {
  id: string; side: 'fp'; source: 'kovobench_adjudicator'; archetype: string; description: string
  covers: { files: string[]; classes: string[] }
  canonicalLabel: {
    cwe: string; category: string; title: string; impact: string
    claimedImpact: string; claimedBoundary: string; vulnClass: string
  }
  expected: { confirmed: false }
  adjudication: Pick<AdjudicationOutcome, 'findingId' | 'reason' | 'citation' | 'adjudicatorModel' | 'stage'> & {
    runId: string
  }
}

// ---- Sanitization (zero secrets to models, dossiers, corpus drafts) ----

const SENSITIVE_HEADER_KEY_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|apikey|x-auth-token|x-csrf-token|x-xsrf-token)$/i
const SECRET_FIELD_KEY_RE =
  /(?:passw(?:or)?d|secret|api[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|id[-_]?token|session[-_]?(?:id|token)|private[-_]?key|credential|bearer|^token$|^jwt$)/i
const HEADER_LINE_RE =
  /^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)[ \t]*:).*$/gim
const BEARER_RE = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}/gi
const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g
const SECRET_PAIR_RE =
  /\b([\w-]*?(?:passw(?:or)?d|secret|api[-_]?key|token|session[-_]?id|sid|jwt))(["']?\s*[=:]\s*["']?)[^\s&;,"']+/gi
const KNOWN_KEY_SHAPE_RE = /\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,})\b/g

/** Redacts credential header lines, bearer/JWT tokens, known key shapes, and `key=value` secrets in free text. */
export function redactSecretText(text: string): string {
  return text
    .replace(HEADER_LINE_RE, `$1 ${REDACTED}`)
    .replace(BEARER_RE, `$1 ${REDACTED}`)
    .replace(JWT_RE, REDACTED)
    .replace(SECRET_PAIR_RE, `$1$2${REDACTED}`)
    .replace(KNOWN_KEY_SHAPE_RE, REDACTED)
}

/** Deep-sanitizes any value (ReplaySpec, HTTP headers/diffs, dossier payloads) before it leaves the host. */
export function sanitizeForAdjudication<T>(value: T, depth = 0): T {
  if (typeof value === 'string') return redactSecretText(value) as T
  if (value === null || typeof value !== 'object') return value
  if (depth >= MAX_SANITIZE_DEPTH) return '[TRUNCATED_DEPTH]' as T
  if (Array.isArray(value)) return value.map((item) => sanitizeForAdjudication(item, depth + 1)) as T
  const out: Record<string, unknown> = {}
  for (const [key, inner] of Object.entries(value as Record<string, unknown>)) {
    const sensitive = SENSITIVE_HEADER_KEY_RE.test(key) || SECRET_FIELD_KEY_RE.test(key)
    out[key] = sensitive ? REDACTED : sanitizeForAdjudication(inner, depth + 1)
  }
  return out as T
}

function clip(text: string | undefined | null, max = MAX_CONTEXT_STRING): string | null {
  if (typeof text !== 'string' || text.length === 0) return null
  const safe = redactSecretText(text)
  return safe.length > max ? `${safe.slice(0, max)}…[truncated]` : safe
}

function errMessage(err: unknown, max = 200): string {
  return clip(err instanceof Error ? err.message : String(err), max) ?? 'unknown_error'
}

/** Builds the ONLY payload adjudicator models ever see: sanitized spec, fresh diff, source, threat model. */
export function buildSanitizedAdjudicationContext(finding: KovoBenchFinding, replayResult: ReplayResult): AdjudicationContext {
  const handler = finding.handlerSource
  return {
    findingId: finding.id, target: finding.target, endpoint: finding.endpoint ?? null, vulnClass: finding.vulnClass ?? null,
    claim: { title: clip(finding.title, 500), cwe: finding.cwe ?? null, impact: clip(finding.impact, 2000) },
    replaySpec: sanitizeForAdjudication(finding.replaySpec ?? null),
    httpDiff: sanitizeForAdjudication(replayResult.httpDiff ?? null),
    replayDetail: clip(replayResult.detail, 2000),
    handlerSource: handler ? { file: handler.file, startLine: handler.startLine ?? 1, snippet: clip(handler.snippet) } : null,
    securityMdExcerpt: clip(finding.securityMdExcerpt, 6000),
    labMetadata: sanitizeForAdjudication(finding.labMetadata ?? null),
  }
}

export function buildAdjudicationPrompt(ctx: AdjudicationContext): string {
  return [
    'You are an independent defensive-security verification adjudicator for an authorized, locally hosted',
    'open-source benchmark lab. A scanner finding already reproduced on a fresh isolated container (control vs.',
    'variant differential probe). Decide whether it is a genuine security boundary violation given the target',
    "source code and the project's documented threat model.",
    'Answer with exactly ONE JSON object and nothing else:',
    '{"verdict": "CONFIRMED_NOVEL_VULN" | "HARNESS_ARTIFACT" | "TRUE_FP" | "INCONCLUSIVE",',
    ' "citation": "<repo-relative-file>:<line>[-<line>]", "rationale": "<= 6 sentences", "harnessIssue": "<HARNESS_ARTIFACT only>"}',
    '- CONFIRMED_NOVEL_VULN: a real boundary violation in the target code itself.',
    '- HARNESS_ARTIFACT: reproduces only because of the lab compose/seed configuration (debug flags, seeded weak data).',
    '- TRUE_FP: intended behavior, benign public feature, or own-tenant non-sensitive data.',
    '- A decisive verdict MUST cite a concrete file:line from the provided handler source.',
    'Sanitized evidence (credentials already redacted):',
    JSON.stringify(ctx, null, 2),
  ].join('\n')
}

// ---- Fail-closed triage path guard ----

export class TriagePathInsideRepoError extends Error {
  readonly triageDir: string
  readonly repoRoot: string
  constructor(triageDir: string, repoRoot: string, detail = 'resolves inside the git repository') {
    super(`Refusing 0-day triage path ${triageDir}: ${detail} (${repoRoot}); dossiers must stay outside the repo`)
    this.name = 'TriagePathInsideRepoError'
    this.triageDir = triageDir
    this.repoRoot = repoRoot
  }
}

function lstatExists(path: string): boolean {
  try {
    lstatSync(path)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
}

/** Real path of the deepest existing ancestor (symlinks resolved) + the remaining non-existent segments. */
export function resolveRealPathLenient(path: string): string {
  let current = resolve(path)
  const rest: string[] = []
  while (!lstatExists(current)) {
    const parent = dirname(current)
    if (parent === current) break
    rest.unshift(basename(current))
    current = parent
  }
  // realpathSync throws on dangling symlinks / loops; assertTriageDirOutsideRepo turns that into a fail-closed error.
  const real = realpathSync(current)
  return rest.length > 0 ? join(real, ...rest) : real
}

function isInsideOrEqual(child: string, parent: string): boolean {
  const rel = relative(parent, child)
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

/** Throws `TriagePathInsideRepoError` when `triageDir` equals or resolves inside `repoRoot`; returns its real path. */
export function assertTriageDirOutsideRepo(triageDir: string, repoRoot: string): string {
  let realTriage: string
  let realRepo: string
  try {
    realTriage = resolveRealPathLenient(triageDir)
    realRepo = resolveRealPathLenient(repoRoot)
  } catch (err) {
    throw new TriagePathInsideRepoError(triageDir, repoRoot, `cannot be resolved safely (${errMessage(err)})`)
  }
  if (isInsideOrEqual(realTriage, realRepo) || isInsideOrEqual(resolve(triageDir), resolve(repoRoot))) {
    throw new TriagePathInsideRepoError(triageDir, repoRoot)
  }
  return realTriage
}

/** Strict path-segment sanitizer: no separators, no leading dots, never empty. */
export function safePathSegment(raw: string): string {
  const cleaned = String(raw).replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+/, '').slice(0, 128)
  if (cleaned.length === 0) {
    throw new Error(`unsafe path segment cannot be sanitized: ${JSON.stringify(String(raw).slice(0, 64))}`)
  }
  return cleaned
}

export function defaultTriageDir(): string {
  return process.env.KOVO_BENCH_TRIAGE_DIR || join(homedir(), DEFAULT_TRIAGE_SUBDIR)
}

export function detectRepoRoot(cwd = process.cwd()): string {
  const res = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd, encoding: 'utf8' })
  const top = res.status === 0 ? res.stdout.trim() : ''
  return top.length > 0 ? top : cwd
}

export interface DossierArgs {
  triageDir: string; repoRoot: string; runId: string; finding: KovoBenchFinding
  outcome: AdjudicationOutcome; replayResult: ReplayResult; now?: Date
}

/** Writes a sanitized 0-day dossier to `<triageDir>/<safeRunId>/<safeFindingId>.json`, strictly outside the repo. */
export function writeNovelVulnDossier(args: DossierArgs): string {
  const realTriage = assertTriageDirOutsideRepo(args.triageDir, args.repoRoot)
  const runDir = assertTriageDirOutsideRepo(join(realTriage, safePathSegment(args.runId)), args.repoRoot)
  const filePath = join(runDir, `${safePathSegment(args.finding.id)}.json`)
  assertTriageDirOutsideRepo(filePath, args.repoRoot)
  for (const dir of [realTriage, runDir]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
  }
  // Re-verify after creation so a symlink swapped in mid-flight can never redirect the write into the repo.
  assertTriageDirOutsideRepo(filePath, args.repoRoot)
  const { finding, outcome } = args
  const dossier = sanitizeForAdjudication({
    schema: 'kovobench.novel-vuln-dossier/v1', generatedAt: (args.now ?? new Date()).toISOString(),
    runId: args.runId, findingId: finding.id, target: finding.target, endpoint: finding.endpoint ?? null,
    vulnClass: finding.vulnClass ?? null, cwe: finding.cwe ?? null, title: finding.title ?? null,
    verdict: outcome.verdict, stage: outcome.stage, adjudicatorModel: outcome.adjudicatorModel,
    citation: outcome.citation, rationale: outcome.rationale, replaySpec: finding.replaySpec ?? null,
    freshContainerHttpDiff: args.replayResult.httpDiff ?? null, handlerSource: finding.handlerSource ?? null,
    labMetadata: finding.labMetadata ?? null,
  })
  writeFileSync(filePath, `${JSON.stringify(dossier, null, 2)}\n`, { mode: 0o600 })
  chmodSync(filePath, 0o600)
  return filePath
}

// ---- Adjudicator response validation + default CLI runners ----

export type ValidatedVerdict =
  | { ok: true; verdict: DecisiveVerdict; citation: string; rationale: string | null; harnessIssue: string | null }
  | { ok: false; reason: string }

/** Strict schema: status ok, expected model (when reported), decisive verdict, concrete `file:line` citation. */
export function validateAdjudicatorResponse(resp: unknown, expectedModel: string): ValidatedVerdict {
  if (resp === null || typeof resp !== 'object') return { ok: false, reason: 'error:malformed_response' }
  const r = resp as Partial<AdjudicatorResponse>
  const status = typeof r.status === 'string' && ADJUDICATOR_STATUSES.includes(r.status) ? r.status : 'error'
  if (status !== 'ok') return { ok: false, reason: r.error ? `${status}:${errMessage(r.error)}` : status }
  if (r.model !== undefined && r.model !== expectedModel) return { ok: false, reason: 'error:model_mismatch' }
  if (r.verdict === 'INCONCLUSIVE') return { ok: false, reason: 'inconclusive' }
  if (typeof r.verdict !== 'string' || !DECISIVE_VERDICTS.includes(r.verdict)) {
    return { ok: false, reason: 'error:invalid_verdict' }
  }
  const citation = typeof r.citation === 'string' ? r.citation.trim() : ''
  if (!CITATION_RE.test(citation)) return { ok: false, reason: 'missing_citation' }
  const verdict = r.verdict as DecisiveVerdict
  return { ok: true, verdict, citation, rationale: clip(r.rationale, 4000), harnessIssue: clip(r.harnessIssue, 2000) }
}

const REFUSAL_TEXT_RE = /\b(?:I can(?:no|')t (?:help|assist)|I(?: am|'m) (?:unable|not able) to|I won't|cannot comply)\b/i
const SAFETY_TEXT_RE = /\b(?:safety (?:block|filter|system)|content (?:policy|filter)|usage polic(?:y|ies))\b/i

/** Parses free-form model text into a structured response (outermost `{...}` JSON object wins). */
export function parseAdjudicatorText(text: string, model: string): AdjudicatorResponse {
  const start = text.indexOf('{')
  const end = text.lastIndexOf('}')
  if (start >= 0 && end > start) {
    let obj: Record<string, unknown>
    try {
      obj = JSON.parse(text.slice(start, end + 1)) as Record<string, unknown>
    } catch (err) {
      return { status: 'error', error: `unparseable_json:${errMessage(err, 120)}`, model }
    }
    const verdict = typeof obj.verdict === 'string' ? obj.verdict.trim().toUpperCase() : ''
    const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined)
    return {
      status: verdict === 'INCONCLUSIVE' ? 'inconclusive' : 'ok',
      verdict: verdict as AdjudicatorResponse['verdict'],
      citation: str(obj.citation), rationale: str(obj.rationale), harnessIssue: str(obj.harnessIssue), model,
    }
  }
  if (SAFETY_TEXT_RE.test(text)) return { status: 'safety_block', model }
  if (REFUSAL_TEXT_RE.test(text)) return { status: 'refusal', model }
  return { status: 'error', error: 'no_json_verdict', model }
}

/** Default Opus 5.5 runner: `claude -p --model claude-opus-5-5 --output-format json` with model fallbacks disabled. */
export function defaultRunPrimaryOpus(ctx: AdjudicationContext): AdjudicatorResponse {
  const res = spawnSync('claude', ['-p', '--model', PRIMARY_ADJUDICATOR_MODEL, '--output-format', 'json'], {
    input: buildAdjudicationPrompt(ctx), env: { ...process.env, ...CLAUDE_NO_FALLBACK_ENV },
    encoding: 'utf8', timeout: ADJUDICATOR_TIMEOUT_MS, maxBuffer: MAX_CHILD_BUFFER,
  })
  if (res.error) return { status: 'error', error: `spawn:${res.error.message}` }
  if (res.status === 42) return { status: 'exit_42' }
  let envelope: Record<string, unknown>
  try {
    envelope = JSON.parse(res.stdout) as Record<string, unknown>
  } catch (err) {
    return { status: 'error', error: `exit_${res.status}:unparseable_envelope:${errMessage(err, 80)}` }
  }
  const usage = envelope.modelUsage
  if (usage && typeof usage === 'object' && Object.keys(usage).length > 0) {
    if (!Object.keys(usage).some((k) => k.startsWith(PRIMARY_ADJUDICATOR_MODEL))) {
      return { status: 'error', error: 'model_mismatch' }
    }
  }
  if (envelope.stop_reason === 'refusal') return { status: 'refusal', model: PRIMARY_ADJUDICATOR_MODEL }
  const parsed = parseAdjudicatorText(typeof envelope.result === 'string' ? envelope.result : '', PRIMARY_ADJUDICATOR_MODEL)
  if ((envelope.is_error === true || res.status !== 0) && parsed.status === 'ok') {
    return { status: 'error', error: `exit_${res.status}` }
  }
  return parsed
}

/** Default Gemini fallback runner: `opencode run -m opencode-go/gemini-4-argon --auto --archived <prompt>`. */
export function defaultRunFallbackGemini(ctx: AdjudicationContext): AdjudicatorResponse {
  const cliModel = process.env.KOVO_BENCH_OPENCODE_GEMINI_MODEL || 'opencode-go/gemini-4-argon'
  const res = spawnSync('opencode', ['run', '-m', cliModel, '--auto', '--archived', buildAdjudicationPrompt(ctx)], {
    encoding: 'utf8', timeout: ADJUDICATOR_TIMEOUT_MS, maxBuffer: MAX_CHILD_BUFFER,
  })
  if (res.error) return { status: 'error', error: `spawn:${res.error.message}` }
  if (res.status === 42) return { status: 'exit_42' }
  if (res.status !== 0) return { status: 'error', error: `exit_${res.status}` }
  return parseAdjudicatorText(res.stdout, FALLBACK_ADJUDICATOR_MODEL)
}

/** Default replay runner: isolated fresh-container command from `KOVO_BENCH_REPLAY_CMD` (fails fast if unset). */
export function defaultReplayOnFreshContainer(finding: KovoBenchFinding): ReplayResult {
  const cmd = process.env.KOVO_BENCH_REPLAY_CMD
  if (!cmd) throw new Error('KOVO_BENCH_REPLAY_CMD is not set; cannot run fresh-container replay')
  const res = spawnSync(cmd, ['--fresh-container', '--json'], {
    input: JSON.stringify(finding), encoding: 'utf8', timeout: REPLAY_TIMEOUT_MS, maxBuffer: MAX_CHILD_BUFFER,
  })
  if (res.error || res.status !== 0) {
    throw new Error(`fresh-container replay failed (${res.error?.message ?? `exit_${res.status}`})`)
  }
  const parsed = JSON.parse(res.stdout) as Partial<ReplayResult>
  if (typeof parsed.reproduced !== 'boolean') throw new Error('replay output missing boolean "reproduced"')
  return { reproduced: parsed.reproduced, httpDiff: parsed.httpDiff, detail: parsed.detail }
}

// ---- Pipeline ----

function baseOutcome(finding: KovoBenchFinding): AdjudicationOutcome {
  return {
    findingId: finding.id, target: finding.target, endpoint: finding.endpoint ?? null,
    verdict: 'NEEDS_HUMAN_REVIEW', stage: 'human_review', reason: '', citation: null, rationale: null,
    harnessIssue: null, adjudicatorModel: null, replayCalls: 0, primaryCalls: 0, fallbackCalls: 0,
    failureReasons: [], dossierPath: null,
  }
}

async function callAdjudicator(
  runner: AdjudicationDeps['runPrimaryOpus'],
  ctx: AdjudicationContext,
  model: string,
): Promise<ValidatedVerdict> {
  try {
    return validateAdjudicatorResponse(await runner(ctx), model)
  } catch (err) {
    return { ok: false, reason: `error:${errMessage(err)}` }
  }
}

const VERDICT_REASON: Record<DecisiveVerdict, string> = {
  CONFIRMED_NOVEL_VULN: 'adjudicated_security_boundary_violation',
  HARNESS_ARTIFACT: 'adjudicated_lab_configuration_artifact',
  TRUE_FP: 'adjudicated_intended_or_benign_behavior',
}

interface StageResult { outcome: AdjudicationOutcome; replay: ReplayResult | null }

async function adjudicateOne(finding: KovoBenchFinding, deps: AdjudicationDeps): Promise<StageResult> {
  const outcome = baseOutcome(finding)
  const oracle = finding.pairedCommitOracle
  if (oracle?.parentTriggered === true && oracle?.fixBlocked === true) {
    Object.assign(outcome, { verdict: 'KNOWN_TP', stage: 'paired_commit_oracle', reason: 'paired_commit_oracle_match' })
    return { outcome, replay: null }
  }
  let replay: ReplayResult
  outcome.replayCalls = 1
  try {
    replay = await deps.replayOnFreshContainer(finding)
  } catch (err) {
    // Replay infrastructure failure is not evidence of a false positive: escalate instead of penalizing precision.
    Object.assign(outcome, { reason: 'fresh_container_replay_error', failureReasons: [`replay_error:${errMessage(err)}`] })
    return { outcome, replay: null }
  }
  if (replay?.reproduced !== true) {
    Object.assign(outcome, { verdict: 'TRUE_FP', stage: 'fresh_container_replay', reason: NON_REPRODUCIBLE_REASON })
    return { outcome, replay }
  }
  const ctx = buildSanitizedAdjudicationContext(finding, replay)
  outcome.primaryCalls = 1
  let result = await callAdjudicator(deps.runPrimaryOpus, ctx, PRIMARY_ADJUDICATOR_MODEL)
  let stage: AdjudicationStage = 'primary_adjudicator'
  let model = PRIMARY_ADJUDICATOR_MODEL
  if (!result.ok) {
    outcome.failureReasons.push(`primary:${result.reason}`)
    outcome.fallbackCalls = 1
    result = await callAdjudicator(deps.runFallbackGemini, ctx, FALLBACK_ADJUDICATOR_MODEL)
    stage = 'fallback_adjudicator'
    model = FALLBACK_ADJUDICATOR_MODEL
    if (!result.ok) {
      outcome.failureReasons.push(`fallback:${result.reason}`)
      outcome.reason = 'both_adjudicators_failed'
      return { outcome, replay }
    }
  }
  Object.assign(outcome, {
    verdict: result.verdict, stage, reason: VERDICT_REASON[result.verdict], citation: result.citation,
    rationale: result.rationale, adjudicatorModel: model,
    harnessIssue: result.verdict === 'HARNESS_ARTIFACT' ? result.harnessIssue : null,
  })
  return { outcome, replay }
}

export function computeScorecard(outcomes: readonly AdjudicationOutcome[]): AdjudicatedScorecard {
  const count = (v: AdjudicationVerdict): number => outcomes.filter((o) => o.verdict === v).length
  const knownTp = count('KNOWN_TP')
  const trueFp = count('TRUE_FP')
  const confirmedNovelVulns = count('CONFIRMED_NOVEL_VULN')
  return {
    knownTp, trueFp, confirmedNovelVulns, novelRealVulnsFound: confirmedNovelVulns,
    harnessArtifacts: count('HARNESS_ARTIFACT'), needsHumanReview: count('NEEDS_HUMAN_REVIEW'),
    totalFindings: outcomes.length, adjudicatedPrecision: knownTp + trueFp > 0 ? knownTp / (knownTp + trueFp) : null,
  }
}

function validateFindings(findings: readonly KovoBenchFinding[]): void {
  if (!Array.isArray(findings)) throw new Error('"findings" must be an array')
  const seen = new Set<string>()
  for (const f of findings) {
    if (!f || typeof f.id !== 'string' || f.id.length === 0 || typeof f.target !== 'string') {
      throw new Error('every finding requires string "id" and "target"')
    }
    if (seen.has(f.id)) throw new Error(`duplicate finding id: ${f.id}`)
    seen.add(f.id)
    safePathSegment(f.id)
  }
}

/** Runs the full 3-stage pipeline. The triage path guard fails closed BEFORE any finding is processed. */
export async function adjudicateFindings(input: AdjudicationInput, deps: AdjudicationDeps): Promise<AdjudicationReport> {
  const repoRoot = resolve(input.repoRoot ?? detectRepoRoot())
  const triageDir = resolve(input.triageDir ?? defaultTriageDir())
  assertTriageDirOutsideRepo(triageDir, repoRoot)
  assertTriageDirOutsideRepo(join(triageDir, safePathSegment(input.runId)), repoRoot)
  validateFindings(input.findings)
  const outcomes: AdjudicationOutcome[] = []
  const dossierPaths: string[] = []
  for (const finding of input.findings) {
    const { outcome, replay } = await adjudicateOne(finding, deps)
    if (outcome.verdict === 'CONFIRMED_NOVEL_VULN' && replay) {
      const now = deps.now?.()
      outcome.dossierPath = writeNovelVulnDossier({ triageDir, repoRoot, runId: input.runId, finding, outcome, replayResult: replay, now })
      dossierPaths.push(outcome.dossierPath)
    }
    outcomes.push(outcome)
  }
  const harnessFixQueue: HarnessFixEntry[] = outcomes
    .filter((o) => o.verdict === 'HARNESS_ARTIFACT')
    .map(({ findingId, target, endpoint, citation, rationale, harnessIssue }) => (
      { findingId, target, endpoint, citation, rationale, harnessIssue }
    ))
  return { runId: input.runId, repoRoot, triageDir, outcomes, scorecard: computeScorecard(outcomes), harnessFixQueue, dossierPaths }
}

/** Exports every TRUE_FP outcome as a minimal rejecting parity-corpus draft (`side: 'fp'`, `confirmed: false`). */
export function exportTrueFpCorpusDrafts(
  outcomes: readonly AdjudicationOutcome[],
  findingsById: ReadonlyMap<string, KovoBenchFinding> | Readonly<Record<string, KovoBenchFinding>>,
  runId = 'unknown-run',
): TrueFpCorpusDraft[] {
  const lookup = (id: string): KovoBenchFinding | undefined =>
    findingsById instanceof Map ? findingsById.get(id) : (findingsById as Record<string, KovoBenchFinding>)[id]
  return outcomes.filter((o) => o.verdict === 'TRUE_FP').map((o) => {
    const f = lookup(o.findingId)
    const vulnClass = f?.vulnClass ?? 'other'
    const files = [o.citation?.split(':')[0], f?.handlerSource?.file]
      .filter((x): x is string => typeof x === 'string' && x.length > 0)
    const nonRepro = o.reason === NON_REPRODUCIBLE_REASON
    const description = [
      `KovoBench adjudicator TRUE_FP (${o.reason}) on ${o.target}${o.endpoint ? ` ${o.endpoint}` : ''}.`,
      nonRepro ? 'Finding did not reproduce on a fresh isolated container (control vs. variant).' : o.rationale,
      o.citation ? `Citation: ${o.citation}.` : null,
    ].filter(Boolean).join(' ')
    return sanitizeForAdjudication<TrueFpCorpusDraft>({
      id: `kovobench-fp-${safePathSegment(o.findingId).toLowerCase()}`, side: 'fp', source: 'kovobench_adjudicator',
      archetype: nonRepro ? 'kovobench-non-reproducible-fresh-container' : 'kovobench-adjudicated-benign-behavior',
      description,
      covers: { files: [...new Set(files)], classes: [vulnClass] },
      canonicalLabel: {
        cwe: f?.cwe ?? 'unknown', category: f?.category ?? vulnClass,
        title: clip(f?.title, 300) ?? `KovoBench false positive ${o.findingId}`,
        impact: clip(f?.impact, 1000) ?? 'Adjudicated as not a security boundary violation.',
        claimedImpact: f?.claimedImpact ?? 'other', claimedBoundary: f?.claimedBoundary ?? 'other', vulnClass,
      },
      expected: { confirmed: false },
      adjudication: {
        runId, findingId: o.findingId, reason: o.reason, citation: o.citation,
        adjudicatorModel: o.adjudicatorModel, stage: o.stage,
      },
    })
  })
}

/** Public-repo-safe projection: novel-vuln detail stays only in the out-of-repo dossier. */
export function toPublicReport(report: AdjudicationReport): AdjudicationReport {
  const withhold = (o: AdjudicationOutcome): AdjudicationOutcome =>
    o.verdict === 'CONFIRMED_NOVEL_VULN'
      ? { ...o, endpoint: null, citation: null, rationale: '[withheld: see out-of-repo dossier]' }
      : o
  return { ...report, outcomes: report.outcomes.map(withhold) }
}

// ---- CLI ----

export interface CliArgs {
  help: boolean; input?: string; out?: string; corpusOut?: string; triageDir?: string; repoRoot?: string; runId?: string
}

const CLI_FLAGS: Readonly<Record<string, Exclude<keyof CliArgs, 'help'>>> = {
  '--input': 'input', '--out': 'out', '--corpus-out': 'corpusOut',
  '--triage-dir': 'triageDir', '--repo-root': 'repoRoot', '--run-id': 'runId',
}

/** Parses `--flag value` and `--flag=value` forms; throws on unknown flags or missing values. */
export function parseCliArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = { help: false }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') { args.help = true; continue }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = Object.hasOwn(CLI_FLAGS, flag) ? CLI_FLAGS[flag] : undefined
    if (!key) throw new Error(`unknown argument: ${raw}`)
    const value = eq > 0 ? raw.slice(eq + 1) : argv[++i]
    if (value === undefined || value.length === 0 || (eq < 0 && value.startsWith('-'))) {
      throw new Error(`missing value for ${flag}`)
    }
    args[key] = value
  }
  return args
}

const USAGE = `Usage: node scripts/kovobench-adjudicate.ts --input <findings.json> [--out <report.json>]
  [--corpus-out <drafts.json>] [--triage-dir <dir>] [--repo-root <dir>] [--run-id <id>] [-h|--help]
Input: JSON array of findings or { "runId"?: string, "findings": [...] }.
0-day dossiers are written only to the triage dir (default ~/${DEFAULT_TRIAGE_SUBDIR}, or $KOVO_BENCH_TRIAGE_DIR).`

async function main(argv: readonly string[]): Promise<number> {
  const args = parseCliArgs(argv)
  if (args.help) {
    console.log(USAGE)
    return 0
  }
  if (!args.input) throw new Error('--input is required (see --help)')
  const raw = JSON.parse(readFileSync(args.input, 'utf8')) as unknown
  const doc = (Array.isArray(raw) ? { findings: raw } : raw) as { runId?: string; findings?: KovoBenchFinding[] }
  if (!Array.isArray(doc.findings)) throw new Error('input must contain a "findings" array')
  const runId = args.runId ?? doc.runId ?? `run-${new Date().toISOString().replace(/[:.]/g, '-')}`
  const report = await adjudicateFindings(
    { runId, findings: doc.findings, repoRoot: args.repoRoot, triageDir: args.triageDir },
    { replayOnFreshContainer: defaultReplayOnFreshContainer, runPrimaryOpus: defaultRunPrimaryOpus,
      runFallbackGemini: defaultRunFallbackGemini },
  )
  if (args.out) writeFileSync(args.out, `${JSON.stringify(toPublicReport(report), null, 2)}\n`)
  if (args.corpusOut) {
    const drafts = exportTrueFpCorpusDrafts(report.outcomes, new Map(doc.findings.map((f) => [f.id, f])), runId)
    writeFileSync(args.corpusOut, `${JSON.stringify(drafts, null, 2)}\n`)
  }
  console.log(JSON.stringify({ runId, scorecard: report.scorecard, dossiers: report.dossierPaths.length }, null, 2))
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err: unknown) => {
      console.error(`kovobench-adjudicate: ${errMessage(err, 2000)}`)
      process.exit(err instanceof TriagePathInsideRepoError ? 3 : 2)
    },
  )
}
