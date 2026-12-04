#!/usr/bin/env node
/**
 * Independent Kernel Review Lane Gate (`R3-05`, plans/claude_quality_3.md §5).
 *
 * Inspects a commit range (`--base <ref>`, default `HEAD~1`) to determine whether any file in
 * the confirmation-kernel set is touched. Membership comes ONLY from `scripts/kernel-manifest.json`
 * (W0-B single fail-closed source; union with the base ref's committed manifest so a branch cannot
 * shrink its own review scope). A missing/corrupt/empty manifest FAILS CLOSED — there is no
 * hardcoded fallback list or regex.
 *
 * When a confirmation-kernel file IS touched (and no valid operator-signed
 * `Expedited-kernel-fix: <operator-id> <reason>` override trailer is present):
 *   1. Requires a `Reviewed-by: <reviewer-model-id> <bypass-case-id>` trailer.
 *   2. Verifies `<reviewer-model-id>` is a CONCRETE non-placeholder model identifier (known or
 *      routed family token plus a version digit, e.g. `claude-opus-5-5`; bare family aliases like
 *      `claude`/`opus`, template placeholders like `<reviewer-model-id>`, and `self`/`tbd` fail).
 *      Operator policy (Opus-first): an independent FRESH-SESSION reviewer of the SAME model family
 *      as the author (e.g. `claude-opus-5-5` reviewing `claude-opus-5-5`) is accepted; a
 *      different-family reviewer is optional. `Author-model:` trailers are still parsed and the
 *      PASS report flags same-family reviews for audit.
 *   3. Verifies `<bypass-case-id>` resolves to a rejecting FP corpus case
 *      (`tests/parity/corpus/*.json` with `expected.confirmed === false` and `side !== "tp"`)
 *      added or updated in the diff (or explicitly allowed via `--allow-case-id` in unit tests).
 *
 * AST-verified exemptions (no independent review needed):
 *   - `Kernel-cosmetic: <reason>` — comment/format/copy-only edits (`lib/kernel-cosmetic-ast.ts`);
 *   - `Kernel-move: <ticket>` — pure within-kernel / into-kernel top-level declaration moves verified
 *     by `lib/kernel-move-ast.ts`. Any behavioral edit or D5=B demotion (declaration leaving the
 *     manifest) fails verification and falls back to the full Reviewed-by + bypass-case requirement.
 *
 * Optimistic post-merge review (`PACE-RULES: a`):
 *   - `Post-review: pending <review-id>` (concrete slug `^[a-z0-9][a-z0-9._-]{2,63}$`, no placeholders such
 *     as `tbd`/`none`/`xxx`) PASSES the merge-time check for a kernel diff that carries NO `Reviewed-by:`
 *     trailer at all (an attempted-but-invalid `Reviewed-by:` still fails closed). The pass is reported as
 *     `postReviewPending: [<review-id>]`; async Red-Blue hardening must later land a commit carrying BOTH
 *     `Closes-post-review: <review-id>` AND a concrete `Reviewed-by: <model-id> <bypass-case-id>` whose case
 *     is a rejecting FP corpus case (`"side": "fp"`, `"expected": { "confirmed": false }`) at HEAD.
 *   - `--fail-on-pending` / `--list-pending` scan history (default: the larger of the last 500 commits and
 *     everything since the latest reachable semver tag; `--since <ref>` overrides) for unclosed post-reviews.
 *     `--fail-on-pending` exits 1 while ANY is open; it hard-gates default-ON flips
 *     (`scripts/verify-flip-gates.sh`) and `release-kovo` cuts. A closing commit that is a strict ancestor of
 *     the pending commit never counts (no pre-dated / reused-ID closures).
 *
 * Non-kernel diffs pass cleanly in milliseconds.
 *
 * Usage:
 *   node scripts/check-kernel-review.ts [--base <ref>] [--root <dir>] [--author-model <id>]
 *                                       [--allow-case-id <id>] [--commit-msg <text>]
 *                                       [--json] [-h|--help]
 *   node scripts/check-kernel-review.ts (--fail-on-pending | --list-pending)
 *                                       [--since <ref>] [--max-commits <n>] [--root <dir>] [--json]
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isParityCorpusFile,
  parseUnifiedDiff,
  resolveCommitBaseRef,
} from './check-contract-change.ts'
import {
  parseKernelCosmeticTrailer,
  verifyCosmeticKernelDiff,
} from './lib/kernel-cosmetic-ast.ts'
import {
  formatKernelMoveViolations,
  parseKernelMoveTrailer,
  verifyKernelMoveAst,
  verifyKernelMoveGit,
} from './lib/kernel-move-ast.ts'
import type { KernelMoveFilePair, KernelMoveResult } from './lib/kernel-move-ast.ts'
import {
  KernelManifestError,
  loadKernelManifestStrict,
  readKernelManifestAtGitRef,
} from './gen-kernel-manifest.ts'

/**
 * @deprecated Historical R3-05 snapshot of the original 20-file kernel set, kept ONLY as a frozen
 * export for legacy assertions. It is NEVER consulted for membership: `scripts/kernel-manifest.json`
 * is the single fail-closed source (W0-B).
 */
export const FALLBACK_CONFIRMATION_KERNEL_FILES: readonly string[] = Object.freeze([
  'src/server/agent-script-proof.ts',
  'src/server/causal-proof-compiler.ts',
  'src/server/composite-autodag.ts',
  'src/server/composite-receipt.ts',
  'src/server/composite-terminal.ts',
  'src/server/exec-verify.ts',
  'src/server/floor-recipe-engine.ts',
  'src/server/floor-recipes.ts',
  'src/server/host-fact-log.ts',
  'src/server/oracle-invariants.ts',
  'src/server/proof-receipt.ts',
  'src/server/replay-verifier.ts',
  'src/server/terminal-oracle-registry.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/v8-oracle-hydrate.ts',
  'src/server/verify-claims.ts',
  'src/server/verify-prove-handlers.ts',
  'src/server/verify-rpc.ts',
  'src/server/verify-runner.ts',
  'src/server/verify-support.ts',
])

export interface KernelManifestInfo {
  source: 'scripts/kernel-manifest.json'
  origin: 'root' | 'explicit' | 'tooling' | 'override'
  manifestPath: string
  files: ReadonlySet<string>
}

export interface KernelMoveInfo {
  ticket: string
  verifiedFiles: string[]
  movedDeclarations: KernelMoveResult['movedDeclarations']
}

export interface ReviewedByTrailer {
  reviewerModelId: string
  reviewerFamily: string
  bypassCaseId: string
  raw: string
}

export interface ExpeditedOverrideTrailer {
  operatorId: string
  reason: string
  raw: string
}

export interface CosmeticOverrideInfo {
  reason: string
  verifiedFiles: string[]
}

export interface BypassCaseValidation {
  caseId: string
  ok: boolean
  viaAllowList: boolean
  corpusFile: string | null
  expectedConfirmed: boolean | null
  side: string | null
  reason: string | null
}

export interface KernelReviewEvalResult {
  ok: boolean
  required: boolean
  manifestSource: 'scripts/kernel-manifest.json'
  /** Set when the manifest could not be loaded (the result then always fails closed). */
  manifestError?: string | null
  sourceLabel: string
  kernelFilesTouched: string[]
  corpusFilesInDiff: string[]
  expeditedOverride: ExpeditedOverrideTrailer | null
  cosmeticOverride: CosmeticOverrideInfo | null
  kernelMove?: KernelMoveInfo | null
  /** Kernel-move verification failures (present when the trailer was given but did not verify). */
  kernelMoveFailures?: string[]
  authorModels: Array<{ modelId: string; family: string }>
  reviewedByTrailers: ReviewedByTrailer[]
  acceptedReview: ReviewedByTrailer | null
  /** True when the accepted reviewer shares a model family with an `Author-model:` (allowed; audit flag). */
  sameFamilyReview?: boolean
  bypassCase: BypassCaseValidation | null
  /** Concrete `Post-review: pending <review-id>` IDs in the range (the merge-time pass when no `Reviewed-by:`). */
  postReviewPending?: string[]
  violations: string[]
  durationMs: number
}

export interface EvaluateKernelReviewOptions {
  diffText?: string
  changedFiles?: readonly string[]
  addedOrModifiedCorpusFiles?: readonly string[]
  commitMessages: string
  rootDir?: string
  baseRef?: string | null
  headRef?: string | null
  kernelFilePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
  sourceLabel?: string
  authorModelOverride?: string | null
  allowCaseIds?: ReadonlySet<string>
  corpusFileContents?: ReadonlyMap<string, string>
  kernelFilesOverride?: ReadonlySet<string>
  /** Explicit manifest path (fail-closed if missing/corrupt). */
  manifestPath?: string | null
  /** In-memory base/head contents of EVERY touched file, for `Kernel-move:` verification without git. */
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
  /** Kernel manifest at base / head for `Kernel-move:` demotion checks (default: the loaded manifest). */
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
}

export interface CheckKernelReviewRepoOptions {
  manifestPath?: string | null
  rootDir?: string
  baseRef?: string | null
  authorModelOverride?: string | null
  allowCaseIds?: ReadonlySet<string>
  commitMessageOverride?: string | null
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

const REVIEWED_BY_ALL_RE = /^\s*Reviewed-by:\s*(.+)$/gim
const AUTHOR_MODEL_ALL_RE = /^\s*Author-model:\s*(\S+)/gim
const EXPEDITED_FIX_RE = /^\s*Expedited-kernel-fix:\s*(.+)$/im

const PLACEHOLDER_MODEL_IDS = new Set([
  'self',
  'same',
  'none',
  'n/a',
  'na',
  'tbd',
  'todo',
  'unknown',
  'unassigned',
  'auto',
  'null',
  'undefined',
])

function normalizePath(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Load the confirmation-kernel file set from `scripts/kernel-manifest.json`. FAILS CLOSED: throws
 * `KernelManifestError` when the manifest is missing, unreadable, malformed, or empty.
 */
export function loadConfirmationKernelManifest(
  rootDir: string = REPO_ROOT,
  opts: { manifestPath?: string | null } = {},
): KernelManifestInfo {
  const loaded = loadKernelManifestStrict(rootDir, { manifestPath: opts.manifestPath ?? null })
  return { source: 'scripts/kernel-manifest.json', origin: loaded.origin, manifestPath: loaded.manifestPath, files: loaded.files }
}

export function isKernelReviewProtectedFile(relPath: string, manifestFiles: ReadonlySet<string>): boolean {
  const norm = normalizePath(relPath)
  if (/(?:\.test|\.spec)\.[^./]+$/i.test(norm)) return false
  return manifestFiles.has(norm)
}

function manifestFailureResult(err: unknown, sourceLabel: string, startedAt: number): KernelReviewEvalResult {
  const message = err instanceof Error ? err.message : String(err)
  return {
    ok: false,
    required: true,
    manifestSource: 'scripts/kernel-manifest.json',
    manifestError: message,
    sourceLabel,
    kernelFilesTouched: [],
    corpusFilesInDiff: [],
    expeditedOverride: null,
    cosmeticOverride: null,
    authorModels: [],
    reviewedByTrailers: [],
    acceptedReview: null,
    bypassCase: null,
    violations: [`${message} (kernel membership is unknown, so the review lane fails closed)`],
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

/**
 * Normalize a model identifier (e.g. `claude-opus-4-6`, `google/gemini-2.5-pro`, `opencode-glm-5`)
 * to its model family (`invalid` for empty/placeholder IDs). Used to flag same-family reviews in
 * the audit report; same-family fresh-session review is allowed under the Opus-first policy.
 */
export function extractModelFamily(modelId: string): string {
  const raw = modelId.trim().toLowerCase()
  if (!raw || PLACEHOLDER_MODEL_IDS.has(raw)) return 'invalid'

  if (/(?:^|[/_\-:.])(?:claude|anthropic|opus|sonnet|haiku)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'anthropic-claude'
  }
  if (/(?:^|[/_\-:.])(?:gemini|google|gemma|palm)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'google-gemini'
  }
  if (/(?:^|[/_\-:.])(?:gpt|openai|codex|chatgpt|o1|o3|o4)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'openai-gpt'
  }
  if (/(?:^|[/_\-:.])(?:glm|chatglm|zhipu|z-ai|zai)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'zhipu-glm'
  }
  if (/(?:^|[/_\-:.])deepseek(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'deepseek'
  }
  if (/(?:^|[/_\-:.])(?:qwen|qwq|alibaba)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'alibaba-qwen'
  }
  if (/(?:^|[/_\-:.])(?:llama|meta-llama)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'meta-llama'
  }
  if (/(?:^|[/_\-:.])(?:mistral|mixtral|codestral)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'mistral'
  }
  if (/(?:^|[/_\-:.])(?:grok|xai|x-ai)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'xai-grok'
  }
  if (/(?:^|[/_\-:.])(?:kimi|moonshot)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'moonshot-kimi'
  }
  if (/(?:^|[/_\-:.])minimax(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'minimax'
  }
  if (/(?:^|[/_\-:.])(?:human|operator)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'human'
  }

  // Fallback: strip routing prefix like `openrouter/` or `opencode/` and take leading alpha family token.
  const withoutRouter = raw.replace(/^(?:openrouter|opencode|local|api)[/:_-]+/, '')
  const seg = withoutRouter.split(/[/_\-:.]+/).find(s => /[a-z]/.test(s))
  return seg && !PLACEHOLDER_MODEL_IDS.has(seg) ? seg : 'invalid'
}

const CONCRETE_MODEL_ID_RE = /^[a-z0-9][a-z0-9._:\/@[\]-]*$/

/**
 * A reviewer model ID is concrete when it is a well-formed identifier (no template brackets or
 * prose), maps to a non-`invalid` family, and pins a version (contains a digit), e.g.
 * `claude-opus-5-5`, `google/gemini-2.5-pro`, `opencode-glm-5`. Bare family aliases (`claude`,
 * `opus`, `gemini`) and placeholders (`self`, `tbd`, `<reviewer-model-id>`) are NOT concrete.
 * Human reviewers (`human:<id>` / `operator:<id>`) are concrete without a version digit.
 */
export function isConcreteReviewerModelId(modelId: string): boolean {
  const raw = modelId.trim().toLowerCase()
  if (!CONCRETE_MODEL_ID_RE.test(raw)) return false
  const family = extractModelFamily(raw)
  if (family === 'invalid') return false
  if (family === 'human') return true
  return /[0-9]/.test(raw)
}

export function parseReviewedByTrailers(commitMessages: string): {
  parsed: ReviewedByTrailer[]
  malformed: string[]
} {
  const parsed: ReviewedByTrailer[] = []
  const malformed: string[] = []
  REVIEWED_BY_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(REVIEWED_BY_ALL_RE)) {
    const raw = (m[1] ?? '').trim()
    if (!raw) continue
    const tokens = raw.split(/\s+/).filter(Boolean)
    if (tokens.length < 2) {
      malformed.push(raw)
      continue
    }
    const reviewerModelId = tokens[0]!.replace(/[,;:]+$/, '')
    const bypassCaseId = tokens[1]!.replace(/[,;:]+$/, '')
    if (reviewerModelId.length < 2 || bypassCaseId.length < 2) {
      malformed.push(raw)
      continue
    }
    parsed.push({
      reviewerModelId,
      reviewerFamily: extractModelFamily(reviewerModelId),
      bypassCaseId,
      raw,
    })
  }
  return { parsed, malformed }
}

export function parseAuthorModels(
  commitMessages: string,
  override?: string | null,
): Array<{ modelId: string; family: string }> {
  const seen = new Set<string>()
  const out: Array<{ modelId: string; family: string }> = []
  const add = (rawId: string) => {
    const modelId = rawId.trim().replace(/[,;:]+$/, '')
    if (!modelId || seen.has(modelId.toLowerCase())) return
    seen.add(modelId.toLowerCase())
    out.push({ modelId, family: extractModelFamily(modelId) })
  }
  if (override && override.trim()) add(override)
  AUTHOR_MODEL_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(AUTHOR_MODEL_ALL_RE)) {
    if (m[1]) add(m[1])
  }
  return out
}

export function parseExpeditedOverrideTrailer(commitMessages: string): {
  valid: ExpeditedOverrideTrailer | null
  malformed: string | null
} {
  const m = EXPEDITED_FIX_RE.exec(commitMessages)
  if (!m) return { valid: null, malformed: null }
  const raw = (m[1] ?? '').trim()
  const parts = /^(\S+)\s+(.+)$/.exec(raw)
  if (!parts) return { valid: null, malformed: raw || '(empty)' }
  const operatorId = parts[1]!.trim()
  const reason = parts[2]!.trim()
  if (operatorId.length < 3 || reason.length < 6) {
    return { valid: null, malformed: raw }
  }
  return { valid: { operatorId, reason, raw }, malformed: null }
}

const POST_REVIEW_LINE_RE = /^Post-review:[ \t]*(.*)$/i
const CLOSES_POST_REVIEW_LINE_RE = /^Closes-post-review:[ \t]*(.*)$/i
const GIT_TRAILER_LINE_RE = /^[A-Za-z0-9][A-Za-z0-9-]*:(?:[ \t]|$)/
const GIT_TRAILER_CONTINUATION_RE = /^[ \t]+\S/

/**
 * Trailer lines of every git trailer paragraph in `commitMessages` (one message, or a range-wide `git log --format=%B`
 * concatenation): a blank-line-separated paragraph counts only when EVERY line is an unindented `Token: value` trailer
 * or an indented continuation, mirroring `git interpret-trailers`. Prose that merely mentions `Post-review:` /
 * `Closes-post-review:` inside a body paragraph or bullet list is not a trailer. A stray trailer-shaped paragraph is
 * still parsed (fail closed: its malformed `Post-review:` value is reported, never ignored).
 */
export function gitTrailerLines(commitMessages: string): string[] {
  const out: string[] = []
  for (const para of commitMessages.replace(/\r\n?/g, '\n').split(/\n[ \t]*\n/)) {
    const lines = para.split('\n').filter(l => l.trim() !== '')
    if (lines.length === 0 || !GIT_TRAILER_LINE_RE.test(lines[0]!)) continue
    if (!lines.every(l => GIT_TRAILER_LINE_RE.test(l) || GIT_TRAILER_CONTINUATION_RE.test(l))) continue
    out.push(...lines.filter(l => GIT_TRAILER_LINE_RE.test(l)))
  }
  return out
}
const REVIEW_ID_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/
const PLACEHOLDER_REVIEW_IDS = new Set([
  ...PLACEHOLDER_MODEL_IDS,
  'xxx',
  'tba',
  'fixme',
  'id',
  'review-id',
  'reviewid',
  'pending',
  'placeholder',
  'example',
  'sample',
  'test',
])

/**
 * A post-review ID is concrete when it matches `^[a-z0-9][a-z0-9._-]{2,63}$` and is not a placeholder
 * (`tbd`, `todo`, `none`, `xxx`, `<id>`, `review-id`, ...) or a run of a single repeated character.
 */
export function isConcreteReviewId(reviewId: string): boolean {
  const id = reviewId.trim()
  if (!REVIEW_ID_RE.test(id)) return false
  if (PLACEHOLDER_REVIEW_IDS.has(id)) return false
  return !/^(.)\1*$/.test(id)
}

/**
 * Parses `Post-review: pending <review-id>` git trailers (see `gitTrailerLines`); any other `Post-review:` trailer
 * value is malformed. Prose mentions outside a trailer paragraph are ignored.
 */
export function parsePostReviewPendingTrailers(commitMessages: string): { pending: string[]; malformed: string[] } {
  const pending: string[] = []
  const malformed: string[] = []
  for (const line of gitTrailerLines(commitMessages)) {
    const m = POST_REVIEW_LINE_RE.exec(line)
    if (!m) continue
    const raw = (m[1] ?? '').trim()
    const parts = /^pending\s+(\S+)$/.exec(raw)
    if (parts && isConcreteReviewId(parts[1]!)) {
      if (!pending.includes(parts[1]!)) pending.push(parts[1]!)
    } else {
      malformed.push(raw || '(empty)')
    }
  }
  return { pending, malformed }
}

/** Parses `Closes-post-review: <review-id>` git trailers (one concrete ID per trailer; prose mentions are ignored). */
export function parseClosesPostReviewTrailers(commitMessages: string): { ids: string[]; malformed: string[] } {
  const ids: string[] = []
  const malformed: string[] = []
  for (const line of gitTrailerLines(commitMessages)) {
    const m = CLOSES_POST_REVIEW_LINE_RE.exec(line)
    if (!m) continue
    const raw = (m[1] ?? '').trim()
    if (isConcreteReviewId(raw)) {
      if (!ids.includes(raw)) ids.push(raw)
    } else {
      malformed.push(raw || '(empty)')
    }
  }
  return { ids, malformed }
}

function validateBypassCaseId(opts: {
  caseId: string
  corpusFilesInDiff: readonly string[]
  allowCaseIds?: ReadonlySet<string>
  rootDir?: string
  corpusFileContents?: ReadonlyMap<string, string>
}): BypassCaseValidation {
  if (opts.allowCaseIds?.has(opts.caseId)) {
    return {
      caseId: opts.caseId,
      ok: true,
      viaAllowList: true,
      corpusFile: null,
      expectedConfirmed: false,
      side: 'fp',
      reason: null,
    }
  }

  for (const relPath of opts.corpusFilesInDiff) {
    const norm = normalizePath(relPath)
    let rawText: string | null = opts.corpusFileContents?.get(norm) ?? null
    if (rawText === null && opts.rootDir) {
      const abs = join(opts.rootDir, norm)
      if (existsSync(abs)) {
        try {
          rawText = readFileSync(abs, 'utf8')
        } catch {
          rawText = null
        }
      }
    }
    if (rawText === null) continue
    let parsed: { id?: unknown; side?: unknown; expected?: { confirmed?: unknown } }
    try {
      parsed = JSON.parse(rawText) as { id?: unknown; side?: unknown; expected?: { confirmed?: unknown } }
    } catch {
      continue
    }
    if (typeof parsed.id !== 'string' || parsed.id.trim() !== opts.caseId) continue

    const expectedConfirmed =
      typeof parsed.expected?.confirmed === 'boolean' ? parsed.expected.confirmed : null
    const side = typeof parsed.side === 'string' ? parsed.side.trim().toLowerCase() : null

    if (expectedConfirmed !== false) {
      return {
        caseId: opts.caseId,
        ok: false,
        viaAllowList: false,
        corpusFile: norm,
        expectedConfirmed,
        side,
        reason: `Bypass case "${opts.caseId}" (${norm}) must be a rejecting case ("expected.confirmed": false), got ${String(expectedConfirmed)}.`,
      }
    }
    if (side !== null && side !== 'fp') {
      return {
        caseId: opts.caseId,
        ok: false,
        viaAllowList: false,
        corpusFile: norm,
        expectedConfirmed,
        side,
        reason: `Bypass case "${opts.caseId}" (${norm}) must be an FP case ("side": "fp"), got "${side}".`,
      }
    }
    return {
      caseId: opts.caseId,
      ok: true,
      viaAllowList: false,
      corpusFile: norm,
      expectedConfirmed: false,
      side: side ?? 'fp',
      reason: null,
    }
  }

  return {
    caseId: opts.caseId,
    ok: false,
    viaAllowList: false,
    corpusFile: null,
    expectedConfirmed: null,
    side: null,
    reason: `Bypass case "${opts.caseId}" was not found among newly added/updated rejecting FP corpus cases in tests/parity/corpus/*.json in this diff.`,
  }
}

export function evaluateKernelReview(opts: EvaluateKernelReviewOptions): KernelReviewEvalResult {
  const startedAt = performance.now()
  let manifest: KernelManifestInfo
  try {
    manifest = opts.kernelFilesOverride
      ? { source: 'scripts/kernel-manifest.json', origin: 'override', manifestPath: '(override)', files: opts.kernelFilesOverride }
      : loadConfirmationKernelManifest(opts.rootDir ?? REPO_ROOT, { manifestPath: opts.manifestPath ?? null })
  } catch (err) {
    if (err instanceof KernelManifestError) return manifestFailureResult(err, opts.sourceLabel ?? 'diff', startedAt)
    throw err
  }

  const parsedFiles = opts.diffText ? parseUnifiedDiff(opts.diffText) : []
  const changedFiles = opts.changedFiles
    ? [...new Set(opts.changedFiles.map(normalizePath).filter(Boolean))]
    : [...new Set(parsedFiles.map(f => normalizePath(f.file)).filter(Boolean))]

  const corpusFilesInDiff = opts.addedOrModifiedCorpusFiles
    ? [...new Set(opts.addedOrModifiedCorpusFiles.map(normalizePath).filter(isParityCorpusFile))]
    : [...new Set(parsedFiles.filter(f => !f.deleted).map(f => normalizePath(f.file)).filter(isParityCorpusFile))]

  const kernelFilesTouched = changedFiles.filter(f => isKernelReviewProtectedFile(f, manifest.files))
  const sourceLabel = opts.sourceLabel ?? 'diff'

  if (kernelFilesTouched.length === 0) {
    return {
      ok: true,
      required: false,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched: [],
      corpusFilesInDiff,
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels: [],
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const authorModels = parseAuthorModels(opts.commitMessages, opts.authorModelOverride)
  const expedited = parseExpeditedOverrideTrailer(opts.commitMessages)
  if (expedited.valid) {
    return {
      ok: true,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      expeditedOverride: expedited.valid,
      cosmeticOverride: null,
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const cosmetic = parseKernelCosmeticTrailer(opts.commitMessages)
  if (cosmetic.present) {
    const cosmeticViolations: string[] = []
    if (cosmetic.malformed) {
      cosmeticViolations.push(
        `Malformed "Kernel-cosmetic:" trailer ("${cosmetic.malformed}"); expected "Kernel-cosmetic: <reason (min 6 chars)>".`,
      )
    } else {
      const astRes = verifyCosmeticKernelDiff({
        rootDir: opts.rootDir ?? REPO_ROOT,
        baseRef: opts.baseRef ?? null,
        headRef: opts.headRef ?? 'HEAD',
        kernelFiles: kernelFilesTouched,
        filePairs: opts.kernelFilePairs,
      })
      if (astRes.ok) {
        return {
          ok: true,
          required: true,
          manifestSource: manifest.source,
          sourceLabel,
          kernelFilesTouched,
          corpusFilesInDiff,
          expeditedOverride: null,
          cosmeticOverride: {
            reason: cosmetic.reason!,
            verifiedFiles: astRes.checkedFiles,
          },
          authorModels,
          reviewedByTrailers: [],
          acceptedReview: null,
          bypassCase: null,
          violations: [],
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        }
      }
      for (const failed of astRes.failedFiles) {
        cosmeticViolations.push(
          `Kernel-cosmetic AST verification failed for ${failed.file}: ${failed.reason}`,
        )
      }
    }
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: cosmeticViolations,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  // Kernel-move: AST-verified pure move (D5=B). Failure falls through to the full review requirement.
  const move = parseKernelMoveTrailer(opts.commitMessages)
  let kernelMoveFailures: string[] = []
  if (move.present) {
    if (move.malformed) {
      kernelMoveFailures = [`Malformed "Kernel-move:" trailer ("${move.malformed}"); expected "Kernel-move: <ticket>" (e.g. Kernel-move: ARCH-W4-01).`]
    } else {
      const moveRes = runKernelMoveVerification(opts, changedFiles, manifest.files)
      if (moveRes.ok) {
        return {
          ok: true,
          required: true,
          manifestSource: manifest.source,
          sourceLabel,
          kernelFilesTouched,
          corpusFilesInDiff,
          expeditedOverride: null,
          cosmeticOverride: null,
          kernelMove: { ticket: move.ticket!, verifiedFiles: moveRes.checkedFiles, movedDeclarations: moveRes.movedDeclarations },
          authorModels,
          reviewedByTrailers: [],
          acceptedReview: null,
          bypassCase: null,
          violations: [],
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        }
      }
      kernelMoveFailures = formatKernelMoveViolations(moveRes).map(v => `Kernel-move AST verification failed: ${v}`)
      if (kernelMoveFailures.length === 0) kernelMoveFailures = ['Kernel-move AST verification failed (fail-closed).']
    }
  }

  const violations: string[] = []
  if (expedited.malformed) {
    violations.push(
      `Malformed "Expedited-kernel-fix:" trailer ("${expedited.malformed}"); expected "Expedited-kernel-fix: <operator-id> <reason (min 6 chars)>".`,
    )
  }

  const { parsed: reviewedByTrailers, malformed: malformedReviewedBy } = parseReviewedByTrailers(
    opts.commitMessages,
  )

  const postReview = parsePostReviewPendingTrailers(opts.commitMessages)
  if (postReview.malformed.length > 0) {
    violations.push(
      `Malformed "Post-review:" trailer (${postReview.malformed.join('; ')}); expected "Post-review: pending <review-id>" with a concrete review ID matching ${REVIEW_ID_RE.source} (placeholders such as tbd/todo/none/xxx fail closed).`,
    )
  }
  const postReviewPending = postReview.pending.length > 0 ? { postReviewPending: postReview.pending } : {}

  // Optimistic post-merge review: a concrete `Post-review: pending <id>` stands in for a synchronous review
  // ONLY when no `Reviewed-by:` was attempted (an invalid attempted review still fails closed below).
  if (
    reviewedByTrailers.length === 0 &&
    malformedReviewedBy.length === 0 &&
    postReview.pending.length > 0 &&
    violations.length === 0
  ) {
    return {
      ok: true,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      expeditedOverride: null,
      cosmeticOverride: null,
      ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      postReviewPending: postReview.pending,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  if (reviewedByTrailers.length === 0) {
    if (malformedReviewedBy.length > 0) {
      violations.push(
        `Malformed "Reviewed-by:" trailer (${malformedReviewedBy.join('; ')}); confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires "Reviewed-by: <reviewer-model-id> <bypass-case-id>".`,
      )
    } else {
      violations.push(
        `Confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires an independent "Reviewed-by: <reviewer-model-id> <bypass-case-id>" trailer (or AST-verified "Kernel-cosmetic: <reason>" / operator-signed "Expedited-kernel-fix: <operator-id> <reason>").`,
      )
    }
    violations.push(...kernelMoveFailures)
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      expeditedOverride: null,
      cosmeticOverride: null,
      ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      ...postReviewPending,
      violations,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const authorFamilies = new Set(authorModels.map(a => a.family).filter(f => f !== 'invalid'))
  let sameFamilyReview = false
  let acceptedReview: ReviewedByTrailer | null = null
  let lastBypassValidation: BypassCaseValidation | null = null
  const candidateErrors: string[] = []

  for (const review of reviewedByTrailers) {
    if (review.reviewerFamily === 'invalid' || !isConcreteReviewerModelId(review.reviewerModelId)) {
      candidateErrors.push(
        `Reviewed-by reviewer model "${review.reviewerModelId}" is invalid, a placeholder, or not a concrete versioned model ID; specify the concrete reviewer model ID (e.g. claude-opus-5-5, gemini-4-neon-high).`,
      )
      continue
    }
    const bypass = validateBypassCaseId({
      caseId: review.bypassCaseId,
      corpusFilesInDiff,
      allowCaseIds: opts.allowCaseIds,
      rootDir: opts.rootDir,
      corpusFileContents: opts.corpusFileContents,
    })
    lastBypassValidation = bypass
    if (!bypass.ok) {
      candidateErrors.push(bypass.reason ?? `Bypass case "${review.bypassCaseId}" validation failed.`)
      continue
    }
    acceptedReview = review
    sameFamilyReview = authorFamilies.has(review.reviewerFamily)
    break
  }

  if (!acceptedReview) {
    violations.push(...candidateErrors, ...kernelMoveFailures)
  }

  return {
    ok: violations.length === 0 && acceptedReview !== null,
    required: true,
    manifestSource: manifest.source,
    sourceLabel,
    kernelFilesTouched,
    corpusFilesInDiff,
    expeditedOverride: null,
    cosmeticOverride: null,
    ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
    authorModels,
    reviewedByTrailers,
    acceptedReview,
    sameFamilyReview,
    bypassCase: lastBypassValidation,
    ...postReviewPending,
    violations,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

function runKernelMoveVerification(
  opts: EvaluateKernelReviewOptions,
  changedFiles: readonly string[],
  manifestFiles: ReadonlySet<string>,
): KernelMoveResult {
  if (opts.moveFilePairs) {
    return verifyKernelMoveAst({
      files: opts.moveFilePairs,
      baseKernelFiles: opts.baseKernelFiles ?? manifestFiles,
      headKernelFiles: opts.headKernelFiles ?? manifestFiles,
    })
  }
  if (!opts.baseRef) {
    return {
      ok: false,
      checkedFiles: [],
      ignoredFiles: [],
      baseDeclarationCount: 0,
      headDeclarationCount: 0,
      movedDeclarations: [],
      demotions: [],
      removedExports: [],
      violations: [{ kind: 'unresolved_file', file: null, names: [], detail: 'no base ref or in-memory file pairs to verify the move against (fail-closed)' }],
    }
  }
  return verifyKernelMoveGit({
    rootDir: opts.rootDir ?? REPO_ROOT,
    baseRef: opts.baseRef,
    headRef: opts.headRef ?? 'HEAD',
    changedFiles,
    baseKernelFiles: opts.baseKernelFiles,
    headKernelFiles: opts.headKernelFiles,
  })
}

function runGit(rootDir: string, args: string[]): { ok: boolean; stdout: string } {
  try {
    const stdout = execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 16 * 1024 * 1024,
    })
    return { ok: true, stdout }
  } catch {
    return { ok: false, stdout: '' }
  }
}

export function checkKernelReviewRepo(opts: CheckKernelReviewRepoOptions = {}): KernelReviewEvalResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const requestedBase = opts.baseRef ?? 'HEAD~1'
  const baseRef = resolveCommitBaseRef(rootDir, requestedBase, true)
  let manifest: KernelManifestInfo
  let protectedFiles: ReadonlySet<string>
  let baseManifestFiles: ReadonlySet<string> | null = null
  let headManifestFiles: ReadonlySet<string> | null = null
  try {
    manifest = loadConfirmationKernelManifest(rootDir, { manifestPath: opts.manifestPath ?? null })
    // Union with the base ref's committed manifest: a branch cannot drop a file from the manifest
    // and edit it in the same range without review.
    baseManifestFiles = baseRef ? readKernelManifestAtGitRef(rootDir, baseRef) : null
    protectedFiles = baseManifestFiles ? new Set([...manifest.files, ...baseManifestFiles]) : manifest.files
    headManifestFiles = readKernelManifestAtGitRef(rootDir, 'HEAD')
  } catch (err) {
    if (err instanceof KernelManifestError) return manifestFailureResult(err, `committed (${requestedBase})`, startedAt)
    throw err
  }

  if (!baseRef) {
    return {
      ok: true,
      required: false,
      manifestSource: manifest.source,
      sourceLabel: `committed (0 commits ahead of ${requestedBase})`,
      kernelFilesTouched: [],
      corpusFilesInDiff: [],
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels: [],
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const range = `${baseRef}..HEAD`
  // --no-renames: a rename must surface BOTH the old (possibly kernel) path and the new path.
  const nameStatusRes = runGit(rootDir, ['diff', '--no-renames', '--name-status', range])
  if (!nameStatusRes.ok) {
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel: `committed (${range})`,
      kernelFilesTouched: [],
      corpusFilesInDiff: [],
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels: [],
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [`git diff --no-renames --name-status ${range} failed; kernel review gate fails closed`],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }
  const changedFiles: string[] = []
  const addedOrModifiedCorpusFiles: string[] = []

  for (const line of nameStatusRes.stdout.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const parts = trimmed.split('\t')
    const status = parts[0] ?? ''
    const file = normalizePath(parts[parts.length - 1] ?? '')
    if (!file) continue
    changedFiles.push(file)
    if (!status.startsWith('D') && isParityCorpusFile(file)) {
      addedOrModifiedCorpusFiles.push(file)
    }
  }

  const logRes =
    opts.commitMessageOverride != null
      ? { ok: true, stdout: opts.commitMessageOverride }
      : runGit(rootDir, ['log', '--format=%B', range])

  const corpusFileContents = new Map<string, string>()
  for (const corpusFile of addedOrModifiedCorpusFiles) {
    const abs = join(rootDir, corpusFile)
    if (existsSync(abs)) {
      try {
        corpusFileContents.set(corpusFile, readFileSync(abs, 'utf8'))
        continue
      } catch {
        // Fall back to git show HEAD:<file>
      }
    }
    const showRes = runGit(rootDir, ['show', `HEAD:${corpusFile}`])
    if (showRes.ok) corpusFileContents.set(corpusFile, showRes.stdout)
  }

  const evalRes = evaluateKernelReview({
    changedFiles,
    addedOrModifiedCorpusFiles,
    commitMessages: logRes.stdout,
    rootDir,
    baseRef,
    headRef: 'HEAD',
    sourceLabel: `committed (${range})`,
    authorModelOverride: opts.authorModelOverride ?? process.env.KOVO_AUTHOR_MODEL ?? null,
    allowCaseIds: opts.allowCaseIds,
    corpusFileContents,
    kernelFilesOverride: protectedFiles,
    baseKernelFiles: baseManifestFiles ?? undefined,
    headKernelFiles: headManifestFiles ?? manifest.files,
  })
  return {
    ...evalRes,
    manifestSource: manifest.source,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

// ------------------------------------------------------------------------------------------------
// Post-merge review backlog (`--fail-on-pending` / `--list-pending`)
// ------------------------------------------------------------------------------------------------

/** Default history window: the larger of this many commits and everything since the latest semver tag. */
export const DEFAULT_POST_REVIEW_SCAN_COMMITS = 500

export interface PostReviewEntry {
  reviewId: string
  commit: string
  committedAt: string
  ageHours: number
  closed: boolean
  closedBy: string | null
  /** Why candidate closing commits for this ID were rejected (empty when closed or never attempted). */
  closeFailures: string[]
}

export interface PostReviewScanResult {
  ok: boolean
  window: string
  scannedCommits: number
  open: PostReviewEntry[]
  closed: PostReviewEntry[]
  /** Malformed `Post-review:` / `Closes-post-review:` trailers (informational; the merge-time gate rejects them). */
  malformed: Array<{ commit: string; trailer: string }>
  violations: string[]
  durationMs: number
}

export interface ScanPostReviewsOptions {
  rootDir?: string
  /** Scan `<since>..HEAD` instead of the default window. */
  since?: string | null
  maxCommits?: number
  nowMs?: number
}

interface ScannedCommit {
  sha: string
  committedAtSec: number
  message: string
}

function resolvePostReviewWindow(rootDir: string, opts: ScanPostReviewsOptions): { args: string[]; label: string } | { error: string } {
  if (opts.since) {
    const verify = runGit(rootDir, ['rev-parse', '--verify', '--quiet', `${opts.since}^{commit}`])
    if (!verify.ok) return { error: `--since ref "${opts.since}" does not resolve to a commit; post-review scan fails closed` }
    return { args: [`${opts.since}..HEAD`], label: `${opts.since}..HEAD` }
  }
  const maxCommits = opts.maxCommits ?? DEFAULT_POST_REVIEW_SCAN_COMMITS
  const tag = runGit(rootDir, ['describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*', 'HEAD'])
  const tagName = tag.ok ? tag.stdout.trim() : ''
  let covers = ''
  if (tagName) {
    const count = runGit(rootDir, ['rev-list', '--count', `${tagName}..HEAD`])
    const sinceTag = count.ok ? Number(count.stdout.trim()) : Number.NaN
    if (Number.isFinite(sinceTag) && sinceTag > maxCommits) {
      return { args: [`${tagName}..HEAD`], label: `${tagName}..HEAD (${sinceTag} commits since latest semver tag)` }
    }
    if (Number.isFinite(sinceTag)) covers = ` (covers ${tagName}..HEAD)`
  }
  return { args: ['-n', String(maxCommits), 'HEAD'], label: `last ${maxCommits} commits of HEAD${covers}` }
}

/** Reads every tracked `tests/parity/corpus/*.json` at HEAD (git objects, not the working tree). */
function readCorpusAtHead(rootDir: string): Map<string, { side: string | null; expectedConfirmed: boolean | null; file: string }> {
  const out = new Map<string, { side: string | null; expectedConfirmed: boolean | null; file: string }>()
  const ls = runGit(rootDir, ['ls-tree', '-r', '--name-only', 'HEAD', '--', 'tests/parity/corpus'])
  if (!ls.ok) return out
  const files = ls.stdout.split('\n').map(f => f.trim()).filter(isParityCorpusFile)
  if (files.length === 0) return out
  let batch: Buffer
  try {
    batch = execFileSync('git', ['cat-file', '--batch'], {
      cwd: rootDir,
      input: files.map(f => `HEAD:${f}`).join('\n') + '\n',
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
    })
  } catch {
    return out
  }
  let offset = 0
  for (const file of files) {
    const headerEnd = batch.indexOf(0x0a, offset)
    if (headerEnd < 0) break
    const header = batch.subarray(offset, headerEnd).toString('utf8').split(' ')
    offset = headerEnd + 1
    if (header[1] !== 'blob') continue
    const size = Number(header[2])
    const text = batch.subarray(offset, offset + size).toString('utf8')
    offset += size + 1
    try {
      const parsed = JSON.parse(text) as { id?: unknown; side?: unknown; expected?: { confirmed?: unknown } }
      if (typeof parsed.id !== 'string') continue
      out.set(parsed.id.trim(), {
        file,
        side: typeof parsed.side === 'string' ? parsed.side.trim().toLowerCase() : null,
        expectedConfirmed: typeof parsed.expected?.confirmed === 'boolean' ? parsed.expected.confirmed : null,
      })
    } catch {
      // Unparseable corpus JSON never satisfies a closure.
    }
  }
  return out
}

/** Why a closing commit's `Reviewed-by:` trailers fail to close a post-review (empty array = valid closure). */
function closureReviewFailures(
  message: string,
  corpus: ReadonlyMap<string, { side: string | null; expectedConfirmed: boolean | null; file: string }>,
): string[] {
  const { parsed, malformed } = parseReviewedByTrailers(message)
  if (parsed.length === 0) {
    return [malformed.length > 0
      ? `malformed Reviewed-by (${malformed.join('; ')})`
      : 'no "Reviewed-by: <model-id> <bypass-case-id>" trailer in the closing commit']
  }
  const failures: string[] = []
  for (const review of parsed) {
    if (!isConcreteReviewerModelId(review.reviewerModelId)) {
      failures.push(`reviewer "${review.reviewerModelId}" is not a concrete versioned model ID`)
      continue
    }
    const entry = corpus.get(review.bypassCaseId)
    if (!entry) {
      failures.push(`bypass case "${review.bypassCaseId}" not found in tests/parity/corpus/*.json at HEAD`)
      continue
    }
    if (entry.side !== 'fp' || entry.expectedConfirmed !== false) {
      failures.push(`bypass case "${review.bypassCaseId}" (${entry.file}) must be "side": "fp" with "expected": { "confirmed": false }`)
      continue
    }
    return []
  }
  return failures
}

/** `true` when `maybeAncestor` strictly precedes `commit`; a git error (e.g. shallow history) also counts as `true` (fail-closed). */
function isStrictAncestorOrUnknown(rootDir: string, maybeAncestor: string, commit: string): boolean {
  if (maybeAncestor === commit) return false
  const res = spawnSync('git', ['merge-base', '--is-ancestor', maybeAncestor, commit], { cwd: rootDir, stdio: 'ignore' })
  return res.status !== 1
}

/**
 * Scans commit history for `Post-review: pending <review-id>` trailers and reports which remain open. An ID
 * closes ONLY via a commit (not a strict ancestor of the pending commit) carrying BOTH
 * `Closes-post-review: <review-id>` AND a concrete `Reviewed-by:` citing a rejecting FP corpus case at HEAD.
 */
export function scanPostReviews(opts: ScanPostReviewsOptions = {}): PostReviewScanResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const nowMs = opts.nowMs ?? Date.now()
  const done = (partial: Omit<PostReviewScanResult, 'durationMs'>): PostReviewScanResult => ({
    ...partial,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  })
  const empty = { open: [], closed: [], malformed: [], scannedCommits: 0 }

  if (!runGit(rootDir, ['rev-parse', '--verify', '--quiet', 'HEAD']).ok) {
    if (!runGit(rootDir, ['rev-parse', '--git-dir']).ok) {
      return done({ ok: false, window: '(none)', ...empty, violations: [`${rootDir} is not a git repository; post-review scan fails closed`] })
    }
    return done({ ok: true, window: '(no commits)', ...empty, violations: [] })
  }
  const window = resolvePostReviewWindow(rootDir, opts)
  if ('error' in window) return done({ ok: false, window: '(unresolved)', ...empty, violations: [window.error] })

  const log = runGit(rootDir, ['log', '-z', '--format=%H%x1f%ct%x1f%B', ...window.args])
  if (!log.ok) {
    return done({ ok: false, window: window.label, ...empty, violations: [`git log ${window.args.join(' ')} failed; post-review scan fails closed`] })
  }
  const commits: ScannedCommit[] = []
  for (const record of log.stdout.split('\0')) {
    const [sha, ct, message] = record.replace(/^\n+/, '').split('\x1f')
    if (!sha || !/^[0-9a-f]{7,64}$/.test(sha.trim())) continue
    commits.push({ sha: sha.trim(), committedAtSec: Number(ct), message: message ?? '' })
  }

  const malformed: PostReviewScanResult['malformed'] = []
  const pendings: Array<{ reviewId: string; commit: ScannedCommit }> = []
  const closers = new Map<string, ScannedCommit[]>()
  for (const commit of commits) {
    const pending = parsePostReviewPendingTrailers(commit.message)
    for (const reviewId of pending.pending) pendings.push({ reviewId, commit })
    const closes = parseClosesPostReviewTrailers(commit.message)
    for (const reviewId of closes.ids) closers.set(reviewId, [...(closers.get(reviewId) ?? []), commit])
    for (const trailer of pending.malformed) malformed.push({ commit: commit.sha, trailer: `Post-review: ${trailer}` })
    for (const trailer of closes.malformed) malformed.push({ commit: commit.sha, trailer: `Closes-post-review: ${trailer}` })
  }

  const corpus = pendings.some(p => closers.has(p.reviewId)) ? readCorpusAtHead(rootDir) : new Map()
  const open: PostReviewEntry[] = []
  const closed: PostReviewEntry[] = []
  for (const { reviewId, commit } of pendings) {
    const closeFailures: string[] = []
    let closedBy: string | null = null
    for (const closer of closers.get(reviewId) ?? []) {
      if (isStrictAncestorOrUnknown(rootDir, closer.sha, commit.sha)) {
        closeFailures.push(`${closer.sha.slice(0, 12)}: closing commit predates (is an ancestor of) the pending commit, or ancestry is unknown`)
        continue
      }
      const failures = closureReviewFailures(closer.message, corpus)
      if (failures.length === 0) { closedBy = closer.sha; break }
      closeFailures.push(...failures.map(f => `${closer.sha.slice(0, 12)}: ${f}`))
    }
    const entry: PostReviewEntry = {
      reviewId,
      commit: commit.sha,
      committedAt: new Date(commit.committedAtSec * 1000).toISOString(),
      ageHours: Math.max(0, Math.round(((nowMs / 1000 - commit.committedAtSec) / 3600) * 10) / 10),
      closed: closedBy !== null,
      closedBy,
      closeFailures: closedBy ? [] : closeFailures,
    }
    ;(closedBy ? closed : open).push(entry)
  }

  return done({ ok: open.length === 0, window: window.label, scannedCommits: commits.length, open, closed, malformed, violations: [] })
}

export function formatPostReviewReport(result: PostReviewScanResult): string {
  const head = `check-kernel-review --pending [${result.window}; ${result.scannedCommits} commit(s)]`
  if (result.violations.length > 0) return [`${head}: FAIL`, ...result.violations.map(v => `  - ${v}`)].join('\n')
  const lines = [result.open.length === 0
    ? `${head}: PASS (0 open kernel post-reviews; ${result.closed.length} closed)`
    : `${head}: FAIL (${result.open.length} open kernel post-review(s) block default-ON flips and release cuts):`]
  for (const e of result.open) {
    lines.push(`  - OPEN ${e.reviewId} (commit ${e.commit.slice(0, 12)}, age ${e.ageHours}h${e.ageHours > 24 ? ', OVERDUE >24h' : ''})`)
    for (const f of e.closeFailures) lines.push(`      rejected closure ${f}`)
  }
  for (const e of result.closed) lines.push(`  - closed ${e.reviewId} (commit ${e.commit.slice(0, 12)} -> ${e.closedBy!.slice(0, 12)})`)
  for (const m of result.malformed) lines.push(`  - warning: malformed trailer in ${m.commit.slice(0, 12)}: ${m.trailer}`)
  if (result.open.length > 0) {
    lines.push('  Close each with a commit carrying "Closes-post-review: <review-id>" + "Reviewed-by: <model-id> <bypass-case-id>" (rejecting FP corpus case).')
  }
  return lines.join('\n')
}

export function formatKernelReviewReport(result: KernelReviewEvalResult): string {
  if (!result.required) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (0 confirmation-kernel files touched; manifest=${result.manifestSource}; ${result.durationMs}ms)`
  }
  if (result.ok && result.expeditedOverride) {
    return `check-kernel-review [${result.sourceLabel}]: PASS — EXPEDITED OVERRIDE (${result.kernelFilesTouched.length} kernel file(s); operator=${result.expeditedOverride.operatorId}; post-merge independent review required within 24h)`
  }
  if (result.ok && result.kernelMove) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (pure kernel move verified by AST; Kernel-move: ${result.kernelMove.ticket}; ${result.kernelMove.movedDeclarations.length} moved declaration(s) across ${result.kernelMove.verifiedFiles.length} file(s); 0 demotions)`
  }
  if (result.ok && result.cosmeticOverride) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (cosmetic/non-behavioral kernel diff verified by AST; ${result.kernelFilesTouched.length} file(s))`
  }
  if (result.ok && result.postReviewPending?.length && !result.acceptedReview) {
    return `check-kernel-review [${result.sourceLabel}]: PASS — OPTIMISTIC POST-MERGE REVIEW (${result.kernelFilesTouched.length} kernel file(s); postReviewPending: [${result.postReviewPending.join(', ')}]). REQUIRED next: async Red-Blue hardening (scripts/kernel-redblue-loop.mjs) landing "Closes-post-review: <review-id>" + concrete "Reviewed-by: <model-id> <bypass-case-id>" + a rejecting FP corpus pin within 24h; "check-kernel-review.ts --fail-on-pending" blocks every default-ON flip and release cut until then.`
  }
  if (result.ok && result.acceptedReview) {
    const bypassNote = result.bypassCase?.viaAllowList
      ? `${result.acceptedReview.bypassCaseId} (via --allow-case-id)`
      : `${result.acceptedReview.bypassCaseId} (${result.bypassCase?.corpusFile ?? 'corpus'})`
    const pendingNote = result.postReviewPending?.length ? `; postReviewPending: [${result.postReviewPending.join(', ')}] still needs Closes-post-review` : ''
    return `check-kernel-review [${result.sourceLabel}]: PASS (${result.kernelFilesTouched.length} kernel file(s) reviewed by ${result.acceptedReview.reviewerModelId} [${result.acceptedReview.reviewerFamily}${result.sameFamilyReview ? ', same-family fresh session' : ''}], rejecting bypass case=${bypassNote}${pendingNote}; ${result.durationMs}ms)`
  }
  const lines = [
    `check-kernel-review [${result.sourceLabel}]: FAIL (${result.kernelFilesTouched.length} confirmation-kernel file(s) touched: ${result.kernelFilesTouched.join(', ')}):`,
  ]
  for (const v of result.violations) {
    lines.push(`  - ${v}`)
  }
  return lines.join('\n')
}

const usage = `Kovo Independent Kernel Review Lane Gate (R3-05)

Usage:
  node scripts/check-kernel-review.ts [options]

Options:
  --base <ref>             Base git ref to diff against HEAD (default: HEAD~1)
  --root <dir>             Repository root directory (default: repo root)
  --author-model <id>      Author model ID (audit-only same-family flag; also reads Author-model: trailers)
  --allow-case-id <id>     Allow a specific bypass case ID without corpus file lookup (repeatable; unit tests)
  --commit-msg <text>      Override commit message text (for hooks / tests)
  --commit-msg-file <path> Read commit message text from file
  --manifest <path>        Explicit kernel manifest path (fail-closed if missing/corrupt)
  --json                   Emit structured JSON result
  -h, --help               Show this help

Post-merge review backlog (Post-review: pending <review-id>):
  --fail-on-pending        Exit 1 while any kernel post-review is unclosed (flip / release backstop)
  --list-pending           List open/closed kernel post-reviews (exit 0 unless the scan itself fails)
  --since <ref>            Scan <ref>..HEAD (default: larger of last ${DEFAULT_POST_REVIEW_SCAN_COMMITS} commits / since latest semver tag)
  --max-commits <n>        Default-window commit count (default: ${DEFAULT_POST_REVIEW_SCAN_COMMITS})
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let baseRef: string | null = 'HEAD~1'
  let authorModelOverride: string | null = null
  const allowCaseIds = new Set<string>()
  let commitMessageOverride: string | null = null
  let json = false
  let manifestPath: string | null = null
  let pendingMode: 'fail' | 'list' | null = null
  let since: string | null = null
  let maxCommits: number | undefined

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--json') { json = true; continue }
    if (arg === '--fail-on-pending') { pendingMode = 'fail'; continue }
    if (arg === '--list-pending') { pendingMode = pendingMode ?? 'list'; continue }
    if (arg === '--since') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --since requires a git ref\n'); return 2 }
      since = next; i += 1; continue
    }
    if (arg === '--max-commits') {
      const n = Number(argv[i + 1])
      if (!Number.isInteger(n) || n < 1) { process.stderr.write('error: --max-commits requires a positive integer\n'); return 2 }
      maxCommits = n; i += 1; continue
    }
    if (arg === '--base') {
      const next = argv[i + 1]
      if (next === undefined) { process.stderr.write('error: --base requires a git ref\n'); return 2 }
      baseRef = next; i += 1; continue
    }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --root requires a directory\n'); return 2 }
      rootDir = resolve(next); i += 1; continue
    }
    if (arg === '--author-model') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --author-model requires a model ID\n'); return 2 }
      authorModelOverride = next; i += 1; continue
    }
    if (arg === '--allow-case-id') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --allow-case-id requires a case ID\n'); return 2 }
      allowCaseIds.add(next); i += 1; continue
    }
    if (arg === '--commit-msg') {
      const next = argv[i + 1]
      if (next === undefined) { process.stderr.write('error: --commit-msg requires text\n'); return 2 }
      commitMessageOverride = next; i += 1; continue
    }
    if (arg === '--manifest') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --manifest requires a file path\n'); return 2 }
      manifestPath = next; i += 1; continue
    }
    if (arg === '--commit-msg-file') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --commit-msg-file requires a file path\n'); return 2 }
      commitMessageOverride = readFileSync(resolve(next), 'utf8'); i += 1; continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  if (pendingMode === null && (since !== null || maxCommits !== undefined)) {
    process.stderr.write('error: --since / --max-commits require --fail-on-pending or --list-pending\n')
    return 2
  }
  if (pendingMode !== null) {
    const scan = scanPostReviews({ rootDir, since, maxCommits })
    const report = json ? `${JSON.stringify(scan, null, 2)}\n` : `${formatPostReviewReport(scan)}\n`
    const exitCode = scan.violations.length > 0 ? 1 : pendingMode === 'fail' && !scan.ok ? 1 : 0
    if (exitCode === 0 || json) process.stdout.write(report)
    else process.stderr.write(report)
    return exitCode
  }

  const result = checkKernelReviewRepo({
    rootDir,
    baseRef,
    authorModelOverride,
    allowCaseIds: allowCaseIds.size > 0 ? allowCaseIds : undefined,
    commitMessageOverride,
    manifestPath,
  })
  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else {
    const report = `${formatKernelReviewReport(result)}\n`
    if (result.ok) process.stdout.write(report)
    else process.stderr.write(report)
  }
  return result.ok ? 0 : 1
}

function resolveMainPath(argv1: string): string {
  try {
    return realpathSync(resolve(argv1))
  } catch {
    return resolve(argv1)
  }
}

// realpath: a symlinked invocation path must still run the gate (never a silent exit 0 with no verdict).
const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolveMainPath(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
