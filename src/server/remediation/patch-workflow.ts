/**
 * Remediation patch workflow facade: author -> reviewer -> Gate-6 dynamic retest orchestration, plus the
 * multi-hop CompositeProofReceipt DAG patch-retest public surface. The stages live in sibling modules
 * (`patch-workflow-*.ts`: types, git, persist, context, replay-state, generate, hop-targets, validate,
 * composite, composite-hops); this module re-exports their public API
 * unchanged and keeps the confirmation-kernel value bindings, which it hands to the stages through the
 * `PatchWorkflowHostPort` bound below.
 */
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Finding } from '../../domain.ts'
import type { DeclarativeReplaySpec, ReplayStep } from '../../replay-spec.ts'
import type { BrokerHttpRequest, Grant } from '../boundary/transport/broker.ts'
import {
  compositeProofReceiptSchema, sha256Hex, signHostRecord, verifyCompositeReceipt, verifyHostRecordSignature,
  type HostTranscriptEntry,
} from '../composite-receipt.ts'
import { hasVaultScrubbedToken } from '../host-fact-log.ts'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import { resolvePersonaIdentity } from '../oracle-invariants.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { assessRetestHealth } from '../retest-health.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { UsageCallback } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import type { Store } from '../store.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoEntry } from '../verify/inline/exec-verify.ts'
import { retestReplaySpec } from '../verify/replay/replay-verifier.ts'
import { extractJsonBlock, makeFreshProviderCall } from './patch-workflow-generate.ts'
import {
  SKIP_SCAN_DIRS, buildIdentityDiffForDir, buildUnifiedDiffFromSnippet, collectHdrTokens, collectLeafTokens,
  computeCompositeRetestProofDigest, copyRepoTreeWithoutSymlinks, hasValidCompositeProofDigest, is2xx, isSymlink,
  normalizeRepoRelPath, readRegularFileNoFollow, restoreWorkspaceSnapshot, safeReadRepoFile, validateRepoPath,
  workspaceMatchesBackupForPaths,
} from './patch-workflow-git.ts'
import { persistProposalGate6CompositeArtifact, resolvePersistedCompositeProofForGate6 } from './patch-workflow-persist.ts'
import {
  authorOutputSchema, bindPatchWorkflowHostPort, reviewerOutputSchema, type BrokerCompositeReplayContext,
  type CallerCompatibility, type CompositePatchClosureSummary, type CompositePatchRetestProof, type CompositePatchRetestVerdict,
  type CoverageInventoryEntry, type DynamicRetestVerdict, type FocusedFileContext, type HttpPreconditionDriftInput,
  type PatchApplicabilityResult, type PatchAuthorOutput, type PatchCodeLocation, type PatchGateResult, type PatchLabRetestContext,
  type PatchLlmCall, type PatchProposalResult,
  type PatchReviewOutput, type PatchStatus, type PatchWorkflowParams, type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'
import { retestCompositeChainPatch } from './patch-workflow-composite.ts'
import { verifyPatchApplicability } from './patch-workflow-validate.ts'

export type {
  PatchStatus, CallerCompatibility, DynamicRetestVerdict, PatchCodeLocation, CoverageInventoryEntry, PatchSyntaxCheckResult,
  PatchApplicabilityResult, PatchAuthorOutput, PatchGateResult, PatchReviewOutput, PatchProposalResult, PatchLlmCall,
  PatchLabRetestContext, PatchWorkflowParams, FocusedFileContext, SynthesizedBaselineCaller, CompositePatchRetestVerdict,
  CompositeHopReplayOutcome, CompositeBrokeCausalEdge, CompositeHopReplaySummary, CompositeHopReplayContext,
  CompositeHopReplayResult, CompositePreconditionSetupResult, CompositePatchReplayRunner, BrokerCompositeReplayContext,
  RetestCompositeChainParams, CompositePatchRetestProof, PortableCompositePatchRetestRecord, CompositePatchClosureSummary,
} from './patch-workflow-types.ts'
export {
  copyRepoTreeWithoutSymlinks, buildUnifiedDiffFromSnippet, computeCompositeRetestProofDigest, toPortablePatchRetestProof,
} from './patch-workflow-git.ts'
export { verifyStaticAstPostPatch, verifyPatchApplicability } from './patch-workflow-validate.ts'
export { retestCompositeChainPatch } from './patch-workflow-composite.ts'

const MAX_FULL_FILE_CONTEXT_CHARS = 48_000
const CONTEXT_HEADER_LINES = 40
const CONTEXT_WINDOW_PAD = 120
const MAX_SIBLING_SCAN_FILES = 150
const MAX_SIBLING_HINTS = 10

const FUNC_DECL_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\b|class\b|def\b|func\b|fn\b|public\b|private\b|protected\b|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?\(|(?:app|router|server|fastify)\.(?:get|post|put|patch|delete|use|all)\s*\(|@[A-Za-z_])/

/** Extract full-file or function-centered line-windowed context (never byte-0 truncated blind). Enforces H-39. */
export function extractFocusedFileContext(
  repoRoot: string,
  relFile: string,
  targetRanges: ReadonlyArray<{ startLine: number; endLine?: number }>,
  maxChars = MAX_FULL_FILE_CONTEXT_CHARS,
): FocusedFileContext {
  const text = safeReadRepoFile(repoRoot, relFile)
  if (text === null) return { file: relFile, totalLines: 0, truncated: false, includedRanges: [], content: null }
  const lines = text.replace(/\r\n/g, '\n').split('\n')
  const totalLines = lines.length
  const first = targetRanges[0]
  if (text.length <= maxChars) {
    return {
      file: relFile, ...(first ? { startLine: first.startLine, endLine: first.endLine ?? first.startLine } : {}),
      totalLines, truncated: false, includedRanges: totalLines > 0 ? [[1, totalLines]] : [], content: text,
    }
  }

  const rawWindows: Array<[number, number]> = totalLines > 0 ? [[1, Math.min(totalLines, CONTEXT_HEADER_LINES)]] : []
  const targets = targetRanges.length > 0 ? targetRanges : [{ startLine: 1, endLine: Math.min(totalLines, CONTEXT_WINDOW_PAD) }]
  for (const r of targets) {
    const s = Math.max(1, Math.min(totalLines, r.startLine))
    const e = Math.max(s, Math.min(totalLines, r.endLine ?? r.startLine))
    let winStart = Math.max(1, s - CONTEXT_WINDOW_PAD)
    for (let ln = s; ln >= winStart; ln -= 1) {
      if (FUNC_DECL_RE.test(lines[ln - 1] ?? '')) { winStart = Math.max(1, ln - 5); break }
    }
    rawWindows.push([winStart, Math.min(totalLines, e + CONTEXT_WINDOW_PAD)])
  }

  rawWindows.sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const merged: Array<[number, number]> = []
  for (const w of rawWindows) {
    const prev = merged[merged.length - 1]
    if (prev && w[0] <= prev[1] + 8) prev[1] = Math.max(prev[1], w[1])
    else merged.push([w[0], w[1]])
  }

  const chunks: string[] = [], included: Array<[number, number]> = []
  let usedChars = 0
  for (const [start, end] of merged) {
    const block = `--- lines ${start}-${end} of ${totalLines} ---\n`
      + lines.slice(start - 1, end).map((line, idx) => `${start + idx}: ${line}`).join('\n') + '\n'
    if (usedChars + block.length <= maxChars || included.length === 0) {
      chunks.push(block.slice(0, Math.max(256, maxChars - usedChars)))
      included.push([start, end])
      usedChars += block.length
    }
  }
  return {
    file: relFile, ...(first ? { startLine: first.startLine, endLine: first.endLine ?? first.startLine } : {}),
    totalLines, truncated: true, includedRanges: included, content: chunks.join('\n'),
  }
}

function collectSiblingHints(
  repoRoot: string,
  excludedFiles: ReadonlySet<string>,
  searchTerms: readonly string[],
): Array<{ file: string; line: number; excerpt: string }> {
  const cleanTerms = [...new Set(searchTerms.map(t => t.trim()).filter(t => t.length >= 4 && t.length <= 80))].slice(0, 6)
  if (!cleanTerms.length) return []
  const hits: Array<{ file: string; line: number; excerpt: string }> = []
  const stack: string[] = ['']
  let scanned = 0
  while (stack.length > 0 && scanned < MAX_SIBLING_SCAN_FILES && hits.length < MAX_SIBLING_HINTS) {
    const relDir = stack.pop()!
    const absDir = relDir ? join(repoRoot, relDir) : repoRoot
    let entries
    try { entries = readdirSync(absDir, { withFileTypes: true }) } catch { continue }
    for (const entry of entries) {
      if (scanned >= MAX_SIBLING_SCAN_FILES || hits.length >= MAX_SIBLING_HINTS) break
      const relPosix = relDir ? `${relDir}/${entry.name}` : entry.name
      const full = join(absDir, entry.name)
      if (isSymlink(full)) continue
      if (entry.isDirectory()) {
        if (!SKIP_SCAN_DIRS.has(entry.name) && !isSensitiveRepoEntry(relPosix, entry.name, true)) stack.push(relPosix)
        continue
      }
      if (!entry.isFile() || excludedFiles.has(relPosix) || isSensitiveRepoEntry(relPosix, entry.name, false)) continue
      if (!/\.(?:[cm]?[jt]sx?|py|go|java|kt|rb|php|rs|cs)$/i.test(entry.name)) continue
      scanned += 1
      const content = readRegularFileNoFollow(full)
      if (!content || content.length > 256_000) continue
      const lines = content.split('\n')
      for (let i = 0; i < lines.length && hits.length < MAX_SIBLING_HINTS; i += 1) {
        if (cleanTerms.some(term => lines[i]!.includes(term))) {
          hits.push({ file: relPosix, line: i + 1, excerpt: lines[i]!.trim().slice(0, 180) })
          break
        }
      }
    }
  }
  return hits
}

export async function runPatchAuthor(params: PatchWorkflowParams): Promise<PatchAuthorOutput> {
  const repoRoot = validateRepoPath(params.reposDir, params.repo)
  const findingLocations = params.finding.codeLocations ?? []

  let locations: PatchCodeLocation[], fixBefore: string, fixAfter: string, diff: string
  let coverageInventory: CoverageInventoryEntry[], rationale: string

  if (params.candidatePatch?.diff || (params.candidatePatch?.fixBefore && params.candidatePatch?.fixAfter !== undefined)) {
    locations = (params.candidatePatch.codeLocations?.length ? params.candidatePatch.codeLocations : findingLocations).map(loc => ({ ...loc, repo: loc.repo || params.repo }))
    diff = params.candidatePatch.diff ?? ''
    fixBefore = params.candidatePatch.fixBefore ?? ''
    fixAfter = params.candidatePatch.fixAfter ?? ''
    coverageInventory = params.candidatePatch.coverageInventory?.length
      ? params.candidatePatch.coverageInventory
      : locations.map(loc => ({ file: loc.file, line: loc.startLine, symbol: loc.label || 'primary_handler', role: 'primary_sink' as const, coveredByPatch: true, notes: 'Primary vulnerable code location.' }))
    rationale = params.candidatePatch.rationale || `Minimal patch for ${params.finding.title}.`
  } else {
    const authorCall = params.authorLlmCall
      ?? (params.modelProfiles?.length ? makeFreshProviderCall(params.modelProfiles, 'patch-author', { signal: params.signal, secrets: params.secrets, onUsage: params.onUsage }) : undefined)
    if (!authorCall) throw new Error('Patch author requires either candidatePatch, authorLlmCall, or configured modelProfiles.')

    const locsByFile = new Map<string, Array<{ startLine: number; endLine: number }>>()
    for (const loc of findingLocations) {
      const k = normalizeRepoRelPath(loc.file)
      locsByFile.set(k, [...(locsByFile.get(k) ?? []), { startLine: loc.startLine, endLine: loc.endLine }])
    }
    const fileExcerpts = [...locsByFile.entries()].map(([file, ranges]) => extractFocusedFileContext(repoRoot, file, ranges))
    const systemPrompt = [
      'You are Kovo’s air-gapped Patch Author (Stage 1).',
      'Produce a minimal, repository-native security patch that closes the confirmed vulnerability WITHOUT breaking legitimate callers.',
      '1. Build a Coverage Inventory listing the primary vulnerable sink and any sibling routes/handlers/writers sharing the broken invariant.',
      '2. Provide exact verbatim `fixBefore` and `fixAfter`, plus a valid unified `diff` (`--- a/<file>`, `+++ b/<file>`, `@@ ... @@`).',
      '3. Keep edits minimal and strictly adhere to repository conventions. Never introduce hardcoded secrets or block legitimate authenticated callers.',
      'Return STRICT JSON ONLY matching: { coverageInventory, fixBefore, fixAfter, diff, codeLocations, rationale }.',
    ].join('\n')
    const userPrompt = JSON.stringify({
      repo: params.repo,
      finding: { id: params.finding.id, title: params.finding.title, cwe: params.finding.cwe, category: params.finding.category, severity: params.finding.severity, origin: params.finding.origin, reason: params.finding.reason, impact: params.finding.impact, remediation: params.finding.remediation },
      files: fileExcerpts,
    }, null, 2)
    const parsed = authorOutputSchema.parse(extractJsonBlock(await authorCall({ systemPrompt, userPrompt })))
    locations = parsed.codeLocations.map(l => ({ ...l, repo: l.repo || params.repo }))
    fixBefore = parsed.fixBefore; fixAfter = parsed.fixAfter; diff = parsed.diff ?? ''
    coverageInventory = parsed.coverageInventory; rationale = parsed.rationale
  }

  if (!diff && locations.length > 0 && fixBefore) {
    const content = safeReadRepoFile(repoRoot, locations[0]!.file)
    if (content !== null) diff = buildUnifiedDiffFromSnippet(locations[0]!.file, content, fixBefore, fixAfter, locations[0]!.startLine).diff
  }
  const check = await verifyPatchApplicability({ repoRoot, repo: params.repo, reposDir: params.reposDir, diff, fixBefore, fixAfter, codeLocations: locations, backend: params.backend, signal: params.signal, runId: params.runId })
  return { repo: params.repo, coverageInventory, fixBefore, fixAfter, diff, codeLocations: locations, rationale, syntaxCheck: check.syntaxCheck, applicability: check }
}

const BLOCKING_STATEMENT_RE = /^(?:return\s+.*\b(?:status\s*\(\s*(?:401|403|404|500)|new\s+Response\s*\([^)]*(?:401|403)|(?:abort|Response|JSONResponse|HttpResponseForbidden)\s*\([^)]*(?:401|403))|res(?:ponse)?\.status\s*\(\s*(?:401|403)\s*\)\s*\.|throw\s+new\s+Error\s*\(\s*['"](?:disabled|forbidden|unauthorized)['"]|raise\s+(?:HTTPException|PermissionDenied|Forbidden)\b|abort\s*\(\s*(?:401|403)\s*\))/i

function extractAddedDiffLines(diff: string): string[] {
  try {
    return parseUnifiedDiff(diff, { allowEmpty: true }).flatMap(fp => fp.hunks.flatMap(h => h.entries.filter(e => e.kind === 'add').map(e => e.text)))
  } catch {
    const added: string[] = []
    let inHunk = false
    for (const raw of diff.replace(/\r\n/g, '\n').split('\n')) {
      if (raw.startsWith('@@ ')) { inHunk = true; continue }
      if (inHunk && raw.startsWith('+') && !raw.startsWith('+++ ')) added.push(raw.slice(1))
    }
    return added
  }
}

function measureIndent(text: string): number {
  let count = 0
  for (const ch of text) { if (ch === ' ') count += 1; else if (ch === '\t') count += 4; else break }
  return count
}

function stripLeadingConditionalHeader(trimmed: string): { isCond: boolean; alwaysTrue: boolean; rest: string } {
  const atParen = /^if\s*\(\s*(?:true|1)\s*\)\s*(.*)$/i.exec(trimmed)
  if (atParen) return { isCond: true, alwaysTrue: true, rest: atParen[1] ?? '' }
  const atColon = /^if\s+(?:True|1)\s*:\s*(.*)$/.exec(trimmed)
  if (atColon) return { isCond: true, alwaysTrue: true, rest: atColon[1] ?? '' }
  const kwMatch = /^(?:else\s+if|if|elif|unless|while|for|switch|catch|except|when|case|else)\b/.exec(trimmed)
  if (!kwMatch) return { isCond: false, alwaysTrue: false, rest: trimmed }
  const kw = kwMatch[0]!
  let after = trimmed.slice(kw.length).trimStart()
  if (/^(?:else\s+if|if|unless|while|for|switch|catch|when)$/.test(kw) && after.startsWith('(')) {
    let depth = 0, idx = 0
    for (; idx < after.length; idx += 1) {
      if (after[idx] === '(') depth += 1
      else if (after[idx] === ')' && --depth === 0) { idx += 1; break }
    }
    return { isCond: true, alwaysTrue: false, rest: depth === 0 ? after.slice(idx).trimStart() : '' }
  }
  const colonIdx = /^(?:if|elif|unless|while|for|except|else|case)$/.test(kw) ? after.indexOf(':') : -1
  return { isCond: true, alwaysTrue: false, rest: colonIdx >= 0 ? after.slice(colonIdx + 1).trimStart() : after }
}

/** Detect unconditional caller-breaking blocks while respecting braces, braceless single/multiline `if`, and Python indentation. */
export function detectUnconditionalCallerBreak(diff: string): boolean {
  const hunkGroups: Array<Array<{ added: boolean; text: string }>> = []
  try {
    for (const fp of parseUnifiedDiff(diff, { allowEmpty: true })) {
      for (const h of fp.hunks) {
        const g = h.entries.filter(e => e.kind !== 'remove').map(e => ({ added: e.kind === 'add', text: e.text }))
        if (g.length) hunkGroups.push(g)
      }
    }
  } catch {
    const g: Array<{ added: boolean; text: string }> = []
    for (const raw of diff.replace(/\r\n/g, '\n').split('\n')) {
      if (raw.startsWith('+++ ') || raw.startsWith('--- ') || raw.startsWith('@@ ')) continue
      if (raw.startsWith('+')) g.push({ added: true, text: raw.slice(1) })
      else if (raw.startsWith(' ')) g.push({ added: false, text: raw.slice(1) })
    }
    if (g.length) hunkGroups.push(g)
  }

  for (const lines of hunkGroups) {
    if (!lines.some(l => l.added)) continue
    const braceFrames: Array<{ conditional: boolean }> = []
    const indentFrames: Array<{ indent: number; conditional: boolean }> = []
    let pendingBraceless = false, multiDepth = 0, multiAlwaysTrue = false

    for (const entry of lines) {
      const trimmed = entry.text.trim()
      if (!trimmed || /^(?:\/\/|#|\/\*|\*)/.test(trimmed)) continue
      const indent = measureIndent(entry.text)
      const leadingCloses = (trimmed.match(/^\}+/) ?? [''])[0].length
      for (let i = 0; i < leadingCloses; i += 1) braceFrames.pop()
      while (indentFrames.length > 0 && indent <= indentFrames[indentFrames.length - 1]!.indent) indentFrames.pop()

      if (multiDepth > 0) {
        for (const ch of trimmed) { if (ch === '(') multiDepth += 1; else if (ch === ')') multiDepth = Math.max(0, multiDepth - 1) }
        if (multiDepth === 0) {
          const opens = (trimmed.match(/\{/g) ?? []).length, closes = (trimmed.match(/\}/g) ?? []).length - leadingCloses
          if (opens > 0) { for (let i = 0; i < opens; i += 1) braceFrames.push({ conditional: !multiAlwaysTrue }); for (let i = 0; i < Math.max(0, closes); i += 1) braceFrames.pop(); pendingBraceless = false }
          else if (trimmed.endsWith(':')) { indentFrames.push({ indent, conditional: !multiAlwaysTrue }); pendingBraceless = false }
          else pendingBraceless = !multiAlwaysTrue
          multiAlwaysTrue = false
        }
        continue
      }

      const cond = stripLeadingConditionalHeader(trimmed)
      const inCond = braceFrames.some(f => f.conditional) || indentFrames.some(f => f.conditional) || pendingBraceless
      if (entry.added && !inCond && (
        (cond.isCond && cond.alwaysTrue && cond.rest && BLOCKING_STATEMENT_RE.test(cond.rest))
        || (!cond.isCond && BLOCKING_STATEMENT_RE.test(trimmed))
      )) return true

      const opens = (trimmed.match(/\{/g) ?? []).length, closes = (trimmed.match(/\}/g) ?? []).length - leadingCloses
      if (cond.isCond) {
        const pOpens = (trimmed.match(/\(/g) ?? []).length, pCloses = (trimmed.match(/\)/g) ?? []).length
        if (pOpens > pCloses && !trimmed.includes('{') && !trimmed.endsWith(':')) {
          multiDepth = pOpens - pCloses; multiAlwaysTrue = cond.alwaysTrue; pendingBraceless = false
        } else if (opens > 0) {
          for (let i = 0; i < opens; i += 1) braceFrames.push({ conditional: !cond.alwaysTrue })
          for (let i = 0; i < Math.max(0, closes); i += 1) braceFrames.pop()
          pendingBraceless = false
        } else if (trimmed.endsWith(':')) {
          indentFrames.push({ indent, conditional: !cond.alwaysTrue }); pendingBraceless = false
        } else {
          pendingBraceless = !cond.rest && !cond.alwaysTrue
        }
      } else {
        for (let i = 0; i < opens; i += 1) braceFrames.push({ conditional: false })
        for (let i = 0; i < Math.max(0, closes); i += 1) braceFrames.pop()
        if (trimmed.endsWith(':') && /^(?:def|async\s+def|class|try|finally|with)\b/.test(trimmed)) indentFrames.push({ indent, conditional: false })
        pendingBraceless = false
      }
    }
  }
  return false
}

const HARDCODED_SECRET_LINE_RE = /(?:sk-or-v1-|sk-ant-|ghp_|github_pat_|-----BEGIN [A-Z ]*PRIVATE KEY-----)/
const DEBUG_ARTIFACT_LINE_RE = /(?:\b(?:console\.log\(['"]DEBUG|debugger;)|^(?:<{7}|={7}|>{7}))/
const OPERATOR_ENV_LINE_RE = /\bprocess\.env\.[A-Z0-9_]+/
const hasHardcodedSecretInDiff = (diff: string) => extractAddedDiffLines(diff).some(l => HARDCODED_SECRET_LINE_RE.test(l))
const hasDebugArtifactInDiff = (diff: string) => extractAddedDiffLines(diff).some(l => DEBUG_ARTIFACT_LINE_RE.test(l))
const hasOperatorEnvInDiff = (diff: string) => extractAddedDiffLines(diff).some(l => OPERATOR_ENV_LINE_RE.test(l))
const detectDeterministicCallerBreak = (a: PatchAuthorOutput) => detectUnconditionalCallerBreak(a.diff) || (!a.fixAfter.trim() && a.fixBefore.trim().length > 40)
const isGate1SyntaxPassing = (app: PatchApplicabilityResult) => app.applicable && !app.syntaxCheck.toolchainUnavailable && (!app.syntaxCheck.ran || app.syntaxCheck.passed)

function deterministicOfflineReview(authorOutput: PatchAuthorOutput, applicability: PatchApplicabilityResult): PatchReviewOutput {
  const primaryLoc = authorOutput.codeLocations[0]
  const enforcingLocation = primaryLoc ? `${primaryLoc.file}:${primaryLoc.startLine}` : undefined
  const gate1Passed = isGate1SyntaxPassing(applicability)
  const diffHasSubstantiveChange = authorOutput.fixBefore.trim() !== authorOutput.fixAfter.trim() && applicability.hasSubstantiveDiffChange && applicability.citedFileModified && applicability.fixAppliedToCitedFile
  const gate2Passed = Boolean(enforcingLocation && /^[^:\s]+:\d+$/.test(enforcingLocation) && diffHasSubstantiveChange)
  const uncovered = authorOutput.coverageInventory.filter(i => (i.role === 'sibling_route' || i.role === 'sibling_writer') && !i.coveredByPatch)
  const gate3Passed = uncovered.length === 0
  const breaks = detectDeterministicCallerBreak(authorOutput)
  const callerCompatibility: CallerCompatibility = breaks ? 'breaks_callers' : hasOperatorEnvInDiff(authorOutput.diff) ? 'needs_operator_step' : 'attacker_only'
  const gate4Passed = callerCompatibility !== 'breaks_callers'
  const hasSecret = hasHardcodedSecretInDiff(authorOutput.diff), hasDebug = hasDebugArtifactInDiff(authorOutput.diff)
  const gate5Passed = !hasSecret && !hasDebug && applicability.filesModified.length <= 12

  const gates: PatchGateResult[] = [
    { gate: 1, name: 'applicability', passed: gate1Passed, detail: gate1Passed ? `Diff applied cleanly to ${applicability.filesModified.join(', ')}${applicability.syntaxCheck.ran ? ' and passed offline syntax check.' : '.'}` : (applicability.error || 'Patch failed applicability or syntax check.') },
    { gate: 2, name: 'security_closure', passed: gate2Passed, enforcingLocation, detail: gate2Passed ? `Security control enforced at ${enforcingLocation}.` : (!applicability.citedFileModified ? `Patch diff does not modify the cited enforcing file (${primaryLoc?.file ?? 'unknown'}).` : !applicability.fixAppliedToCitedFile ? `Patch diff does not apply fixBefore -> fixAfter in ${primaryLoc?.file ?? 'cited file'}.` : 'Patch lacks a concrete enforcing file:line location or substantive fix.') },
    { gate: 3, name: 'sibling_coverage', passed: gate3Passed, detail: gate3Passed ? `All ${authorOutput.coverageInventory.length} inventoried sibling/primary handlers covered.` : `Uncovered sibling handler(s): ${uncovered.map(s => `${s.file}:${s.symbol}`).join(', ')}.` },
    { gate: 4, name: 'caller_compatibility', passed: gate4Passed, detail: callerCompatibility === 'breaks_callers' ? 'Patch unconditionally blocks or removes legitimate caller behavior; automatically withheld.' : callerCompatibility === 'needs_operator_step' ? 'Patch requires an operator configuration/env step but preserves legitimate callers.' : 'Patch refuses attacker input while preserving legitimate callers.' },
    { gate: 5, name: 'repo_conventions', passed: gate5Passed, detail: hasSecret ? 'Patch introduces hardcoded credentials/secret material.' : hasDebug ? 'Patch introduces debug artifacts.' : 'Patch is minimal and conforms to repository conventions.' },
    { gate: 6, name: 'dynamic_retest', passed: false, detail: 'Dynamic retest unverified (skipped unless an authorized local-lab retest with a baseline caller is available).' },
  ]
  const status: PatchStatus = callerCompatibility === 'breaks_callers' ? 'withheld' : (gate1Passed && gate2Passed && gate3Passed && gate4Passed && gate5Passed ? 'approved' : 'rejected')
  return { approved: status === 'approved', status, callerCompatibility, gates, enforcingLocation, reviewNotes: gates.map(g => `Gate ${g.gate} (${g.name}): ${g.passed ? 'PASS' : 'FAIL'} — ${g.detail}`).join('\n') }
}

export async function runPatchReviewer(params: {
  finding: Finding & { codeLocations?: PatchCodeLocation[] }; repo: string; reposDir: string
  authorOutput: PatchAuthorOutput; precomputedApplicability?: PatchApplicabilityResult
  backend?: WorkerBackend; reviewerLlmCall?: PatchLlmCall; modelProfiles?: readonly ResolvedModelProfile[]
  signal?: AbortSignal; secrets?: readonly NamedSecret[]; onUsage?: UsageCallback; runId?: string
}): Promise<PatchReviewOutput> {
  const repoRoot = validateRepoPath(params.reposDir, params.repo)
  const applicability = params.precomputedApplicability ?? params.authorOutput.applicability
    ?? await verifyPatchApplicability({ repoRoot, repo: params.repo, reposDir: params.reposDir, diff: params.authorOutput.diff, fixBefore: params.authorOutput.fixBefore, fixAfter: params.authorOutput.fixAfter, codeLocations: params.authorOutput.codeLocations, backend: params.backend, signal: params.signal, ...(params.runId ? { runId: params.runId } : {}) })

  const reviewerCall = params.reviewerLlmCall
    ?? (params.modelProfiles?.length ? makeFreshProviderCall(params.modelProfiles, 'patch-reviewer', { signal: params.signal, secrets: params.secrets, onUsage: params.onUsage }) : undefined)
  if (!reviewerCall) return deterministicOfflineReview(params.authorOutput, applicability)

  const rangesByFile = new Map<string, Array<{ startLine: number; endLine?: number }>>()
  const addRange = (file: string, startLine: number, endLine?: number) => {
    const k = normalizeRepoRelPath(file)
    if (k) rangesByFile.set(k, [...(rangesByFile.get(k) ?? []), { startLine, ...(endLine !== undefined ? { endLine } : {}) }])
  }
  for (const loc of params.authorOutput.codeLocations) addRange(loc.file, loc.startLine, loc.endLine)
  for (const item of params.authorOutput.coverageInventory) addRange(item.file, item.line ?? 1)
  try {
    for (const fp of parseUnifiedDiff(params.authorOutput.diff, { allowEmpty: true })) {
      for (const h of fp.hunks) addRange(fp.normalizedPath, Math.max(1, h.oldStart), Math.max(1, h.oldStart + h.oldCount))
    }
  } catch { /* reflected in applicability */ }

  const fileContext = [...rangesByFile.entries()].map(([file, ranges]) => extractFocusedFileContext(repoRoot, file, ranges))
  const siblingHints = collectSiblingHints(repoRoot, new Set(rangesByFile.keys()), [...params.authorOutput.coverageInventory.map(c => c.symbol), ...params.authorOutput.codeLocations.map(l => l.label ?? '')])

  const systemPrompt = [
    'You are Kovo’s independent air-gapped Patch Reviewer (Stage 2).',
    'You have ZERO shared context with the patch author. Independently verify the proposed diff against 5 static gates (Gate 6 dynamic retest runs separately):',
    '1. applicability: Does fixBefore match verbatim, does the diff apply cleanly, and does offline syntax/typecheck pass?',
    '2. security_closure: Does the patch close the vulnerability? Quote the EXACT enforcing file:line.',
    '3. sibling_coverage: Are all sibling routes/handlers/writers sharing the same invariant covered?',
    '4. caller_compatibility: Classify strictly as "attacker_only", "needs_operator_step", or "breaks_callers". Any patch that breaks legitimate callers MUST be classified "breaks_callers" and rejected/withheld.',
    '5. repo_conventions: Is the patch minimal, clean, idiomatic, and free of hardcoded secrets or debug artifacts?',
    'Return STRICT JSON ONLY with keys: { approved, callerCompatibility, enforcingLocation, gates: { applicability, security_closure, sibling_coverage, caller_compatibility, repo_conventions }, reviewNotes }.',
  ].join('\n')
  const userPrompt = JSON.stringify({
    finding: { title: params.finding.title, cwe: params.finding.cwe, category: params.finding.category, severity: params.finding.severity, origin: params.finding.origin, reason: params.finding.reason, impact: params.finding.impact },
    proposedPatch: { repo: params.repo, diff: params.authorOutput.diff, fixBefore: params.authorOutput.fixBefore, fixAfter: params.authorOutput.fixAfter, coverageInventory: params.authorOutput.coverageInventory, applicabilityCheck: applicability },
    repoFiles: fileContext,
    ...(siblingHints.length > 0 ? { siblingHints } : {}),
  }, null, 2)

  try {
    const raw = await reviewerCall({ systemPrompt, userPrompt })
    if (typeof raw !== 'string' || !raw.trim()) throw new Error('Empty response from patch reviewer.')
    const parsed = reviewerOutputSchema.parse(extractJsonBlock(raw))

    const gate1Passed = isGate1SyntaxPassing(applicability) && parsed.gates.applicability.passed
    const enforcingLocation = parsed.gates.security_closure.enforcingLocation || parsed.enforcingLocation
    const validLoc = Boolean(enforcingLocation && /^[^:\s]+:\d+$/.test(enforcingLocation.trim()))
    const enforcingFile = validLoc ? normalizeRepoRelPath(enforcingLocation!.trim().split(':')[0]!) : null
    const touched = Boolean(enforcingFile && new Set(applicability.filesModified.map(normalizeRepoRelPath)).has(enforcingFile))
    const gate2Passed = parsed.gates.security_closure.passed && validLoc && touched && applicability.hasSubstantiveDiffChange && applicability.fixAppliedToCitedFile
    const gate3Passed = parsed.gates.sibling_coverage.passed
    const detBreaks = detectDeterministicCallerBreak(params.authorOutput)
    const callerCompatibility: CallerCompatibility = detBreaks ? 'breaks_callers' : parsed.callerCompatibility
    const gate4Passed = callerCompatibility !== 'breaks_callers' && parsed.gates.caller_compatibility.passed
    const gate5Passed = parsed.gates.repo_conventions.passed && !hasHardcodedSecretInDiff(params.authorOutput.diff)

    const gate2Detail = !validLoc ? `${parsed.gates.security_closure.detail} (Missing exact file:line citation.)`
      : !touched ? `${parsed.gates.security_closure.detail} (Cited file "${enforcingFile}" was not modified by the diff.)`
        : !applicability.hasSubstantiveDiffChange || !applicability.fixAppliedToCitedFile ? `${parsed.gates.security_closure.detail} (Diff did not apply a substantive fixBefore -> fixAfter change to the cited file.)`
          : parsed.gates.security_closure.detail

    const gates: PatchGateResult[] = [
      { gate: 1, name: 'applicability', passed: gate1Passed, detail: gate1Passed ? parsed.gates.applicability.detail : (applicability.error || parsed.gates.applicability.detail) },
      { gate: 2, name: 'security_closure', passed: gate2Passed, enforcingLocation, detail: gate2Detail },
      { gate: 3, name: 'sibling_coverage', passed: gate3Passed, detail: parsed.gates.sibling_coverage.detail },
      { gate: 4, name: 'caller_compatibility', passed: gate4Passed, detail: detBreaks ? `Automatically withheld (deterministic breaks_callers pattern matched; overriding LLM reviewer): ${parsed.gates.caller_compatibility.detail}` : callerCompatibility === 'breaks_callers' ? `Automatically withheld (breaks_callers): ${parsed.gates.caller_compatibility.detail}` : parsed.gates.caller_compatibility.detail },
      { gate: 5, name: 'repo_conventions', passed: gate5Passed, detail: parsed.gates.repo_conventions.detail },
      { gate: 6, name: 'dynamic_retest', passed: false, detail: 'Dynamic retest unverified (pending optional local-lab retest with baseline caller).' },
    ]
    const status: PatchStatus = callerCompatibility === 'breaks_callers' ? 'withheld' : (parsed.approved && gate1Passed && gate2Passed && gate3Passed && gate4Passed && gate5Passed ? 'approved' : 'rejected')
    return { approved: status === 'approved', status, callerCompatibility, gates, enforcingLocation, reviewNotes: redact(parsed.reviewNotes, params.secrets) }
  } catch (err) {
    const reason = redact(err instanceof Error ? err.message : String(err), params.secrets).slice(0, 300)
    const detBreaks = detectDeterministicCallerBreak(params.authorOutput)
    const callerCompatibility: CallerCompatibility = detBreaks ? 'breaks_callers' : 'attacker_only'
    const status: PatchStatus = detBreaks ? 'withheld' : 'rejected'
    const gate1Passed = isGate1SyntaxPassing(applicability)
    const gates: PatchGateResult[] = [
      { gate: 1, name: 'applicability', passed: gate1Passed, detail: gate1Passed ? `Diff applied cleanly to ${applicability.filesModified.join(', ')}.` : (applicability.error || 'Patch failed applicability or syntax check.') },
      { gate: 2, name: 'security_closure', passed: false, detail: `Fail-closed: automated patch reviewer error (${reason}); security closure unverified.` },
      { gate: 3, name: 'sibling_coverage', passed: false, detail: 'Fail-closed: automated patch reviewer unavailable or returned an invalid verdict.' },
      { gate: 4, name: 'caller_compatibility', passed: false, detail: detBreaks ? 'Automatically withheld (deterministic breaks_callers pattern matched while reviewer failed closed).' : 'Fail-closed: caller compatibility unverified due to reviewer error.' },
      { gate: 5, name: 'repo_conventions', passed: false, detail: 'Fail-closed: repository conventions unverified due to reviewer error.' },
      { gate: 6, name: 'dynamic_retest', passed: false, detail: 'Dynamic retest skipped because patch review failed closed.' },
    ]
    return { approved: false, status, callerCompatibility, gates, reviewNotes: redact(`Patch review failed closed (${status}): reviewer error or invalid response — ${reason}`, params.secrets) }
  }
}

// ============================================================================
// Gate-6 Baseline Synthesis, H-5 Envelope Trust & Rollback Consistency
// ============================================================================

const SAFE_BASELINE_METHODS = new Set(['GET', 'HEAD'])
const STRIPPED_BASELINE_HEADERS = new Set(['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'connection', 'transfer-encoding'])
const SUSPICIOUS_BASELINE_PATH_RE = /(?:\{\{|[\r\n\0'"<>`]|(?:^|[/?&=])(?:\.\.\/|\.\.\\)|%27|%22|%3c|%3e|union\s+select|pg_sleep|sleep\s*\(|waitfor\s+delay|\bor\s+1\s*=\s*1\b|--\s*$)/i

function sanitizeBaselineHeaders(headers: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!headers) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    if (!STRIPPED_BASELINE_HEADERS.has(k.toLowerCase()) && typeof v === 'string' && !/[\r\n\0]/.test(v)) out[k] = v
  }
  return Object.keys(out).length > 0 ? out : undefined
}

const isSafeBaselinePath = (p: unknown): p is string =>
  typeof p === 'string' && p.startsWith('/') && !p.startsWith('//') && p.length <= 2048 && !SUSPICIOUS_BASELINE_PATH_RE.test(p)

function buildSafeBaselineCandidate(input: { origin?: unknown; method?: unknown; pathAndQuery?: unknown; persona?: unknown; headers?: Record<string, string>; grant?: Grant }): BrokerHttpRequest | null {
  const origin = typeof input.origin === 'string' ? input.origin.trim() : ''
  const method = typeof input.method === 'string' ? input.method.trim().toUpperCase() : 'GET'
  if (!origin || !SAFE_BASELINE_METHODS.has(method) || !isSafeBaselinePath(input.pathAndQuery)) return null
  if (input.grant && !input.grant.canRead(origin)) return null
  const persona = typeof input.persona === 'string' && input.persona.trim() ? input.persona.trim() : undefined
  const headers = sanitizeBaselineHeaders(input.headers)
  return { origin, method: method as BrokerHttpRequest['method'], pathAndQuery: input.pathAndQuery, ...(persona ? { persona } : {}), ...(headers ? { headers } : {}) }
}

const routePathOnly = (pq: string | undefined): string | null => {
  if (!pq) return null
  const base = (pq.includes('?') ? pq.slice(0, pq.indexOf('?')) : pq).trim()
  return base.startsWith('/') ? base : null
}

function inferSpecRouteHint(spec: DeclarativeReplaySpec, finding?: Finding): string | null {
  if (typeof spec.recipe?.args?.pathAndQuery === 'string') return routePathOnly(spec.recipe.args.pathAndQuery)
  if ('pathAndQuery' in spec && typeof spec.pathAndQuery === 'string') return routePathOnly(spec.pathAndQuery)
  if ('controlPath' in spec && typeof spec.controlPath === 'string') return routePathOnly(spec.controlPath)
  if ('steps' in spec && Array.isArray(spec.steps)) {
    const st = spec.steps.find(s => 'request' in s ? Boolean(s.request?.pathAndQuery) : Boolean(s.pathAndQuery))
    if (st) return routePathOnly('request' in st ? st.request.pathAndQuery : st.pathAndQuery)
  }
  return routePathOnly((finding as { endpoint?: string } | undefined)?.endpoint)
}

function pickBestExchangeBaseline(exchanges: readonly BrokerExchange[], specOrigin: string, routeHint: string | null, grant?: Grant): BrokerHttpRequest | null {
  let best: { req: BrokerHttpRequest; score: number } | null = null
  for (const ex of exchanges) {
    if (ex.status < 200 || ex.status >= 300) continue
    const req = buildSafeBaselineCandidate({ origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, persona: ex.personaHandle ?? undefined, grant })
    if (!req) continue
    const exPath = routePathOnly(ex.pathAndQuery)
    const hintBase = routeHint ? routeHint.split('/').slice(0, 3).join('/') : ''
    const score = (ex.origin === specOrigin ? 20 : 0) + (ex.personaHandle ? 30 : 0) + (ex.method.toUpperCase() === 'GET' ? 5 : 0)
      + (routeHint && exPath ? (exPath === routeHint ? 50 : hintBase.length > 1 && exPath.startsWith(hintBase) ? 25 : 0) : 0)
    if (!best || score > best.score) best = { req, score }
  }
  return best?.req ?? null
}

function synthesizeFromRecipe(spec: DeclarativeReplaySpec, grant?: Grant): { caller: BrokerHttpRequest; expectStatus: number[] } | null {
  if (!spec.recipe) return null
  const args = spec.recipe.args as Record<string, unknown>
  const origin = (typeof args.origin === 'string' && args.origin) || spec.origin
  const actorOf = (o: unknown) => o && typeof o === 'object' && typeof (o as { handle?: unknown }).handle === 'string' ? (o as { handle: string }).handle : undefined
  const baseH = args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers) ? (args.headers as Record<string, string>) : undefined
  const tryReq = (method: unknown, pathAndQuery: unknown, persona?: string, headers?: Record<string, string>, expectStatus = [200, 201, 202, 204]) => {
    const caller = buildSafeBaselineCandidate({ origin, method, pathAndQuery, persona, headers, grant })
    return caller ? { caller, expectStatus } : null
  }
  switch (spec.recipe.recipeId) {
    case 'access_boundary':
    case 'disclosure':
      return tryReq(args.method ?? 'GET', args.baselinePathAndQuery ?? args.pathAndQuery, actorOf(args.owner), baseH)
        ?? (typeof args.baselinePathAndQuery === 'string' ? tryReq('GET', args.baselinePathAndQuery, actorOf(args.owner), baseH) : null)
    case 'persisted_mutation':
      return tryReq(args.readbackMethod ?? args.baselineMethod ?? 'GET', args.readbackPathAndQuery ?? args.baselinePathAndQuery, actorOf(args.readbackActor) ?? actorOf(args.actor), baseH)
    case 'boolean_or_timing': {
      const ctrl = args.controlRequest as { pathAndQuery?: unknown; headers?: Record<string, string> } | undefined
      return tryReq(args.method ?? 'GET', ctrl?.pathAndQuery ?? args.controlPathAndQuery ?? args.pathAndQuery, actorOf(args.actor), ctrl?.headers ?? baseH)
        ?? (typeof args.primePath === 'string' ? tryReq('GET', args.primePath, actorOf(args.actor)) : null)
    }
    case 'conserved_balance': {
      const rb = args.readback as { method?: unknown; pathAndQuery?: unknown; actor?: unknown; headers?: Record<string, string> } | undefined
      return rb ? tryReq(rb.method ?? 'GET', rb.pathAndQuery, actorOf(rb.actor) ?? actorOf(args.actor), rb.headers) : null
    }
    case 'redirect':
      return tryReq(args.method ?? 'GET', args.controlPathAndQuery ?? args.pathAndQuery, actorOf(args.actor), baseH, [200, 201, 202, 204, 301, 302, 303, 307, 308])
    case 'browser_sink': {
      const ctrl = Array.isArray(args.steps) ? (args.steps as Array<{ role?: string; pathAndQuery?: string; persona?: string }>).find(s => s.role === 'control' && typeof s.pathAndQuery === 'string') : undefined
      return tryReq('GET', ctrl?.pathAndQuery ?? args.pathAndQuery, ctrl?.persona ?? actorOf(args.actor))
    }
    case 'injection_fingerprint':
    case 'oob_callback':
      return tryReq(args.method ?? 'GET', args.pathAndQuery, actorOf(args.actor), baseH)
    case 'race_burst': {
      for (const st of Array.isArray(args.setupSteps) ? (args.setupSteps as Array<{ method?: string; pathAndQuery?: string; actor?: unknown; headers?: Record<string, string> }>) : []) {
        const hit = tryReq(st.method, st.pathAndQuery, actorOf(st.actor) ?? actorOf(args.actor), st.headers)
        if (hit) return hit
      }
      return tryReq(args.method, args.pathAndQuery, actorOf(args.actor), baseH)
    }
    default: return null
  }
}

function synthesizeFromStep(step: ReplayStep | undefined, grant?: Grant): BrokerHttpRequest | null {
  if (!step || step.request.authMutation) return null
  return buildSafeBaselineCandidate({ origin: step.request.origin, method: step.request.method, pathAndQuery: step.request.pathAndQuery, persona: step.request.persona, headers: step.request.headers, grant })
}

function synthesizeFromDeclarativeSpec(spec: DeclarativeReplaySpec, grant?: Grant): BrokerHttpRequest | null {
  switch (spec.kind) {
    case 'http_chain':
    case 'auth_protocol_proof':
      return synthesizeFromStep(spec.steps.find(s => s.role === 'control' && !s.request.authMutation), grant)
    case 'sql_boolean_diff':
    case 'sql_time_diff':
      return synthesizeFromStep(spec.controlStep, grant) ?? buildSafeBaselineCandidate({ origin: spec.targetOrigin, method: spec.method, pathAndQuery: spec.pathAndQuery, persona: spec.persona, headers: spec.headers, grant })
    case 'race_burst':
    case 'rce_proof':
    case 'upload_probe':
      return synthesizeFromStep(spec.controlStep, grant)
    case 'browser_dom':
      return buildSafeBaselineCandidate({ origin: spec.targetOrigin, method: 'GET', pathAndQuery: spec.controlPath, persona: spec.persona, grant })
    case 'browser_chain': {
      const c = spec.steps.find(s => s.role === 'control' && typeof s.pathAndQuery === 'string')
      return c ? buildSafeBaselineCandidate({ origin: c.origin, method: 'GET', pathAndQuery: c.pathAndQuery, persona: c.persona, grant }) : null
    }
    case 'cache_differential':
      return buildSafeBaselineCandidate({ origin: spec.targetOrigin, method: spec.method, pathAndQuery: spec.controlPath, persona: spec.controlPersona, grant })
    default: return null
  }
}

/** Derive Gate-6 `envelopeTrust` cleanly (H-5): explicit override > DB verification when replaySpecId claimed > host_persisted. */
export function deriveGate6EnvelopeTrust(
  lr: Pick<PatchLabRetestContext, 'envelopeTrust' | 'storage' | 'runId' | 'replaySpecId'>,
  finding?: Pick<Finding, 'replaySpecId'>,
): 'host_persisted' | 'untrusted' {
  if (lr.envelopeTrust !== undefined) return lr.envelopeTrust
  const claimedSpecId = lr.replaySpecId ?? finding?.replaySpecId ?? undefined
  if (lr.storage && claimedSpecId) {
    try { return lr.storage.getReplaySpec(lr.runId, claimedSpecId) ? 'host_persisted' : 'untrusted' } catch { return 'untrusted' }
  }
  return 'host_persisted'
}

/** Synthesize a safe read-only/idempotent (`GET`/`HEAD`) baseline caller for Gate 6 across all proof kinds. */
export function synthesizeGate6BaselineCaller(params: {
  explicitBaselineCaller?: BrokerHttpRequest; explicitExpectStatus?: number[]
  replaySpec: DeclarativeReplaySpec; finding?: Finding; storage?: Store; runId?: string; grant?: Grant
}): SynthesizedBaselineCaller | null {
  const defaultStatuses = params.explicitExpectStatus ?? [200, 201, 202, 204]
  if (params.explicitBaselineCaller) return { caller: params.explicitBaselineCaller, expectStatus: defaultStatuses, source: 'explicit' }
  const specOrigin = params.replaySpec.origin || params.finding?.origin || ''
  const routeHint = inferSpecRouteHint(params.replaySpec, params.finding)

  if (params.storage && params.runId) {
    const citedIds = new Set<string>([...(params.replaySpec.agentScript?.exchangeIds ?? []), ...(params.finding?.exchangeIds ?? [])])
    if (params.finding?.id) {
      try {
        const agentProof = params.storage.agentProofForFinding(params.runId, params.finding.id)
        for (const id of agentProof?.receipt?.receipt?.exchangeIds ?? []) citedIds.add(id)
      } catch { /* optional */ }
    }
    const citedExchanges: BrokerExchange[] = []
    for (const id of citedIds) {
      try { citedExchanges.push(params.storage.getExchange(params.runId, id)) } catch { /* pruned */ }
    }
    const picked = pickBestExchangeBaseline(citedExchanges, specOrigin, routeHint, params.grant)
    if (picked) return { caller: picked, expectStatus: defaultStatuses, source: 'receipt_exchange' }
  }

  const fromRecipe = synthesizeFromRecipe(params.replaySpec, params.grant)
  if (fromRecipe) return { caller: fromRecipe.caller, expectStatus: params.explicitExpectStatus ?? fromRecipe.expectStatus, source: 'recipe_control' }

  const fromSpec = synthesizeFromDeclarativeSpec(params.replaySpec, params.grant)
  if (fromSpec) return { caller: fromSpec, expectStatus: defaultStatuses, source: 'spec_control' }

  if (params.storage && params.runId && specOrigin) {
    try {
      const picked = pickBestExchangeBaseline(params.storage.searchExchanges(params.runId, '', { origin: specOrigin, limit: 100 }), specOrigin, routeHint, params.grant)
      if (picked) return { caller: picked, expectStatus: defaultStatuses, source: 'phase0_exchange' }
    } catch { /* fail closed */ }
  }
  return null
}

const gate6RunLocks = new Map<string, Promise<void>>()

async function withGate6RunLock<T>(runId: string, fn: () => Promise<T>): Promise<T> {
  const prev = gate6RunLocks.get(runId) ?? Promise.resolve()
  let release!: () => void
  const gate = new Promise<void>(r => { release = r })
  const tail = prev.then(() => gate, () => gate)
  gate6RunLocks.set(runId, tail)
  await prev.catch(() => undefined)
  try { return await fn() } finally {
    release()
    if (gate6RunLocks.get(runId) === tail) gate6RunLocks.delete(runId)
  }
}

export async function generateAndReviewPatch(params: PatchWorkflowParams): Promise<PatchProposalResult> {
  const now = Date.now(), proposalId = randomUUID()
  const authorOutput = await runPatchAuthor(params)
  const review = await runPatchReviewer({
    finding: params.finding, repo: params.repo, reposDir: params.reposDir, authorOutput,
    precomputedApplicability: authorOutput.applicability, backend: params.backend,
    reviewerLlmCall: params.reviewerLlmCall, modelProfiles: params.modelProfiles,
    signal: params.signal, secrets: params.secrets, onUsage: params.onUsage, runId: params.runId,
  })

  let finalStatus: PatchStatus = review.status
  let dynamicRetestVerdict: DynamicRetestVerdict = 'skipped'
  let dynamicRetestSummary: string | undefined
  let patchBrokeHopId: string | null | undefined
  let compositeVerdict: CompositePatchRetestVerdict | null | undefined
  let compositeRetestProof: CompositePatchRetestProof | undefined
  let labRevision: string | undefined
  const gates = [...review.gates]

  if (params.labRetest && finalStatus === 'approved') {
    const lr = params.labRetest
    await withGate6RunLock(lr.runId, async () => {
      const sanitizedRepoDir = lr.sanitizedRepoDir ?? lr.labRunner?.supervisor?.getActiveRun?.(lr.runId)?.handle?.sanitizedRepoDir
      let scratchDir: string | null = null, backupDir: string | null = null, rebuildSucceeded = false
      let touchedPaths: string[] = [], rollbackError: string | null = null

      try {
        try { touchedPaths = parseUnifiedDiff(authorOutput.diff).map(fp => fp.normalizedPath) }
        catch { touchedPaths = authorOutput.applicability?.filesModified ?? [] }

        const resolvedComposite = resolvePersistedCompositeProofForGate6(lr, params.finding)
        const gate6Trust = deriveGate6EnvelopeTrust(lr, params.finding)

        if (resolvedComposite) {
          labRevision = lr.labRevision ?? `lab:${lr.runId}:${sha256Hex(authorOutput.diff).slice(0, 12)}`
          if (gate6Trust === 'untrusted') {
            dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
            compositeVerdict = 'inconclusive'; patchBrokeHopId = null
            dynamicRetestSummary = 'Dynamic composite fix retest withheld (H-5): untrusted replay envelope cannot be verified as fixed.'
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
          } else {
            const sharedBrokerCtx: BrokerCompositeReplayContext = {
              broker: lr.broker,
              grant: lr.grant,
              storage: lr.storage,
              runId: lr.runId,
              assignmentId: lr.assignmentId,
              findingId: params.finding.id,
              replaySpecId: resolvedComposite.replaySpecId,
              replaySpec: lr.replaySpec,
              hopActors: resolvedComposite.hopActors,
              browser: lr.browser,
              canaryBroker: lr.canaryBroker,
              factLog: lr.factLog,
              labRevision,
              // R4-H-10: Gate-6 candidate-patch trials MUST NEVER write finding-level retest_runs
              // or overwrite replay_specs.proof_receipt.
              persistRetest: false,
            }

            // R4-H-9: Mandatory unpatched reproduction control BEFORE applying the candidate patch.
            // Accept "blocked" as "fixed" ONLY after the same runner proves it reproduces the chain
            // on the pre-patch baseline lab (or an authoritative verified pre-patch proof is supplied).
            let prePatchProof: CompositePatchRetestProof | null = null
            if (
              lr.prePatchReproductionProof
              && lr.prePatchReproductionProof.verdict === 'still_vulnerable'
              && lr.prePatchReproductionProof.chainId === resolvedComposite.receipt.chainId
              && hasValidCompositeProofDigest(lr.prePatchReproductionProof)
            ) {
              prePatchProof = lr.prePatchReproductionProof
            } else {
              prePatchProof = await retestCompositeChainPatch({
                receipt: resolvedComposite.receipt,
                ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
                brokerContext: sharedBrokerCtx,
                ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
                prePatchControlRun: true,
                targetRevision: `pre-patch:${labRevision}`,
                secrets: params.secrets,
                signal: params.signal ?? AbortSignal.timeout(60_000),
              })
            }

            if (prePatchProof.verdict !== 'still_vulnerable') {
              const mappedVerdict: CompositePatchRetestVerdict = prePatchProof.verdict === 'precondition_changed'
                ? 'precondition_changed'
                : 'inconclusive'
              const controlSummary = mappedVerdict === 'precondition_changed'
                ? `Dynamic composite fix retest inconclusive (precondition_changed on unpatched control): ${prePatchProof.summary}`
                : `Dynamic composite fix retest inconclusive: pre-patch reproduction control failed to reproduce the chain on the unpatched lab (${prePatchProof.summary})`
              const baseProof: Omit<CompositePatchRetestProof, 'proofSha256'> = {
                schemaVersion: 1,
                retestId: randomUUID(),
                chainId: resolvedComposite.receipt.chainId,
                terminalVulnClass: resolvedComposite.receipt.terminalVulnClass,
                terminalHopId: resolvedComposite.receipt.terminalImpact.terminalHopId,
                verdict: mappedVerdict,
                patchClosed: false,
                patchBrokeHopId: null,
                brokeCausalEdge: null,
                brokeReason: null,
                benignPrefixHops: [],
                topoOrder: [...prePatchProof.topoOrder],
                hopResults: [...prePatchProof.hopResults],
                exchangeIds: [...prePatchProof.exchangeIds],
                summary: redact(controlSummary, params.secrets),
                ...(prePatchProof.compositeVerification ? { compositeVerification: prePatchProof.compositeVerification } : {}),
                targetRevision: labRevision,
                patchId: proposalId,
                testedAt: new Date().toISOString(),
              }
              compositeRetestProof = { ...baseProof, proofSha256: computeCompositeRetestProofDigest(baseProof) }
              dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
              compositeVerdict = mappedVerdict; patchBrokeHopId = null
              dynamicRetestSummary = controlSummary
              gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
              persistProposalGate6CompositeArtifact(lr, {
                patchId: proposalId,
                findingId: params.finding.id,
                replaySpecId: resolvedComposite.replaySpecId,
                labRevision,
                status: finalStatus,
                dynamicRetestVerdict,
                proof: compositeRetestProof,
                secrets: params.secrets,
              })
            } else {
              if (sanitizedRepoDir && existsSync(sanitizedRepoDir)) {
                scratchDir = mkdtempSync(join(tmpdir(), 'kovo-patch-gate6-work-'))
                copyRepoTreeWithoutSymlinks(sanitizedRepoDir, scratchDir)
                applyUnifiedDiffToDirectory(scratchDir, authorOutput.diff)
                backupDir = mkdtempSync(join(tmpdir(), 'kovo-patch-gate6-backup-'))
                copyRepoTreeWithoutSymlinks(sanitizedRepoDir, backupDir)
              }

              await lr.labRunner.rebuildWithPatch(lr.runId, authorOutput.diff, params.signal)
              rebuildSucceeded = true

              const proof = await retestCompositeChainPatch({
                receipt: resolvedComposite.receipt,
                ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
                brokerContext: sharedBrokerCtx,
                ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
                prePatchProof,
                requireUnpatchedControl: true,
                patchId: proposalId,
                targetRevision: labRevision,
                secrets: params.secrets,
                signal: params.signal ?? AbortSignal.timeout(60_000),
              })
              compositeRetestProof = proof
              compositeVerdict = proof.verdict
              patchBrokeHopId = proof.verdict === 'fixed' ? proof.patchBrokeHopId : null

              if (proof.verdict === 'fixed') {
                const resolvedBaseline = synthesizeGate6BaselineCaller({
                  explicitBaselineCaller: lr.baselineCaller, explicitExpectStatus: lr.baselineExpectStatus,
                  replaySpec: lr.replaySpec, finding: params.finding, storage: lr.storage, runId: lr.runId, grant: lr.grant,
                })
                let baselineStatus: number | null = null, baselineOk = false
                if (resolvedBaseline) {
                  try {
                    const baseline = await lr.broker.executeHttp(resolvedBaseline.caller, lr.grant, params.signal ?? AbortSignal.timeout(30_000))
                    baselineStatus = baseline.status
                    baselineOk = resolvedBaseline.expectStatus.includes(baseline.status)
                  } catch { baselineOk = false }
                }

                if (resolvedBaseline && baselineOk) {
                  dynamicRetestVerdict = 'fixed'
                  const tag = resolvedBaseline.source === 'explicit' ? '' : ` [${resolvedBaseline.source}]`
                  dynamicRetestSummary = `Zero-LLM dynamic composite fix retest confirmed reproduced → fixed at "${proof.patchBrokeHopId ?? 'unknown'}": ${proof.summary}; authorized baseline caller${tag} (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) still HTTP ${baselineStatus}`
                  gates[5] = { gate: 6, name: 'dynamic_retest', passed: true, detail: dynamicRetestSummary }
                } else if (resolvedBaseline && !baselineOk) {
                  dynamicRetestVerdict = 'skipped'; finalStatus = 'rejected'; patchBrokeHopId = null
                  dynamicRetestSummary = `Composite chain retest reports fixed at "${proof.patchBrokeHopId ?? 'unknown'}", but the authorized baseline caller (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) regressed (HTTP ${baselineStatus ?? 'error'}); patch breaks legitimate traffic.`
                  gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
                } else {
                  // R4-H-9: Never pass Gate 6 with no baseline caller just because a benign prefix hop exists.
                  dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'; patchBrokeHopId = null
                  dynamicRetestSummary = 'Composite chain retest reports fixed, but Gate 6 is unverified: no safe read-only/idempotent baseline caller could be resolved to prove legitimate traffic still works.'
                  gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
                }
              } else if (proof.verdict === 'still_vulnerable') {
                dynamicRetestVerdict = 'reproduced'; finalStatus = 'rejected'
                patchBrokeHopId = null
                dynamicRetestSummary = `Multi-hop composite chain still reproduced after patch rebuild: ${proof.summary}`
                gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
              } else if (proof.verdict === 'precondition_changed') {
                // Fail-closed invariant: precondition/environment drift MUST NEVER be marked 'fixed'.
                dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
                patchBrokeHopId = null
                dynamicRetestSummary = `Dynamic composite fix retest inconclusive (precondition_changed): ${proof.summary}`
                gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
              } else {
                dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
                patchBrokeHopId = null
                dynamicRetestSummary = `Dynamic composite fix retest inconclusive: ${proof.summary}`
                gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
              }

              persistProposalGate6CompositeArtifact(lr, {
                patchId: proposalId,
                findingId: params.finding.id,
                replaySpecId: resolvedComposite.replaySpecId,
                labRevision,
                status: finalStatus,
                dynamicRetestVerdict,
                proof,
                secrets: params.secrets,
              })
            }
          }
        } else {
          if (sanitizedRepoDir && existsSync(sanitizedRepoDir)) {
            scratchDir = mkdtempSync(join(tmpdir(), 'kovo-patch-gate6-work-'))
            copyRepoTreeWithoutSymlinks(sanitizedRepoDir, scratchDir)
            applyUnifiedDiffToDirectory(scratchDir, authorOutput.diff)
            backupDir = mkdtempSync(join(tmpdir(), 'kovo-patch-gate6-backup-'))
            copyRepoTreeWithoutSymlinks(sanitizedRepoDir, backupDir)
          }

          await lr.labRunner.rebuildWithPatch(lr.runId, authorOutput.diff, params.signal)
          rebuildSucceeded = true

          const retest = await retestReplaySpec({
            spec: lr.replaySpec, broker: lr.broker, browser: lr.browser, canaryBroker: lr.canaryBroker,
            backend: lr.backend, grant: lr.grant, signal: params.signal ?? AbortSignal.timeout(60_000),
            storage: lr.storage, runId: lr.runId, assignmentId: lr.assignmentId,
            envelopeTrust: gate6Trust,
          })

          const resolvedBaseline = synthesizeGate6BaselineCaller({
            explicitBaselineCaller: lr.baselineCaller, explicitExpectStatus: lr.baselineExpectStatus,
            replaySpec: lr.replaySpec, finding: params.finding, storage: lr.storage, runId: lr.runId, grant: lr.grant,
          })

          let baselineStatus: number | null = null, baselineOk = false
          if (resolvedBaseline) {
            try {
              const baseline = await lr.broker.executeHttp(resolvedBaseline.caller, lr.grant, params.signal ?? AbortSignal.timeout(30_000))
              baselineStatus = baseline.status
              baselineOk = resolvedBaseline.expectStatus.includes(baseline.status)
            } catch { baselineOk = false }
          }

          if (retest.verdict === 'fixed' && resolvedBaseline && baselineOk) {
            dynamicRetestVerdict = 'fixed'
            const tag = resolvedBaseline.source === 'explicit' ? '' : ` [${resolvedBaseline.source}]`
            dynamicRetestSummary = `Zero-LLM dynamic fix retest confirmed reproduced → fixed: ${retest.replay.outcome.observed}; authorized baseline caller${tag} (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) still HTTP ${baselineStatus}`
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: true, detail: dynamicRetestSummary }
          } else if (retest.verdict === 'fixed' && !resolvedBaseline) {
            dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
            dynamicRetestSummary = 'Exploit replay reports fixed, but Gate 6 is unverified: no safe read-only/idempotent baseline caller could be resolved to prove legitimate traffic still succeeds.'
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
          } else if (retest.verdict === 'fixed' && resolvedBaseline && !baselineOk) {
            dynamicRetestVerdict = 'skipped'; finalStatus = 'rejected'
            dynamicRetestSummary = `Exploit replay reports fixed, but the authorized baseline caller (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) regressed (HTTP ${baselineStatus ?? 'error'}); patch breaks legitimate traffic.`
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
          } else if (retest.verdict === 'reproduced') {
            dynamicRetestVerdict = 'reproduced'; finalStatus = 'rejected'
            dynamicRetestSummary = `Vulnerability still reproduced after patch rebuild: ${retest.replay.outcome.observed}`
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
          } else {
            dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
            dynamicRetestSummary = `Dynamic fix retest inconclusive: ${retest.replay.outcome.observed}`
            gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
          }
        }
      } catch (err) {
        dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
        dynamicRetestSummary = `Dynamic fix retest failed: ${err instanceof Error ? err.message : String(err)}`
        gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
      } finally {
        if (rebuildSucceeded) {
          let reverseOk = false, lastErr: unknown = null
          try {
            await lr.labRunner.rebuildWithPatch(lr.runId, invertUnifiedDiff(authorOutput.diff), AbortSignal.timeout(30_000))
            reverseOk = true
          } catch (err) { lastErr = err }

          const diskClean = !sanitizedRepoDir || !backupDir || workspaceMatchesBackupForPaths(sanitizedRepoDir, backupDir, touchedPaths)
          if ((!reverseOk || !diskClean) && sanitizedRepoDir && backupDir) {
            try {
              restoreWorkspaceSnapshot(sanitizedRepoDir, backupDir)
              const idDiff = buildIdentityDiffForDir(sanitizedRepoDir, touchedPaths)
              if (!idDiff) throw new Error('Could not construct identity diff to rebuild clean container after snapshot restore.')
              await lr.labRunner.rebuildWithPatch(lr.runId, idDiff, AbortSignal.timeout(30_000))
              reverseOk = true; lastErr = null
            } catch (recoveryErr) { reverseOk = false; lastErr = recoveryErr }
          }
          if (!reverseOk) {
            rollbackError = `Gate-6 rollback desync: failed to revert live container to pre-trial state (${lastErr instanceof Error ? lastErr.message : String(lastErr)})`
          }
        } else if (sanitizedRepoDir && backupDir) {
          try { restoreWorkspaceSnapshot(sanitizedRepoDir, backupDir) }
          catch (err) { rollbackError = `Gate-6 workspace snapshot restore failed (${err instanceof Error ? err.message : String(err)})` }
        }

        if (rollbackError) {
          dynamicRetestVerdict = 'skipped'; finalStatus = 'withheld'
          dynamicRetestSummary = dynamicRetestSummary ? `${dynamicRetestSummary}; ${rollbackError}` : rollbackError
          gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: dynamicRetestSummary }
        }
        if (scratchDir) { try { rmSync(scratchDir, { recursive: true, force: true }) } catch { /* ignore */ } }
        if (backupDir) { try { rmSync(backupDir, { recursive: true, force: true }) } catch { /* ignore */ } }
      }
    })
  } else if (params.labRetest && finalStatus !== 'approved') {
    gates[5] = { gate: 6, name: 'dynamic_retest', passed: false, detail: `Dynamic retest skipped because static review status was "${finalStatus}".` }
  }

  return {
    id: proposalId, runId: params.runId, findingId: params.finding.id, repo: params.repo,
    status: finalStatus, callerCompatibility: review.callerCompatibility,
    fixBefore: redact(authorOutput.fixBefore, params.secrets), fixAfter: redact(authorOutput.fixAfter, params.secrets),
    diff: redact(authorOutput.diff, params.secrets), codeLocations: authorOutput.codeLocations,
    coverageInventory: authorOutput.coverageInventory, gates,
    reviewNotes: redact([review.reviewNotes, ...(dynamicRetestSummary ? [`Dynamic retest (${dynamicRetestVerdict}): ${dynamicRetestSummary}`] : [])].join('\n'), params.secrets),
    dynamicRetestVerdict, dynamicRetestSummary: dynamicRetestSummary ? redact(dynamicRetestSummary, params.secrets) : undefined,
    ...(patchBrokeHopId !== undefined ? { patchBrokeHopId } : {}),
    ...(compositeVerdict !== undefined ? { compositeVerdict } : {}),
    ...(compositeRetestProof ? { compositeRetestProof } : {}),
    ...(labRevision ? { labRevision } : {}),
    createdAt: now, updatedAt: Date.now(),
  }
}

export const verifyCompositePatchRetestProofIntegrity = (proof: CompositePatchRetestProof): boolean =>
  hasValidCompositeProofDigest(proof)

export function summarizeCompositePatchClosure(proofs: readonly CompositePatchRetestProof[], threshold = 0.8): CompositePatchClosureSummary {
  let fixed = 0, stillVulnerable = 0, inconclusive = 0, preconditionChanged = 0
  for (const p of proofs) {
    if (p.verdict === 'fixed') fixed += 1
    else if (p.verdict === 'still_vulnerable') stillVulnerable += 1
    else if (p.verdict === 'precondition_changed') preconditionChanged += 1
    else inconclusive += 1
  }
  const total = proofs.length, closureRate = total > 0 ? fixed / total : 0
  return { total, fixed, stillVulnerable, inconclusive, preconditionChanged, closureRate, meetsM4ClosureGate: total > 0 && closureRate >= threshold }
}

function entryHasToken(e: HostTranscriptEntry, tok: string, withHdrs: boolean): boolean {
  if (e.entityId === tok || e.correlationIds?.includes(tok) || (withHdrs && e.carrierText?.includes(tok))) return true
  const path = e.step.pathAndQuery ?? e.step.route ?? ''
  if (path && new RegExp(`(?:^|[/=?&])${tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[/&?#])`).test(path)) return true
  const leaves = new Set<string>(); collectLeafTokens(e.step.requestJson, leaves); collectLeafTokens(e.step.json, leaves)
  if (withHdrs) { collectHdrTokens(e.step.requestHeaders, leaves); collectHdrTokens(e.step.responseHeaders, leaves) }
  return withHdrs ? [...leaves].some(l => l === tok || l.includes(tok)) : leaves.has(tok)
}

const ROUTE_DRIFT_MARKERS = [
  'cannot get ', 'cannot post ', 'cannot put ', 'cannot patch ', 'cannot delete ',
  'route_not_found', 'endpoint_moved', 'schema_changed', 'fixture_missing',
  'unknown_route', 'no route matched', 'not_implemented', 'api_version_unsupported', 'deprecated_endpoint',
] as const
const SCHEMA_DRIFT_400_MARKERS = [
  'schema_changed', 'api_version_unsupported', 'deprecated_endpoint', 'unknown_field', 'missing_required_field',
] as const
const AUTH_DENIAL_MARKERS = [
  'forbidden', 'unauthorized', 'access denied', 'permission', 'not allowed', 'auth_required', 'invalid_token',
] as const

function buildActorDescriptor(grant: Grant, personaHandle: string | null): ImpactStep['actor'] {
  if (personaHandle) {
    const persona = grant.personas?.get(personaHandle)
    if (persona) {
      const identity = resolvePersonaIdentity({
        roleLabel: persona.roleLabel,
        tenantRef: persona.tenantRef ?? null,
        privilege: persona.privilege ?? null,
        handle: persona.handle,
      })
      return {
        handle: persona.handle,
        role: identity.privilege,
        tenant: identity.tenant,
        ...(identity.tenants.length > 1 ? { tenants: identity.tenants } : {}),
        auth: persona.authKind === 'cookie' ? 'cookie' : persona.authKind === 'bearer' ? 'bearer' : 'header',
        sameSite: null,
      }
    }
    return { handle: personaHandle, role: null, tenant: null, auth: 'bearer', sameSite: null }
  }
  return { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }
}

function detectHttpPreconditionDrift(params: HttpPreconditionDriftInput): string | null {
  const { status, body, isTerminalHop, hopIndex, originalStatus } = params
  const lower = body.toLowerCase()
  if (status === 405) return 'HTTP 405 Method Not Allowed (target route/method drifted)'
  if (status === 410) return 'HTTP 410 Gone (target endpoint/resource removed)'
  if (status === 404) {
    const routeMarker = ROUTE_DRIFT_MARKERS.find(m => lower.includes(m))
    if (routeMarker) return `HTTP 404 route/schema drift (${routeMarker.trim()})`
    const hasAuthDenial = AUTH_DENIAL_MARKERS.some(m => lower.includes(m))
    if (!isTerminalHop && !hasAuthDenial && (hopIndex === 0 || (originalStatus != null && is2xx(originalStatus)))) {
      return 'HTTP 404 on upstream benign setup hop (fixture or route missing; environment drifted)'
    }
  }
  if ((status === 400 || status === 422) && !isTerminalHop) {
    const schemaMarker = SCHEMA_DRIFT_400_MARKERS.find(m => lower.includes(m))
    if (schemaMarker) return `HTTP ${status} schema drift on upstream hop (${schemaMarker})`
  }
  return null
}

bindPatchWorkflowHostPort({
  sha256Hex, signHostRecord, verifyHostRecordSignature, hasVaultScrubbedToken, compositeProofReceiptSchema,
  verifyCompositeReceipt, assessRetestHealth, detectHttpPreconditionDrift, buildActorDescriptor, entryHasToken,
})
