/**
 * Patch author (Stage 1) and independent static reviewer (Stage 2, Gates 1-5), split from
 * `patch-workflow.ts`. Focused file context, sibling hints, and the unconditional caller-break detector
 * stay facade-owned (ratchet-pinned) and are reached through the bound `PatchWorkflowHostPort`.
 */
import type { Finding } from '../../domain.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { UsageCallback } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { extractJsonBlock, makeFreshProviderCall } from './patch-workflow-generate.ts'
import {
  buildUnifiedDiffFromSnippet,
  normalizeRepoRelPath,
  safeReadRepoFile,
  validateRepoPath,
} from './patch-workflow-git.ts'
import {
  authorOutputSchema,
  patchWorkflowHost,
  reviewerOutputSchema,
  type CallerCompatibility,
  type CoverageInventoryEntry,
  type PatchApplicabilityResult,
  type PatchAuthorOutput,
  type PatchCodeLocation,
  type PatchGateResult,
  type PatchLlmCall,
  type PatchReviewOutput,
  type PatchStatus,
  type PatchWorkflowParams,
} from './patch-workflow-types.ts'
import { verifyPatchApplicability } from './patch-workflow-validate.ts'

export async function runPatchAuthor(params: PatchWorkflowParams): Promise<PatchAuthorOutput> {
  const repoRoot = validateRepoPath(params.reposDir, params.repo)
  const findingLocations = params.finding.codeLocations ?? []

  let locations: PatchCodeLocation[], fixBefore: string, fixAfter: string, diff: string
  let coverageInventory: CoverageInventoryEntry[], rationale: string

  if (
    params.candidatePatch?.diff ||
    (params.candidatePatch?.fixBefore && params.candidatePatch?.fixAfter !== undefined)
  ) {
    locations = (
      params.candidatePatch.codeLocations?.length
        ? params.candidatePatch.codeLocations
        : findingLocations
    ).map(loc => ({ ...loc, repo: loc.repo || params.repo }))
    diff = params.candidatePatch.diff ?? ''
    fixBefore = params.candidatePatch.fixBefore ?? ''
    fixAfter = params.candidatePatch.fixAfter ?? ''
    coverageInventory = params.candidatePatch.coverageInventory?.length
      ? params.candidatePatch.coverageInventory
      : locations.map(loc => ({
          file: loc.file,
          line: loc.startLine,
          symbol: loc.label || 'primary_handler',
          role: 'primary_sink' as const,
          coveredByPatch: true,
          notes: 'Primary vulnerable code location.',
        }))
    rationale = params.candidatePatch.rationale || `Minimal patch for ${params.finding.title}.`
  } else {
    const authorCall =
      params.authorLlmCall ??
      (params.modelProfiles?.length
        ? makeFreshProviderCall(params.modelProfiles, 'patch-author', {
            signal: params.signal,
            secrets: params.secrets,
            onUsage: params.onUsage,
          })
        : undefined)
    if (!authorCall)
      throw new Error(
        'Patch author requires either candidatePatch, authorLlmCall, or configured modelProfiles.',
      )

    const locsByFile = new Map<string, Array<{ startLine: number; endLine: number }>>()
    for (const loc of findingLocations) {
      const k = normalizeRepoRelPath(loc.file)
      locsByFile.set(k, [
        ...(locsByFile.get(k) ?? []),
        { startLine: loc.startLine, endLine: loc.endLine },
      ])
    }
    const fileExcerpts = [...locsByFile.entries()].map(([file, ranges]) =>
      patchWorkflowHost().extractFocusedFileContext(repoRoot, file, ranges),
    )
    const systemPrompt = [
      'You are Kovo’s air-gapped Patch Author (Stage 1).',
      'Produce a minimal, repository-native security patch that closes the confirmed vulnerability WITHOUT breaking legitimate callers.',
      '1. Build a Coverage Inventory listing the primary vulnerable sink and any sibling routes/handlers/writers sharing the broken invariant.',
      '2. Provide exact verbatim `fixBefore` and `fixAfter`, plus a valid unified `diff` (`--- a/<file>`, `+++ b/<file>`, `@@ ... @@`).',
      '3. Keep edits minimal and strictly adhere to repository conventions. Never introduce hardcoded secrets or block legitimate authenticated callers.',
      'Return STRICT JSON ONLY matching: { coverageInventory, fixBefore, fixAfter, diff, codeLocations, rationale }.',
    ].join('\n')
    const userPrompt = JSON.stringify(
      {
        repo: params.repo,
        finding: {
          id: params.finding.id,
          title: params.finding.title,
          cwe: params.finding.cwe,
          category: params.finding.category,
          severity: params.finding.severity,
          origin: params.finding.origin,
          reason: params.finding.reason,
          impact: params.finding.impact,
          remediation: params.finding.remediation,
        },
        files: fileExcerpts,
      },
      null,
      2,
    )
    const parsed = authorOutputSchema.parse(
      extractJsonBlock(await authorCall({ systemPrompt, userPrompt })),
    )
    locations = parsed.codeLocations.map(l => ({ ...l, repo: l.repo || params.repo }))
    fixBefore = parsed.fixBefore
    fixAfter = parsed.fixAfter
    diff = parsed.diff ?? ''
    coverageInventory = parsed.coverageInventory
    rationale = parsed.rationale
  }

  if (!diff && locations.length > 0 && fixBefore) {
    const content = safeReadRepoFile(repoRoot, locations[0]!.file)
    if (content !== null)
      diff = buildUnifiedDiffFromSnippet(
        locations[0]!.file,
        content,
        fixBefore,
        fixAfter,
        locations[0]!.startLine,
      ).diff
  }
  const check = await verifyPatchApplicability({
    repoRoot,
    repo: params.repo,
    reposDir: params.reposDir,
    diff,
    fixBefore,
    fixAfter,
    codeLocations: locations,
    backend: params.backend,
    signal: params.signal,
    runId: params.runId,
  })
  return {
    repo: params.repo,
    coverageInventory,
    fixBefore,
    fixAfter,
    diff,
    codeLocations: locations,
    rationale,
    syntaxCheck: check.syntaxCheck,
    applicability: check,
  }
}

function extractAddedDiffLines(diff: string): string[] {
  try {
    return parseUnifiedDiff(diff, { allowEmpty: true }).flatMap(fp =>
      fp.hunks.flatMap(h => h.entries.filter(e => e.kind === 'add').map(e => e.text)),
    )
  } catch {
    const added: string[] = []
    let inHunk = false
    for (const raw of diff.replace(/\r\n/g, '\n').split('\n')) {
      if (raw.startsWith('@@ ')) {
        inHunk = true
        continue
      }
      if (inHunk && raw.startsWith('+') && !raw.startsWith('+++ ')) added.push(raw.slice(1))
    }
    return added
  }
}

const HARDCODED_SECRET_LINE_RE =
  /(?:sk-or-v1-|sk-ant-|ghp_|github_pat_|-----BEGIN [A-Z ]*PRIVATE KEY-----)/
const DEBUG_ARTIFACT_LINE_RE = /(?:\b(?:console\.log\(['"]DEBUG|debugger;)|^(?:<{7}|={7}|>{7}))/
const OPERATOR_ENV_LINE_RE = /\bprocess\.env\.[A-Z0-9_]+/
const hasHardcodedSecretInDiff = (diff: string) =>
  extractAddedDiffLines(diff).some(l => HARDCODED_SECRET_LINE_RE.test(l))
const hasDebugArtifactInDiff = (diff: string) =>
  extractAddedDiffLines(diff).some(l => DEBUG_ARTIFACT_LINE_RE.test(l))
const hasOperatorEnvInDiff = (diff: string) =>
  extractAddedDiffLines(diff).some(l => OPERATOR_ENV_LINE_RE.test(l))
const detectDeterministicCallerBreak = (a: PatchAuthorOutput) =>
  patchWorkflowHost().detectUnconditionalCallerBreak(a.diff) ||
  (!a.fixAfter.trim() && a.fixBefore.trim().length > 40)
const isGate1SyntaxPassing = (app: PatchApplicabilityResult) =>
  app.applicable &&
  !app.syntaxCheck.toolchainUnavailable &&
  (!app.syntaxCheck.ran || app.syntaxCheck.passed)

function deterministicOfflineReview(
  authorOutput: PatchAuthorOutput,
  applicability: PatchApplicabilityResult,
): PatchReviewOutput {
  const primaryLoc = authorOutput.codeLocations[0]
  const enforcingLocation = primaryLoc ? `${primaryLoc.file}:${primaryLoc.startLine}` : undefined
  const gate1Passed = isGate1SyntaxPassing(applicability)
  const diffHasSubstantiveChange =
    authorOutput.fixBefore.trim() !== authorOutput.fixAfter.trim() &&
    applicability.hasSubstantiveDiffChange &&
    applicability.citedFileModified &&
    applicability.fixAppliedToCitedFile
  const gate2Passed = Boolean(
    enforcingLocation && /^[^:\s]+:\d+$/.test(enforcingLocation) && diffHasSubstantiveChange,
  )
  const uncovered = authorOutput.coverageInventory.filter(
    i => (i.role === 'sibling_route' || i.role === 'sibling_writer') && !i.coveredByPatch,
  )
  const gate3Passed = uncovered.length === 0
  const breaks = detectDeterministicCallerBreak(authorOutput)
  const callerCompatibility: CallerCompatibility = breaks
    ? 'breaks_callers'
    : hasOperatorEnvInDiff(authorOutput.diff)
      ? 'needs_operator_step'
      : 'attacker_only'
  const gate4Passed = callerCompatibility !== 'breaks_callers'
  const hasSecret = hasHardcodedSecretInDiff(authorOutput.diff),
    hasDebug = hasDebugArtifactInDiff(authorOutput.diff)
  const gate5Passed = !hasSecret && !hasDebug && applicability.filesModified.length <= 12

  const gates: PatchGateResult[] = [
    {
      gate: 1,
      name: 'applicability',
      passed: gate1Passed,
      detail: gate1Passed
        ? `Diff applied cleanly to ${applicability.filesModified.join(', ')}${applicability.syntaxCheck.ran ? ' and passed offline syntax check.' : '.'}`
        : applicability.error || 'Patch failed applicability or syntax check.',
    },
    {
      gate: 2,
      name: 'security_closure',
      passed: gate2Passed,
      enforcingLocation,
      detail: gate2Passed
        ? `Security control enforced at ${enforcingLocation}.`
        : !applicability.citedFileModified
          ? `Patch diff does not modify the cited enforcing file (${primaryLoc?.file ?? 'unknown'}).`
          : !applicability.fixAppliedToCitedFile
            ? `Patch diff does not apply fixBefore -> fixAfter in ${primaryLoc?.file ?? 'cited file'}.`
            : 'Patch lacks a concrete enforcing file:line location or substantive fix.',
    },
    {
      gate: 3,
      name: 'sibling_coverage',
      passed: gate3Passed,
      detail: gate3Passed
        ? `All ${authorOutput.coverageInventory.length} inventoried sibling/primary handlers covered.`
        : `Uncovered sibling handler(s): ${uncovered.map(s => `${s.file}:${s.symbol}`).join(', ')}.`,
    },
    {
      gate: 4,
      name: 'caller_compatibility',
      passed: gate4Passed,
      detail:
        callerCompatibility === 'breaks_callers'
          ? 'Patch unconditionally blocks or removes legitimate caller behavior; automatically withheld.'
          : callerCompatibility === 'needs_operator_step'
            ? 'Patch requires an operator configuration/env step but preserves legitimate callers.'
            : 'Patch refuses attacker input while preserving legitimate callers.',
    },
    {
      gate: 5,
      name: 'repo_conventions',
      passed: gate5Passed,
      detail: hasSecret
        ? 'Patch introduces hardcoded credentials/secret material.'
        : hasDebug
          ? 'Patch introduces debug artifacts.'
          : 'Patch is minimal and conforms to repository conventions.',
    },
    {
      gate: 6,
      name: 'dynamic_retest',
      passed: false,
      detail:
        'Dynamic retest unverified (skipped unless an authorized local-lab retest with a baseline caller is available).',
    },
  ]
  const status: PatchStatus =
    callerCompatibility === 'breaks_callers'
      ? 'withheld'
      : gate1Passed && gate2Passed && gate3Passed && gate4Passed && gate5Passed
        ? 'approved'
        : 'rejected'
  return {
    approved: status === 'approved',
    status,
    callerCompatibility,
    gates,
    enforcingLocation,
    reviewNotes: gates
      .map(g => `Gate ${g.gate} (${g.name}): ${g.passed ? 'PASS' : 'FAIL'} — ${g.detail}`)
      .join('\n'),
  }
}

/** Stage-2 reviewer inputs (zero shared context with the author beyond its output). */
type PatchReviewerParams = {
  finding: Finding & { codeLocations?: PatchCodeLocation[] }
  repo: string
  reposDir: string
  authorOutput: PatchAuthorOutput
  precomputedApplicability?: PatchApplicabilityResult
  backend?: WorkerBackend
  reviewerLlmCall?: PatchLlmCall
  modelProfiles?: readonly ResolvedModelProfile[]
  signal?: AbortSignal
  secrets?: readonly NamedSecret[]
  onUsage?: UsageCallback
  runId?: string
}

/** Collect the reviewer's focused file context + sibling hints and build its system / user prompts. */
function buildReviewerPrompts(
  params: PatchReviewerParams,
  repoRoot: string,
  applicability: PatchApplicabilityResult,
): { systemPrompt: string; userPrompt: string } {
  const rangesByFile = new Map<string, Array<{ startLine: number; endLine?: number }>>()
  const addRange = (file: string, startLine: number, endLine?: number) => {
    const k = normalizeRepoRelPath(file)
    if (k)
      rangesByFile.set(k, [
        ...(rangesByFile.get(k) ?? []),
        { startLine, ...(endLine !== undefined ? { endLine } : {}) },
      ])
  }
  for (const loc of params.authorOutput.codeLocations)
    addRange(loc.file, loc.startLine, loc.endLine)
  for (const item of params.authorOutput.coverageInventory) addRange(item.file, item.line ?? 1)
  try {
    for (const fp of parseUnifiedDiff(params.authorOutput.diff, { allowEmpty: true })) {
      for (const h of fp.hunks)
        addRange(fp.normalizedPath, Math.max(1, h.oldStart), Math.max(1, h.oldStart + h.oldCount))
    }
  } catch {
    /* reflected in applicability */
  }

  const fileContext = [...rangesByFile.entries()].map(([file, ranges]) =>
    patchWorkflowHost().extractFocusedFileContext(repoRoot, file, ranges),
  )
  const siblingHints = patchWorkflowHost().collectSiblingHints(
    repoRoot,
    new Set(rangesByFile.keys()),
    [
      ...params.authorOutput.coverageInventory.map(c => c.symbol),
      ...params.authorOutput.codeLocations.map(l => l.label ?? ''),
    ],
  )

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
  const userPrompt = JSON.stringify(
    {
      finding: {
        title: params.finding.title,
        cwe: params.finding.cwe,
        category: params.finding.category,
        severity: params.finding.severity,
        origin: params.finding.origin,
        reason: params.finding.reason,
        impact: params.finding.impact,
      },
      proposedPatch: {
        repo: params.repo,
        diff: params.authorOutput.diff,
        fixBefore: params.authorOutput.fixBefore,
        fixAfter: params.authorOutput.fixAfter,
        coverageInventory: params.authorOutput.coverageInventory,
        applicabilityCheck: applicability,
      },
      repoFiles: fileContext,
      ...(siblingHints.length > 0 ? { siblingHints } : {}),
    },
    null,
    2,
  )
  return { systemPrompt, userPrompt }
}

export async function runPatchReviewer(params: PatchReviewerParams): Promise<PatchReviewOutput> {
  const repoRoot = validateRepoPath(params.reposDir, params.repo)
  const applicability =
    params.precomputedApplicability ??
    params.authorOutput.applicability ??
    (await verifyPatchApplicability({
      repoRoot,
      repo: params.repo,
      reposDir: params.reposDir,
      diff: params.authorOutput.diff,
      fixBefore: params.authorOutput.fixBefore,
      fixAfter: params.authorOutput.fixAfter,
      codeLocations: params.authorOutput.codeLocations,
      backend: params.backend,
      signal: params.signal,
      ...(params.runId ? { runId: params.runId } : {}),
    }))

  const reviewerCall =
    params.reviewerLlmCall ??
    (params.modelProfiles?.length
      ? makeFreshProviderCall(params.modelProfiles, 'patch-reviewer', {
          signal: params.signal,
          secrets: params.secrets,
          onUsage: params.onUsage,
        })
      : undefined)
  if (!reviewerCall) return deterministicOfflineReview(params.authorOutput, applicability)

  const { systemPrompt, userPrompt } = buildReviewerPrompts(params, repoRoot, applicability)

  try {
    const raw = await reviewerCall({ systemPrompt, userPrompt })
    if (typeof raw !== 'string' || !raw.trim())
      throw new Error('Empty response from patch reviewer.')
    const parsed = reviewerOutputSchema.parse(extractJsonBlock(raw))

    const gate1Passed = isGate1SyntaxPassing(applicability) && parsed.gates.applicability.passed
    const enforcingLocation =
      parsed.gates.security_closure.enforcingLocation || parsed.enforcingLocation
    const validLoc = Boolean(enforcingLocation && /^[^:\s]+:\d+$/.test(enforcingLocation.trim()))
    const enforcingFile = validLoc
      ? normalizeRepoRelPath(enforcingLocation!.trim().split(':')[0]!)
      : null
    const touched = Boolean(
      enforcingFile &&
      new Set(applicability.filesModified.map(normalizeRepoRelPath)).has(enforcingFile),
    )
    const gate2Passed =
      parsed.gates.security_closure.passed &&
      validLoc &&
      touched &&
      applicability.hasSubstantiveDiffChange &&
      applicability.fixAppliedToCitedFile
    const gate3Passed = parsed.gates.sibling_coverage.passed
    const detBreaks = detectDeterministicCallerBreak(params.authorOutput)
    const callerCompatibility: CallerCompatibility = detBreaks
      ? 'breaks_callers'
      : parsed.callerCompatibility
    const gate4Passed =
      callerCompatibility !== 'breaks_callers' && parsed.gates.caller_compatibility.passed
    const gate5Passed =
      parsed.gates.repo_conventions.passed && !hasHardcodedSecretInDiff(params.authorOutput.diff)

    const gate2Detail = !validLoc
      ? `${parsed.gates.security_closure.detail} (Missing exact file:line citation.)`
      : !touched
        ? `${parsed.gates.security_closure.detail} (Cited file "${enforcingFile}" was not modified by the diff.)`
        : !applicability.hasSubstantiveDiffChange || !applicability.fixAppliedToCitedFile
          ? `${parsed.gates.security_closure.detail} (Diff did not apply a substantive fixBefore -> fixAfter change to the cited file.)`
          : parsed.gates.security_closure.detail

    const gates: PatchGateResult[] = [
      {
        gate: 1,
        name: 'applicability',
        passed: gate1Passed,
        detail: gate1Passed
          ? parsed.gates.applicability.detail
          : applicability.error || parsed.gates.applicability.detail,
      },
      {
        gate: 2,
        name: 'security_closure',
        passed: gate2Passed,
        enforcingLocation,
        detail: gate2Detail,
      },
      {
        gate: 3,
        name: 'sibling_coverage',
        passed: gate3Passed,
        detail: parsed.gates.sibling_coverage.detail,
      },
      {
        gate: 4,
        name: 'caller_compatibility',
        passed: gate4Passed,
        detail: detBreaks
          ? `Automatically withheld (deterministic breaks_callers pattern matched; overriding LLM reviewer): ${parsed.gates.caller_compatibility.detail}`
          : callerCompatibility === 'breaks_callers'
            ? `Automatically withheld (breaks_callers): ${parsed.gates.caller_compatibility.detail}`
            : parsed.gates.caller_compatibility.detail,
      },
      {
        gate: 5,
        name: 'repo_conventions',
        passed: gate5Passed,
        detail: parsed.gates.repo_conventions.detail,
      },
      {
        gate: 6,
        name: 'dynamic_retest',
        passed: false,
        detail:
          'Dynamic retest unverified (pending optional local-lab retest with baseline caller).',
      },
    ]
    const status: PatchStatus =
      callerCompatibility === 'breaks_callers'
        ? 'withheld'
        : parsed.approved && gate1Passed && gate2Passed && gate3Passed && gate4Passed && gate5Passed
          ? 'approved'
          : 'rejected'
    return {
      approved: status === 'approved',
      status,
      callerCompatibility,
      gates,
      enforcingLocation,
      reviewNotes: redact(parsed.reviewNotes, params.secrets),
    }
  } catch (err) {
    const reason = redact(err instanceof Error ? err.message : String(err), params.secrets).slice(
      0,
      300,
    )
    const detBreaks = detectDeterministicCallerBreak(params.authorOutput)
    const callerCompatibility: CallerCompatibility = detBreaks ? 'breaks_callers' : 'attacker_only'
    const status: PatchStatus = detBreaks ? 'withheld' : 'rejected'
    const gate1Passed = isGate1SyntaxPassing(applicability)
    const gates: PatchGateResult[] = [
      {
        gate: 1,
        name: 'applicability',
        passed: gate1Passed,
        detail: gate1Passed
          ? `Diff applied cleanly to ${applicability.filesModified.join(', ')}.`
          : applicability.error || 'Patch failed applicability or syntax check.',
      },
      {
        gate: 2,
        name: 'security_closure',
        passed: false,
        detail: `Fail-closed: automated patch reviewer error (${reason}); security closure unverified.`,
      },
      {
        gate: 3,
        name: 'sibling_coverage',
        passed: false,
        detail: 'Fail-closed: automated patch reviewer unavailable or returned an invalid verdict.',
      },
      {
        gate: 4,
        name: 'caller_compatibility',
        passed: false,
        detail: detBreaks
          ? 'Automatically withheld (deterministic breaks_callers pattern matched while reviewer failed closed).'
          : 'Fail-closed: caller compatibility unverified due to reviewer error.',
      },
      {
        gate: 5,
        name: 'repo_conventions',
        passed: false,
        detail: 'Fail-closed: repository conventions unverified due to reviewer error.',
      },
      {
        gate: 6,
        name: 'dynamic_retest',
        passed: false,
        detail: 'Dynamic retest skipped because patch review failed closed.',
      },
    ]
    return {
      approved: false,
      status,
      callerCompatibility,
      gates,
      reviewNotes: redact(
        `Patch review failed closed (${status}): reviewer error or invalid response — ${reason}`,
        params.secrets,
      ),
    }
  }
}
