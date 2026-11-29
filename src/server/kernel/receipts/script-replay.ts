/**
 * Pure script-replay verdict core for `kovo_verify` agent proof scripts (W4-A2, `D1=A` / `D6=B`, R3-05 kernel).
 *
 * The live runner (`src/server/verify-runner.ts`: worker/child-process execution, fresh attempt sessions,
 * host-minted nonces) performs the I/O and hands each attempt's observation (`ScriptReplayAttemptOutcome`)
 * to `evaluateScriptReplayVerdict`, which alone decides `confirmed`. Confirmation requires:
 *   1. clean execution with exitCode 0 (no crash, timeout, or unhandled 5xx),
 *   2. transcript-backed claims returned and passed by the host transcript oracle (stdout is never evidence),
 *   3. HMAC-signed transcript signatures verify,
 *   4. the proof document echoes its freshly minted attempt nonce,
 *   5. when `doubleReplay` is on, distinct nonces and matching normalized causal fingerprints & titles across both runs.
 *
 * Synchronous and side-effect free. Host secret redaction is injected (`ScriptReplayVerdictPorts`) so the
 * verdict core keeps zero non-kernel value imports.
 */
import type { CausalFingerprint, TranscriptStore, TranscriptSummary, VerifyScriptResult } from '../../verify-claims.ts'
import { normalizeDynamic } from '../../verify-claims.ts'

/**
 * Structured keys for host-observed `kovo_verify` tool-arg and script/SDK alias hits.
 * Counted host-side before any future alias pruning so telemetry shows which aliases
 * models actually rely on.
 */
export type KovoVerifyAliasKey =
  | 'tool_arg:code'
  | 'tool_arg:source'
  | 'script:code_fence'
  | 'script:bare_sdk_import'
  | 'script:define_verification'
  | 'script:export_default'
  | 'script:named_verify_fn'
  | 'sdk_arg:persona'
  | 'sdk_arg:variant'
  | 'sdk_arg:edges'
  | 'sdk_arg:ablationExchange'
  | 'sdk_arg:endpoint_target'

export type VerifyReason =
  | 'confirmed'
  | 'checkpoint_only'
  | 'execution_failed'
  | 'claims_missing'
  | 'claims_invalid'
  | 'oracle_failed'
  | 'transcript_mismatch'
  | 'nonce_reuse'
  | 'nonce_mismatch'

export interface VerifyAttemptReport {
  attempt: 1 | 2
  nonce: string
  exitCode: number
  durationMs: number
  oraclePassed: boolean
  failures: string[]
  claimCount: number
  exchangeCount: number
  transcriptDigest: string
  signaturesValid: boolean
  causal: CausalFingerprint[]
  title: string | null
  nonceMismatch: boolean
  /** First validator that rejected this attempt, so a repair can target it directly. */
  rejectedBy: string | null
  /** Exact missing transcript roles/preconditions. */
  missingEvidence: string[]
  /** Role-labelled transcript summary (control/probe/... ids, statuses, personas). */
  transcriptSummary: TranscriptSummary[]
  /** Last 2 KiB of redacted script stderr, useful when the helper throws before returning claims. */
  stderr?: string
}

export interface VerifyVerdict {
  confirmed: boolean
  reason: VerifyReason
  detail: string
  attempts: VerifyAttemptReport[]
  disagreements: string[]
  claimTitle: string | null
  rejectedBy: string | null
  missingEvidence: string[]
  transcriptSummary: TranscriptSummary[]
  /** Script exit code when the attempt failed or produced no valid proof document. */
  exitCode?: number
  /** Bounded, redacted first 400 chars of script stderr on execution/proof-document failure. */
  stderrPreview?: string
  /** Actionable 1-line usage hint surfaced on `claims_missing` / execution failure. */
  usageHint?: string
  /** Structured `kovo_verify` script/SDK alias keys detected on this verification call. */
  aliasHits?: KovoVerifyAliasKey[]
}

export interface CheckpointTranscriptSummary {
  hasCheckpointOps: boolean
  sealedHandles: string[]
  cryptoOpCount: number
  asyncPollCount: number
  httpShapes: string[]
}

/** One attempt's host-side observation, as produced by the live runner. */
export interface ScriptReplayAttemptOutcome {
  report: VerifyAttemptReport
  fingerprints: string[]
  checkpointOps?: CheckpointTranscriptSummary
}

export interface ScriptReplayVerdictInput {
  first: ScriptReplayAttemptOutcome
  /** Attempt 2 (null when `doubleReplay` is off or attempt 1 fast-failed). */
  second: ScriptReplayAttemptOutcome | null
  doubleReplay: boolean
  aliasHits: KovoVerifyAliasKey[]
  /** Actionable usage hint surfaced on `claims_missing` / execution failure. */
  usageHint: string
}

/** Host redaction primitives injected by the live runner (`redact.ts` / `redactStderrPreview`). */
export interface ScriptReplayVerdictPorts {
  redact(text: string): string
  stderrPreview(raw: string): string
}

export function formatCheckpointNextStepHint(summary: CheckpointTranscriptSummary): string {
  const modeAGuidance = 'NO cross-script state saved — sealed handles expire when this script exits! Combine Hop 1->N in ONE ctx.chain(...).prove() (or ctx.prove_composite(...)) single kovo_verify script to confirm.'
  const shapeSuffix = summary.httpShapes.length > 0 ? ` Observed HTTP: ${summary.httpShapes.join('; ')}.` : ''
  if (summary.sealedHandles.length > 0) {
    const preview = summary.sealedHandles.slice(0, 8).join(', ')
    const extra = summary.sealedHandles.length > 8 ? ` (+${summary.sealedHandles.length - 8} more)` : ''
    return `Incomplete script — no proof claim submitted (ephemeral sealed: ${preview}${extra}). ${modeAGuidance}${shapeSuffix}`
  }
  const parts: string[] = []
  if (summary.cryptoOpCount > 0) parts.push(`${summary.cryptoOpCount} crypto op${summary.cryptoOpCount === 1 ? '' : 's'}`)
  if (summary.asyncPollCount > 0) parts.push(`${summary.asyncPollCount} async poll${summary.asyncPollCount === 1 ? '' : 's'}`)
  const label = parts.length > 0 ? parts.join(', ') : 'host ops without proof'
  return `Incomplete script — no proof claim submitted (${label}). ${modeAGuidance}${shapeSuffix}`
}

export function describeFingerprint(fingerprint: CausalFingerprint): string {
  return `${fingerprint.kind}|${fingerprint.method}|${fingerprint.path}|${fingerprint.status}|${JSON.stringify(fingerprint.expectation)}|${JSON.stringify(fingerprint.observed)}`
}

const CITED_EXCHANGE_KEYS = ['exchangeId', 'exchangeIds', 'targetExchangeId', 'probeExchangeId'] as const

/** Exchange IDs an explicit injection-class claim cites as its error-based evidence (never transcript-wide). */
export function collectInjectionCitedExchangeIds(claims: readonly VerifyScriptResult['claims'][number][]): Set<string> {
  const cited = new Set<string>()
  for (const c of claims) {
    const isInjection = (c.kind === 'impact' && c.impactClass === 'injection')
      || (c.kind === 'body_contains' && typeof c.vulnClass === 'string' && /sql|inject/i.test(c.vulnClass))
    if (!isInjection) continue
    const rec = c as unknown as Record<string, unknown>
    for (const key of CITED_EXCHANGE_KEYS) {
      const v = rec[key]
      for (const id of Array.isArray(v) ? v : [v]) if (typeof id === 'string' && id.trim()) cited.add(id.trim())
    }
  }
  return cited
}

/**
 * Fail-closed 5xx scan. Only the exact exchanges an injection-class claim cites are exempt
 * (error-based injection evidence); every other 5xx in the transcript still rejects.
 */
export function findUnhandledServerError5xx(
  transcript: Pick<TranscriptStore, 'list'>,
  claims: readonly VerifyScriptResult['claims'][number][],
) {
  const exempt = collectInjectionCitedExchangeIds(claims)
  return transcript.list().find(rec =>
    (rec.op === 'http' || rec.op === 'http2' || rec.op === 'race')
    && typeof rec.response?.status === 'number'
    && rec.response.status >= 500
    && rec.response.status <= 599
    && !exempt.has(rec.exchangeId),
  ) ?? null
}

function hasValidSignedTranscript(attempt: VerifyAttemptReport): boolean {
  return attempt.signaturesValid === true
    && typeof attempt.transcriptDigest === 'string'
    && attempt.transcriptDigest.trim().length > 0
    && Number.isFinite(attempt.exchangeCount)
    && attempt.exchangeCount > 0
}

function compareDoubleReplayAttempts(
  first: Pick<ScriptReplayAttemptOutcome, 'report' | 'fingerprints'>,
  second: Pick<ScriptReplayAttemptOutcome, 'report' | 'fingerprints'>,
  normFirstTitle: string,
): { ok: true } | { ok: false; detail: string; disagreements: string[] } {
  const disagreements: string[] = []
  if (first.fingerprints.length === 0 || second.fingerprints.length === 0) {
    disagreements.push(`missing causal fingerprints: ${first.fingerprints.length} vs ${second.fingerprints.length}`)
  }
  if (first.fingerprints.length !== second.fingerprints.length) {
    disagreements.push(`claim count differs: ${first.fingerprints.length} vs ${second.fingerprints.length}`)
  }
  const max = Math.max(first.fingerprints.length, second.fingerprints.length)
  for (let i = 0; i < max; i += 1) {
    if (first.fingerprints[i] !== second.fingerprints[i]) {
      disagreements.push(`claim ${i + 1}: ${first.fingerprints[i] ?? '<missing>'} !== ${second.fingerprints[i] ?? '<missing>'}`)
    }
  }
  if (disagreements.length > 0) {
    return { ok: false, detail: 'Both runs passed, but their transcripts disagree on the causal artifact.', disagreements }
  }
  const normSecondTitle = second.report.title ? normalizeDynamic(second.report.title.slice(0, 1024), second.report.nonce) : ''
  if (!normSecondTitle || normFirstTitle !== normSecondTitle) {
    return { ok: false, detail: 'Runs reported different proof titles.', disagreements: [`title: ${String(first.report.title)} vs ${String(second.report.title)}`] }
  }
  return { ok: true }
}

function malformedPortsVerdict(): VerifyVerdict {
  return {
    confirmed: false,
    reason: 'execution_failed',
    detail: 'Host redaction ports are missing or malformed; verification fails closed.',
    attempts: [],
    disagreements: [],
    claimTitle: null,
    rejectedBy: 'execution',
    missingEvidence: ['host_redaction_ports'],
    transcriptSummary: [],
  }
}

/** Decide the `kovo_verify` verdict from the observed attempt(s); every non-confirming branch fails closed. */
export function evaluateScriptReplayVerdict(input: ScriptReplayVerdictInput, ports: ScriptReplayVerdictPorts): VerifyVerdict {
  if (!ports || typeof ports.redact !== 'function' || typeof ports.stderrPreview !== 'function') {
    return malformedPortsVerdict()
  }
  const { first, second, aliasHits } = input
  const runDoubleReplay = input.doubleReplay
  const attempts = second ? [first.report, second.report] : [first.report]
  const detailBase = runDoubleReplay
    ? (second
        ? `first=${first.report.oraclePassed ? 'pass' : 'fail'} second=${second.report.oraclePassed ? 'pass' : 'fail'}`
        : `first=${first.report.oraclePassed ? 'pass' : 'fail'} second=skipped`)
    : `first=${first.report.oraclePassed ? 'pass' : 'fail'}`
  // The repair contract: name the rejecting validator, the exact missing evidence, and the
  // role-labelled transcript, so the agent can repair in one turn instead of guessing.
  const feedback = (includeScriptDiagnostics = false) => {
    const failed = attempts.filter(report => !report.oraclePassed)
    const source = failed.length > 0 ? failed : attempts
    const failingExit = source.find(report => report.exitCode !== 0)?.exitCode ?? source[0]?.exitCode
    const rawStderr = source.map(report => report.stderr ?? '').find(text => text.trim().length > 0) ?? ''
    const stderrPreview = ports.stderrPreview(rawStderr)
    const showDiagnostics = includeScriptDiagnostics || (typeof failingExit === 'number' && failingExit !== 0) || stderrPreview.length > 0
    const primaryRejectedBy =
      source.find(report => report.rejectedBy !== null && report.rejectedBy !== 'checkpoint')?.rejectedBy
      ?? source.find(report => report.rejectedBy !== null)?.rejectedBy
      ?? null
    return {
      rejectedBy: primaryRejectedBy,
      missingEvidence: [...new Set(source.flatMap(report => report.missingEvidence.map(item => ports.redact(item))))],
      transcriptSummary: source[0]?.transcriptSummary ?? [],
      ...(showDiagnostics && typeof failingExit === 'number' ? { exitCode: failingExit } : {}),
      ...(showDiagnostics ? { stderrPreview } : {}),
      ...(includeScriptDiagnostics ? { usageHint: input.usageHint } : {}),
      ...(aliasHits.length > 0 ? { aliasHits } : {}),
    }
  }
  const withFeedback = <T extends Omit<VerifyVerdict, 'rejectedBy' | 'missingEvidence' | 'transcriptSummary'>>(
    value: T,
    includeScriptDiagnostics = false,
  ): VerifyVerdict => ({
    ...value,
    claimTitle: typeof value.claimTitle === 'string' ? ports.redact(value.claimTitle) : value.claimTitle,
    disagreements: value.disagreements.map(item => ports.redact(item)),
    detail: ports.redact(value.detail),
    ...feedback(includeScriptDiagnostics),
  })

  if (second && first.report.nonce === second.report.nonce) {
    return withFeedback({ confirmed: false, reason: 'nonce_reuse', detail: 'Both attempts used the same nonce; sessions were not fresh.', attempts, disagreements: [], claimTitle: first.report.title })
  }
  if (attempts.some(a => a.nonceMismatch || typeof a.nonce !== 'string' || !a.nonce.trim())) {
    return withFeedback({ confirmed: false, reason: 'nonce_mismatch', detail: 'A proof document did not match its fresh attempt nonce.', attempts, disagreements: [], claimTitle: first.report.title })
  }
  const checkpointSummaries = [first.checkpointOps, second?.checkpointOps]
    .filter((summary): summary is CheckpointTranscriptSummary => Boolean(summary?.hasCheckpointOps))
  if (
    checkpointSummaries.length > 0
    && attempts.every(a => a.exitCode === 0 && a.claimCount === 0 && a.rejectedBy !== 'execution' && a.signaturesValid)
  ) {
    const merged: CheckpointTranscriptSummary = {
      hasCheckpointOps: true,
      sealedHandles: [...new Set(checkpointSummaries.flatMap(s => s.sealedHandles))],
      cryptoOpCount: checkpointSummaries.reduce((acc, s) => acc + s.cryptoOpCount, 0),
      asyncPollCount: checkpointSummaries.reduce((acc, s) => acc + s.asyncPollCount, 0),
      httpShapes: [...new Set(checkpointSummaries.flatMap(s => s.httpShapes))].slice(0, 6),
    }
    const checkpointHint = formatCheckpointNextStepHint(merged)
    return {
      ...withFeedback({
        confirmed: false,
        reason: 'checkpoint_only',
        detail: checkpointHint,
        attempts,
        disagreements: [],
        claimTitle: first.report.title ?? second?.report.title ?? null,
        usageHint: checkpointHint,
      }, false),
      rejectedBy: 'checkpoint',
      missingEvidence: ['composite_receipt'],
    }
  }
  if (attempts.some(a => !Number.isFinite(a.claimCount) || a.claimCount <= 0)) {
    const diag = feedback(true)
    const suffix = diag.stderrPreview
      ? ` (exitCode=${diag.exitCode ?? 0}: ${diag.stderrPreview.slice(0, 200)})`
      : (typeof diag.exitCode === 'number' && diag.exitCode !== 0 ? ` (exitCode=${diag.exitCode})` : '')
    return withFeedback({
      confirmed: false,
      reason: 'claims_missing',
      detail: `At least one run returned no transcript-backed claims${suffix}.`,
      attempts,
      disagreements: [],
      claimTitle: first.report.title,
    }, true)
  }
  if (attempts.some(a => a.exitCode !== 0)) {
    const diag = feedback(true)
    const suffix = diag.stderrPreview ? `: ${diag.stderrPreview.slice(0, 200)}` : ''
    return {
      ...withFeedback({
        confirmed: false,
        reason: 'execution_failed',
        detail: `A verification run exited non-zero (${detailBase}, exitCode=${diag.exitCode ?? 1}${suffix}).`,
        attempts,
        disagreements: [],
        claimTitle: first.report.title,
      }, true),
      rejectedBy: diag.rejectedBy && diag.rejectedBy !== 'claims' ? diag.rejectedBy : 'execution',
    }
  }
  if (!attempts.every(a => a.signaturesValid === true)) {
    return withFeedback({ confirmed: false, reason: 'transcript_mismatch', detail: 'A transcript failed signature verification.', attempts, disagreements: [], claimTitle: first.report.title })
  }
  if (!attempts.every(a => a.oraclePassed === true)) {
    const compFail = attempts.flatMap(a => a.failures).find(f => f.startsWith('composite_receipt:'))
    return withFeedback({
      confirmed: false,
      reason: 'oracle_failed',
      detail: compFail
        ? `${compFail} (${detailBase}).`
        : `Claims did not survive transcript re-check (${detailBase}).`,
      attempts,
      disagreements: [],
      claimTitle: first.report.title,
    })
  }
  if (!attempts.every(hasValidSignedTranscript)) {
    return withFeedback({ confirmed: false, reason: 'transcript_mismatch', detail: 'A transcript was missing a host-signed digest or recorded exchanges.', attempts, disagreements: [], claimTitle: first.report.title })
  }
  const normFirstTitle = first.report.title ? normalizeDynamic(first.report.title.slice(0, 1024), first.report.nonce) : ''
  if (!normFirstTitle) {
    return withFeedback({ confirmed: false, reason: 'transcript_mismatch', detail: 'Verification run did not report a valid proof title.', attempts, disagreements: [`title: ${String(first.report.title)}`], claimTitle: first.report.title })
  }
  if (!runDoubleReplay) {
    return withFeedback({ confirmed: true, reason: 'confirmed', detail: `Fresh 1x clean host-signed replay passed the transcript oracle (${detailBase}).`, attempts, disagreements: [], claimTitle: first.report.title })
  }
  if (!second) {
    return withFeedback({ confirmed: false, reason: 'execution_failed', detail: `Verification run failed on attempt 1 (${detailBase}).`, attempts, disagreements: [], claimTitle: first.report.title }, true)
  }
  const cmp = compareDoubleReplayAttempts(first, second, normFirstTitle)
  if (!cmp.ok) {
    return withFeedback({ confirmed: false, reason: 'transcript_mismatch', detail: cmp.detail, attempts, disagreements: cmp.disagreements, claimTitle: first.report.title })
  }
  return withFeedback({ confirmed: true, reason: 'confirmed', detail: `Both fresh runs passed the transcript oracle with identical causal artifacts (${detailBase}).`, attempts, disagreements: [], claimTitle: first.report.title })
}
