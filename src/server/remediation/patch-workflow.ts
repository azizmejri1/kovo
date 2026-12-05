/**
 * Remediation patch workflow facade: author -> reviewer -> Gate-6 dynamic retest orchestration, plus the
 * multi-hop CompositeProofReceipt DAG patch-retest public surface. The stages live in sibling modules
 * (`patch-workflow-*.ts`: types, git, persist, context, replay-state, generate, review, gate6, hop-targets,
 * validate, composite, composite-hops); this module re-exports their public API
 * unchanged and binds the stages' `PatchWorkflowHostPort` below. Confirmation-kernel primitives arrive through
 * the verify layer (`verify/inline/exec-verify-patch-retest-kernel.ts`): remediation only type-imports the kernel.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { BrokerHttpRequest, Grant } from '../boundary/transport/broker.ts'
import type { HostTranscriptEntry } from '../composite-receipt.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoEntry } from '../verify/inline/exec-verify.ts'
import { patchRetestKernel } from '../verify/inline/exec-verify-patch-retest-kernel.ts'
import {
  buildSafeBaselineCandidate, inferSpecRouteHint, routePathOnly, synthesizeFromDeclarativeSpec, synthesizeFromRecipe,
} from './patch-workflow-baseline.ts'
import {
  SKIP_SCAN_DIRS, collectHdrTokens, collectLeafTokens, hasValidCompositeProofDigest, is2xx, isSymlink,
  readRegularFileNoFollow, safeReadRepoFile,
} from './patch-workflow-git.ts'
import {
  bindPatchWorkflowHostPort, type CompositePatchClosureSummary, type CompositePatchRetestProof, type FocusedFileContext,
  type Gate6BaselineCallerParams, type HttpPreconditionDriftInput, type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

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
export { runPatchAuthor, runPatchReviewer } from './patch-workflow-review.ts'
export { deriveGate6EnvelopeTrust, generateAndReviewPatch } from './patch-workflow-gate6.ts'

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

const BLOCKING_STATEMENT_RE = /^(?:return\s+.*\b(?:status\s*\(\s*(?:401|403|404|500)|new\s+Response\s*\([^)]*(?:401|403)|(?:abort|Response|JSONResponse|HttpResponseForbidden)\s*\([^)]*(?:401|403))|res(?:ponse)?\.status\s*\(\s*(?:401|403)\s*\)\s*\.|throw\s+new\s+Error\s*\(\s*['"](?:disabled|forbidden|unauthorized)['"]|raise\s+(?:HTTPException|PermissionDenied|Forbidden)\b|abort\s*\(\s*(?:401|403)\s*\))/i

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

// ============================================================================
// Gate-6 Baseline Caller Selection & Per-Run Trial Lock
// ============================================================================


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


/** Synthesize a safe read-only/idempotent (`GET`/`HEAD`) baseline caller for Gate 6 across all proof kinds. */
export function synthesizeGate6BaselineCaller(params: Gate6BaselineCallerParams): SynthesizedBaselineCaller | null {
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
      const identity = patchRetestKernel.resolvePersonaIdentity({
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
  ...patchRetestKernel, detectHttpPreconditionDrift, buildActorDescriptor, entryHasToken,
  extractFocusedFileContext, collectSiblingHints, detectUnconditionalCallerBreak, synthesizeGate6BaselineCaller, withGate6RunLock,
})
