/**
 * Semantic-audit dynamic-rule execution and Stage 3 variant sweep: sandboxed opengrep / ast-grep runs of
 * validated rules, variant-query synthesis from a confirmed finding, and sibling-suspect emission.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import { randomUUID } from 'node:crypto'
import type { CodeLocation, Finding } from '../../../domain.ts'
import type {
  SemanticAuditSastFinding,
  SemanticAuditWorkerSession,
} from '../../core/ports/semantic-audit-runtime.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import type { Run } from '../../store.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import { formatAuditError, mapSinkToSpecialist } from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import {
  type DynamicRuleSpec,
  type ValidatedDynamicRule,
  type VariantSweepQuery,
  normalizeRepoIdentifier,
  stripJsonFences,
} from './semantic-audit-rules.ts'
import { reasoningCallFor, validateAndSerializeDynamicRule } from './semantic-audit-spec.ts'
import {
  buildSuspect,
  computePriorityScore,
  inferSinkKindFromFinding,
} from './semantic-audit-suspects.ts'
import type {
  SemanticAuditContext,
  SemanticAuditSuspect,
  SemanticAuditWarning,
  VariantSweepResult,
} from './semantic-audit-types.ts'

export async function runValidatedDynamicRulesInWorker(
  session: SemanticAuditWorkerSession,
  repo: string,
  rules: readonly ValidatedDynamicRule[],
  signal: AbortSignal,
  secrets: readonly NamedSecret[] = [],
  warningsOut?: SemanticAuditWarning[],
): Promise<SemanticAuditSastFinding[]> {
  const { buildDynamicRuleWorkerScript, pushAuditWarning } = semanticAuditHost()
  if (rules.length === 0) return []
  const cleanRepo = normalizeRepoIdentifier(repo)
  const ogRules = rules.filter(r => r.spec.engine === 'opengrep')
  const sgRules = rules.filter(r => r.spec.engine === 'ast-grep')

  const buildScript = (
    engine: 'opengrep' | 'ast-grep',
    engineRules: ReadonlyArray<ValidatedDynamicRule>,
  ): string => buildDynamicRuleWorkerScript(cleanRepo, engine, engineRules)

  type SastHit = SemanticAuditSastFinding
  const runOne = async (
    engine: 'opengrep' | 'ast-grep',
    engineRules: ReadonlyArray<ValidatedDynamicRule>,
  ): Promise<SastHit[]> => {
    if (engineRules.length === 0) return []
    try {
      // Reuse the warm session; each engine runs independently (never short-circuited by grep).
      const res = await session.runScript(
        { runtime: 'node', code: buildScript(engine, engineRules), timeoutMs: 60_000 },
        signal,
      )
      const parsed = JSON.parse(res.stdout || '[]') as
        | SastHit[]
        | { findings?: SastHit[]; errors?: Array<{ ruleId?: string; message?: string }> }
      const raw = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.findings)
          ? parsed.findings
          : []
      if (!Array.isArray(parsed) && Array.isArray(parsed?.errors) && warningsOut) {
        for (const e of parsed.errors) {
          pushAuditWarning(warningsOut, {
            stage: 'stage1_dynamic_rules',
            repo: cleanRepo,
            analyzer: engine,
            message: `Rule ${e.ruleId ?? 'unknown'} failed: ${formatAuditError(e.message, secrets)}`,
          })
        }
      }
      return raw.map(f => ({
        ...f,
        message: redact(f.message, secrets),
        maskedPreview: redact(f.maskedPreview, secrets),
      }))
    } catch (err) {
      if (warningsOut) {
        pushAuditWarning(warningsOut, {
          stage: 'stage1_dynamic_rules',
          repo: cleanRepo,
          analyzer: engine,
          message: `${engine} worker execution failed: ${formatAuditError(err, secrets)}`,
        })
      }
      return []
    }
  }

  // opengrep and ast-grep rules run on the same warm worker session; the session
  // protocol is single-flight, so execute engines sequentially but never gate one on
  // literal grep results. Both always run for the requested rule set.
  const ogFindings = await runOne('opengrep', ogRules)
  const sgFindings = await runOne('ast-grep', sgRules)
  return [...ogFindings, ...sgFindings]
}

export async function generateVariantSweepQueries(
  ctx: SemanticAuditContext,
  finding: Pick<
    Finding,
    'id' | 'origin' | 'title' | 'cwe' | 'category' | 'severity' | 'status' | 'codeLocations'
  >,
  codeLocation: CodeLocation,
  snippet: string,
  spec?: ProjectSecuritySpec,
): Promise<{
  queries: VariantSweepQuery[]
  rejected: Array<{ id: string; reason: string }>
  warnings?: SemanticAuditWarning[]
}> {
  const { boundedVariantRules, pushAuditWarning, variantSinkCallMatch } = semanticAuditHost()
  const candidates: DynamicRuleSpec[] = []
  const rejected: Array<{ id: string; reason: string }> = []
  const warnings: SemanticAuditWarning[] = []

  // Deterministic structural sibling pattern extraction from the confirmed vulnerable snippet
  const callMatch = variantSinkCallMatch(snippet)
  const ext = codeLocation.file.split('.').pop()?.toLowerCase() ?? 'ts'
  const langs =
    ext === 'py'
      ? ['python']
      : ext === 'go'
        ? ['go']
        : ext === 'java'
          ? ['java']
          : ['typescript', 'javascript']

  if (callMatch) {
    const methodPart = callMatch[1].split('.').pop()!.trim()
    candidates.push({
      id: `kovo.variant.${finding.id.slice(0, 12)}.${methodPart.replace(/[^a-z0-9]/gi, '').toLowerCase()}`,
      engine: 'opengrep',
      languages: langs,
      severity: finding.severity === 'informational' ? 'medium' : finding.severity,
      ...(finding.cwe ? { cwe: finding.cwe } : {}),
      sinkKind: spec?.sinks[0]?.sinkKind ?? 'db_query',
      message: `Variant sweep for ${finding.title}: sibling ${methodPart}(...) sink`,
      mode: 'pattern',
      patterns: [
        `$OBJ.${methodPart}($ARG + $OTHER, ...)`,
        `$OBJ.${methodPart}(\`...\${$X}...\`, ...)`,
        `$OBJ.${methodPart}($REQ.$FIELD, ...)`,
        `$OBJ.${methodPart}($INPUT[$$KEY], ...)`,
      ],
    })
  } else {
    candidates.push({
      id: `kovo.variant.${finding.id.slice(0, 12)}.sink`,
      engine: 'opengrep',
      languages: langs,
      severity: finding.severity === 'informational' ? 'medium' : finding.severity,
      ...(finding.cwe ? { cwe: finding.cwe } : {}),
      sinkKind: 'db_query',
      message: `Variant sweep for ${finding.title}: sibling unsafe query/sink call`,
      mode: 'pattern',
      patterns: ['$DB.query($SQL + $X, ...)', '$DB.query(`...${$X}...`, ...)'],
    })
  }

  // Optional reasoning LLM query synthesis
  const llmCall = reasoningCallFor(ctx)
  if (llmCall) {
    try {
      const resp = await llmCall({
        systemPrompt:
          'Synthesize 1-3 safe Opengrep/ast-grep JSON DynamicRuleSpec objects in {"rules": [...]} to find sibling variants of the confirmed bug.',
        userPrompt: `Finding: ${finding.title} (${finding.cwe ?? finding.category})\nFile: ${codeLocation.file}:${codeLocation.startLine}\nSnippet:\n${redact(snippet, ctx.secrets)}`,
      })
      const parsed = JSON.parse(stripJsonFences(resp)) as { rules?: unknown[] }
      if (Array.isArray(parsed.rules)) {
        for (const r of boundedVariantRules(parsed.rules)) candidates.push(r as DynamicRuleSpec)
      }
    } catch (err) {
      // keep deterministic query; record structured diagnostic warning
      pushAuditWarning(warnings, {
        stage: 'variant_sweep',
        repo: codeLocation.repo,
        analyzer: 'variant_sweep_llm',
        message: `Variant sweep LLM synthesis degraded to deterministic query: ${formatAuditError(err, ctx.secrets)}`,
      })
    }
  }

  const queries: VariantSweepQuery[] = []
  for (const cand of candidates) {
    const val = validateAndSerializeDynamicRule(cand)
    if (!val.ok) {
      rejected.push({ id: String((cand as { id?: unknown }).id ?? 'variant'), reason: val.reason })
      continue
    }
    queries.push({
      id: val.value.spec.id,
      engine: val.value.spec.engine,
      description: val.value.spec.message,
      rule: val.value,
    })
  }

  return { queries, rejected, ...(warnings.length > 0 ? { warnings } : {}) }
}

export async function runVariantSweepForFinding(
  ctx: SemanticAuditContext,
  params: {
    finding: Pick<
      Finding,
      'id' | 'origin' | 'title' | 'cwe' | 'category' | 'severity' | 'status' | 'codeLocations'
    >
    mountedRepos?: readonly string[]
    spec?: ProjectSecuritySpec
    maxMatches?: number
  },
): Promise<VariantSweepResult> {
  const { MAX_VARIANT_MATCHES_PER_FINDING, pushAuditWarning } = semanticAuditHost()
  const startedAt = Date.now()
  const { finding } = params
  if (finding.status !== 'confirmed' && finding.status !== 'static_verified') {
    throw new Error(
      `Variant sweep only runs on confirmed or static_verified findings (got "${finding.status}").`,
    )
  }
  const locs = finding.codeLocations ?? []
  if (locs.length === 0) {
    return {
      findingId: finding.id,
      repo: '',
      queriesExecuted: 0,
      rejectedQueries: [],
      rawMatches: [],
      newSuspects: [],
      durationMs: Date.now() - startedAt,
    }
  }

  const primaryLoc = locs[0]
  const cleanRepo = normalizeRepoIdentifier(primaryLoc.repo)
  const ownedSession = !ctx.session
  const session =
    ctx.session ??
    (await ctx.backend.openSession(ctx.assignment?.id ?? randomUUID(), ctx.signal, {
      reposDir: ctx.reposDir,
      runId: ctx.run.id,
    }))

  const warnings: SemanticAuditWarning[] = []
  try {
    // Read bounded snippet from StaticWorkspaceSnapshot when available, else inside --network none container
    let snippet = primaryLoc.snippet ?? ''
    if (!snippet && ctx.staticSnapshot) {
      const cached =
        ctx.staticSnapshot.sourceByPath.get(`${cleanRepo}/${primaryLoc.file}`) ??
        ctx.staticSnapshot.sourceByPath.get(primaryLoc.file)
      if (cached !== undefined) {
        const lines = cached.split('\n')
        const s = Math.max(0, primaryLoc.startLine - 4)
        const e = Math.min(lines.length, primaryLoc.endLine + 4)
        snippet = lines.slice(s, e).join('\n').slice(0, 2000)
      }
    }
    if (!snippet) {
      const readCode = `
import fs from 'node:fs';
import path from 'node:path';
const repoRoot = path.resolve('/repos', ${JSON.stringify(cleanRepo)});
const target = path.resolve(repoRoot, ${JSON.stringify(primaryLoc.file)});
if (!target.startsWith(repoRoot + '/')) process.exit(1);
const lines = fs.readFileSync(target, 'utf8').split('\\n');
const s = Math.max(0, ${primaryLoc.startLine} - 4);
const e = Math.min(lines.length, ${primaryLoc.endLine} + 4);
process.stdout.write(lines.slice(s, e).join('\\n').slice(0, 2000));
`
      try {
        const sr = await session.runScript(
          { runtime: 'node', code: readCode, timeoutMs: 10_000 },
          ctx.signal,
        )
        snippet = sr.stdout
      } catch (err) {
        snippet = ''
        pushAuditWarning(warnings, {
          stage: 'variant_sweep',
          repo: cleanRepo,
          analyzer: 'snippet_reader',
          message: `Failed reading finding snippet for ${primaryLoc.file}:${primaryLoc.startLine}: ${formatAuditError(err, ctx.secrets)}`,
        })
      }
    }

    const {
      queries,
      rejected,
      warnings: queryWarnings,
    } = await generateVariantSweepQueries(ctx, finding, primaryLoc, snippet, params.spec)
    for (const w of queryWarnings ?? []) pushAuditWarning(warnings, w)
    const rawTargetRepos = params.mountedRepos?.length ? params.mountedRepos : ctx.mountedRepos
    const targetRepos: string[] = []
    for (const r of rawTargetRepos) {
      try {
        targetRepos.push(normalizeRepoIdentifier(r))
      } catch (err) {
        pushAuditWarning(warnings, {
          stage: 'variant_sweep',
          repo: String(r).slice(0, 80),
          analyzer: 'normalizeRepoIdentifier',
          message: `Skipped invalid variant-sweep repository: ${formatAuditError(err, ctx.secrets)}`,
        })
      }
    }
    const reposToScan = targetRepos.length ? targetRepos : [cleanRepo]

    const allMatches: SemanticAuditSastFinding[] = []
    for (const rName of reposToScan) {
      const hits = await runValidatedDynamicRulesInWorker(
        session,
        rName,
        queries.map(q => q.rule),
        ctx.signal,
        ctx.secrets,
        warnings,
      )
      allMatches.push(...hits)
    }

    const overlapsOriginal = (m: SemanticAuditSastFinding) =>
      locs.some(l => m.file === l.file && m.line >= l.startLine - 1 && m.line <= l.endLine + 1)
    const maxOut = Math.max(
      1,
      Math.min(
        params.maxMatches ?? MAX_VARIANT_MATCHES_PER_FINDING,
        MAX_VARIANT_MATCHES_PER_FINDING,
      ),
    )
    const siblingMatches = allMatches.filter(m => !overlapsOriginal(m)).slice(0, maxOut)

    const newSuspects: SemanticAuditSuspect[] = siblingMatches.map(m => {
      const sinkKind = inferSinkKindFromFinding(m)
      const severity: SemanticAuditSuspect['severity'] = m.severity === 'info' ? 'low' : m.severity
      const cwe = m.cwe ?? finding.cwe ?? undefined
      return buildSuspect({
        stage: 'stage3_variant_sweep',
        origin: finding.origin,
        repo: cleanRepo,
        file: m.file,
        line: m.line,
        endLine: m.endLine,
        routeOrAction: m.file,
        authCheck: 'unknown (variant sweep sibling)',
        ownershipCheck: 'unknown',
        sinkKind,
        cwe,
        severity,
        priorityScore: computePriorityScore({
          severity,
          isUnguarded: true,
          hasPartialGuards: false,
          sinkKind,
          origin: finding.origin,
          hostTiers: ctx.hostTiers,
          corroborated: true,
        }),
        recommendedTier: 1,
        specialistProfile: mapSinkToSpecialist(sinkKind, cwe),
        hypothesis: `Variant sweep sibling of confirmed finding ${finding.id} (${finding.title}) at ${m.file}:${m.line}: ${m.message}`,
        ruleId: m.ruleId,
      })
    })

    if (ctx.storage && ctx.assignment && newSuspects.length > 0) {
      for (const s of newSuspects) {
        ctx.storage.addFact(ctx.run as Run, ctx.assignment, {
          kind: 'code_audit_suspect',
          origin: s.origin,
          summary: s.hypothesis,
          data: s.data as unknown as Record<string, unknown>,
          secrets: ctx.secrets,
        })
      }
    }

    return {
      findingId: finding.id,
      repo: cleanRepo,
      queriesExecuted: queries.length,
      rejectedQueries: rejected,
      rawMatches: siblingMatches,
      newSuspects,
      ...(warnings.length > 0 ? { warnings } : {}),
      durationMs: Date.now() - startedAt,
    }
  } finally {
    if (ownedSession) {
      await session.close().catch(() => undefined)
    }
  }
}
