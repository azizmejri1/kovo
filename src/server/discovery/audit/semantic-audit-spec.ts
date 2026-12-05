/**
 * Semantic-audit Stage 1 (IRIS-style): redacting reasoning-LLM call, dynamic-rule validation, and the
 * deterministic + LLM-merged ProjectSecuritySpec / dynamic-rule synthesis.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import { createHash } from 'node:crypto'
import type { LlmJudgeStreamOptions } from '../../core/ports/llm-judge.ts'
import type {
  SemanticAuditLlmPort,
  SemanticAuditWorkerSession,
} from '../../core/ports/semantic-audit-runtime.ts'
import { redact } from '../../redact.ts'
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import { formatAuditError } from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import {
  type DynamicRuleSpec,
  FORBIDDEN_RULE_TEXT_RE,
  type ValidatedDynamicRule,
  checkPatternSafety,
  dynamicRuleSpecSchema,
  serializeAstGrepRule,
  serializeOpengrepRule,
  stripJsonFences,
} from './semantic-audit-rules.ts'
import type {
  RepoContextSummary,
  SemanticAuditContext,
  SemanticAuditLlmCall,
  SemanticAuditWarning,
} from './semantic-audit-types.ts'

/** Wrap the injected reasoning port as a redacting single-shot text call (prompts never leave unredacted). */
export function createReasoningLlmCall(
  port: SemanticAuditLlmPort,
  options: Omit<LlmJudgeStreamOptions, 'fetch'> = {},
): SemanticAuditLlmCall {
  return async ({ systemPrompt, userPrompt }) => {
    const stream = port.openReasoningStream(
      {
        systemPrompt: redact(systemPrompt, options.secrets),
        messages: [
          { role: 'user', content: redact(userPrompt, options.secrets), timestamp: Date.now() },
        ],
        tools: [],
      },
      options,
    )
    let out = ''
    for await (const ev of stream) {
      if (ev.type === 'text_delta' && typeof ev.delta === 'string') out += ev.delta
    }
    const res = await stream.result()
    if (!out && Array.isArray(res.content)) {
      out = res.content
        .filter(
          (p): p is { type: 'text'; text: string } =>
            p.type === 'text' && typeof p.text === 'string',
        )
        .map(p => p.text)
        .join('')
    }
    return out.trim()
  }
}

export function reasoningCallFor(ctx: SemanticAuditContext): SemanticAuditLlmCall | undefined {
  if (ctx.llmCall) return ctx.llmCall
  if (!ctx.reasoningLlm) return undefined
  return createReasoningLlmCall(ctx.reasoningLlm, {
    runId: ctx.run.id,
    signal: ctx.signal,
    secrets: ctx.secrets,
    onUsage: ctx.onUsage,
  })
}

export function validateAndSerializeDynamicRule(
  raw: unknown,
): { ok: true; value: ValidatedDynamicRule } | { ok: false; reason: string } {
  const { validateSafeRegex } = semanticAuditHost()
  const parsed = dynamicRuleSpecSchema.safeParse(raw)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    return {
      ok: false,
      reason: `${issue?.path.join('.') || 'rule'}: ${issue?.message ?? 'invalid schema'}`,
    }
  }
  const spec = parsed.data

  if (FORBIDDEN_RULE_TEXT_RE.test(spec.id) || FORBIDDEN_RULE_TEXT_RE.test(spec.message)) {
    return { ok: false, reason: 'Rule metadata contains forbidden directives or URLs.' }
  }

  if (spec.mode === 'taint') {
    if (spec.engine !== 'opengrep')
      return { ok: false, reason: 'Taint mode is only supported for opengrep.' }
    if (!spec.taintSources?.length || !spec.taintSinks?.length) {
      return { ok: false, reason: 'Taint rules require non-empty taintSources and taintSinks.' }
    }
    for (const p of [...spec.taintSources, ...spec.taintSinks, ...(spec.taintSanitizers ?? [])]) {
      const err = checkPatternSafety(p)
      if (err) return { ok: false, reason: err }
    }
  } else {
    if (!spec.patterns?.length) {
      return { ok: false, reason: 'Pattern rules require at least one pattern.' }
    }
    for (const p of [...spec.patterns, ...(spec.excludePatterns ?? [])]) {
      const err = checkPatternSafety(p)
      if (err) return { ok: false, reason: err }
    }
  }

  for (const [mvar, re] of Object.entries(spec.metavariableRegex ?? {})) {
    const check = validateSafeRegex(re)
    if (!check.ok) return { ok: false, reason: `metavariableRegex.${mvar}: ${check.reason}` }
  }

  const yaml = spec.engine === 'opengrep' ? serializeOpengrepRule(spec) : serializeAstGrepRule(spec)
  if (Buffer.byteLength(yaml, 'utf8') > 16 * 1024) {
    return { ok: false, reason: 'Serialized rule YAML exceeds 16 KiB limit.' }
  }
  const sha256 = createHash('sha256').update(yaml).digest('hex')
  return { ok: true, value: { spec, yaml, sha256 } }
}

export function inferProjectSecuritySpecDeterministic(
  repo: string,
  context: RepoContextSummary,
): { spec: ProjectSecuritySpec; candidateRules: DynamicRuleSpec[] } {
  const { dynamicRuleLanguages, isTenantScopedGuard, projectSecuritySpecSchema } =
    semanticAuditHost()
  const combined = context.snippets.map(s => s.excerpt).join('\n')
  const sources: ProjectSecuritySpec['sources'] = [
    {
      name: 'HTTP Request Params/Body',
      kind: 'http_param',
      patterns: ['req.query', 'req.body', 'req.params', 'request.args', 'request.json'],
    },
  ]
  const authTenantGuards: ProjectSecuritySpec['authTenantGuards'] = []
  const sanitizers: ProjectSecuritySpec['sanitizers'] = [
    {
      name: 'Numeric Coercion',
      protectsAgainst: ['sqli', 'idor'],
      patterns: ['parseInt', 'Number', 'int'],
    },
  ]
  const sinks: ProjectSecuritySpec['sinks'] = [
    {
      name: 'Raw SQL Query',
      sinkKind: 'db_query',
      cwe: 'CWE-89',
      patterns: ['db.query', 'db.execute', '$queryRawUnsafe', '$executeRawUnsafe'],
      severity: 'critical',
    },
    {
      name: 'Outbound HTTP Fetch',
      sinkKind: 'outbound_fetch',
      cwe: 'CWE-918',
      patterns: ['fetch(', 'axios.get', 'requests.get'],
      severity: 'high',
    },
  ]
  const businessInvariants: ProjectSecuritySpec['businessInvariants'] = []
  const candidateRules: DynamicRuleSpec[] = []

  // Detect custom auth / tenant guard helper functions exported in repo
  const guardMatches = new Set<string>()
  for (const m of combined.matchAll(
    /\b(?:export\s+(?:async\s+)?function|function|const)\s+((?:require|check|assert|verify|ensure)[A-Z][A-Za-z0-9_]{2,48})/g,
  )) {
    guardMatches.add(m[1])
  }
  for (const g of guardMatches) {
    const isTenant = isTenantScopedGuard(g)
    authTenantGuards.push({
      name: g,
      kind: isTenant ? 'tenant_scope' : 'auth_middleware',
      patterns: [g],
      enforces: isTenant ? `Tenant/org isolation via ${g}` : `Authentication check via ${g}`,
    })
  }
  if (authTenantGuards.length === 0) {
    authTenantGuards.push({
      name: 'Session/Auth Guard',
      kind: 'session_check',
      patterns: ['requireAuth', 'requireSession', 'getServerSession'],
      enforces: 'Authenticated user session',
    })
  }

  // Detect custom DB / ORM wrapper functions (e.g., customDb.unsafeExec, prisma.$queryRawUnsafe, runUnsafe)
  const customSinkCalls = new Set<string>()
  for (const m of combined.matchAll(
    /\b([a-zA-Z_$][A-Za-z0-9_$]*\.(?:unsafeExec|rawExec|queryRaw|execSql|\$queryRawUnsafe|\$executeRawUnsafe))\s*\(/g,
  )) {
    customSinkCalls.add(m[1])
  }
  const ogLangs = context.languages.filter(l =>
    ['javascript', 'typescript', 'python', 'go', 'java', 'php', 'ruby'].includes(l),
  )
  const effectiveLangs = ogLangs.length ? ogLangs : ['typescript', 'javascript']

  for (const call of customSinkCalls) {
    const parts = call.split('.')
    const method = parts[parts.length - 1]
    sinks.push({
      name: `Custom DB Sink (${call})`,
      sinkKind: 'db_query',
      cwe: 'CWE-89',
      patterns: [call],
      severity: 'critical',
    })
    const ruleId = `kovo.dynamic.custom-sink-${method.replace(/[^a-z0-9]/gi, '').toLowerCase()}`
    candidateRules.push({
      id: ruleId,
      engine: 'opengrep',
      languages: dynamicRuleLanguages(effectiveLangs),
      severity: 'critical',
      cwe: 'CWE-89',
      sinkKind: 'db_query',
      message: `Dynamic rule: potential SQL injection via ${call}(...)`,
      mode: 'pattern',
      patterns: [`$OBJ.${method}($QUERY, ...)`, `$OBJ.${method}($QUERY)`],
    })
  }

  if (authTenantGuards.length > 0) {
    businessInvariants.push({
      id: 'inv-tenant-guard',
      description: `All privileged API routes and DB mutations must be dominated by ${authTenantGuards[0].name}.`,
      appliesTo: 'api_route,db_query,server_action',
      requiredGuard: authTenantGuards[0].name,
      cwe: 'CWE-862',
      severity: 'high',
    })
  }

  const spec = projectSecuritySpecSchema.parse({
    repo,
    languages: context.languages,
    frameworks: context.frameworks,
    ormLibraries: context.ormLibraries,
    authLibraries: context.authLibraries,
    sources,
    authTenantGuards,
    sanitizers,
    sinks,
    businessInvariants,
    generatedAt: Date.now(),
    usedLlm: false,
  })

  return { spec, candidateRules }
}

export async function extractProjectSecuritySpecAndRules(
  ctx: SemanticAuditContext,
  repo: string,
  session: SemanticAuditWorkerSession,
  options: { enableLlm?: boolean; staticSnapshot?: StaticWorkspaceSnapshot } = {},
): Promise<{
  spec: ProjectSecuritySpec
  rules: ValidatedDynamicRule[]
  rejectedRules: Array<{ ruleId: string; reason: string }>
  warnings?: SemanticAuditWarning[]
}> {
  const {
    MAX_DYNAMIC_RULES_PER_STAGE,
    collectRepoContextForSpec,
    projectSecuritySpecSchema,
    pushAuditWarning,
    specPromptExcerpts,
  } = semanticAuditHost()
  const context = await collectRepoContextForSpec(
    session,
    repo,
    ctx.signal,
    options.staticSnapshot ?? ctx.staticSnapshot,
  )
  const warnings: SemanticAuditWarning[] = [...(context.warnings ?? [])]
  const deterministic = inferProjectSecuritySpecDeterministic(context.repo, context)
  let spec = deterministic.spec
  const rawRuleCandidates: unknown[] = [...deterministic.candidateRules]

  const llmCall = options.enableLlm !== false ? reasoningCallFor(ctx) : undefined

  if (llmCall && context.snippets.length > 0) {
    try {
      const snippetText = specPromptExcerpts(context.snippets)
      const systemPrompt = [
        'You are a white-box security architect extracting a ProjectSecuritySpec and targeted Opengrep/ast-grep dynamic rules.',
        'Output ONLY valid JSON matching { "spec": { ... }, "dynamicRules": [ ... ] }.',
        'Never emit fix: directives, YAML anchors (&/*), URLs, or wildcard-only patterns like $X.',
      ].join(' ')
      const userPrompt = [
        `Repository: ${context.repo}`,
        `Languages: ${context.languages.join(', ')}`,
        `Detected frameworks: ${context.frameworks.join(', ') || 'unknown'}`,
        'Excerpts:',
        snippetText,
      ].join('\n')

      const rawResp = await llmCall({ systemPrompt, userPrompt })
      const parsedJson = JSON.parse(stripJsonFences(rawResp)) as {
        spec?: Record<string, unknown>
        dynamicRules?: unknown[]
      }
      if (parsedJson.spec && typeof parsedJson.spec === 'object') {
        const merged = projectSecuritySpecSchema.safeParse({
          ...deterministic.spec,
          ...parsedJson.spec,
          repo: context.repo,
          generatedAt: Date.now(),
          usedLlm: true,
        })
        if (merged.success) spec = merged.data
      }
      if (Array.isArray(parsedJson.dynamicRules)) {
        rawRuleCandidates.push(...parsedJson.dynamicRules)
      }
    } catch (err) {
      // Deterministic baseline remains active on LLM failure/malformed JSON; record structured diagnostic.
      pushAuditWarning(warnings, {
        stage: 'stage1_spec_llm',
        repo: context.repo,
        analyzer: 'spec_llm',
        message: `Stage-1 LLM spec/rule synthesis degraded to deterministic baseline: ${formatAuditError(err, ctx.secrets)}`,
      })
    }
  }

  const rules: ValidatedDynamicRule[] = []
  const rejectedRules: Array<{ ruleId: string; reason: string }> = []
  const seenRuleIds = new Set<string>()
  for (const cand of rawRuleCandidates) {
    if (rules.length >= MAX_DYNAMIC_RULES_PER_STAGE) break
    const res = validateAndSerializeDynamicRule(cand)
    if (!res.ok) {
      const id =
        cand && typeof cand === 'object' && typeof (cand as { id?: unknown }).id === 'string'
          ? (cand as { id: string }).id
          : 'invalid-rule'
      rejectedRules.push({ ruleId: id, reason: res.reason })
      continue
    }
    if (seenRuleIds.has(res.value.spec.id)) continue
    seenRuleIds.add(res.value.spec.id)
    rules.push(res.value)
  }

  return { spec, rules, rejectedRules, ...(warnings.length > 0 ? { warnings } : {}) }
}
