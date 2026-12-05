import { extname } from 'node:path'
import { z } from 'zod'
import type { SemanticAuditWorkerSession } from '../../core/ports/semantic-audit-runtime.ts'
import type { ProgramGraph, StaticCodeLead } from '../graph/program-graph.ts'
import {
  SNAPSHOT_SEMANTIC_SOURCE_EXTS,
  snapshotSourceFiles,
  type StaticWorkspaceSnapshot,
} from '../../static-workspace-snapshot.ts'
import {
  type AuditSinkKind,
  type CallGraphIndex,
  type GitHistoryMiningResult,
  type RepoContextSummary,
  type SemanticAuditContext,
  type SemanticAuditSuspect,
  type SemanticAuditWarning,
  type SinkBackwardPath,
  projectSecuritySpecInvariantSchema,
  projectSecuritySpecSanitizerSchema,
  projectSecuritySpecSinkSchema,
  projectSecuritySpecSourceSchema,
} from './semantic-audit-types.ts'
import {
  MAX_REGEX_LENGTH,
  type ValidatedDynamicRule,
  YAML_ANCHOR_ALIAS_RE,
  YAML_TAG_RE,
  normalizeRepoIdentifier,
} from './semantic-audit-rules.ts'
import { EXT_TO_LANG, detectRepoStackFromSnippets, formatAuditError } from './semantic-audit-helpers.ts'
import { type CallGraphCustomPatterns, bindSemanticAuditHost } from './semantic-audit-host.ts'
import { extractProjectSecuritySpecAndRules as extractSpecAndRulesStage } from './semantic-audit-spec.ts'
import { analyzeSinkBackwardPaths as analyzeSinkBackwardPathsStage } from './semantic-audit-taint.ts'
import { buildRepoCallGraph as buildRepoCallGraphStage } from './semantic-audit-callgraph.ts'
import { scoreAndBuildSuspects as scoreAndBuildSuspectsStage } from './semantic-audit-suspects.ts'
import { mineGitSecurityHistory as mineGitSecurityHistoryStage } from './semantic-audit-git-miner.ts'

// Public surface split into cohesive sub-modules; re-exported here so every importer keeps one stable path.
// Stage sub-modules reach the ratchet-bounded primitives below through the host port bound at the end of this file.
export {
  auditSinkKindSchema,
  projectSecuritySpecInvariantSchema,
  projectSecuritySpecSanitizerSchema,
  projectSecuritySpecSinkSchema,
  projectSecuritySpecSourceSchema,
} from './semantic-audit-types.ts'
export type {
  AuditSinkKind,
  CallGraphEdge,
  CallGraphIndex,
  CallGraphNode,
  GitHistoryMiningResult,
  GitSecurityCommitSignal,
  RepoContextSummary,
  ResolvedEntrypoint,
  ResolvedEntrypointHop,
  SemanticAuditContext,
  SemanticAuditLlmCall,
  SemanticAuditPipelineOptions,
  SemanticAuditPipelineResult,
  SemanticAuditSuspect,
  SemanticAuditWarning,
  SinkBackwardPath,
  VariantSweepResult,
} from './semantic-audit-types.ts'
export {
  MAX_REGEX_LENGTH,
  dynamicRuleSpecSchema,
  normalizeRepoIdentifier,
  sanitizeGitDiffBase,
} from './semantic-audit-rules.ts'
export type { DynamicRuleSpec, ValidatedDynamicRule, VariantSweepQuery } from './semantic-audit-rules.ts'
export {
  codeAuditSuspectLocationKey,
  combineCallGraphs,
  dedupeCodeAuditSuspects,
  normalizeReconRoute,
  reconcileSuspectWithEndpoints,
  routeTemplateParamNames,
} from './semantic-audit-helpers.ts'
export {
  createReasoningLlmCall,
  inferProjectSecuritySpecDeterministic,
  validateAndSerializeDynamicRule,
} from './semantic-audit-spec.ts'
export { callGraphFromProgramGraph, resolveSuspectEntrypoint } from './semantic-audit-callgraph.ts'
export {
  generateVariantSweepQueries,
  runValidatedDynamicRulesInWorker,
  runVariantSweepForFinding,
} from './semantic-audit-variant-sweep.ts'

// ============================================================================
// Constants & Security Guardrails
// ============================================================================

export const MAX_AUDIT_SUSPECTS_CEILING = 80
export const DEFAULT_AUDIT_SUSPECTS_BUDGET = 40
export const MAX_DYNAMIC_RULES_PER_STAGE = 24
export const MAX_GIT_COMMITS_TO_MINE = 200
export const MAX_VARIANT_MATCHES_PER_FINDING = 40

const SECURITY_COMMIT_RE = /\b(?:fix(?:e[sd])?|patch|vuln(?:erability)?|cve-\d{4}-\d+|cwe-\d+|auth(?:z|entication)?|perm(?:ission)?|idor|bola|bfla|csrf|xsrf|xss|sqli|sql\s*injection|ssrf|xxe|ssti|rce|bypass|sanitiz(?:e|er|ation)|escap(?:e|ing)|tenant|ownership|rbac|acl|jwt|oauth|redirect|traversal|prototype\s*pollution|mass\s*assignment|race)\b/i

// ============================================================================
// Zod Schemas & TypeScript Interfaces
// ============================================================================

export const projectSecuritySpecGuardSchema = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z.enum(['auth_middleware', 'session_check', 'tenant_scope', 'ownership_check', 'role_check', 'csrf_check', 'webhook_signature']),
  patterns: z.array(z.string().trim().min(1).max(200)).min(1).max(16),
  enforces: z.string().trim().min(1).max(240),
  file: z.string().trim().max(300).optional(),
})

export const projectSecuritySpecSchema = z.object({
  repo: z.string().trim().min(1).max(200),
  languages: z.array(z.string().trim().min(1).max(40)).max(16).default([]),
  frameworks: z.array(z.string().trim().min(1).max(64)).max(16).default([]),
  ormLibraries: z.array(z.string().trim().min(1).max(64)).max(16).default([]),
  authLibraries: z.array(z.string().trim().min(1).max(64)).max(16).default([]),
  sources: z.array(projectSecuritySpecSourceSchema).max(40).default([]),
  authTenantGuards: z.array(projectSecuritySpecGuardSchema).max(40).default([]),
  sanitizers: z.array(projectSecuritySpecSanitizerSchema).max(40).default([]),
  sinks: z.array(projectSecuritySpecSinkSchema).max(40).default([]),
  businessInvariants: z.array(projectSecuritySpecInvariantSchema).max(32).default([]),
  generatedAt: z.number().int().nonnegative(),
  usedLlm: z.boolean().default(false),
})
export type ProjectSecuritySpec = z.output<typeof projectSecuritySpecSchema>

const MAX_SEMANTIC_AUDIT_WARNINGS = 64

function pushAuditWarning(
  warnings: SemanticAuditWarning[],
  warning: SemanticAuditWarning,
): void {
  if (warnings.length >= MAX_SEMANTIC_AUDIT_WARNINGS) return
  warnings.push(warning)
}

const REMOVED_GUARD_RE = /\b(?:auth|authorize|authenticate|require[A-Z_]|require\s*\(|session|permission|ownership|tenant(?:Id|_id)?|org(?:Id|_id)?|csrf|xsrf|sanitiz|escape|validate|validateOrThrow|allowlist|whitelist|isAdmin|role|roles|acl|rbac|policy|req\.user|currentUser)\b/i

/** Parse `git show --unified=3` output for removed authorization/sanitizer lines. */
export function extractRemovedGuardsFromDiff(
  diff: string,
  maxResults = 12,
): Array<{ file: string; line: number; snippet: string }> {
  const out: Array<{ file: string; line: number; snippet: string }> = []
  let currentFile = ''
  let newLine = 0
  for (const raw of diff.split('\n')) {
    if (raw.startsWith('+++ b/')) {
      currentFile = raw.slice(6).trim()
      continue
    }
    const hunk = raw.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/)
    if (hunk) {
      newLine = Number(hunk[1])
      continue
    }
    if (raw.startsWith('-') && !raw.startsWith('---')) {
      const snippet = raw.slice(1).trim()
      if (snippet && REMOVED_GUARD_RE.test(snippet) && currentFile && !/^\s*(?:#|\/\/|\*)/.test(snippet)) {
        out.push({ file: currentFile, line: Math.max(1, newLine), snippet: snippet.slice(0, 240) })
        if (out.length >= maxResults) return out
      }
      continue
    }
    if (!raw.startsWith('-')) newLine += 1
  }
  return out
}

// ============================================================================
// Validation & Sanitization Layer
// ============================================================================

export function validateSafeRegex(pattern: string): { ok: true } | { ok: false; reason: string } {
  if (!pattern || typeof pattern !== 'string') return { ok: false, reason: 'Regex pattern must be non-empty.' }
  if (pattern.length > MAX_REGEX_LENGTH) return { ok: false, reason: `Regex exceeds ${MAX_REGEX_LENGTH} character limit.` }
  if (/[\0\r\n]/.test(pattern)) return { ok: false, reason: 'Regex contains forbidden control characters.' }
  if (/\\[1-9]/.test(pattern)) return { ok: false, reason: 'Regex backreferences are not allowed.' }
  if (/\(\?<[=!]/.test(pattern)) return { ok: false, reason: 'Regex lookbehinds are not allowed.' }
  if (/\([^)]*[+*][^)]*\)\s*[+*{]/.test(pattern) || /(\.\*|\.\+){2,}/.test(pattern)) {
    return { ok: false, reason: 'Regex risks catastrophic backtracking (ReDoS).' }
  }
  try {
    new RegExp(pattern)
  } catch {
    return { ok: false, reason: 'Invalid regular expression syntax.' }
  }
  return { ok: true }
}

export function validateRawRuleYaml(yamlText: string, engine: 'opengrep' | 'ast-grep'): { ok: boolean; reason?: string } {
  if (!yamlText || Buffer.byteLength(yamlText, 'utf8') > 16 * 1024) {
    return { ok: false, reason: 'Rule YAML must be non-empty and <= 16 KiB.' }
  }
  if (yamlText.includes('\0')) return { ok: false, reason: 'Rule YAML contains null bytes.' }
  if (YAML_ANCHOR_ALIAS_RE.test(yamlText)) return { ok: false, reason: 'YAML anchors/aliases are not allowed.' }
  if (YAML_TAG_RE.test(yamlText)) return { ok: false, reason: 'YAML custom tags (!!) are not allowed.' }
  if (/(?:^|\n)\s*(?:fix|fix-regex)\s*:/i.test(yamlText)) return { ok: false, reason: 'fix/fix-regex directives are forbidden.' }
  for (const m of yamlText.matchAll(/(?:pattern-regex|regex)\s*:\s*["']?([^\n"']+)["']?/g)) {
    const chk = validateSafeRegex(m[1].trim())
    if (!chk.ok) return { ok: false, reason: chk.reason }
  }
  if (engine === 'opengrep') {
    if (!/(?:^|\n)rules\s*:/.test(yamlText) || !/(?:^|\n)\s*-\s*id\s*:/.test(yamlText)) {
      return { ok: false, reason: 'Opengrep YAML must declare rules: and - id:.' }
    }
  } else {
    if (!/(?:^|\n)id\s*:/.test(yamlText) || !/(?:^|\n)rule\s*:/.test(yamlText)) {
      return { ok: false, reason: 'ast-grep YAML must declare id: and rule:.' }
    }
  }
  return { ok: true }
}

// ============================================================================
// Stage 1: IRIS-Style ProjectSecuritySpec + Dynamic Rule Generation
// ============================================================================

function fileSecurityRelevance(relPath: string): number {
  const rel = relPath.toLowerCase()
  let score = 0
  if (/(route|router|controller|handler|endpoint|api)/.test(rel)) score += 8
  if (/(middleware|auth|session|login|jwt|oauth|permission|rbac|acl)/.test(rel)) score += 7
  if (/(db|database|orm|query|repository|model|schema|migration)/.test(rel)) score += 5
  if (/(graphql|resolver|trpc)/.test(rel)) score += 6
  if (/(server|app|main|index)\./.test(rel)) score += 3
  if (/(test|spec|mock|fixture)/.test(rel)) score -= 7
  if (/(readme|license|changelog|docs?\/)/.test(rel)) score -= 8
  return score
}

function collectRepoContextFromSnapshot(snapshot: StaticWorkspaceSnapshot, cleanRepo: string): RepoContextSummary {
  const files = snapshotSourceFiles(snapshot, { extensions: SNAPSHOT_SEMANTIC_SOURCE_EXTS, repoPrefix: cleanRepo }).slice(0, 400)
  files.sort((a, b) => fileSecurityRelevance(b.path) - fileSecurityRelevance(a.path) || a.path.localeCompare(b.path))
  const langs = new Set<string>()
  const snippets: Array<{ file: string; excerpt: string }> = []
  let total = 0
  for (const f of files) {
    const lang = EXT_TO_LANG[extname(f.path).toLowerCase()]
    if (lang) langs.add(lang)
    if (snippets.length < 40 && total < 44_000 && Buffer.byteLength(f.content, 'utf8') <= 128 * 1024) {
      const txt = f.content.slice(0, 1800)
      snippets.push({ file: f.path, excerpt: txt })
      total += txt.length
    }
  }
  return {
    repo: cleanRepo,
    filesScanned: files.length,
    languages: langs.size ? [...langs] : ['typescript'],
    ...detectRepoStackFromSnippets(snippets),
    snippets,
  }
}

export async function collectRepoContextForSpec(
  session: SemanticAuditWorkerSession,
  repo: string,
  signal: AbortSignal,
  staticSnapshot?: StaticWorkspaceSnapshot,
): Promise<RepoContextSummary> {
  const cleanRepo = normalizeRepoIdentifier(repo)
  if (staticSnapshot) return collectRepoContextFromSnapshot(staticSnapshot, cleanRepo)
  const code = `
import fs from 'node:fs'; import path from 'node:path';
const repoRoot = path.resolve('/repos', ${JSON.stringify(cleanRepo)});
const skip = new Set(['node_modules','.git','dist','build','.next','.venv','venv','__pycache__','vendor','target']);
const langMap = ${JSON.stringify(EXT_TO_LANG)};
const files = [];
(function walk(d) {
  if (files.length >= 400) return;
  let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    if (files.length >= 400) break;
    if (skip.has(e.name) || e.isSymbolicLink()) continue;
    const full = path.join(d, e.name);
    if (e.isDirectory()) walk(full);
    else { const ext = path.extname(e.name).toLowerCase(); if (ext in langMap || ext === '.json') files.push(full); }
  }
})(repoRoot);
const relScore = (f) => {
  const r = path.relative(repoRoot, f).toLowerCase();
  return (/(route|router|controller|handler|endpoint|api)/.test(r)?8:0)+(/(middleware|auth|session|login|jwt|oauth|permission|rbac|acl)/.test(r)?7:0)+(/(db|database|orm|query|repository|model|schema|migration)/.test(r)?5:0)+(/(graphql|resolver|trpc)/.test(r)?6:0)+(/(server|app|main|index)\\./.test(r)?3:0)-(/(test|spec|mock|fixture)/.test(r)?7:0)-(/(readme|license|changelog|docs?\\/)/.test(r)?8:0);
};
files.sort((a, b) => relScore(b) - relScore(a) || a.localeCompare(b));
const langs = new Set(), snippets = []; let total = 0;
for (const f of files) {
  const lang = langMap[path.extname(f).toLowerCase()]; if (lang) langs.add(lang);
  if (snippets.length < 40 && total < 44000) {
    try { if (fs.lstatSync(f).size <= 128*1024) { const txt = fs.readFileSync(f, 'utf8').slice(0, 1800); snippets.push({ file: path.relative(repoRoot, f), excerpt: txt }); total += txt.length; } } catch {}
  }
}
process.stdout.write(JSON.stringify({ filesScanned: files.length, languages: [...langs], snippets }));
`
  try {
    const res = await session.runScript({ runtime: 'node', code, timeoutMs: 20_000 }, signal)
    const parsed = JSON.parse(res.stdout || '{}') as { filesScanned?: number; languages?: string[]; snippets?: Array<{ file: string; excerpt: string }> }
    const snippets = Array.isArray(parsed.snippets) ? parsed.snippets : []
    return {
      repo: cleanRepo,
      filesScanned: Number(parsed.filesScanned ?? snippets.length),
      languages: Array.isArray(parsed.languages) && parsed.languages.length ? parsed.languages : ['typescript'],
      ...detectRepoStackFromSnippets(snippets),
      snippets,
    }
  } catch (err) {
    return {
      repo: cleanRepo,
      filesScanned: 0,
      languages: ['typescript'],
      frameworks: [],
      ormLibraries: [],
      authLibraries: [],
      snippets: [],
      warnings: [{
        stage: 'stage1_context',
        repo: cleanRepo,
        analyzer: 'collectRepoContextForSpec',
        message: `Worker context scan failed: ${formatAuditError(err)}`,
      }],
    }
  }
}

export function extractProjectSecuritySpecAndRules(
  ctx: SemanticAuditContext,
  repo: string,
  session: SemanticAuditWorkerSession,
  options: { enableLlm?: boolean; staticSnapshot?: StaticWorkspaceSnapshot } = {},
): ReturnType<typeof extractSpecAndRulesStage> {
  return extractSpecAndRulesStage(ctx, repo, session, options)
}

/** Sandboxed opengrep / ast-grep runner script for one engine's validated rules (bounded, temp files unlinked). */
function buildDynamicRuleWorkerScript(
  cleanRepo: string,
  engine: 'opengrep' | 'ast-grep',
  engineRules: ReadonlyArray<ValidatedDynamicRule>,
): string {
  const items = engineRules.map(r => ({ id: r.spec.id, cwe: r.spec.cwe, yaml: r.yaml }))
  const isOg = engine === 'opengrep'
  return `
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
const repoRoot = path.resolve('/repos', ${JSON.stringify(cleanRepo)});
const rules = ${JSON.stringify(items)};
const isOg = ${JSON.stringify(isOg)};
const findings = [];
const errors = [];
const tmpFiles = [];
try {
  if (isOg) { fs.mkdirSync('/tmp/.config', { recursive: true }); fs.mkdirSync('/tmp/.cache', { recursive: true }); }
  for (const rule of rules) {
    const p = '/tmp/kovo-dyn-' + (isOg ? 'og-' : 'sg-') + randomUUID() + '.yaml';
    tmpFiles.push(p);
    fs.writeFileSync(p, rule.yaml, { mode: 0o600 });
    try {
      const args = isOg
        ? ['scan', '--config', p, '--json', '--no-git-ignore', '--quiet', repoRoot]
        : ['scan', '--rule', p, '--json=compact', repoRoot];
      const opts = {
        encoding: 'utf8', timeout: 45000, maxBuffer: 4 * 1024 * 1024,
        ...(isOg ? { env: { ...process.env, HOME: '/tmp', XDG_CONFIG_HOME: '/tmp/.config', XDG_CACHE_HOME: '/tmp/.cache', OPENGREP_SEND_METRICS: 'off' } } : {}),
      };
      const parsed = JSON.parse(execFileSync(isOg ? 'opengrep' : 'ast-grep', args, opts) || (isOg ? '{}' : '[]'));
      if (isOg) {
        for (const r of parsed.results || []) {
          const sevRaw = String(r.extra?.severity || '').toLowerCase();
          findings.push({
            engine: 'opengrep', ruleId: String(r.check_id || rule.id),
            severity: sevRaw === 'error' ? 'high' : sevRaw === 'warning' ? 'medium' : 'info',
            file: path.relative(repoRoot, r.path || ''), line: Number(r.start?.line || 1),
            endLine: r.end?.line ? Number(r.end.line) : undefined,
            message: String(r.extra?.message || 'Dynamic rule match').slice(0, 400),
            maskedPreview: String(r.extra?.lines || '').trim().slice(0, 240),
            cwe: rule.cwe || undefined,
          });
        }
      } else {
        for (const m of Array.isArray(parsed) ? parsed : []) {
          findings.push({
            engine: 'ast-grep', ruleId: String(m.ruleId || rule.id), severity: 'high',
            file: path.relative(repoRoot, m.file || ''), line: Number(m.range?.start?.line || 0) + 1,
            endLine: m.range?.end?.line !== undefined ? Number(m.range.end.line) + 1 : undefined,
            message: String(m.message || 'Dynamic ast-grep match').slice(0, 400),
            maskedPreview: String(m.text || '').trim().replace(/\\s+/g, ' ').slice(0, 240),
            cwe: rule.cwe || undefined,
          });
        }
      }
    } catch (err) {
      if (errors.length < 16) errors.push({ ruleId: rule.id, message: String(err?.message || err || 'rule execution failed').slice(0, 200) });
    }
  }
} finally {
  for (const f of tmpFiles) { try { fs.unlinkSync(f); } catch {} }
}
process.stdout.write(JSON.stringify({ findings, errors }));
`
}

// ============================================================================
// Stage 2: ProgramGraph-Backed Call Graph, Taint-Qualified Sinks & Dominance
// ============================================================================

const SINK_CALL_PATTERNS: Partial<Record<AuditSinkKind, RegExp>> = {
  db_query: /(?:\.[ \t]{0,8}(?:query|execute|raw|exec|prepare|queryRow|executeQuery|executeUpdate)|\$queryRawUnsafe|\$executeRawUnsafe|queryRaw|executeRaw|createQuery|createNativeQuery|findBySql|whereRaw|havingRaw|orderByRaw|unsafeExec|rawExec|execSql|sql\.raw|text|from_statement)[ \t]{0,8}\(/i,
  outbound_fetch: /\b(?:fetch|axios(?:\.[A-Za-z]{1,16})?|got|superagent|http\.(?:get|request|Get|Post|NewRequest)|https\.(?:get|request)|requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|session\.(?:get|post))[ \t]{0,8}\(/,
  redirect: /\b(?:res\.redirect|NextResponse\.redirect|sendRedirect|Redirect|redirect)[ \t]{0,8}\(/,
  upload_storage: /\b(?:readFileSync|readFile|writeFileSync|writeFile|createReadStream|createWriteStream|FileInputStream|Files\.(?:read|write|newInputStream)|os\.(?:Open|ReadFile|WriteFile)|open)[ \t]{0,8}\(/,
  other: /\b(?:execSync|execFile|exec|spawnSync|spawn|os\.system|subprocess\.(?:run|call|Popen|check_output)|render_template_string|render_template|ejs\.render|pug\.render|res\.render|renderTemplate|renderToString|render|sendFile|system)[ \t]{0,8}\(/,
}
const UNTRUSTED_INPUT_RE = /\b(?:req\.(?:params|query|body|headers|cookies|url|originalUrl|path|file|files)|request\.(?:args|form|json|data|values|headers|cookies|GET|POST|query_params)|ctx\.(?:request|params|query|body)|searchParams\.get|formData\s*\(|c\.(?:Param|Query|PostForm|ShouldBind)|r\.URL\.Query|r\.FormValue|chi\.URLParam|getParameter\s*\(|params\s*\[)|@(?:Param|Query|Body|Headers|PathVariable|RequestParam|RequestBody)\b/
const SANITIZER_CALL_RE = /\b(parseInt|Number|parseFloat|Boolean|encodeURIComponent|path\.basename|DOMPurify\.sanitize|escapeHtml|int|float|strconv\.Atoi|Integer\.parseInt|UUID\.fromString)\s*\(/g
const DIRECT_SANITIZER_WRAP_RE = /^(?:parseInt|Number|parseFloat|Boolean|encodeURIComponent|path\.basename|int|float|strconv\.Atoi|Integer\.parseInt|UUID\.fromString)\s*\(/

export function buildRepoCallGraph(
  session: SemanticAuditWorkerSession | undefined,
  repo: string,
  spec: ProjectSecuritySpec,
  signal: AbortSignal,
  staticSnapshot?: StaticWorkspaceSnapshot,
  programGraph?: ProgramGraph,
): Promise<CallGraphIndex> {
  return buildRepoCallGraphStage(session, repo, spec, signal, staticSnapshot, programGraph)
}

export function analyzeSinkBackwardPaths(
  graph: CallGraphIndex,
  spec: ProjectSecuritySpec,
  options: { maxDepth?: number; sourceByPath?: ReadonlyMap<string, string> } = {},
): SinkBackwardPath[] {
  return analyzeSinkBackwardPathsStage(graph, spec, options)
}

export function scoreAndBuildSuspects(params: Parameters<typeof scoreAndBuildSuspectsStage>[0]): SemanticAuditSuspect[] {
  return scoreAndBuildSuspectsStage(params)
}

// ============================================================================
// Stage 3: Big Sleep / Aardvark-Style Git-History Miner & Variant Sweep
// ============================================================================

export function mineGitSecurityHistory(
  ctx: SemanticAuditContext,
  repo: string,
  session: SemanticAuditWorkerSession,
  _spec: ProjectSecuritySpec,
  options: { maxCommits?: number; diffBase?: string } = {},
): Promise<GitHistoryMiningResult> {
  return mineGitSecurityHistoryStage(ctx, repo, session, _spec, options)
}

// ============================================================================
// Bounded evidence windows & vocabularies served to the stage sub-modules
// ============================================================================

function isTenantScopedGuard(guard: string): boolean {
  return /org|tenant|owner|member/i.test(guard)
}

function dynamicRuleLanguages(effectiveLangs: string[]): string[] {
  return effectiveLangs.filter(l => l === 'typescript' || l === 'javascript').length
    ? ['typescript', 'javascript']
    : effectiveLangs.slice(0, 2)
}

function specPromptExcerpts(snippets: ReadonlyArray<{ file: string; excerpt: string }>): string {
  return snippets
    .slice(0, 16)
    .map(s => `### ${s.file}\n${s.excerpt.slice(0, 900)}`)
    .join('\n\n')
}

function callGraphCustomPatterns(spec: ProjectSecuritySpec): CallGraphCustomPatterns {
  return {
    customGuardPatterns: spec.authTenantGuards.flatMap(g => g.patterns).slice(0, 40),
    customSanitizerPatterns: spec.sanitizers.flatMap(s => s.patterns).slice(0, 40),
    customSinkPatterns: spec.sinks
      .flatMap(sk => sk.patterns.map(p => ({ pattern: p, sinkKind: sk.sinkKind })))
      .slice(0, 40),
  }
}

function boundedStaticLeads(leads: readonly StaticCodeLead[]): readonly StaticCodeLead[] {
  return leads.slice(0, 20)
}

function securityCommitKeywords(subject: string): string[] {
  return [...new Set(subject.match(new RegExp(SECURITY_COMMIT_RE.source, 'gi')) ?? [])].map(k => k.toLowerCase())
}

function gitCandidateSeeds<Removed, Touched>(
  removed: readonly Removed[],
  touchedFiles: readonly string[],
  fromTouched: (file: string) => Touched,
): Array<Removed | Touched> {
  return removed.length > 0
    ? removed.slice(0, 4)
    : touchedFiles.slice(0, 4).map(f => fromTouched(f))
}

function gitMinerSinkKind(subject: string, snippet: string): AuditSinkKind {
  return /idor|bola|bfla|tenant|ownership|auth/i.test(subject) || REMOVED_GUARD_RE.test(snippet)
    ? 'api_route'
    : 'db_query'
}

function variantSinkCallMatch(snippet: string): RegExpMatchArray | null {
  return snippet.match(/\b([A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafeExec|exec|execSync|fetch|redirect))\s*\(/)
}

function boundedVariantRules(rules: unknown[]): unknown[] {
  return rules.slice(0, 4)
}

bindSemanticAuditHost({
  MAX_DYNAMIC_RULES_PER_STAGE,
  MAX_GIT_COMMITS_TO_MINE,
  MAX_VARIANT_MATCHES_PER_FINDING,
  SECURITY_COMMIT_RE,
  SINK_CALL_PATTERNS,
  UNTRUSTED_INPUT_RE,
  SANITIZER_CALL_RE,
  DIRECT_SANITIZER_WRAP_RE,
  projectSecuritySpecSchema,
  pushAuditWarning,
  validateSafeRegex,
  collectRepoContextForSpec,
  extractRemovedGuardsFromDiff,
  buildDynamicRuleWorkerScript,
  isTenantScopedGuard,
  dynamicRuleLanguages,
  specPromptExcerpts,
  callGraphCustomPatterns,
  boundedStaticLeads,
  securityCommitKeywords,
  gitCandidateSeeds,
  gitMinerSinkKind,
  variantSinkCallMatch,
  boundedVariantRules,
})
