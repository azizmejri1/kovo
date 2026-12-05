/**
 * Semantic-audit Stage 3 (Big Sleep / Aardvark-style) git-history miner: bounded sandboxed `git log` /
 * `git show` scan for historical security-fix commits, removed guards, and regression suspects.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import type { SemanticAuditWorkerSession } from '../../core/ports/semantic-audit-runtime.ts'
import { redact } from '../../redact.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import { formatAuditError, mapSinkToSpecialist } from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import { normalizeRepoIdentifier, sanitizeGitDiffBase } from './semantic-audit-rules.ts'
import { buildSuspect, computePriorityScore } from './semantic-audit-suspects.ts'
import type {
  AuditSinkKind,
  GitHistoryMiningResult,
  GitSecurityCommitSignal,
  SemanticAuditContext,
  SemanticAuditSuspect,
  SemanticAuditWarning,
} from './semantic-audit-types.ts'

export async function mineGitSecurityHistory(
  ctx: SemanticAuditContext,
  repo: string,
  session: SemanticAuditWorkerSession,
  _spec: ProjectSecuritySpec,
  options: { maxCommits?: number; diffBase?: string } = {},
): Promise<GitHistoryMiningResult> {
  const {
    MAX_GIT_COMMITS_TO_MINE,
    SECURITY_COMMIT_RE,
    extractRemovedGuardsFromDiff,
    gitCandidateSeeds,
    gitMinerSinkKind,
    pushAuditWarning,
    securityCommitKeywords,
  } = semanticAuditHost()
  const cleanRepo = normalizeRepoIdentifier(repo)
  const maxCommits = Math.max(
    1,
    Math.min(options.maxCommits ?? MAX_GIT_COMMITS_TO_MINE, MAX_GIT_COMMITS_TO_MINE),
  )
  const safeDiffBase = sanitizeGitDiffBase(options.diffBase)
  const rangeArg = safeDiffBase ? `${safeDiffBase}..HEAD` : undefined

  const script = `
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
const repoRoot = path.resolve('/repos', ${JSON.stringify(cleanRepo)});
const gitDir = path.join(repoRoot, '.git');
if (!fs.existsSync(gitDir)) {
  process.stdout.write(JSON.stringify({ available: false, reason: 'No .git directory in mounted repository.' }));
  process.exit(0);
}
const baseArgs = ['-C', repoRoot, '-c', 'safe.directory=*', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null'];
try {
  execFileSync('git', [...baseArgs, 'rev-parse', '--git-dir'], { encoding: 'utf8', timeout: 5000 });
} catch {
  process.stdout.write(JSON.stringify({ available: false, reason: 'Invalid git repository.' }));
  process.exit(0);
}
const logArgs = [...baseArgs, 'log', '-n', String(${maxCommits}), '--no-merges', '--pretty=format:===COMMIT===%H%x09%aI%x09%s', '--name-only'];
if (${JSON.stringify(rangeArg ?? null)}) logArgs.push(${JSON.stringify(rangeArg ?? '')});
let logOut = '';
try {
  logOut = execFileSync('git', logArgs, { encoding: 'utf8', timeout: 10000, maxBuffer: 2 * 1024 * 1024 });
} catch (err) {
  process.stdout.write(JSON.stringify({ available: false, reason: 'git log failed' }));
  process.exit(0);
}
const commits = [];
for (const block of logOut.split('===COMMIT===').slice(1)) {
  const lines = block.trim().split('\\n');
  const [sha, committedAt, ...subjParts] = (lines[0] || '').split('\\t');
  const subject = subjParts.join('\\t');
  const touchedFiles = lines.slice(1).map(s => s.trim()).filter(Boolean).slice(0, 40);
  commits.push({ sha, committedAt, subject, touchedFiles });
}
// Inspect real unified diffs for removed guards/sanitizers (bounded to first 30 commits).
const diffErrors = [];
for (let i = 0; i < Math.min(commits.length, 30); i += 1) {
  try {
    commits[i].diff = execFileSync('git', [...baseArgs, 'show', '--unified=3', '--no-color', '--format=', commits[i].sha], {
      encoding: 'utf8', timeout: 8000, maxBuffer: 1024 * 1024,
    }).slice(0, 30000);
  } catch (err) {
    commits[i].diff = '';
    if (diffErrors.length < 8) diffErrors.push(String(commits[i].sha).slice(0, 12) + ': ' + String(err?.message || err || 'git show failed').slice(0, 140));
  }
}
process.stdout.write(JSON.stringify({ available: true, commits, diffErrors }));
`

  const warnings: SemanticAuditWarning[] = []
  let parsed: {
    available?: boolean
    reason?: string
    commits?: Array<{
      sha: string
      committedAt?: string
      subject: string
      touchedFiles: string[]
      diff?: string
    }>
    diffErrors?: string[]
  } = {}
  try {
    const res = await session.runScript(
      { runtime: 'node', code: script, timeoutMs: 20_000 },
      ctx.signal,
    )
    parsed = JSON.parse(res.stdout || '{}')
  } catch (err) {
    const detail = formatAuditError(err, ctx.secrets)
    pushAuditWarning(warnings, {
      stage: 'stage3_git_miner',
      repo: cleanRepo,
      analyzer: 'git_history_miner',
      message: `Git history worker invocation failed: ${detail}`,
    })
    return {
      repo: cleanRepo,
      available: false,
      reason: `Git history worker invocation failed: ${detail}`,
      commitsScanned: 0,
      securityCommits: [],
      suspects: [],
      warnings,
    }
  }
  for (const diffErr of parsed.diffErrors ?? []) {
    pushAuditWarning(warnings, {
      stage: 'stage3_git_miner',
      repo: cleanRepo,
      analyzer: 'git_show',
      message: `Commit diff skipped: ${formatAuditError(diffErr, ctx.secrets)}`,
    })
  }

  if (!parsed.available) {
    return {
      repo: cleanRepo,
      available: false,
      reason: parsed.reason ?? 'No git history available.',
      commitsScanned: 0,
      securityCommits: [],
      suspects: [],
    }
  }

  const commits = parsed.commits ?? []
  const securityCommits: GitSecurityCommitSignal[] = []
  const suspects: SemanticAuditSuspect[] = []
  const origin = ctx.approvedOrigins[0]

  for (const c of commits) {
    const kwMatch = c.subject.match(SECURITY_COMMIT_RE)
    if (!kwMatch) continue
    const matchedKeywords = securityCommitKeywords(c.subject)
    const removedGuards = c.diff ? extractRemovedGuardsFromDiff(c.diff) : []
    const redactedRemoved = removedGuards.map(g => ({
      ...g,
      snippet: redact(g.snippet, ctx.secrets),
    }))
    const signalEntry: GitSecurityCommitSignal = {
      commitSha: c.sha,
      subject: redact(c.subject, ctx.secrets),
      committedAt: c.committedAt,
      matchedKeywords,
      touchedFiles: c.touchedFiles,
      removedChecksOrGuards: redactedRemoved.map(g => `${g.file}:${g.line} ${g.snippet}`),
      ...(redactedRemoved.length ? { removedGuardLocations: redactedRemoved } : {}),
      candidatePatterns: gitCandidateSeeds(redactedRemoved, c.touchedFiles, f => ({
        file: f,
        line: 1,
        snippet: redact(c.subject, ctx.secrets),
        reason: 'touched file',
      })).map(g => ({
        file: g.file,
        line: g.line,
        snippet: g.snippet,
        reason: `Historical security fix commit (${matchedKeywords.join(', ')})${redactedRemoved.length ? ' removed guard/sanitizer' : ''}`,
      })),
    }
    securityCommits.push(signalEntry)

    const target =
      redactedRemoved[0] ??
      (c.touchedFiles.length > 0 ? { file: c.touchedFiles[0], line: 1, snippet: '' } : null)
    if (origin && target) {
      const targetFile = target.file
      const targetLine = Math.max(1, target.line)
      const sinkKind: AuditSinkKind = gitMinerSinkKind(c.subject, target.snippet)
      const hypothesis =
        redactedRemoved.length > 0
          ? `Historical security fix (${c.sha.slice(0, 8)}: "${redact(c.subject, ctx.secrets)}") removed a guard/sanitizer at ${targetFile}:${targetLine} ("${redact(target.snippet, ctx.secrets).slice(0, 120)}"); audit sibling routes/handlers for an incomplete patch or regression.`
          : `Historical security fix (${c.sha.slice(0, 8)}: "${redact(c.subject, ctx.secrets)}") touched ${targetFile}; audit sibling routes/handlers for incomplete patch or regression.`
      suspects.push(
        buildSuspect({
          stage: 'stage3_git_miner',
          origin,
          repo: cleanRepo,
          file: targetFile,
          line: targetLine,
          routeOrAction: targetFile,
          authCheck: 'unknown (historical security patch)',
          ownershipCheck: 'unknown',
          sinkKind,
          severity: 'high',
          priorityScore: computePriorityScore({
            severity: 'high',
            isUnguarded: true,
            hasPartialGuards: false,
            sinkKind,
            origin,
            hostTiers: ctx.hostTiers,
          }),
          recommendedTier: sinkKind === 'api_route' ? 2 : 1,
          specialistProfile: mapSinkToSpecialist(sinkKind),
          hypothesis,
        }),
      )
    }
  }

  return {
    repo: cleanRepo,
    available: true,
    commitsScanned: commits.length,
    securityCommits,
    suspects,
    ...(warnings.length > 0 ? { warnings } : {}),
  }
}
