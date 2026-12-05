/**
 * Patch validation: static applicability/syntax checks (Gate 1) and the dynamic multi-hop composite
 * chain patch-retest (broker replay runner assembly, terminal readback, verdict).
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import type { BrokerExchangeResult } from '../boundary/transport/broker.ts'
import type {
  CausalEdgeBinding, CompositeProofReceipt, CompositeReceiptVerification, HostAsyncPollRecord, HostBrowserTrace, HostOobEvent,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import { redact } from '../redact.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoRelativePath } from '../verify/inline/exec-verify.ts'
import { withConfinedPolicyJudgeRepoLoader } from '../verify/policy-loader.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../verify/script/agent-script-proof.ts'
import {
  createBrokerReplayRunnerState, findReplaySpecStepBody, normalizeReplayHttpMethod, prepareBrokerCompositePreconditions,
  rebuildStoredReplayHeaders, type BrokerReplayRunnerState,
} from './patch-workflow-context.ts'
import { replayBrokerCompositeHop } from './patch-workflow-generate.ts'
import {
  TRANSPORT_ERR_RE, UNBUILDABLE_TERMINAL_REASON_RE, buildCompositeDag, checkCompositeRetestHealth, checkProducerEdge,
  collectEmitted, computeCompositeRetestProofDigest, copyRepoTreeWithoutSymlinks, emptyHopSummary, errCodeOf,
  hasValidCompositeProofDigest, inspectRecordsForError, is2xx, isFixAfterInChangedHunks, isSecurity4xx, isTransportOr5xx,
  normalizeRepoRelPath, persistCompositeRetestMetadata, remapOracleInputIds, safeReadRepoFile,
} from './patch-workflow-git.ts'
import {
  compositeProofReceiptSchema, detectHttpPreconditionDrift, hasVaultScrubbedToken, patchWorkflowHost,
  type BrokerCompositeReplayContext, type CompositeBrokeCausalEdge, type CompositeHopReplayOutcome, type CompositeHopReplayResult,
  type CompositeHopReplaySummary, type CompositePatchReplayRunner, type CompositePatchRetestProof,
  type CompositePatchRetestVerdict, type CompositePreconditionSetupResult, type HopArt, type PatchApplicabilityResult,
  type PatchCodeLocation, type PatchSyntaxCheckResult, type RetestCompositeChainParams,
} from './patch-workflow-types.ts'

const requireFromHere = createRequire(import.meta.url)
let cachedTsMod: typeof import('typescript') | null | undefined

function loadTypeScriptSync(): typeof import('typescript') | null {
  if (cachedTsMod !== undefined) return cachedTsMod
  try {
    const loaded = requireFromHere('typescript') as typeof import('typescript') & { default?: typeof import('typescript') }
    cachedTsMod = loaded.default ?? loaded
  } catch { cachedTsMod = null }
  return cachedTsMod
}

const SYNTAX_UNAVAILABLE_PREFIX = 'KOVO_SYNTAX_UNAVAILABLE:'

const PATCH_SYNTAX_CHECK_SCRIPT = [
  "import { execFileSync } from 'node:child_process'",
  "import { copyFileSync, cpSync, mkdirSync, readFileSync, rmSync } from 'node:fs'",
  "import { dirname, join, resolve } from 'node:path'",
  "const manifest = JSON.parse(readFileSync('/evidence/patch_syntax_manifest.json', 'utf8'))",
  "const reposRoot = resolve('/repos'), repoSrc = resolve(reposRoot, manifest.repo)",
  "if (!repoSrc.startsWith(reposRoot + '/')) throw new Error('Invalid repo path')",
  "const workRepo = resolve('/tmp/work-repo'); mkdirSync(workRepo, { recursive: true }); cpSync(repoSrc, workRepo, { recursive: true })",
  "for (const rel of manifest.deletedFiles ?? []) { const t = resolve(workRepo, rel); if (!t.startsWith(workRepo + '/')) throw new Error('Invalid deleted file path'); rmSync(t, { force: true }) }",
  "for (const e of manifest.files ?? []) { const t = resolve(workRepo, e.origName); if (!t.startsWith(workRepo + '/')) throw new Error('Invalid modified file path'); mkdirSync(dirname(t), { recursive: true }); copyFileSync(join('/evidence', e.stagedName), t) }",
  "const unavailable = []",
  "const runBin = (bin, args, origName) => { try { const out = execFileSync(bin, args, { cwd: workRepo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); "
    + "if (out) process.stdout.write(out); return true } catch (err) { if (err && err.code === 'ENOENT') { const l = '" + SYNTAX_UNAVAILABLE_PREFIX
    + "' + bin + ':' + origName; unavailable.push(l); console.log(l); return false } if (err?.stdout) process.stdout.write(String(err.stdout)); "
    + "if (err?.stderr) process.stderr.write(String(err.stderr)); process.exit(typeof err?.status === 'number' && err.status !== 0 ? err.status : 1) } }",
  "let ranCheck = false",
  "for (const e of manifest.files ?? []) { const n = e.origName, s = join('/evidence', e.stagedName)",
  "  if (/\\.(?:[cm]?js)$/i.test(n)) ranCheck = runBin(process.execPath, ['--check', s], n) || ranCheck",
  "  else if (/\\.py$/i.test(n)) ranCheck = runBin('python3', ['-m', 'py_compile', s], n) || ranCheck",
  "  else if (/\\.go$/i.test(n)) ranCheck = runBin('go', ['vet', './' + n], n) || ranCheck",
  "  else if (/\\.(?:java|kt)$/i.test(n)) { mkdirSync('/tmp/kovo-javac', { recursive: true }); ranCheck = runBin('javac', ['-proc:none', '-d', '/tmp/kovo-javac', s], n) || ranCheck }",
  "  else if (/\\.jsx$/i.test(n)) { const l = '" + SYNTAX_UNAVAILABLE_PREFIX + "jsx:' + n; unavailable.push(l); console.log(l) }",
  "}",
  "const tsFiles = (manifest.files ?? []).filter(e => /\\.(?:[cm]?ts|tsx)$/i.test(e.origName))",
  "if (tsFiles.length > 0) { if (manifest.hasTsconfig) ranCheck = runBin('tsc', ['--noEmit', '--skipLibCheck', '-p', join(workRepo, 'tsconfig.json')], "
    + "tsFiles.map(e => e.origName).join(',')) || ranCheck; else for (const f of tsFiles) { const l = '" + SYNTAX_UNAVAILABLE_PREFIX
    + "tsc_no_tsconfig:' + f.origName; unavailable.push(l); console.log(l) } }",
  "if (!ranCheck && unavailable.length === 0) console.log('syntax-ok')",
].join('\n') + '\n'

function checkTsSyntaxSync(tsMod: typeof import('typescript'), fileName: string, source: string): string | null {
  const res = tsMod.transpileModule(source, {
    fileName,
    reportDiagnostics: true,
    compilerOptions: { allowJs: true, jsx: tsMod.JsxEmit.Preserve, target: tsMod.ScriptTarget.ESNext, module: tsMod.ModuleKind.ESNext },
  })
  const errs = (res.diagnostics ?? []).filter(d => d.category === tsMod.DiagnosticCategory.Error)
  return errs.length > 0 ? errs.map(d => tsMod.flattenDiagnosticMessageText(d.messageText, '\n')).join('; ') : null
}

function checkBalancedDelimiters(content: string, isPython: boolean): string | null {
  const stack: string[] = []
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' }
  let mode: '' | "'" | '"' | '`' | "'''" | '"""' | 'line' | 'block' = ''
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]!, next = content[i + 1] ?? '', tri = content.slice(i, i + 3)
    if (mode === 'line') { if (ch === '\n') mode = ''; continue }
    if (mode === 'block') { if (ch === '*' && next === '/') { mode = ''; i += 1 } continue }
    if (mode === "'''" || mode === '"""') {
      if (ch === '\\') { i += 1; continue }
      if (tri === mode) { mode = ''; i += 2 }
      continue
    }
    if (mode === "'" || mode === '"' || mode === '`') {
      if (ch === '\\') { i += 1; continue }
      if (ch === mode || (mode !== '`' && ch === '\n')) mode = ''
      continue
    }
    if (isPython && ch === '#') { mode = 'line'; continue }
    if (!isPython && ch === '/' && next === '/') { mode = 'line'; i += 1; continue }
    if (!isPython && ch === '/' && next === '*') { mode = 'block'; i += 1; continue }
    if (isPython && (tri === "'''" || tri === '"""')) { mode = tri; i += 2; continue }
    if (ch === "'" || ch === '"' || (!isPython && ch === '`')) { mode = ch; continue }
    if (pairs[ch]) stack.push(pairs[ch]!)
    else if (ch === ')' || ch === ']' || ch === '}') {
      const exp = stack.pop()
      if (exp !== ch) return `unbalanced delimiter "${ch}"${exp ? ` (expected "${exp}")` : ''}`
    }
  }
  return stack.length > 0 ? `unclosed delimiter(s): expected ${stack.reverse().join('')}` : null
}

/** Deterministic post-patch static AST sanity check (TS/JS parse, JSON parse, conflict markers, balanced delimiters). */
export function verifyStaticAstPostPatch(workDir: string, filesModified: readonly string[]): { ok: boolean; issues: string[] } {
  const issues: string[] = []
  const tsMod = loadTypeScriptSync()
  for (const rel of filesModified) {
    const isJsTs = /\.(?:[cm]?[jt]sx?)$/i.test(rel), isJson = /\.json$/i.test(rel)
    const isOtherCode = /\.(?:py|go|java|kt|rb|php|rs|cs|c|cc|cpp|h|hpp)$/i.test(rel)
    if (!isJsTs && !isJson && !isOtherCode) continue
    let content = ''
    try { content = readFileSync(join(workDir, rel), 'utf8') } catch { issues.push(`${rel}: unreadable after patch`); continue }
    if (/^(?:<{7}|={7}|>{7})/m.test(content)) issues.push(`${rel}: unresolved merge-conflict marker`)
    if (isJson) {
      try { JSON.parse(content) } catch (err) { issues.push(`${rel}: invalid JSON (${err instanceof Error ? err.message : String(err)})`) }
      continue
    }
    if (isJsTs && tsMod) {
      const err = checkTsSyntaxSync(tsMod, rel, content)
      if (err) issues.push(`${rel}: syntax error (${err})`)
      continue
    }
    const delimErr = checkBalancedDelimiters(content, /\.py$/i.test(rel))
    if (delimErr) issues.push(`${rel}: ${delimErr}`)
  }
  return { ok: issues.length === 0, issues }
}

async function runLocalOfflineSyntaxCheck(
  workDir: string,
  jsLike: string[],
  pyLike: string[],
  fallbackNote?: string,
): Promise<PatchSyntaxCheckResult> {
  const outputs: string[] = []
  let ran = false, passed = true, toolchainUnavailable = false
  let tsMod = loadTypeScriptSync()
  if (jsLike.length > 0 && !tsMod) {
    try { const imp = await import('typescript'); tsMod = imp.default ?? imp } catch { tsMod = null }
  }
  for (const rel of jsLike) {
    const fullPath = join(workDir, rel)
    if (tsMod) {
      ran = true
      const err = checkTsSyntaxSync(tsMod, rel, readFileSync(fullPath, 'utf8'))
      if (!err) outputs.push(`OK: ts syntax check ${rel}`)
      else { passed = false; outputs.push(`FAIL: ${rel}: ${err}`) }
    } else if (!/\.(?:[cm]?ts|tsx|jsx)$/i.test(rel)) {
      ran = true
      try { execFileSync(process.execPath, ['--check', fullPath], { stdio: 'pipe', timeout: 10_000 }); outputs.push(`OK: node --check ${rel}`) }
      catch (err) { passed = false; outputs.push(`FAIL: ${rel}: ${((err as { stderr?: Buffer }).stderr?.toString('utf8') ?? String(err)).trim()}`) }
    } else {
      toolchainUnavailable = true; passed = false; outputs.push(`toolchain_unavailable: typescript (${rel})`)
    }
  }
  for (const rel of pyLike) {
    try { execFileSync('python3', ['-m', 'py_compile', join(workDir, rel)], { stdio: 'pipe', timeout: 10_000 }); ran = true; outputs.push(`OK: py_compile ${rel}`) }
    catch (err) {
      if ((err as { code?: string })?.code === 'ENOENT') { toolchainUnavailable = true; passed = false; outputs.push(`toolchain_unavailable: python3 (${rel})`) }
      else { ran = true; passed = false; outputs.push(`FAIL: ${rel}: ${((err as { stderr?: Buffer }).stderr?.toString('utf8') ?? String(err)).trim()}`) }
    }
  }
  if (fallbackNote && !ran) outputs.push(fallbackNote)
  return {
    ran, command: ran ? 'offline syntax check (ts/node/py_compile) + static AST sanity' : undefined,
    passed, ...(toolchainUnavailable ? { toolchainUnavailable: true } : {}), output: outputs.join('\n').slice(0, 2000) || undefined,
  }
}

const failApplicability = (error: string, output?: string): PatchApplicabilityResult => ({
  applicable: false, filesModified: [], syntaxCheck: { ran: false, passed: false, ...(output ? { output } : {}) },
  hasSubstantiveDiffChange: false, citedFileModified: false, fixAppliedToCitedFile: false, error,
})

export async function verifyPatchApplicability(params: {
  repoRoot: string; repo: string; reposDir: string; diff: string; fixBefore: string
  fixAfter?: string; codeLocations: readonly PatchCodeLocation[]; backend?: WorkerBackend; signal?: AbortSignal
  runId?: string
}): Promise<PatchApplicabilityResult> {
  const { repoRoot, repo, reposDir, diff, fixBefore, fixAfter, codeLocations, backend, signal, runId } = params
  const primaryRelFile = codeLocations.length > 0 ? normalizeRepoRelPath(codeLocations[0]!.file) : null
  if (primaryRelFile && isSensitiveRepoRelativePath(primaryRelFile)) {
    return failApplicability(`Refusing access to sensitive repository path: ${primaryRelFile}.`, `Sensitive path denied: ${primaryRelFile}`)
  }
  const originalCitedContent = primaryRelFile ? safeReadRepoFile(repoRoot, primaryRelFile) : null
  if (fixBefore.trim() && codeLocations.length > 0) {
    const primary = codeLocations[0]!
    if (originalCitedContent === null) return failApplicability(`Referenced file ${primary.file} does not exist in ${repo}.`, `File not found: ${primary.file}`)
    if (!originalCitedContent.includes(fixBefore)) return failApplicability(`fixBefore does not match ${primary.file} verbatim.`, 'fixBefore mismatch')
  }

  const workDir = mkdtempSync(join(tmpdir(), 'kovo-patch-check-'))
  try {
    const parsedPatches = parseUnifiedDiff(diff)
    const sensitiveTarget = parsedPatches.find(fp => isSensitiveRepoRelativePath(fp.normalizedPath))
    if (sensitiveTarget) {
      return failApplicability(`Refusing patch targeting sensitive repository path: ${sensitiveTarget.normalizedPath}.`, `Sensitive path denied: ${sensitiveTarget.normalizedPath}`)
    }
    const hasSubstantiveDiffChange = parsedPatches.some(fp => fp.hunks.some(h => h.entries.some(e => e.kind === 'add' || e.kind === 'remove')))
    copyRepoTreeWithoutSymlinks(repoRoot, workDir, { excludeSensitive: true })
    const { filesModified } = applyUnifiedDiffToDirectory(workDir, diff)

    const deletedPaths = new Set(parsedPatches.filter(fp => fp.isDelete).map(fp => normalizeRepoRelPath(fp.normalizedPath)))
    const survivingFiles = filesModified.filter(f => !deletedPaths.has(normalizeRepoRelPath(f)))
    const normalizedModified = new Set(filesModified.map(normalizeRepoRelPath))
    const citedFileModified = primaryRelFile ? normalizedModified.has(primaryRelFile) : filesModified.length > 0

    let fixAppliedToCitedFile = false
    if (primaryRelFile && citedFileModified) {
      if (deletedPaths.has(primaryRelFile)) {
        fixAppliedToCitedFile = fixAfter !== undefined && fixAfter.trim() === ''
      } else {
        const patched = safeReadRepoFile(workDir, primaryRelFile)
        if (patched !== null && originalCitedContent !== null && patched.replace(/\r\n/g, '\n') !== originalCitedContent.replace(/\r\n/g, '\n')) {
          fixAppliedToCitedFile = fixAfter !== undefined
            ? isFixAfterInChangedHunks(parsedPatches, primaryRelFile, patched.replace(/\r\n/g, '\n'), fixBefore.replace(/\r\n/g, '\n'), fixAfter.replace(/\r\n/g, '\n'))
            : true
        }
      }
    } else if (!primaryRelFile && hasSubstantiveDiffChange && filesModified.length > 0) {
      fixAppliedToCitedFile = true
    }

    const jsLike = survivingFiles.filter(f => /\.(?:[cm]?js|[cm]?ts|jsx|tsx)$/i.test(f))
    const pyLike = survivingFiles.filter(f => /\.py$/i.test(f))
    const compiledExternal = survivingFiles.filter(f => /\.(?:go|java|kt)$/i.test(f))
    let syntaxCheck: PatchSyntaxCheckResult = { ran: false, passed: true }
    const unavailableTools: string[] = []

    if (backend) {
      try {
        const safeRepo = repo.replace(/^\/+|\/+$/g, '')
        if (!safeRepo || safeRepo.startsWith('-') || safeRepo.includes('..') || /[\x00-\x1f\x7f\\]/.test(safeRepo)) {
          throw new Error(`Unsafe repository name for syntax check: ${repo}`)
        }
        const manifestEntries = survivingFiles.map((f, idx) => ({ origName: f, stagedName: `patched_${idx}${extname(f) || '.txt'}` }))
        const scriptFiles = [
          ...survivingFiles.map((f, idx) => ({ name: `patched_${idx}${extname(f) || '.txt'}`, content: readFileSync(join(workDir, f), 'utf8') })),
          { name: 'patch_syntax_manifest.json', content: JSON.stringify({ repo: safeRepo, files: manifestEntries, deletedFiles: [...deletedPaths], hasTsconfig: existsSync(join(workDir, 'tsconfig.json')) }) },
          { name: 'patch_syntax_check.mjs', content: PATCH_SYNTAX_CHECK_SCRIPT },
        ]
        const descs = survivingFiles.flatMap(n => /\.(?:[cm]?js)$/i.test(n) ? [`node --check ${n}`] : /\.py$/i.test(n) ? [`py_compile ${n}`] : /\.go$/i.test(n) ? [`go vet ${n}`] : /\.(?:java|kt)$/i.test(n) ? [`javac ${n}`] : [])
        if (survivingFiles.some(f => /\.(?:[cm]?ts|tsx)$/i.test(f)) && existsSync(join(workDir, 'tsconfig.json'))) descs.push('tsc --noEmit')

        const res = await backend.run(
          { assignmentId: randomUUID(), files: scriptFiles, command: 'node /evidence/patch_syntax_check.mjs', outputs: [], timeoutMs: 30_000 },
          signal ?? AbortSignal.timeout(35_000),
          { reposDir, ...(runId ? { runId } : {}) },
        )
        const combinedOut = (res.stdout + '\n' + res.stderr).trim()
        if (res.exitCode !== 0) {
          syntaxCheck = { ran: true, command: descs.join(' && ') || 'air-gapped tmpfs copy check', passed: false, output: combinedOut.slice(0, 2000) }
        } else {
          const unavailJsTs: string[] = [], unavailPy: string[] = []
          for (const line of combinedOut.split('\n').map(l => l.trim()).filter(l => l.startsWith(SYNTAX_UNAVAILABLE_PREFIX))) {
            const rest = line.slice(SYNTAX_UNAVAILABLE_PREFIX.length), colon = rest.indexOf(':')
            const tool = colon >= 0 ? rest.slice(0, colon) : rest, files = colon >= 0 ? rest.slice(colon + 1) : ''
            if (tool === 'tsc' || tool === 'tsc_no_tsconfig' || tool === 'jsx') unavailJsTs.push(...files.split(',').filter(Boolean))
            else if (tool === 'python3') unavailPy.push(...files.split(',').filter(Boolean))
            else unavailableTools.push(`${tool}:${files}`)
          }
          if (unavailJsTs.length || unavailPy.length) {
            const localRes = await runLocalOfflineSyntaxCheck(workDir, [...new Set(unavailJsTs)], [...new Set(unavailPy)])
            if (localRes.toolchainUnavailable) unavailableTools.push(localRes.output ?? 'local_fallback_unavailable')
            syntaxCheck = {
              ran: localRes.ran || descs.length > 0, command: [descs.join(' && '), localRes.command].filter(Boolean).join(' + ') || 'offline syntax fallback',
              passed: localRes.passed && unavailableTools.length === 0, ...(unavailableTools.length > 0 ? { toolchainUnavailable: true } : {}),
              output: [combinedOut, localRes.output ?? ''].filter(Boolean).join('\n').slice(0, 2000),
            }
          } else {
            syntaxCheck = {
              ran: unavailableTools.length === 0, command: descs.join(' && ') || 'air-gapped tmpfs copy check',
              passed: unavailableTools.length === 0, ...(unavailableTools.length > 0 ? { toolchainUnavailable: true } : {}),
              output: (unavailableTools.length > 0 ? `toolchain_unavailable: ${unavailableTools.join(', ')}\n${combinedOut}` : combinedOut).trim().slice(0, 2000),
            }
          }
        }
      } catch (err) {
        syntaxCheck = await runLocalOfflineSyntaxCheck(workDir, jsLike, pyLike, err instanceof Error ? err.message : undefined)
        unavailableTools.push(...compiledExternal.map(f => `${extname(f).slice(1)}:${f}`))
      }
    } else {
      syntaxCheck = await runLocalOfflineSyntaxCheck(workDir, jsLike, pyLike)
      unavailableTools.push(...compiledExternal.map(f => `${extname(f).slice(1)}:${f}`))
    }

    const staticAst = verifyStaticAstPostPatch(workDir, survivingFiles)
    if (!staticAst.ok) {
      syntaxCheck = { ...syntaxCheck, ran: true, passed: false, output: [syntaxCheck.output ?? '', ...staticAst.issues.map(i => `FAIL: static AST: ${i}`)].filter(Boolean).join('\n').slice(0, 2000) }
    } else if (unavailableTools.length > 0) {
      syntaxCheck = { ...syntaxCheck, ran: false, passed: false, toolchainUnavailable: true, output: [`toolchain_unavailable: ${unavailableTools.join(', ')}`, syntaxCheck.output ?? ''].filter(Boolean).join('\n').slice(0, 2000) }
    } else if (!syntaxCheck.ran) {
      syntaxCheck = { ...syntaxCheck, ran: true, command: 'offline static AST sanity', output: 'OK: static AST sanity check' }
    }

    return {
      applicable: true, filesModified, syntaxCheck, hasSubstantiveDiffChange, citedFileModified, fixAppliedToCitedFile,
      ...(!syntaxCheck.passed ? {
        error: syntaxCheck.toolchainUnavailable
          ? `Syntax toolchain unavailable (refusing false-green pass): ${syntaxCheck.output}`
          : `Offline syntax check failed: ${syntaxCheck.output}`,
      } : {}),
    }
  } catch (err) {
    return failApplicability(err instanceof Error ? err.message : String(err))
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

async function readbackBrokerCompositeTerminalState(
  s: BrokerReplayRunnerState,
  { receipt, signal }: Parameters<NonNullable<CompositePatchReplayRunner['readbackTerminalState']>>[0],
): Promise<Awaited<ReturnType<NonNullable<CompositePatchReplayRunner['readbackTerminalState']>>>> {
  const { ctx, defaultAttackerPersona, lookupOriginalExchange, lookupFact, recordReplayedExchange, buildSignedEntry } = s
  const entries: HostTranscriptEntry[] = []
  const postRbIds: string[] = []
  for (const rbId of receipt.terminalImpact.postChainReadbackExchangeIds) {
    const rbFact = lookupFact(rbId)
    const orig = lookupOriginalExchange(rbId)
    if (!rbFact && !orig) continue
    const persona = rbFact?.actor ?? orig?.personaHandle ?? defaultAttackerPersona
    const rbMethod = normalizeReplayHttpMethod(rbFact?.method ?? orig!.method)
    const rbPath = rbFact?.pathAndQuery ?? orig!.pathAndQuery
    const { headers: rbHeaders, redactedHeaders } = rebuildStoredReplayHeaders({
      rawHeaders: rbFact?.requestHeaders ?? orig?.reqHeaders,
      personaHandle: persona,
      grant: ctx.grant,
    })
    if (redactedHeaders.length > 0 || hasVaultScrubbedToken(rbPath)) {
      return { status: 'inconclusive', errorCode: 'REDACTED_READBACK_UNAVAILABLE', reason: `Terminal readback exchange "${rbId}" contains redacted request material unavailable in host factLog.` }
    }
    const rbBody = rbFact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, rbMethod, rbPath)
    let res: BrokerExchangeResult
    try {
      res = await ctx.broker.executeHttp({
        origin: rbFact?.origin ?? orig!.origin,
        method: rbMethod,
        pathAndQuery: rbPath,
        ...(persona ? { persona } : {}),
        ...(rbHeaders ? { headers: rbHeaders } : {}),
        ...(rbBody !== undefined && rbBody !== null ? { body: rbBody } : {}),
        followRedirects: false,
        sessionGroupRole: 'control',
        ...(ctx.runId ? { runId: ctx.runId } : {}),
        ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
      }, ctx.grant, signal ?? AbortSignal.timeout(30_000))
    } catch (err) {
      return {
        status: 'transport_error',
        errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
        reason: `Terminal readback failed: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    if (isTransportOr5xx(res.status)) {
      return { status: 'transport_error', httpStatus: res.status, errorCode: `HTTP_${res.status}`, reason: `Terminal readback returned HTTP ${res.status}` }
    }
    if (res.status === 401 && persona) {
      return { status: 'inconclusive', httpStatus: res.status, errorCode: 'SESSION_DRIFTED', reason: `Authenticated terminal readback returned HTTP 401 (session drifted).` }
    }
    const origStatus = rbFact?.status ?? orig?.status ?? null
    if (is2xx(origStatus)) {
      const drift = detectHttpPreconditionDrift({ status: res.status, body: res.body, isTerminalHop: false, hopIndex: 0, originalStatus: origStatus })
      if (drift) return { status: 'precondition_changed', httpStatus: res.status, errorCode: 'PRECONDITION_CHANGED', reason: `Terminal readback: ${drift}` }
    }
    const newId = recordReplayedExchange(res, 'readback')
    postRbIds.push(newId)
    entries.push(buildSignedEntry({
      exchangeId: newId,
      res,
      arm: 'control',
      evidenceRole: 'post_chain_readback',
      personaHandle: persona,
      ...(rbBody ? { requestBody: rbBody } : {}),
    }))
  }
  return {
    status: 'ok',
    ...(entries.length ? { entries } : {}),
    ...(postRbIds.length ? { postChainReadbackExchangeIds: postRbIds } : {}),
  }
}

function createBrokerCompositePatchReplayRunner(
  ctx: BrokerCompositeReplayContext,
  signingKey: string,
  nowFn: () => number,
): CompositePatchReplayRunner {
  const state = createBrokerReplayRunnerState(ctx, signingKey, nowFn)
  return {
    preparePreconditions: setup => prepareBrokerCompositePreconditions(state, setup),
    replayHop: hopCtx => replayBrokerCompositeHop(state, hopCtx),
    readbackTerminalState: readback => readbackBrokerCompositeTerminalState(state, readback),
  }
}

export async function retestCompositeChainPatch(params: RetestCompositeChainParams): Promise<CompositePatchRetestProof> {
  const retestId = params.retestId ?? randomUUID(), nowFn = params.now ?? Date.now
  const testedAt = () => new Date(nowFn()).toISOString()
  const finalize = (chainId: string, terminalVulnClass: string, terminalHopId: string, verdict: CompositePatchRetestVerdict, summary: string, opts: {
    topoOrder?: string[]; hopResults?: CompositeHopReplaySummary[]; exchangeIds?: string[]; patchBrokeHopId?: string | null
    brokeCausalEdge?: CompositeBrokeCausalEdge | null; brokeReason?: string | null; benignPrefixHops?: string[]; compositeVerification?: CompositeReceiptVerification
  } = {}): CompositePatchRetestProof => {
    const isFixed = verdict === 'fixed'
    const base: Omit<CompositePatchRetestProof, 'proofSha256'> = {
      schemaVersion: 1, retestId, chainId, terminalVulnClass, terminalHopId, verdict, patchClosed: isFixed,
      patchBrokeHopId: isFixed ? (opts.patchBrokeHopId ?? null) : null, brokeCausalEdge: isFixed ? (opts.brokeCausalEdge ?? null) : null,
      brokeReason: isFixed && opts.brokeReason ? redact(opts.brokeReason, params.secrets) : null,
      benignPrefixHops: isFixed ? [...(opts.benignPrefixHops ?? [])] : [], topoOrder: [...(opts.topoOrder ?? [])],
      hopResults: (opts.hopResults ?? []).map(hr => ({ ...hr, ...(hr.reason !== undefined ? { reason: redact(hr.reason, params.secrets) } : {}) })),
      exchangeIds: [...new Set(opts.exchangeIds ?? [])], summary: redact(summary, params.secrets),
      ...(opts.compositeVerification ? { compositeVerification: opts.compositeVerification } : {}),
      ...(params.targetRevision ? { targetRevision: params.targetRevision } : {}), ...(params.patchId ? { patchId: params.patchId } : {}),
      testedAt: testedAt(),
    }
    const proof: CompositePatchRetestProof = { ...base, proofSha256: computeCompositeRetestProofDigest(base) }
    persistCompositeRetestMetadata(params.brokerContext, proof, params.secrets)
    return proof
  }

  const parsed = compositeProofReceiptSchema.safeParse(params.receipt)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    return finalize('invalid', 'invalid', 'invalid', 'inconclusive', `Composite patch retest inconclusive: Invalid CompositeProofReceipt schema: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.trim())
  }
  const receipt = parsed.data, dagRes = buildCompositeDag(receipt)
  if (!dagRes.ok) return finalize(receipt.chainId, receipt.terminalVulnClass, receipt.terminalImpact.terminalHopId, 'inconclusive', `Composite patch retest inconclusive: invalid DAG topology (${dagRes.reason})`)

  const usesBrokerRunner = !params.runner && Boolean(params.brokerContext)
  const requireUnpatchedControl = params.prePatchControlRun === true
    ? false
    : (params.requireUnpatchedControl ?? usesBrokerRunner)
  const hasVerifiedPrePatchControl = Boolean(
    params.prePatchProof
    && params.prePatchProof.verdict === 'still_vulnerable'
    && params.prePatchProof.chainId === receipt.chainId
    && hasValidCompositeProofDigest(params.prePatchProof),
  )

  let effectiveRunner = params.runner
  let effectiveVerifyOptions = params.verifyOptions?.policyJudge ? { ...params.verifyOptions, policyJudge: withConfinedPolicyJudgeRepoLoader(params.verifyOptions.policyJudge) } : params.verifyOptions
  if (!effectiveRunner) {
    if (!params.brokerContext) {
      return finalize(receipt.chainId, receipt.terminalVulnClass, receipt.terminalImpact.terminalHopId, 'inconclusive', 'Composite patch retest inconclusive: missing replay runner or brokerContext.')
    }
    const ephemeralSigningKey = params.verifyOptions?.signingKey ?? randomUUID()
    effectiveRunner = createBrokerCompositePatchReplayRunner(params.brokerContext, ephemeralSigningKey, nowFn)
    const grantVerifyOpts = buildCompositeVerifyOptionsFromGrant(params.brokerContext.grant)
    effectiveVerifyOptions = {
      ...(grantVerifyOpts ?? {}),
      ...(effectiveVerifyOptions ?? {}),
      signingKey: ephemeralSigningKey,
    }
  } else if (params.brokerContext && !effectiveVerifyOptions) {
    effectiveVerifyOptions = buildCompositeVerifyOptionsFromGrant(params.brokerContext.grant)
  }

  const { dag } = dagRes, signingKey = effectiveVerifyOptions?.signingKey
  const allEntries: HostTranscriptEntry[] = [], allOob: HostOobEvent[] = [], allTraces: HostBrowserTrace[] = [], allPolls: HostAsyncPollRecord[] = []
  const extraPreCtrl: string[] = [], extraPostRb: string[] = [], hopResults: CompositeHopReplaySummary[] = []
  const priorHops: Record<string, CompositeHopReplaySummary> = {}, hopArtifacts = new Map<string, HopArt>(), availCaps = new Set<string>()
  const reboundValueDigests = new Map<string, string>()
  const emit = (verdict: CompositePatchRetestVerdict, summary: string, extra: Parameters<typeof finalize>[5] = {}) =>
    finalize(receipt.chainId, receipt.terminalVulnClass, receipt.terminalImpact.terminalHopId, verdict, summary, { topoOrder: dag.topoOrder, hopResults, exchangeIds: allEntries.map(e => e.exchangeId), ...extra })

  // R4-H-9 + R2-04: Centralized gate guarding EVERY transition to 'fixed'.
  // Enforces (1) unpatched pre-patch reproduction control when required, and
  // (2) canonical `assessRetestHealth` alignment so unhealthy/drifted retests NEVER emit 'fixed'.
  const emitFixedOrFailClosed = (
    summary: string,
    extra: Parameters<typeof finalize>[5] = {},
  ): CompositePatchRetestProof => {
    if (params.prePatchControlRun) {
      return emit('inconclusive', `Pre-patch reproduction control did not reproduce chain: ${summary}`, {
        compositeVerification: extra.compositeVerification,
      })
    }
    if (requireUnpatchedControl && !hasVerifiedPrePatchControl) {
      return emit('inconclusive', `Composite patch retest inconclusive: cannot certify "fixed" without an authoritative pre-patch reproduction control from the same runner (${summary})`, {
        compositeVerification: extra.compositeVerification,
      })
    }
    const health = checkCompositeRetestHealth(allEntries)
    if (!health.healthy) {
      return emit('inconclusive', `Composite patch retest inconclusive (retest-health): ${health.reason ?? summary}`, {
        compositeVerification: extra.compositeVerification,
      })
    }
    return emit('fixed', summary, extra)
  }

  if (params.signal?.aborted) return emit('inconclusive', 'Composite patch retest inconclusive: aborted during initialization.')

  if (effectiveRunner.preparePreconditions) {
    let setup: CompositePreconditionSetupResult
    try { setup = await effectiveRunner.preparePreconditions({ receipt, topoOrder: dag.topoOrder, signal: params.signal }) }
    catch (err) { const c = errCodeOf(err); return emit('inconclusive', `Composite patch retest inconclusive: pre-chain setup failed${c ? ` (${c})` : ''}: ${err instanceof Error ? err.message : String(err)}`) }
    if (setup.entries) allEntries.push(...setup.entries); if (setup.oobEvents) allOob.push(...setup.oobEvents); if (setup.browserTraces) allTraces.push(...setup.browserTraces); if (setup.asyncPollRecords) allPolls.push(...setup.asyncPollRecords)
    if (setup.preChainControlExchangeIds) extraPreCtrl.push(...setup.preChainControlExchangeIds)
    const recErr = inspectRecordsForError(setup, signingKey)
    if (setup.status === 'transport_error' || setup.status === 'auth_setup_failed' || setup.status === 'inconclusive' || (setup.httpStatus !== undefined && isTransportOr5xx(setup.httpStatus)) || recErr.failed) {
      return emit('inconclusive', `Composite patch retest inconclusive: ${setup.reason ?? (recErr.failed ? recErr.reason : `Pre-chain setup returned "${setup.status}".`)}`)
    }
    if (setup.status === 'precondition_changed') return emit('precondition_changed', `Composite patch retest precondition changed: ${setup.reason ?? 'Target route or schema changed.'}`)
  }

  for (let hopIndex = 0; hopIndex < dag.topoOrder.length; hopIndex += 1) {
    const hopId = dag.topoOrder[hopIndex]!, hop = dag.hopsById.get(hopId)!
    if (params.signal?.aborted) return emit('inconclusive', `Composite patch retest inconclusive: aborted during hop "${hopId}".`)
    let rawResult: CompositeHopReplayResult
    try {
      rawResult = await effectiveRunner.replayHop({
        receipt, hop, hopIndex, topoOrder: dag.topoOrder, incomingEdges: (dag.incomingByHop.get(hopId) ?? []).map(x => x.edge),
        outgoingEdges: (dag.outgoingByHop.get(hopId) ?? []).map(x => x.edge), availableCapabilities: [...availCaps], priorHopResults: { ...priorHops },
        transcriptSoFar: { entries: [...allEntries], oobEvents: [...allOob], browserTraces: [...allTraces], asyncPollRecords: [...allPolls] }, signal: params.signal,
      })
    } catch (err) {
      const code = errCodeOf(err), msg = err instanceof Error ? err.message : String(err)
      hopResults.push(emptyHopSummary(hopId, hop.surface, 'transport_error', msg, code))
      return emit('inconclusive', `Composite patch retest inconclusive at hop "${hopId}"${code ? ` (${code})` : ''}: ${msg}`)
    }

    const entries = [...(rawResult.entries ?? [])], oob = [...(rawResult.oobEvents ?? [])], traces = [...(rawResult.browserTraces ?? [])], polls = [...(rawResult.asyncPollRecords ?? [])]
    allEntries.push(...entries); allOob.push(...oob); allTraces.push(...traces); allPolls.push(...polls)
    if (rawResult.preChainControlExchangeIds) extraPreCtrl.push(...rawResult.preChainControlExchangeIds)
    if (rawResult.postChainReadbackExchangeIds) extraPostRb.push(...rawResult.postChainReadbackExchangeIds)
    if (rawResult.reboundValueDigests) {
      for (const [ek, d] of Object.entries(rawResult.reboundValueDigests)) reboundValueDigests.set(ek, d.toLowerCase())
    }

    const eSet = new Set(entries.map(e => e.exchangeId)), oSet = new Set(oob.map(o => o.id)), tSet = new Set(traces.map(t => t.id))
    const hopExIds = rawResult.replayedExchangeIds ? [...rawResult.replayedExchangeIds] : (hop.exchangeIds.length && hop.exchangeIds.every(id => eSet.has(id)) ? [...hop.exchangeIds] : entries.filter(e => e.replayAttempt !== 'ablation_control').map(e => e.exchangeId))
    const hopOobIds = rawResult.replayedOobEventIds ? [...rawResult.replayedOobEventIds] : (hop.oobEventIds.length && hop.oobEventIds.every(id => oSet.has(id)) ? [...hop.oobEventIds] : oob.map(o => o.id))
    const hopTraceIds = rawResult.replayedBrowserTraceIds ? [...rawResult.replayedBrowserTraceIds] : (hop.browserTraceIds.length && hop.browserTraceIds.every(id => tSet.has(id)) ? [...hop.browserTraceIds] : traces.map(t => t.id))

    const emittedCaps = [...collectEmitted(entries, oob, traces, polls).caps]
    const consumedCaps = [...new Set(entries.flatMap(e => [...(e.consumedCapabilities ?? []), ...(e.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId)]))]
    const recErr = inspectRecordsForError({ entries, oobEvents: oob, browserTraces: traces, asyncPollRecords: polls }, signingKey)

    let outcome: CompositeHopReplayOutcome = 'succeeded', reason = rawResult.reason, errorCode = rawResult.errorCode, blockedWith4xx = false
    if (rawResult.outcome === 'transport_error' || rawResult.outcome === 'auth_setup_failed' || rawResult.outcome === 'inconclusive') {
      outcome = rawResult.outcome; reason ??= `Hop "${hopId}" encountered ${outcome}.`; errorCode ??= outcome.toUpperCase()
    } else if (rawResult.httpStatus !== undefined && isTransportOr5xx(rawResult.httpStatus)) {
      outcome = 'transport_error'; reason ??= `Hop "${hopId}" returned HTTP ${rawResult.httpStatus ?? 'error'}.`; errorCode ??= rawResult.httpStatus ? `HTTP_${rawResult.httpStatus}` : 'TRANSPORT_ERROR'
    } else if (rawResult.errorCode && TRANSPORT_ERR_RE.test(rawResult.errorCode)) {
      outcome = rawResult.errorCode === 'AUTH_SETUP_FAILED' ? 'auth_setup_failed' : 'transport_error'; reason ??= `Hop "${hopId}" failed with ${rawResult.errorCode}.`
    } else if (recErr.failed) {
      outcome = 'transport_error'; reason = recErr.reason; errorCode = recErr.errorCode
    } else if (rawResult.outcome === 'precondition_changed') {
      outcome = 'precondition_changed'; reason ??= `Target route or schema changed before/during hop "${hopId}".`; errorCode ??= 'PRECONDITION_CHANGED'
    } else {
      const probes = entries.filter(e => e.step.arm === 'probe' && e.replayAttempt !== 'ablation_control')
      const authSessionDrifted = probes.some(e => e.step.status === 401 && Boolean(e.actorPersona && e.actorPersona.trim()))
      if (authSessionDrifted) {
        outcome = 'auth_setup_failed'
        errorCode = 'SESSION_DRIFTED'
        reason ??= `Authenticated probe hop "${hopId}" returned HTTP 401 (session drifted; failing closed).`
      } else {
        const probe4xx = probes.length > 0 && probes.every(e => isSecurity4xx(e.step.status))
        const hasEffect = emittedCaps.length > 0 || oob.some(o => o.delivered) || traces.some(t => (t.sinks?.length ?? 0) > 0 || (t.emittedCapabilities?.length ?? 0) > 0) || polls.some(p => p.converged)
        if (rawResult.outcome === 'blocked' || (probe4xx && !hasEffect)) {
          outcome = 'blocked'; blockedWith4xx = probe4xx || isSecurity4xx(rawResult.httpStatus)
          const stList = probes.map(e => e.step.status).filter((s): s is number => typeof s === 'number').join(', ')
          reason ??= `Hop "${hopId}" blocked by patched target${stList ? ` (HTTP ${stList})` : ''}.`
        }
      }
    }

    const httpStatuses = entries.map(e => e.step.status).filter((s): s is number => typeof s === 'number' && Number.isFinite(s))
    if (!httpStatuses.length && typeof rawResult.httpStatus === 'number' && Number.isFinite(rawResult.httpStatus)) httpStatuses.push(rawResult.httpStatus)
    const summaryRec: CompositeHopReplaySummary = {
      hopId, surface: hop.surface, outcome, httpStatuses, exchangeIds: hopExIds, oobEventIds: hopOobIds, browserTraceIds: hopTraceIds,
      emittedCapabilities: emittedCaps, consumedCapabilities: consumedCaps, ...(reason ? { reason } : {}), ...(errorCode ? { errorCode } : {}),
    }
    hopResults.push(summaryRec); priorHops[hopId] = summaryRec
    const art: HopArt = {
      exchangeIds: hopExIds, oobEventIds: hopOobIds, browserTraceIds: hopTraceIds, entries, oobEvents: oob, browserTraces: traces, asyncPollRecords: polls,
      ablationByEdge: rawResult.replayedAblationExchangeIds ? { ...rawResult.replayedAblationExchangeIds } : {},
      pollByEdge: rawResult.replayedPollRecordIds ? { ...rawResult.replayedPollRecordIds } : {},
    }
    hopArtifacts.set(hopId, art)

    if (outcome === 'transport_error' || outcome === 'auth_setup_failed' || outcome === 'inconclusive') return emit('inconclusive', `Composite patch retest inconclusive at hop "${hopId}": ${reason ?? outcome}`)
    if (outcome === 'precondition_changed') return emit('precondition_changed', `Composite patch retest precondition changed at hop "${hopId}": ${reason ?? 'target route/schema drifted'}`)

    const skipRest = () => {
      for (let j = hopIndex + 1; j < dag.topoOrder.length; j += 1) {
        const rid = dag.topoOrder[j]!
        hopResults.push(emptyHopSummary(rid, dag.hopsById.get(rid)!.surface, 'skipped_after_break', `Skipped because predecessor hop "${hopId}" broke the chain.`))
      }
    }
    const benignPrefix = dag.topoOrder.slice(0, hopIndex).filter(id => priorHops[id]?.outcome === 'succeeded')
    const pNote = benignPrefix.length ? ` (benign prefix succeeded: ${benignPrefix.join(' -> ')})` : ''

    if (outcome === 'blocked') {
      skipRest()
      const inc = dag.incomingByHop.get(hopId) ?? [], outg = dag.outgoingByHop.get(hopId) ?? []
      const ch = blockedWith4xx ? (inc[0] ?? outg[0]) : (outg[0] ?? inc[0])
      const brokeReason = reason ?? `Hop "${hopId}" was blocked by the patched target.`
      return emitFixedOrFailClosed(`Fixed: multi-hop chain broke cleanly at "${hopId}"${pNote}: ${brokeReason}`, {
        patchBrokeHopId: hopId,
        brokeCausalEdge: ch ? { edgeIndex: ch.edgeIndex, kind: ch.edge.kind, fromHopId: ch.edge.fromHopId, toHopId: ch.edge.toHopId } : null,
        brokeReason,
        benignPrefixHops: benignPrefix,
      })
    }
    for (const oe of dag.outgoingByHop.get(hopId) ?? []) {
      const check = checkProducerEdge(oe.edge, hop, art, reboundValueDigests)
      if (!check.ok) {
        summaryRec.outcome = 'blocked'; summaryRec.reason = check.reason; skipRest()
        return emitFixedOrFailClosed(`Fixed: multi-hop chain broke cleanly at "${hopId}"${pNote}: ${check.reason}`, {
          patchBrokeHopId: hopId,
          brokeCausalEdge: { edgeIndex: oe.edgeIndex, kind: oe.edge.kind, fromHopId: oe.edge.fromHopId, toHopId: oe.edge.toHopId },
          brokeReason: check.reason,
          benignPrefixHops: benignPrefix,
        })
      }
    }
    for (const cap of emittedCaps) availCaps.add(cap)
  }

  if (effectiveRunner.readbackTerminalState) {
    if (params.signal?.aborted) return emit('inconclusive', 'Composite patch retest inconclusive: aborted during terminal readback.')
    try {
      const rb = await effectiveRunner.readbackTerminalState({
        receipt,
        transcriptSoFar: { entries: [...allEntries], oobEvents: [...allOob], browserTraces: [...allTraces], asyncPollRecords: [...allPolls] },
        signal: params.signal,
      })
      if (rb.entries) allEntries.push(...rb.entries); if (rb.postChainReadbackExchangeIds) extraPostRb.push(...rb.postChainReadbackExchangeIds)
      const rbErr = inspectRecordsForError({ entries: rb.entries }, signingKey)
      if (rb.status === 'transport_error' || rb.status === 'inconclusive' || (rb.httpStatus !== undefined && isTransportOr5xx(rb.httpStatus)) || rbErr.failed)
        return emit('inconclusive', `Composite patch retest inconclusive during terminal readback: ${rb.reason ?? (rbErr.failed ? rbErr.reason : 'Terminal readback failed.')}`)
      if (rb.status === 'precondition_changed') return emit('precondition_changed', `Composite patch retest precondition changed during terminal readback: ${rb.reason ?? 'schema/route changed'}`)
    } catch (err) { const c = errCodeOf(err); return emit('inconclusive', `Composite patch retest inconclusive during terminal readback${c ? ` (${c})` : ''}: ${err instanceof Error ? err.message : String(err)}`) }
  }

  const exById = new Map(allEntries.map(e => [e.exchangeId, e])), oobById = new Map(allOob.map(o => [o.id, o])), trById = new Map(allTraces.map(t => [t.id, t])), pollById = new Map(allPolls.map(p => [p.id, p]))
  const exMap = new Map<string, string>(), oobMap = new Map<string, string>(), trMap = new Map<string, string>()
  const replayedHops = receipt.hops.map(h => {
    const a = hopArtifacts.get(h.hopId); if (!a) return h
    if (h.exchangeIds.length === a.exchangeIds.length) h.exchangeIds.forEach((id, i) => exMap.set(id, a.exchangeIds[i]!))
    if (h.oobEventIds.length === a.oobEventIds.length) h.oobEventIds.forEach((id, i) => oobMap.set(id, a.oobEventIds[i]!))
    if (h.browserTraceIds.length === a.browserTraceIds.length) h.browserTraceIds.forEach((id, i) => trMap.set(id, a.browserTraceIds[i]!))
    return { ...h, exchangeIds: a.exchangeIds, oobEventIds: a.oobEventIds, browserTraceIds: a.browserTraceIds }
  })
  const ti = receipt.terminalImpact
  if (extraPreCtrl.length === ti.preChainControlExchangeIds.length) {
    ti.preChainControlExchangeIds.forEach((id, i) => { if (!exMap.has(id)) exMap.set(id, extraPreCtrl[i]!) })
  }
  if (extraPostRb.length === ti.postChainReadbackExchangeIds.length) {
    ti.postChainReadbackExchangeIds.forEach((id, i) => { if (!exMap.has(id)) exMap.set(id, extraPostRb[i]!) })
  }
  const remapEx = (id: string) => exById.has(id) ? id : (exMap.get(id) ?? id), remapOob = (id: string) => oobById.has(id) ? id : (oobMap.get(id) ?? id), remapTr = (id: string) => trById.has(id) ? id : (trMap.get(id) ?? id)

  const replayedEdges: CausalEdgeBinding[] = receipt.causalEdges.map(edge => {
    const k = `${edge.fromHopId}->${edge.toHopId}`, tk = `${k}:${edge.kind}`, toArt = hopArtifacts.get(edge.toHopId)
    if (edge.kind === 'value_binding') {
      const src = edge.sourceExchangeId ? (exById.has(edge.sourceExchangeId) ? edge.sourceExchangeId : exMap.get(edge.sourceExchangeId)) : undefined
      const tgt = edge.targetExchangeId ? (exById.has(edge.targetExchangeId) ? edge.targetExchangeId : exMap.get(edge.targetExchangeId)) : undefined
      const freshDigest = reboundValueDigests.get(tk)
      return {
        ...edge,
        ...(edge.valueDigest && freshDigest ? { valueDigest: freshDigest } : {}),
        sourceExchangeId: src,
        targetExchangeId: tgt,
      }
    }
    if (edge.kind === 'state_transition_binding') {
      const exp = toArt?.ablationByEdge[tk] ?? toArt?.ablationByEdge[k], inf = (toArt?.entries ?? []).filter(e => e.replayAttempt === 'ablation_control').map(e => e.exchangeId)
      return { ...edge, ablationExchangeIds: exp?.length ? [...exp] : edge.ablationExchangeIds.every(id => exById.has(id)) ? [...edge.ablationExchangeIds] : (inf.length ? inf : edge.ablationExchangeIds.map(remapEx)) }
    }
    if (edge.kind === 'async_pivot_binding') {
      const pollRecordId = toArt?.pollByEdge[tk] ?? toArt?.pollByEdge[k] ?? (edge.pollRecordId ? (pollById.has(edge.pollRecordId) ? edge.pollRecordId : toArt?.asyncPollRecords[0]?.id ?? edge.pollRecordId) : undefined)
      return { ...edge, ...(edge.oobEventId ? { oobEventId: remapOob(edge.oobEventId) } : {}), ...(edge.browserTraceId ? { browserTraceId: remapTr(edge.browserTraceId) } : {}), ...(pollRecordId ? { pollRecordId } : {}) }
    }
    return edge
  })

  const replayedReceipt: CompositeProofReceipt = {
    ...receipt, hops: replayedHops, causalEdges: replayedEdges, replayMode: 'fresh_clean_replay',
    terminalImpact: {
      ...ti, modeAFailureExchangeId: undefined,
      ...(ti.terminalExchangeId ? { terminalExchangeId: remapEx(ti.terminalExchangeId) } : {}),
      ...(ti.oracleInput ? { oracleInput: remapOracleInputIds(ti.oracleInput, remapEx) as Record<string, unknown> } : {}),
      preChainControlExchangeIds: extraPreCtrl.length ? [...new Set(extraPreCtrl)] : ti.preChainControlExchangeIds.map(remapEx).filter(id => exById.has(id)),
      postChainReadbackExchangeIds: extraPostRb.length ? [...new Set(extraPostRb)] : ti.postChainReadbackExchangeIds.map(remapEx).filter(id => exById.has(id)),
      ...(ti.proofReceipt ? { proofReceipt: { ...ti.proofReceipt, exchangeIds: ti.proofReceipt.exchangeIds.map(remapEx), oobEventIds: ti.proofReceipt.oobEventIds.map(remapOob), browserTraceIds: ti.proofReceipt.browserTraceIds.map(remapTr) } } : {}),
    },
  }
  const rawVerification = patchWorkflowHost().verifyCompositeReceipt(replayedReceipt, { entries: allEntries, oobEvents: allOob, browserTraces: allTraces, asyncPollRecords: allPolls }, effectiveVerifyOptions)
  const verification: CompositeReceiptVerification = (
    rawVerification.confirmed
    && replayedReceipt.causalEdges.length > 0
    && rawVerification.verifiedEdges.length > replayedReceipt.causalEdges.length
  )
    ? { ...rawVerification, verifiedEdges: rawVerification.verifiedEdges.slice(0, replayedReceipt.causalEdges.length) }
    : rawVerification

  if (verification.confirmed) return emit('still_vulnerable', `Still vulnerable: full ${receipt.hops.length}-hop DAG confirmed against patched target (${verification.reason}).`, { compositeVerification: verification })
  if (verification.failedStage === 'schema' || verification.failedStage === 'dag_topology' || verification.failedStage === 'transcript_integrity' || verification.failedStage === 'attacker_provenance' || verification.failedStage === 'replay_mode') {
    return emit('inconclusive', `Composite patch retest inconclusive (${verification.failedStage}): ${verification.reason}`, { compositeVerification: verification })
  }
  if (verification.failedStage === 'edge_binding') {
    const fe = verification.verifiedEdges.find(e => !e.verified)
    if (fe) {
      // R4-H-9: Do NOT blindly map edge_binding failures caused by replay/harness re-binding gaps or
      // unhealthy ablation controls to 'fixed'. Fail closed as inconclusive.
      const ablationUnhealthy = fe.kind === 'state_transition_binding' && /ablation/i.test(fe.reason)
      const rebindGap = fe.kind === 'value_binding' && usesBrokerRunner && priorHops[fe.fromHopId]?.outcome === 'succeeded' && priorHops[fe.toHopId]?.outcome === 'succeeded'
      if (ablationUnhealthy || rebindGap) {
        return emit('inconclusive', `Composite patch retest inconclusive (edge_binding ${fe.fromHopId} -> ${fe.toHopId}): ${fe.reason}`, { compositeVerification: verification })
      }
      const eObj = replayedReceipt.causalEdges[fe.edgeIndex], fArt = hopArtifacts.get(fe.fromHopId), fHop = dag.hopsById.get(fe.fromHopId)
      const brokeHopId = (eObj && fArt && fHop ? checkProducerEdge(eObj, fHop, fArt, reboundValueDigests).ok : true) ? fe.toHopId : fe.fromHopId
      const idx = dag.topoOrder.indexOf(brokeHopId), bp = idx > 0 ? dag.topoOrder.slice(0, idx).filter(id => priorHops[id]?.outcome === 'succeeded') : []
      return emitFixedOrFailClosed(`Fixed: causal edge ${fe.fromHopId} -> ${fe.toHopId} (${fe.kind}) broke at "${brokeHopId}"${bp.length ? ` (benign prefix succeeded: ${bp.join(' -> ')})` : ''}: ${fe.reason}`, {
        patchBrokeHopId: brokeHopId, brokeCausalEdge: { edgeIndex: fe.edgeIndex, kind: fe.kind, fromHopId: fe.fromHopId, toHopId: fe.toHopId }, brokeReason: fe.reason, benignPrefixHops: bp, compositeVerification: verification,
      })
    }
    return emit('inconclusive', `Composite patch retest inconclusive (edge_binding): ${verification.reason}`, { compositeVerification: verification })
  }
  if (UNBUILDABLE_TERMINAL_REASON_RE.test(verification.reason)) {
    return emit('inconclusive', `Composite patch retest inconclusive (terminal_impact evidence unavailable): ${verification.reason}`, { compositeVerification: verification })
  }
  const termId = receipt.terminalImpact.terminalHopId, termIdx = dag.topoOrder.indexOf(termId)
  const bp = termIdx > 0 ? dag.topoOrder.slice(0, termIdx).filter(id => priorHops[id]?.outcome === 'succeeded') : []
  return emitFixedOrFailClosed(`Fixed: terminal impact neutralized at "${termId}"${bp.length ? ` (benign prefix succeeded: ${bp.join(' -> ')})` : ''}: ${verification.reason}`, {
    patchBrokeHopId: termId, brokeCausalEdge: null, brokeReason: verification.reason, benignPrefixHops: bp, compositeVerification: verification,
  })
}
