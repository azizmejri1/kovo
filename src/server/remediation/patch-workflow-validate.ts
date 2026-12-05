/**
 * Patch validation (Gate 1): static post-patch AST/syntax checks and patch applicability against an
 * isolated copy of the repository.
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoRelativePath } from '../verify/inline/exec-verify.ts'
import {
  copyRepoTreeWithoutSymlinks,
  isFixAfterInChangedHunks,
  normalizeRepoRelPath,
  safeReadRepoFile,
} from './patch-workflow-git.ts'
import type {
  PatchApplicabilityResult,
  PatchCodeLocation,
  PatchSyntaxCheckResult,
} from './patch-workflow-types.ts'

const requireFromHere = createRequire(import.meta.url)
let cachedTsMod: typeof import('typescript') | null | undefined

function loadTypeScriptSync(): typeof import('typescript') | null {
  if (cachedTsMod !== undefined) return cachedTsMod
  try {
    const loaded = requireFromHere('typescript') as typeof import('typescript') & {
      default?: typeof import('typescript')
    }
    cachedTsMod = loaded.default ?? loaded
  } catch {
    cachedTsMod = null
  }
  return cachedTsMod
}

const SYNTAX_UNAVAILABLE_PREFIX = 'KOVO_SYNTAX_UNAVAILABLE:'

const PATCH_SYNTAX_CHECK_SCRIPT =
  [
    "import { execFileSync } from 'node:child_process'",
    "import { copyFileSync, cpSync, mkdirSync, readFileSync, rmSync } from 'node:fs'",
    "import { dirname, join, resolve } from 'node:path'",
    "const manifest = JSON.parse(readFileSync('/evidence/patch_syntax_manifest.json', 'utf8'))",
    "const reposRoot = resolve('/repos'), repoSrc = resolve(reposRoot, manifest.repo)",
    "if (!repoSrc.startsWith(reposRoot + '/')) throw new Error('Invalid repo path')",
    "const workRepo = resolve('/tmp/work-repo'); mkdirSync(workRepo, { recursive: true }); cpSync(repoSrc, workRepo, { recursive: true })",
    "for (const rel of manifest.deletedFiles ?? []) { const t = resolve(workRepo, rel); if (!t.startsWith(workRepo + '/')) throw new Error('Invalid deleted file path'); rmSync(t, { force: true }) }",
    "for (const e of manifest.files ?? []) { const t = resolve(workRepo, e.origName); if (!t.startsWith(workRepo + '/')) throw new Error('Invalid modified file path'); mkdirSync(dirname(t), { recursive: true }); copyFileSync(join('/evidence', e.stagedName), t) }",
    'const unavailable = []',
    "const runBin = (bin, args, origName) => { try { const out = execFileSync(bin, args, { cwd: workRepo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); " +
      "if (out) process.stdout.write(out); return true } catch (err) { if (err && err.code === 'ENOENT') { const l = '" +
      SYNTAX_UNAVAILABLE_PREFIX +
      "' + bin + ':' + origName; unavailable.push(l); console.log(l); return false } if (err?.stdout) process.stdout.write(String(err.stdout)); " +
      "if (err?.stderr) process.stderr.write(String(err.stderr)); process.exit(typeof err?.status === 'number' && err.status !== 0 ? err.status : 1) } }",
    'let ranCheck = false',
    "for (const e of manifest.files ?? []) { const n = e.origName, s = join('/evidence', e.stagedName)",
    "  if (/\\.(?:[cm]?js)$/i.test(n)) ranCheck = runBin(process.execPath, ['--check', s], n) || ranCheck",
    "  else if (/\\.py$/i.test(n)) ranCheck = runBin('python3', ['-m', 'py_compile', s], n) || ranCheck",
    "  else if (/\\.go$/i.test(n)) ranCheck = runBin('go', ['vet', './' + n], n) || ranCheck",
    "  else if (/\\.(?:java|kt)$/i.test(n)) { mkdirSync('/tmp/kovo-javac', { recursive: true }); ranCheck = runBin('javac', ['-proc:none', '-d', '/tmp/kovo-javac', s], n) || ranCheck }",
    "  else if (/\\.jsx$/i.test(n)) { const l = '" +
      SYNTAX_UNAVAILABLE_PREFIX +
      "jsx:' + n; unavailable.push(l); console.log(l) }",
    '}',
    'const tsFiles = (manifest.files ?? []).filter(e => /\\.(?:[cm]?ts|tsx)$/i.test(e.origName))',
    "if (tsFiles.length > 0) { if (manifest.hasTsconfig) ranCheck = runBin('tsc', ['--noEmit', '--skipLibCheck', '-p', join(workRepo, 'tsconfig.json')], " +
      "tsFiles.map(e => e.origName).join(',')) || ranCheck; else for (const f of tsFiles) { const l = '" +
      SYNTAX_UNAVAILABLE_PREFIX +
      "tsc_no_tsconfig:' + f.origName; unavailable.push(l); console.log(l) } }",
    "if (!ranCheck && unavailable.length === 0) console.log('syntax-ok')",
  ].join('\n') + '\n'

function checkTsSyntaxSync(
  tsMod: typeof import('typescript'),
  fileName: string,
  source: string,
): string | null {
  const res = tsMod.transpileModule(source, {
    fileName,
    reportDiagnostics: true,
    compilerOptions: {
      allowJs: true,
      jsx: tsMod.JsxEmit.Preserve,
      target: tsMod.ScriptTarget.ESNext,
      module: tsMod.ModuleKind.ESNext,
    },
  })
  const errs = (res.diagnostics ?? []).filter(d => d.category === tsMod.DiagnosticCategory.Error)
  return errs.length > 0
    ? errs.map(d => tsMod.flattenDiagnosticMessageText(d.messageText, '\n')).join('; ')
    : null
}

function checkBalancedDelimiters(content: string, isPython: boolean): string | null {
  const stack: string[] = []
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' }
  let mode: '' | "'" | '"' | '`' | "'''" | '"""' | 'line' | 'block' = ''
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]!,
      next = content[i + 1] ?? '',
      tri = content.slice(i, i + 3)
    if (mode === 'line') {
      if (ch === '\n') mode = ''
      continue
    }
    if (mode === 'block') {
      if (ch === '*' && next === '/') {
        mode = ''
        i += 1
      }
      continue
    }
    if (mode === "'''" || mode === '"""') {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (tri === mode) {
        mode = ''
        i += 2
      }
      continue
    }
    if (mode === "'" || mode === '"' || mode === '`') {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (ch === mode || (mode !== '`' && ch === '\n')) mode = ''
      continue
    }
    if (isPython && ch === '#') {
      mode = 'line'
      continue
    }
    if (!isPython && ch === '/' && next === '/') {
      mode = 'line'
      i += 1
      continue
    }
    if (!isPython && ch === '/' && next === '*') {
      mode = 'block'
      i += 1
      continue
    }
    if (isPython && (tri === "'''" || tri === '"""')) {
      mode = tri
      i += 2
      continue
    }
    if (ch === "'" || ch === '"' || (!isPython && ch === '`')) {
      mode = ch
      continue
    }
    if (pairs[ch]) stack.push(pairs[ch]!)
    else if (ch === ')' || ch === ']' || ch === '}') {
      const exp = stack.pop()
      if (exp !== ch) return `unbalanced delimiter "${ch}"${exp ? ` (expected "${exp}")` : ''}`
    }
  }
  return stack.length > 0 ? `unclosed delimiter(s): expected ${stack.reverse().join('')}` : null
}

/** Deterministic post-patch static AST sanity check (TS/JS parse, JSON parse, conflict markers, balanced delimiters). */
export function verifyStaticAstPostPatch(
  workDir: string,
  filesModified: readonly string[],
): { ok: boolean; issues: string[] } {
  const issues: string[] = []
  const tsMod = loadTypeScriptSync()
  for (const rel of filesModified) {
    const isJsTs = /\.(?:[cm]?[jt]sx?)$/i.test(rel),
      isJson = /\.json$/i.test(rel)
    const isOtherCode = /\.(?:py|go|java|kt|rb|php|rs|cs|c|cc|cpp|h|hpp)$/i.test(rel)
    if (!isJsTs && !isJson && !isOtherCode) continue
    let content = ''
    try {
      content = readFileSync(join(workDir, rel), 'utf8')
    } catch {
      issues.push(`${rel}: unreadable after patch`)
      continue
    }
    if (/^(?:<{7}|={7}|>{7})/m.test(content))
      issues.push(`${rel}: unresolved merge-conflict marker`)
    if (isJson) {
      try {
        JSON.parse(content)
      } catch (err) {
        issues.push(`${rel}: invalid JSON (${err instanceof Error ? err.message : String(err)})`)
      }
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
  let ran = false,
    passed = true,
    toolchainUnavailable = false
  let tsMod = loadTypeScriptSync()
  if (jsLike.length > 0 && !tsMod) {
    try {
      const imp = await import('typescript')
      tsMod = imp.default ?? imp
    } catch {
      tsMod = null
    }
  }
  for (const rel of jsLike) {
    const fullPath = join(workDir, rel)
    if (tsMod) {
      ran = true
      const err = checkTsSyntaxSync(tsMod, rel, readFileSync(fullPath, 'utf8'))
      if (!err) outputs.push(`OK: ts syntax check ${rel}`)
      else {
        passed = false
        outputs.push(`FAIL: ${rel}: ${err}`)
      }
    } else if (!/\.(?:[cm]?ts|tsx|jsx)$/i.test(rel)) {
      ran = true
      try {
        execFileSync(process.execPath, ['--check', fullPath], { stdio: 'pipe', timeout: 10_000 })
        outputs.push(`OK: node --check ${rel}`)
      } catch (err) {
        passed = false
        outputs.push(
          `FAIL: ${rel}: ${((err as { stderr?: Buffer }).stderr?.toString('utf8') ?? String(err)).trim()}`,
        )
      }
    } else {
      toolchainUnavailable = true
      passed = false
      outputs.push(`toolchain_unavailable: typescript (${rel})`)
    }
  }
  for (const rel of pyLike) {
    try {
      execFileSync('python3', ['-m', 'py_compile', join(workDir, rel)], {
        stdio: 'pipe',
        timeout: 10_000,
      })
      ran = true
      outputs.push(`OK: py_compile ${rel}`)
    } catch (err) {
      if ((err as { code?: string })?.code === 'ENOENT') {
        toolchainUnavailable = true
        passed = false
        outputs.push(`toolchain_unavailable: python3 (${rel})`)
      } else {
        ran = true
        passed = false
        outputs.push(
          `FAIL: ${rel}: ${((err as { stderr?: Buffer }).stderr?.toString('utf8') ?? String(err)).trim()}`,
        )
      }
    }
  }
  if (fallbackNote && !ran) outputs.push(fallbackNote)
  return {
    ran,
    command: ran ? 'offline syntax check (ts/node/py_compile) + static AST sanity' : undefined,
    passed,
    ...(toolchainUnavailable ? { toolchainUnavailable: true } : {}),
    output: outputs.join('\n').slice(0, 2000) || undefined,
  }
}

const failApplicability = (error: string, output?: string): PatchApplicabilityResult => ({
  applicable: false,
  filesModified: [],
  syntaxCheck: { ran: false, passed: false, ...(output ? { output } : {}) },
  hasSubstantiveDiffChange: false,
  citedFileModified: false,
  fixAppliedToCitedFile: false,
  error,
})

export async function verifyPatchApplicability(params: {
  repoRoot: string
  repo: string
  reposDir: string
  diff: string
  fixBefore: string
  fixAfter?: string
  codeLocations: readonly PatchCodeLocation[]
  backend?: WorkerBackend
  signal?: AbortSignal
  runId?: string
}): Promise<PatchApplicabilityResult> {
  const {
    repoRoot,
    repo,
    reposDir,
    diff,
    fixBefore,
    fixAfter,
    codeLocations,
    backend,
    signal,
    runId,
  } = params
  const primaryRelFile =
    codeLocations.length > 0 ? normalizeRepoRelPath(codeLocations[0]!.file) : null
  if (primaryRelFile && isSensitiveRepoRelativePath(primaryRelFile)) {
    return failApplicability(
      `Refusing access to sensitive repository path: ${primaryRelFile}.`,
      `Sensitive path denied: ${primaryRelFile}`,
    )
  }
  const originalCitedContent = primaryRelFile ? safeReadRepoFile(repoRoot, primaryRelFile) : null
  if (fixBefore.trim() && codeLocations.length > 0) {
    const primary = codeLocations[0]!
    if (originalCitedContent === null)
      return failApplicability(
        `Referenced file ${primary.file} does not exist in ${repo}.`,
        `File not found: ${primary.file}`,
      )
    if (!originalCitedContent.includes(fixBefore))
      return failApplicability(
        `fixBefore does not match ${primary.file} verbatim.`,
        'fixBefore mismatch',
      )
  }

  const workDir = mkdtempSync(join(tmpdir(), 'kovo-patch-check-'))
  try {
    const parsedPatches = parseUnifiedDiff(diff)
    const sensitiveTarget = parsedPatches.find(fp => isSensitiveRepoRelativePath(fp.normalizedPath))
    if (sensitiveTarget) {
      return failApplicability(
        `Refusing patch targeting sensitive repository path: ${sensitiveTarget.normalizedPath}.`,
        `Sensitive path denied: ${sensitiveTarget.normalizedPath}`,
      )
    }
    const hasSubstantiveDiffChange = parsedPatches.some(fp =>
      fp.hunks.some(h => h.entries.some(e => e.kind === 'add' || e.kind === 'remove')),
    )
    copyRepoTreeWithoutSymlinks(repoRoot, workDir, { excludeSensitive: true })
    const { filesModified } = applyUnifiedDiffToDirectory(workDir, diff)

    const deletedPaths = new Set(
      parsedPatches.filter(fp => fp.isDelete).map(fp => normalizeRepoRelPath(fp.normalizedPath)),
    )
    const survivingFiles = filesModified.filter(f => !deletedPaths.has(normalizeRepoRelPath(f)))
    const normalizedModified = new Set(filesModified.map(normalizeRepoRelPath))
    const citedFileModified = primaryRelFile
      ? normalizedModified.has(primaryRelFile)
      : filesModified.length > 0

    let fixAppliedToCitedFile = false
    if (primaryRelFile && citedFileModified) {
      if (deletedPaths.has(primaryRelFile)) {
        fixAppliedToCitedFile = fixAfter !== undefined && fixAfter.trim() === ''
      } else {
        const patched = safeReadRepoFile(workDir, primaryRelFile)
        if (
          patched !== null &&
          originalCitedContent !== null &&
          patched.replace(/\r\n/g, '\n') !== originalCitedContent.replace(/\r\n/g, '\n')
        ) {
          fixAppliedToCitedFile =
            fixAfter !== undefined
              ? isFixAfterInChangedHunks(
                  parsedPatches,
                  primaryRelFile,
                  patched.replace(/\r\n/g, '\n'),
                  fixBefore.replace(/\r\n/g, '\n'),
                  fixAfter.replace(/\r\n/g, '\n'),
                )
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
        if (
          !safeRepo ||
          safeRepo.startsWith('-') ||
          safeRepo.includes('..') ||
          /[\x00-\x1f\x7f\\]/.test(safeRepo)
        ) {
          throw new Error(`Unsafe repository name for syntax check: ${repo}`)
        }
        const manifestEntries = survivingFiles.map((f, idx) => ({
          origName: f,
          stagedName: `patched_${idx}${extname(f) || '.txt'}`,
        }))
        const scriptFiles = [
          ...survivingFiles.map((f, idx) => ({
            name: `patched_${idx}${extname(f) || '.txt'}`,
            content: readFileSync(join(workDir, f), 'utf8'),
          })),
          {
            name: 'patch_syntax_manifest.json',
            content: JSON.stringify({
              repo: safeRepo,
              files: manifestEntries,
              deletedFiles: [...deletedPaths],
              hasTsconfig: existsSync(join(workDir, 'tsconfig.json')),
            }),
          },
          { name: 'patch_syntax_check.mjs', content: PATCH_SYNTAX_CHECK_SCRIPT },
        ]
        const descs = survivingFiles.flatMap(n =>
          /\.(?:[cm]?js)$/i.test(n)
            ? [`node --check ${n}`]
            : /\.py$/i.test(n)
              ? [`py_compile ${n}`]
              : /\.go$/i.test(n)
                ? [`go vet ${n}`]
                : /\.(?:java|kt)$/i.test(n)
                  ? [`javac ${n}`]
                  : [],
        )
        if (
          survivingFiles.some(f => /\.(?:[cm]?ts|tsx)$/i.test(f)) &&
          existsSync(join(workDir, 'tsconfig.json'))
        )
          descs.push('tsc --noEmit')

        const res = await backend.run(
          {
            assignmentId: randomUUID(),
            files: scriptFiles,
            command: 'node /evidence/patch_syntax_check.mjs',
            outputs: [],
            timeoutMs: 30_000,
          },
          signal ?? AbortSignal.timeout(35_000),
          { reposDir, ...(runId ? { runId } : {}) },
        )
        const combinedOut = (res.stdout + '\n' + res.stderr).trim()
        if (res.exitCode !== 0) {
          syntaxCheck = {
            ran: true,
            command: descs.join(' && ') || 'air-gapped tmpfs copy check',
            passed: false,
            output: combinedOut.slice(0, 2000),
          }
        } else {
          const unavailJsTs: string[] = [],
            unavailPy: string[] = []
          for (const line of combinedOut
            .split('\n')
            .map(l => l.trim())
            .filter(l => l.startsWith(SYNTAX_UNAVAILABLE_PREFIX))) {
            const rest = line.slice(SYNTAX_UNAVAILABLE_PREFIX.length),
              colon = rest.indexOf(':')
            const tool = colon >= 0 ? rest.slice(0, colon) : rest,
              files = colon >= 0 ? rest.slice(colon + 1) : ''
            if (tool === 'tsc' || tool === 'tsc_no_tsconfig' || tool === 'jsx')
              unavailJsTs.push(...files.split(',').filter(Boolean))
            else if (tool === 'python3') unavailPy.push(...files.split(',').filter(Boolean))
            else unavailableTools.push(`${tool}:${files}`)
          }
          if (unavailJsTs.length || unavailPy.length) {
            const localRes = await runLocalOfflineSyntaxCheck(
              workDir,
              [...new Set(unavailJsTs)],
              [...new Set(unavailPy)],
            )
            if (localRes.toolchainUnavailable)
              unavailableTools.push(localRes.output ?? 'local_fallback_unavailable')
            syntaxCheck = {
              ran: localRes.ran || descs.length > 0,
              command:
                [descs.join(' && '), localRes.command].filter(Boolean).join(' + ') ||
                'offline syntax fallback',
              passed: localRes.passed && unavailableTools.length === 0,
              ...(unavailableTools.length > 0 ? { toolchainUnavailable: true } : {}),
              output: [combinedOut, localRes.output ?? '']
                .filter(Boolean)
                .join('\n')
                .slice(0, 2000),
            }
          } else {
            syntaxCheck = {
              ran: unavailableTools.length === 0,
              command: descs.join(' && ') || 'air-gapped tmpfs copy check',
              passed: unavailableTools.length === 0,
              ...(unavailableTools.length > 0 ? { toolchainUnavailable: true } : {}),
              output: (unavailableTools.length > 0
                ? `toolchain_unavailable: ${unavailableTools.join(', ')}\n${combinedOut}`
                : combinedOut
              )
                .trim()
                .slice(0, 2000),
            }
          }
        }
      } catch (err) {
        syntaxCheck = await runLocalOfflineSyntaxCheck(
          workDir,
          jsLike,
          pyLike,
          err instanceof Error ? err.message : undefined,
        )
        unavailableTools.push(...compiledExternal.map(f => `${extname(f).slice(1)}:${f}`))
      }
    } else {
      syntaxCheck = await runLocalOfflineSyntaxCheck(workDir, jsLike, pyLike)
      unavailableTools.push(...compiledExternal.map(f => `${extname(f).slice(1)}:${f}`))
    }

    const staticAst = verifyStaticAstPostPatch(workDir, survivingFiles)
    if (!staticAst.ok) {
      syntaxCheck = {
        ...syntaxCheck,
        ran: true,
        passed: false,
        output: [syntaxCheck.output ?? '', ...staticAst.issues.map(i => `FAIL: static AST: ${i}`)]
          .filter(Boolean)
          .join('\n')
          .slice(0, 2000),
      }
    } else if (unavailableTools.length > 0) {
      syntaxCheck = {
        ...syntaxCheck,
        ran: false,
        passed: false,
        toolchainUnavailable: true,
        output: [`toolchain_unavailable: ${unavailableTools.join(', ')}`, syntaxCheck.output ?? '']
          .filter(Boolean)
          .join('\n')
          .slice(0, 2000),
      }
    } else if (!syntaxCheck.ran) {
      syntaxCheck = {
        ...syntaxCheck,
        ran: true,
        command: 'offline static AST sanity',
        output: 'OK: static AST sanity check',
      }
    }

    return {
      applicable: true,
      filesModified,
      syntaxCheck,
      hasSubstantiveDiffChange,
      citedFileModified,
      fixAppliedToCitedFile,
      ...(!syntaxCheck.passed
        ? {
            error: syntaxCheck.toolchainUnavailable
              ? `Syntax toolchain unavailable (refusing false-green pass): ${syntaxCheck.output}`
              : `Offline syntax check failed: ${syntaxCheck.output}`,
          }
        : {}),
    }
  } catch (err) {
    return failApplicability(err instanceof Error ? err.message : String(err))
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}
