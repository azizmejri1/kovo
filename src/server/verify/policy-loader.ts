/**
 * Host-side repo-slice loader for the Tier-2 policy judge (W4-C1 I/O extraction, `verify` layer).
 *
 * Owns every filesystem / TypeScript-AST operation the pure kernel judge (`../policy-judge.ts`) must
 * not perform: strict `/repos:ro` path confinement via the shared `ScopedRepoPath` jail (traversal, absolute,
 * NUL-byte, symlink, and secret-file rejection), AST comment stripping, line-bounded slicing, and SHA-256 digests. The judge receives
 * slices only through its injected `repoSliceLoader` port.
 */
import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import { extname, isAbsolute, relative, resolve } from 'node:path'
import ts from 'typescript'
import type { ScopedRepoPath } from '../../shared/brands.ts'
import { mintScopedRepoPath } from '../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../core/fs/secret-workspace-path.ts'
import { sha256Hex } from '../composite-receipt.ts'
import type { ConfinedRepoSlice, PolicyJudgeOptions, PolicyJudgeRepoSliceLoader } from '../policy-judge.ts'

/* ───────────────────── AST comment stripping & repo confinement ───────────────────── */

const JS_FAMILY_EXT: ReadonlySet<string> = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'])
const MAX_SLICE_FILE_BYTES = 512 * 1024, MAX_SLICE_LINES = 400
const SCRIPT_KINDS: Readonly<Record<string, ts.ScriptKind>> = {
  '.ts': ts.ScriptKind.TS, '.mts': ts.ScriptKind.TS, '.cts': ts.ScriptKind.TS,
  '.tsx': ts.ScriptKind.TSX, '.js': ts.ScriptKind.JS, '.mjs': ts.ScriptKind.JS, '.cjs': ts.ScriptKind.JS,
  '.jsx': ts.ScriptKind.JSX,
}

/**
 * Strip every `//`, `/* *\/`, and JSDoc comment using the TypeScript AST parser (string, template,
 * regex, and JSX literals are preserved verbatim). Multi-line comments preserve newlines so line
 * numbers stay stable; single-line block comments become a space so adjacent tokens never merge.
 */
export function stripSourceCommentsAst(code: string, filePath: string): string {
  const kind = SCRIPT_KINDS[extname(filePath).toLowerCase()] ?? ts.ScriptKind.TS
  const sf = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, kind)
  const ranges: { pos: number; end: number }[] = []
  const seen = new Set<number>()
  const add = (list: readonly ts.CommentRange[] | undefined): void => {
    for (const r of list ?? []) { if (!seen.has(r.pos)) { seen.add(r.pos); ranges.push({ pos: r.pos, end: r.end }) } }
  }
  const visit = (node: ts.Node): void => {
    add(ts.getLeadingCommentRanges(code, node.pos))
    add(ts.getTrailingCommentRanges(code, node.end))
    if (node.kind === ts.SyntaxKind.EndOfFileToken) return
    for (const child of node.getChildren(sf)) visit(child)
  }
  visit(sf)
  if (!ranges.length) return code
  ranges.sort((a, b) => a.pos - b.pos)
  let out = '', cursor = 0
  for (const r of ranges) {
    if (r.pos < cursor) continue
    out += code.slice(cursor, r.pos)
    const text = code.slice(r.pos, r.end)
    out += text.includes('\n') ? text.replace(/[^\n]/g, '') : (text.startsWith('/*') ? ' ' : '')
    cursor = r.end
  }
  return out + code.slice(cursor)
}

/**
 * Resolve `relPath` strictly inside `repoRoot` through the single filesystem jail (`core/fs/scoped-path.ts`):
 * rejects `..`, absolute escapes, NUL bytes, ANY symlink component, and secret-bearing files (`.env`, keys,
 * credential files) whether or not the repo directory was staged.
 */
export function assertConfinedRepoPath(repoRoot: string, relPath: string): ScopedRepoPath {
  if (typeof repoRoot !== 'string' || !repoRoot.trim()) throw new Error('repo_root_missing')
  if (repoRoot.includes('\0')) throw new Error('repo_path_nul_byte')
  if (typeof relPath !== 'string' || !relPath.trim()) throw new Error('repo_path_empty')
  if (relPath.includes('\0')) throw new Error('repo_path_nul_byte')
  if (isAbsolute(relPath) || /^[A-Za-z]:[\\/]/.test(relPath) || relPath.startsWith('\\')) throw new Error('repo_path_absolute')
  const segments = relPath.split(/[\\/]+/)
  if (segments.some(seg => seg === '..')) throw new Error('repo_path_traversal')
  const relPosix = segments.filter(seg => seg !== '' && seg !== '.').join('/')
  if (!relPosix) throw new Error('repo_path_escape')
  const root = resolve(repoRoot)
  const scoped = mintScopedRepoPath(root, relPosix, { isSecretPath: isSecretWorkspacePath })
  if (scoped === null) {
    if (mintScopedRepoPath(root, relPosix, { isSecretPath: () => false }) !== null) throw new Error('repo_path_secret')
    throw new Error(lstatSync(resolve(root, relPosix), { throwIfNoEntry: false }) ? 'repo_path_symlink_escape' : 'repo_path_not_found')
  }
  if (!lstatSync(scoped).isFile()) throw new Error('repo_path_not_file')
  return scoped
}

/** Load a confined, comment-stripped, line-bounded source slice from the read-only repo mount. */
export function loadConfinedRepoSlice(repoRoot: string, relPath: string, startLine?: number, endLine?: number): ConfinedRepoSlice {
  const abs = assertConfinedRepoPath(repoRoot, relPath)
  if (!JS_FAMILY_EXT.has(extname(abs).toLowerCase())) throw new Error('unsupported_source_language')
  if (lstatSync(abs).size > MAX_SLICE_FILE_BYTES) throw new Error('repo_file_too_large')
  const lines = stripSourceCommentsAst(readFileSync(abs, 'utf8'), abs).split('\n')
  const safeStart = startLine !== undefined && Number.isFinite(startLine) ? Math.trunc(startLine) : 1
  const safeEnd = endLine !== undefined && Number.isFinite(endLine) ? Math.trunc(endLine) : lines.length
  const start = Math.max(1, safeStart)
  const end = Math.min(lines.length, safeEnd, start + MAX_SLICE_LINES - 1)
  if (end < start) throw new Error('repo_slice_empty_range')
  const code = lines.slice(start - 1, end).join('\n')
  if (!code.trim()) throw new Error('repo_slice_empty_after_strip')
  const normalizedRelPath = relative(realpathSync(repoRoot), abs).replace(/\\/g, '/')
  return { relPath: normalizedRelPath, startLine: start, endLine: end, sha256: sha256Hex(code), code }
}
/** Default confined loader port: resolves each requested slice via `loadConfinedRepoSlice`. */
const confinedRepoSliceLoader: PolicyJudgeRepoSliceLoader = (repoRoot, request) =>
  loadConfinedRepoSlice(repoRoot, request.relPath, request.startLine, request.endLine)

/**
 * Attach the host confined repo-slice loader to Tier-2 policy-judge options: requested `repoSlices`
 * are then loaded through `confinedRepoSliceLoader` unless the caller injected its own `repoSliceLoader`.
 */
export function withConfinedPolicyJudgeRepoLoader<T extends PolicyJudgeOptions>(options: T): T {
  return options.repoSliceLoader ? options : { ...options, repoSliceLoader: confinedRepoSliceLoader }
}
