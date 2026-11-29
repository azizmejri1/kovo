/**
 * Parser-only TypeScript import/export-from extractor (Wave 0 stream W0-C).
 *
 * Uses `ts.createSourceFile` only (no Program, no typechecker) so a full `src/** + worker/**` scan
 * stays well under a second. Every module edge is classified as `value` or `typeOnly`:
 *
 *   import type X from 'm'                  -> typeOnly
 *   import { type A, type B } from 'm'      -> typeOnly (every named binding is type-only, no default/namespace)
 *   import { type A, b } from 'm'           -> value    (at least one value binding)
 *   import 'm'                              -> value    (side effect)
 *   export type { X } from 'm'              -> typeOnly
 *   export { type A } from 'm'              -> typeOnly (every specifier type-only)
 *   export * from 'm' / export * as ns      -> value
 *   export { a } from 'm'                   -> value
 *   import('m') / require('m')              -> value    (static string-literal argument only)
 *   import x = require('m')                 -> value    (`import type x = require` -> typeOnly)
 *
 * Node builtins (`node:fs`, bare `fs`, `fs/promises`, …) are tagged `isNodeBuiltin: true`.
 * Relative and tsconfig `paths` specifiers resolve to repo-relative POSIX paths, mapping
 * `.js -> .ts/.tsx`, `.mjs -> .mts`, `.cjs -> .cts`, extensionless -> `.ts/.tsx/.mts/.cts`,
 * and directories -> `index.ts` / `index.tsx`.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { builtinModules } from 'node:module'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import ts from 'typescript'

export type ImportEdgeKind = 'value' | 'typeOnly'

export type ImportSyntax =
  | 'import'
  | 'import-equals'
  | 'export-from'
  | 'export-star'
  | 'dynamic-import'
  | 'require'

export interface ImportEdge {
  /** Raw module specifier as written. */
  readonly specifier: string
  readonly kind: ImportEdgeKind
  readonly syntax: ImportSyntax
  /** 1-based line of the import statement / call. */
  readonly line: number
  readonly isNodeBuiltin: boolean
}

export interface ResolvedImportEdge extends ImportEdge {
  /** Repo-relative POSIX path of the resolved target, or null for packages / unresolvable specifiers. */
  readonly resolved: string | null
  /** True when the specifier is relative or a tsconfig alias (i.e. expected to be a repo file). */
  readonly isLocal: boolean
}

export interface TsPathAlias {
  /** Pattern prefix before `*` (e.g. `~/`), or the full exact key when no `*`. */
  readonly prefix: string
  readonly suffix: string
  readonly wildcard: boolean
  /** Repo-relative replacement templates (with `*`). */
  readonly targets: readonly string[]
}

export interface ResolverConfig {
  /** Absolute repository root. */
  readonly rootDir: string
  readonly aliases: readonly TsPathAlias[]
}

const NODE_BUILTINS: ReadonlySet<string> = new Set(builtinModules.filter(m => !m.startsWith('_')))
const SOURCE_EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
const JS_TO_TS: Readonly<Record<string, readonly string[]>> = {
  '.js': ['.ts', '.tsx'],
  '.jsx': ['.tsx', '.ts'],
  '.mjs': ['.mts'],
  '.cjs': ['.cts'],
}

/** True for `node:*` specifiers and bare Node builtin module names (`fs`, `fs/promises`, `path/posix`). */
export function isNodeBuiltinSpecifier(specifier: string): boolean {
  if (specifier.startsWith('node:')) return true
  return NODE_BUILTINS.has(specifier)
}

function scriptKindFor(filePath: string): ts.ScriptKind {
  if (filePath.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (filePath.endsWith('.jsx')) return ts.ScriptKind.JSX
  if (/\.[cm]?js$/.test(filePath)) return ts.ScriptKind.JS
  return ts.ScriptKind.TS
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function importClauseKind(clause: ts.ImportClause | undefined): ImportEdgeKind {
  if (!clause) return 'value' // side-effect import
  if (clause.isTypeOnly) return 'typeOnly'
  if (clause.name) return 'value' // default binding
  const bindings = clause.namedBindings
  if (!bindings) return 'value'
  if (ts.isNamespaceImport(bindings)) return 'value'
  if (bindings.elements.length === 0) return 'value' // `import {} from 'm'` still evaluates the module
  return bindings.elements.every(el => el.isTypeOnly) ? 'typeOnly' : 'value'
}

function exportDeclKind(decl: ts.ExportDeclaration): ImportEdgeKind {
  if (decl.isTypeOnly) return 'typeOnly'
  const clause = decl.exportClause
  if (!clause || ts.isNamespaceExport(clause)) return 'value'
  if (clause.elements.length === 0) return 'value'
  return clause.elements.every(el => el.isTypeOnly) ? 'typeOnly' : 'value'
}

function staticStringArg(node: ts.CallExpression): string | null {
  const arg = node.arguments[0]
  if (!arg) return null
  if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) return arg.text
  return null
}

/** Extract every static module edge from TypeScript/JavaScript source text. */
export function extractImports(sourceText: string, filePath = 'module.ts'): ImportEdge[] {
  const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, false, scriptKindFor(filePath))
  const edges: ImportEdge[] = []
  const push = (specifier: string, kind: ImportEdgeKind, syntax: ImportSyntax, node: ts.Node): void => {
    edges.push({ specifier, kind, syntax, line: lineOf(sf, node), isNodeBuiltin: isNodeBuiltinSpecifier(specifier) })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      if (ts.isStringLiteral(node.moduleSpecifier)) {
        push(node.moduleSpecifier.text, importClauseKind(node.importClause), 'import', node)
      }
      return
    }
    if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        const star = !node.exportClause || ts.isNamespaceExport(node.exportClause)
        push(node.moduleSpecifier.text, exportDeclKind(node), star && !node.isTypeOnly ? 'export-star' : 'export-from', node)
      }
      return
    }
    if (ts.isImportEqualsDeclaration(node)) {
      const ref = node.moduleReference
      if (ts.isExternalModuleReference(ref) && ts.isStringLiteral(ref.expression)) {
        push(ref.expression.text, node.isTypeOnly ? 'typeOnly' : 'value', 'import-equals', node)
      }
      return
    }
    if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const spec = staticStringArg(node)
        if (spec !== null) push(spec, 'value', 'dynamic-import', node)
      } else if (ts.isIdentifier(node.expression) && node.expression.text === 'require' && node.arguments.length === 1) {
        const spec = staticStringArg(node)
        if (spec !== null) push(spec, 'value', 'require', node)
      }
    }
    if (ts.isImportTypeNode(node)) {
      // `typeof import('m')` / `import('m').T` in type positions.
      const arg = node.argument
      if (ts.isLiteralTypeNode(arg) && ts.isStringLiteral(arg.literal)) push(arg.literal.text, 'typeOnly', 'dynamic-import', node)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return edges
}

// ---------------------------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------------------------

export function toPosix(p: string): string {
  return p.split(sep).join('/')
}

function stripJsonComments(text: string): string {
  // Minimal JSONC support: drop // and /* */ comments outside strings, then trailing commas.
  let out = ''
  let inStr = false
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!
    if (inStr) {
      out += c
      if (c === '\\') { out += text[i + 1] ?? ''; i += 1 } else if (c === '"') inStr = false
      continue
    }
    if (c === '"') { inStr = true; out += c; continue }
    if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i += 1; out += '\n'; continue }
    if (c === '/' && text[i + 1] === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1; i += 1; continue }
    out += c
  }
  return out.replace(/,(\s*[}\]])/g, '$1')
}

/** Read `compilerOptions.paths` (+ `baseUrl`) from `<root>/tsconfig.json`; absent file/paths -> no aliases. */
export function loadResolverConfig(rootDir: string, tsconfigRel = 'tsconfig.json'): ResolverConfig {
  const root = resolve(rootDir)
  const tsconfigPath = join(root, tsconfigRel)
  const aliases: TsPathAlias[] = []
  if (existsSync(tsconfigPath)) {
    const parsed = JSON.parse(stripJsonComments(readFileSync(tsconfigPath, 'utf8'))) as {
      compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> }
    }
    const baseUrl = parsed.compilerOptions?.baseUrl ?? '.'
    const baseDir = resolve(dirname(tsconfigPath), baseUrl)
    for (const [key, targets] of Object.entries(parsed.compilerOptions?.paths ?? {})) {
      const star = key.indexOf('*')
      const relTargets = targets.map(t => toPosix(relative(root, resolve(baseDir, t))) + (t.endsWith('/') ? '/' : ''))
      aliases.push(
        star < 0
          ? { prefix: key, suffix: '', wildcard: false, targets: relTargets }
          : { prefix: key.slice(0, star), suffix: key.slice(star + 1), wildcard: true, targets: relTargets },
      )
    }
  }
  // Longest prefix first (TypeScript's own precedence).
  aliases.sort((a, b) => b.prefix.length - a.prefix.length)
  return { rootDir: root, aliases }
}

function isFile(abs: string): boolean {
  try {
    return statSync(abs).isFile()
  } catch {
    return false // missing path is a normal "try next candidate" outcome during resolution
  }
}

/** Candidate on-disk files for an absolute specifier base (no existence check). */
export function resolutionCandidates(absBase: string): string[] {
  const out: string[] = []
  const ext = posix.extname(absBase.replace(/\\/g, '/'))
  if ((SOURCE_EXTS as readonly string[]).includes(ext)) out.push(absBase)
  const mapped = JS_TO_TS[ext]
  if (mapped) {
    const stem = absBase.slice(0, -ext.length)
    for (const m of mapped) out.push(stem + m)
    out.push(absBase)
  }
  if (!(SOURCE_EXTS as readonly string[]).includes(ext) && !mapped) {
    if (ext !== '') out.push(absBase) // .json / .css / ?raw assets keep their literal path
    for (const e of SOURCE_EXTS) out.push(absBase + e)
  }
  for (const e of ['.ts', '.tsx', '.mts']) out.push(join(absBase, `index${e}`))
  return out
}

function firstExisting(candidates: readonly string[]): string | null {
  for (const c of candidates) if (isFile(c)) return c
  return null
}

/**
 * Resolve a specifier imported from `fromRel` (repo-relative) to a repo-relative POSIX path.
 * Returns `{ resolved: null, isLocal: false }` for packages / builtins; `{ resolved: null, isLocal: true }`
 * for an unresolvable relative/alias specifier.
 */
export function resolveSpecifier(
  specifier: string,
  fromRel: string,
  config: ResolverConfig,
): { resolved: string | null; isLocal: boolean } {
  const clean = specifier.replace(/[?#].*$/, '')
  const root = config.rootDir
  if (clean.startsWith('./') || clean.startsWith('../') || clean === '.' || clean === '..') {
    const base = resolve(root, dirname(fromRel), clean)
    const hit = firstExisting(resolutionCandidates(base))
    return { resolved: hit ? toPosix(relative(root, hit)) : null, isLocal: true }
  }
  if (clean.startsWith('/')) {
    const hit = firstExisting(resolutionCandidates(clean))
    return { resolved: hit ? toPosix(relative(root, hit)) : null, isLocal: true }
  }
  for (const alias of config.aliases) {
    let captured: string | null = null
    if (alias.wildcard) {
      if (clean.startsWith(alias.prefix) && clean.endsWith(alias.suffix) && clean.length >= alias.prefix.length + alias.suffix.length) {
        captured = clean.slice(alias.prefix.length, clean.length - alias.suffix.length)
      }
    } else if (clean === alias.prefix) {
      captured = ''
    }
    if (captured === null) continue
    for (const target of alias.targets) {
      const hit = firstExisting(resolutionCandidates(resolve(root, target.replace('*', captured))))
      if (hit) return { resolved: toPosix(relative(root, hit)), isLocal: true }
    }
    return { resolved: null, isLocal: true }
  }
  return { resolved: null, isLocal: false }
}

/** Extract + resolve every edge of a repo file. */
export function extractResolvedImports(fileRel: string, config: ResolverConfig, sourceText?: string): ResolvedImportEdge[] {
  const text = sourceText ?? readFileSync(join(config.rootDir, fileRel), 'utf8')
  return extractImports(text, fileRel).map(edge => {
    if (edge.isNodeBuiltin) return { ...edge, resolved: null, isLocal: false }
    return { ...edge, ...resolveSpecifier(edge.specifier, fileRel, config) }
  })
}

// ---------------------------------------------------------------------------------------------
// Pure re-export shim detection (text-based twin of path-aliases.ts `inspectReexportShim`)
// ---------------------------------------------------------------------------------------------

/**
 * True when `sourceText` consists solely of directive prologues and `export ... from '<literal>'`
 * statements (`export *`, `export * as ns`, `export { a }`, `export type { T }`), with at least one.
 */
export function isPureReexportShim(sourceText: string, filePath = 'module.ts'): boolean {
  return reexportShimSpecifiers(sourceText, filePath) !== null
}

/** Module specifiers re-exported by a pure shim, or null when the text is not a pure shim. */
export function reexportShimSpecifiers(sourceText: string, filePath = 'module.ts'): string[] | null {
  const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, scriptKindFor(filePath))
  const diags = (sf as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
  if (diags.length > 0) return null
  const specifiers: string[] = []
  let inPrologue = true
  for (const stmt of sf.statements) {
    if (inPrologue && ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) continue
    inPrologue = false
    if (!ts.isExportDeclaration(stmt) || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) return null
    if (stmt.attributes) return null
    specifiers.push(stmt.moduleSpecifier.text)
  }
  return specifiers.length > 0 ? specifiers : null
}
