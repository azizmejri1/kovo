/**
 * AST-Verified Confirmation-Kernel Pure-Move Exemption (`Kernel-move: <ticket>`, W0-B / D5=B).
 *
 * Extends the `kernel-cosmetic-ast.ts` normalization idea from "same file, same AST" to "same
 * multiset of top-level declarations across the touched file set":
 *
 *   1. Parses base and head versions of every touched TS/TSX file (`ts.createSourceFile`).
 *   2. Collects every top-level unit (function/class/interface/type/enum/namespace/variable
 *      statement, `export default <expr>`, top-level executable statement, side-effect import)
 *      and serializes its normalized AST — comments, whitespace, quote style, and the `export`
 *      keyword are dropped; kinds, names, parameters, types, modifiers, operators, literals,
 *      regexes, control flow, and bodies are preserved.
 *   3. Binds every free identifier a unit references to a location-independent identity
 *      (`decl:<name>#<ast-hash>` for declarations inside the touched set, `file:<module>#<name>`
 *      for untouched modules, `ext:<pkg>#<name>` for packages, `global:<name>` otherwise). Import
 *      module specifiers are therefore ignored ONLY insofar as they still resolve to the same
 *      declaration — retargeting an import to a different implementation fails closed.
 *   4. Requires base multiset == head multiset (any behavioral edit, missing or extra declaration,
 *      or parse error fails), every touched file's base exports to resolve to the same identity at
 *      head (so re-export shims must point at the moved declaration), module-init effects
 *      (top-level statements, side-effect imports) to keep their per-file order, and — D5=B — no
 *      declaration that lived in a base kernel file may land outside the head kernel manifest
 *      (`demotion`).
 *
 * Pure re-export shims (`export * from`, `export { x } from`) and local export lists are not units;
 * they only participate in binding/export resolution.
 */
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript'
import {
  KernelManifestError,
  loadKernelManifestStrict,
  parseKernelManifestText,
  readKernelManifestAtGitRef,
  KERNEL_MANIFEST_REL_PATH,
} from '../gen-kernel-manifest.ts'

export const KERNEL_MOVE_TRAILER_RE = /^\s*Kernel-move:\s*(.*)$/im
const KERNEL_MOVE_TICKET_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,80}$/

export interface KernelMoveTrailerResult {
  present: boolean
  ticket: string | null
  malformed: string | null
}

export function parseKernelMoveTrailer(commitMessages: string): KernelMoveTrailerResult {
  const m = KERNEL_MOVE_TRAILER_RE.exec(commitMessages)
  if (!m) return { present: false, ticket: null, malformed: null }
  const raw = (m[1] ?? '').trim()
  const ticket = raw.split(/\s+/)[0] ?? ''
  if (!KERNEL_MOVE_TICKET_RE.test(ticket)) return { present: true, ticket: null, malformed: raw || '(empty)' }
  return { present: true, ticket, malformed: null }
}

export interface KernelMoveFilePair {
  base: string | null
  head: string | null
}

export type KernelMoveViolationKind =
  | 'parse_error'
  | 'unresolved_file'
  | 'manifest_unavailable'
  | 'declaration_changed'
  | 'declaration_missing'
  | 'declaration_added'
  | 'export_retargeted'
  | 'effect_reordered'
  | 'demotion'

export interface KernelMoveViolation {
  kind: KernelMoveViolationKind
  file: string | null
  names: string[]
  detail: string
}

export interface TopLevelDeclaration {
  file: string
  /** `function` | `class` | `interface` | `type` | `enum` | `namespace` | `variable` | `export-default` | `statement` | `side-effect-import` */
  kind: string
  names: string[]
  line: number
  /** SHA-256 of the normalized AST (export keyword, comments, formatting stripped). */
  astHash: string
}

export interface MovedDeclaration {
  names: string[]
  kind: string
  from: string[]
  to: string[]
}

export interface KernelMoveResult {
  ok: boolean
  checkedFiles: string[]
  ignoredFiles: string[]
  baseDeclarationCount: number
  headDeclarationCount: number
  movedDeclarations: MovedDeclaration[]
  demotions: MovedDeclaration[]
  removedExports: Array<{ file: string; name: string }>
  violations: KernelMoveViolation[]
}

export interface VerifyKernelMoveAstOptions {
  /** Every touched file -> base/head source (null = absent on that side). */
  files: ReadonlyMap<string, KernelMoveFilePair>
  baseKernelFiles: ReadonlySet<string>
  headKernelFiles: ReadonlySet<string>
}

const TS_FILE_RE = /\.(?:ts|tsx|mts|cts)$/i
const TS_EXT_RE = /\.(?:d\.ts|ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i
const TEST_FILE_RE = /(?:\.test|\.spec)\.[^./]+$/i

/**
 * Files whose top-level declarations form the move multiset: TS sources outside `tests/` and
 * governance `scripts/`. Declarations moved into a test or script file therefore surface as
 * missing (fail closed); test/script import-path updates are free.
 */
export function isKernelMoveDomainFile(rel: string): boolean {
  const norm = rel.replace(/\\/g, '/')
  if (!TS_FILE_RE.test(norm) || norm.endsWith('.d.ts')) return false
  if (TEST_FILE_RE.test(norm)) return false
  if (norm.startsWith('tests/') || norm.startsWith('scripts/')) return false
  return true
}

function sha(text: string): string {
  return createHash('sha256').update(text).digest('hex').slice(0, 24)
}

function canonicalModule(path: string): string {
  return path.replace(TS_EXT_RE, '').replace(/\/index$/, '')
}

function isRelativeSpecifier(spec: string): boolean {
  return spec.startsWith('./') || spec.startsWith('../') || spec === '.' || spec === '..'
}

function resolveRelative(fromFile: string, spec: string): string {
  return posix.normalize(posix.join(posix.dirname(fromFile), spec))
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return mods?.some(m => m.kind === kind) ?? false
}

function getParseDiagnostics(sf: ts.SourceFile): readonly ts.Diagnostic[] {
  return (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
}

function bindingNames(name: ts.BindingName, out: string[]): void {
  if (ts.isIdentifier(name)) {
    out.push(name.text)
    return
  }
  for (const el of name.elements) {
    if (ts.isBindingElement(el)) bindingNames(el.name, out)
  }
}

function statementDeclaredNames(stmt: ts.Statement): string[] {
  const out: string[] = []
  if (ts.isVariableStatement(stmt)) {
    for (const d of stmt.declarationList.declarations) bindingNames(d.name, out)
  } else if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isEnumDeclaration(stmt)) &&
    stmt.name
  ) {
    out.push(stmt.name.text)
  } else if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
    out.push(stmt.name.text)
  } else if (ts.isImportEqualsDeclaration(stmt)) {
    out.push(stmt.name.text)
  }
  return out
}

// ---------------------------------------------------------------------------
// Normalized AST serialization
// ---------------------------------------------------------------------------

function serializeNode(node: ts.Node, unitRoot: ts.Node): string {
  if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) return `I:${node.text}`
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return `S:${JSON.stringify(node.text)}`
  if (ts.isNumericLiteral(node)) return `N:${node.text}`
  if (ts.isBigIntLiteral(node)) return `B:${node.text}`
  if (ts.isRegularExpressionLiteral(node)) return `R:${node.text}`
  if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
    return `${ts.SyntaxKind[node.kind]}:${JSON.stringify(node.text)}`
  }
  if (ts.isJsxText(node)) return node.containsOnlyTriviaWhiteSpaces ? 'JsxWs' : `J:${JSON.stringify(node.text.trim())}`

  let extra = ''
  if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) extra = `op=${node.operator}`
  else if (ts.isTypeOperatorNode(node)) extra = `op=${node.operator}`
  else if (ts.isHeritageClause(node)) extra = `tok=${node.token}`
  else if (ts.isMetaProperty(node)) extra = `kw=${node.keywordToken}`
  else if (ts.isImportTypeNode(node)) extra = `typeof=${node.isTypeOf}`
  else if (ts.isVariableDeclarationList(node)) {
    extra = `flags=${node.flags & (ts.NodeFlags.Const | ts.NodeFlags.Let | ts.NodeFlags.Using | ts.NodeFlags.AwaitUsing)}`
  } else if (ts.isModuleDeclaration(node)) {
    extra = `flags=${node.flags & (ts.NodeFlags.Namespace | ts.NodeFlags.GlobalAugmentation)}`
  } else if (ts.isImportClause(node) || ts.isImportSpecifier(node) || ts.isExportSpecifier(node) || ts.isExportDeclaration(node)) {
    extra = `typeOnly=${node.isTypeOnly}`
  } else if (ts.isExportAssignment(node)) {
    extra = `equals=${Boolean(node.isExportEquals)}`
  }

  const parts: string[] = []
  ts.forEachChild(node, child => {
    // The unit's own `export` keyword is visibility, not behavior (moves must be able to add it).
    if (node === unitRoot && child.kind === ts.SyntaxKind.ExportKeyword) return
    parts.push(serializeNode(child, unitRoot))
  })
  return `${ts.SyntaxKind[node.kind]}${extra ? `[${extra}]` : ''}(${parts.join(',')})`
}

// ---------------------------------------------------------------------------
// Free-identifier collection (reference positions not shadowed by an inner scope)
// ---------------------------------------------------------------------------

function isReferencePosition(id: ts.Identifier): boolean {
  const p = id.parent
  if (!p) return false
  if (ts.isPropertyAccessExpression(p) && p.name === id) return false
  if (ts.isQualifiedName(p) && p.right === id) return false
  if (ts.isBindingElement(p) && p.propertyName === id) return false
  if (ts.isLabeledStatement(p) || ts.isBreakStatement(p) || ts.isContinueStatement(p)) return false
  if (ts.isMetaProperty(p)) return false
  if (ts.isJsxAttribute(p) && p.name === id) return false
  if (ts.isShorthandPropertyAssignment(p)) return p.name === id
  if (
    (ts.isPropertyAssignment(p) ||
      ts.isMethodDeclaration(p) ||
      ts.isPropertyDeclaration(p) ||
      ts.isPropertySignature(p) ||
      ts.isMethodSignature(p) ||
      ts.isGetAccessorDeclaration(p) ||
      ts.isSetAccessorDeclaration(p) ||
      ts.isEnumMember(p) ||
      ts.isVariableDeclaration(p) ||
      ts.isFunctionDeclaration(p) ||
      ts.isFunctionExpression(p) ||
      ts.isClassDeclaration(p) ||
      ts.isClassExpression(p) ||
      ts.isInterfaceDeclaration(p) ||
      ts.isTypeAliasDeclaration(p) ||
      ts.isEnumDeclaration(p) ||
      ts.isModuleDeclaration(p) ||
      ts.isParameter(p) ||
      ts.isTypeParameterDeclaration(p) ||
      ts.isBindingElement(p) ||
      ts.isImportEqualsDeclaration(p) ||
      ts.isNamespaceExportDeclaration(p)) &&
    (p as ts.NamedDeclaration).name === id
  ) {
    return false
  }
  return true
}

function addParamsAndTypeParams(node: ts.SignatureDeclaration | ts.ClassLikeDeclaration | ts.InterfaceDeclaration | ts.TypeAliasDeclaration, out: Set<string>): void {
  if ('parameters' in node && node.parameters) {
    for (const prm of node.parameters) {
      const names: string[] = []
      bindingNames(prm.name, names)
      for (const n of names) out.add(n)
    }
  }
  for (const tp of node.typeParameters ?? []) out.add(tp.name.text)
}

function collectInferNames(node: ts.Node, out: Set<string>): void {
  if (ts.isInferTypeNode(node)) out.add(node.typeParameter.name.text)
  ts.forEachChild(node, child => collectInferNames(child, out))
}

const scopeCache = new WeakMap<ts.Node, Set<string>>()

function namesDeclaredInScope(scope: ts.Node, isUnitRoot: boolean): Set<string> {
  const cached = scopeCache.get(scope)
  if (cached) return cached
  const out = new Set<string>()
  if (ts.isFunctionLike(scope)) {
    addParamsAndTypeParams(scope, out)
    if (ts.isFunctionExpression(scope) && scope.name) out.add(scope.name.text)
  } else if (ts.isClassLike(scope) || ts.isInterfaceDeclaration(scope) || ts.isTypeAliasDeclaration(scope)) {
    addParamsAndTypeParams(scope, out)
    if (ts.isClassExpression(scope) && scope.name) out.add(scope.name.text)
  } else if (ts.isEnumDeclaration(scope)) {
    for (const m of scope.members) if (ts.isIdentifier(m.name)) out.add(m.name.text)
  }
  if (!isUnitRoot) {
    if (ts.isBlock(scope) || ts.isModuleBlock(scope)) {
      for (const st of scope.statements) for (const n of statementDeclaredNames(st)) out.add(n)
    } else if (ts.isCaseBlock(scope)) {
      for (const clause of scope.clauses) for (const st of clause.statements) for (const n of statementDeclaredNames(st)) out.add(n)
    } else if ((ts.isForStatement(scope) || ts.isForInStatement(scope) || ts.isForOfStatement(scope)) && scope.initializer && ts.isVariableDeclarationList(scope.initializer)) {
      for (const d of scope.initializer.declarations) {
        const names: string[] = []
        bindingNames(d.name, names)
        for (const n of names) out.add(n)
      }
    } else if (ts.isCatchClause(scope) && scope.variableDeclaration) {
      const names: string[] = []
      bindingNames(scope.variableDeclaration.name, names)
      for (const n of names) out.add(n)
    } else if (ts.isMappedTypeNode(scope)) {
      out.add(scope.typeParameter.name.text)
    } else if (ts.isConditionalTypeNode(scope)) {
      collectInferNames(scope.extendsType, out)
    }
  } else if (ts.isModuleDeclaration(scope) && scope.body && ts.isModuleBlock(scope.body)) {
    for (const st of scope.body.statements) for (const n of statementDeclaredNames(st)) out.add(n)
  }
  scopeCache.set(scope, out)
  return out
}

function isShadowedLocally(id: ts.Identifier, unitRoot: ts.Node): boolean {
  let cur: ts.Node | undefined = id.parent
  while (cur) {
    if (namesDeclaredInScope(cur, cur === unitRoot).has(id.text)) return true
    if (cur === unitRoot) return false
    cur = cur.parent
  }
  return false
}

function collectFreeReferences(unitRoot: ts.Node): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && isReferencePosition(n) && !isShadowedLocally(n, unitRoot)) out.add(n.text)
    ts.forEachChild(n, visit)
  }
  visit(unitRoot)
  return out
}

// ---------------------------------------------------------------------------
// Per-file model
// ---------------------------------------------------------------------------

type ModuleBinding =
  | { kind: 'decl'; unit: Unit }
  | { kind: 'import'; spec: string; imported: string }
  | { kind: 'ns'; spec: string }

interface Unit {
  file: string
  kind: string
  names: string[]
  line: number
  astHash: string
  node: ts.Node
  exportedNames: string[]
  freeRefs: Set<string>
}

interface FileModel {
  file: string
  units: Unit[]
  bindings: Map<string, ModuleBinding>
  /** exported name -> local binding name (`export { a as b }`). */
  localExports: Map<string, string>
  /** exported name -> { spec, imported } (`export { a as b } from 'm'`). */
  namedReexports: Map<string, { spec: string; imported: string }>
  /** exported name -> spec (`export * as ns from 'm'`). */
  namespaceReexports: Map<string, string>
  starReexports: string[]
}

function unitKind(stmt: ts.Statement): string {
  if (ts.isFunctionDeclaration(stmt)) return 'function'
  if (ts.isClassDeclaration(stmt)) return 'class'
  if (ts.isInterfaceDeclaration(stmt)) return 'interface'
  if (ts.isTypeAliasDeclaration(stmt)) return 'type'
  if (ts.isEnumDeclaration(stmt)) return 'enum'
  if (ts.isModuleDeclaration(stmt)) return 'namespace'
  if (ts.isVariableStatement(stmt)) return 'variable'
  if (ts.isExportAssignment(stmt)) return 'export-default'
  if (ts.isImportEqualsDeclaration(stmt)) return 'import-alias'
  return 'statement'
}

function buildFileModel(file: string, sf: ts.SourceFile): FileModel {
  const model: FileModel = {
    file,
    units: [],
    bindings: new Map(),
    localExports: new Map(),
    namedReexports: new Map(),
    namespaceReexports: new Map(),
    starReexports: [],
  }
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  for (const stmt of sf.statements) {
    if (ts.isEmptyStatement(stmt)) continue
    if (ts.isImportDeclaration(stmt)) {
      const spec = ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : stmt.moduleSpecifier.getText(sf)
      const clause = stmt.importClause
      if (!clause) {
        model.units.push({
          file,
          kind: 'side-effect-import',
          names: [],
          line: lineOf(stmt),
          astHash: '',
          node: stmt,
          exportedNames: [],
          freeRefs: new Set(),
        })
        continue
      }
      if (clause.name) model.bindings.set(clause.name.text, { kind: 'import', spec, imported: 'default' })
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          model.bindings.set(clause.namedBindings.name.text, { kind: 'ns', spec })
        } else {
          for (const el of clause.namedBindings.elements) {
            model.bindings.set(el.name.text, { kind: 'import', spec, imported: (el.propertyName ?? el.name).text })
          }
        }
      }
      continue
    }
    if (ts.isImportEqualsDeclaration(stmt) && ts.isExternalModuleReference(stmt.moduleReference) && ts.isStringLiteral(stmt.moduleReference.expression)) {
      model.bindings.set(stmt.name.text, { kind: 'ns', spec: stmt.moduleReference.expression.text })
      continue
    }
    if (ts.isExportDeclaration(stmt)) {
      const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : null
      if (!stmt.exportClause) {
        if (spec) model.starReexports.push(spec)
      } else if (ts.isNamespaceExport(stmt.exportClause)) {
        if (spec) model.namespaceReexports.set(stmt.exportClause.name.text, spec)
      } else {
        for (const el of stmt.exportClause.elements) {
          const local = (el.propertyName ?? el.name).text
          if (spec) model.namedReexports.set(el.name.text, { spec, imported: local })
          else model.localExports.set(el.name.text, local)
        }
      }
      continue
    }
    const names = ts.isExportAssignment(stmt) ? ['default'] : statementDeclaredNames(stmt)
    const isExported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
    const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)
    const exportedNames = ts.isExportAssignment(stmt)
      ? (stmt.isExportEquals ? ['export='] : ['default'])
      : isExported
        ? (isDefault ? ['default'] : names)
        : []
    const unit: Unit = {
      file,
      kind: unitKind(stmt),
      names,
      line: lineOf(stmt),
      astHash: sha(serializeNode(stmt, stmt)),
      node: stmt,
      exportedNames,
      freeRefs: collectFreeReferences(stmt),
    }
    model.units.push(unit)
    for (const n of names) model.bindings.set(n, { kind: 'decl', unit })
  }
  return model
}

/** Parse one file and list its normalized top-level declarations (AST hashes only, no cross-file binding). */
export function collectTopLevelDeclarations(file: string, source: string): TopLevelDeclaration[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const diags = getParseDiagnostics(sf)
  if (diags.length > 0) throw new Error(`${file}: TypeScript parse failed (${diags.length} diagnostic(s))`)
  return buildFileModel(file, sf).units.map(u => ({ file: u.file, kind: u.kind, names: u.names, line: u.line, astHash: u.astHash }))
}

// ---------------------------------------------------------------------------
// Cross-file binding resolution (one side = base or head)
// ---------------------------------------------------------------------------

class SideResolver {
  readonly models: ReadonlyMap<string, FileModel>
  /** canonical module path -> touched file path (only files present on this side). */
  private readonly byCanonical = new Map<string, string>()
  /** canonical module paths of touched files (present on either side) — absent here means `missing`. */
  private readonly touchedCanonical: ReadonlySet<string>
  private readonly exportCache = new Map<string, string>()
  private readonly unitKeyCache = new Map<Unit, string>()

  constructor(models: ReadonlyMap<string, FileModel>, touchedCanonical: ReadonlySet<string>) {
    this.models = models
    this.touchedCanonical = touchedCanonical
    for (const file of models.keys()) this.byCanonical.set(canonicalModule(file), file)
  }

  private resolveModule(fromFile: string, spec: string): { touched: string | null; canonical: string; external: boolean } {
    if (!isRelativeSpecifier(spec)) return { touched: null, canonical: spec, external: true }
    const canonical = canonicalModule(resolveRelative(fromFile, spec))
    return { touched: this.byCanonical.get(canonical) ?? null, canonical, external: false }
  }

  private moduleIdentity(fromFile: string, spec: string): string {
    const mod = this.resolveModule(fromFile, spec)
    return mod.external ? `ext:${spec}` : `mod:${mod.canonical}`
  }

  resolveImported(fromFile: string, spec: string, name: string, seen: Set<string>): string {
    const mod = this.resolveModule(fromFile, spec)
    if (mod.external) return `ext:${spec}#${name}`
    if (mod.touched) return this.resolveExport(mod.touched, name, seen)
    if (this.touchedCanonical.has(mod.canonical)) return `missing:${mod.canonical}#${name}`
    return `file:${mod.canonical}#${name}`
  }

  resolveLocal(file: string, local: string, seen: Set<string>): string {
    const model = this.models.get(file)
    const binding = model?.bindings.get(local)
    if (!binding) return `global:${local}`
    if (binding.kind === 'decl') return `decl:${local}#${binding.unit.astHash}`
    if (binding.kind === 'ns') return `ns:${this.moduleIdentity(file, binding.spec)}`
    return this.resolveImported(file, binding.spec, binding.imported, seen)
  }

  resolveExport(file: string, name: string, seen: Set<string> = new Set()): string {
    const cacheKey = `${file}#${name}`
    const cached = this.exportCache.get(cacheKey)
    if (cached !== undefined) return cached
    if (seen.has(cacheKey)) return `cycle:${canonicalModule(file)}#${name}`
    seen.add(cacheKey)
    const model = this.models.get(file)
    let out: string
    if (!model) {
      out = `missing:${canonicalModule(file)}#${name}`
    } else {
      const unit = model.units.find(u => u.exportedNames.includes(name))
      const local = model.localExports.get(name)
      const reexport = model.namedReexports.get(name)
      const nsReexport = model.namespaceReexports.get(name)
      if (unit) {
        out = unit.kind === 'export-default' ? `decl:default#${unit.astHash}` : `decl:${name === 'default' ? unit.names[0] ?? 'default' : name}#${unit.astHash}`
      } else if (local !== undefined) {
        out = this.resolveLocal(file, local, seen)
      } else if (reexport) {
        out = this.resolveImported(file, reexport.spec, reexport.imported, seen)
      } else if (nsReexport !== undefined) {
        out = `ns:${this.moduleIdentity(file, nsReexport)}`
      } else {
        out = `missing:${canonicalModule(file)}#${name}`
        const untouchedStars: string[] = []
        for (const spec of model.starReexports) {
          const mod = this.resolveModule(file, spec)
          if (mod.touched) {
            const r = this.resolveExport(mod.touched, name, seen)
            if (!r.startsWith('missing:')) { out = r; break }
          } else if (!this.touchedCanonical.has(mod.canonical)) {
            untouchedStars.push(mod.external ? `ext:${spec}` : mod.canonical)
          }
        }
        if (out.startsWith('missing:') && untouchedStars.length > 0) out = `star:${untouchedStars.sort().join('|')}#${name}`
      }
    }
    seen.delete(cacheKey)
    this.exportCache.set(cacheKey, out)
    return out
  }

  /** Every exported name of a touched file (stars into touched files expanded; untouched stars opaque). */
  exportedNames(file: string, seen: Set<string> = new Set()): Set<string> {
    const out = new Set<string>()
    const model = this.models.get(file)
    if (!model || seen.has(file)) return out
    seen.add(file)
    for (const u of model.units) for (const n of u.exportedNames) out.add(n)
    for (const n of model.localExports.keys()) out.add(n)
    for (const n of model.namedReexports.keys()) out.add(n)
    for (const n of model.namespaceReexports.keys()) out.add(n)
    for (const spec of model.starReexports) {
      const mod = this.resolveModule(file, spec)
      if (mod.touched) for (const n of this.exportedNames(mod.touched, seen)) if (n !== 'default') out.add(n)
    }
    return out
  }

  unitKey(unit: Unit): string {
    const cached = this.unitKeyCache.get(unit)
    if (cached) return cached
    if (unit.kind === 'side-effect-import') {
      const decl = unit.node as ts.ImportDeclaration
      const spec = ts.isStringLiteral(decl.moduleSpecifier) ? decl.moduleSpecifier.text : ''
      const key = `side-effect-import:${this.moduleIdentity(unit.file, spec)}`
      this.unitKeyCache.set(unit, key)
      return key
    }
    const refs = [...unit.freeRefs].sort().map(n => `${n}=${this.resolveLocal(unit.file, n, new Set())}`)
    const key = `${unit.kind}:${unit.names.join(',')}#${unit.astHash}|${refs.join(';')}`
    this.unitKeyCache.set(unit, key)
    return key
  }
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

interface Located {
  unit: Unit
  file: string
}

function emptyResult(checkedFiles: string[], ignoredFiles: string[], violations: KernelMoveViolation[]): KernelMoveResult {
  return {
    ok: false,
    checkedFiles,
    ignoredFiles,
    baseDeclarationCount: 0,
    headDeclarationCount: 0,
    movedDeclarations: [],
    demotions: [],
    removedExports: [],
    violations,
  }
}

/**
 * Verify that the base -> head change over `files` is a pure top-level declaration move (see
 * module doc). `ok === true` only with zero violations (including zero demotions).
 */
export function verifyKernelMoveAst(opts: VerifyKernelMoveAstOptions): KernelMoveResult {
  const checkedFiles: string[] = []
  const ignoredFiles: string[] = []
  const violations: KernelMoveViolation[] = []
  const baseModels = new Map<string, FileModel>()
  const headModels = new Map<string, FileModel>()
  const touchedCanonical = new Set<string>()

  for (const [rawFile, pair] of [...opts.files.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const file = rawFile.replace(/\\/g, '/')
    if (!TS_FILE_RE.test(file) || file.endsWith('.d.ts')) {
      ignoredFiles.push(file)
      continue
    }
    checkedFiles.push(file)
    touchedCanonical.add(canonicalModule(file))
    if (pair.base === null && pair.head === null) {
      violations.push({ kind: 'unresolved_file', file, names: [], detail: 'file unreadable on both base and head (fail-closed)' })
      continue
    }
    const kind = file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    for (const [side, text, models] of [['base', pair.base, baseModels], ['head', pair.head, headModels]] as const) {
      if (text === null) continue
      const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind)
      const diags = getParseDiagnostics(sf)
      if (diags.length > 0) {
        violations.push({ kind: 'parse_error', file, names: [], detail: `${side} version failed TypeScript parse (${diags.length} diagnostic(s))` })
        continue
      }
      models.set(file, buildFileModel(file, sf))
    }
  }
  if (violations.length > 0) return emptyResult(checkedFiles, ignoredFiles, violations)

  const baseResolver = new SideResolver(baseModels, touchedCanonical)
  const headResolver = new SideResolver(headModels, touchedCanonical)

  const index = (models: Map<string, FileModel>, resolver: SideResolver): Map<string, Located[]> => {
    const byKey = new Map<string, Located[]>()
    for (const [file, model] of models) {
      if (!isKernelMoveDomainFile(file)) continue
      for (const unit of model.units) {
        const key = resolver.unitKey(unit)
        const list = byKey.get(key) ?? []
        list.push({ unit, file })
        byKey.set(key, list)
      }
    }
    return byKey
  }
  const baseByKey = index(baseModels, baseResolver)
  const headByKey = index(headModels, headResolver)
  const baseDeclarationCount = [...baseByKey.values()].reduce((n, l) => n + l.length, 0)
  const headDeclarationCount = [...headByKey.values()].reduce((n, l) => n + l.length, 0)

  // 1. Multiset equality.
  const headNamesWithChangedKeys = new Set<string>()
  const changedNames = new Set<string>()
  const allKeys = new Set([...baseByKey.keys(), ...headByKey.keys()])
  const missing: Located[] = []
  const added: Located[] = []
  for (const key of allKeys) {
    const b = baseByKey.get(key) ?? []
    const h = headByKey.get(key) ?? []
    if (b.length > h.length) missing.push(...b.slice(h.length))
    if (h.length > b.length) added.push(...h.slice(b.length))
  }
  const addedByName = new Map<string, Located>()
  for (const a of added) for (const n of a.unit.names) addedByName.set(`${a.unit.kind}:${n}`, a)
  for (const m of missing) {
    const counterpart = m.unit.names.map(n => addedByName.get(`${m.unit.kind}:${n}`)).find(Boolean)
    if (counterpart && m.unit.names.length > 0) {
      for (const n of m.unit.names) changedNames.add(`${m.unit.kind}:${n}`)
      for (const n of counterpart.unit.names) headNamesWithChangedKeys.add(`${counterpart.unit.kind}:${n}`)
      violations.push({
        kind: 'declaration_changed',
        file: counterpart.file,
        names: m.unit.names,
        detail: `${m.unit.kind} ${m.unit.names.join(', ')} (${m.file}:${m.unit.line} -> ${counterpart.file}:${counterpart.unit.line}) changed AST or resolved bindings; a Kernel-move must be byte-for-byte behavior identical`,
      })
    } else {
      violations.push({
        kind: 'declaration_missing',
        file: m.file,
        names: m.unit.names,
        detail: `${m.unit.kind} ${m.unit.names.join(', ') || '(statement)'} at ${m.file}:${m.unit.line} has no identical counterpart at head (deleted, edited, or moved outside src/worker non-test sources)`,
      })
    }
  }
  for (const a of added) {
    if (a.unit.names.some(n => headNamesWithChangedKeys.has(`${a.unit.kind}:${n}`))) continue
    violations.push({
      kind: 'declaration_added',
      file: a.file,
      names: a.unit.names,
      detail: `${a.unit.kind} ${a.unit.names.join(', ') || '(statement)'} at ${a.file}:${a.unit.line} is new at head; a Kernel-move may not add executable declarations`,
    })
  }

  // 2. Export surface: every base export of a touched file must still resolve to the same identity.
  const removedExports: Array<{ file: string; name: string }> = []
  for (const file of checkedFiles) {
    if (!baseModels.has(file) || !headModels.has(file)) continue
    for (const name of [...baseResolver.exportedNames(file)].sort()) {
      const before = baseResolver.resolveExport(file, name)
      const after = headResolver.resolveExport(file, name)
      if (before === after) continue
      if (after.startsWith('missing:')) {
        removedExports.push({ file, name })
        continue
      }
      violations.push({
        kind: 'export_retargeted',
        file,
        names: [name],
        detail: `export "${name}" of ${file} resolves to a different declaration at head (${before} -> ${after}); re-export shims must point at the moved declaration`,
      })
    }
  }

  // 3. Module-init effects (top-level executable statements, side-effect imports) may not move
  //    between files or reorder: init order is observable behavior.
  const effectful = (u: Unit): boolean => u.kind === 'statement' || u.kind === 'side-effect-import'
  for (const file of checkedFiles) {
    if (!isKernelMoveDomainFile(file)) continue
    const seq = (model: FileModel | undefined, resolver: SideResolver): string[] =>
      (model?.units ?? []).filter(effectful).map(u => resolver.unitKey(u))
    const before = seq(baseModels.get(file), baseResolver)
    const after = seq(headModels.get(file), headResolver)
    if (before.length === after.length && before.every((k, i) => k === after[i])) continue
    violations.push({
      kind: 'effect_reordered',
      file,
      names: [],
      detail: `module-init statements / side-effect imports of ${file} changed position (${before.length} -> ${after.length} effect(s), or reordered); init order is behavior and cannot ride a Kernel-move`,
    })
  }

  // 4. Moves + D5=B demotions.
  const movedDeclarations: MovedDeclaration[] = []
  const demotions: MovedDeclaration[] = []
  for (const key of allKeys) {
    const b = baseByKey.get(key) ?? []
    const h = headByKey.get(key) ?? []
    if (b.length === 0 || h.length === 0) continue
    const fromFiles = [...new Set(b.map(x => x.file))].sort()
    const toFiles = [...new Set(h.map(x => x.file))].sort()
    const sample = b[0]!.unit
    if (fromFiles.join('\n') !== toFiles.join('\n')) {
      movedDeclarations.push({ names: sample.names, kind: sample.kind, from: fromFiles, to: toFiles })
    }
    const baseKernelCount = b.filter(x => opts.baseKernelFiles.has(x.file)).length
    const headKernelCount = h.filter(x => opts.headKernelFiles.has(x.file)).length
    if (headKernelCount < baseKernelCount) {
      const demotion: MovedDeclaration = {
        names: sample.names,
        kind: sample.kind,
        from: fromFiles.filter(f => opts.baseKernelFiles.has(f)),
        to: toFiles.filter(f => !opts.headKernelFiles.has(f)),
      }
      demotions.push(demotion)
      violations.push({
        kind: 'demotion',
        file: demotion.to[0] ?? null,
        names: sample.names,
        detail: `${sample.kind} ${sample.names.join(', ') || '(statement)'} moves OUT of the confirmation kernel (${demotion.from.join(', ')} -> ${demotion.to.join(', ') || 'non-manifest file'}); demotions require full cross-family Reviewed-by + bypass corpus case (D5=B)`,
      })
    }
  }

  return {
    ok: violations.length === 0,
    checkedFiles,
    ignoredFiles,
    baseDeclarationCount,
    headDeclarationCount,
    movedDeclarations: movedDeclarations.sort((a, b) => a.names.join(',').localeCompare(b.names.join(','))),
    demotions,
    removedExports,
    violations,
  }
}

// ---------------------------------------------------------------------------
// Git-backed flow
// ---------------------------------------------------------------------------

export interface VerifyKernelMoveGitOptions {
  rootDir: string
  baseRef: string
  /** Commit-ish, `WORKTREE` (files on disk), or `STAGED` (index). Default `HEAD`. */
  headRef?: string | null
  /** Changed files (defaults to `git diff --no-renames --name-only <base> <head>`). */
  changedFiles?: readonly string[]
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
  /** Optional in-memory overrides for specific files. */
  filePairs?: ReadonlyMap<string, KernelMoveFilePair>
}

function git(rootDir: string, args: string[]): string | null {
  try {
    return execFileSync('git', args, { cwd: rootDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 })
  } catch {
    return null
  }
}

function readHeadSide(rootDir: string, headRef: string, file: string): string | null {
  if (headRef === 'WORKTREE') {
    const abs = join(rootDir, file)
    return existsSync(abs) ? readFileSync(abs, 'utf8') : null
  }
  if (headRef === 'STAGED') return git(rootDir, ['show', `:${file}`])
  return git(rootDir, ['show', `${headRef}:${file}`])
}

function headKernelManifest(rootDir: string, headRef: string): ReadonlySet<string> {
  if (headRef === 'WORKTREE') return loadKernelManifestStrict(rootDir).files
  if (headRef === 'STAGED') {
    const raw = git(rootDir, ['show', `:${KERNEL_MANIFEST_REL_PATH}`])
    if (raw === null) throw new KernelManifestError(`:${KERNEL_MANIFEST_REL_PATH}`, 'manifest missing from index')
    return parseKernelManifestText(raw, `:${KERNEL_MANIFEST_REL_PATH}`)
  }
  const files = readKernelManifestAtGitRef(rootDir, headRef)
  if (!files) throw new KernelManifestError(`${headRef}:${KERNEL_MANIFEST_REL_PATH}`, 'manifest missing at head ref')
  return files
}

/** Git-backed `verifyKernelMoveAst`: reads base/head blobs and both refs' kernel manifests (fail-closed). */
export function verifyKernelMoveGit(opts: VerifyKernelMoveGitOptions): KernelMoveResult {
  const headRef = opts.headRef ?? 'HEAD'
  let baseKernelFiles: ReadonlySet<string>
  let headKernelFiles: ReadonlySet<string>
  try {
    const base = opts.baseKernelFiles ?? readKernelManifestAtGitRef(opts.rootDir, opts.baseRef)
    if (!base) throw new KernelManifestError(`${opts.baseRef}:${KERNEL_MANIFEST_REL_PATH}`, 'manifest missing at base ref')
    baseKernelFiles = base
    headKernelFiles = opts.headKernelFiles ?? headKernelManifest(opts.rootDir, headRef)
  } catch (err) {
    return emptyResult([], [], [{ kind: 'manifest_unavailable', file: KERNEL_MANIFEST_REL_PATH, names: [], detail: err instanceof Error ? err.message : String(err) }])
  }

  let changed = opts.changedFiles ? [...opts.changedFiles] : null
  if (!changed) {
    const args =
      headRef === 'WORKTREE'
        ? ['diff', '--no-renames', '--name-only', opts.baseRef]
        : headRef === 'STAGED'
          ? ['diff', '--no-renames', '--name-only', '--cached', opts.baseRef]
          : ['diff', '--no-renames', '--name-only', opts.baseRef, headRef]
    const out = git(opts.rootDir, args)
    if (out === null) {
      return emptyResult([], [], [{ kind: 'unresolved_file', file: null, names: [], detail: `git diff ${opts.baseRef}..${headRef} failed (fail-closed)` }])
    }
    changed = out.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  }

  const files = new Map<string, KernelMoveFilePair>()
  for (const raw of changed) {
    const file = raw.replace(/\\/g, '/').replace(/^\.\//, '')
    if (!TS_FILE_RE.test(file)) continue
    const override = opts.filePairs?.get(file)
    files.set(file, override ?? {
      base: git(opts.rootDir, ['show', `${opts.baseRef}:${file}`]),
      head: readHeadSide(opts.rootDir, headRef, file),
    })
  }
  return verifyKernelMoveAst({ files, baseKernelFiles, headKernelFiles })
}

export function formatKernelMoveViolations(result: KernelMoveResult): string[] {
  return result.violations.map(v => `[${v.kind}] ${v.detail}`)
}
