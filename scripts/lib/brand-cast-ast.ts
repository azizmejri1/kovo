/**
 * Per-file AST visitor for `scripts/check-brand-casts.ts` (Council #31 nominal-brand anti-cast gate).
 *
 * Given one parsed source file and the repo-wide `ScanContext`, reports every brand-forging escape outside the
 * brand's registered `ownerFile` (7 vectors, see the CLI header) and counts `as any` / `as unknown as` escape
 * casts for the down-only ratchet. Parser-only: no type checker, no I/O.
 */
import ts from 'typescript'

export type BrandCastVector =
  | 'as-cast'
  | 'angle-cast'
  | 'type-predicate'
  | 'call-type-arg'
  | 'bare-cast-minter'
  | 'redeclaration'
  | 'kernel-minter-ref'
  | 'ts-directive'
  | 'escape-cast-ratchet'
export interface BrandCastViolation {
  readonly file: string
  readonly line: number
  readonly vector: BrandCastVector
  readonly detail: string
}
export interface BrandEntry {
  readonly ownerFile: string
  readonly minter?: string
  readonly allowedCallersManifest?: string
}
export interface BrandRegistry {
  readonly brandsFile: string
  readonly brands: Readonly<Record<string, BrandEntry>>
}
/** Repo-wide facts every per-file scan needs (registry, brand tag symbols, kernel-minter allowlist). */
export interface ScanContext {
  readonly registry: BrandRegistry
  readonly tagNames: ReadonlySet<string>
  readonly minterAllowed: ReadonlyMap<string, ReadonlySet<string>>
  readonly legacyRedeclarations: ReadonlySet<string>
}
export interface FileScan {
  readonly violations: BrandCastViolation[]
  readonly escapeCasts: number
}

/** A comment line that starts (after `//`, `/*`, or `*` leaders) with a TS comment directive. */
const DIRECTIVE_LINE_RE = /^[ \t]*(?:\/\/\/?|\/\*+|\*+)?[ \t]*@ts-(ignore|nocheck|expect-error)\b/
type Cast = ts.AsExpression | ts.TypeAssertion

export const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? unwrap(e.expression) : e
const isCast = (n: ts.Node): n is Cast => ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)
export const isExported = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/** Brands referenced anywhere inside a type node (identifiers, `ns.Brand`, `Readonly<Brand[]>`, ...). */
function brandsIn(type: ts.Node | undefined, tainted: ReadonlyMap<string, string>): Set<string> {
  const out = new Set<string>()
  const walk = (node: ts.Node): void => {
    if (ts.isTypeReferenceNode(node) || ts.isExpressionWithTypeArguments(node)) {
      const name = ts.isTypeReferenceNode(node) ? node.typeName : node.expression
      const tail = ts.isQualifiedName(name)
        ? name.right
        : ts.isPropertyAccessExpression(name)
          ? name.name
          : name
      const brand = ts.isIdentifier(tail) ? tainted.get(tail.text) : undefined
      if (brand !== undefined) out.add(brand)
    }
    ts.forEachChild(node, walk)
  }
  if (type !== undefined) walk(type)
  return out
}

/** Local name -> brand: registered names, renamed imports, and (to a fixpoint) local type aliases. */
function taintedNames(sf: ts.SourceFile, registry: BrandRegistry): Map<string, string> {
  const tainted = new Map(Object.keys(registry.brands).map(name => [name, name] as const))
  const aliases: ts.TypeAliasDeclaration[] = []
  for (const st of sf.statements) {
    if (ts.isTypeAliasDeclaration(st)) aliases.push(st)
    const named = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (named === undefined || !ts.isNamedImports(named)) continue
    for (const el of named.elements) {
      const imported = (el.propertyName ?? el.name).text
      if (registry.brands[imported]) tainted.set(el.name.text, imported)
    }
  }
  for (let grew = true; grew;) {
    grew = false
    for (const alias of aliases) {
      const hit = tainted.has(alias.name.text) ? undefined : [...brandsIn(alias.type, tainted)][0]
      if (hit === undefined) continue
      tainted.set(alias.name.text, hit)
      grew = true
    }
  }
  return tainted
}

/** Exported minter whose whole body is `return <param> as Brand` (or an arrow expression body of that shape). */
function isBareCastMinter(fn: ts.FunctionLikeDeclaration, tainted: Map<string, string>): boolean {
  const params = new Set(fn.parameters.flatMap(p => (ts.isIdentifier(p.name) ? [p.name.text] : [])))
  const body = fn.body
  const only = body !== undefined && ts.isBlock(body) ? body.statements : undefined
  const expr =
    only === undefined
      ? (body as ts.Expression | undefined)
      : only.length === 1 && ts.isReturnStatement(only[0]!)
        ? only[0].expression
        : undefined
  let cast = expr === undefined ? undefined : unwrap(expr)
  if (cast === undefined || !isCast(cast) || brandsIn(cast.type, tainted).size === 0) return false
  while (isCast(cast)) cast = unwrap(cast.expression)
  return ts.isIdentifier(cast) && params.has(cast.text)
}

function exportedFunctions(node: ts.Node): ts.FunctionLikeDeclaration[] {
  if (ts.isFunctionDeclaration(node)) return isExported(node) ? [node] : []
  if (!ts.isVariableStatement(node) || !isExported(node)) return []
  return node.declarationList.declarations.flatMap(d => {
    const init = d.initializer === undefined ? undefined : unwrap(d.initializer)
    return init !== undefined && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
      ? [init]
      : []
  })
}

/** `as any`, `<any>x`, or `x as unknown as T` (counted once, on the outer assertion). */
function isEscapeCast(node: Cast): boolean {
  const inner = unwrap(node.expression)
  if (node.type.kind === ts.SyntaxKind.AnyKeyword) return true
  return isCast(inner) && inner.type.kind === ts.SyntaxKind.UnknownKeyword
}

/** Scans one parsed file for all 7 vectors; `rel` is the repo-relative POSIX path. */
export function scanSourceFile(rel: string, sf: ts.SourceFile, ctx: ScanContext): FileScan {
  const { registry } = ctx
  const tainted = taintedNames(sf, registry)
  const violations: BrandCastViolation[] = []
  const comments = new Map<number, ts.CommentRange>()
  const collectComments = (ranges: ts.CommentRange[] | undefined): void => {
    for (const range of ranges ?? []) comments.set(range.pos, range)
  }
  let escapeCasts = 0
  const report = (node: ts.Node, vector: BrandCastVector, detail: string): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    violations.push({ file: rel, line, vector, detail })
  }
  const checkType = (node: ts.Node, type: ts.Node | undefined, vector: BrandCastVector): void => {
    for (const brand of brandsIn(type, tainted)) {
      if (registry.brands[brand]?.ownerFile !== rel)
        report(node, vector, `produces ${brand} outside its owner`)
    }
  }
  const outsideBrandsFile = rel !== registry.brandsFile
  const visit = (node: ts.Node): void => {
    collectComments(ts.getLeadingCommentRanges(sf.text, node.pos))
    collectComments(ts.getLeadingCommentRanges(sf.text, node.end))
    collectComments(ts.getTrailingCommentRanges(sf.text, node.end))
    if (isCast(node)) {
      if (isEscapeCast(node)) escapeCasts += 1
      checkType(node, node.type, ts.isAsExpression(node) ? 'as-cast' : 'angle-cast')
    } else if (ts.isTypePredicateNode(node)) {
      checkType(node, node.type, 'type-predicate')
    } else if (ts.isCallExpression(node)) {
      for (const arg of node.typeArguments ?? []) checkType(arg, arg, 'call-type-arg')
    } else if (
      ts.isTypeAliasDeclaration(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isClassDeclaration(node)
    ) {
      const name = node.name?.text
      if (
        name !== undefined &&
        registry.brands[name] &&
        outsideBrandsFile &&
        !ctx.legacyRedeclarations.has(`${rel}::${name}`)
      ) {
        report(
          node,
          'redeclaration',
          `re-declares registered brand ${name} outside ${registry.brandsFile}`,
        )
      }
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      ctx.tagNames.has(node.name.text)
    ) {
      const type = node.type
      const unique =
        type !== undefined &&
        ts.isTypeOperatorNode(type) &&
        type.operator === ts.SyntaxKind.UniqueKeyword
      if (unique && outsideBrandsFile)
        report(node, 'redeclaration', `duplicates brand tag ${node.name.text}`)
    } else if (ts.isIdentifier(node) && ctx.minterAllowed.get(node.text)?.has(rel) === false) {
      report(
        node,
        'kernel-minter-ref',
        `${node.text} referenced outside its allowed-callers manifest`,
      )
    }
    for (const fn of exportedFunctions(node)) {
      if (isBareCastMinter(fn, tainted)) {
        report(fn, 'bare-cast-minter', 'exported minter returns a bare brand cast of its parameter')
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  collectComments(ts.getLeadingCommentRanges(sf.text, 0))
  // Real comment ranges only: a directive inside a string, template, regex, or mid-comment prose never counts.
  for (const range of comments.values()) {
    for (const [offset, commentLine] of sf.text.slice(range.pos, range.end).split('\n').entries()) {
      const kind = DIRECTIVE_LINE_RE.exec(commentLine)?.[1]
      if (kind === undefined || (kind !== 'expect-error' && !rel.startsWith('src/server/')))
        continue
      const line = sf.getLineAndCharacterOfPosition(range.pos).line + 1 + offset
      const detail = `@ts-${kind} comment directive is forbidden here`
      violations.push({ file: rel, line, vector: 'ts-directive', detail })
    }
  }
  return { violations, escapeCasts }
}
