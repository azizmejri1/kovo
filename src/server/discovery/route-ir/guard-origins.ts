/**
 * `guardOrigins` for every `RouteGuardIRRecord` the HTTP mount linker / Socket.IO extractor did not already annotate
 * (Council 34, Wave 0-B): NestJS controllers + resolver classes, Next.js App Router / Pages handlers, GraphQL resolver
 * maps, tRPC procedures, `'use server'` actions and polyglot routes.
 *
 * Each `guardChain` label's root identifier (`WorkspaceAuthGuard`, `AuthGuard('jwt')` -> `AuthGuard`, `guards.Admin`
 * -> namespace member `Admin`) is bound through the lexical `ImportGraph` to its declaring `(file, line)`. A label that
 * does not bind to an in-repo declaration (package import, inline function, unparsed / polyglot source) keeps the
 * label's use site (the record's own `sourceFile:line`), so `guardOrigins` stays parallel to `guardChain`.
 */
import ts from 'typescript'
import type { ImportGraph, ParsedSource } from './import-graph.ts'
import type { RouteGuardIRRecord, RouteIRGuardOrigin } from './types.ts'

/** Root identifier (+ optional `.member`) of a label as written: `Name`, `Name(args)`, `ns.Name`, `ns.Name(args)`. */
const LABEL_ROOT = /^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?(?=$|[.(<])/

/** Top-level declaration lines of one source (`default` for `export default` / default-exported declarations). */
function declarationLines(sf: ts.SourceFile): Map<string, number> {
  const out = new Map<string, number>()
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const set = (name: string, n: ts.Node): void => {
    if (!out.has(name)) out.set(name, lineOf(n))
  }
  for (const st of sf.statements) {
    if (ts.isClassDeclaration(st) || ts.isFunctionDeclaration(st) || ts.isEnumDeclaration(st)) {
      if (st.name) set(st.name.text, st)
      if ((ts.getModifiers(st) ?? []).some(m => m.kind === ts.SyntaxKind.DefaultKeyword))
        set('default', st)
    } else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name)) set(d.name.text, d)
    } else if (ts.isExportAssignment(st) && !st.isExportEquals) set('default', st)
  }
  return out
}

/**
 * Fill `guardOrigins` (parallel to `guardChain`) on every record that has guards but no origins yet; records that
 * already carry origins (HTTP mount chains, Socket.IO) are returned unchanged.
 */
export function resolveAllGuardOrigins(
  records: readonly RouteGuardIRRecord[],
  graph: ImportGraph,
  sources: readonly ParsedSource[],
): RouteGuardIRRecord[] {
  const sfByFile = new Map(sources.map(s => [s.path, s.sf] as const))
  const declsByFile = new Map<string, Map<string, number>>()
  const declLine = (file: string, name: string): number | undefined => {
    let decls = declsByFile.get(file)
    if (!decls) {
      const sf = sfByFile.get(file)
      decls = sf ? declarationLines(sf) : new Map()
      declsByFile.set(file, decls)
    }
    return decls.get(name)
  }
  const resolve = (label: string, fromFile: string): { file: string; line: number } | null => {
    const m = LABEL_ROOT.exec(label)
    if (!m) return null
    let b = graph.resolveBinding(fromFile, m[1]!)
    if (b?.name === '*') b = m[2] ? graph.resolveExport(b.file, m[2]) : null
    if (!b || b.name === '*') return null
    const line = declLine(b.file, b.name)
    // A same-file binding with no top-level declaration is a parameter / global, not a guard declaration site.
    if (line === undefined) return b.file === fromFile ? null : { file: b.file, line: 1 }
    return { file: b.file, line }
  }
  return records.map(r => {
    if (r.guardOrigins || r.guardChain.length === 0) return r
    const guardOrigins: RouteIRGuardOrigin[] = r.guardChain.map(label => ({
      label,
      ...(resolve(label, r.sourceFile) ?? { file: r.sourceFile, line: r.line }),
    }))
    return { ...r, guardOrigins }
  })
}
