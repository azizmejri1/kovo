/**
 * C32-E5: CAM guard anchor inputs for the `verify_finding` RBAC premise fallback (`resolveHostRolePremises`).
 *   - `projectCamGuardAnchors`: the run's route-guard IR (the same `guardOrigins` the CAM's guard contracts derive from)
 *     projected ONCE per live seam into `file:line` anchors keyed on each HTTP operation (handler site + guard sites);
 *   - `resolveCamAnchorRef`: an investigator `file:line` ref verbatim, or a `file#symbol` ref (the form the
 *     `verify_finding` schema asks for) resolved to its declaration line by TypeScript AST inside the mounted repo.
 * Every anchor is still host-verified by `verifyCamGuardAnchor` (AST role guard) and the kernel re-validates the premise.
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import ts from 'typescript'
import type { CamGuardAnchorInput } from '../../discovery/audit/cam-guard-anchor-verifier.ts'
import type { RouteGuardIRRecord } from '../../discovery/route-ir/types.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'

/** Counter name carried by the typed rejection event (a CAM guard anchor the host AST verifier refused, with its reason). */
export const CAM_GUARD_ANCHOR_REJECTED = 'rbac.cam_guard_anchor.rejected'

/** A cited / projected CAM guard anchor that failed host verification (never silently skipped). */
export interface CamGuardAnchorRejectedEvent {
  readonly type: 'swarm.verify_finding.cam_guard_anchor_rejected'
  readonly counter: typeof CAM_GUARD_ANCHOR_REJECTED
  readonly reason: string
  readonly scope: 'target' | 'sibling'
  readonly source: 'cited' | 'projected'
}

const HTTP_VERB_RE = /^(?:GET|POST|PUT|PATCH|DELETE)$/
const FILE_LINE_REF_RE = /^[^:#\s]+:\d+(?::\d+)?$/
/** `path/to/file.ts#symbol` (optionally `Class.method`) citation. */
const FILE_SYMBOL_REF_RE = /^([^\s#:]+\.\w+)#([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)$/

/**
 * Project the session's route-guard IR into CAM guard anchors: per HTTP route, its handler site and every tracked guard
 * declaration site (`guardOrigins`), keyed on `METHOD <pathTemplate>`. Bounded by the route-IR walk budget; deduped.
 */
export function projectCamGuardAnchors(
  routeIr: readonly Pick<
    RouteGuardIRRecord,
    'protocol' | 'method' | 'pathTemplate' | 'sourceFile' | 'line' | 'guardOrigins' | 'handler'
  >[],
): readonly CamGuardAnchorInput[] {
  const out = new Map<string, CamGuardAnchorInput>()
  const add = (file: string, line: number, operationKey: string): void => {
    if (!file.trim() || !Number.isInteger(line) || line <= 0) return
    const anchor = `${file.trim()}:${line}`
    out.set(`${anchor}|${operationKey}`, { anchor, operationKey, scope: 'target' })
  }
  for (const r of routeIr) {
    const method = r.method.toUpperCase()
    if (r.protocol !== 'http' || !HTTP_VERB_RE.test(method) || !r.pathTemplate.startsWith('/'))
      continue
    const operationKey = `${method} ${r.pathTemplate}`
    add(r.handler?.file ?? r.sourceFile, r.handler?.line ?? r.line, operationKey)
    for (const g of r.guardOrigins ?? [])
      if (!g.inlinePassthrough) add(g.file, g.line, operationKey)
  }
  return [...out.values()]
}

/** 1-based line of the named top-level declaration (or `Class.member`) in `sf`; `null` when absent / ambiguous. */
function declarationLine(sf: ts.SourceFile, symbol: string): number | null {
  const [head, member] = symbol.split('.') as [string, string | undefined]
  const lines = new Set<number>()
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const nameOf = (n: ts.Node): string | undefined => {
    const name = (n as { name?: ts.Node }).name
    return name && (ts.isIdentifier(name) || ts.isStringLiteral(name)) ? name.text : undefined
  }
  for (const st of sf.statements) {
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (!member && ts.isIdentifier(d.name) && d.name.text === head) lines.add(at(d))
      continue
    }
    if (nameOf(st) !== head) continue
    if (!member) lines.add(at(st))
    else if (ts.isClassDeclaration(st))
      for (const m of st.members) if (nameOf(m) === member) lines.add(at(m))
  }
  return lines.size === 1 ? [...lines][0]! : null
}

/**
 * An investigator ref as a CAM `file:line` anchor: `file:line` verbatim, `file#symbol` resolved by AST inside `repoRoot`
 * (realpath-contained, size-bounded by the policy-model walk budget). `null` = not an anchor-shaped ref;
 * `{ rejected }` = anchor-shaped but unresolvable (reported, never silently dropped).
 */
export function resolveCamAnchorRef(
  repoRoot: string,
  ref: string | undefined,
): { readonly anchor: string } | { readonly rejected: string } | null {
  const raw = ref?.trim()
  if (!raw) return null
  if (FILE_LINE_REF_RE.test(raw)) return { anchor: raw }
  const m = FILE_SYMBOL_REF_RE.exec(raw)
  if (!m || isAbsolute(m[1]!)) return null
  let realRoot: string, realFile: string
  try {
    realRoot = realpathSync(resolve(repoRoot.trim()))
    const candidate = resolve(realRoot, m[1]!)
    if (!existsSync(candidate)) return { rejected: 'file_unreadable' }
    realFile = realpathSync(candidate)
    if (statSync(realFile).size > resolvePolicyModelScanBudget().walk.maxFileBytes)
      return { rejected: 'file_unreadable' }
  } catch {
    return { rejected: 'file_unreadable' }
  }
  const rel = relative(realRoot, realFile).replace(/\\/g, '/')
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return { rejected: 'outside_repo' }
  let source: string
  try {
    source = readFileSync(realFile, 'utf8')
  } catch {
    return { rejected: 'file_unreadable' }
  }
  const kind = /x$/.test(rel)
    ? ts.ScriptKind.TSX
    : /\.[cm]?jsx?$/.test(rel)
      ? ts.ScriptKind.JS
      : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, true, kind)
  const line = declarationLine(sf, m[2]!)
  return line === null ? { rejected: 'symbol_not_found' } : { anchor: `${rel}:${line}` }
}
