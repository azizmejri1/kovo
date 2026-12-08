/** C32-E5: AST host verifier for CAM blueprint `file:line` guard anchors (`layer: discovery`). */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import ts from 'typescript'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import { privRoles, rankRoles, ROLE_RANK } from './policy-model-extractor.ts'

export const CAM_GUARD_ANCHOR_HOST_VERIFIED = 'rbac.cam_guard_anchor.host_verified'

export interface CamGuardAnchorInput {
  readonly anchor: string
  readonly operationKey: string
  readonly scope?: 'target' | 'sibling'
  readonly requiredRole?: string
}

export interface VerifiedCamGuardPremise {
  readonly kind: 'whitebox_guard'
  readonly hostVerified: true
  readonly operationKey: string
  readonly requiredRole: string
  readonly scope: 'target' | 'sibling'
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly guardPattern: string
}

export type CamGuardAnchorRejectReason =
  | 'invalid_anchor'
  | 'outside_repo'
  | 'file_unreadable'
  | 'line_out_of_range'
  | 'no_exported_handler'
  | 'no_role_guard_ast'
  | 'vacuous_guard'
  | 'role_not_privileged'

export type CamGuardAnchorVerification =
  | {
      readonly verified: true
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly requiredRole: string
      readonly guardPattern: string
      readonly scope: 'target' | 'sibling'
      readonly premise: VerifiedCamGuardPremise
    }
  | { readonly verified: false; readonly reason: CamGuardAnchorRejectReason }

const ANCHOR_RE = /^(.+?):(\d+)(?::\d+)?$/
const ROLES: ReadonlySet<string> = new Set(ROLE_RANK)
const ALIAS: Readonly<Record<string, string>> = {
  superuser: 'superadmin',
  administrator: 'admin',
  sysadmin: 'superadmin',
}
const fail = (reason: CamGuardAnchorRejectReason): CamGuardAnchorVerification => ({
  verified: false,
  reason,
})
const lineOf = (sf: ts.SourceFile, pos: number): number =>
  sf.getLineAndCharacterOfPosition(pos).line + 1

function normRole(raw: string): string | undefined {
  let t = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
  if (t.startsWith('role') && t.length > 4) t = t.slice(4)
  t = ALIAS[t] ?? t
  return ROLES.has(t) ? t : undefined
}

function rolesFromName(name: string): string[] {
  const lc = name.toLowerCase().replace(/[^a-z]/g, '')
  if (!lc || lc.includes('ownership')) return []
  const hits = ROLE_RANK.filter(r => lc.includes(r))
  if (lc.includes('superuser') || lc.includes('sysadmin')) hits.push('superadmin')
  return privRoles(rankRoles(hits))
}

function rolesFromExpr(expr: ts.Expression): string[] {
  const out: string[] = []
  const walk = (n: ts.Node): void => {
    const raw = ts.isStringLiteralLike(n)
      ? n.text
      : ts.isPropertyAccessExpression(n)
        ? n.name.text
        : ts.isIdentifier(n)
          ? n.text
          : null
    if (raw !== null) {
      const r = normRole(raw)
      if (r) out.push(r)
      return
    }
    ts.forEachChild(n, walk)
  }
  walk(expr)
  return rankRoles(out)
}

function hasLiveDenyExit(stmt: ts.Statement): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (
      ts.isThrowStatement(n) ||
      (ts.isReturnStatement(n) && n.expression?.kind !== ts.SyntaxKind.TrueKeyword)
    ) {
      found = true
      return
    }
    if (ts.isCallExpression(n)) {
      const c = ts.isPropertyAccessExpression(n.expression)
        ? n.expression.name.text
        : ts.isIdentifier(n.expression)
          ? n.expression.text
          : ''
      const a0 = n.arguments[0]
      if (
        c === 'redirect' ||
        (c === 'status' &&
          a0 &&
          ts.isNumericLiteral(a0) &&
          (a0.text === '401' || a0.text === '403'))
      ) {
        found = true
        return
      }
    }
    ts.forEachChild(n, walk)
  }
  walk(stmt)
  return found
}

interface Handler {
  readonly symbol: string
  readonly node: ts.Node
  readonly decs: readonly ts.Decorator[]
  readonly span: number
}

function findExportedHandlerAt(sf: ts.SourceFile, targetLine: number): Handler | null {
  const reExp = new Set<string>()
  for (const st of sf.statements) {
    if (ts.isExportDeclaration(st) && st.exportClause && ts.isNamedExports(st.exportClause))
      for (const el of st.exportClause.elements) reExp.add((el.propertyName ?? el.name).text)
    else if (ts.isExportAssignment(st) && ts.isIdentifier(st.expression))
      reExp.add(st.expression.text)
  }
  const hasExp = (n: ts.Node) =>
    (ts.canHaveModifiers(n) ? ts.getModifiers(n) : undefined)?.some(
      m => m.kind === ts.SyntaxKind.ExportKeyword,
    ) ?? false
  const out: Handler[] = []
  const add = (symbol: string, node: ts.Node, decs: readonly ts.Decorator[]) => {
    const start = Math.min(
      lineOf(sf, node.getStart(sf)),
      ...decs.map(d => lineOf(sf, d.getStart(sf))),
    )
    const end = lineOf(sf, node.getEnd())
    if (targetLine >= start && targetLine <= end)
      out.push({ symbol, node, decs, span: end - start })
  }
  for (const st of sf.statements) {
    if (
      ts.isFunctionDeclaration(st) &&
      st.name &&
      st.body &&
      (hasExp(st) || reExp.has(st.name.text))
    )
      add(st.name.text, st, [])
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.initializer &&
          (hasExp(st) || reExp.has(d.name.text)) &&
          (ts.isFunctionLike(d.initializer) || ts.isCallExpression(d.initializer))
        )
          add(d.name.text, st, [])
    } else if (ts.isClassDeclaration(st) && st.name && (hasExp(st) || reExp.has(st.name.text))) {
      const cDecs = ts.canHaveDecorators(st) ? [...(ts.getDecorators(st) ?? [])] : []
      for (const m of st.members)
        if (ts.isMethodDeclaration(m) && m.body && ts.isIdentifier(m.name))
          add(`${st.name.text}.${m.name.text}`, m, [
            ...cDecs,
            ...(ts.canHaveDecorators(m) ? (ts.getDecorators(m) ?? []) : []),
          ])
    }
  }
  return out.sort((a, b) => a.span - b.span)[0] ?? null
}

function findRoleGuardHits(sf: ts.SourceFile, h: Handler) {
  const hits: Array<{
    readonly roles: readonly string[]
    readonly line: number
    readonly pattern: string
  }> = []
  let sawVacuous = false
  const push = (roles: readonly string[], node: ts.Node) => {
    const priv = privRoles(roles)
    if (priv.length > 0)
      hits.push({
        roles: priv,
        line: lineOf(sf, node.getStart(sf)),
        pattern: node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120),
      })
  }
  for (const dec of h.decs)
    if (ts.isCallExpression(dec.expression))
      push(dec.expression.arguments.flatMap(rolesFromExpr), dec)
  const isFalsy = (e: ts.Expression) =>
    e.kind === ts.SyntaxKind.FalseKeyword ||
    e.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isNumericLiteral(e) && e.text === '0') ||
    (ts.isIdentifier(e) && e.text === 'undefined')
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n)) {
      if (isFalsy(n.expression)) {
        sawVacuous = true
        if (n.elseStatement) visit(n.elseStatement)
        return
      }
      if (
        n.expression.getText(sf).toLowerCase().includes('role') &&
        hasLiveDenyExit(n.thenStatement)
      ) {
        const eq =
          ts.isBinaryExpression(n.expression) &&
          (n.expression.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
            n.expression.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
        if (eq) sawVacuous = true
        else push(rolesFromExpr(n.expression), n.expression)
      }
    } else if (ts.isCallExpression(n)) {
      const c = ts.isPropertyAccessExpression(n.expression)
        ? n.expression.name.text
        : ts.isIdentifier(n.expression)
          ? n.expression.text
          : ''
      const root =
        ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression)
          ? n.expression.expression.text
          : ''
      const byName = [...rolesFromName(c), ...rolesFromName(root)]
      if (byName.length > 0) push(byName, n)
      else if (c.toLowerCase().includes('role')) push(n.arguments.flatMap(rolesFromExpr), n)
    }
    ts.forEachChild(n, visit)
  }
  visit(h.node)
  return { hits, sawVacuous }
}

/** Host-verify one CAM blueprint `file:line` guard anchor in the mounted repository. */
export function verifyCamGuardAnchor(
  repoRoot: string,
  input: CamGuardAnchorInput,
  opts: { readonly count?: (counter: typeof CAM_GUARD_ANCHOR_HOST_VERIFIED) => void } = {},
): CamGuardAnchorVerification {
  const m = ANCHOR_RE.exec(input.anchor.trim()),
    opKey = input.operationKey.trim()
  if (!m || !opKey) return fail('invalid_anchor')
  const relRaw = m[1]!.trim(),
    line = Number(m[2]!)
  if (!relRaw || !Number.isInteger(line) || line <= 0 || isAbsolute(relRaw))
    return fail('invalid_anchor')
  let realRoot: string, realFile: string
  try {
    realRoot = realpathSync(resolve(repoRoot))
    const candidate = resolve(realRoot, relRaw)
    if (!existsSync(candidate)) return fail('file_unreadable')
    realFile = realpathSync(candidate)
  } catch {
    return fail('file_unreadable')
  }
  const relPath = relative(realRoot, realFile).replace(/\\/g, '/')
  if (!relPath || relPath.startsWith('..') || isAbsolute(relPath)) return fail('outside_repo')
  let source: string
  try {
    if (statSync(realFile).size > resolvePolicyModelScanBudget().walk.maxFileBytes)
      return fail('file_unreadable')
    source = readFileSync(realFile, 'utf8')
  } catch {
    return fail('file_unreadable')
  }
  if (line > source.split('\n').length) return fail('line_out_of_range')
  const sf = ts.createSourceFile(
    relPath,
    source,
    ts.ScriptTarget.Latest,
    true,
    relPath.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  )
  const handler = findExportedHandlerAt(sf, line)
  if (!handler) return fail('no_exported_handler')
  const { hits, sawVacuous } = findRoleGuardHits(sf, handler)
  if (hits.length === 0) return fail(sawVacuous ? 'vacuous_guard' : 'no_role_guard_ast')
  const allRoles = privRoles(rankRoles(hits.flatMap(h => h.roles)))
  const hint = input.requiredRole ? normRole(input.requiredRole) : undefined
  if (hint && !privRoles([hint]).length) return fail('role_not_privileged')
  const requiredRole = hint
    ? allRoles.includes(hint)
      ? hint
      : undefined
    : allRoles[allRoles.length - 1]
  if (!requiredRole) return fail('role_not_privileged')
  const best =
    hits.find(h => h.roles.includes(requiredRole) && Math.abs(h.line - line) <= 3) ??
    hits.find(h => h.roles.includes(requiredRole)) ??
    hits[0]!
  const scope = input.scope ?? 'target'
  const guardPattern = best.pattern.toLowerCase().includes(requiredRole)
    ? best.pattern
    : `${best.pattern} (${requiredRole})`
  opts.count?.(CAM_GUARD_ANCHOR_HOST_VERIFIED)
  const premise: VerifiedCamGuardPremise = {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: opKey,
    requiredRole,
    scope,
    file: relPath,
    line: best.line,
    symbol: handler.symbol,
    guardPattern,
  }
  return {
    verified: true,
    file: relPath,
    line: best.line,
    symbol: handler.symbol,
    requiredRole,
    guardPattern,
    scope,
    premise,
  }
}
