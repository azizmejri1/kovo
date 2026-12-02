/**
 * V9 Corroborated Modern-SaaS Verification Bridge (layer `v9`).
 *
 * Exposes `verify_corroborated` to Option 7 workers and builds the host-side `Option7CorroboratedVerifier`
 * backed by `src/server/verify/inline/modern-saas-corroborator.ts`. All lockfile/config witnesses,
 * signed-URL handler AST witnesses, bucket allowlists, and broker exchange payloads are resolved
 * strictly on the host from jailed `repoDir` + real broker exchanges — never from LLM arguments.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import ts from 'typescript'
import type { WireCredentialProvenance } from '../boundary/transport/broker.ts'
import type { ModernSaasOracleId, SignedUrlPersonaPrivilege } from '../kernel/index.ts'
import type { NamedSecret } from '../redact.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import {
  evaluateModernSaasCorroboration,
  persistCorroboratedModernSaasFinding,
  type CorroboratedVerifyRequest,
  type HostRecordedExchange,
  type HostScaLeadRecord,
  type HostSignedUrlHandlerRecord,
  type ModernSaasCorroboratorHost,
} from '../verify/inline/modern-saas-corroborator.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import type { V9CoverageLedger } from './live-seam-helpers.ts'
import type { InvestigatorAction, Option7ConfirmedFinding } from './option7-coordinator.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import { scanAndCorrelateAppSca, type ScaAdvisoryEntry, type ScaCorrelationResult } from './sca-config-correlator.ts'

export type { CorroboratedVerifyRequest } from '../verify/inline/modern-saas-corroborator.ts'

export interface Option7CorroboratedResult {
  readonly verified: boolean
  readonly oracleId: ModernSaasOracleId
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly findingId?: string
  readonly origin?: string
  readonly method?: string
  readonly path?: string
}

export type Option7CorroboratedVerifier = (req: CorroboratedVerifyRequest) => Promise<Option7CorroboratedResult>

export interface HostExchangeCustodyMeta {
  readonly bodySha256?: string
  readonly actor: string
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly credentialFingerprint?: string | null
  readonly wireCredentialProvenance?: WireCredentialProvenance | null
  readonly egressIp?: string | null
  /** Strictly broker-observed request headers (`res.reqHeaders`), never overlaid with model `req.headers`. */
  readonly brokerReqHeaders: Readonly<Record<string, string>>
}

/** Single authoritative v9 broker-exchange custody capture (strictly broker-observed reqHeaders, actor, credentialFingerprint, egressIp). */
export function captureV9ExchangeCustody(input: {
  readonly exchangeId: string
  readonly usePersona: boolean
  readonly principalId?: string | null
  readonly principalTier?: string | null
  /** Filtered headers actually passed to broker (`brokerReq.headers`, already stripped of persona-owned headers when `usePersona`). */
  readonly sentRequestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly requestJson?: unknown
  readonly responseBody: string
  readonly responseJson?: unknown
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly timestampMs: number
  readonly brokerResult: {
    readonly origin: string
    readonly method: string
    readonly pathAndQuery: string
    readonly personaHandle: string | null
    readonly status: number
    readonly mediaType: string
    readonly reqHeaders: Readonly<Record<string, string>>
    readonly bodySha256: string
    readonly credentialFingerprint?: string
    readonly wireCredentialProvenance?: WireCredentialProvenance
    readonly egressIp?: string | null
  }
}): { readonly recorded: RecordedRequestExchange; readonly meta: HostExchangeCustodyMeta } {
  const { brokerResult: res, usePersona, principalId, principalTier } = input
  // C1: Modern-SaaS custody keeps STRICTLY broker-observed res.reqHeaders (never overlays model req.headers).
  const brokerReqHeaders = Object.fromEntries(Object.entries(res.reqHeaders).map(([k, v]) => [k.toLowerCase(), v]))
  // For non-persona capability-token causal linking (`compileTraceToKovoVerifyScript`), preserve broker-sent non-persona headers;
  // under a persona (`usePersona === true`), NEVER overlay model headers so stripped Authorization/Cookie cannot leak into trace.
  const traceReqHeaders = !usePersona && input.sentRequestHeaders
    ? Object.fromEntries([...Object.entries(res.reqHeaders), ...Object.entries(input.sentRequestHeaders)].map(([k, v]) => [k.toLowerCase(), v]))
    : brokerReqHeaders
  const actor = (res.personaHandle ?? (usePersona ? principalId : null) ?? 'anon').trim() || 'anon'
  const personaPrivilege: SignedUrlPersonaPrivilege = !usePersona ? 'anon' : principalTier === 'high' ? 'privileged' : 'unprivileged'
  const meta: HostExchangeCustodyMeta = {
    bodySha256: res.bodySha256,
    actor,
    personaPrivilege,
    credentialFingerprint: res.credentialFingerprint ?? null,
    wireCredentialProvenance: res.wireCredentialProvenance ?? null,
    egressIp: res.egressIp ?? null,
    brokerReqHeaders,
  }
  const recorded: RecordedRequestExchange = {
    exchangeId: input.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: res.pathAndQuery,
    ...(usePersona && actor !== 'anon' ? { persona: actor } : {}),
    requestHeaders: traceReqHeaders,
    ...(input.requestBody !== undefined ? { requestBody: input.requestBody } : {}),
    ...(input.requestJson !== undefined ? { requestJson: input.requestJson } : {}),
    status: res.status,
    mediaType: res.mediaType,
    responseHeaders: { ...input.responseHeaders },
    responseBody: input.responseBody,
    ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}),
    timestampMs: input.timestampMs,
  }
  return { recorded, meta }
}

const APP_MANIFEST_FILES: readonly string[] = ['package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'requirements.txt', 'pyproject.toml', 'go.mod']
const SKIP_SCAN_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage', 'vendor', '.venv'])
const SIGNING_CALL_NAMES: ReadonlySet<string> = new Set(['getSignedUrl', 'getSignedUrlPromise', 'createPresignedPost', 'generateBlobSASQueryParameters'])
const ROUTE_HTTP_METHODS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'all'])
const SIZE_BOUND_TOKEN_RE = /^(?:x-goog-content-length-range|content-length-range|content-length|content-md5|x-amz-checksum-[a-z0-9-]+|x-goog-hash)$/i
const AUTH_MW_SRC_RE = /^(?:requireSession|requireAuth|requireUser|requireAdmin|authenticate|verifySession|getSession|verifyBearer)$/

const toPosix = (p: string): string => (sep === '/' ? p : p.split(sep).join('/'))

function resolveJailedRepoFile(repoDir: string, relPath: string): { readonly abs: string; readonly rel: string } | null {
  const cleaned = relPath.trim()
  if (!cleaned || cleaned.startsWith('/') || cleaned.includes('\\') || cleaned.includes('\0')) return null
  if (cleaned.split('/').some(s => !s || s === '.' || s === '..')) return null
  let rootReal: string
  try { rootReal = realpathSync(repoDir) } catch { return null }
  const candidate = resolve(rootReal, cleaned)
  let fileReal: string
  try {
    const st = lstatSync(candidate)
    if (st.isSymbolicLink() || !st.isFile()) return null
    fileReal = realpathSync(candidate)
  } catch { return null }
  const rel = toPosix(relative(rootReal, fileReal))
  if (!rel || rel.startsWith('..') || rel.startsWith('/')) return null
  return { abs: fileReal, rel }
}

const MAX_SUFFIX_SCAN_ENTRIES = 50_000, MAX_SUFFIX_SCAN_DEPTH = 8

/**
 * C14-A: resolve a caller-cited handler file inside the jailed synced-repo root. Exact `<repoRoot>/<handlerFile>` first; otherwise
 * a segment-aligned unique suffix match (multi-repo `<org>/<repo>/<file>` layouts cited as `<repo>/<file>` or `<file>`). Symlinks
 * are never followed, `..`/absolute/backslash paths are rejected, and >1 match (or a truncated scan) fails closed.
 */
function resolveJailedRepoFileTolerant(repoDir: string, relPath: string): { readonly abs: string; readonly rel: string } | null {
  const cleaned = relPath.trim().replace(/^(?:\.\/)+/, '')
  if (!cleaned || cleaned.startsWith('/') || cleaned.includes('\\') || cleaned.includes('\0')) return null
  if (cleaned.split('/').some(s => !s || s === '.' || s === '..')) return null
  const direct = resolveJailedRepoFile(repoDir, cleaned)
  if (direct) return direct
  let rootReal: string
  try { rootReal = realpathSync(repoDir) } catch { return null }
  const hits: string[] = [], suffix = `/${cleaned}`
  let budget = MAX_SUFFIX_SCAN_ENTRIES, truncated = false
  const walk = (absDir: string, relDir: string, depth: number): void => {
    if (hits.length > 1 || truncated) return
    if (depth > MAX_SUFFIX_SCAN_DEPTH) { truncated = true; return }
    let entries: import('node:fs').Dirent[]
    try { entries = readdirSync(absDir, { withFileTypes: true }) } catch { return }
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      if ((budget -= 1) <= 0) { truncated = true; return }
      if (entry.isSymbolicLink()) continue
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name
      if (entry.isDirectory()) { if (!SKIP_SCAN_DIRS.has(entry.name)) walk(join(absDir, entry.name), rel, depth + 1) }
      else if (entry.isFile() && rel.endsWith(suffix)) hits.push(rel)
      if (hits.length > 1 || truncated) return
    }
  }
  walk(rootReal, '', 0)
  return !truncated && hits.length === 1 ? resolveJailedRepoFile(repoDir, hits[0]!) : null
}

const JS_IDENTIFIER_RE = /^[A-Za-z_$][\w$]*$/
const ROUTE_PATH_SYMBOL_RE = /^\/?[A-Za-z0-9._~:{}*-]+(?:\/[A-Za-z0-9._~:{}*-]*)*$/
/** Generic router call names a worker cites for an anonymous route handler (`app.post`, `router.post`, `POST`, ...). */
const GENERIC_ROUTER_SYMBOL_RE = /^(?:[A-Za-z_$][\w$]*\.)?(?:get|post|put|patch|delete|all|route)$/i
const ROUTE_CALL_METHOD_RE = /\.(get|post|put|patch|delete|all)\s*\(/i
const QUOTED_ROUTE_LITERAL_RE = /["'`](\/?[^"'`\s]*)["'`]/

/** C14-A: parse a caller `handlerSymbol` into a route literal / generic router reference / declaration name. */
function parseHandlerSymbol(sym: string): { readonly routePath: string | null; readonly methodHint: string | null; readonly generic: boolean; readonly declName: string | null } {
  const callMethod = ROUTE_CALL_METHOD_RE.exec(sym)?.[1]?.toUpperCase() ?? null
  const quoted = QUOTED_ROUTE_LITERAL_RE.exec(sym)?.[1]
  if (quoted !== undefined && quoted.length > 0) return { routePath: normalizeRoutePath(`/${quoted.replace(/^\/+/, '')}`), methodHint: callMethod, generic: false, declName: null }
  if (!sym || GENERIC_ROUTER_SYMBOL_RE.test(sym)) {
    const verb = sym.split('.').pop()!.toUpperCase()
    return { routePath: null, methodHint: ROUTE_HTTP_METHODS.has(verb.toLowerCase()) && verb !== 'ALL' ? verb : null, generic: true, declName: null }
  }
  if (JS_IDENTIFIER_RE.test(sym)) return { routePath: normalizeRoutePath(`/${sym}`), methodHint: null, generic: false, declName: sym }
  if (ROUTE_PATH_SYMBOL_RE.test(sym)) return { routePath: normalizeRoutePath(`/${sym.replace(/^\/+/, '')}`), methodHint: null, generic: false, declName: null }
  return { routePath: null, methodHint: null, generic: false, declName: null }
}

function getCalleeName(expr: ts.Expression): string | null {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text
  return null
}

function isStringLikeLiteral(node: ts.Node): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)
}

function normalizeRoutePath(raw: string): string {
  const pathOnly = raw.trim().split('?')[0]!.split('#')[0]!
  const collapsed = pathOnly.replace(/\/{2,}/g, '/')
  return collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : (collapsed || '/')
}

function routePatternMatchesLivePath(routeLiteral: string, livePath: string): boolean {
  const rSegs = normalizeRoutePath(routeLiteral).split('/').filter(Boolean)
  const lSegs = normalizeRoutePath(livePath).split('/').filter(Boolean)
  if (rSegs.length === 0 || lSegs.length < rSegs.length) return false
  // Exact segment match OR mounted-router suffix match (e.g. router.post('/generate-upload-url') mounted at '/api')
  const offset = lSegs.length - rSegs.length
  for (let i = 0; i < rSegs.length; i += 1) {
    const r = rSegs[i]!, l = lSegs[offset + i]!
    if (r.startsWith(':') || (r.startsWith('{') && r.endsWith('}'))) continue
    if (r !== l) return false
  }
  return true
}

/** Name→value map whose keys drop out once bound to two different values (same name reused across handler scopes). */
class UnambiguousBindings {
  private readonly values = new Map<string, string>()
  private readonly ambiguous = new Set<string>()
  /** Optional enclosing (file-level) scope consulted when this (handler-local) scope does not bind `name`. */
  private readonly outer: UnambiguousBindings | undefined
  constructor(outer?: UnambiguousBindings) { this.outer = outer }
  set(name: string, value: string): void {
    if (this.ambiguous.has(name)) return
    const prev = this.values.get(name)
    if (prev !== undefined && prev !== value) { this.values.delete(name); this.ambiguous.add(name); return }
    this.values.set(name, value)
  }
  get(name: string): string | undefined { return this.values.get(name) ?? (this.ambiguous.has(name) ? undefined : this.outer?.get(name)) }
}

const unwrapExpr = (expr: ts.Expression): ts.Expression => {
  let e = expr
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression
  return e
}

/**
 * C15-A: resolve a bucket-name expression to its string value: a literal, an in-file `const` string binding, or a
 * `process.env.X || 'literal'` / `?? 'literal'` env-fallback (right operand first, then left).
 */
function resolveStringExpr(expr: ts.Expression, strings: UnambiguousBindings, depth = 0): string | null {
  if (depth > 4) return null
  const e = unwrapExpr(expr)
  if (isStringLikeLiteral(e)) return e.text
  if (ts.isIdentifier(e)) return strings.get(e.text) ?? null
  if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.BarBarToken || e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)) {
    return resolveStringExpr(e.right, strings, depth + 1) ?? resolveStringExpr(e.left, strings, depth + 1)
  }
  return null
}

/**
 * C15-A: `const name = 'literal'` / `const name = process.env.X || 'literal'` string bindings under `root` (names bound to two
 * different values are dropped); `outer` is the enclosing file scope for a handler-local pass.
 */
function collectStringBindings(root: ts.Node, outer?: UnambiguousBindings): UnambiguousBindings {
  const strings = new UnambiguousBindings(outer)
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer
      && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const) !== 0) {
      const v = resolveStringExpr(node.initializer, strings)
      if (v !== null) strings.set(node.name.text, v)
    }
    ts.forEachChild(node, visit)
  }
  visit(root)
  return strings
}

/** True when `node` sits inside any function body (handler-local, so never a file-scope binding other handlers may see). */
function isInsideFunction(node: ts.Node): boolean {
  for (let p: ts.Node | undefined = node.parent; p && !ts.isSourceFile(p); p = p.parent) if (ts.isFunctionLike(p)) return true
  return false
}

/** True for an identifier used as a member/property NAME (e.g. `.bucket` in `storage.bucket(...)`), not a variable reference. */
function isMemberNameIdentifier(id: ts.Identifier): boolean {
  const p = id.parent
  return (ts.isPropertyAccessExpression(p) || ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p)) && p.name === id
}

const BUCKET_CALLEES = new Set(['bucket', 'getContainerClient'])
const BUCKET_PROPS = new Set(['Bucket', 'bucket'])

function extractBucketLiteralFromNode(node: ts.Node, strings: UnambiguousBindings): string | null {
  let raw: string | null = null
  if (ts.isCallExpression(node)) {
    const callee = getCalleeName(node.expression)
    if (callee && BUCKET_CALLEES.has(callee) && node.arguments.length >= 1) raw = resolveStringExpr(node.arguments[0]!, strings)
  } else if (ts.isPropertyAssignment(node)) {
    const propName = ts.isIdentifier(node.name) || isStringLikeLiteral(node.name) ? node.name.text : null
    if (propName !== null && BUCKET_PROPS.has(propName)) raw = resolveStringExpr(node.initializer, strings)
  } else if (ts.isShorthandPropertyAssignment(node) && BUCKET_PROPS.has(node.name.text)) {
    raw = strings.get(node.name.text) ?? null
  }
  const b = raw?.trim().toLowerCase()
  return b || null
}

/**
 * Host-only TypeScript AST inspection of a signed-URL mint handler inside jailed `repoDir` (M3: bound to live route & handler-scoped buckets).
 * C14-A: tolerant multi-repo file resolution + route-symbol normalization; the matched handler MUST still be unique and bound to the
 * live `(method, path)`, and `allowedBuckets` are collected strictly from that handler. Returns the canonical file + symbol.
 */
export function resolveSignedUrlHandlerFromRepo(
  repoDir: string,
  handlerFile: string,
  handlerSymbol: string,
  liveMethod?: string,
  livePath?: string,
): HostSignedUrlHandlerRecord | null {
  const jailed = resolveJailedRepoFileTolerant(repoDir, handlerFile)
  if (!jailed) return null
  const sym = handlerSymbol.trim()
  const parsed = parseHandlerSymbol(sym)
  if (!parsed.generic && parsed.routePath === null && parsed.declName === null) return null
  let text: string
  try { text = readFileSync(jailed.abs, 'utf8') } catch { return null }

  const sf = ts.createSourceFile(jailed.rel, text, ts.ScriptTarget.Latest, true)
  const stringBindings = collectStringBindings(sf)
  const moduleBucketByVar = new UnambiguousBindings()
  const routeBindings: Array<{ readonly method: string; readonly path: string; readonly node: ts.CallExpression }> = []
  let declNode: ts.Node | null = null

  const scanFile = (node: ts.Node): void => {
    // C15-A: only file-scope bucket bindings are shared; handler-local ones are read directly when inspecting that handler.
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && !isInsideFunction(node)) {
      let found: string | null = null
      const findInInit = (n: ts.Node): void => {
        if (!found) found = extractBucketLiteralFromNode(n, stringBindings)
        if (!found) ts.forEachChild(n, findInInit)
      }
      findInInit(node.initializer)
      if (found) moduleBucketByVar.set(node.name.text, found)
    }
    if (ts.isCallExpression(node)) {
      const callee = getCalleeName(node.expression)
      if (callee && ROUTE_HTTP_METHODS.has(callee.toLowerCase()) && node.arguments.length >= 2 && isStringLikeLiteral(node.arguments[0]!)) {
        routeBindings.push({ method: callee.toUpperCase(), path: node.arguments[0]!.text.trim(), node })
      }
    } else if (!declNode && parsed.declName !== null) {
      if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === parsed.declName) {
        declNode = node
      }
    }
    ts.forEachChild(node, scanFile)
  }
  scanFile(sf)

  const normMethod = (liveMethod ?? '').trim().toUpperCase()
  const methodOk = (m: string): boolean => (m === 'ALL' || !normMethod || m === normMethod) && (parsed.methodHint === null || m === 'ALL' || m === parsed.methodHint)
  const liveOk = (rb: { readonly method: string; readonly path: string }): boolean => methodOk(rb.method) && (!livePath || routePatternMatchesLivePath(rb.path, livePath))
  let targetNode: ts.Node | null = declNode
  let canonicalSymbol = sym
  if (targetNode === null) {
    // Route handler (anonymous callback): literal route match, or generic router name resolved against the live exchange.
    if (parsed.generic && !livePath) return null
    const routeMatches = routeBindings.filter(rb => liveOk(rb) && (parsed.generic || routePatternMatchesLivePath(rb.path, parsed.routePath!)))
    if (routeMatches.length !== 1) return null
    targetNode = routeMatches[0]!.node
    canonicalSymbol = routeMatches[0]!.path
  } else if (livePath) {
    // M3: Require live route binding so an unrelated function in the repo cannot serve as the witness.
    const boundToLive = routeBindings.some(rb => {
      if (!liveOk(rb)) return false
      let refsSym = false
      const checkRef = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && n.text === parsed.declName) refsSym = true
        if (!refsSym) ts.forEachChild(n, checkRef)
      }
      rb.node.arguments.slice(1).forEach(checkRef)
      return refsSym
    })
    if (!boundToLive) return null
  }

  let hasSigningCall = false
  let hasSizeBound = false
  let hasAuthMw = false
  const scopedBuckets = new Set<string>()
  const handlerStrings = collectStringBindings(targetNode, stringBindings)
  const inspectHandler = (node: ts.Node): void => {
    const inlineBucket = extractBucketLiteralFromNode(node, handlerStrings)
    if (inlineBucket) scopedBuckets.add(inlineBucket)
    if (ts.isCallExpression(node)) {
      const callee = getCalleeName(node.expression)
      if (callee && SIGNING_CALL_NAMES.has(callee)) hasSigningCall = true
      if (callee && AUTH_MW_SRC_RE.test(callee)) hasAuthMw = true
    } else if (ts.isIdentifier(node)) {
      if (AUTH_MW_SRC_RE.test(node.text)) hasAuthMw = true
      if (SIZE_BOUND_TOKEN_RE.test(node.text)) hasSizeBound = true
      const boundBucket = isMemberNameIdentifier(node) ? undefined : moduleBucketByVar.get(node.text)
      if (boundBucket) scopedBuckets.add(boundBucket)
    } else if (isStringLikeLiteral(node)) {
      if (SIZE_BOUND_TOKEN_RE.test(node.text.trim())) hasSizeBound = true
    }
    ts.forEachChild(node, inspectHandler)
  }
  inspectHandler(targetNode)

  return {
    handlerFile: jailed.rel,
    handlerSymbol: canonicalSymbol,
    missingSizeBoundInSource: hasSigningCall && !hasSizeBound,
    allowedBuckets: [...scopedBuckets],
    unauthenticatedMint: !hasAuthMw,
  }
}

function discoverScaAppDirs(repoDir: string): string[] {
  let rootReal: string
  try { rootReal = realpathSync(repoDir) } catch { return [] }
  const dirs = new Set<string>()
  const hasManifest = (dir: string): boolean => APP_MANIFEST_FILES.some(f => existsSync(join(dir, f)))
  const queue: Array<{ readonly dir: string; readonly depth: number }> = [{ dir: rootReal, depth: 0 }]
  while (queue.length > 0 && dirs.size < 48) {
    const { dir, depth } = queue.shift()!
    if (hasManifest(dir)) dirs.add(dir)
    if (depth >= 3) continue
    let entries: string[] = []
    try { entries = readdirSync(dir).sort() } catch { continue }
    for (const name of entries) {
      if (SKIP_SCAN_DIRS.has(name) || name.startsWith('.')) continue
      const sub = join(dir, name)
      try { if (!lstatSync(sub).isDirectory()) continue } catch { continue }
      queue.push({ dir: sub, depth: depth + 1 })
    }
  }
  return [...dirs]
}

function extractScaLeadsFromResults(results: readonly ScaCorrelationResult[]): HostScaLeadRecord[] {
  const out: HostScaLeadRecord[] = []
  for (const res of results) {
    const vulnById = new Map(res.scan.vulnerabilities.map(v => [`${v.packageName}\u0000${v.advisoryId}`, v] as const))
    for (const lead of res.leads) {
      const vuln = vulnById.get(`${lead.packageName}\u0000${lead.advisoryId}`)
      const lockEv = lead.configEvidence[0]
      const lockfilePath = vuln?.lockfile ?? lockEv?.file ?? ''
      const lockDirPrefix = lockfilePath.includes('/') ? `${lockfilePath.slice(0, lockfilePath.lastIndexOf('/'))}/` : ''
      const cfgEv = lead.configEvidence.find(e => e.file !== lockfilePath && (!lockDirPrefix || e.file.startsWith(lockDirPrefix)))
        ?? lead.configEvidence[1]
        ?? lockEv
      // LOW #2: Exclude unresolved `{...}` placeholder routes rather than falling back to them.
      const concreteRoutes = lead.candidateRoutes.filter(r => !/\{[^}]+\}/.test(r.path))
      const configStatus = lead.matchStrength === 'confirmed_config_match'
        ? 'confirmed_config_match'
        : lead.matchStrength === 'plausible_surface_match' ? 'plausible_only' : 'not_applicable'
      for (const route of concreteRoutes) {
        const primaryAdvisory = lead.cveIds[0] ?? lead.advisoryId
        out.push({
          advisoryId: primaryAdvisory,
          packageName: lead.packageName,
          installedVersion: lead.installedVersion,
          fixedVersion: lead.fixedVersion ?? null,
          // M1: Only carry a real matched advisory range; never fabricate `{ introduced: '0', fixed }` from fixedVersion alone.
          vulnerableRange: vuln?.matchedRange ?? null,
          lockfilePath,
          // LOW #1: Fail closed when dev flag is absent.
          isDevOnly: vuln?.dev ?? true,
          configStatus,
          configFile: cfgEv?.file ?? lockfilePath,
          matchedSymbolOrDirective: cfgEv?.detail ?? lead.advisoryTitle,
          expectedRoutePattern: route.path,
          basePath: res.basePath || null,
          expectedMethod: route.method === 'ANY' ? null : route.method,
        })
      }
    }
  }
  return out
}

export interface CreateV9CorroboratedVerifierInput {
  readonly storage: Store
  readonly run: Run
  readonly assignment: Assignment
  readonly secrets: readonly NamedSecret[]
  readonly coverage: V9CoverageLedger
  readonly inScopeOrigins: readonly string[]
  readonly recordedExchanges: readonly RecordedRequestExchange[]
  readonly exchangeMeta: ReadonlyMap<string, HostExchangeCustodyMeta>
  readonly repoDir: string | null
  readonly scaCatalog?: readonly ScaAdvisoryEntry[]
  readonly precomputedScaResults?: readonly ScaCorrelationResult[]
  readonly now?: () => number
  readonly onConfirmed?: (findingId: string) => void
}

/** Build the host-authoritative v9 corroborated verifier (used by `buildV9LiveSeam` and E2E integration tests). */
export function createV9CorroboratedVerifier(opts: CreateV9CorroboratedVerifierInput): Option7CorroboratedVerifier {
  let scaCache: HostScaLeadRecord[] | null = opts.precomputedScaResults ? extractScaLeadsFromResults(opts.precomputedScaResults) : null
  const ensureScaLeads = async (): Promise<readonly HostScaLeadRecord[]> => {
    if (scaCache !== null) return scaCache
    if (!opts.repoDir) { scaCache = []; return scaCache }
    const appDirs = discoverScaAppDirs(opts.repoDir)
    const results: ScaCorrelationResult[] = []
    for (const appDir of appDirs) {
      try {
        results.push(await scanAndCorrelateAppSca(appDir, { repoRoot: opts.repoDir, trivy: 'off', ...(opts.scaCatalog ? { catalog: opts.scaCatalog } : {}) }))
      } catch { /* skip unreadable sub-app */ }
    }
    scaCache = extractScaLeadsFromResults(results)
    return scaCache
  }

  const loadExchange = (exchangeId: string): HostRecordedExchange | null => {
    const rec = opts.recordedExchanges.find(e => e.exchangeId === exchangeId)
    if (!rec) return null
    const meta = opts.exchangeMeta.get(exchangeId)
    const lowerPersona = (rec.persona ?? '').trim().toLowerCase()
    const inferredPriv: SignedUrlPersonaPrivilege = (!lowerPersona || lowerPersona === 'anon' || lowerPersona === 'anonymous') ? 'anon' : 'unprivileged'
    return {
      exchangeId: rec.exchangeId, origin: rec.origin, method: rec.method, pathAndQuery: rec.pathAndQuery,
      status: rec.status, mediaType: rec.mediaType ?? null, requestHeaders: meta?.brokerReqHeaders ?? rec.requestHeaders ?? null,
      requestBody: rec.requestBody ?? null, responseHeaders: rec.responseHeaders ?? null,
      responseBody: rec.responseBody ?? null, responseJson: rec.responseJson,
      bodySha256: meta?.bodySha256 ?? null, timestampMs: rec.timestampMs,
      actor: meta?.actor ?? rec.persona ?? (inferredPriv === 'anon' ? 'anon' : null),
      personaHandle: rec.persona ?? (inferredPriv === 'anon' ? 'anon' : null),
      personaPrivilege: meta?.personaPrivilege ?? inferredPriv,
      credentialFingerprint: meta?.credentialFingerprint ?? null,
      wireCredentialProvenance: meta?.wireCredentialProvenance ?? null,
      egressIp: meta?.egressIp ?? null,
    }
  }

  return async (req: CorroboratedVerifyRequest): Promise<Option7CorroboratedResult> => {
    const scaLeads = req.kind === 'sca_corroborated_cve' ? await ensureScaLeads() : []
    const host: ModernSaasCorroboratorHost = {
      inScopeOrigins: opts.inScopeOrigins,
      now: opts.now,
      loadExchange,
      resolveScaLead: (advisoryId, packageName, expectedRoutePattern) => {
        const advLower = advisoryId.trim().toLowerCase(), pkgLower = packageName.trim().toLowerCase()
        const matches = scaLeads.filter(l => l.advisoryId.toLowerCase() === advLower && l.packageName.toLowerCase() === pkgLower)
        if (matches.length === 0) return null
        if (expectedRoutePattern) {
          const exact = matches.find(l => l.expectedRoutePattern === expectedRoutePattern.trim())
          if (exact) return exact
        }
        return matches.find(l => l.configStatus === 'confirmed_config_match') ?? matches[0]!
      },
      resolveSignedUrlHandler: (handlerFile, handlerSymbol, liveMethod, livePath) => (opts.repoDir ? resolveSignedUrlHandlerFromRepo(opts.repoDir, handlerFile, handlerSymbol, liveMethod, livePath) : null),
    }

    const outcome = evaluateModernSaasCorroboration(host, req)
    try {
      opts.storage.event(opts.run.id, 'v9.option7.corroborated_verify', `v9 verify_corroborated (${outcome.oracleId}) ${outcome.confirmed ? 'confirmed' : 'rejected'}: ${outcome.verdict.reason.slice(0, 200)}`, {
        oracleId: outcome.oracleId, confirmed: outcome.confirmed, rejectedBy: outcome.verdict.rejectedBy, exchangeIds: [...outcome.exchangeIds],
      })
    } catch { /* ignore if storage closed */ }

    if (!outcome.confirmed) {
      return {
        verified: false, oracleId: outcome.oracleId, reason: outcome.verdict.reason,
        rejectedBy: outcome.verdict.rejectedBy, missingEvidence: outcome.verdict.missingEvidence,
      }
    }

    const findingId = persistCorroboratedModernSaasFinding({ storage: opts.storage, run: opts.run, assignment: opts.assignment, outcome, secrets: opts.secrets })
    opts.coverage.report({
      origin: outcome.origin, category: outcome.category, status: 'reported',
      summary: outcome.title, linkedFindingId: findingId,
      route: `${outcome.method.toUpperCase()} ${outcome.path.split('?')[0]}`, exchangeIds: [...outcome.exchangeIds],
    })
    opts.onConfirmed?.(findingId)
    return {
      verified: true, oracleId: outcome.oracleId, reason: outcome.verdict.reason,
      rejectedBy: null, missingEvidence: [], findingId, origin: outcome.origin, method: outcome.method, path: outcome.path,
    }
  }
}

/** Option 7 tool executor for `verify_corroborated`. */
export async function executeVerifyCorroborated(
  ctx: Option7ToolContext,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'verify_corroborated' }>,
): Promise<string> {
  if (!ctx.deps.corroboratedVerifier) {
    return JSON.stringify({ ok: false, errorCode: 'CORROBORATED_VERIFIER_UNAVAILABLE', verified: false, reason: 'Corroborated modern-SaaS verifier is not configured for this run.' })
  }
  const resolveId = (raw: unknown): string => (typeof raw === 'string' && raw.trim() ? ctx.resolveHostExchangeId(raw.trim()) : '')
  const kind = action.kind
  let req: CorroboratedVerifyRequest
  if (kind === 'sca_corroborated_cve') {
    const advisoryId = typeof action.advisoryId === 'string' ? action.advisoryId.trim() : ''
    const packageName = typeof action.packageName === 'string' ? action.packageName.trim() : ''
    const liveExchangeId = resolveId(action.liveExchangeId)
    const negativeControlExchangeId = resolveId(action.negativeControlExchangeId)
    if (!advisoryId || !packageName || !liveExchangeId || !negativeControlExchangeId) {
      return JSON.stringify({ ok: false, errorCode: 'INVALID_TOOL_ARGS', verified: false, reason: 'sca_corroborated_cve requires advisoryId, packageName, liveExchangeId, and negativeControlExchangeId.' })
    }
    req = { kind, advisoryId, packageName, liveExchangeId, negativeControlExchangeId, ...(typeof action.expectedRoutePattern === 'string' ? { expectedRoutePattern: action.expectedRoutePattern.trim() } : {}) }
  } else if (kind === 'signed_url_upload_policy') {
    const handlerFile = typeof action.handlerFile === 'string' ? action.handlerFile.trim() : ''
    const handlerSymbol = typeof action.handlerSymbol === 'string' ? action.handlerSymbol.trim() : ''
    const liveExchangeId = resolveId(action.liveExchangeId)
    if (!handlerFile || !handlerSymbol || !liveExchangeId) {
      return JSON.stringify({ ok: false, errorCode: 'INVALID_TOOL_ARGS', verified: false, reason: 'signed_url_upload_policy requires handlerFile, handlerSymbol, and liveExchangeId.' })
    }
    req = { kind, handlerFile, handlerSymbol, liveExchangeId }
  } else if (kind === 'xff_ratelimit_bypass') {
    const baselineExchangeIds = Array.isArray(action.baselineExchangeIds) ? action.baselineExchangeIds.map(resolveId).filter(Boolean) : []
    const spoofedExchangeId = resolveId(action.spoofedExchangeId)
    const spoofedFollowUpExchangeId = resolveId(action.spoofedFollowUpExchangeId)
    const postSpoofControlExchangeId = resolveId(action.postSpoofControlExchangeId)
    if (baselineExchangeIds.length < 3 || !spoofedExchangeId || !spoofedFollowUpExchangeId || !postSpoofControlExchangeId) {
      return JSON.stringify({ ok: false, errorCode: 'INVALID_TOOL_ARGS', verified: false, reason: 'xff_ratelimit_bypass requires baselineExchangeIds (>=3), spoofedExchangeId, spoofedFollowUpExchangeId, and postSpoofControlExchangeId.' })
    }
    req = { kind, baselineExchangeIds, spoofedExchangeId, spoofedFollowUpExchangeId, postSpoofControlExchangeId }
  } else {
    return JSON.stringify({ ok: false, errorCode: 'INVALID_TOOL_ARGS', verified: false, reason: 'kind must be sca_corroborated_cve, signed_url_upload_policy, or xff_ratelimit_bypass.' })
  }

  const verdict = await ctx.deps.corroboratedVerifier(req)
  if (!verdict.verified) {
    return JSON.stringify({ verified: false, oracleId: verdict.oracleId, rejectedBy: verdict.rejectedBy, reason: verdict.reason, missingEvidence: verdict.missingEvidence })
  }
  const finding: Option7ConfirmedFinding = {
    findingId: verdict.findingId ?? `v9_corr_${ctx.confirmed.length + 1}`,
    assetId: asset.assetId,
    invariantKind: asset.invariants[0]?.kind ?? 'privilege_boundary',
    principalId: 'host_verified',
    draftId: `corr_${verdict.oracleId}`,
    summary: verdict.reason,
    terminal: { origin: verdict.origin ?? ctx.allowedOrigins[0] ?? '', method: verdict.method ?? 'POST', path: verdict.path ?? '/', impactTier: 'corroborated_modern_saas' },
    verifierReason: verdict.reason,
  }
  ctx.confirmed.push(finding)
  ctx.bus.publish({ kind: 'invariant_falsified', assetId: asset.assetId, invariantKind: finding.invariantKind, principalId: finding.principalId, findingId: finding.findingId, draftId: finding.draftId, summary: verdict.reason })
  return JSON.stringify({ verified: true, oracleId: verdict.oracleId, findingId: finding.findingId, reason: verdict.reason })
}
