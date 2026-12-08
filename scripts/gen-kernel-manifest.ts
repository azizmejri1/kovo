#!/usr/bin/env node
/**
 * Confirmation-Kernel Manifest Generator (`R3-04`, `plans/claude_quality_3.md` §4).
 *
 * Uses the TypeScript compiler API (`ts.Program` + `ts.TypeChecker`) to derive the
 * canonical confirmation-kernel file manifest semantically rather than relying on a
 * static filename allowlist:
 *   1. Export-signature discovery across `src/server/*.ts`: any module exporting
 *      `assess*`, `verify*Receipt`, `evaluate*Oracle`, `evaluateClaims`,
 *      or `evaluateV8OracleFamily` is a kernel root.
 *   2. Explicit confirmation-entry roots: the pure verdict halves of the demoted verification runners —
 *      `kernel/floor/{recipe,engine}-verdicts.ts` (W4-A1 demoted the floor/replay runners to `verify/**`),
 *      the W4-A2 cores `kernel/receipts/{composite-host,script-replay}.ts`, and the W4-A3 core
 *      `kernel/receipts/composite-script.ts` (W4-A3 demoted `verify-rpc.ts`, `verify-support.ts`,
 *      `verify-runner.ts` and `agent-script-proof.ts` to `src/server/verify/{rpc,script}/**`).
 *      A root whose file or symbol disappears FAILS `--check` (no silent drop on moves).
 *   3. Call-graph walk from pure verdict/oracle root functions (`verifyReceipt`,
 *      `evaluateClaims`, `verifyCompositeReceipt`, `evaluateTerminalOracle`,
 *      `evaluateV8OracleFamily`, `assess*`) via `ts.TypeChecker`,
 *      following resolved callee symbols across `src/server/*.ts` (stopping at
 *      explicitly declared non-verdict infrastructure boundaries).
 *
 * The manifest is the SINGLE authoritative kernel-membership source: `check-kernel-review.ts`,
 * `check-contract-change.ts`, and `check-kernel-purity.ts` all load it through
 * `loadKernelManifestStrict()` below, which fails closed on a missing/corrupt/empty manifest.
 *
 * `--check` additionally runs two verdict tripwires (W0-B) over `src/**` outside the manifest:
 *   - `KERNEL_EXPORT_RE`-named exports (assessor / receipt-verifier / oracle / prove-handler names);
 *   - AST hits for `{ confirmed: true }` object literals and exported functions whose explicit return
 *     type references a `*Verdict` type — so a verdict producer (like `verifyScript` was) can never
 *     silently live outside the R3-05 review lane again. Exceptions live in the tight, justified
 *     `VERDICT_TRIPWIRE_ALLOWLIST`.
 *
 * Usage:
 *   node scripts/gen-kernel-manifest.ts --check   # verify manifest freshness + entry roots + verdict tripwires (default)
 *   node scripts/gen-kernel-manifest.ts --write   # regenerate scripts/kernel-manifest.json
 *   node scripts/gen-kernel-manifest.ts --json    # emit manifest JSON to stdout
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { expandPathAliases, loadRepoMoveLedger } from './lib/path-aliases.ts'

export type KernelInclusionReason =
  | 'export_signature'
  | 'confirmation_entrypoint'
  | 'call_graph_reachable'

export interface KernelManifestEntry {
  file: string
  reasons: KernelInclusionReason[]
  matchedExports: string[]
  reachableFrom: string[]
}

export interface KernelManifest {
  version: 1
  generator: 'scripts/gen-kernel-manifest.ts'
  files: string[]
  entries: KernelManifestEntry[]
}

export interface KernelManifestFreshnessResult {
  ok: boolean
  manifestPath: string
  missingFromDisk: boolean
  addedFiles: string[]
  removedFiles: string[]
  differs: boolean
  generated: KernelManifest
}

/**
 * Semantic export-name matcher for confirmation-kernel oracle, assessor, receipt verifier,
 * and prove-handler functions in `src/server/*.ts`.
 */
export const KERNEL_EXPORT_RE =
  /^(?:assess[A-Z][A-Za-z0-9_]*|verify[A-Za-z0-9_]*Receipt|evaluate[A-Za-z0-9_]*Oracle[A-Za-z0-9_]*|evaluateClaims|evaluateV8OracleFamily)$/

/**
 * Host-side verification orchestration entry points that own live confirmation/retest
 * dispatch and envelope custody.
 */
export const CONFIRMATION_ENTRY_ROOTS: ReadonlyArray<{
  file: string
  symbols: readonly string[]
}> = Object.freeze([
  // W4-A1 (D1=A / D6=B): the live floor/replay runners were demoted to `src/server/verify/{floor,replay}/**`
  // (I/O halves outside R3-05); their pure verdict halves are the kernel entry roots.
  { file: 'src/server/kernel/floor/recipe-verdicts.ts', symbols: ['settleFloorRecipeVerdict', 'assessHttpChainProofStrength'] },
  { file: 'src/server/kernel/floor/engine-verdicts.ts', symbols: ['receiptCheckForResult', 'applyReceiptGate', 'typedRunnerDecision', 'staticAstProofDecision', 'floorRecipeVerdictDecision'] },
  // W4-A2: the inline verification shell (`src/server/verify/inline/exec-verify.ts`, layer `verify`) left the
  // kernel; its host-origin / verified-terminal / persistence-gate verdict logic is this pure kernel module.
  {
    file: 'src/server/kernel/receipts/composite-host.ts',
    symbols: ['inspectCompositeHostOrigin', 'resolveCompositeTerminalExchange', 'resolveAgentProofPersistenceGate'],
  },
  // W0-B / W4-A2: the pure `kovo_verify` VerifyVerdict core for every agent-authored proof script. The
  // demoted runner `src/server/verify/script/verify-runner.ts::verifyScript` (W4-A3, layer `verify`) only runs
  // the attempts and relays this verdict unchanged (all `{ confirmed: true }` decisions live here).
  { file: 'src/server/kernel/receipts/script-replay.ts', symbols: ['evaluateScriptReplayVerdict', 'findUnhandledServerError5xx'] },
  // W4-A3: the multi-hop CompositeProofReceipt verdict of agent proof scripts; the demoted I/O shell
  // `src/server/verify/script/agent-script-proof.ts::runAgentScriptProof` relays it. (`VerifyRpcServer`,
  // now `src/server/verify/rpc/verify-rpc.ts`, relays `evaluateClaims` / `verifyCompositeReceipt` verdicts.)
  { file: 'src/server/kernel/receipts/composite-script.ts', symbols: ['evaluateCompositeScriptVerdict', 'selectDeepestConfirmedComposite'] },
  // Pure structural-diff helper invoked by `verify-claims.ts::evaluateStructuralDiffClaim` via registered claim dispatch.
  { file: 'src/server/kernel/support/structural-diff.ts', symbols: ['structuralDiffNormalized', 'intersectStructuralDeltas'] },
  // W4-A3 pure boolean-pair minting/parity guard (zero I/O, zero purity violations).
  { file: 'src/server/kernel/support/boolean-pair.ts', symbols: ['mintHostBooleanPair', 'verifyBooleanArmBaseParity'] },
  // V10-P2: pure host-minted tenancy-canary and intra-tenant RBAC verdict oracles, bound on the `createKernel()`
  // facade (not dispatched through `terminal-oracle-registry.ts`, so the call-graph walk cannot discover them).
  { file: 'src/server/kernel/oracles/tenancy-canary.ts', symbols: ['evaluateTenancyCanary'] },
  { file: 'src/server/kernel/oracles/intra-tenant-rbac.ts', symbols: ['evaluateIntraTenantRbac'] },
  // V11-M4b K2a: pure field-scope differential-mask oracle, bound on the `createKernel()` facade only.
  { file: 'src/server/kernel/oracles/field-scope-rls.ts', symbols: ['evaluateFieldScopeRls'] },
  // Council Option C Move 5: pure byte-level, dialect-free flow-canary oracle, bound on the `createKernel()` facade only.
  { file: 'src/server/kernel/oracles/flow-canary.ts', symbols: ['evaluateFlowCanary'] },
  // C13 S5: the six pure sync non-authz custody oracles, relayed by `src/server/verify/inline/non-authz-dispatch.ts`
  // (layer `verify`, not kernel) from the live `prove.*` seams and the transcript adjudicator.
  { file: 'src/server/kernel/oracles/compute-expr.ts', symbols: ['evaluateComputeExprOracle'] },
  { file: 'src/server/kernel/oracles/query-differential.ts', symbols: ['evaluateQueryDifferentialOracle'] },
  { file: 'src/server/kernel/oracles/oob-custody.ts', symbols: ['evaluateOobCustody'] },
  { file: 'src/server/kernel/oracles/browser-exec.ts', symbols: ['evaluateBrowserExec'] },
  { file: 'src/server/kernel/oracles/protocol-state.ts', symbols: ['evaluateProtocolStateOracle'] },
  { file: 'src/server/kernel/oracles/timing-dose.ts', symbols: ['evaluateTimingDose'] },
  // Micro-Kernel v2 Cut C3b: pure EvidenceFactGraph builder & declarative predicate dispatcher.
  { file: 'src/server/kernel/fact-graph/builder.ts', symbols: ['buildEvidenceFactGraph'] },
  { file: 'src/server/kernel/fact-graph/predicates.ts', symbols: ['evaluateFactGraphPredicate'] },
])

/**
 * Pure verdict/oracle modules whose internal call graph is walked transitively to discover
 * helper modules participating directly in confirmation verdicts.
 */
const CALL_GRAPH_ROOT_FILES: ReadonlySet<string> = new Set([
  'src/server/proof-receipt.ts',
  'src/server/verify-claims.ts',
  'src/server/composite-receipt.ts',
  'src/server/terminal-oracle-registry.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/oracle-invariants.ts',
])

/**
 * Explicit non-verdict infrastructure boundary modules where the verdict call-graph walk
 * stops (transport, storage, regex safety, redaction, budgets, custody utilities).
 */
export const NON_KERNEL_INFRA_BOUNDARY_FILES: ReadonlySet<string> = new Set([
  'src/server/boundary/egress/sanitizer.ts',
  'src/server/boundary/egress/gateway.ts',
  'src/server/boundary/custody/derived.ts',
  'src/server/run-disposers.ts',
  'src/server/run-safety-budgets.ts',
  'src/server/boundary/transport/broker.ts',
  'src/server/store.ts',
  'src/server/storage/schema.ts',
  'src/server/redact.ts',
  'src/server/boundary/custody/vault.ts',
  'src/server/boundary/transport/request-admission.ts',
  'src/server/boundary/browser/scoped-browser.ts',
  'src/server/runtime/sandbox/worker-backend.ts',
  'src/server/runtime/llm/provider.ts',
  'src/server/replay-feedback.ts',
  'src/server/floor-heuristics.ts',
  'src/server/access-policy-checks.ts',
  'src/server/capability-ledger.ts',
  'src/server/evidence-checks.ts',
  'src/server/orchestration/exec-exchange.ts',
  'src/server/core/dedup/finding-fingerprint.ts',
  'src/server/response-checks.ts',
  'src/server/retest-health.ts',
  'src/server/policy-judge.ts',
  'src/server/verify-fix-predicate.ts',
  'src/server/verify-prove-handlers.ts',
  'src/server/composite-autodag.ts',
  'src/server/causal-proof-compiler.ts',
  // Council #31 zero-runtime nominal brand leaf (types + pure `definedProps`); never a verdict-path module.
  'src/shared/brands.ts',
])

const TEST_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i

function normalizeRelPath(rootDir: string, absPath: string): string {
  return relative(rootDir, absPath).replace(/\\/g, '/')
}

function isServerSource(relPath: string): boolean {
  if (!relPath.startsWith('src/server/')) return false
  // `src/server/probes/**` holds scanner probe generators/context helpers, not confirmation-kernel verifiers.
  if (relPath.startsWith('src/server/probes/')) return false
  if (!relPath.endsWith('.ts')) return false
  if (TEST_FILE_RE.test(relPath)) return false
  return true
}

function listServerFiles(rootDir: string): string[] {
  const serverDir = join(rootDir, 'src', 'server')
  if (!existsSync(serverDir)) return []
  const out: string[] = []
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
      } else if (entry.isFile() && entry.name.endsWith('.ts') && !TEST_FILE_RE.test(entry.name)) {
        out.push(full)
      }
    }
  }
  walk(serverDir)
  return out
}

function extractValueExportNames(sf: ts.SourceFile): Map<string, ts.Node> {
  const out = new Map<string, ts.Node>()
  ts.forEachChild(sf, node => {
    const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
    const isExported = mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
    if (isExported) {
      if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name) {
        out.set(node.name.text, node)
      } else if (ts.isVariableStatement(node)) {
        for (const decl of node.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) {
            out.set(decl.name.text, decl)
          }
        }
      }
      return
    }
    if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.exportClause && ts.isNamedExports(node.exportClause)) {
      for (const spec of node.exportClause.elements) {
        if (!spec.isTypeOnly) {
          out.set(spec.name.text, spec)
        }
      }
    }
  })
  return out
}

function resolveTargetSymbol(checker: ts.TypeChecker, node: ts.Node): ts.Symbol | undefined {
  const sym = checker.getSymbolAtLocation(node)
  if (!sym) return undefined
  if ((sym.flags & ts.SymbolFlags.Alias) !== 0) {
    try {
      return checker.getAliasedSymbol(sym)
    } catch {
      return sym
    }
  }
  return sym
}

function unwrapCallableDeclaration(decl: ts.Declaration): ts.Node | null {
  if (
    ts.isFunctionDeclaration(decl) ||
    ts.isMethodDeclaration(decl) ||
    ts.isArrowFunction(decl) ||
    ts.isFunctionExpression(decl) ||
    ts.isClassDeclaration(decl)
  ) {
    return decl
  }
  if (ts.isVariableDeclaration(decl) && decl.initializer) {
    return decl.initializer
  }
  return null
}

/**
 * Scan all `src/server/*.ts` files with `ts.Program` and return every file exporting
 * a symbol matching `KERNEL_EXPORT_RE` (useful for export-staleness verification).
 */
export function scanKernelExportFiles(rootDir: string = REPO_ROOT): Map<string, string[]> {
  const absRoot = resolve(rootDir)
  const moveLedger = loadRepoMoveLedger(absRoot)
  const isInfraBoundary = (rel: string): boolean =>
    expandPathAliases(rel, moveLedger).some(alias => NON_KERNEL_INFRA_BOUNDARY_FILES.has(alias))
  const files = listServerFiles(absRoot)
  const program = ts.createProgram(files, {
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowImportingTsExtensions: true,
    noEmit: true,
    skipLibCheck: true,
  })
  const matched = new Map<string, string[]>()
  for (const sf of program.getSourceFiles()) {
    const rel = normalizeRelPath(absRoot, sf.fileName)
    if (!isServerSource(rel) || isInfraBoundary(rel)) continue
    const exportsMap = extractValueExportNames(sf)
    const hits = [...exportsMap.keys()].filter(name => KERNEL_EXPORT_RE.test(name)).sort()
    if (hits.length > 0) {
      matched.set(rel, hits)
    }
  }
  return matched
}

/**
 * Generate the canonical confirmation-kernel manifest for `rootDir` using `ts.Program`
 * export discovery and `ts.TypeChecker` call-graph traversal.
 */
export function generateKernelManifest(rootDir: string = REPO_ROOT): KernelManifest {
  const absRoot = resolve(rootDir)
  // A ledger-moved (`scripts/path-moves.json`) infra boundary module stays a walk stop at its canonical path.
  const moveLedger = loadRepoMoveLedger(absRoot)
  const isInfraBoundary = (rel: string): boolean =>
    expandPathAliases(rel, moveLedger).some(alias => NON_KERNEL_INFRA_BOUNDARY_FILES.has(alias))
  const files = listServerFiles(absRoot)
  const program = ts.createProgram(files, {
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowImportingTsExtensions: true,
    noEmit: true,
    skipLibCheck: true,
  })
  const checker = program.getTypeChecker()

  const sourceByRel = new Map<string, ts.SourceFile>()
  const exportsByRel = new Map<string, Map<string, ts.Node>>()
  for (const sf of program.getSourceFiles()) {
    const rel = normalizeRelPath(absRoot, sf.fileName)
    if (!isServerSource(rel)) continue
    sourceByRel.set(rel, sf)
    exportsByRel.set(rel, extractValueExportNames(sf))
  }

  const reasonsByFile = new Map<string, Set<KernelInclusionReason>>()
  const matchedExportsByFile = new Map<string, Set<string>>()
  const reachableFromByFile = new Map<string, Set<string>>()

  const ensureFile = (rel: string): void => {
    if (!reasonsByFile.has(rel)) reasonsByFile.set(rel, new Set())
    if (!matchedExportsByFile.has(rel)) matchedExportsByFile.set(rel, new Set())
    if (!reachableFromByFile.has(rel)) reachableFromByFile.set(rel, new Set())
  }

  // Seed 1: AST export-signature roots across all top-level src/server/*.ts files.
  const worklist: Array<{ node: ts.Node; originLabel: string }> = []
  const visitedDecls = new Set<ts.Node>()

  for (const [rel, exportsMap] of [...exportsByRel.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (isInfraBoundary(rel)) continue
    const hits = [...exportsMap.keys()].filter(name => KERNEL_EXPORT_RE.test(name)).sort()
    if (hits.length === 0) continue
    ensureFile(rel)
    reasonsByFile.get(rel)!.add('export_signature')
    for (const symName of hits) {
      matchedExportsByFile.get(rel)!.add(symName)
      if (CALL_GRAPH_ROOT_FILES.has(rel)) {
        const decl = exportsMap.get(symName)
        if (decl) {
          worklist.push({ node: decl, originLabel: `${rel}::${symName}` })
        }
      }
    }
  }

  // Seed 2: Explicit confirmation-entry roots (verified to exist in ts.Program).
  for (const entry of CONFIRMATION_ENTRY_ROOTS) {
    const exportsMap = exportsByRel.get(entry.file)
    if (!exportsMap) continue
    const presentSymbols = entry.symbols.filter(s => exportsMap.has(s))
    if (presentSymbols.length === 0) continue
    ensureFile(entry.file)
    reasonsByFile.get(entry.file)!.add('confirmation_entrypoint')
    for (const symName of presentSymbols) {
      matchedExportsByFile.get(entry.file)!.add(symName)
      const decl = exportsMap.get(symName)
      if (decl) {
        worklist.push({ node: decl, originLabel: `${entry.file}::${symName}` })
      }
    }
  }

  // Seed 3: Transitive call-graph walk from pure verdict/oracle root functions via ts.TypeChecker.
  while (worklist.length > 0) {
    const { node, originLabel } = worklist.pop()!
    if (visitedDecls.has(node)) continue
    visitedDecls.add(node)

    const walk = (curr: ts.Node): void => {
      if (ts.isCallExpression(curr) || ts.isNewExpression(curr)) {
        const calleeExpr = curr.expression
        const targetNode = ts.isPropertyAccessExpression(calleeExpr) ? calleeExpr.name : calleeExpr
        const sym = resolveTargetSymbol(checker, targetNode)
        if (sym?.declarations) {
          for (const decl of sym.declarations) {
            const targetSf = decl.getSourceFile()
            const targetRel = normalizeRelPath(absRoot, targetSf.fileName)
            if (!isServerSource(targetRel)) continue
            if (isInfraBoundary(targetRel)) continue
            ensureFile(targetRel)
            reasonsByFile.get(targetRel)!.add('call_graph_reachable')
            if (!originLabel.startsWith(`${targetRel}::`)) {
              reachableFromByFile.get(targetRel)!.add(originLabel)
            }
            const callable = unwrapCallableDeclaration(decl)
            if (callable && !visitedDecls.has(callable)) {
              worklist.push({ node: callable, originLabel })
            }
          }
        }
      }
      ts.forEachChild(curr, walk)
    }
    walk(node)
  }

  // Seed 4: Include pure star-re-export kernel barrels (`export * from './x'`) whose targets
  // are confirmation-kernel files (e.g. `src/server/proof-kernel/index.ts`).
  for (const [rel, sf] of sourceByRel) {
    if (reasonsByFile.has(rel) || isInfraBoundary(rel)) continue
    for (const stmt of sf.statements) {
      if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly || stmt.exportClause || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
      const specText = stmt.moduleSpecifier.text
      if (!specText.startsWith('.')) continue
      const resolved = normalizeRelPath(absRoot, resolve(join(absRoot, rel, '..'), specText))
      if (reasonsByFile.has(resolved)) {
        ensureFile(rel)
        reasonsByFile.get(rel)!.add('call_graph_reachable')
        reachableFromByFile.get(rel)!.add(`${resolved}::re-export`)
      }
    }
  }

  const sortedFiles = [...reasonsByFile.keys()].sort()
  const entries: KernelManifestEntry[] = sortedFiles.map(file => ({
    file,
    reasons: [...reasonsByFile.get(file)!].sort() as KernelInclusionReason[],
    matchedExports: [...matchedExportsByFile.get(file)!].sort(),
    reachableFrom: [...reachableFromByFile.get(file)!].sort(),
  }))

  return {
    version: 1,
    generator: 'scripts/gen-kernel-manifest.ts',
    files: sortedFiles,
    entries,
  }
}

export function serializeKernelManifest(manifest: KernelManifest): string {
  return `${JSON.stringify(manifest, null, 2)}\n`
}

export function checkKernelManifestFreshness(
  rootDir: string = REPO_ROOT,
  manifestRelPath = 'scripts/kernel-manifest.json',
): KernelManifestFreshnessResult {
  const absRoot = resolve(rootDir)
  const manifestPath = join(absRoot, manifestRelPath)
  const generated = generateKernelManifest(absRoot)
  if (!existsSync(manifestPath)) {
    return {
      ok: false,
      manifestPath,
      missingFromDisk: true,
      addedFiles: [...generated.files],
      removedFiles: [],
      differs: true,
      generated,
    }
  }
  const existingRaw = readFileSync(manifestPath, 'utf8')
  const expectedRaw = serializeKernelManifest(generated)
  let existingFiles: string[] = []
  try {
    const parsed = JSON.parse(existingRaw) as { files?: unknown }
    if (Array.isArray(parsed.files)) {
      existingFiles = parsed.files.filter((x): x is string => typeof x === 'string')
    }
  } catch {
    existingFiles = []
  }
  const existingSet = new Set(existingFiles)
  const generatedSet = new Set(generated.files)
  const addedFiles = generated.files.filter(f => !existingSet.has(f))
  const removedFiles = existingFiles.filter(f => !generatedSet.has(f))
  const differs = existingRaw !== expectedRaw
  return {
    ok: !differs,
    manifestPath,
    missingFromDisk: false,
    addedFiles,
    removedFiles,
    differs,
    generated,
  }
}

// ---------------------------------------------------------------------------
// Single fail-closed kernel membership (W0-B / R3-05)
// ---------------------------------------------------------------------------

export const KERNEL_MANIFEST_REL_PATH = 'scripts/kernel-manifest.json'

/** Thrown whenever the authoritative kernel manifest is missing, unreadable, malformed, or empty. */
export class KernelManifestError extends Error {
  readonly manifestPath: string
  constructor(manifestPath: string, message: string) {
    super(`kernel-manifest: FAIL-CLOSED (${manifestPath}): ${message}`)
    this.name = 'KernelManifestError'
    this.manifestPath = manifestPath
  }
}

export interface LoadedKernelManifest {
  manifestPath: string
  /**
   * - `root`: `<rootDir>/scripts/kernel-manifest.json` (the normal case);
   * - `explicit`: a caller-supplied `manifestPath` (`--manifest <path>`);
   * - `tooling`: `rootDir` is a hermetic fixture repo that is NOT a Kovo checkout (it has no
   *   `scripts/gen-kernel-manifest.ts`), so it inherits this tooling checkout's own manifest —
   *   the same authoritative file, never a divergent hardcoded list.
   */
  origin: 'root' | 'explicit' | 'tooling'
  files: ReadonlySet<string>
}

export interface LoadKernelManifestOptions {
  /** Explicit manifest path (absolute or relative to `rootDir`); must exist and validate. */
  manifestPath?: string | null
}

/**
 * Parse + validate manifest JSON text. Throws `KernelManifestError` on malformed JSON, a non-object
 * document, `version !== 1`, an empty/absent `files` array, or any non repo-relative entry.
 */
export function parseKernelManifestText(raw: string, label: string): ReadonlySet<string> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new KernelManifestError(label, `malformed JSON (${err instanceof Error ? err.message : String(err)})`)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new KernelManifestError(label, 'expected a JSON object { "version": 1, "files": string[] }')
  }
  const obj = parsed as { version?: unknown; files?: unknown; entries?: unknown }
  if (obj.version !== 1) {
    throw new KernelManifestError(label, `unsupported or missing "version" (expected 1, got ${JSON.stringify(obj.version)})`)
  }
  if (!Array.isArray(obj.files) || obj.files.length === 0) {
    throw new KernelManifestError(label, '"files" must be a non-empty array of repo-relative paths')
  }
  if (obj.entries !== undefined && !Array.isArray(obj.entries)) {
    throw new KernelManifestError(label, '"entries" must be an array when present')
  }
  const files = new Set<string>()
  for (const entry of obj.files) {
    if (typeof entry !== 'string' || entry.length === 0 || entry.trim() !== entry) {
      throw new KernelManifestError(label, `invalid "files" entry ${JSON.stringify(entry)}`)
    }
    if (
      entry.includes('\\') ||
      entry.startsWith('/') ||
      entry.startsWith('./') ||
      /^[A-Za-z]:/.test(entry) ||
      entry.split('/').some(seg => seg === '..' || seg === '')
    ) {
      throw new KernelManifestError(label, `"files" entry must be a normalized repo-relative path: ${JSON.stringify(entry)}`)
    }
    files.add(entry)
  }
  return files
}

const strictManifestCache = new Map<string, { mtimeMs: number; size: number; files: ReadonlySet<string> }>()

function readManifestFileStrict(manifestPath: string): ReadonlySet<string> {
  if (!existsSync(manifestPath)) {
    throw new KernelManifestError(manifestPath, 'manifest missing; run "node scripts/gen-kernel-manifest.ts --write"')
  }
  let mtimeMs: number
  let size: number
  let raw: string
  try {
    const st = statSync(manifestPath)
    mtimeMs = st.mtimeMs
    size = st.size
    const cached = strictManifestCache.get(manifestPath)
    if (cached && cached.mtimeMs === mtimeMs && cached.size === size) return cached.files
    raw = readFileSync(manifestPath, 'utf8')
  } catch (err) {
    throw new KernelManifestError(manifestPath, `unreadable (${err instanceof Error ? err.message : String(err)})`)
  }
  const files = parseKernelManifestText(raw, manifestPath)
  strictManifestCache.set(manifestPath, { mtimeMs, size, files })
  return files
}

/**
 * Load the authoritative confirmation-kernel file set. FAILS CLOSED (throws `KernelManifestError`)
 * when the manifest is missing, unreadable, malformed, or empty — there is no hardcoded fallback.
 */
export function loadKernelManifestStrict(
  rootDir: string = REPO_ROOT,
  opts: LoadKernelManifestOptions = {},
): LoadedKernelManifest {
  const absRoot = resolve(rootDir)
  if (opts.manifestPath) {
    const manifestPath = resolve(absRoot, opts.manifestPath)
    return { manifestPath, origin: 'explicit', files: readManifestFileStrict(manifestPath) }
  }
  const own = join(absRoot, KERNEL_MANIFEST_REL_PATH)
  if (existsSync(own)) {
    return { manifestPath: own, origin: 'root', files: readManifestFileStrict(own) }
  }
  const isKovoCheckout =
    existsSync(join(absRoot, 'scripts', 'gen-kernel-manifest.ts')) ||
    existsSync(join(absRoot, 'scripts', 'check-kernel-review.ts')) ||
    existsSync(join(absRoot, 'scripts', 'check-contract-change.ts')) ||
    existsSync(join(absRoot, 'scripts', 'worker-gate.sh')) ||
    existsSync(join(absRoot, 'package.json')) ||
    existsSync(join(absRoot, 'AGENTS.md'))
  if (absRoot !== REPO_ROOT && !isKovoCheckout) {
    const tooling = join(REPO_ROOT, KERNEL_MANIFEST_REL_PATH)
    return { manifestPath: tooling, origin: 'tooling', files: readManifestFileStrict(tooling) }
  }
  throw new KernelManifestError(own, 'manifest missing; run "node scripts/gen-kernel-manifest.ts --write"')
}

/**
 * Read the manifest committed at a git ref. Returns `null` when the ref has no manifest (e.g.
 * pre-R3-04 history); throws `KernelManifestError` when it exists but is corrupt.
 */
export function readKernelManifestAtGitRef(rootDir: string, ref: string): ReadonlySet<string> | null {
  let raw: string
  try {
    raw = execFileSync('git', ['show', `${ref}:${KERNEL_MANIFEST_REL_PATH}`], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 16 * 1024 * 1024,
    })
  } catch {
    return null
  }
  return parseKernelManifestText(raw, `${ref}:${KERNEL_MANIFEST_REL_PATH}`)
}

export interface ConfirmationEntryRootIssue {
  file: string
  fileMissing: boolean
  missingSymbols: string[]
}

/**
 * Every `CONFIRMATION_ENTRY_ROOTS` file/symbol must still exist. Without this, moving e.g.
 * `verifyScript` to a new module would silently drop it from the manifest.
 */
export function checkConfirmationEntryRoots(rootDir: string = REPO_ROOT): ConfirmationEntryRootIssue[] {
  const absRoot = resolve(rootDir)
  const issues: ConfirmationEntryRootIssue[] = []
  for (const entry of CONFIRMATION_ENTRY_ROOTS) {
    const abs = join(absRoot, entry.file)
    if (!existsSync(abs)) {
      issues.push({ file: entry.file, fileMissing: true, missingSymbols: [...entry.symbols] })
      continue
    }
    const sf = ts.createSourceFile(abs, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    const exportsMap = extractValueExportNames(sf)
    const missingSymbols = entry.symbols.filter(s => !exportsMap.has(s))
    if (missingSymbols.length > 0) issues.push({ file: entry.file, fileMissing: false, missingSymbols })
  }
  return issues
}

// ---------------------------------------------------------------------------
// Verdict tripwires (W0-B): verdict producers must live inside the kernel manifest
// ---------------------------------------------------------------------------

export type VerdictTripwireRule = 'kernel-export-name' | 'confirmed-true-literal' | 'verdict-return-type'

export interface VerdictTripwireHit {
  file: string
  rule: VerdictTripwireRule
  /** `>`-joined chain of enclosing named declarations (line-number independent). */
  context: string
  line: number
}

export interface VerdictTripwireAllowEntry {
  file: string
  rule: VerdictTripwireRule
  context: string
  /** Maximum number of hits admitted at this exact file/rule/context. */
  maxHits: number
  justification: string
}

/**
 * Tight, per-site allowlist of non-kernel tripwire hits on `main`. Each entry is a RELAY or a
 * display/probe-side value, never an independent verdict producer. Adding an entry requires the
 * same independent kernel review as a kernel diff (this file is governance tooling).
 */
export const VERDICT_TRIPWIRE_ALLOWLIST: readonly VerdictTripwireAllowEntry[] = Object.freeze([
  {
    file: 'src/components/run/model.ts',
    rule: 'verdict-return-type',
    context: 'buildVerdict',
    maxHits: 1,
    justification: 'UI run-summary view model (`Verdict` = page headline state); browser-only, never feeds confirmation.',
  },
  {
    file: 'src/components/run/data.tsx',
    rule: 'verdict-return-type',
    context: 'useVerdict',
    maxHits: 1,
    justification: 'React hook memoizing the UI run-summary `buildVerdict` view model; browser-only.',
  },
  {
    file: 'src/server/orchestration/assignments/exec-dispatch.ts',
    rule: 'verdict-return-type',
    context: 'ReinvestigationGuard>record',
    maxHits: 1,
    justification: 'Scheduler re-investigation cap bookkeeping (`ReinvestigationVerdict` = allowed/capped counter); decides whether to queue work, never whether a finding is confirmed.',
  },
  {
    file: 'src/server/probes/injection.ts',
    rule: 'kernel-export-name',
    context: 'assessTimingDifferential',
    maxHits: 1,
    justification: 'Probe-side timing differential scoring that only emits a `signal` candidate; confirmation happens in the kernel replay verifier (`sql_time_diff`). `src/server/probes/**` is excluded from the manifest by design.',
  },
  {
    file: 'src/server/verify/script/verify-runner.ts',
    rule: 'verdict-return-type',
    context: 'verifyScript',
    maxHits: 1,
    justification: 'W4-A3 demoted I/O runner (layer `verify`): runs the isolated script attempts and returns the kernel `evaluateScriptReplayVerdict` (`src/server/kernel/receipts/script-replay.ts`) result verbatim; relay, never a producer.',
  },
  {
    file: 'src/server/retest-health.ts',
    rule: 'kernel-export-name',
    context: 'assessRetestHealth',
    maxHits: 1,
    justification: 'Cut C2 ejected advisor: classifies patch-retest drift vs fix from already-computed kernel results; zero confirmation verdicts, zero kernel callers.',
  },
  {
    file: 'src/server/retest-health.ts',
    rule: 'kernel-export-name',
    context: 'assessDeclarativeRetestHealth',
    maxHits: 1,
    justification: 'Cut C2 ejected advisor: classifies declarative patch-retest drift vs fix from already-computed replay results; zero confirmation verdicts, zero kernel callers.',
  },
])

export interface VerdictTripwireResult {
  ok: boolean
  scannedFiles: number
  hits: VerdictTripwireHit[]
  violations: VerdictTripwireHit[]
  allowlisted: VerdictTripwireHit[]
  /** Allowlist entries with fewer live hits than `maxHits` (warn: prune them). */
  staleAllowlist: VerdictTripwireAllowEntry[]
}

const VERDICT_TYPE_NAME_RE = /Verdict$/
/**
 * Sound text prefilter: every tripwire rule needs one of these in the file — a `confirmed`
 * identifier/property (catching `{ confirmed: true }`, `{ confirmed: Boolean(1) }`, `{ confirmed }`
 * shorthand, computed `['confirmed']`, etc.), a `*Verdict` type name, or a `KERNEL_EXPORT_RE` name
 * — so files without any of them are skipped before parsing.
 */
const TRIPWIRE_PREFILTER_RE =
  /\bconfirmed\b|Verdict|assess[A-Z]|verify[A-Za-z0-9_]*Receipt|evaluate[A-Za-z0-9_]*Oracle|evaluateClaims|handleProve[A-Z]/
const TRIPWIRE_SOURCE_RE = /\.(?:ts|tsx|mts|cts)$/
const TRIPWIRE_SKIP_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
}

function declarationContextName(node: ts.Node): string | null {
  if (
    (ts.isFunctionDeclaration(node) ||
      ts.isClassDeclaration(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isPropertyDeclaration(node) ||
      ts.isPropertyAssignment(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node) ||
      ts.isVariableDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isClassExpression(node)) &&
    node.name &&
    (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) || ts.isPrivateIdentifier(node.name))
  ) {
    return node.name.text
  }
  if (ts.isConstructorDeclaration(node)) return 'constructor'
  return null
}

function tripwireContext(node: ts.Node, includeSelf: boolean): string {
  const names: string[] = []
  let cur: ts.Node | undefined = includeSelf ? node : node.parent
  while (cur && !ts.isSourceFile(cur)) {
    const name = declarationContextName(cur)
    if (name && names[names.length - 1] !== name) names.push(name)
    cur = cur.parent
  }
  return names.reverse().join('>') || '<module>'
}

function unwrapTripwireExpr(expr: ts.Expression): ts.Expression {
  let cur = expr
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isTypeAssertionExpression(cur) ||
    ts.isNonNullExpression(cur)
  ) {
    cur = cur.expression
  }
  return cur
}

function evalConstantTruthy(expr: ts.Expression): boolean | null {
  const e = unwrapTripwireExpr(expr)
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  if (e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword) return false
  if (ts.isIdentifier(e) && e.text === 'undefined') return false
  if (ts.isNumericLiteral(e)) {
    const n = Number(e.text)
    return Number.isNaN(n) ? null : n !== 0
  }
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text.length > 0
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = evalConstantTruthy(e.operand)
    return inner === null ? null : !inner
  }
  if (
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'Boolean' &&
    e.arguments.length === 1
  ) {
    const arg = e.arguments[0]!
    if (!ts.isSpreadElement(arg)) return evalConstantTruthy(arg)
  }
  return null
}

/** True only for statically-constant boolean `true` expressions (`true`, `!0`, `!false`, `!!1`, `Boolean(1)`, etc.), NOT string/number map entries like `{ confirmed: 'Confirmed by replay' }`. */
function isConstantBooleanTrue(expr: ts.Expression): boolean {
  const e = unwrapTripwireExpr(expr)
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    return evalConstantTruthy(e.operand) === false
  }
  if (
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'Boolean' &&
    e.arguments.length === 1
  ) {
    const arg = e.arguments[0]!
    return !ts.isSpreadElement(arg) && evalConstantTruthy(arg) === true
  }
  return false
}

function isConfirmedPropertyName(name: ts.PropertyName): boolean {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) {
    return name.text === 'confirmed'
  }
  if (ts.isComputedPropertyName(name)) {
    const inner = unwrapTripwireExpr(name.expression)
    return (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) && inner.text === 'confirmed'
  }
  return false
}

function isShorthandConfirmedConstTrue(node: ts.ShorthandPropertyAssignment): boolean {
  if (node.name.text !== 'confirmed') return false
  const pos = node.getStart()
  let cur: ts.Node | undefined = node.parent
  while (cur) {
    if (ts.isFunctionLike(cur)) {
      for (const prm of cur.parameters) {
        if (ts.isIdentifier(prm.name) && prm.name.text === 'confirmed') return false
      }
    }
    if (ts.isBlock(cur) || ts.isSourceFile(cur) || ts.isModuleBlock(cur) || ts.isCaseClause(cur) || ts.isDefaultClause(cur)) {
      let found: 'true' | 'other' | null = null
      for (const stmt of cur.statements) {
        if (stmt.getStart() >= pos) break
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name) || decl.name.text !== 'confirmed') continue
          found = decl.initializer && isConstantBooleanTrue(decl.initializer) ? 'true' : 'other'
        }
      }
      if (found === 'true') return true
      if (found === 'other') return false
    }
    cur = cur.parent
  }
  return false
}

function collectVerdictTypeAliases(sf: ts.SourceFile): Set<string> {
  const aliases = new Set<string>()
  const typeAliasDecls: ts.TypeAliasDeclaration[] = []
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && stmt.importClause?.namedBindings && ts.isNamedImports(stmt.importClause.namedBindings)) {
      for (const el of stmt.importClause.namedBindings.elements) {
        const imported = (el.propertyName ?? el.name).text
        if (VERDICT_TYPE_NAME_RE.test(imported)) aliases.add(el.name.text)
      }
    } else if (ts.isTypeAliasDeclaration(stmt)) {
      typeAliasDecls.push(stmt)
    }
  }
  let changed = true
  while (changed) {
    changed = false
    for (const decl of typeAliasDecls) {
      if (aliases.has(decl.name.text)) continue
      if (typeReferencesVerdict(decl.type, aliases)) {
        aliases.add(decl.name.text)
        changed = true
      }
    }
  }
  return aliases
}

function typeReferencesVerdict(typeNode: ts.TypeNode | undefined, verdictAliases?: ReadonlySet<string>): boolean {
  if (!typeNode) return false
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isTypeReferenceNode(n)) {
      const name = ts.isIdentifier(n.typeName) ? n.typeName.text : n.typeName.right.text
      if (VERDICT_TYPE_NAME_RE.test(name) || verdictAliases?.has(name)) { hit = true; return }
    } else if (ts.isImportTypeNode(n) && n.qualifier) {
      const name = ts.isIdentifier(n.qualifier) ? n.qualifier.text : n.qualifier.right.text
      if (VERDICT_TYPE_NAME_RE.test(name)) { hit = true; return }
    }
    ts.forEachChild(n, visit)
  }
  visit(typeNode)
  return hit
}

function functionLikeReturnType(node: ts.Node | undefined): ts.TypeNode | undefined {
  if (!node) return undefined
  if (ts.isParenthesizedExpression(node)) return functionLikeReturnType(node.expression)
  if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node)) return functionLikeReturnType(node.expression)
  if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) return node.type
  return undefined
}

/** Parse-only verdict tripwire scan of one source file (`rel` is repo-relative). */
export function scanSourceForVerdictTripwires(rel: string, sourceText: string): VerdictTripwireHit[] {
  const kind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, sourceText, ts.ScriptTarget.Latest, true, kind)
  const hits: VerdictTripwireHit[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const push = (rule: VerdictTripwireRule, node: ts.Node, context: string): void => {
    hits.push({ file: rel, rule, context, line: lineOf(node) })
  }
  const verdictAliases = collectVerdictTypeAliases(sf)

  // Local export lists (`export { foo, bar as assessX }`) mark local functions/names as exported.
  const exportedLocals = new Map<string, string[]>()
  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const spec of stmt.exportClause.elements) {
        const local = (spec.propertyName ?? spec.name).text
        const list = exportedLocals.get(local) ?? []
        list.push(spec.name.text)
        exportedLocals.set(local, list)
      }
    }
  }

  for (const stmt of sf.statements) {
    // Rule 1: kernel-shaped export names (also via `export { x as assessY }` / `export { y } from`).
    if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const spec of stmt.exportClause.elements) {
        if (!spec.isTypeOnly && KERNEL_EXPORT_RE.test(spec.name.text)) push('kernel-export-name', spec, spec.name.text)
      }
    }
    const exported = hasExportModifier(stmt)
    if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      const isExp = exported || exportedLocals.has(stmt.name.text)
      const names = exported ? [stmt.name.text] : (exportedLocals.get(stmt.name.text) ?? [])
      if (isExp) {
        for (const n of names) if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', stmt, n)
        if (typeReferencesVerdict(stmt.type, verdictAliases)) push('verdict-return-type', stmt, stmt.name.text)
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name)) continue
        const local = decl.name.text
        const isExp = exported || exportedLocals.has(local)
        if (!isExp) continue
        const names = exported ? [local] : (exportedLocals.get(local) ?? [])
        for (const n of names) if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', decl, n)
        const annotated = decl.type && ts.isFunctionTypeNode(decl.type) ? decl.type.type : undefined
        const aliasReturnType = decl.type && !annotated && ts.isTypeReferenceNode(decl.type) ? decl.type : undefined
        if (
          typeReferencesVerdict(functionLikeReturnType(decl.initializer), verdictAliases) ||
          typeReferencesVerdict(annotated, verdictAliases) ||
          (aliasReturnType && verdictAliases.has(ts.isIdentifier(aliasReturnType.typeName) ? aliasReturnType.typeName.text : aliasReturnType.typeName.right.text))
        ) {
          push('verdict-return-type', decl, local)
        }
      }
    } else if (ts.isClassDeclaration(stmt) && stmt.name && (exported || exportedLocals.has(stmt.name.text))) {
      for (const n of exported ? [stmt.name.text] : (exportedLocals.get(stmt.name.text) ?? [])) {
        if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', stmt, n)
      }
      for (const member of stmt.members) {
        const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
        const hidden = mods?.some(m => m.kind === ts.SyntaxKind.PrivateKeyword || m.kind === ts.SyntaxKind.ProtectedKeyword) ?? false
        if (hidden || (member.name && ts.isPrivateIdentifier(member.name))) continue
        if (ts.isMethodDeclaration(member) && typeReferencesVerdict(member.type, verdictAliases)) {
          push('verdict-return-type', member, tripwireContext(member, true))
        } else if (ts.isPropertyDeclaration(member) && typeReferencesVerdict(functionLikeReturnType(member.initializer), verdictAliases)) {
          push('verdict-return-type', member, tripwireContext(member, true))
        }
      }
    } else if (ts.isExportAssignment(stmt) && typeReferencesVerdict(functionLikeReturnType(stmt.expression), verdictAliases)) {
      push('verdict-return-type', stmt, 'default')
    }
  }

  // Rule 2: `{ confirmed: <constant-truthy> }` / `{ ['confirmed']: true }` / `{ confirmed }` (bound to constant true) anywhere in the file.
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isConfirmedPropertyName(n.name) &&
      isConstantBooleanTrue(n.initializer)
    ) {
      push('confirmed-true-literal', n, tripwireContext(n, false))
    } else if (
      ts.isShorthandPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isShorthandConfirmedConstTrue(n)
    ) {
      push('confirmed-true-literal', n, tripwireContext(n, false))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

function listTripwireSourceFiles(absRoot: string): string[] {
  const srcDir = join(absRoot, 'src')
  if (!existsSync(srcDir)) return []
  const out: string[] = []
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && TRIPWIRE_SOURCE_RE.test(entry.name) && !TRIPWIRE_SKIP_RE.test(entry.name)) out.push(full)
    }
  }
  walk(srcDir)
  return out
}

/**
 * Run all verdict tripwires over `src/**` (non-test TS/TSX) outside the kernel manifest.
 * `kernelFiles` defaults to the strict manifest for `rootDir` (fail-closed).
 */
export function runVerdictTripwire(
  rootDir: string = REPO_ROOT,
  opts: { kernelFiles?: ReadonlySet<string>; allowlist?: readonly VerdictTripwireAllowEntry[] } = {},
): VerdictTripwireResult {
  const absRoot = resolve(rootDir)
  const kernelFiles = opts.kernelFiles ?? loadKernelManifestStrict(absRoot).files
  const allowlist = opts.allowlist ?? VERDICT_TRIPWIRE_ALLOWLIST
  const hits: VerdictTripwireHit[] = []
  let scannedFiles = 0
  for (const abs of listTripwireSourceFiles(absRoot)) {
    const rel = normalizeRelPath(absRoot, abs)
    if (kernelFiles.has(rel)) continue
    scannedFiles += 1
    const text = readFileSync(abs, 'utf8')
    if (!TRIPWIRE_PREFILTER_RE.test(text)) continue
    hits.push(...scanSourceForVerdictTripwires(rel, text))
  }
  const remaining = new Map<VerdictTripwireAllowEntry, number>(allowlist.map(e => [e, e.maxHits]))
  const violations: VerdictTripwireHit[] = []
  const allowlisted: VerdictTripwireHit[] = []
  for (const hit of hits) {
    const entry = allowlist.find(e => e.file === hit.file && e.rule === hit.rule && e.context === hit.context)
    const left = entry ? remaining.get(entry) ?? 0 : 0
    if (entry && left > 0) {
      remaining.set(entry, left - 1)
      allowlisted.push(hit)
    } else {
      violations.push(hit)
    }
  }
  const staleAllowlist = allowlist.filter(e => (remaining.get(e) ?? 0) > 0)
  return { ok: violations.length === 0, scannedFiles, hits, violations, allowlisted, staleAllowlist }
}

export function formatVerdictTripwireViolation(hit: VerdictTripwireHit): string {
  const what =
    hit.rule === 'kernel-export-name'
      ? `exports kernel-shaped name "${hit.context}" (KERNEL_EXPORT_RE)`
      : hit.rule === 'confirmed-true-literal'
        ? `builds a { confirmed: true } object literal in ${hit.context}`
        : `exports ${hit.context}() with an explicit *Verdict return type`
  return `${hit.file}:${hit.line} ${what} outside scripts/kernel-manifest.json — move it into the kernel (or add a justified VERDICT_TRIPWIRE_ALLOWLIST entry under independent kernel review)`
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

const usage = `Kovo Confirmation-Kernel Manifest Generator (R3-04 / W0-B)

--check verifies manifest freshness, CONFIRMATION_ENTRY_ROOTS presence, and the verdict tripwires.

Usage:
  node scripts/gen-kernel-manifest.ts --check [--root <dir>]
  node scripts/gen-kernel-manifest.ts --write [--root <dir>]
  node scripts/gen-kernel-manifest.ts --json  [--root <dir>]
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let mode: 'check' | 'write' | 'json' = 'check'
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--check') { mode = 'check'; continue }
    if (arg === '--write') { mode = 'write'; continue }
    if (arg === '--json') { mode = 'json'; continue }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --root requires a directory\n'); return 2 }
      rootDir = resolve(next); i += 1; continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  if (mode === 'json') {
    const manifest = generateKernelManifest(rootDir)
    process.stdout.write(serializeKernelManifest(manifest))
    return 0
  }

  if (mode === 'write') {
    const manifest = generateKernelManifest(rootDir)
    const outPath = join(rootDir, 'scripts', 'kernel-manifest.json')
    writeFileSync(outPath, serializeKernelManifest(manifest), 'utf8')
    process.stdout.write(`kernel-manifest: WROTE ${manifest.files.length} confirmation-kernel files to scripts/kernel-manifest.json\n`)
    return 0
  }

  const res = checkKernelManifestFreshness(rootDir)
  let failed = false
  if (!res.ok) {
    failed = true
    if (res.missingFromDisk) {
      process.stderr.write('kernel-manifest: FAIL (scripts/kernel-manifest.json missing; run "node scripts/gen-kernel-manifest.ts --write")\n')
    } else {
      const parts: string[] = []
      if (res.addedFiles.length > 0) parts.push(`missing=${res.addedFiles.join(',')}`)
      if (res.removedFiles.length > 0) parts.push(`extra=${res.removedFiles.join(',')}`)
      if (parts.length === 0) parts.push('manifest metadata drifted')
      process.stderr.write(
        `kernel-manifest: FAIL (scripts/kernel-manifest.json is stale: ${parts.join('; ')}; run "node scripts/gen-kernel-manifest.ts --write")\n`,
      )
    }
  }

  const rootIssues = checkConfirmationEntryRoots(rootDir)
  for (const issue of rootIssues) {
    failed = true
    process.stderr.write(
      issue.fileMissing
        ? `kernel-manifest: FAIL (confirmation-entry root file ${issue.file} is missing; update CONFIRMATION_ENTRY_ROOTS in the same reviewed kernel batch)\n`
        : `kernel-manifest: FAIL (confirmation-entry root ${issue.file} no longer exports ${issue.missingSymbols.join(', ')}; update CONFIRMATION_ENTRY_ROOTS in the same reviewed kernel batch)\n`,
    )
  }

  let tripwire: VerdictTripwireResult | null = null
  try {
    tripwire = runVerdictTripwire(rootDir, res.missingFromDisk ? { kernelFiles: new Set(res.generated.files) } : {})
  } catch (err) {
    failed = true
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`)
  }
  if (tripwire) {
    for (const hit of tripwire.violations) {
      failed = true
      process.stderr.write(`kernel-manifest: FAIL (verdict tripwire) ${formatVerdictTripwireViolation(hit)}\n`)
    }
    for (const stale of tripwire.staleAllowlist) {
      process.stderr.write(`kernel-manifest: WARN stale VERDICT_TRIPWIRE_ALLOWLIST entry ${stale.file} [${stale.rule}] ${stale.context} — prune it\n`)
    }
  }

  if (failed) return 1
  process.stdout.write(
    `kernel-manifest: PASS (${res.generated.files.length} confirmation-kernel files fresh; ${CONFIRMATION_ENTRY_ROOTS.length} entry roots present; ` +
      `verdict tripwire clean over ${tripwire?.scannedFiles ?? 0} non-kernel src files, ${tripwire?.allowlisted.length ?? 0} allowlisted relay/display hits)\n`,
  )
  return 0
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
