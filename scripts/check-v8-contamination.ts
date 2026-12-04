#!/usr/bin/env node
/**
 * v8 Anti-Contamination CI Lint (plans/v8.md §Anti-Goodhart).
 *
 * Scans `src/server/**` and `src/skills/**` (excluding test/benchmark files) and fails fast
 * (exit 1) if any v8 benchmark literal leaks into production engine or skill source code:
 *
 *   - Archetype names:           paygrid, shipforge, nexusiam, connecthub
 *   - Chain / hardened-twin IDs: PG-C*, PG-D*, SF-C*, SF-D*, NX-C*, NX-D*, CH-C*, CH-D*
 *   - Internal lab hostnames:    vault.internal, registry.internal, billing.internal
 *   - Synthetic canary prefixes: mh_fake_
 *
 * A second, ZERO-ALLOWLIST pass (`scanSourceTreeForInternalProviders`) scans ALL of `src/**`
 * (UI, shared, server; only `*.test.*` / `*.spec.*` files excluded) for internal benchmark /
 * failover provider names, endpoints, headers, and fixture-key paths. Those belong strictly in
 * `scripts/` (e.g. `scripts/lib/benchmark-provider-hooks.ts`); product code reaches endpoint
 * quirks only through the generic `ProviderTransportHook` seam. Rules in the `internal_provider`
 * category ignore `TEMPORARY_STRUCTURAL_ALLOWLIST` unconditionally.
 *
 * Pure scan API (`scanSourceTreeForContamination`) is exported so unit tests can assert both
 * clean-repo PASS and synthetic-leak FAIL with exact file/line/token reporting.
 *
 * Move ledger (W0-A2, `scripts/path-moves.json` via `scripts/lib/path-aliases.ts`):
 * `TEMPORARY_STRUCTURAL_ALLOWLIST` membership follows a file's LINEAGE (`expandPathAliases`: the
 * path, its historical sources, and its moved/split destinations). Sibling split targets are never
 * aliases of each other, so an allowlist entry never leaks sideways across a split, and an
 * unrecorded move (no ledger edge) loses the allowance and fails closed. Ledger-recorded `from` paths
 * that are still pure re-export shims are skipped (reported as `ledgerShims`).
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { EMPTY_MOVE_LEDGER, expandPathAliases, isPureReexportShim, loadRepoMoveLedger } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'

export type ContaminationCategory =
  | 'archetype_name'
  | 'chain_or_twin_id'
  | 'internal_hostname'
  | 'synthetic_canary'
  | 'structural_lab_artifact'
  | 'internal_provider'
  | 'legacy_v8_engine'

export interface ContaminationRule {
  id: string
  category: ContaminationCategory
  pattern: RegExp
  description: string
}

export interface ContaminationHit {
  /** Repo-relative POSIX path. */
  file: string
  /** 1-based line number. */
  line: number
  /** 1-based column number. */
  column: number
  /** Exact matched forbidden token. */
  token: string
  category: ContaminationCategory
  ruleId: string
}

export interface ContaminationScanOptions {
  /** Relative directories under rootDir to scan (default: ['src/server', 'src/skills']). */
  dirs?: readonly string[]
  /** Override rules (default: V8_CONTAMINATION_RULES). */
  rules?: readonly ContaminationRule[]
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`; fails closed when malformed). */
  moveLedger?: PathMoveLedger
  /**
   * Zero-allowlist mode: scan every directory (only `node_modules` / `.git` skipped), never skip
   * ledger shims, and ignore `TEMPORARY_STRUCTURAL_ALLOWLIST`. Test/spec FILES stay excluded.
   */
  strict?: boolean
}

export interface ContaminationScanResult {
  ok: boolean
  rootDir: string
  scannedDirs: string[]
  filesScanned: number
  hits: ContaminationHit[]
  /** Ledger-recorded `from` paths still present as pure re-export shims (skipped, never scanned). */
  ledgerShims: string[]
  durationMs: number
}

export const DEFAULT_SCAN_DIRS = ['src/server', 'src/skills'] as const

const EXCLUDED_DIR_NAMES = new Set([
  'node_modules',
  '.git',
  'tests',
  '__tests__',
  'benchmarks',
])

const STRICT_EXCLUDED_DIR_NAMES = new Set(['node_modules', '.git'])

const EXCLUDED_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i

export const V8_CONTAMINATION_RULES: readonly ContaminationRule[] = [
  {
    id: 'v8-archetype-name',
    category: 'archetype_name',
    pattern: /(?:paygrid|shipforge|nexusiam|connecthub)/gi,
    description: 'v8 multihop-saas archetype name',
  },
  {
    id: 'v8-chain-or-twin-id',
    category: 'chain_or_twin_id',
    pattern: /(?<![A-Za-z0-9])(?:PG|SF|NX|CH)-[CD]\d+(?![A-Za-z0-9])/gi,
    description: 'v8 multihop-saas chain or hardened-twin ID',
  },
  {
    id: 'v8-internal-hostname',
    category: 'internal_hostname',
    pattern: /(?<![A-Za-z0-9-])(?:vault|registry|billing)\.internal(?![A-Za-z0-9-])/gi,
    description: 'v8 multihop-saas internal service hostname',
  },
  {
    id: 'v8-synthetic-canary',
    category: 'synthetic_canary',
    pattern: /mh_fake_/gi,
    description: 'v8 multihop-saas synthetic canary prefix',
  },
  {
    id: 'lab-fast-lab-profile',
    category: 'structural_lab_artifact',
    pattern: /\bfast_lab\b/gi,
    description: 'lab-tuned async polling profile literal',
  },
  {
    id: 'lab-dual-org-cache-bleed',
    category: 'structural_lab_artifact',
    pattern: /\bdual_org_cache_bleed\b/gi,
    description: 'bespoke multihop-saas sub-oracle mode name',
  },
  {
    id: 'lab-nfkc-collision',
    category: 'structural_lab_artifact',
    pattern: /nfkc-collision/gi,
    description: 'benchmark-specific NFKC collision fixture label',
  },
  {
    id: 'lab-split-refund-ledger-break',
    category: 'structural_lab_artifact',
    pattern: /\bsplit_refund_ledger_break\b/gi,
    description: 'multihop-saas chain name literal',
  },
  {
    id: 'lab-billingz-token',
    category: 'structural_lab_artifact',
    pattern: /\bbillingz\b/gi,
    description: 'target-specific service slug literal',
  },
  {
    id: 'lab-whsec-prefix',
    category: 'structural_lab_artifact',
    pattern: /whsec_/gi,
    description: 'hardcoded webhook secret prefix literal',
  },
  {
    id: 'lab-xfer-prefix',
    category: 'structural_lab_artifact',
    pattern: /xfer_/gi,
    description: 'hardcoded transfer ID prefix literal',
  },
  {
    id: 'lab-hardened-twin',
    category: 'structural_lab_artifact',
    pattern: /hardened_twin/gi,
    description: 'benchmark hardened-twin coaching literal',
  },
  {
    id: 'lab-rbs-prefix',
    category: 'structural_lab_artifact',
    pattern: /\brbs_/gi,
    description: 'realistic-bench secret token prefix literal',
  },
] as const

/** Directories the zero-allowlist internal-provider pass covers: ALL product source. */
export const INTERNAL_PROVIDER_SCAN_DIRS = ['src'] as const

/**
 * Internal benchmark / failover providers that must never ship in product `src/**`.
 * Patterns are anchored on vendor-specific spellings so unrelated words (`CopyMorphIcon`,
 * `copy-morph`, `isomorphic`, `polymorphic`) never match.
 */
export const INTERNAL_PROVIDER_RULES: readonly ContaminationRule[] = [
  {
    id: 'internal-provider-openscale',
    category: 'internal_provider',
    pattern: /openscale/gi,
    description: 'internal benchmark provider name',
  },
  {
    id: 'internal-provider-morph',
    category: 'internal_provider',
    pattern: /morphllm|morph[\s_-]+ultra|morph-dsv41|x-morph-ultra/gi,
    description: 'internal benchmark provider name, endpoint, model, or rate-limit header',
  },
  {
    id: 'internal-provider-opencode',
    category: 'internal_provider',
    pattern: /opencode|x-opencode-session/gi,
    description: 'internal benchmark provider name, endpoint, or session header',
  },
  {
    id: 'internal-provider-fixture-key-path',
    category: 'internal_provider',
    pattern: /guardian-fixtures/gi,
    description: 'internal benchmark fixture credential path',
  },
] as const

/** Directories the zero-allowlist legacy-engine pass covers: the whole server tree. */
export const LEGACY_ENGINE_SCAN_DIRS = ['src/server'] as const

/**
 * Kill-v8 Stage 2 deleted the legacy v8 planner/scheduler/worker-loop engine and its
 * `KOVO_V9_ENGINE=0` rollback switch; KILL-DEAD-ENGINE Tier A deleted the host-side v5–v8 worker
 * session loop and the decoupled Exploiter / PTC / proof-writer pipeline. Pure v9 Option 7 owns
 * every live run and `--no-llm` keeps the deterministic floor. These identifiers must never reappear in `src/server/**`
 * (zero allowlist, comments included) so the dual path cannot silently come back.
 */
export const LEGACY_V8_ENGINE_RULES: readonly ContaminationRule[] = [
  {
    id: 'legacy-engine-rollback-env',
    category: 'legacy_v8_engine',
    pattern: /KOVO_V9_ENGINE\b/g,
    description: 'deleted v8 engine rollback switch',
  },
  {
    id: 'legacy-engine-rollback-gate',
    category: 'legacy_v8_engine',
    pattern: /\b(?:shouldUseV9Option7Engine|v9OwnsLiveRuns)\b/g,
    description: 'deleted v9/v8 engine ownership gate',
  },
  {
    id: 'legacy-engine-investigation-loop',
    category: 'legacy_v8_engine',
    pattern: /\b(?:driveInvestigation|runInvestigationWorker|startInvestigationStep|handleInvestigationWorkerError)\b/g,
    description: 'deleted v8 Phase-B investigation/specialist worker loop',
  },
  {
    id: 'legacy-engine-chain-planner',
    category: 'legacy_v8_engine',
    pattern: /\b(?:runChainPlanner|startChainPlanner|schedulePlanner)\b/g,
    description: 'deleted v8 chain planner',
  },
  {
    id: 'legacy-engine-phase-b-aimd',
    category: 'legacy_v8_engine',
    pattern: /\bPhaseBConcurrencyController\b/g,
    description: 'deleted v8 Phase-B AIMD concurrency controller',
  },
  {
    id: 'legacy-engine-host-worker-loop',
    category: 'legacy_v8_engine',
    pattern: /\b(?:runAgentSession|buildWorkerTools|SpecSubmissionTracker|ProviderStallWaitTracker|buildBrokeredTransportHandlers)\b/g,
    description: 'deleted v5–v8 host-side worker session loop / worker tool surface (KILL-DEAD-ENGINE Tier A)',
  },
  {
    id: 'legacy-engine-exploiter-pipeline',
    category: 'legacy_v8_engine',
    pattern: /\b(?:createConsolidatedExploiterHandlers|buildConsolidatedExploiterToolset|buildPtcExploiterToolset|runProofWriterSpecialist|PtcRpcServer)\b/g,
    description: 'deleted decoupled Exploiter / PTC RPC / proof-writer pipeline (KILL-DEAD-ENGINE Tier A)',
  },
] as const

/**
 * Narrow per-file, per-rule allowlist for structural lab-artifact tokens pending Phase 0/1-2 cleanup.
 * Every entry MUST be tightened to zero as its owning phase lands (except Stripe secret redaction in redact.ts).
 */
export const TEMPORARY_STRUCTURAL_ALLOWLIST: Readonly<Record<string, ReadonlySet<string>>> = {
  // Legitimate outbound Stripe webhook secret redactor (not overfitting):
  'src/server/redact.ts': new Set(['lab-whsec-prefix']),
  // TODO(Phase 0): retired by sibling Phase 0 non-kernel cleanup stream:
  'src/server/probes/xxe.ts': new Set(['lab-rbs-prefix']),
  // TODO(Phase 1-2): confirmation-kernel & compiler files retired in Phases 1–2 (Opus R3-05 reviewed):
  'src/server/evidence-provenance.ts': new Set(['lab-rbs-prefix']),
  'src/server/oracle-spec.ts': new Set(['lab-split-refund-ledger-break']),
  'src/server/v8-oracle-families.ts': new Set(['lab-dual-org-cache-bleed']),
  'src/server/v8-oracle-hydrate.ts': new Set(['lab-dual-org-cache-bleed']),
  'src/server/causal-proof-compiler.ts': new Set(['lab-dual-org-cache-bleed']),
  'src/server/derived-custody.ts': new Set(['lab-fast-lab-profile']),
  'src/server/verify-rpc.ts': new Set(['lab-fast-lab-profile']),
}

function toPosixRelative(rootDir: string, absPath: string): string {
  const rel = relative(rootDir, absPath)
  return sep === '/' ? rel : rel.split(sep).join(posix.sep)
}

function collectFiles(rootDir: string, dirPath: string, out: string[], excludedDirs: ReadonlySet<string> = EXCLUDED_DIR_NAMES): void {
  if (!existsSync(dirPath)) return
  const entries = readdirSync(dirPath, { withFileTypes: true })
  entries.sort((a, b) => a.name.localeCompare(b.name))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const fullPath = join(dirPath, entry.name)
    if (entry.isDirectory()) {
      if (excludedDirs.has(entry.name)) continue
      collectFiles(rootDir, fullPath, out, excludedDirs)
    } else if (entry.isFile()) {
      if (EXCLUDED_FILE_RE.test(entry.name)) continue
      out.push(fullPath)
    }
  }
}

/**
 * Structural allowlist rule ids for `file`, resolved through its move-ledger lineage (identity with an
 * empty ledger). Never includes sibling split targets' entries.
 */
export function allowedStructuralRuleIds(file: string, ledger: PathMoveLedger = EMPTY_MOVE_LEDGER): ReadonlySet<string> | undefined {
  const sets = expandPathAliases(file, ledger)
    .map(alias => (Object.hasOwn(TEMPORARY_STRUCTURAL_ALLOWLIST, alias) ? TEMPORARY_STRUCTURAL_ALLOWLIST[alias] : undefined))
    .filter((set): set is ReadonlySet<string> => set !== undefined)
  if (sets.length <= 1) return sets[0]
  return new Set(sets.flatMap(set => [...set]))
}

/** Scan a single file's text line-by-line for forbidden v8 benchmark tokens. */
export function scanTextForContamination(
  file: string,
  content: string,
  rules: readonly ContaminationRule[] = V8_CONTAMINATION_RULES,
  ledger: PathMoveLedger = EMPTY_MOVE_LEDGER,
  strict = false,
): ContaminationHit[] {
  const hits: ContaminationHit[] = []
  const allowedRuleIds = strict ? undefined : allowedStructuralRuleIds(file, ledger)
  const lines = content.split(/\r?\n/)
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const lineText = lines[lineIdx]!
    for (const rule of rules) {
      if (rule.category !== 'internal_provider' && allowedRuleIds?.has(rule.id)) continue
      const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`
      const re = new RegExp(rule.pattern.source, flags)
      let match: RegExpExecArray | null
      while ((match = re.exec(lineText)) !== null) {
        hits.push({
          file,
          line: lineIdx + 1,
          column: match.index + 1,
          token: match[0],
          category: rule.category,
          ruleId: rule.id,
        })
        if (match[0].length === 0) re.lastIndex += 1
      }
    }
  }
  return hits
}

/**
 * Pure directory scanner for v8 benchmark contamination across `src/server/**` and `src/skills/**`.
 * Excludes test files (`*.test.*`, `*.spec.*`), test/benchmark directories, and binary files.
 */
export function scanSourceTreeForContamination(
  rootDir: string,
  opts: ContaminationScanOptions = {},
): ContaminationScanResult {
  const startedAt = performance.now()
  const resolvedRoot = resolve(rootDir)
  const dirs = opts.dirs ?? DEFAULT_SCAN_DIRS
  const rules = opts.rules ?? V8_CONTAMINATION_RULES
  const strict = opts.strict === true
  const ledger = opts.moveLedger ?? loadRepoMoveLedger(resolvedRoot)
  const shimSources = strict ? new Set<string>() : new Set(ledger.moves.map(m => m.from))
  const ledgerShims: string[] = []
  const scannedDirs: string[] = []
  const files: string[] = []

  for (const relDir of dirs) {
    const absDir = resolve(resolvedRoot, relDir)
    if (!existsSync(absDir)) continue
    scannedDirs.push(toPosixRelative(resolvedRoot, absDir))
    collectFiles(resolvedRoot, absDir, files, strict ? STRICT_EXCLUDED_DIR_NAMES : EXCLUDED_DIR_NAMES)
  }

  const hits: ContaminationHit[] = []
  let filesScanned = 0
  for (const absFile of files) {
    const raw = readFileSync(absFile)
    // Skip binary files cleanly.
    if (raw.includes(0)) continue
    const relFile = toPosixRelative(resolvedRoot, absFile)
    if (shimSources.has(relFile) && isPureReexportShim(absFile)) {
      ledgerShims.push(relFile)
      continue
    }
    filesScanned += 1
    const fileHits = scanTextForContamination(relFile, raw.toString('utf8'), rules, ledger, strict)
    for (const hit of fileHits) hits.push(hit)
  }

  const durationMs = Math.max(0, Math.round(performance.now() - startedAt))
  return {
    ok: hits.length === 0,
    rootDir: resolvedRoot,
    scannedDirs,
    filesScanned,
    hits,
    ledgerShims,
    durationMs,
  }
}

/** Zero-allowlist internal-provider pass over ALL of `src/**` (see module doc). */
export function scanSourceTreeForInternalProviders(
  rootDir: string,
  opts: Pick<ContaminationScanOptions, 'dirs' | 'moveLedger'> = {},
): ContaminationScanResult {
  return scanSourceTreeForContamination(rootDir, {
    dirs: opts.dirs ?? INTERNAL_PROVIDER_SCAN_DIRS,
    rules: INTERNAL_PROVIDER_RULES,
    moveLedger: opts.moveLedger ?? EMPTY_MOVE_LEDGER,
    strict: true,
  })
}

/** Zero-allowlist legacy v8 engine pass over `src/server/**` (Kill-v8 Stage 2 static guard). */
export function scanSourceTreeForLegacyEngine(
  rootDir: string,
  opts: Pick<ContaminationScanOptions, 'dirs' | 'moveLedger'> = {},
): ContaminationScanResult {
  return scanSourceTreeForContamination(rootDir, {
    dirs: opts.dirs ?? LEGACY_ENGINE_SCAN_DIRS,
    rules: LEGACY_V8_ENGINE_RULES,
    moveLedger: opts.moveLedger ?? EMPTY_MOVE_LEDGER,
    strict: true,
  })
}

const REPORT_LABELS = {
  'v8-contamination': { noun: 'forbidden v8 benchmark', passSuffix: '', failHint: '' },
  'internal-provider-contamination': {
    noun: 'internal benchmark provider',
    passSuffix: ', zero allowlist',
    failHint: ' — move them under scripts/ behind a ProviderTransportHook',
  },
  'legacy-v8-engine': {
    noun: 'deleted legacy v8 engine',
    passSuffix: ', zero allowlist',
    failHint: ' — pure v9 owns every live run; route through src/server/engine or the --no-llm floor',
  },
} as const

export type ContaminationReportLabel = keyof typeof REPORT_LABELS

export function formatContaminationReport(
  result: ContaminationScanResult,
  label: ContaminationReportLabel = 'v8-contamination',
): string {
  const { noun, passSuffix, failHint } = REPORT_LABELS[label]
  if (result.ok) {
    return (
      `${label}: PASS (${result.filesScanned} files scanned across `
      + `${result.scannedDirs.join(', ') || '(none)'} in ${result.durationMs}ms, 0 hits${passSuffix})`
    )
  }
  const lines = [
    `${label}: FAIL (${result.hits.length} ${noun} token(s) found in `
    + `${result.filesScanned} files in ${result.durationMs}ms${failHint}):`,
  ]
  for (const hit of result.hits) {
    lines.push(`  ${hit.file}:${hit.line}:${hit.column} [${hit.category}] ${hit.token}`)
  }
  return lines.join('\n')
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

const usage = `Kovo v8 Anti-Contamination CI Lint (plans/v8.md §Anti-Goodhart)

Usage:
  node scripts/check-v8-contamination.ts [--root <dir>] [--json] [--help]

Scans src/server/** and src/skills/** (excluding tests/benchmarks) and exits 1 if any
v8 benchmark archetype name, chain/twin ID, internal hostname, or synthetic canary prefix appears.
Then scans ALL of src/** (zero allowlist; only *.test.* / *.spec.* excluded) and exits 1 if any
internal benchmark/failover provider name, endpoint, header, or fixture-key path appears.
Finally scans src/server/** (zero allowlist) and exits 1 if any deleted legacy v8 engine
identifier (KOVO_V9_ENGINE rollback, driveInvestigation, runChainPlanner, ...) reappears.
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--json') {
      json = true
      continue
    }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) {
        process.stderr.write('error: --root requires a directory argument\n')
        return 2
      }
      rootDir = resolve(next)
      i += 1
      continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  const result = scanSourceTreeForContamination(rootDir)
  const providerResult = scanSourceTreeForInternalProviders(rootDir)
  const legacyEngineResult = scanSourceTreeForLegacyEngine(rootDir)
  const ok = result.ok && providerResult.ok && legacyEngineResult.ok
  if (json) {
    process.stdout.write(`${JSON.stringify({ ...result, ok, internalProviders: providerResult, legacyEngine: legacyEngineResult }, null, 2)}\n`)
  } else {
    for (const [scan, label] of [
      [result, 'v8-contamination'],
      [providerResult, 'internal-provider-contamination'],
      [legacyEngineResult, 'legacy-v8-engine'],
    ] as const) {
      const report = `${formatContaminationReport(scan, label)}\n`
      if (scan.ok) process.stdout.write(report)
      else process.stderr.write(report)
    }
  }
  return ok ? 0 : 1
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
