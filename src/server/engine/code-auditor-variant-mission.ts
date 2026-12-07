/**
 * Tier-D variant-sweep mission minter. When the live kernel confirms a finding through a vulnerable helper, or a
 * `GuardContract` is shown flawed, every OTHER call site of that helper / guard (cross-controller, cross-package) is
 * a likely variant. `CodeGraphPort.findCallers` resolves them structurally; each call site becomes a mission target
 * (bound to the operations the route IR declares in that file), packed `opsPerMission` at a time into high-priority
 * Tier-D missions (at most `CODE_AUDITOR_POOL_BOUNDS.maxVariantMissionsPerSeed`; the rest is reported as overflow).
 * Mints are deduped run-wide by `(sinkFile | guardSymbol, vulnClass)` through the caller-owned `minted` set.
 */
import { CODE_AUDITOR_POOL_BOUNDS } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CodeGraphPort } from '../discovery/graph/code-graph-port.ts'
import {
  CODE_AUDITOR_MISSION_BOUNDS,
  codeAuditorMissionPriority,
  posixRepoPath,
  type CamStaticSurface,
  type CodeAuditorMission,
  type CodeAuditorMissionTarget,
} from './code-auditor-missions.ts'
import type { GuardContract } from './swarm-blueprint-gate.ts'
import { isMutatingOperationVerb } from './swarm-route-shape.ts'

/** A confirmed finding's vulnerable helper (the symbol the sink sits in or the trace passed through). */
export interface VariantSeedFinding {
  readonly kind: 'finding'
  readonly vulnClass: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly helperSymbol: string
}

export interface VariantSeedGuard {
  readonly kind: 'guard_contract'
  readonly vulnClass: string
  readonly contract: GuardContract
}

export type VariantSeed = VariantSeedFinding | VariantSeedGuard

export interface VariantMissionResult {
  /** One Tier-D mission per `opsPerMission` call sites (empty when nothing was minted). */
  readonly missions: readonly CodeAuditorMission[]
  readonly dedupeKey: string
  /** Call sites beyond `maxVariantMissionsPerSeed` missions (reported as truncation, never silently dropped). */
  readonly overflowCallSites: number
  readonly reason?: 'duplicate' | 'no_callers'
}

function variantDedupeKey(seed: VariantSeed): string {
  const anchor =
    seed.kind === 'finding' ? posixRepoPath(seed.sinkFile) : `guard:${seed.contract.guardSymbol}`
  return `${anchor}|${seed.vulnClass.trim().toLowerCase()}`
}

/** Mint (at most once per dedupe key) the Tier-D variant sweep for a confirmed helper or a flawed guard contract. */
export function mintVariantSweepMission(
  seed: VariantSeed,
  staticSurface: Pick<CamStaticSurface, 'routeIr'>,
  codeGraph: Pick<CodeGraphPort, 'findCallers'>,
  minted: Set<string>,
): VariantMissionResult {
  const dedupeKey = variantDedupeKey(seed)
  if (minted.has(dedupeKey))
    return { missions: [], dedupeKey, overflowCallSites: 0, reason: 'duplicate' }
  const symbol = seed.kind === 'finding' ? seed.helperSymbol : seed.contract.guardSymbol
  const origin =
    seed.kind === 'finding'
      ? { file: posixRepoPath(seed.sinkFile), line: seed.sinkLine }
      : { file: posixRepoPath(seed.contract.file), line: seed.contract.line }
  const callers = codeGraph
    .findCallers(symbol)
    .filter(c => !(posixRepoPath(c.file) === origin.file && c.line === origin.line))
  if (callers.length === 0)
    return { missions: [], dedupeKey, overflowCallSites: 0, reason: 'no_callers' }
  minted.add(dedupeKey)

  const opsByFile = new Map<string, CamStaticSurface['routeIr'][number][]>()
  for (const r of staticSurface.routeIr) {
    const file = posixRepoPath(r.handler?.file ?? r.sourceFile)
    opsByFile.set(file, [...(opsByFile.get(file) ?? []), r])
  }
  const targets: CodeAuditorMissionTarget[] = []
  const seenSites = new Set<string>()
  for (const c of [...callers].sort((a, b) =>
    a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line,
  )) {
    const file = posixRepoPath(c.file)
    const siteKey = `${file}:${c.line}`
    if (seenSites.has(siteKey)) continue
    seenSites.add(siteKey)
    const op = opsByFile.get(file)?.[0]
    targets.push({
      kind: 'operation',
      key: `variant:${siteKey}`,
      file,
      line: c.line,
      ...(op ? { method: op.method.toUpperCase(), pathTemplate: op.pathTemplate } : {}),
      ...(op ? { mutating: isMutatingOperationVerb(op.method) } : {}),
      note: `calls ${symbol}${c.caller ? ` from ${c.caller}` : ''} (variant of ${seed.vulnClass})`,
    })
  }
  const per = CODE_AUDITOR_MISSION_BOUNDS.opsPerMission
  const chunks = Math.min(
    Math.ceil(targets.length / per),
    CODE_AUDITOR_POOL_BOUNDS.maxVariantMissionsPerSeed,
  )
  const missions = Array.from({ length: chunks }, (_, i): CodeAuditorMission => {
    const kept = targets.slice(i * per, (i + 1) * per)
    return {
      id: i === 0 ? `D/variant/${dedupeKey}` : `D/variant/${dedupeKey}#${i + 1}`,
      tier: 'D',
      cohort: `variant/${symbol}`,
      priority: codeAuditorMissionPriority('D', kept.length),
      targets: kept,
      files: [...new Set(kept.map(t => t.file!))].sort(),
      lenses:
        seed.kind === 'guard_contract'
          ? ['sibling_guard_diff', 'predicate_disjunction', 'privilege_ceiling']
          : ['global_identifier_write', 'derived_read_scope', 'sibling_guard_diff'],
    }
  })
  return { missions, dedupeKey, overflowCallSites: Math.max(0, targets.length - chunks * per) }
}
