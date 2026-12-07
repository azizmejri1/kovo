/**
 * Gate A of the two-gate, noise-immune Exploit Blueprint admission (Gate B is the 1-turn Flash skeptic in
 * `code-auditor-skeptic.ts`). Deterministic, allocation-light, no I/O (< 1 ms per candidate):
 *
 *   1. Read-anchor: the blueprint's `sinkFile` must be a repo-relative path inside `repoDir` that the auditor actually
 *      read this session (`state.readFiles`), and `sinkLine` must fall inside the file's known line count
 *      (`UNREAD_SINK_FILE` / `SINK_OUTSIDE_REPO` / `SINK_LINE_OUT_OF_BOUNDS`).
 *   2. Dead-module filter: the endpoint's live module only ever answered 404 (`DEAD_MODULE`).
 *   3. Wire auto-enrichment: a captured live exchange for `(method, endpoint)` stamps its `captureId`.
 *   4. Root-cause saturation: at most `maxUnconfirmedPerRootCause` unconfirmed blueprints per `(sinkFile, vulnClass)`
 *      (`ROOT_CAUSE_SATURATED`); a live confirmation releases its slot.
 *   5. Clean-twin damper: a `(sinkFile, vulnClass)` the live hunter already refuted (`RefutedBlueprintPattern`) is
 *      rejected `ROOT_CAUSE_REFUTED` unless the auditor cites a NEW `guardFile` or `evidenceKind`.
 *
 * Gate A never decides a finding; it only bounds which leads the live hunters spend permits on.
 */
import { isAbsolute, relative, resolve } from 'node:path'
import { CODE_AUDITOR_POOL_BOUNDS } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { BlueprintVerificationOutcome } from './swarm-wind-down.ts'

/** Structural Exploit Blueprint candidate (`SwarmExploitBlueprint` plus the auditor's evidence citations). */
export interface BlueprintCandidate {
  readonly vulnClass: string
  readonly origin: string
  readonly method: string
  readonly endpoint: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly guardFile?: string
  readonly evidenceKind?: string
  readonly captureId?: string
  readonly emittedBy: string
}

/** A blueprint pattern the live hunter refuted on the clean twin / live target (damps re-emission of the root cause). */
export interface RefutedBlueprintPattern {
  readonly sinkFile: string
  readonly vulnClass: string
  readonly guardFile?: string
  readonly evidenceKind?: string
  readonly reason?: string
}

/** A guard's host-extracted contract (what it enforces), rendered into mission kickoffs and swept by Tier D. */
export interface GuardContract {
  readonly guardSymbol: string
  readonly file: string
  readonly line?: number
  readonly summary: string
  /** A confirmed finding traced through this guard (flawed contract): Tier-D variant sweeps target its callers. */
  readonly flawed?: boolean
}

export type BlueprintGateAReason =
  | 'UNREAD_SINK_FILE'
  | 'SINK_OUTSIDE_REPO'
  | 'SINK_LINE_OUT_OF_BOUNDS'
  | 'DEAD_MODULE'
  | 'ROOT_CAUSE_SATURATED'
  | 'ROOT_CAUSE_REFUTED'

export type BlueprintGateAResult =
  | {
      readonly admitted: true
      readonly blueprint: BlueprintCandidate
      readonly rootCauseKey: string
      readonly enriched: boolean
    }
  | { readonly admitted: false; readonly reason: BlueprintGateAReason; readonly detail: string }

export interface BlueprintGateAState {
  readonly repoDir: string
  /** Repo-relative paths the auditor read this session (leading `./` tolerated). */
  readonly readFiles: ReadonlySet<string>
  /** Known line counts of read files (absent = line bounds unchecked beyond `>= 1`). */
  readonly fileLineCounts?: ReadonlyMap<string, number>
  /** `swarmModuleIsDead` bound to the run's observations. */
  readonly isDeadEndpoint?: (origin: string, endpoint: string) => boolean
  /** Captured live wire for `(method, endpoint)` (`CapturedWireVault` lookup). */
  readonly captureFor?: (method: string, endpoint: string) => string | undefined
  readonly ledger: BlueprintGateLedger
}

/** Per-root-cause slot bound (noise immunity: one root cause cannot flood the hunter queue); registered budget. */
const BLUEPRINT_GATE_BOUNDS = Object.freeze({
  maxUnconfirmedPerRootCause: CODE_AUDITOR_POOL_BOUNDS.maxBlueprintsPerRootCause,
})

/** Normalize a repo-relative sink path; `undefined` when it escapes `repoDir`. */
function normalizeSinkPath(repoDir: string, raw: string): string | undefined {
  const trimmed = raw.trim().replaceAll('\\', '/')
  if (!trimmed) return undefined
  const root = resolve(repoDir)
  const full = isAbsolute(trimmed) ? resolve(trimmed) : resolve(root, trimmed)
  const rel = relative(root, full).replaceAll('\\', '/')
  if (!rel || rel === '..' || rel.startsWith('../') || isAbsolute(rel)) return undefined
  return rel
}

const blueprintRootCauseKey = (sinkFile: string, vulnClass: string): string =>
  `${sinkFile}|${vulnClass.trim().toLowerCase()}`

/**
 * Run-scoped saturation + refutation memory: lives on the run's `SwarmBlackboard` (`blueprintGate`), shared by every
 * mission worker (admission) and the swarm coordinator (each blueprint hunter's verdict via `noteOutcome`).
 */
export class BlueprintGateLedger {
  private readonly unconfirmed = new Map<string, number>()
  private readonly refuted = new Map<string, RefutedBlueprintPattern[]>()
  /** Enqueued `bp/*` claim key -> its admitted root cause + pattern, until a hunter verdict settles it. */
  private readonly units = new Map<
    string,
    { readonly rootCauseKey: string; readonly pattern: RefutedBlueprintPattern }
  >()

  constructor(refuted: readonly RefutedBlueprintPattern[] = []) {
    for (const p of refuted) this.noteRefuted(p)
  }

  unconfirmedCount(rootCauseKey: string): number {
    return this.unconfirmed.get(rootCauseKey) ?? 0
  }

  noteAdmitted(rootCauseKey: string): void {
    this.unconfirmed.set(rootCauseKey, this.unconfirmedCount(rootCauseKey) + 1)
  }

  /** A live confirmation (or a terminal refutation) releases one saturation slot. */
  noteResolved(rootCauseKey: string): void {
    const n = this.unconfirmedCount(rootCauseKey)
    if (n <= 1) this.unconfirmed.delete(rootCauseKey)
    else this.unconfirmed.set(rootCauseKey, n - 1)
  }

  noteRefuted(pattern: RefutedBlueprintPattern): void {
    const key = blueprintRootCauseKey(pattern.sinkFile, pattern.vulnClass)
    const list = this.refuted.get(key) ?? []
    list.push(pattern)
    this.refuted.set(key, list)
  }

  /** Bind an enqueued blueprint unit to the root cause Gate A admitted it under (settled by `noteOutcome`). */
  bindUnit(claimKey: string, rootCauseKey: string, pattern: RefutedBlueprintPattern): void {
    this.units.set(claimKey, { rootCauseKey, pattern })
  }

  /** A blueprint hunter settled: a confirmation or a live refutation releases the slot; a refutation damps it. */
  noteOutcome(claimKey: string, outcome: BlueprintVerificationOutcome): void {
    const unit = this.units.get(claimKey)
    if (!unit || outcome === 'inconclusive') return
    this.units.delete(claimKey)
    this.noteResolved(unit.rootCauseKey)
    if (outcome === 'refuted') this.noteRefuted({ ...unit.pattern, reason: 'live_refuted' })
  }

  refutedPatterns(): RefutedBlueprintPattern[] {
    return [...this.refuted.values()].flat()
  }

  /** Refuted pattern this candidate repeats (same root cause, no new guard file / evidence kind). */
  damping(rootCauseKey: string, c: BlueprintCandidate): RefutedBlueprintPattern | undefined {
    const prior = this.refuted.get(rootCauseKey)
    if (!prior) return undefined
    const citesNew = (
      cited: string | undefined,
      seen: (p: RefutedBlueprintPattern) => string | undefined,
    ) => Boolean(cited?.trim()) && !prior.some(p => seen(p) === cited?.trim())
    if (citesNew(c.guardFile, p => p.guardFile) || citesNew(c.evidenceKind, p => p.evidenceKind))
      return undefined
    return prior[0]
  }
}

const reject = (reason: BlueprintGateAReason, detail: string): BlueprintGateAResult => ({
  admitted: false,
  reason,
  detail,
})

/** Gate A: deterministic admission of one blueprint candidate (records the admission in the ledger). */
export function admitBlueprintGateA(
  candidate: BlueprintCandidate,
  state: BlueprintGateAState,
): BlueprintGateAResult {
  const sinkFile = normalizeSinkPath(state.repoDir, candidate.sinkFile)
  if (!sinkFile)
    return reject('SINK_OUTSIDE_REPO', 'sinkFile resolves outside the mounted repository')
  const wasRead = state.readFiles.has(sinkFile) || state.readFiles.has(`./${sinkFile}`)
  if (!wasRead) {
    return reject(
      'UNREAD_SINK_FILE',
      `read ${sinkFile} with read_source before emitting a blueprint on it`,
    )
  }
  const line = candidate.sinkLine
  const total = state.fileLineCounts?.get(sinkFile)
  if (
    line !== undefined &&
    (!Number.isInteger(line) || line < 1 || (total !== undefined && line > total))
  ) {
    return reject(
      'SINK_LINE_OUT_OF_BOUNDS',
      `sinkLine ${line} is outside ${sinkFile} (1..${total ?? '?'})`,
    )
  }
  if (state.isDeadEndpoint?.(candidate.origin, candidate.endpoint)) {
    return reject('DEAD_MODULE', 'every live observation of this endpoint module answered 404')
  }
  const rootCauseKey = blueprintRootCauseKey(sinkFile, candidate.vulnClass)
  const refuted = state.ledger.damping(rootCauseKey, candidate)
  if (refuted) {
    return reject(
      'ROOT_CAUSE_REFUTED',
      'this root cause was refuted live; cite a new guardFile or evidenceKind to re-open it',
    )
  }
  const unconfirmed = state.ledger.unconfirmedCount(rootCauseKey)
  if (unconfirmed >= BLUEPRINT_GATE_BOUNDS.maxUnconfirmedPerRootCause) {
    return reject(
      'ROOT_CAUSE_SATURATED',
      `${unconfirmed} unconfirmed blueprints already target this root cause; wait for a live verdict`,
    )
  }
  const captureId =
    candidate.captureId ?? state.captureFor?.(candidate.method.toUpperCase(), candidate.endpoint)
  const enriched = !candidate.captureId && captureId !== undefined
  state.ledger.noteAdmitted(rootCauseKey)
  return {
    admitted: true,
    rootCauseKey,
    enriched,
    blueprint: { ...candidate, sinkFile, ...(captureId ? { captureId } : {}) },
  }
}
