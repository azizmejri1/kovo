/**
 * C30 Gate-A wiring for streamed Exploit Blueprints (split from `swarm-coordinator.ts`). Every `bp/*` unit a Code
 * Auditor this coordinator launched streams onto the board passes `admitBlueprintGateA` BEFORE it is queued for a hunter
 * slot: read-anchor (the emitting auditor actually read the sink file through its source executor), dead-module filter
 * (all-404 live observations), per-root-cause saturation, and the clean-twin refutation damper. The run-scoped
 * `BlueprintGateLedger` lives on the board (`SwarmBlackboard.blueprintGate`); every finished blueprint hunter feeds its
 * verdict back (`noteOutcome`): a confirmation releases the root-cause slot, a live refutation releases it and records
 * the refuted pattern. Never silent: each rejection emits `SWARM_BLUEPRINT_GATE_REJECTED_EVENT`; a blueprint from an
 * emitter this coordinator never launched (no read ledger) is admitted with `SWARM_BLUEPRINT_GATE_UNTRACKED_EVENT`.
 */
import { resolve, sep } from 'node:path'
import {
  routeModuleOf,
  swarmModuleIsDead,
  type SwarmBlackboard,
  type SwarmExploitBlueprint,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import { admitBlueprintGateA, type RefutedBlueprintPattern } from './swarm-blueprint-gate.ts'
import type { BlueprintVerificationOutcome } from './swarm-wind-down.ts'
import type { SwarmToolExecutor } from './swarm-worker.ts'
import { READ_SOURCE_TOOL } from './tools/registry.ts'

export const SWARM_BLUEPRINT_GATE_REJECTED_EVENT = 'swarm.blueprint_gate.rejected'
export const SWARM_BLUEPRINT_GATE_UNTRACKED_EVENT = 'swarm.blueprint_gate.untracked_emitter'

/** Neutral containment root: sink and read paths are compared repo-relative (the gate never touches the disk). */
const GATE_ROOT = resolve(sep)

const normRead = (raw: string): string =>
  raw
    .trim()
    .replaceAll('\\', '/')
    .replace(/^\.?\/+/, '')

interface AdmittedBlueprint {
  readonly rootCauseKey: string
  readonly pattern: RefutedBlueprintPattern
}

export class SwarmBlueprintGateA {
  /** Emitting auditor -> repo files it read through its source executor. */
  private readonly reads = new Map<string, Set<string>>()
  private readonly admitted = new Map<string, AdmittedBlueprint>()
  private readonly board: SwarmBlackboard
  private readonly emit: (kind: string, detail: Record<string, unknown>) => void

  constructor(
    board: SwarmBlackboard,
    emit: (kind: string, detail: Record<string, unknown>) => void,
  ) {
    this.board = board
    this.emit = emit
  }

  /** Wrap one auditor's source executor so every file it actually reads anchors its blueprints. */
  trackAuditor(workerId: string, base: SwarmToolExecutor): SwarmToolExecutor {
    const files = this.reads.get(workerId) ?? new Set<string>()
    this.reads.set(workerId, files)
    return (id, action) => {
      const raw = action.tool === READ_SOURCE_TOOL.name ? (action.path ?? action.file) : undefined
      if (typeof raw === 'string' && normRead(raw)) files.add(normRead(raw))
      return base(id, action)
    }
  }

  /** The read path a sink cites: exact, else the read file it is a path suffix of (or that is a suffix of it). */
  private anchorOf(files: ReadonlySet<string>, sinkFile: string): string {
    const f = normRead(sinkFile)
    if (files.has(f)) return f
    for (const r of files) if (r.endsWith(`/${f}`) || f.endsWith(`/${r}`)) return r
    return sinkFile
  }

  /** Gate A for one streamed blueprint unit; `true` = queue it for a hunter slot. */
  admit(unit: SwarmWorkUnit, blueprint: SwarmExploitBlueprint): boolean {
    const files = this.reads.get(blueprint.emittedBy)
    if (!files) {
      this.emit(SWARM_BLUEPRINT_GATE_UNTRACKED_EVENT, { module: unit.module })
      return true
    }
    const sinkFile = this.anchorOf(files, blueprint.sinkFile)
    const res = admitBlueprintGateA(
      { ...blueprint, sinkFile },
      {
        repoDir: GATE_ROOT,
        readFiles: files,
        isDeadEndpoint: (origin, endpoint) =>
          swarmModuleIsDead(this.board.observationsFor(origin), origin, routeModuleOf(endpoint)),
        ledger: this.board.blueprintGate,
      },
    )
    if (!res.admitted) {
      const { vulnClass, emittedBy: workerId } = blueprint
      this.emit(SWARM_BLUEPRINT_GATE_REJECTED_EVENT, {
        workerId,
        module: unit.module,
        vulnClass,
        reason: res.reason,
      })
      return false
    }
    const { guardFile, evidenceKind } = res.blueprint
    this.admitted.set(unit.claimKey, {
      rootCauseKey: res.rootCauseKey,
      pattern: {
        sinkFile: res.blueprint.sinkFile,
        vulnClass: blueprint.vulnClass,
        ...(guardFile ? { guardFile } : {}),
        ...(evidenceKind ? { evidenceKind } : {}),
      },
    })
    return true
  }

  /** A launched blueprint hunter settled: confirmation / live refutation release the root-cause slot. */
  noteOutcome(claimKey: string, outcome: BlueprintVerificationOutcome): void {
    const entry = this.admitted.get(claimKey)
    if (!entry || outcome === 'inconclusive') return
    this.admitted.delete(claimKey)
    const ledger = this.board.blueprintGate
    ledger.noteResolved(entry.rootCauseKey)
    if (outcome === 'refuted') ledger.noteRefuted({ ...entry.pattern, reason: 'live_refuted' })
  }
}
