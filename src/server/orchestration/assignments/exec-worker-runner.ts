import { type CheckCoverage } from '../../../domain.ts'
import { ExecServiceModule, type ExecCoreServices } from '../exec-exchange.ts'
import type { PersonaSessionClone } from '../../boundary/auth/persona-auth.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { Assignment, Run } from '../../store.ts'

export interface ExecProofObligationCounts {
  probedRoutes: number
  coveredRoutes: number
  gapRoutes: number
  demandedRoutes: number
  dischargedByGap: number
}

export interface ExecGapValidationCounts {
  accepted: number
  rejected: number
  byCode: Record<string, { accepted: number; rejected: number }>
}

export interface ExecWorkerHost extends ExecCoreServices {
  workerSessionClones: Map<string, Array<{ handle: string; clone: PersonaSessionClone }>>
}

/** Terminal assignment handoff (result artifact, status, persona-clone disposal, worker message + event). */
export class ExecWorkerRunner extends ExecServiceModule<ExecWorkerHost> {
  completeWorker(
    worker: Assignment,
    run: Run,
    summary: string,
    artifactIds: string[],
    checks?: CheckCoverage[],
    secrets: readonly NamedSecret[] = [],
  ) {
    const outcome = redact(summary, secrets)
    const result = this.storage.addArtifact(run, worker, 'handoff', 'result.md', [
      '# Result', '', outcome, '', 'Evidence: ' + artifactIds.join(', '),
    ].join('\n'), 'result', secrets)
    this.storage.updateWorker(worker.id, { status: 'complete', lease: null, leaseExpiresAt: null, outcome, checks })
    const trackedClones = this.host.workerSessionClones.get(worker.id)
    if (trackedClones) {
      for (const entry of trackedClones) entry.clone.dispose()
      this.host.workerSessionClones.delete(worker.id)
    }
    this.storage.message(run.id, worker.id, 'worker', outcome, undefined, [...artifactIds, result.id], secrets)
    this.storage.event(run.id, 'worker.complete', worker.title + ' completed.', {
      assignmentId: worker.id, artifactId: artifactIds[0] ?? result.id,
    })
  }
}
