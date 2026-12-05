import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import {
  detectQuarantinedOrigins,
  hasAuthenticatedPersonaForOrigin,
  isLiveNon401HttpStatus,
  reconcileUnavailableOriginSteps,
  type DetectQuarantinedOriginsInput,
  type DetectQuarantinedOriginsResult,
  type QuarantineObservedExchange,
  type QuarantinedOriginRecord,
} from '../assignments/exec-dispatch.ts'
import type { Run } from '../../store.ts'
import { ExecReconPlannerState } from './exec-recon-planner-state.ts'

/** Edge-protected / unreachable origin quarantine layer of the `ExecReconPlanner` class chain (`R4-H-11`, `R4-H-12`). */
export abstract class ExecReconPlannerQuarantine extends ExecReconPlannerState {
  /**
   * Per-origin SQLite evidence reader (`R4-H-11`):
   *  1. Lifetime per-origin live-response summary across ALL `broker_exchanges` rows for the run
   *     (never truncated by a global 240-row window, so busy origin A can never scroll origin B's
   *     earlier live 2xx response out of visibility).
   *  2. Per-origin bounded probe sample (up to 64 recent rows PER origin) joined with `assignments`
   *     so `detectQuarantinedOrigins` can distinguish Phase-0 / host-originated probes from
   *     arbitrary investigation worker traffic and apply `originQuarantineWindowMs`.
   */
  private queryPerOriginQuarantineEvidence(
    runId: string,
    originsToSample: readonly string[],
  ): {
    everLiveOrigins: Set<string>
    everReachableOrigins: Set<string>
    perOriginProbes: QuarantineObservedExchange[]
  } {
    const everLiveOrigins = new Set<string>()
    const everReachableOrigins = new Set<string>()
    const perOriginProbes: QuarantineObservedExchange[] = []
    try {
      const summaryRows = this.storage.client
        .prepare(`
        SELECT origin,
               MAX(CASE WHEN status >= 100 AND status < 600 AND status NOT IN (401, 407) AND (status < 520 OR status > 526) THEN created_at ELSE 0 END) AS lastLiveNon401At,
               MAX(CASE WHEN status >= 100 AND status < 600 AND (status < 520 OR status > 526) THEN created_at ELSE 0 END) AS lastReachableAt
        FROM broker_exchanges
        WHERE run_id = ?
        GROUP BY origin
      `)
        .all(runId) as Array<{ origin: string; lastLiveNon401At: number; lastReachableAt: number }>
      for (const row of summaryRows) {
        if (!row.origin) continue
        if (Number(row.lastLiveNon401At) > 0) {
          everLiveOrigins.add(row.origin)
          everReachableOrigins.add(row.origin)
        } else if (Number(row.lastReachableAt) > 0) {
          everReachableOrigins.add(row.origin)
        }
      }
      if (originsToSample.length > 0) {
        const sampleStmt = this.storage.client.prepare(`
          SELECT be.origin,
                 be.path_and_query AS pathAndQuery,
                 be.status,
                 be.persona_handle AS personaHandle,
                 be.created_at AS createdAt,
                 a.phase AS assignmentPhase
          FROM broker_exchanges be
          LEFT JOIN assignments a ON a.id = be.assignment_id
          WHERE be.run_id = ? AND be.origin = ?
          ORDER BY be.created_at DESC
          LIMIT 64
        `)
        for (const origin of originsToSample) {
          const rows = sampleStmt.all(runId, origin) as Array<{
            origin: string
            pathAndQuery: string
            status: number
            personaHandle: string | null
            createdAt: number | null
            assignmentPhase: string | null
          }>
          for (const row of rows) {
            perOriginProbes.push(row)
          }
        }
      }
    } catch {
      /* best-effort DB read */
    }
    return { everLiveOrigins, everReachableOrigins, perOriginProbes }
  }

  /** Reconcile non-running steps against current quarantined + circuit-open origins (`R4-H-12`). */
  private reconcileOriginUnavailableStepsForRun(
    run: Run,
    quarantinedRecords: ReadonlyMap<string, QuarantinedOriginRecord>,
    approvedOrigins?: ReadonlySet<string>,
  ): void {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const circuitOpenOrigins = new Set<string>()
    for (const origin of scope) {
      if (this.broker.isCircuitOpen(origin)) circuitOpenOrigins.add(origin)
    }
    try {
      reconcileUnavailableOriginSteps({
        storage: this.storage,
        run,
        quarantinedOrigins: quarantinedRecords,
        circuitOpenOrigins,
        activeAssignmentIds: new Set(this.host.active.keys()),
      })
    } catch {
      /* step reconciliation is best-effort inside advisory calls */
    }
  }

  /**
   * Record quarantined hosts (`edge_protected` / `unreachable`) on run state, emit a single
   * structured coverage gap per quarantined origin (idempotent via `(runId, goalRevision, origin, category)`),
   * transition non-running steps via `reconcileUnavailableOriginSteps`, and emit telemetry so
   * planner & dispatch concentrate turn budgets on live origins.
   */
  quarantineOrigins(
    run: Run,
    records: readonly QuarantinedOriginRecord[],
    assignmentId?: string,
  ): QuarantinedOriginRecord[] {
    if (!records.length) return []
    const existingMap =
      this.quarantinedOriginsByRun.get(run.id) ?? new Map<string, QuarantinedOriginRecord>()
    this.quarantinedOriginsByRun.set(run.id, existingMap)
    const gapAssignmentId = assignmentId?.trim() || 'planner:host-quarantine'
    const newlyQuarantined: QuarantinedOriginRecord[] = []
    const now = Date.now()

    for (const rec of records) {
      const origin = rec.origin.trim()
      if (!origin) continue
      const prev = existingMap.get(origin)
      // Preserve an existing `unreachable` diagnosis over a softer `edge_protected` one.
      if (prev && (prev.reason === rec.reason || prev.reason === 'unreachable')) continue
      const stamped: QuarantinedOriginRecord = {
        ...rec,
        origin,
        quarantinedAt: rec.quarantinedAt ?? now,
      }
      existingMap.set(origin, stamped)
      newlyQuarantined.push(stamped)

      const category = stamped.reason === 'edge_protected' ? 'auth-identity' : 'misconfig-exposure'
      const summary =
        stamped.reason === 'edge_protected'
          ? `Host quarantined (edge_protected): ${stamped.detail}. Excluded from unauthenticated investigation steps; supply an authenticated persona for this origin to test behind the edge auth wall.`
          : `Host quarantined (unreachable): ${stamped.detail}. Excluded from investigation queue to concentrate budget on reachable origins.`
      try {
        this.storage.upsertCoverageEntry(run, gapAssignmentId, {
          origin,
          category,
          status: 'needs_follow_up',
          summary,
          proofGapReason: stamped.reason,
        })
      } catch (err) {
        this.noteLifecycleWarning(run.id, 'quarantineOrigins.upsertCoverageEntry', err, {
          origin,
          reason: stamped.reason,
        })
      }
      try {
        this.storage.event(
          run.id,
          'planner.origin_quarantined',
          `Quarantined origin ${origin} (${stamped.reason}): ${stamped.detail}`,
          {
            origin,
            reason: stamped.reason,
            source: stamped.source,
            ...(stamped.observedStatuses?.length
              ? { observedStatuses: stamped.observedStatuses }
              : {}),
            ...(typeof stamped.requestsObserved === 'number'
              ? { requestsObserved: stamped.requestsObserved }
              : {}),
          },
        )
      } catch {
        /* telemetry is best-effort */
      }
    }
    if (newlyQuarantined.length > 0) {
      this.reconcileOriginUnavailableStepsForRun(run, existingMap)
    }
    return newlyQuarantined
  }

  /**
   * Detect and quarantine edge-protected / dead hosts from Phase-0 output + per-origin broker
   * probes, automatically releasing any previously quarantined origin that has since returned a
   * live response, and reconciling queued steps cleanly (`R4-H-11`, `R4-H-12`).
   */
  refreshQuarantinedOriginsFromPhase0(
    run: Run,
    input: {
      approvedOrigins?: ReadonlySet<string>
      edgeProtectedOrigins?: DetectQuarantinedOriginsInput['edgeProtectedOrigins']
      skippedDeadHosts?: DetectQuarantinedOriginsInput['skippedDeadHosts']
      extraExchanges?: DetectQuarantinedOriginsInput['observedExchanges']
      assignmentId?: string
    },
  ): DetectQuarantinedOriginsResult {
    const approvedOrigins = input.approvedOrigins ?? this.host.approvedOriginsSet(run)
    const personas = [
      ...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values(),
    ].map(p => ({ handle: p.handle, originAllowlist: p.originAllowlist }))
    const approvedList = [...approvedOrigins]
    const evidence = this.queryPerOriginQuarantineEvidence(run.id, approvedList)
    const extraWithSource: QuarantineObservedExchange[] = (input.extraExchanges ?? []).map(ex => ({
      ...ex,
      probeSource: ex.probeSource ?? 'phase0',
    }))
    for (const ex of extraWithSource) {
      const origin = (ex.origin ?? '').trim()
      if (!origin) continue
      if (isLiveNon401HttpStatus(ex.status)) {
        evidence.everLiveOrigins.add(origin)
        evidence.everReachableOrigins.add(origin)
      }
    }

    // Release any previously quarantined origin that has now recorded a live response or persona.
    const stored = this.quarantinedOriginsByRun.get(run.id)
    let anyReleased = false
    if (stored) {
      for (const [origin, rec] of [...stored.entries()]) {
        const liveRecovered = evidence.everLiveOrigins.has(origin)
        const personaRecovered =
          rec.reason === 'edge_protected' && hasAuthenticatedPersonaForOrigin(origin, personas)
        if (liveRecovered || personaRecovered) {
          stored.delete(origin)
          anyReleased = true
          try {
            this.storage.event(
              run.id,
              'planner.origin_unquarantined',
              `Released origin ${origin} from ${rec.reason} quarantine (${liveRecovered ? 'live HTTP response observed' : 'authenticated persona available'}).`,
              {
                origin,
                previousReason: rec.reason,
                trigger: liveRecovered ? 'live_response' : 'persona_available',
              },
            )
          } catch {
            /* telemetry is best-effort */
          }
        }
      }
    }

    const combinedExchanges: QuarantineObservedExchange[] = [
      ...evidence.perOriginProbes,
      ...extraWithSource,
    ]
    const detected = detectQuarantinedOrigins({
      approvedOrigins: approvedList,
      edgeProtectedOrigins: input.edgeProtectedOrigins,
      skippedDeadHosts: input.skippedDeadHosts,
      observedExchanges: combinedExchanges,
      personas,
      everLiveOrigins: evidence.everLiveOrigins,
      everReachableOrigins: evidence.everReachableOrigins,
    })
    if (detected.records.length > 0) {
      this.quarantineOrigins(run, detected.records, input.assignmentId)
    } else if (anyReleased && stored) {
      this.reconcileOriginUnavailableStepsForRun(run, stored, approvedOrigins)
    }
    return detected
  }

  /**
   * Return currently quarantined origin records for `run`. Automatically releases BOTH
   * `edge_protected` (when an authenticated persona OR live non-401 response arrives) AND
   * `unreachable` (when a live non-401 response arrives, or a reachable response with an
   * authenticated persona arrives), and samples unexamined origins strictly per origin (`R4-H-11`).
   */
  getQuarantinedOriginRecords(
    run: Run,
    approvedOrigins?: ReadonlySet<string>,
  ): Map<string, QuarantinedOriginRecord> {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const personas = [
      ...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values(),
    ].map(p => ({ handle: p.handle, originAllowlist: p.originAllowlist }))
    const stored = this.quarantinedOriginsByRun.get(run.id)
    const unexamined = [...scope].filter(origin => !stored?.has(origin))
    const evidence = this.queryPerOriginQuarantineEvidence(run.id, unexamined)

    const out = new Map<string, QuarantinedOriginRecord>()
    let anyReleased = false
    if (stored) {
      for (const [origin, rec] of [...stored.entries()]) {
        if (scope.size > 0 && !scope.has(origin)) continue
        const hasLive = evidence.everLiveOrigins.has(origin)
        const hasPersona = hasAuthenticatedPersonaForOrigin(origin, personas)
        const shouldRelease =
          hasLive ||
          (rec.reason === 'edge_protected' && hasPersona) ||
          (rec.reason === 'unreachable' && evidence.everReachableOrigins.has(origin) && hasPersona)
        if (shouldRelease) {
          stored.delete(origin)
          anyReleased = true
          try {
            this.storage.event(
              run.id,
              'planner.origin_unquarantined',
              `Released origin ${origin} from ${rec.reason} quarantine (${hasLive ? 'live HTTP response observed' : 'authenticated persona available'}).`,
              {
                origin,
                previousReason: rec.reason,
                trigger: hasLive ? 'live_response' : 'persona_available',
              },
            )
          } catch {
            /* telemetry is best-effort */
          }
          continue
        }
        out.set(origin, rec)
      }
    }

    // Detect any newly observed per-origin dead/401-wall hosts from host-originated probes
    // (covers resumed runs or direct planner invocations without a preceding Phase-0 baseline capture).
    const sampleableUnexamined = unexamined.filter(origin => !evidence.everLiveOrigins.has(origin))
    if (sampleableUnexamined.length > 0 && evidence.perOriginProbes.length > 0) {
      const detected = detectQuarantinedOrigins({
        approvedOrigins: sampleableUnexamined,
        observedExchanges: evidence.perOriginProbes,
        personas,
        everLiveOrigins: evidence.everLiveOrigins,
        everReachableOrigins: evidence.everReachableOrigins,
      })
      if (detected.records.length > 0) {
        this.quarantineOrigins(run, detected.records)
        const updatedMap = this.quarantinedOriginsByRun.get(run.id)
        for (const rec of detected.records) {
          out.set(rec.origin, updatedMap?.get(rec.origin) ?? rec)
        }
      }
    }

    if (anyReleased) {
      this.reconcileOriginUnavailableStepsForRun(run, out, scope)
    }
    return out
  }

  /**
   * Return currently quarantined origin set for `run`. Delegates to
   * {@link getQuarantinedOriginRecords} so live-response release and per-origin detection stay in
   * one authoritative path.
   */
  getQuarantinedOriginSet(run: Run, approvedOrigins?: ReadonlySet<string>): Set<string> {
    return new Set(this.getQuarantinedOriginRecords(run, approvedOrigins).keys())
  }

  /** Union of currently quarantined origins and circuit-open origins for `run` (`R4-H-12`). */
  unavailableOriginsForRun(run: Run, approvedOrigins?: ReadonlySet<string>): Set<string> {
    const scope = approvedOrigins ?? this.host.approvedOriginsSet(run)
    const unavailable = this.getQuarantinedOriginSet(run, scope)
    for (const origin of scope) {
      if (this.broker.isCircuitOpen(origin)) unavailable.add(origin)
    }
    return unavailable
  }
}
