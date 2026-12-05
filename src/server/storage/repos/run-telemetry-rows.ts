/**
 * Run-scoped telemetry row reads, exposed on the `Store` facade as `store.runTelemetryRows`:
 * the persisted run telemetry `discovery/audit/coverage-gaps.ts` classifies, and the assignment /
 * evidence rows `worker-session-reader.ts` renders into a worker transcript.
 */
import { asc, eq } from 'drizzle-orm'
import {
  assignments,
  brokerExchanges,
  coverageEntries,
  endpoints,
  events,
  evidence,
  facts,
  findings,
} from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'

/** Every persisted telemetry row of one run that coverage-gap classification reads. */
export interface RunCoverageTelemetry {
  exchanges: Array<typeof brokerExchanges.$inferSelect>
  events: Array<typeof events.$inferSelect>
  endpoints: Array<typeof endpoints.$inferSelect>
  coverage: Array<typeof coverageEntries.$inferSelect>
  findings: Array<typeof findings.$inferSelect>
  facts: Array<typeof facts.$inferSelect>
}

export class RunTelemetryRowsRepository {
  /** The owning facade; `db` is read per query so a replaced `store.db` handle is always honoured. */
  private readonly source: { readonly db: StoreDb }

  constructor(source: { readonly db: StoreDb }) {
    this.source = source
  }

  private get db(): StoreDb {
    return this.source.db
  }

  coverageTelemetry(runId: string): RunCoverageTelemetry {
    const { db } = this
    return {
      exchanges: db.select().from(brokerExchanges).where(eq(brokerExchanges.runId, runId)).all(),
      events: db.select().from(events).where(eq(events.runId, runId)).all(),
      endpoints: db.select().from(endpoints).where(eq(endpoints.runId, runId)).all(),
      coverage: db.select().from(coverageEntries).where(eq(coverageEntries.runId, runId)).all(),
      findings: db.select().from(findings).where(eq(findings.runId, runId)).all(),
      facts: db.select().from(facts).where(eq(facts.runId, runId)).all(),
    }
  }

  assignment(assignmentId: string): typeof assignments.$inferSelect | undefined {
    return this.db.select().from(assignments).where(eq(assignments.id, assignmentId)).get()
  }

  /** Evidence rows of one assignment, oldest first. */
  assignmentEvidence(assignmentId: string): Array<typeof evidence.$inferSelect> {
    return this.db
      .select()
      .from(evidence)
      .where(eq(evidence.assignmentId, assignmentId))
      .orderBy(asc(evidence.createdAt))
      .all()
  }
}
