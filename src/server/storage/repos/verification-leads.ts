/**
 * C19 unverified verification leads: the dedicated, finding-free store for candidates the confirmation kernel did not
 * (yet) confirm. Leads never carry severity, a replay spec, or a verification tier, and never inflate
 * `findingCount` / `confirmedCount`. Exposed on the `Store` facade (`upsertVerificationLead`, ...).
 *
 * Identity: one row per `(runId, origin, operationKey, vulnClass, oracle)`; a repeat upsert merges exchange ids and
 * evidence, bumps `attemptCount`, and keeps the operator disposition. A confirmed finding on the same
 * `(runId, origin, operationKey)` supersedes every open lead there (`FindingSink.confirm`).
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, asc, eq, inArray, isNull, sql } from 'drizzle-orm'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { canonicalizeLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { verificationLeads } from '../schema.ts'
import { InvariantError } from '../store-session.ts'
import type { StoreDb } from '../store-session-types.ts'

export const verificationLeadDispositions = ['open', 'dismissed', 'reverify_requested'] as const
export type VerificationLeadDisposition = (typeof verificationLeadDispositions)[number]

/** Local structural lead shape (unified with `src/lead.ts` in Wave 1). */
export interface StoredVerificationLead {
  readonly id: string
  readonly runId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly vulnClass: string
  readonly oracle: string
  readonly rejectCode: string | null
  readonly admitClass: string | null
  readonly missingFact: string | null
  readonly witnessKind: string | null
  readonly kisSnapshotId: string | null
  readonly exchangeIds: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
  readonly attemptCount: number
  readonly supersededByFindingId: string | null
  readonly operatorDisposition: VerificationLeadDisposition
  readonly operatorNote: string | null
  readonly createdAt: number
  readonly updatedAt: number
}

export interface VerificationLeadInput {
  readonly runId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly vulnClass: string
  readonly oracle: string
  readonly rejectCode?: string | null
  readonly admitClass?: string | null
  readonly missingFact?: string | null
  readonly witnessKind?: string | null
  readonly kisSnapshotId?: string | null
  readonly exchangeIds?: readonly string[]
  readonly evidence?: Readonly<Record<string, unknown>>
}

export interface VerificationLeadListOptions {
  /** Include leads superseded by a confirmed finding (default: false). */
  readonly includeSuperseded?: boolean
  readonly disposition?: VerificationLeadDisposition
}

type LeadRow = typeof verificationLeads.$inferSelect

const isDisposition = (value: string): value is VerificationLeadDisposition =>
  (verificationLeadDispositions as readonly string[]).includes(value)

function assertDisposition(value: string, leadId: string): VerificationLeadDisposition {
  if (isDisposition(value)) return value
  throw new InvariantError(
    'invariant.verification_lead_disposition',
    `Lead ${leadId} has unknown operator disposition "${value}".`,
  )
}

const parseJson = <T>(text: string, column: string, id: string): T => {
  try {
    return JSON.parse(text) as T
  } catch (error) {
    throw new InvariantError(
      'invariant.verification_lead_json',
      `verification_leads.${column} of lead ${id} is not valid JSON: ${(error as Error).message}`,
    )
  }
}

function fromRow(row: LeadRow): StoredVerificationLead {
  const { exchangeIdsJson, evidenceJson, ...rest } = row
  return {
    ...rest,
    exchangeIds: parseJson<string[]>(exchangeIdsJson, 'exchange_ids_json', row.id),
    evidence: parseJson<Record<string, unknown>>(evidenceJson, 'evidence_json', row.id),
    operatorDisposition: assertDisposition(row.operatorDisposition, row.id),
  }
}

export class VerificationLeadsRepository {
  /** The owning facade; `db` / `client` are read per query so a replaced handle is always honoured. */
  private readonly source: { readonly db: StoreDb; readonly client: DatabaseSync }

  constructor(source: { readonly db: StoreDb; readonly client: DatabaseSync }) {
    this.source = source
  }

  private get db(): StoreDb {
    return this.source.db
  }

  private byIdentity(input: VerificationLeadInput): LeadRow | undefined {
    const t = verificationLeads
    return this.db
      .select()
      .from(t)
      .where(
        and(
          eq(t.runId, input.runId),
          eq(t.origin, normalizeOrigin(input.origin)),
          eq(t.operationKey, input.operationKey),
          eq(t.vulnClass, input.vulnClass),
          eq(t.oracle, input.oracle),
        ),
      )
      .get()
  }

  /** Insert a lead, or merge a repeat attempt into the existing `(run, origin, operation, class, oracle)` row. */
  upsertVerificationLead(input: VerificationLeadInput): StoredVerificationLead {
    for (const key of ['runId', 'origin', 'operationKey', 'vulnClass', 'oracle'] as const) {
      if (!input[key]?.trim()) {
        throw new InvariantError('invariant.verification_lead_identity', `Lead ${key} is required.`)
      }
    }
    const now = Date.now()
    const existing = this.byIdentity(input)
    const facts = {
      method: input.method.toUpperCase(),
      pathTemplate: input.pathTemplate,
      ...(input.rejectCode !== undefined ? { rejectCode: input.rejectCode } : {}),
      ...(input.admitClass !== undefined ? { admitClass: input.admitClass } : {}),
      ...(input.missingFact !== undefined ? { missingFact: input.missingFact } : {}),
      ...(input.witnessKind !== undefined ? { witnessKind: input.witnessKind } : {}),
      ...(input.kisSnapshotId !== undefined ? { kisSnapshotId: input.kisSnapshotId } : {}),
    }
    if (!existing) {
      this.db
        .insert(verificationLeads)
        .values({
          id: randomUUID(),
          runId: input.runId,
          origin: normalizeOrigin(input.origin),
          operationKey: input.operationKey,
          vulnClass: input.vulnClass,
          oracle: input.oracle,
          ...facts,
          exchangeIdsJson: JSON.stringify([...new Set(input.exchangeIds ?? [])]),
          evidenceJson: JSON.stringify(input.evidence ?? {}),
          attemptCount: 1,
          operatorDisposition: 'open',
          createdAt: now,
          updatedAt: now,
        })
        .run()
    } else {
      // A repeat attempt merges exchanges/evidence and keeps the operator disposition (never reopens a triaged lead).
      const prior = fromRow(existing)
      this.db
        .update(verificationLeads)
        .set({
          ...facts,
          exchangeIdsJson: JSON.stringify([
            ...new Set([...prior.exchangeIds, ...(input.exchangeIds ?? [])]),
          ]),
          evidenceJson: JSON.stringify({ ...prior.evidence, ...input.evidence }),
          attemptCount: sql`${verificationLeads.attemptCount} + 1`,
          updatedAt: now,
        })
        .where(eq(verificationLeads.id, existing.id))
        .run()
    }
    return fromRow(this.byIdentity(input)!)
  }

  /** Leads of one run, oldest first; superseded leads only when `includeSuperseded`. */
  listVerificationLeadsForRun(
    runId: string,
    options: VerificationLeadListOptions = {},
  ): StoredVerificationLead[] {
    const t = verificationLeads
    return this.db
      .select()
      .from(t)
      .where(
        and(
          eq(t.runId, runId),
          options.includeSuperseded ? undefined : isNull(t.supersededByFindingId),
          options.disposition ? eq(t.operatorDisposition, options.disposition) : undefined,
        ),
      )
      .orderBy(asc(t.createdAt), asc(t.id))
      .all()
      .map(fromRow)
  }

  /** Count of live (non-superseded, non-dismissed) leads for one run (the same SQL the run rollups use). */
  countVerificationLeadsForRun(runId: string): number {
    return FindingCodec.countLiveLeadsByRunIds(this.source.client, [runId]).get(runId) ?? 0
  }

  /**
   * Mark every not-yet-superseded lead on `(runId, origin, operationKey)` superseded by `findingId`; returns the count.
   * BH16-04: matches the key as given AND its canonical lead form (`{orgId}` / `:orgId` -> `:id`, protocol `#<opId>`
   * kept), so a minted finding key supersedes leads saved by the rejection tap. A multiplexed key never matches an
   * opId-less or different-opId row on the same transport.
   */
  supersedeVerificationLeadByOperation(
    runId: string,
    origin: string,
    operationKey: string,
    findingId: string,
  ): number {
    if (!findingId.trim()) {
      throw new InvariantError(
        'invariant.verification_lead_supersede',
        'Superseding finding id is required.',
      )
    }
    const t = verificationLeads
    return this.db
      .update(t)
      .set({ supersededByFindingId: findingId, updatedAt: Date.now() })
      .where(
        and(
          eq(t.runId, runId),
          eq(t.origin, normalizeOrigin(origin)),
          inArray(t.operationKey, [
            ...new Set([operationKey, canonicalizeLeadOperationKey(operationKey)]),
          ]),
          isNull(t.supersededByFindingId),
        ),
      )
      .returning({ id: t.id })
      .all().length
  }

  /** Operator triage of one lead (`open` / `dismissed` / `reverify_requested`). */
  setVerificationLeadDisposition(
    runId: string,
    leadId: string,
    disposition: VerificationLeadDisposition,
    note?: string | null,
  ): StoredVerificationLead {
    const t = verificationLeads
    const row = this.db
      .update(t)
      .set({
        operatorDisposition: assertDisposition(disposition, leadId),
        operatorNote: note ?? null,
        updatedAt: Date.now(),
      })
      .where(and(eq(t.runId, runId), eq(t.id, leadId)))
      .returning()
      .get()
    if (!row) throw new Error('Verification lead not found.')
    return fromRow(row)
  }
}
