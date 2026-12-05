/**
 * Runs repository, layer 3 of the class chain behind `RunsRepository` (`./runs.ts`): swarm board
 * members/messages.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, gt, inArray } from 'drizzle-orm'
import {
  boardHandlePattern,
  boardSystemHandles,
  canonicalBoardHandles,
  maxBoardBodyLength,
  normalizeBoardHandle,
  specialistProfiles,
  type BoardMemberRole,
  type BoardMemberState,
  type BoardMessageKind,
  type SpecialistProfile,
} from '../../../domain.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import { isProvenanceOriginAllowed } from '../../core/scope/policy.ts'
import { type BoardMemberRow, type BoardMessageRow, type Run } from '../store-session.ts'
import { RunsStateRepository } from './runs-state.ts'

export abstract class RunsEventsRepository extends RunsStateRepository {
  boardMember(runId: string, handle: string): BoardMemberRow | undefined {
    this.assertTenantRun(runId)
    const normalized = normalizeBoardHandle(handle)
    if (!normalized) return undefined
    return this.session.db
      .select()
      .from(tables.boardMembers)
      .where(and(eq(tables.boardMembers.runId, runId), eq(tables.boardMembers.handle, normalized)))
      .get()
  }

  listBoardMembers(runId: string): BoardMemberRow[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.boardMembers)
      .where(eq(tables.boardMembers.runId, runId))
      .orderBy(asc(tables.boardMembers.createdAt), asc(tables.boardMembers.handle))
      .all()
  }

  upsertBoardMember(
    runOrId: Run | string,
    input: {
      handle: string
      role: BoardMemberRole
      specialistProfile?: SpecialistProfile | null
      sessionId?: string
      activeAssignmentId?: string | null
      state?: BoardMemberState
      roleAffinity?: BoardMemberRow['roleAffinity']
      lastReadSeq?: number
      turnsUsed?: number
      postsCount?: number
      peerHopsUsed?: number
      scopeRevision?: number
      goalRevision?: number
      sourceOrigins?: readonly string[]
    },
  ): BoardMemberRow {
    const handle = normalizeBoardHandle(input.handle)
    if (!handle || !boardHandlePattern.test(handle)) {
      throw new Error('Board handle must match ^[a-z][a-z0-9_-]{1,23}$.')
    }
    if (input.specialistProfile && !specialistProfiles.includes(input.specialistProfile)) {
      throw new Error('Unknown specialist profile.')
    }
    const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
    return this.session.transaction(
      () => {
        const run =
          typeof runOrId === 'string' ? this.run(runId) : (this.assertTenantRun(runId), runOrId)
        const now = Date.now()
        const existing = this.boardMember(run.id, handle)
        const values = {
          handle,
          role: input.role,
          specialistProfile: input.specialistProfile ?? existing?.specialistProfile ?? null,
          sessionId: input.sessionId ?? existing?.sessionId ?? randomUUID(),
          activeAssignmentId:
            input.activeAssignmentId !== undefined
              ? input.activeAssignmentId
              : (existing?.activeAssignmentId ?? null),
          state: input.state ?? existing?.state ?? 'waiting',
          roleAffinity:
            input.roleAffinity !== undefined
              ? input.roleAffinity
              : (existing?.roleAffinity ?? null),
          lastReadSeq: Math.max(0, Math.round(input.lastReadSeq ?? existing?.lastReadSeq ?? 0)),
          turnsUsed: Math.max(0, Math.round(input.turnsUsed ?? existing?.turnsUsed ?? 0)),
          postsCount: Math.max(0, Math.round(input.postsCount ?? existing?.postsCount ?? 0)),
          peerHopsUsed: Math.max(0, Math.round(input.peerHopsUsed ?? existing?.peerHopsUsed ?? 0)),
          scopeRevision: Math.max(
            0,
            Math.round(input.scopeRevision ?? existing?.scopeRevision ?? run.scopeRevision),
          ),
          goalRevision: Math.max(
            0,
            Math.round(input.goalRevision ?? existing?.goalRevision ?? run.goalRevision),
          ),
          sourceOrigins: [...new Set(input.sourceOrigins ?? existing?.sourceOrigins ?? [])],
        }
        if (existing) {
          return this.session.db
            .update(tables.boardMembers)
            .set({ ...values, updatedAt: now })
            .where(eq(tables.boardMembers.id, existing.id))
            .returning()
            .get()!
        }
        return this.session.db
          .insert(tables.boardMembers)
          .values({
            id: randomUUID(),
            runId: run.id,
            ...values,
            createdAt: now,
            updatedAt: now,
          })
          .returning()
          .get()
      },
      { behavior: 'immediate' },
    )
  }

  updateBoardMemberState(
    runId: string,
    handle: string,
    patch: {
      state?: BoardMemberState
      activeAssignmentId?: string | null
      lastReadSeq?: number
      turnsUsed?: number
      postsCount?: number
      peerHopsUsed?: number
      scopeRevision?: number
      goalRevision?: number
      roleAffinity?: BoardMemberRow['roleAffinity']
      sourceOrigins?: readonly string[]
      sessionId?: string
    },
  ): BoardMemberRow {
    return this.session.transaction(
      () => {
        const existing = this.boardMember(runId, handle)
        if (!existing) throw new Error('Board member not found.')
        if (patch.state && patch.state !== existing.state) {
          validateLifecycleTransition('boardMember', existing.state, patch.state, {
            context: 'updateBoardMemberState',
            runId,
            entityId: existing.id,
            onWarning: w =>
              this.session.event(
                runId,
                'lifecycle.transition_warning',
                `Illegal boardMember transition ${w.from} -> ${w.to}.`,
                { entity: w.entity, from: w.from, to: w.to, entityId: existing.id },
              ),
          })
        }
        return this.upsertBoardMember(runId, {
          handle: existing.handle,
          role: existing.role,
          specialistProfile: existing.specialistProfile,
          sessionId: patch.sessionId ?? existing.sessionId,
          activeAssignmentId:
            patch.activeAssignmentId !== undefined
              ? patch.activeAssignmentId
              : existing.activeAssignmentId,
          state: patch.state ?? existing.state,
          roleAffinity:
            patch.roleAffinity !== undefined ? patch.roleAffinity : existing.roleAffinity,
          lastReadSeq: patch.lastReadSeq ?? existing.lastReadSeq,
          turnsUsed: patch.turnsUsed ?? existing.turnsUsed,
          postsCount: patch.postsCount ?? existing.postsCount,
          peerHopsUsed: patch.peerHopsUsed ?? existing.peerHopsUsed,
          scopeRevision: patch.scopeRevision ?? existing.scopeRevision,
          goalRevision: patch.goalRevision ?? existing.goalRevision,
          sourceOrigins: patch.sourceOrigins ?? existing.sourceOrigins,
        })
      },
      { behavior: 'immediate' },
    )
  }

  retireBoardMember(run: Run | string, handle: string, reason: string): BoardMemberRow {
    const resolved = typeof run === 'string' ? this.run(run) : run
    const member = this.updateBoardMemberState(resolved.id, handle, { state: 'retired' })
    this.session.event(resolved.id, 'board.member.retired', `@${member.handle} retired.`, {
      handle: member.handle,
      reason,
      assignmentId: member.activeAssignmentId,
      scopeRevision: resolved.scopeRevision,
    })
    return member
  }

  protected boardHandleAllowList(runId: string): Set<string> {
    const handles = new Set<string>([...canonicalBoardHandles, ...boardSystemHandles])
    for (const member of this.listBoardMembers(runId)) {
      if (member.state === 'retired') handles.delete(member.handle)
      else handles.add(member.handle)
    }
    return handles
  }

  /** Redact + cap + reject prompt-injection carriers before a board body reaches SQLite or SSE. */
  protected cleanBoardBody(body: string, secrets: readonly NamedSecret[]): string {
    const trimmed = body.trim()
    if (!trimmed) throw new Error('Board message body is required.')
    if (
      /<\s*\/?\s*(?:script|iframe|object|embed|style|img|svg|a|div|span|table|form|input|link|meta|html|body|br|p|h[1-6])\b[^>]*>/i.test(
        trimmed,
      )
    ) {
      throw new Error('Board messages cannot contain raw HTML or markup.')
    }
    const headerLines = trimmed
      .split('\n')
      .filter(line =>
        /^(?:host|user-agent|authorization|cookie|set-cookie|content-type|content-length|accept|referer|origin|x-[a-z0-9-]+):\s*\S/i.test(
          line.trim(),
        ),
      )
    if (headerLines.length >= 2) {
      throw new Error(
        'Board messages cannot contain multi-line HTTP header dumps. Reference an exchange instead.',
      )
    }
    const cleaned = redact(trimmed, secrets).replace(
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g,
      '',
    )
    if (cleaned.length <= maxBoardBodyLength) return cleaned
    return cleaned.slice(0, maxBoardBodyLength - 1) + '…'
  }

  listBoardMessages(
    runId: string,
    opts: {
      sinceSeq?: number
      limit?: number
      includeTainted?: boolean
      authorHandle?: string
      kind?: BoardMessageKind
      mentionHandle?: string
      approvalId?: string
    } = {},
  ): BoardMessageRow[] {
    this.assertTenantRun(runId)
    const sinceSeq = Math.max(0, Math.round(opts.sinceSeq ?? 0))
    const limit = Math.min(Math.max(1, opts.limit ?? 200), 500)
    const authorHandle = opts.authorHandle ? normalizeBoardHandle(opts.authorHandle) : null
    const mentionHandle = opts.mentionHandle ? normalizeBoardHandle(opts.mentionHandle) : null
    return this.session.db
      .select()
      .from(tables.boardMessages)
      .where(
        and(
          eq(tables.boardMessages.runId, runId),
          gt(tables.boardMessages.seq, sinceSeq),
          ...(opts.includeTainted ? [] : [eq(tables.boardMessages.tainted, false)]),
          ...(opts.kind ? [eq(tables.boardMessages.kind, opts.kind)] : []),
          ...(authorHandle ? [eq(tables.boardMessages.authorHandle, authorHandle)] : []),
          ...(opts.approvalId ? [eq(tables.boardMessages.refApprovalId, opts.approvalId)] : []),
        ),
      )
      .orderBy(asc(tables.boardMessages.seq))
      .all()
      .filter(message => !mentionHandle || message.mentions.includes(mentionHandle))
      .slice(0, limit)
  }

  /**
   * Scope revocation: immediately taint board posts touching unapproved origins and retire the
   * affected roster members so revoked-origin text can never reach a later specialist wake.
   */
  taintBoardMessagesForRevokedOrigins(
    runId: string,
    approvedOrigins: ReadonlySet<string>,
  ): {
    taintedMessageIds: string[]
    retiredHandles: string[]
  } {
    return this.session.transaction(
      () => {
        // IdP/CDN hops are benign infrastructure: they must never taint a valid target finding.
        const policy = this.scopePolicy(runId)
        const allowed = (origin: string) =>
          approvedOrigins.has(origin) || isProvenanceOriginAllowed(policy, origin)
        const taintedMessageIds: string[] = []
        for (const message of this.session.db
          .select()
          .from(tables.boardMessages)
          .where(
            and(eq(tables.boardMessages.runId, runId), eq(tables.boardMessages.tainted, false)),
          )
          .all()) {
          if (message.sourceOrigins.some(origin => !allowed(origin))) {
            taintedMessageIds.push(message.id)
          }
        }
        if (taintedMessageIds.length) {
          this.session.db
            .update(tables.boardMessages)
            .set({ tainted: true })
            .where(
              and(
                eq(tables.boardMessages.runId, runId),
                inArray(tables.boardMessages.id, taintedMessageIds),
              ),
            )
            .run()
        }
        const retiredHandles: string[] = []
        for (const member of this.listBoardMembers(runId)) {
          if (member.state === 'retired') continue
          if (member.sourceOrigins.some(origin => !allowed(origin))) {
            this.updateBoardMemberState(runId, member.handle, {
              state: 'retired',
              activeAssignmentId: null,
            })
            retiredHandles.push(member.handle)
          }
        }
        if (taintedMessageIds.length || retiredHandles.length) {
          this.session.event(
            runId,
            'board.tainted',
            'Scope revocation tainted board messages and retired affected members.',
            {
              taintedMessageIds,
              retiredHandles,
            },
          )
        }
        return { taintedMessageIds, retiredHandles }
      },
      { behavior: 'immediate' },
    )
  }
}
