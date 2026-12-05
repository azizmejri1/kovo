/**
 * Swarm-board post admission for the `RunsRepository` facade (`./runs.ts`): author role / handle
 * binding, roster-only mentions, approved-scope source origins, reply-target existence, and body
 * cleaning. `postBoardMessage` keeps the sequenced insert. Reaches the repository only through
 * `RunsFacadeHost`.
 */
import { and, eq } from 'drizzle-orm'
import {
  normalizeBoardHandle,
  parseBoardMentions,
  type BoardAuthorRole,
  type BoardMessageKind,
} from '../../../domain.ts'
import { isProvenanceOriginAllowed } from '../../core/scope/policy.ts'
import type { NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import type { Run } from '../store-session.ts'
import type { RunsFacadeHost } from './runs-host.ts'

export type BoardPostInput = {
  authorHandle: string
  authorRole: BoardAuthorRole
  kind: BoardMessageKind
  body: string
  mentions?: readonly string[]
  refFactIds?: readonly string[]
  refExchangeIds?: readonly string[]
  refFindingIds?: readonly string[]
  refStepId?: string | null
  refApprovalId?: string | null
  replyToSeq?: number | null
  sourceOrigins?: readonly string[]
}

/** Validates a board post (author role/handle, roster mentions, approved scope, reply target) and cleans its body. */
export function resolveBoardPost(
  host: RunsFacadeHost,
  run: Run,
  input: BoardPostInput,
  secrets: readonly NamedSecret[],
) {
  const authorHandle = normalizeBoardHandle(input.authorHandle)
  if (!authorHandle) throw new Error('Invalid board author handle.')
  const roleHandles: Record<Exclude<BoardAuthorRole, 'specialist'>, readonly string[]> = {
    operator: ['operator'],
    coordinator: ['coordinator'],
    verifier: ['verifier'],
    system: ['broker', 'canary', 'system'],
  }
  if (input.authorRole === 'specialist') {
    if (
      ['operator', 'coordinator', 'verifier', 'broker', 'canary', 'system', 'all'].includes(
        authorHandle,
      )
    ) {
      throw new Error('A specialist cannot post under a system actor handle.')
    }
  } else if (!roleHandles[input.authorRole].includes(authorHandle)) {
    throw new Error(`@${authorHandle} cannot post with the ${input.authorRole} author role.`)
  }
  const allowed = host.boardHandleAllowList(run.id)
  if (input.authorRole === 'specialist' && !allowed.has(authorHandle)) {
    throw new Error(`Specialist @${authorHandle} is not on the active board roster.`)
  }
  const mentions = [
    ...new Set(
      (input.mentions ?? parseBoardMentions(input.body))
        .map(mention => normalizeBoardHandle(mention))
        .filter((h): h is string => Boolean(h)),
    ),
  ]
  for (const mention of mentions) {
    if (mention === 'all') {
      if (!['operator', 'coordinator', 'system'].includes(input.authorRole)) {
        throw new Error('Only the operator, coordinator, or system actors may use @all.')
      }
      continue
    }
    if (!allowed.has(mention))
      throw new Error(`Cannot mention unknown or retired board handle @${mention}.`)
  }
  const scopePolicy = host.scopePolicy(run)
  const approvedOrigins = host.approvedOriginsFor(run)
  // A board post may cite a benign IdP/CDN hop without being out of scope.
  // Operator posts default empty/omitted sourceOrigins to the run's approved origins
  // so cold @specialist mentions can wake specialists against the active scope.
  const sourceOrigins = [
    ...new Set(
      input.sourceOrigins !== undefined
        ? input.authorRole === 'operator' && input.sourceOrigins.length === 0
          ? approvedOrigins
          : input.sourceOrigins
        : approvedOrigins,
    ),
  ]
  if (sourceOrigins.some(origin => !isProvenanceOriginAllowed(scopePolicy, origin))) {
    throw new Error('Board message references an origin outside approved scope.')
  }
  const body = host.cleanBoardBody(input.body, secrets)
  if (input.replyToSeq !== undefined && input.replyToSeq !== null) {
    const exists = host.session.db
      .select({ id: tables.boardMessages.id })
      .from(tables.boardMessages)
      .where(
        and(eq(tables.boardMessages.runId, run.id), eq(tables.boardMessages.seq, input.replyToSeq)),
      )
      .get()
    if (!exists) throw new Error('Cannot reply to a board sequence that does not exist.')
  }
  return { authorHandle, mentions, sourceOrigins, body }
}

/** Seed the run's system board roster (coordinator, verifier, broker, canary) in the waiting state. */
export function seedRunBoardMembers(host: RunsFacadeHost, run: Run): void {
  for (const [handle, role] of [
    ['coordinator', 'coordinator'],
    ['verifier', 'verifier'],
    ['broker', 'system'],
    ['canary', 'system'],
  ] as const) {
    host.upsertBoardMember(run, {
      handle,
      role,
      sessionId: handle === 'coordinator' ? run.coordinatorId : `system:${handle}`,
      state: 'waiting',
      sourceOrigins: [],
    })
  }
}
