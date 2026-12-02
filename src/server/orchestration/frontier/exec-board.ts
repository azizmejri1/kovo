import { and, eq } from 'drizzle-orm'
import {
  parseBoardMentions,
  specialistHandleByProfile,
  specialistProfileByHandle,
  type BoardAuthorRole,
  type BoardMessageKind,
  type Finding,
  type InlineVerifyFeedback,
  type VerificationTier,
} from '../../../domain.ts'
import { isClosedRootViolationStep, stepRootViolationKey, withRootViolationStepTags } from '../../core/dedup/index.ts'
import { buildBoardDelta, type WarmSpecialistController } from '../../runtime/agent/agent-session.ts'
import { computeDynamicStepBudget, hardChainStepsCeiling } from '../assignments/exec-dispatch.ts'
import type { NamedSecret } from '../../redact.ts'
import { messages as messagesTable } from '../../storage/schema.ts'
import type { Assignment, BoardMessageRow, ChainStep, Run, Store } from '../../store.ts'
import type { FrontierCommitResult, FrontierPreview, StepProposal } from '../spi.ts'
import { createFrontierPort, type DefaultFrontierPort } from './frontier-port.ts'

const isTerminalOrMissingAssignment = (status: string | undefined): boolean =>
  status === undefined || status === 'complete' || status === 'failed' || status === 'canceled'

export interface ExecBoardHost {
  storage: Store
  warm: WarmSpecialistController
  boardHandleByAssignment: Map<string, string>
  approvedOriginsSet: (run: Run) => Set<string>
  scheduleWake: () => void
}

/**
 * Swarm Board lifecycle & deterministic poster wiring extracted from `Execution`.
 * Owns board cursors, hop resets, sharded handle allocation, and warm-member mirroring.
 */
export class ExecBoardManager {
  private readonly host: ExecBoardHost
  readonly boardAssignmentTokens = new Map<string, number>()
  readonly boardHandleTokens = new Map<string, number>()
  readonly wakeHandleByStepId = new Map<string, string>()
  private readonly routedOperatorBoardSeq = new Map<string, number>()
  private readonly wokenBoardMessageKeys = new Set<string>()
  private readonly postedVerdictKeys = new Set<string>()
  private readonly postedCanaryKeys = new Set<string>()
  private readonly boardScopeSync = new Map<string, string>()
  readonly trackedBoardRuns = new Set<string>()
  private readonly stepIdsByRun = new Map<string, Set<string>>()
  private readonly assignmentIdsByRun = new Map<string, Set<string>>()
  /** W3-B: per-run `FrontierPort` (Primitive 2 root-violation edge closure); evicted by `cleanupRun`. */
  private readonly frontierPorts = new Map<string, DefaultFrontierPort>()

  constructor(host: ExecBoardHost) {
    this.host = host
  }

  private get storage(): Store { return this.host.storage }
  private get warm(): WarmSpecialistController { return this.host.warm }
  private get boardHandleByAssignment(): Map<string, string> { return this.host.boardHandleByAssignment }

  private boardHost(origin: string): string {
    try { return new URL(origin).hostname } catch { return origin }
  }

  /** Store-level board writes are advisory: a rejected/malformed post must never break the run. */
  postBoard(run: Run, input: {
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
    sourceOrigins?: readonly string[]
  }, secrets: readonly NamedSecret[] = []): BoardMessageRow | null {
    try {
      this.trackedBoardRuns.add(run.id)
      return this.storage.postBoardMessage(run, input, secrets)
    } catch {
      return null
    }
  }

  isPeerBoardHandle(handle: string): boolean {
    return !['all', 'system', 'operator', 'coordinator', 'verifier', 'broker', 'canary'].includes(handle)
  }

  /** Plain text (or @coordinator / @all) goes to the coordinator thread; @specialist routes to that peer. */
  shouldCoordinatorAnswer(content: string): boolean {
    const mentions = parseBoardMentions(content)
    const peers = mentions.filter(handle => this.isPeerBoardHandle(handle))
    return peers.length === 0 || mentions.includes('coordinator') || mentions.includes('all')
  }

  private boardBaseHandle(handle: string): string {
    return handle.replace(/-(?:\d+|r\d+)$/, '')
  }

  boardProfileForHandle(handle: string) {
    return specialistProfileByHandle[this.boardBaseHandle(handle)] ?? null
  }

  private boardMemberMentionable(run: Run, handle: string): boolean {
    const member = this.storage.boardMember(run.id, handle)
    if (member) return member.state !== 'retired'
    return Boolean(this.boardProfileForHandle(handle)) ||
      ['coordinator', 'operator', 'verifier', 'broker', 'canary', 'all'].includes(handle)
  }

  /** Resolve the roster handle for an assignment (mapped at step start, else derived from its step profile). */
  boardHandleForAssignmentId(run: Run, assignmentId: string): string {
    const mapped = this.boardHandleByAssignment.get(assignmentId)
    if (mapped) return mapped
    const existing = this.storage.listBoardMembers(run.id).find(member => member.activeAssignmentId === assignmentId)
    if (existing) return existing.handle
    try {
      const worker = this.storage.worker(assignmentId)
      const step = worker.stepId
        ? this.storage.listChainSteps(run.id, run.goalRevision).find(candidate => candidate.id === worker.stepId)
        : undefined
      if (step?.specialistProfile) return specialistHandleByProfile[step.specialistProfile]
    } catch { /* assignment may be gone */ }
    return 'coordinator'
  }

  private boardAuthorForAssignmentId(run: Run, assignmentId: string): { handle: string; role: BoardAuthorRole } {
    const handle = this.boardHandleForAssignmentId(run, assignmentId)
    const member = this.storage.boardMember(run.id, handle)
    if (member) return { handle, role: member.role }
    if (handle === 'coordinator') return { handle, role: 'coordinator' }
    if (handle === 'verifier') return { handle, role: 'verifier' }
    return { handle, role: 'specialist' }
  }

  /** Sharded handle allocation: reuse base while free, then base-2..9, then recycle a waiting shard. */
  allocateBoardHandle(run: Run, profile: NonNullable<ChainStep['specialistProfile']>, step: ChainStep): string {
    const base = specialistHandleByProfile[profile]
    if (step.trialGroupId) return `${base}-${Math.max(1, step.trialIndex + 1)}`
    const members = this.storage.listBoardMembers(run.id)
    if (!members.some(member => member.handle === base)) return base
    for (let shard = 2; shard <= 9; shard += 1) {
      const handle = `${base}-${shard}`
      if (!members.some(member => member.handle === handle)) return handle
    }
    const waiting = members
      .filter(member => member.handle.startsWith(base + '-') && member.state === 'waiting' && !member.activeAssignmentId)
      .sort((a, b) => a.updatedAt - b.updatedAt)[0]
    return waiting?.handle ?? `${base}-r${members.filter(member => member.handle.startsWith(base)).length + 1}`
  }

  /** Deterministic @coordinator brief emitted when a chain step is dispatched. */
  postCoordinatorBrief(run: Run, step: ChainStep, handle: string, origins: readonly string[]): BoardMessageRow | null {
    if (!this.boardMemberMentionable(run, handle)) return null
    const targets = origins.map(origin => this.boardHost(origin)).join(', ')
    const body = `Brief · ${step.title} [${step.category}] on ${targets}. Hypothesis: ${step.hypothesis}`.slice(0, 900)
    return this.postBoard(run, {
      authorHandle: 'coordinator',
      authorRole: 'coordinator',
      kind: 'brief',
      body,
      mentions: [handle],
      refStepId: step.id,
      sourceOrigins: [...origins],
    })
  }

  /** The run's `FrontierPort`, created lazily with instance-owned state (never shared across runs). */
  frontierPortFor(runId: string): DefaultFrontierPort {
    let port = this.frontierPorts.get(runId)
    if (!port) {
      port = createFrontierPort()
      this.frontierPorts.set(runId, port)
    }
    return port
  }

  /** Pure frontier preview for `runId` (dedupe, in-flight, closed root edges, caps). */
  previewProposals(runId: string, proposals: readonly StepProposal[]): FrontierPreview {
    return this.frontierPortFor(runId).preview(proposals)
  }

  /** Optimistic commit of a preview; `stale: true` when the run's frontier revision moved. */
  commitProposals(runId: string, preview: FrontierPreview, expectedRevision: number = preview.revision): FrontierCommitResult {
    return this.frontierPortFor(runId).commit(preview, expectedRevision)
  }

  /**
   * Primitive 2: close a root-violation edge for `runId` once its primary finding is confirmed. With `opts.run`
   * the closure also reaches live dispatch (`sweepClosedRootViolationSteps`).
   */
  closeRootViolationEdge(runId: string, edgeKey: string, primaryFindingId: string, opts: { run?: Run; sourceStepId?: string | null } = {}): void {
    this.frontierPortFor(runId).closeRootViolationEdge(edgeKey, primaryFindingId)
    if (opts.run) this.sweepClosedRootViolationSteps(opts.run, edgeKey, primaryFindingId, opts.sourceStepId ?? null)
  }

  /** True when `edgeKey` is closed on `runId`'s live `FrontierPort`. */
  isRootViolationEdgeClosed(runId: string, edgeKey: string): boolean {
    return this.frontierPortFor(runId).isRootViolationEdgeClosed(edgeKey)
  }

  /**
   * W2-P2 live frontier closure sweep. The confirming step (and its trial siblings) are tagged with the closed
   * edge key; every step whose key is closed on the live port (`isClosedRootViolationStep`, the same predicate
   * `dispatchFrontierWave` applies) gets the persisted closed marker, and not-yet-running ones are canceled so a
   * closed root boundary stops spawning redundant lateral workers. Running steps finish normally; retries copy
   * the marker and are skipped at dispatch.
   */
  private sweepClosedRootViolationSteps(run: Run, edgeKey: string, primaryFindingId: string, sourceStepId: string | null): void {
    const port = this.frontierPortFor(run.id)
    const isClosed = (key: string): boolean => port.isRootViolationEdgeClosed(key)
    const canceledStepIds: string[] = []
    try {
      const steps = this.storage.listChainSteps(run.id, run.goalRevision)
      const source = sourceStepId ? steps.find(step => step.id === sourceStepId) : undefined
      for (const step of steps) {
        const lineage = Boolean(source && (step.id === source.id || (source.trialGroupId && step.trialGroupId === source.trialGroupId)))
        const key = lineage ? edgeKey : stepRootViolationKey(step)
        if (!key || !isClosedRootViolationStep({ skills: withRootViolationStepTags(step.skills, key, false) }, isClosed)) continue
        const skills = withRootViolationStepTags(step.skills, key, true)
        const cancel = step.status === 'pending' || step.status === 'ready'
        if (!cancel && skills.length === step.skills.length && skills.every((s, i) => s === step.skills[i])) continue
        this.storage.updateChainStep(step.id, { skills, ...(cancel ? { status: 'canceled' as const } : {}) })
        if (cancel) canceledStepIds.push(step.id)
      }
    } catch (err) {
      this.storage.event(run.id, 'frontier.root_edge_sweep_failed', `Root-violation edge closure sweep failed: ${err instanceof Error ? err.message : String(err)}`.slice(0, 400), { primaryFindingId, sourceStepId })
      return
    }
    this.storage.event(run.id, 'frontier.root_edge_closed', `Closed root-violation edge for finding ${primaryFindingId}; suppressed ${canceledStepIds.length} queued lateral step(s).`, {
      rootViolationKey: edgeKey, primaryFindingId, sourceStepId, canceledStepIds,
    })
  }

  /**
   * Deterministic @verifier verdict for inline and Phase-3 Zero-LLM verification. A confirmed verdict
   * carrying `rootViolationKey` + `findingId` also closes that root-violation edge (Primitive 2).
   */
  postVerificationVerdict(run: Run, opts: {
    replaySpecId: string
    findingId?: string | null
    rootViolationKey?: string | null
    title: string
    status: Finding['status']
    verificationTier?: VerificationTier | null
    feedback?: InlineVerifyFeedback | null
    assignmentId?: string | null
    refStepId?: string | null
    attempt?: number
    secrets?: readonly NamedSecret[]
  }): BoardMessageRow | null {
    const confirmed = opts.status === 'confirmed' || opts.status === 'static_verified'
    if (confirmed && opts.rootViolationKey && opts.findingId) this.closeRootViolationEdge(run.id, opts.rootViolationKey, opts.findingId, { run, sourceStepId: opts.refStepId ?? null })
    const key = `${run.id}:${opts.replaySpecId}:${opts.status}:${opts.findingId ?? ''}:${opts.attempt ?? ''}`
    if (this.postedVerdictKeys.has(key)) return null
    this.postedVerdictKeys.add(key)
    const authorHandle = opts.assignmentId ? this.boardHandleForAssignmentId(run, opts.assignmentId) : 'coordinator'
    const feedback = opts.feedback
    const body = confirmed
      ? `Verdict · ${opts.title.slice(0, 300)} — ${opts.status}${opts.verificationTier ? ` (${opts.verificationTier})` : ''} [spec: ${opts.replaySpecId}${opts.findingId ? `, finding: ${opts.findingId}` : ''}]`
      : [
          `Verdict · spec ${opts.replaySpecId} ${opts.status}:`,
          feedback?.assertionSummary?.observed ?? 'replay did not confirm',
          feedback?.assertionSummary?.expected ? `(expected ${feedback.assertionSummary.expected})` : '',
          feedback?.failedStepId ? `[step: ${feedback.failedStepId}]` : '',
          feedback?.jqError ? `jq=${feedback.jqError.slice(0, 160)}` : '',
        ].filter(Boolean).join(' ').slice(0, 900)
    const mentions = !confirmed && this.boardMemberMentionable(run, authorHandle) ? [authorHandle] : []
    let authorOrigins: string[] = []
    if (opts.assignmentId) {
      try { authorOrigins = this.storage.worker(opts.assignmentId).sourceOrigins } catch { /* assignment may be gone */ }
    }
    const basePayload = {
      authorHandle: 'verifier' as const,
      authorRole: 'verifier' as const,
      kind: 'verdict' as const,
      body,
      ...(opts.findingId ? { refFindingIds: [opts.findingId] } : {}),
      ...(opts.refStepId ? { refStepId: opts.refStepId } : {}),
    }
    const sent = this.postBoard(run, {
      ...basePayload,
      mentions,
      ...(authorOrigins.length ? { sourceOrigins: authorOrigins } : {}),
    }, opts.secrets)
    if (sent || !mentions.length) return sent
    // A retired/unknown author handle must not lose the verdict: post without the mention.
    return this.postBoard(run, basePayload, opts.secrets)
  }

  /** Deterministic @broker blocker for circuit-open / repeated 429 conditions. */
  postBrokerBlocker(run: Run, origin: string, status?: number): BoardMessageRow | null {
    const reason = status === 429 ? 'HTTP 429 rate limiting' : 'repeated 5xx/429 responses'
    return this.postBoard(run, {
      authorHandle: 'broker',
      authorRole: 'system',
      kind: 'blocker',
      body: `Blocker · circuit open on ${this.boardHost(origin)} after ${reason}; further traffic to this origin is paused while healthy hosts continue.`,
      mentions: ['all'],
      sourceOrigins: [origin],
    })
  }

  private transitionApprovalMember(run: Run, handle: string, assignmentId: string, toState: 'paused' | 'working'): void {
    const member = this.storage.boardMember(run.id, handle)
    if (!member || member.role !== 'specialist') return
    if (toState === 'working' && member.state !== 'paused') return
    // Never resurrect a member as `working` for an assignment that already reached a terminal state.
    if (toState === 'working' && isTerminalOrMissingAssignment(this.assignmentStatus(assignmentId))) return
    try {
      this.storage.updateBoardMemberState(run.id, handle, { state: toState, activeAssignmentId: assignmentId })
      this.warm.register(handle, {
        sessionId: member.sessionId,
        state: toState === 'paused' ? 'working' : 'paused',
        lastReadSeq: member.lastReadSeq,
      }, run.id)
      if (toState === 'paused') this.warm.pause(handle, assignmentId, run.id)
      else this.warm.resume(handle, assignmentId, run.id)
    } catch { /* roster mirror is best-effort */ }
  }

  postApprovalCard(run: Run, assignmentId: string, input: {
    approvalId: string; origin: string; method: string; pathAndQuery: string; rationale: string
  }, secrets: readonly NamedSecret[] = []): BoardMessageRow | null {
    const handle = this.boardHandleForAssignmentId(run, assignmentId)
    this.transitionApprovalMember(run, handle, assignmentId, 'paused')
    return this.postBoard(run, {
      authorHandle: 'broker',
      authorRole: 'system',
      kind: 'approval',
      body: `Approval required · Tier ${run.capabilityTier} ${input.method.toUpperCase()} ${this.boardHost(input.origin)}${input.pathAndQuery} — ${input.rationale.slice(0, 400)}`,
      mentions: [handle],
      refApprovalId: input.approvalId,
      sourceOrigins: [input.origin],
    }, secrets)
  }

  postApprovalResolution(run: Run, assignmentId: string, input: {
    approvalId: string; decision: string; origin: string; method: string; pathAndQuery: string
  }): void {
    const handle = this.boardHandleForAssignmentId(run, assignmentId)
    this.transitionApprovalMember(run, handle, assignmentId, 'working')
    this.postBoard(run, {
      authorHandle: 'broker',
      authorRole: 'system',
      kind: 'status',
      body: `Tier-3 ${input.decision} · ${input.method.toUpperCase()} ${this.boardHost(input.origin)}${input.pathAndQuery}`,
      mentions: this.boardMemberMentionable(run, handle) ? [handle] : [],
      refApprovalId: input.approvalId,
      sourceOrigins: [input.origin],
    })
  }

  /** Deterministic @canary lead on OOB callbacks and second-order surfaces. */
  postCanaryLead(run: Run, input: {
    marker?: string
    origin: string
    endpoint?: string
    persona?: string | null
    exchangeId?: string | null
    mediaType?: string | null
    key?: string
  }): BoardMessageRow | null {
    const key = input.key ?? `${run.id}:${input.marker ?? ''}:${input.origin}:${input.endpoint ?? ''}:${input.exchangeId ?? ''}`
    if (this.postedCanaryKeys.has(key)) return null
    this.postedCanaryKeys.add(key)
    const target = /html|render|page|admin/i.test(`${input.endpoint ?? ''} ${input.mediaType ?? ''}`) ? 'browser' : 'injection'
    const body = [
      'Lead · canary surfaced',
      input.endpoint ? `at ${input.endpoint}` : '',
      input.persona ? `via persona ${input.persona}` : '',
      input.mediaType ? `(${input.mediaType})` : '',
      input.exchangeId ? `[exchange: ${input.exchangeId}]` : '',
      '— second-order/cross-persona evidence; treat as a hypothesis until replay-verified.',
    ].filter(Boolean).join(' ').slice(0, 900)
    return this.postBoard(run, {
      authorHandle: 'canary',
      authorRole: 'system',
      kind: 'lead',
      body,
      mentions: [target],
      ...(input.exchangeId ? { refExchangeIds: [input.exchangeId] } : {}),
      sourceOrigins: [input.origin],
    })
  }

  /** Turn-start delta: sanitized peer posts only, plus the cursor to persist atomically. */
  boardTurnDelta(run: Run, handle: string, lastReadSeq: number): { text: string; cursor: number } {
    const delta = buildBoardDelta({ store: this.storage, run: run.id, handle, lastReadSeq })
    try {
      this.storage.updateBoardMemberState(run.id, handle, { lastReadSeq: delta.cursor })
      this.warm.noteBoardCursor(handle, delta.cursor, run.id)
    } catch { /* member may have been retired between turns */ }
    return { text: delta.text, cursor: delta.cursor }
  }

  /** Operator/coordinator intervention resets every member's consecutive peer-hop budget. */
  resetBoardHops(run: Run): void {
    for (const member of this.storage.listBoardMembers(run.id)) {
      if (member.peerHopsUsed === 0) continue
      try { this.storage.updateBoardMemberState(run.id, member.handle, { peerHopsUsed: 0 }) } catch { /* ignore */ }
    }
    this.warm.noteEvidence(undefined, run.id)
  }

  /** Retire/sleep warm members on stop, scope revoke, and mirror roster rows into the controller. */
  syncBoardRoster(run: Run): void {
    this.trackedBoardRuns.add(run.id)
    const signature = `${run.scopeRevision}:${run.status}:${run.phase}`
    if (this.boardScopeSync.get(run.id) !== signature) {
      this.boardScopeSync.set(run.id, signature)
      if (run.status !== 'running' || run.phase === 'complete') {
        for (const member of this.storage.listBoardMembers(run.id)) {
          if (member.role !== 'specialist' || member.state === 'retired') continue
          try { this.storage.retireBoardMember(run, member.handle, `Run ${run.status}.`) } catch { /* ignore */ }
          this.warm.retire(member.handle, `run_${run.status}`, run.id)
        }
        this.trackedBoardRuns.delete(run.id)
        return
      } else {
        try {
          const revoked = this.storage.taintBoardMessagesForRevokedOrigins(run.id, this.host.approvedOriginsSet(run))
          for (const handle of revoked.retiredHandles) this.warm.retire(handle, 'scope_revoked', run.id)
        } catch { /* store may be closing */ }
      }
    }
    for (const member of this.storage.listBoardMembers(run.id)) {
      this.warm.register(member.handle, {
        sessionId: member.sessionId,
        state: member.state === 'working' ? 'working' : member.state === 'paused' ? 'paused' : 'waiting',
        turnsUsed: member.turnsUsed,
        postsCount: member.postsCount,
        peerHopsUsed: member.peerHopsUsed,
        lastReadSeq: member.lastReadSeq,
      }, run.id)
      if (member.state === 'retired') this.warm.retire(member.handle, 'roster_retired', run.id)
    }
  }

  /** Mirror operator `@coordinator` / `@all` board posts to the coordinator thread if not already present. */
  private mirrorOperatorBoardToCoordinatorThread(run: Run, message: BoardMessageRow): void {
    try {
      const existing = this.storage.db.select().from(messagesTable).where(and(
        eq(messagesTable.runId, run.id),
        eq(messagesTable.threadId, run.coordinatorId),
        eq(messagesTable.role, 'operator'),
      )).all()
      const alreadyMirrored = existing.some(item =>
        item.content === message.body && Math.abs(item.createdAt - message.createdAt) <= 60_000)
      if (alreadyMirrored) return
      this.storage.message(run.id, run.coordinatorId, 'operator', message.body)
      this.storage.event(run.id, 'coordinator.message', 'Coordinator message received.')
      this.host.scheduleWake()
    } catch {
      // Mirroring is best-effort; never fail the board router.
    }
  }

  /** Operator composer: @coordinator/@all mirror to the coordinator thread; @handle wakes that peer. */
  routeOperatorBoardMessages(run: Run): void {
    this.trackedBoardRuns.add(run.id)
    const cursor = this.routedOperatorBoardSeq.get(run.id) ?? 0
    const msgs = this.storage.listBoardMessages(run.id, {
      authorHandle: 'operator', sinceSeq: cursor, limit: 100, includeTainted: false,
    })
    if (!msgs.length) return
    this.resetBoardHops(run)
    for (const message of msgs) {
      const mentionsAll = message.mentions.includes('all')
      const mentionsCoordinator = message.mentions.includes('coordinator')
      const targets = mentionsAll
        ? this.storage.listBoardMembers(run.id)
            .filter(member => member.state !== 'retired' && this.isPeerBoardHandle(member.handle))
            .map(member => member.handle)
        : message.mentions.filter(handle => handle !== 'all' && this.isPeerBoardHandle(handle))
      for (const target of targets) this.wakeBoardMember(run, target, message)
      if (mentionsCoordinator || mentionsAll) {
        this.mirrorOperatorBoardToCoordinatorThread(run, message)
      }
    }
    this.routedOperatorBoardSeq.set(run.id, msgs[msgs.length - 1].seq)
  }

  /** Queue a chain-scoped follow-up step for a woken member (respects budget + workerConcurrency). */
  wakeBoardMember(run: Run, handle: string, message: BoardMessageRow): ChainStep | null {
    if (run.status !== 'running' || run.phase !== 'investigation') return null
    if (this.storage.checkBudgetExceeded(run.id)) return null
    const profile = this.boardProfileForHandle(handle)
    if (!profile) return null
    const key = `${run.id}:${message.id}:${handle}`
    if (this.wokenBoardMessageKeys.has(key)) return null
    const member = this.storage.boardMember(run.id, handle)
    if (member?.state === 'paused' || member?.state === 'working') return null

    const approved = this.host.approvedOriginsSet(run)
    const origins = [...new Set([
      ...message.sourceOrigins.filter(origin => approved.has(origin)),
      ...(member?.sourceOrigins ?? []).filter(origin => approved.has(origin)),
    ])]
    if (!origins.length) return null
    const assetIds = run.candidates
      .filter(candidate => run.approved.includes(candidate.id) && origins.includes(candidate.origin))
      .map(candidate => candidate.id)
    if (!assetIds.length) return null

    const steps = this.storage.listChainSteps(run.id, run.goalRevision)
    const pendingWake = steps.some(candidate =>
      this.wakeHandleByStepId.get(candidate.id) === handle &&
      (candidate.status === 'ready' || candidate.status === 'pending'))
    if (pendingWake) return null
    // W2-P2: a follow-up on a closed root-violation edge is a redundant lateral worker; otherwise the edge key propagates.
    const refStep = message.refStepId ? steps.find(candidate => candidate.id === message.refStepId) : undefined
    const rootViolationKey = refStep ? stepRootViolationKey(refStep) : null
    if (refStep && isClosedRootViolationStep(refStep, edge => this.isRootViolationEdgeClosed(run.id, edge))) {
      this.wokenBoardMessageKeys.add(key)
      this.storage.event(run.id, 'board.wakeup_suppressed', `@${handle} follow-up on board #${message.seq} suppressed: its root-violation edge is already closed.`, {
        handle, messageSeq: message.seq, refStepId: refStep.id, reason: 'root_violation_edge_closed',
      })
      return null
    }
    const dynamicBudget = Math.max(1, Math.min(hardChainStepsCeiling, run.dynamicStepBudget ?? computeDynamicStepBudget(this.storage, run.id)))
    if (steps.length >= dynamicBudget) return null

    this.wokenBoardMessageKeys.add(key)
    const step = this.storage.addChainStep(run, {
      title: `Peer handoff · @${handle}`.slice(0, 200),
      hypothesis: `Follow up ${message.kind} from @${message.authorHandle}: ${message.body}`.slice(0, 1200),
      category: 'misconfig-exposure',
      priority: message.kind === 'blocker' ? 92 : 88,
      targetAssetIds: assetIds,
      sourceOrigins: origins,
      dependsOnFactIds: message.refFactIds,
      specialistProfile: profile,
      ...(rootViolationKey ? { skills: withRootViolationStepTags([], rootViolationKey, false) } : {}),
    })
    this.wakeHandleByStepId.set(step.id, handle)
    let runSteps = this.stepIdsByRun.get(run.id)
    if (!runSteps) {
      runSteps = new Set<string>()
      this.stepIdsByRun.set(run.id, runSteps)
    }
    runSteps.add(step.id)
    if (!member) {
      try {
        this.storage.upsertBoardMember(run, {
          handle,
          role: 'specialist',
          specialistProfile: profile,
          state: 'waiting',
          sourceOrigins: origins,
        })
        this.warm.register(handle, { state: 'waiting' }, run.id)
      } catch { /* roster mirror is best-effort */ }
    }
    this.storage.event(run.id, 'board.wakeup', `@${handle} queued from @${message.authorHandle}'s ${message.kind} (board #${message.seq}).`, {
      handle, messageSeq: message.seq, stepId: step.id,
    })
    this.host.scheduleWake()
    return step
  }

  /** Sleep (waiting, same session) or retire a warm member after its assignment finishes. */
  /**
   * Reset the roster member that was working `assignmentId` once that assignment is terminal.
   * Resolves the handle from the in-memory map, else from the persisted roster row (restart /
   * evicted-map safe), and never clobbers a member that was already re-assigned to a newer assignment.
   */
  finishBoardMember(run: Run, assignmentId: string): void {
    const handle = this.boardHandleByAssignment.get(assignmentId) ?? this.rosterHandleForAssignment(run.id, assignmentId)
    if (!handle) return
    const handleTokenKey = `${run.id}\0${handle}`
    const tokens = this.boardHandleTokens.get(handleTokenKey) ?? this.boardAssignmentTokens.get(assignmentId) ?? 0
    this.boardHandleByAssignment.delete(assignmentId)
    this.boardAssignmentTokens.delete(assignmentId)
    this.assignmentIdsByRun.get(run.id)?.delete(assignmentId)
    let worker: Assignment | undefined
    try { worker = this.storage.worker(assignmentId) } catch { /* deleted */ }
    const succeeded = worker?.status === 'complete'
    const member = this.storage.boardMember(run.id, handle)
    if (member && member.activeAssignmentId && member.activeAssignmentId !== assignmentId) {
      // The handle was already re-assigned (warm reuse / shard recycle): the newer assignment owns it.
      this.boardHandleTokens.delete(handleTokenKey)
      return
    }
    const completion = this.warm.completeTurn(handle, { tokensUsed: tokens }, run.id)
    try {
      if (!succeeded || completion?.state === 'retired') {
        this.warm.retire(handle, completion?.retiredReason ?? 'step_failed', run.id)
        this.storage.updateBoardMemberState(run.id, handle, { state: 'retired', activeAssignmentId: null })
        this.boardHandleTokens.delete(handleTokenKey)
      } else {
        this.storage.updateBoardMemberState(run.id, handle, { state: 'waiting', activeAssignmentId: null })
      }
    } catch { /* roster mirror is best-effort */ }
    if (completion?.closureRequired) {
      const author = this.boardAuthorForAssignmentId(run, assignmentId)
      this.postBoard(run, {
        authorHandle: author.handle,
        authorRole: author.role,
        kind: 'status',
        body: `Closure · @${author.handle}: ${(worker?.outcome ?? 'step complete').slice(0, 700)}`,
        ...(worker?.stepId ? { refStepId: worker.stepId } : {}),
      })
    }
  }

  /**
   * Settle every `working` specialist roster member whose assignment is terminal or missing and has
   * no live in-process handle. Runs synchronously in the wake loop before the liveness check so a
   * worker that terminated outside its own `finally` (reaper, cancel, crash, evicted handle map)
   * never leaves a stale `working` member. Returns the number of members settled.
   */
  settleTerminalAssignmentMembers(run: Run, liveAssignmentIds: ReadonlySet<string>): number {
    let members: ReturnType<Store['listBoardMembers']>
    try { members = this.storage.listBoardMembers(run.id) } catch { return 0 }
    let settled = 0
    for (const member of members) {
      if (member.state !== 'working' || member.role !== 'specialist') continue
      const assignmentId = member.activeAssignmentId
      if (assignmentId && liveAssignmentIds.has(assignmentId)) continue
      if (!isTerminalOrMissingAssignment(assignmentId ? this.assignmentStatus(assignmentId) : undefined)) continue
      if (assignmentId) {
        this.finishBoardMember(run, assignmentId)
      } else {
        try { this.storage.updateBoardMemberState(run.id, member.handle, { state: 'waiting', activeAssignmentId: null }) } catch { continue }
      }
      if (this.storage.boardMember(run.id, member.handle)?.state !== 'working') settled += 1
    }
    return settled
  }

  /** Persisted roster handle currently bound to `assignmentId` (restart / evicted-map fallback). */
  private rosterHandleForAssignment(runId: string, assignmentId: string): string | undefined {
    try {
      return this.storage.listBoardMembers(runId).find(member => member.activeAssignmentId === assignmentId)?.handle
    } catch {
      return undefined // store may be closing
    }
  }

  /** Persisted assignment status, or `undefined` when the row is gone. */
  private assignmentStatus(assignmentId: string): Assignment['status'] | undefined {
    try {
      return this.storage.worker(assignmentId).status
    } catch {
      return undefined // assignment deleted
    }
  }

  noteTokens(assignmentId: string, handle: string, tokens: number, runId?: string): void {
    const key = runId ? `${runId}\0${handle}` : handle
    this.boardAssignmentTokens.set(assignmentId, (this.boardAssignmentTokens.get(assignmentId) ?? 0) + tokens)
    this.boardHandleTokens.set(key, (this.boardHandleTokens.get(key) ?? 0) + tokens)
    if (runId) {
      let runAssigns = this.assignmentIdsByRun.get(runId)
      if (!runAssigns) {
        runAssigns = new Set<string>()
        this.assignmentIdsByRun.set(runId, runAssigns)
      }
      runAssigns.add(assignmentId)
    }
  }

  /** Evict all per-run board bookkeeping and warm-specialist sessions on run disposal. */
  cleanupRun(runId: string): void {
    this.warm.evictRun(runId)
    this.trackedBoardRuns.delete(runId)
    this.routedOperatorBoardSeq.delete(runId)
    this.boardScopeSync.delete(runId)
    this.frontierPorts.delete(runId)
    const colonPrefix = `${runId}:`
    const nullPrefix = `${runId}\0`
    for (const key of [...this.wokenBoardMessageKeys]) {
      if (key.startsWith(colonPrefix)) this.wokenBoardMessageKeys.delete(key)
    }
    for (const key of [...this.postedVerdictKeys]) {
      if (key.startsWith(colonPrefix)) this.postedVerdictKeys.delete(key)
    }
    for (const key of [...this.postedCanaryKeys]) {
      if (key.startsWith(colonPrefix)) this.postedCanaryKeys.delete(key)
    }
    for (const key of [...this.boardHandleTokens.keys()]) {
      if (key.startsWith(nullPrefix)) this.boardHandleTokens.delete(key)
    }
    const stepIds = this.stepIdsByRun.get(runId)
    if (stepIds) {
      for (const stepId of stepIds) this.wakeHandleByStepId.delete(stepId)
      this.stepIdsByRun.delete(runId)
    }
    const assignIds = this.assignmentIdsByRun.get(runId)
    if (assignIds) {
      for (const assignmentId of assignIds) {
        this.boardAssignmentTokens.delete(assignmentId)
        this.boardHandleByAssignment.delete(assignmentId)
      }
      this.assignmentIdsByRun.delete(runId)
    }
  }

  syncTrackedRuns(): void {
    for (const runId of [...this.trackedBoardRuns]) {
      try { this.syncBoardRoster(this.storage.run(runId)) } catch { this.trackedBoardRuns.delete(runId) }
    }
  }
}
