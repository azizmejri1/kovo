/**
 * `prove.oob` and `prove.race` host executors (split from `verify-prove-handlers.ts`, which re-exports them
 * unchanged).
 */
import { randomUUID } from 'node:crypto'
import { HostFactLog, isReservedEvidenceRole } from '../../host-fact-log.ts'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import {
  asRecord,
  describeMissingEvidence,
  evaluateClaim,
  type VerifyClaim,
} from '../../verify-claims.ts'
import {
  type ProveHttpExchangeResult,
  type ProveHandlerHost,
  hostAssignedStamp,
  parseJsonSafe,
  cleanPersona,
  normalizeArmTarget,
  proofEntry,
  rawEvidenceRoleOf,
} from './verify-prove-handlers-shared.ts'
import {
  dispatchNonAuthzCustody,
  oobCustodyRequest,
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from './non-authz-dispatch.ts'
import {
  mintOobSsrfCanaries,
  renderOobSsrfPlaceholders,
  summarizeOobSsrfCanaries,
  type OobSsrfCanaries,
} from './oob-ssrf-canaries.ts'

/** Plain JSON object or array (the shapes an RPC caller can send as a structured OOB injection body). */
function isStructuredBody(value: unknown): value is Record<string, unknown> | unknown[] {
  if (Array.isArray(value)) return true
  if (value === null || typeof value !== 'object') return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/** Deep-copies a structured body, rendering canary placeholders in string values only (keys/primitives untouched). */
function renderStringLeaves(value: unknown, render: (tpl: string) => string): unknown {
  if (typeof value === 'string') return render(value)
  if (Array.isArray(value)) return value.map(item => renderStringLeaves(item, render))
  // Object.fromEntries defines own properties, so a JSON `__proto__` key stays data (never a prototype swap).
  if (isStructuredBody(value))
    return Object.fromEntries(
      Object.entries(value).map(([k, item]) => [k, renderStringLeaves(item, render)]),
    )
  return value
}

/** Extract an explicitly supplied persona field using the same key precedence as `normalizeArmTarget`. */
function rawExplicitPersonaOf(spec: Record<string, unknown> | null): unknown {
  if (!spec) return undefined
  const nestedOpts = asRecord(spec.options)
  const nestedTarget = asRecord(spec.target)
  return (
    nestedOpts?.persona ??
    nestedOpts?.as_persona ??
    nestedOpts?.as ??
    spec.persona ??
    spec.as_persona ??
    spec.as ??
    nestedTarget?.persona ??
    nestedTarget?.as_persona ??
    nestedTarget?.as
  )
}

/** True when a pre-seeded persona (not a runtime-derived `cap:` handle) is privileged/elevated per `persona-privilege.ts`. */
function isPrivilegedOobPersona(
  handle: string,
  roleLabel?: string | null,
  privilege?: string | null,
): boolean {
  if (/^cap:/i.test(handle)) return false
  return classifyPersonaPrivilege({
    handle,
    roleLabel: roleLabel ?? null,
    privilege: privilege ?? null,
  }).elevated
}

/** Fail-fast rejection for privileged/owner personas that `ProofReceipt` always rejects on non-AuthZ OOB entry hops. */
function oobPrivilegedPersonaRejected(
  persona: string,
  opts: {
    endpoint?: string | null
    handle?: { exchangeId: string; token: string; url: string; dnsHost: string }
    subscription?: { subscriptionId?: string; status?: string }
    injection?: ProveHttpExchangeResult | null
    eligible?: { handles: readonly string[]; omitted: number }
  } = {},
): Record<string, unknown> {
  const named = opts.eligible?.handles ?? []
  const more = opts.eligible?.omitted ? ` (+${opts.eligible.omitted} more)` : ''
  const retry = named.length
    ? `Retry prove.oob with persona set to one of: ${named.map(h => JSON.stringify(h)).join(', ')}${more}, ` +
      `or "anon" only if the route is reachable anonymously.`
    : `No non-privileged persona is seeded in this run; use "anon" only for anonymously reachable routes, ` +
      `else keep the lead unconfirmed.`
  const reason =
    `ProofReceipt forbids privileged persona "${persona}" on non-AuthZ OOB entry hops ` +
    `(owner/admin personas always fail attacker-origin verification). ${retry}`
  const mintEntry = opts.handle
    ? {
        exchangeId: opts.handle.exchangeId,
        role: 'oob_mint',
        personaHandle: null,
        method: 'MINT',
        pathAndQuery: '/',
        status: null,
        durationMs: 0,
      }
    : null
  return {
    ok: false,
    confirmed: false,
    claims: [],
    endpoint: opts.endpoint ?? opts.injection?.pathAndQuery ?? null,
    token: opts.handle?.token ?? '',
    url: opts.handle?.url ?? '',
    dnsHost: opts.handle?.dnsHost ?? '',
    hit: false,
    stage: 'none',
    promoted: false,
    subscriptionId: opts.subscription?.subscriptionId ?? null,
    exchanges: {
      mint: opts.handle?.exchangeId ?? '',
      injection: opts.injection?.exchangeId ?? null,
      wait: null,
    },
    rejectedBy: 'oob_privileged_persona_forbidden',
    missingEvidence: ['non_privileged_persona'],
    reason,
    transcriptSummary: [
      ...(mintEntry ? [mintEntry] : []),
      ...(opts.injection ? [proofEntry('oob_injection', opts.injection)] : []),
    ],
  }
}

export async function handleProveOob(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const phase = typeof args.phase === 'string' ? args.phase : 'full'
  const injectRec = asRecord(args.inject)
  const rawInjectPersona = rawExplicitPersonaOf(injectRec)
  const rawExplicitPersona =
    rawInjectPersona !== undefined ? rawInjectPersona : rawExplicitPersonaOf(args)
  const explicitPersona = cleanPersona(rawExplicitPersona)
  if (explicitPersona && isPrivilegedOobPersona(explicitPersona)) {
    const rawTarget =
      typeof args.inject === 'string'
        ? args.inject
        : typeof injectRec?.path === 'string'
          ? injectRec.path
          : typeof injectRec?.url === 'string'
            ? injectRec.url
            : typeof injectRec?.target === 'string'
              ? injectRec.target
              : null
    return host.scrubRecord(
      oobPrivilegedPersonaRejected(explicitPersona, {
        endpoint: rawTarget,
        eligible: host.oobEligiblePersonas?.(),
      }),
    )
  }
  const immediateMs = Number(args.immediateMs ?? args.immediate_ms ?? 3_000)
  const windowMsRaw = args.windowMs ?? args.window_ms
  const windowMs =
    windowMsRaw !== undefined && windowMsRaw !== null ? Number(windowMsRaw) : undefined
  const timeoutMs = Number(args.timeoutMs ?? args.timeout_ms ?? Math.max(immediateMs, 6_000))
  const message = typeof args.message === 'string' && args.message ? args.message : undefined

  const startOob = async () => {
    const handle = (await host.runOob({
      action: 'mint',
      label: typeof args.token === 'string' && args.token ? args.token : 'oob',
    })) as {
      exchangeId: string
      token: string
      url: string
      dnsHost: string
    }
    const subscription = (await host.runOob({
      action: 'subscribe',
      token: handle.token,
      exchangeId: handle.exchangeId,
      immediateMs,
      ...(windowMs !== undefined ? { windowMs } : {}),
    })) as { subscriptionId?: string; createdAt?: number; status?: string }
    return { handle, subscription }
  }

  if (phase === 'start') {
    return await startOob()
  }

  let handle: { exchangeId: string; token: string; url: string; dnsHost: string }
  let subscription: { subscriptionId?: string; createdAt?: number; status?: string }
  let injection: ProveHttpExchangeResult | null = null
  let injectionError: string | null = null
  const oobVulnClass =
    typeof args.vulnClass === 'string' && args.vulnClass ? args.vulnClass : 'blind_oob'
  let ssrfCanaries: OobSsrfCanaries = { readback: null, imds: null }

  if (phase === 'finish') {
    const h = asRecord(args.handle)
    if (!h || typeof h.exchangeId !== 'string' || typeof h.token !== 'string') {
      throw new Error('prove.oob finish requires handle from prove.oob start.')
    }
    handle = {
      exchangeId: h.exchangeId,
      token: h.token,
      url: String(h.url ?? ''),
      dnsHost: String(h.dnsHost ?? ''),
    }
    subscription = (asRecord(args.subscription) ?? {}) as {
      subscriptionId?: string
      createdAt?: number
      status?: string
    }
    const injRec = asRecord(args.injection)
    if (injRec && typeof injRec.exchangeId === 'string') {
      injection = injRec as ProveHttpExchangeResult
    }
    if (typeof args.injectionError === 'string' && args.injectionError) {
      injectionError = args.injectionError
    }
  } else {
    const started = await startOob()
    handle = started.handle
    subscription = started.subscription
    ssrfCanaries = mintOobSsrfCanaries(host.canaryBroker, host.runId, oobVulnClass, args.inject)
    const render = (tpl: string) =>
      renderOobSsrfPlaceholders(tpl, ssrfCanaries)
        .split('{{canaryUrl}}')
        .join(handle.url)
        .split('{{canaryToken}}')
        .join(handle.token)
        .split('{{canaryHost}}')
        .join(handle.dnsHost)
    try {
      const injectSpec = args.inject
      if (injectSpec !== undefined && injectSpec !== null) {
        const specRec = asRecord(injectSpec)
        const rawBody = specRec?.body !== undefined ? specRec.body : specRec?.json
        // Object/array bodies stay structured (placeholders rendered in string leaves) so the shared normalizer
        // serializes them and stamps `content-type: application/json` (caller header wins) on the host-recorded
        // request instead of relying on an untyped transport default. String/scalar bodies keep the raw-text path.
        const renderedBody =
          rawBody !== undefined
            ? isStructuredBody(rawBody)
              ? renderStringLeaves(rawBody, render)
              : render(typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody))
            : undefined
        const targetSource =
          typeof injectSpec === 'string'
            ? render(injectSpec)
            : {
                ...specRec,
                ...(typeof specRec?.target === 'string' ? { target: render(specRec.target) } : {}),
                ...(typeof specRec?.url === 'string' ? { url: render(specRec.url) } : {}),
                ...(typeof specRec?.path === 'string' ? { path: render(specRec.path) } : {}),
              }
        const injectArgs = normalizeArmTarget(host.defaultOrigin, targetSource, {
          method: typeof specRec?.method === 'string' ? specRec.method.toUpperCase() : 'POST',
          ...(renderedBody !== undefined ? { body: renderedBody } : {}),
          sessionGroupRole: 'probe',
          session: 'oob-injection',
        })
        injection = await host.runHttpExchange(injectArgs, nonce, hostAssignedStamp('probe'))
      }
    } catch (error) {
      injectionError = error instanceof Error ? error.message : 'OOB injection failed.'
    }
  }

  // Catch privileged personas supplied via function-form `inject(handle)` (phase === 'finish') or opaque handles
  // whose grant roleLabel/privilege is elevated, only after confirming the handle belongs to this session.
  if (injection && host.transcript.get(handle.exchangeId)) {
    const txRec = host.transcript.get(injection.exchangeId)
    const injPersona = cleanPersona(txRec?.request?.personaHandle ?? injection.personaHandle)
    if (
      injPersona &&
      isPrivilegedOobPersona(
        injPersona,
        txRec?.request?.actorRoleLabel ?? null,
        txRec?.request?.actorPrivilege ?? null,
      )
    ) {
      return host.scrubRecord(
        oobPrivilegedPersonaRejected(injPersona, {
          handle,
          subscription,
          injection,
          eligible: host.oobEligiblePersonas?.(),
        }),
      )
    }
  }

  const wait = (await host.runOob({
    action: 'wait',
    token: handle.token,
    ...(subscription.subscriptionId ? { subscriptionId: subscription.subscriptionId } : {}),
    ...(typeof subscription.createdAt === 'number'
      ? { subscriptionCreatedAt: subscription.createdAt }
      : {}),
    immediateMs,
    timeoutMs,
  })) as {
    exchangeId?: string
    checkExchangeId?: string
    hit?: boolean
    stage?: 'immediate' | 'late' | 'pending' | 'none'
    promoted?: boolean
    subscriptionId?: string | null
  }
  // The concrete class (e.g. `ssrf`) rides the claim so confirmed receipts report it instead of the generic `oob`.
  const claim: Extract<VerifyClaim, { kind: 'oob' }> & { vulnClass?: string } = {
    kind: 'oob',
    exchangeId: handle.exchangeId,
    expectHit: true,
    ...(oobVulnClass !== 'blind_oob' ? { vulnClass: oobVulnClass } : {}),
    ...(message ? { message } : {}),
  }
  const canary = host.canaryBroker
  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
    ...(canary ? { canary } : {}),
  })
  const hit = wait.hit === true && check.passed
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!subscription.subscriptionId) missing.add('pending_oob_subscription')
  if (injectionError) missing.add('injection')
  if (!hit) missing.add('oob_callback_hit')
  const missingEvidence = [...missing]
  const ok = check.passed && missingEvidence.length === 0
  // C13 S5 shadow: relay the oob-custody kernel verdict over the host-observed collector hits (non-gating until
  // the seam mints kernel-signed custody tokens and sends an inert-carrier twin).
  const kernelCustody = injection
    ? dispatchNonAuthzCustody(
        oobCustodyRequest({
          transcript: host.transcript,
          runId: host.runId,
          vulnClass: oobVulnClass,
          injection,
          token: handle.token,
          hits: canary?.checkCanary(handle.token, { runId: host.runId }).hits ?? [],
          observedUntilMs: Date.now(),
        }),
      )
    : null
  // Non-gating SSRF shadow: readback secret served/echoed + air-gapped IMDS fetched/echoed (booleans only).
  const ssrfCanaryEvidence = summarizeOobSsrfCanaries(
    canary,
    host.runId,
    ssrfCanaries,
    // Host-side raw body: the worker-visible view scrubs long hex, which would hide an echoed secret.
    injection ? (host.transcript.body(injection.exchangeId) ?? injection.body) : null,
  )
  const mintEntry = {
    exchangeId: handle.exchangeId,
    role: 'oob_mint',
    personaHandle: null,
    method: 'MINT',
    pathAndQuery: '/',
    status: null,
    durationMs: 0,
  }
  return host.scrubRecord({
    ok,
    confirmed: ok,
    claim,
    endpoint: injection?.pathAndQuery ?? null,
    token: handle.token,
    url: handle.url,
    dnsHost: handle.dnsHost,
    hit,
    ...(kernelCustody ? { kernelCustody } : {}),
    ...(ssrfCanaryEvidence ? { ssrfCanaries: ssrfCanaryEvidence } : {}),
    stage: wait.stage ?? (hit ? 'immediate' : subscription.subscriptionId ? 'pending' : 'none'),
    promoted: wait.promoted === true,
    subscriptionId: wait.subscriptionId ?? subscription.subscriptionId ?? null,
    exchanges: {
      mint: handle.exchangeId,
      injection: injection?.exchangeId ?? null,
      wait: wait.exchangeId ?? wait.checkExchangeId ?? null,
    },
    rejectedBy: ok ? null : injectionError ? 'injection' : 'oob',
    missingEvidence,
    transcriptSummary: [
      mintEntry,
      ...(subscription.subscriptionId
        ? [
            {
              ...mintEntry,
              exchangeId: subscription.subscriptionId,
              role: 'pending_oob',
              method: 'SUBSCRIBE',
              note: subscription.status ?? 'pending',
            },
          ]
        : []),
      ...(injection ? [proofEntry('oob_injection', injection)] : []),
      ...(wait.exchangeId
        ? [
            {
              exchangeId: wait.exchangeId,
              role: 'oob_wait',
              personaHandle: null,
              method: 'WAIT',
              pathAndQuery: '/oob/wait',
              status: null,
              durationMs: 0,
              note: hit ? 'hit' : 'no callback',
            },
          ]
        : []),
    ],
  })
}

/** Per-request transcript rows of the concurrent burst arm (persona/method/path from the normalized request). */
function raceBurstTranscript(
  exchanges: ReadonlyArray<{ exchangeId: string; status: number; durationMs: number }>,
  normalizedRequests: ReadonlyArray<Record<string, unknown>>,
  raceBatchId: string,
  mode: string,
): Array<Record<string, unknown>> {
  return exchanges.map((item, index) => ({
    exchangeId: item.exchangeId,
    role: 'race',
    raceBatchId,
    personaHandle: (normalizedRequests[index]?.persona as string | undefined) ?? null,
    method: (normalizedRequests[index]?.method as string | undefined) ?? null,
    pathAndQuery: (normalizedRequests[index]?.path as string | undefined) ?? null,
    status: item.status,
    durationMs: item.durationMs,
    note: mode,
  }))
}

/** Fail-closed `prove.race` result for a request set rejected before any burst exchange runs. */
function raceRejectedBeforeBurst(
  minDistinct: number,
  fallbackReason: string,
  rejectedBy: string,
  missing: string,
): Record<string, unknown> {
  const claim: Extract<VerifyClaim, { kind: 'race' }> = {
    kind: 'race',
    exchangeIds: [],
    mode: 'http1-fallback',
    minDistinctOutcomes: minDistinct,
  }
  return {
    ok: false,
    confirmed: false,
    claim,
    mode: 'http1-fallback',
    fallbackReason,
    summary: {},
    exchanges: [],
    rejectedBy,
    missingEvidence: [missing],
    transcriptSummary: [],
  }
}

/** C13 S5 shadow: serial-twin kernel verdict (non-gating until the seam runs an N-request twin on fresh state). */
function raceShadowCustody(
  host: ProveHandlerHost,
  batchId: string,
  burst: readonly CustodyRaceArm[],
  serial: CustodyRaceArm,
) {
  const req = serialTwinRaceCustodyRequest({
    transcript: host.transcript,
    batchId,
    burst,
    serial: [serial],
  })
  return dispatchNonAuthzCustody(req)
}

export async function handleProveRace(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const rawRequests = args.requests
  const minDistinct = Number(args.minDistinctOutcomes ?? args.min_distinct_outcomes ?? 2)
  if (!Array.isArray(rawRequests) || rawRequests.length < 2 || rawRequests.length > 10) {
    return raceRejectedBeforeBurst(
      minDistinct,
      'race requires between 2 and 10 requests',
      'race',
      'race_requests',
    )
  }

  // C-5: Reject any worker-supplied reserved evidenceRole on race requests.
  const badEvidenceRole = rawRequests
    .map(rawEvidenceRoleOf)
    .find(r => r !== null && isReservedEvidenceRole(r))
  if (badEvidenceRole) {
    return host.scrubRecord(
      raceRejectedBeforeBurst(
        minDistinct,
        `Worker-supplied reserved evidenceRole "${badEvidenceRole}" is rejected; host assigns conservation roles.`,
        'reserved_evidence_role',
        'host_assigned_evidence_role',
      ),
    )
  }

  // C-5: `readRoute` is mandatory to confirm `prove.race`; never fall back to worker-supplied
  // exchange IDs. When `readRoute` is absent, still execute the host-stamped burst so multi-hop
  // composite callers can consume burst `exchanges`, while failing closed (`ok: false`) on the
  // race claim itself.
  const readRoute = args.readRoute ?? args.read_route
  const hasReadRoute =
    readRoute !== undefined &&
    readRoute !== null &&
    (typeof readRoute !== 'string' || readRoute.trim().length > 0)

  const sessionBase = typeof args.session === 'string' && args.session ? args.session : undefined
  const topEntityId =
    typeof args.entityId === 'string' && args.entityId.trim() ? args.entityId.trim() : undefined
  const topCorrelationId =
    typeof args.correlationId === 'string' && args.correlationId.trim()
      ? args.correlationId.trim()
      : undefined
  const topCorrelationIds = Array.isArray(args.correlationIds) ? args.correlationIds : undefined
  const raceBatchId = `race_${randomUUID()}`
  let firstRequestBody: unknown = undefined
  const normalizedRequests = rawRequests.map((req, index) => {
    const normalized = normalizeArmTarget(host.defaultOrigin, req, {
      sessionGroupRole: 'probe',
      session: sessionBase ?? `race-${index}`,
    })
    normalized.raceBatchId = raceBatchId
    if (topEntityId && normalized.entityId === undefined) normalized.entityId = topEntityId
    if (topCorrelationId && normalized.correlationId === undefined)
      normalized.correlationId = topCorrelationId
    if (topCorrelationIds && normalized.correlationIds === undefined)
      normalized.correlationIds = topCorrelationIds
    if (index === 0 && typeof normalized.body === 'string') {
      firstRequestBody = parseJsonSafe(normalized.body) ?? normalized.body
    }
    return normalized
  })
  const firstPersona =
    typeof normalizedRequests[0]?.persona === 'string' ? normalizedRequests[0].persona : undefined
  const readPersona = cleanPersona(args.readPersona ?? args.read_persona ?? firstPersona)
  const readMethod =
    typeof (args.readMethod ?? args.read_method) === 'string'
      ? String(args.readMethod ?? args.read_method).toUpperCase()
      : 'GET'

  let baseline: ProveHttpExchangeResult | null = null
  if (hasReadRoute) {
    baseline = await host.runHttpExchange(
      normalizeArmTarget(host.defaultOrigin, readRoute, {
        method: readMethod,
        ...(readPersona ? { persona: readPersona } : {}),
        sessionGroupRole: 'setup',
        session: sessionBase ? `${sessionBase}-baseline` : 'race-baseline',
      }),
      nonce,
      hostAssignedStamp('setup'),
    )
  }

  const raceRes = (await host.runRace({ requests: normalizedRequests, raceBatchId }, nonce)) as {
    mode?: 'h2-single-packet' | 'http1-fallback'
    fallbackReason?: string | null
    summary?: Record<string, unknown>
    raceBatchId?: string
    results?: Array<{
      exchangeId: string
      status: number
      durationMs: number
      bodySha256: string
      consumedCapabilityId?: string
      consumedCapabilities?: string[]
      derivedFromCapabilityIds?: string[]
    }>
  }
  const effectiveBatchId = raceRes.raceBatchId ?? raceBatchId
  const mode = raceRes.mode ?? 'http1-fallback'
  const exchanges = (raceRes.results ?? []).map(item => ({
    exchangeId: item.exchangeId,
    status: item.status,
    durationMs: item.durationMs,
    bodySha256: item.bodySha256,
    raceBatchId: effectiveBatchId,
    ...(item.consumedCapabilityId ? { consumedCapabilityId: item.consumedCapabilityId } : {}),
    ...(item.consumedCapabilities?.length
      ? { consumedCapabilities: item.consumedCapabilities }
      : {}),
    ...(item.derivedFromCapabilityIds?.length
      ? { derivedFromCapabilityIds: item.derivedFromCapabilityIds }
      : {}),
  }))

  if (!hasReadRoute) {
    const burstIds = exchanges.map(item => item.exchangeId)
    const claim: Extract<VerifyClaim, { kind: 'race' }> & { raceBatchId?: string } = {
      kind: 'race',
      exchangeIds: burstIds,
      raceBatchId: effectiveBatchId,
      mode,
      minDistinctOutcomes: minDistinct,
    }
    return host.scrubRecord({
      ok: false,
      confirmed: false,
      claim,
      raceBatchId: effectiveBatchId,
      endpoint: (normalizedRequests[0]?.path as string | undefined) ?? null,
      mode,
      fallbackReason:
        'prove.race requires `readRoute` for host-executed baseline/post/serial conservation verification (worker exchange ID fallbacks are forbidden).',
      summary: raceRes.summary ?? {},
      exchanges,
      rejectedBy: 'race',
      missingEvidence: ['read_route'],
      transcriptSummary: raceBurstTranscript(exchanges, normalizedRequests, effectiveBatchId, mode),
    })
  }

  const post = await host.runHttpExchange(
    normalizeArmTarget(host.defaultOrigin, readRoute, {
      method: readMethod,
      ...(readPersona ? { persona: readPersona } : {}),
      sessionGroupRole: 'control',
      session: sessionBase ? `${sessionBase}-post` : 'race-post',
    }),
    nonce,
    hostAssignedStamp('control'),
  )

  // C-5: Serial control arm MUST be the exact identical request as the concurrent burst arm
  // (`normalizedRequests[0]`), ignoring any worker `serialRequest` override.
  const { raceBatchId: _stripBatch, ...burstRequestTemplate } = normalizedRequests[0]!
  const serialArgs: Record<string, unknown> = {
    ...burstRequestTemplate,
    sessionGroupRole: 'control',
    session: sessionBase ? `${sessionBase}-serial` : 'race-serial',
  }
  const serial = await host.runHttpExchange(serialArgs, nonce, hostAssignedStamp('control'))
  let serialPost: ProveHttpExchangeResult | null = null
  if (serial.status >= 200 && serial.status < 300) {
    serialPost = await host.runHttpExchange(
      normalizeArmTarget(host.defaultOrigin, readRoute, {
        method: readMethod,
        ...(readPersona ? { persona: readPersona } : {}),
        sessionGroupRole: 'control',
        session: sessionBase ? `${sessionBase}-serial-post` : 'race-serial-post',
      }),
      nonce,
      hostAssignedStamp('control'),
    )
  }

  const ackedCount = exchanges.filter(item => item.status >= 200 && item.status < 300).length
  // C-5: Host-only exchange IDs (never reading args.baselineExchangeId / postExchangeId / serialExchangeIds).
  const baselineId = baseline!.exchangeId
  const postId = post.exchangeId
  const serialIds = [serial.exchangeId]
  const serialPostId = serialPost?.exchangeId
  const hasConservedContext = true
  const explicitExpectAll = args.expectAllSuccess ?? args.expect_all_success
  const expectAllSuccess =
    explicitExpectAll !== undefined
      ? Boolean(explicitExpectAll)
      : !(hasConservedContext && ackedCount >= 2 && ackedCount < exchanges.length)
  const burstIds = exchanges.map(item => item.exchangeId)
  const balanceField = args.balanceField ?? args.balance_field
  const capField = args.capField ?? args.cap_field
  const vulnClass = args.vulnClass ?? args.vuln_class

  const claim: Extract<VerifyClaim, { kind: 'race' }> & { raceBatchId?: string } = {
    kind: 'race',
    exchangeIds: burstIds,
    burstExchangeIds: burstIds,
    raceBatchId: effectiveBatchId,
    baselineExchangeId: baselineId,
    postExchangeId: postId,
    serialExchangeIds: serialIds,
    ...(serialPostId ? { serialPostExchangeId: serialPostId } : {}),
    ...(typeof balanceField === 'string' && balanceField ? { balanceField } : {}),
    ...(typeof capField === 'string' && capField ? { capField } : {}),
    ...(typeof vulnClass === 'string' && vulnClass
      ? { vulnClass }
      : { vulnClass: 'race_double_spend' }),
    ...(firstRequestBody !== undefined ? { requestBody: firstRequestBody } : {}),
    mode,
    minDistinctOutcomes: minDistinct,
    expectAllSuccess,
    ...(typeof args.message === 'string' && args.message ? { message: args.message } : {}),
  }

  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (args.barrier === 'h2' && mode !== 'h2-single-packet') missing.add('h2_single_packet_barrier')
  if (ackedCount < 2) missing.add('acked_burst_mutations')
  const missingEvidence = [...missing]
  const ok = check.passed && missingEvidence.length === 0

  return host.scrubRecord({
    ok,
    confirmed: ok,
    kernelCustody: raceShadowCustody(host, effectiveBatchId, exchanges, serial),
    claim,
    raceBatchId: effectiveBatchId,
    endpoint: (normalizedRequests[0]?.path as string | undefined) ?? null,
    mode,
    fallbackReason: raceRes.fallbackReason ?? null,
    summary: raceRes.summary ?? {},
    exchanges,
    baseline: baseline!,
    post,
    serial,
    ...(serialPost ? { serialPost } : {}),
    rejectedBy: ok ? null : 'race',
    missingEvidence,
    transcriptSummary: [
      proofEntry('setup', baseline!, 'baseline_read'),
      ...raceBurstTranscript(exchanges, normalizedRequests, effectiveBatchId, mode),
      proofEntry('control', post, 'post_read'),
      proofEntry('control', serial, 'serial_control'),
      ...(serialPost ? [proofEntry('control', serialPost, 'serial_post_read')] : []),
    ],
  })
}
