/**
 * Capability custody layer of the `VerifyRpcServer` class chain: capability-arg parsing, inline
 * handle resolution, the capability-persona packaging step (5) of `applyCapabilityInjection`, and the
 * `capability.seal` extraction + custody half. Sits between `verify-rpc-async-poll.ts` and the
 * `verify-rpc.ts` facade (which keeps op dispatch and seal argument validation).
 */
import { createHash } from 'node:crypto'
import type { BrokerHttpRequest, Grant } from '../../boundary/transport/broker.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { redact } from '../../redact.ts'
import {
  checkSealRateLimit,
  resolveSealJsonPath,
  toPublicCapabilityMeta,
  validateCapabilitySealValue,
} from '../../boundary/egress/sanitizer.ts'
import type { normalizeDerivedSecretKind } from '../../boundary/egress/sanitizer.ts'
import {
  SEAL_FIELD_NOT_FOUND_ERROR,
  SEAL_REGEX_RETIRED_ERROR,
  consumeRunSealBudget,
} from '../../boundary/custody/derived.ts'
import type {
  CapabilityConsumptionAttestation,
  CapabilitySourceProvenance,
  InjectCapabilityTarget,
} from '../../boundary/custody/derived.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { extractSealMetadataHeaders } from '../../own-org-terminal-guard.ts'
import { serverBoundGrantTenant } from '../../v8-oracle-families.ts'
import type { ParsedCapabilityArg } from '../script/verify-support.ts'
import { evaluateJsonPath } from '../../verify-claims.ts'
import type { VerifyTranscriptRecord, VerifyTranscriptRequest } from '../../verify-claims.ts'
import { extractWireLeaves } from '../../kernel/wire-leaves.ts'
import type {
  AuthCapabilityActor,
  HostFsSentinelView,
  PromotedArm,
  VerifyRpcSessionOptions,
} from './verify-rpc-types.ts'
import type { UniversalProveHost } from './universal-prove-handlers.ts'
import { capturedRequestTemplate, personaCredentialHeaders } from './explore-rpc-captured.ts'
import { VerifyRpcAsyncPollBase } from './verify-rpc-async-poll.ts'
import type { VerifyRpcServer } from './verify-rpc.ts'

type CapabilityInjectionResult = ReturnType<VerifyRpcServer['applyCapabilityInjection']>

/** Host-side request state `applyCapabilityInjection` hands to its persona-packaging step (5). */
interface CapabilityPackagingState {
  baseReq: BrokerHttpRequest
  requestMeta: VerifyTranscriptRequest
  basePersonaHandle: string | undefined
  basePersonaObj: ResolvedPersona | undefined
  basePersonaAuthKind: CapabilityInjectionResult['basePersonaAuthKind']
  authHeaders: Record<string, string>
  mergedBundleHeaders: Record<string, string>
  primaryAuthHandle: string | null
  attestations: CapabilityConsumptionAttestation[]
  nextOrigin: string
  nextPathAndQuery: string
  nextBody: string | undefined
  nextHeaders: Record<string, string>
  metaHeaders: Record<string, string>
  injectedHeaders: Record<string, string>
  capTargets: Set<'cookie' | 'bearer' | 'header' | 'query' | 'body'>
}

/** `capability.seal` arguments the facade validated before any run/endpoint/exchange budget is consumed. */
interface ValidatedSealRequest {
  args: Record<string, unknown>
  nonce: string
  exchangeId: string
  sourceRecord: VerifyTranscriptRecord
  requestedSlot: string
  hopReceiptId: string
  slot: string
  kind: ReturnType<typeof normalizeDerivedSecretKind>
  ttlMs: number | null | undefined
  allowedOrigins: string[] | undefined
}

const PROMOTE_TARGETS: ReadonlySet<string> = new Set(['bearer', 'header', 'cookie'])
const RAW_PROMOTE_KEYS = ['value', 'rawValue', 'token', 'secret', 'credential'] as const
const HEADER_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/

/** Bind the run's FS sentinel to the lab origin whose filesystem holds it (the first target origin). */
function sentinelView(
  view: VerifyRpcSessionOptions['fsSentinel'],
  origin: string | undefined,
): HostFsSentinelView | undefined {
  if (!view || !origin) return undefined
  return {
    readSecret: view.readSecret,
    readPath: view.readPath,
    writeDir: view.writeDir,
    ...(view.readOnly === true ? { readOnly: true } : {}),
    webRoot: view.webRoot,
    snapshotWriteDir: () => view.snapshotWriteDir(),
    origin,
  }
}

export abstract class VerifyRpcCapabilityBase extends VerifyRpcAsyncPollBase {
  protected abstract parseSealFrames(body: string, mediaType: string): unknown[]
  protected readonly promotedArms = new Map<string, PromotedArm>()

  /** Host seam of the universal `ctx.prove.*` executors (Plane-1 wire records, canary vault, promoted arms, sink). */
  protected universalProveHost(): UniversalProveHost {
    const browser = this.options.browser
    const captured = this.options.capturedWireStore
    return {
      canaryVault: this.canaryVault,
      legacyHost: this.proveHost(),
      ...(this.options.findingSink ? { findingSink: this.options.findingSink } : {}),
      send: async (args, nonce) =>
        (await this.handleHttp(args, nonce, 'http')) as { exchangeId: string },
      race: async (args, nonce) =>
        (await this.handleRace(args, nonce)) as { results: { exchangeId: string }[] },
      wire: id => this.hostWireRecords.get(id),
      wireRecords: () => this.hostWireRecords.entries(),
      response: id => ({
        body: this.rawBodies.get(id) ?? null,
        headers: this.rawResponseHeaders.get(id) ?? null,
      }),
      promotedArm: arm => this.promotedArms.get(arm),
      promote: args => this.registerPromotedArm(args),
      ...(browser?.crossOriginRead
        ? {
            crossOriginRead: req =>
              browser.crossOriginRead!(
                req,
                AbortSignal.any([this.sessionAbort.signal, AbortSignal.timeout(req.timeoutMs)]),
              ),
          }
        : {}),
      ...(this.options.exchangeRecorder
        ? { persistWireExchange: (id: string) => this.persistUniversalWireExchange(id) }
        : {}),
      ...(captured
        ? {
            capturedTemplate: (id: string) =>
              capturedRequestTemplate(
                captured,
                id,
                personaCredentialHeaders(this.options.grant.personas?.values() ?? []),
              ),
          }
        : {}),
      reserveSeq: () => ++this.hostWireSeq,
      ...(this.options.fsSentinel && this.options.targetOrigins?.[0]
        ? {
            fsSentinel: () =>
              sentinelView(this.options.fsSentinel, this.options.targetOrigins?.[0]),
          }
        : {}),
      bump: counter => this.bumpSeamCounter(counter),
      scrubRecord: value => this.scrubPlane2View(this.scrubRecord(value)),
    }
  }

  /**
   * Persist one Plane-1 exchange through the run exchange recorder (masked credential headers from the host wire record,
   * raw response for write-time redaction by the store) and return its `broker_exchanges` id.
   */
  private persistUniversalWireExchange(exchangeId: string): string | null {
    const recorder = this.options.exchangeRecorder
    const wire = this.hostWireRecords.get(exchangeId)
    if (!recorder || !wire) return null
    const record = this.transcript.get(exchangeId)
    const respHeaders = this.rawResponseHeaders.get(exchangeId) ?? {}
    const mediaType = Object.entries(respHeaders).find(
      ([k]) => k.toLowerCase() === 'content-type',
    )?.[1]
    return recorder.record({
      origin: wire.origin,
      method: wire.method,
      pathAndQuery: wire.pathAndQuery,
      status: wire.status,
      body: this.rawBodies.get(exchangeId) ?? '',
      reqHeaders: { ...wire.requestHeaders },
      respHeaders: { ...respHeaders },
      ...(record?.request?.personaHandle ? { personaHandle: record.request.personaHandle } : {}),
      ...(mediaType ? { mediaType } : {}),
      ...(record ? { durationMs: record.durationMs } : {}),
    }).id
  }

  /**
   * `ctx.promoteCapability`: bind ONE credential leaf of an earlier Plane-1 host-witnessed response (canonical
   * `extractWireLeaves` path, exactly one string leaf) into a new host session arm held in capability custody. A raw
   * caller-supplied string, an unknown / failed exchange, or an ambiguous leaf path fails closed.
   */
  registerPromotedArm(args: Record<string, unknown>): PromotedArm {
    if (RAW_PROMOTE_KEYS.some(k => args[k] !== undefined)) {
      throw new Error(
        'promoteCapability refuses raw caller-supplied strings: pass { exchangeId, leafPath } naming a leaf of a host-witnessed response.',
      )
    }
    const exchangeId = typeof args.exchangeId === 'string' ? args.exchangeId.trim() : ''
    const record = exchangeId ? this.transcript.get(exchangeId) : undefined
    const rawBody = exchangeId ? this.rawBodies.get(exchangeId) : undefined
    if (!record?.response || rawBody === undefined || !this.hostWireRecords.has(exchangeId)) {
      throw new Error(
        'promoteCapability requires exchangeId of a host-witnessed (Plane-1) exchange in this session.',
      )
    }
    const leafPath = typeof args.leafPath === 'string' ? args.leafPath.trim() : ''
    const hits = extractWireLeaves({
      body: rawBody,
      headers: this.rawResponseHeaders.get(exchangeId) ?? null,
    }).filter(l => l.path === leafPath)
    if (hits.length !== 1 || hits[0]!.kind !== 'string') {
      throw new Error(
        `promoteCapability needs exactly one string wire leaf at leafPath (e.g. "json:$.token", "cookie:sid"); found ${hits.length}.`,
      )
    }
    const rawValue = hits[0]!.value
    try {
      validateCapabilitySealValue(rawValue, 'jsonPath')
    } catch {
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const target = typeof args.target === 'string' ? args.target.trim().toLowerCase() : 'bearer'
    if (!PROMOTE_TARGETS.has(target))
      throw new Error('promoteCapability target must be bearer, header, or cookie.')
    const name = typeof args.name === 'string' ? args.name.trim() : ''
    if (target !== 'bearer' && !HEADER_TOKEN_RE.test(name)) {
      throw new Error(
        'promoteCapability target "header"/"cookie" requires name (an HTTP header / cookie token).',
      )
    }
    const slot = `promoted_${this.promotedArms.size + 1}`
    const meta = this.capabilityVault.seal({
      hopReceiptId: exchangeId,
      slot,
      rawValue,
      kind: target === 'cookie' ? 'cookie' : target === 'bearer' ? 'bearer_token' : 'header_secret',
      ...(target === 'header' ? { defaultHeaderName: name } : {}),
      ...(target === 'cookie' ? { defaultCookieName: name } : {}),
      allowedOrigins: [this.hostWireRecords.get(exchangeId)!.origin],
      sourceProvenance: {
        sourceExchangeId: exchangeId,
        sourcePersonaHandle: record.request?.personaHandle ?? null,
        sourceActorRoleLabel: record.request?.actorRoleLabel ?? null,
        sourceActorRole: null,
        sourceActorTenant: null,
      },
    })
    this.sessionSealedHandles.add(meta.handle)
    const prov = this.getOrCreateProvenance(exchangeId, record.startedAt)
    prov.emittedCapabilities.add(meta.handle)
    prov.observedResponseDigests.add(meta.sha256)
    const arm: PromotedArm = {
      arm: meta.handle,
      handle: meta.handle,
      target: target as PromotedArm['target'],
      ...(target === 'header' ? { headerName: name } : {}),
      ...(target === 'cookie' ? { cookieName: name } : {}),
      sourceExchangeId: exchangeId,
      leafPath,
    }
    this.promotedArms.set(arm.arm, arm)
    this.bumpSeamCounter('rpc.promote_capability.arms_bound')
    return arm
  }

  protected inferCapabilityTarget(cap: ParsedCapabilityArg): InjectCapabilityTarget {
    if (cap.target) return cap.target
    if (cap.headerName) return 'header'
    if (cap.cookieName) return 'cookie'
    if (cap.queryParam) return 'url'
    const meta = this.capabilityVault.getMeta(cap.handle)
    if (meta?.kind === 'cookie' || meta?.defaultCookieName) return 'cookie'
    if (meta?.kind === 'signed_url') return 'url'
    if (meta?.defaultHeaderName) return 'header'
    return 'bearer'
  }

  protected resolveInlineHandle(
    handle: string,
    targetUrl: string,
    method: string,
    mode: 'url' | 'header' | 'bearer',
    headerName?: string,
  ): { rawValue: string; attestation: CapabilityConsumptionAttestation } {
    const hName = headerName ?? 'X-Kovo-Inline-Resolve',
      request = { url: targetUrl, method, headers: {} },
      runId = this.capabilityVault.runId
    const injected = this.capabilityVault.injectCapabilityIntoRequest(
      mode === 'bearer'
        ? { handle, target: 'bearer', runId, request }
        : mode === 'header'
          ? { handle, target: 'header', headerName: hName, runId, request }
          : { handle, target: 'url', queryParam: '__kovo_resolve__', runId, request },
    )
    const rawValue =
      mode === 'bearer'
        ? (injected.request.headers?.Authorization ?? '').replace(/^Bearer\s+/i, '')
        : mode === 'header'
          ? (injected.request.headers?.[hName] ?? '')
          : (new URL(injected.request.url).searchParams.get('__kovo_resolve__') ?? '')
    return { rawValue, attestation: injected.attestation }
  }

  /** Step 5 of `applyCapabilityInjection`: package capability-injected auth headers into an ephemeral persona. */
  protected packageCapabilityInjection(state: CapabilityPackagingState): CapabilityInjectionResult {
    const {
      baseReq,
      requestMeta,
      basePersonaHandle,
      basePersonaObj,
      basePersonaAuthKind,
      authHeaders,
      mergedBundleHeaders,
      primaryAuthHandle,
      attestations,
      nextOrigin,
      nextPathAndQuery,
      nextBody,
      nextHeaders,
      metaHeaders,
      injectedHeaders,
      capTargets,
    } = state
    // 5) R2-H-8 / R3-H-4(a): Package capability-injected auth headers into an ephemeral persona
    //    carrying ONLY capability credentials (NEVER merging base-persona credential headers!).
    let effectiveGrant: Grant = this.options.grant
    let effectivePersona = baseReq.persona
    let authCapabilityActor: AuthCapabilityActor | null = null
    let basePersonaDropped = false
    if (Object.keys(authHeaders).length > 0) {
      if (basePersonaHandle) {
        if (!basePersonaObj)
          throw new Error(`Persona "${basePersonaHandle}" is not approved for this run.`)
        // R3-H-4(a): Drop EVERY base-persona credential header (Authorization, Cookie, X-API-Key,
        // custom auth headers) whenever a capability supplies any auth credential so a privileged
        // base persona can NEVER ride along on the wire under a lower-privileged capability label.
        basePersonaDropped = true
      }
      const ephemeralHandle = primaryAuthHandle ?? attestations[0]!.consumedCapabilityId
      const srcProv = this.capabilityVault.getSourceProvenance(ephemeralHandle),
        capRoleLabel = srcProv?.sourceActorRoleLabel ?? null
      const capId = resolvePersonaIdentity({
        roleLabel: capRoleLabel,
        tenantRef: null,
        privilege: srcProv?.sourceActorRole ?? null,
      })
      const srcRec = srcProv?.sourceExchangeId
        ? this.transcript.get(srcProv.sourceExchangeId)
        : undefined
      const capRole = capId.role,
        capTenant = srcRec
          ? serverBoundGrantTenant(
              this.rawBodies.get(srcRec.exchangeId) ?? this.transcript.body(srcRec.exchangeId),
              srcRec.response?.status ?? null,
              srcRec.request?.method,
            )
          : null // B1: server-bound minted principal, else unknown — never the minter's tenant
      authCapabilityActor = {
        handle: ephemeralHandle,
        roleLabel: capRoleLabel,
        role: capRole,
        tenant: capTenant,
      }
      const ephemeralPersona: ResolvedPersona = {
        id: ephemeralHandle,
        handle: ephemeralHandle,
        roleLabel: capRoleLabel ?? 'derived',
        tenantRef: capTenant,
        privilege: capRole,
        originAllowlist: [nextOrigin],
        authKind: 'login',
        headerName: null,
        secret: '',
        canaryMarkers: [],
        session: {
          headerType: 'header',
          value: '',
          adapterUsed: 'derived-capability',
          bundle: { v: 2, headers: mergedBundleHeaders },
        },
      }
      const nextPersonas = new Map(this.options.grant.personas ?? [])
      nextPersonas.set(ephemeralHandle, ephemeralPersona)
      effectiveGrant = { ...this.options.grant, personas: nextPersonas }
      effectivePersona = ephemeralHandle
    }

    // Rebuilt hop: base headers are always replaced (or dropped), and a resolved persona supersedes the handle.
    const { headers: _baseHeaders, personaHandle: baseReqPersonaHandle, ...baseRest } = baseReq
    const nextBrokerReq: BrokerHttpRequest = {
      ...baseRest,
      origin: nextOrigin,
      pathAndQuery: nextPathAndQuery,
      ...(nextBody !== undefined ? { body: nextBody } : {}),
      ...(Object.keys(nextHeaders).length > 0 ? { headers: nextHeaders } : {}),
      ...(effectivePersona
        ? { persona: effectivePersona }
        : baseReqPersonaHandle !== undefined
          ? { personaHandle: baseReqPersonaHandle }
          : {}),
    }
    const nextBodyDig = nextBody !== baseReq.body ? this.workerBodyDigest(nextBody) : null
    const nextMeta: VerifyTranscriptRequest = {
      ...requestMeta,
      origin: nextOrigin,
      pathAndQuery: this.scrubKernel(nextPathAndQuery),
      headers: this.scrubKernelHeaderMap(metaHeaders),
      ...(authCapabilityActor
        ? {
            personaHandle: authCapabilityActor.handle,
            actorRoleLabel: authCapabilityActor.roleLabel,
            actorTenant: authCapabilityActor.tenant,
            actorPrivilege: authCapabilityActor.role,
          }
        : {}),
      // R4-H-4: Compute request bodyBytes/bodySha256 strictly over worker-visible vault-scrubbed body.
      ...(nextBodyDig
        ? { bodyBytes: nextBodyDig.bodyBytes, bodySha256: nextBodyDig.bodySha256 }
        : {}),
      consumedCapabilityId: attestations[0]!.consumedCapabilityId,
    }
    return {
      brokerRequest: nextBrokerReq,
      grant: effectiveGrant,
      requestMeta: nextMeta,
      attestation: attestations[0] ?? null,
      attestations,
      injectedHeaders,
      authCapabilityActor,
      injectedAuthHeaders: authHeaders,
      capabilityTargets: [...capTargets],
      basePersonaAuthKind,
      basePersonaDropped,
    }
  }

  protected extractSecretFromExchange(
    exchangeId: string,
    args: Record<string, unknown>,
  ): {
    rawValue: string
    selector: 'jsonPath' | 'header' | 'cookie' | 'value'
    defaultCookieName?: string
    isLocationQuery?: boolean
  } {
    if (args.regex !== undefined) throw new Error(SEAL_REGEX_RETIRED_ERROR)
    const rawBody = this.rawBodies.get(exchangeId) ?? this.transcript.body(exchangeId) ?? ''
    const record = this.transcript.get(exchangeId)
    const rawHeaders = this.rawResponseHeaders.get(exchangeId) ?? record?.response?.headers ?? {}
    const artifactText = record?.artifact?.token ?? record?.artifact?.url ?? ''
    if (typeof args.jsonPath === 'string' && args.jsonPath.trim()) {
      // JSON body, else SSE `data:` JSON frames in order: first non-empty scalar hit wins (min-length/entropy/custody checks follow in handleCapabilitySeal).
      for (const doc of this.parseSealFrames(
        rawBody,
        Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ??
          record?.response?.mediaType ??
          '',
      )) {
        const evalRes = resolveSealJsonPath(doc, args.jsonPath.trim(), evaluateJsonPath),
          extracted =
            evalRes.found &&
            evalRes.value !== undefined &&
            evalRes.value !== null &&
            typeof evalRes.value !== 'object'
              ? String(evalRes.value)
              : ''
        if (extracted) return { rawValue: extracted, selector: 'jsonPath' }
      }
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const locParam =
      typeof args.locationQuery === 'string' && args.locationQuery.trim()
        ? args.locationQuery.trim()
        : typeof args.queryParam === 'string' && args.queryParam.trim()
          ? args.queryParam.trim()
          : ''
    if (locParam) {
      const loc =
        Object.entries(rawHeaders)
          .find(([k]) => k.toLowerCase() === 'location')?.[1]
          ?.trim() ?? ''
      let parsedUrl: URL | null = null
      if (loc) {
        try {
          parsedUrl = new URL(loc, 'http://kovo-local.invalid')
        } catch {
          parsedUrl = null
        }
      }
      const val =
        parsedUrl?.searchParams.get(locParam) ||
        (parsedUrl && parsedUrl.hash.length > 1
          ? new URLSearchParams(parsedUrl.hash.slice(1)).get(locParam)
          : null)
      if (!val) throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: val, selector: 'header', isLocationQuery: true }
    }
    if (typeof args.header === 'string' && args.header.trim()) {
      const wanted = args.header.trim().toLowerCase()
      const entry = Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === wanted)
      if (!entry || !entry[1] || !entry[1].trim()) throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: entry[1], selector: 'header' }
    }
    const cookieName =
      typeof args.setCookie === 'string' && args.setCookie.trim()
        ? args.setCookie.trim()
        : typeof args.cookie === 'string' && args.cookie.trim()
          ? args.cookie.trim()
          : ''
    if (cookieName) {
      const setCookie =
        Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === 'set-cookie')?.[1] ?? ''
      for (const rawEntry of setCookie
        .split(/\r?\n/)
        .flatMap(line => line.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/))) {
        const firstPart = rawEntry.split(';', 1)[0]?.trim() ?? ''
        const eq = firstPart.indexOf('=')
        if (eq > 0 && firstPart.slice(0, eq).trim() === cookieName) {
          const val = firstPart.slice(eq + 1).trim()
          if (val) return { rawValue: val, selector: 'cookie', defaultCookieName: cookieName }
        }
      }
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const candidateRaw =
      typeof args.value === 'string'
        ? args.value
        : typeof args.rawValue === 'string'
          ? args.rawValue
          : null
    if (candidateRaw !== null && candidateRaw.length > 0) {
      const visibleHeaders = Object.values(
        this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'),
      )
      if (![this.scrub(rawBody), ...visibleHeaders, artifactText].join('\n').includes(candidateRaw))
        throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: candidateRaw, selector: 'value' }
    }
    throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
  }

  /** `capability.seal` budget, extraction and custody half (runs after the facade validated the arguments). */
  protected sealCapabilityFromExchange(request: ValidatedSealRequest): unknown {
    const {
      args,
      nonce,
      exchangeId,
      sourceRecord,
      requestedSlot,
      hopReceiptId,
      slot,
      kind,
      ttlMs,
      allowedOrigins,
    } = request
    const endpointPath = (sourceRecord.request?.pathAndQuery ?? '/').split('?')[0]
    const endpointKey = `${sourceRecord.request?.origin ?? ''}|${endpointPath}|${sourceRecord.request?.personaHandle ?? ''}`
    const maxSealsPerRun = this.options.maxSealsPerRun ?? this.options.safetyBudgets?.maxSealsPerRun
    const maxSealsPerEndpoint =
      this.options.maxSealsPerEndpoint ?? this.options.safetyBudgets?.maxSealsPerEndpoint
    consumeRunSealBudget(this.options.runId, endpointKey, {
      ...(maxSealsPerRun !== undefined ? { maxPerRun: maxSealsPerRun } : {}),
      ...(maxSealsPerEndpoint !== undefined ? { maxPerEndpoint: maxSealsPerEndpoint } : {}),
    })
    this.totalSealAttempts = checkSealRateLimit(
      this.sealAttemptsByExchange,
      exchangeId,
      this.totalSealAttempts,
      this.options.maxSealsPerExchange !== undefined
        ? { maxPerExchange: this.options.maxSealsPerExchange }
        : {},
    )

    const {
      rawValue,
      selector,
      defaultCookieName: extractedCookie,
      isLocationQuery,
    } = this.extractSecretFromExchange(exchangeId, args)
    try {
      validateCapabilitySealValue(rawValue, selector)
    } catch {
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const defaultHeaderName =
      typeof args.defaultHeaderName === 'string'
        ? (() => {
            if (/[\x00-\x1f\x7f]/.test(args.defaultHeaderName))
              throw new Error('Invalid defaultHeaderName: control characters are forbidden.')
            return args.defaultHeaderName.trim() || undefined
          })()
        : undefined
    const defaultCookieName =
      typeof args.defaultCookieName === 'string' && args.defaultCookieName.trim()
        ? args.defaultCookieName.trim()
        : extractedCookie
    // C-3: Derive `kind` strictly from validated structural args — NEVER inspect `rawValue`.
    const effectiveKind =
      kind ??
      (selector === 'cookie' || defaultCookieName
        ? 'cookie'
        : (selector === 'header' && !isLocationQuery) || defaultHeaderName
          ? 'header_secret'
          : 'generic_secret')
    const srcReq = sourceRecord.request
    const srcRoleLabel = srcReq?.actorRoleLabel ?? null
    const srcPersona = srcReq?.personaHandle ?? null
    const srcId = resolvePersonaIdentity({
      roleLabel: srcRoleLabel,
      tenantRef: srcReq?.actorTenant ?? null,
      privilege: srcReq?.actorPrivilege ?? null,
      handle: srcPersona,
    })
    const srcH =
      srcPersona &&
      ((srcId.role === null && srcReq?.actorPrivilege === undefined) ||
        (srcId.tenant === null && srcReq?.actorTenant === undefined))
        ? resolvePersonaIdentity({ roleLabel: srcPersona, handle: srcPersona })
        : null
    const sourceProvenance: CapabilitySourceProvenance = {
      sourceExchangeId: exchangeId,
      sourcePersonaHandle: srcPersona,
      sourceActorRoleLabel: srcRoleLabel,
      sourceActorRole:
        srcId.role ?? (srcReq?.actorPrivilege === undefined ? (srcH?.role ?? null) : null),
      sourceActorTenant:
        srcId.tenant ?? (srcReq?.actorTenant === undefined ? (srcH?.tenant ?? null) : null),
    }
    const meta = this.capabilityVault.seal({
      hopReceiptId,
      slot,
      rawValue,
      kind: effectiveKind,
      ...(ttlMs !== undefined ? { ttlMs } : {}),
      ...(defaultHeaderName ? { defaultHeaderName } : {}),
      ...(defaultCookieName ? { defaultCookieName } : {}),
      ...(allowedOrigins?.length ? { allowedOrigins } : {}),
      sourceProvenance,
    })
    this.sessionSealedHandles.add(`cap:hop_${hopReceiptId}:${requestedSlot}`)
    this.sessionSealedHandles.add(meta.handle)

    // H-9: Attach host-side provenance & backfill later requests WITHOUT rewriting raw kernel TranscriptStore bodies.
    const sourceProv = this.getOrCreateProvenance(exchangeId, sourceRecord.startedAt)
    sourceProv.emittedCapabilities.add(meta.handle)
    sourceProv.observedResponseDigests.add(meta.sha256)
    for (const [exId, exProv] of this.exchangeProvenance.entries()) {
      if (
        exId === exchangeId ||
        exProv.timestampMs < sourceRecord.startedAt ||
        !exProv.rawRequestParts?.length
      )
        continue
      const hits = this.capabilityVault.matchSealedHandlesInRequest({
        runId: this.capabilityVault.runId,
        ...(exProv.rawRequestOrigin !== undefined ? { targetOrigin: exProv.rawRequestOrigin } : {}),
        parts: exProv.rawRequestParts,
      })
      if (hits.some(h => h.handleId === meta.handle)) {
        exProv.consumedCapabilities.add(meta.handle)
        exProv.injectedRequestDigests.add(meta.sha256)
      }
    }

    const started = this.nextHostTimestampMs()
    const opaqueHandleDigest = createHash('sha256')
      .update(`${this.compositeSigningKey}:${meta.handle}`)
      .digest('hex')
    const sealRecord = this.transcript.record({
      op: 'capability',
      startedAt: started,
      durationMs: 0,
      request: {
        origin: sourceRecord.request?.origin ?? '',
        method: 'SEAL',
        pathAndQuery: `/capability/seal/${encodeURIComponent(slot)}`,
        headers: extractSealMetadataHeaders(args, sourceRecord.request, extractedCookie),
        bodyBytes: 0,
        bodySha256: opaqueHandleDigest,
        personaHandle: sourceRecord.request?.personaHandle ?? null,
        sessionRole: sourceRecord.request?.sessionRole ?? 'probe',
        actorRoleLabel: sourceRecord.request?.actorRoleLabel ?? null,
        actorTenant: sourceRecord.request?.actorTenant ?? null,
        actorPrivilege: sourceRecord.request?.actorPrivilege ?? null,
        nonce,
      },
      artifact: {
        kind: 'capability',
        capabilityHandle: meta.handle,
        artifactDigest: opaqueHandleDigest,
      },
    })
    const sealProv = this.getOrCreateProvenance(sealRecord.exchangeId, started)
    sealProv.emittedCapabilities.add(meta.handle)
    sealProv.observedResponseDigests.add(meta.sha256)
    // R2-H-4: Redact FULL raw text BEFORE slicing so secrets crossing byte 1024 never leak prefixes.
    // kovo-cap: render:seal-preview-excerpt
    const scrubbedPreview = this.scrubPlane2View(
      redact(this.scrub(this.rawBodies.get(exchangeId) ?? '')),
    ).slice(0, 1024)
    return this.scrubRecord({
      handle: meta.handle,
      meta: toPublicCapabilityMeta(meta),
      exchangeId,
      sealExchangeId: sealRecord.exchangeId,
      scrubbedPreview,
    })
  }
}
