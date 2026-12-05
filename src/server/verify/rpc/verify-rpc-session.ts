/**
 * Session root of the `VerifyRpcServer` class chain: per-session host state, socket lifecycle, RPC
 * framing, worker-facing scrubbing, and the transcript read op.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { defaultRequestAdmissionEngine } from '../../boundary/transport/request-admission.ts'
import type { RequestAdmissionEngine } from '../../boundary/transport/request-admission.ts'
import {
  DerivedCapabilityVault,
  resolveVerifyRpcScratchRoot,
} from '../../boundary/custody/derived.ts'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { RunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { HostAsyncPollRecord, HostCryptoAttestation } from '../../composite-receipt.ts'
import { sanitizeWorkerFacingObject } from '../script/verify-support.ts'
import { computeWorkerVisibleBodyDigest } from '../../kernel/support/structural-diff.ts'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_HEADER,
  VERIFY_NONCE_HEADER,
  TranscriptStore,
} from '../../verify-claims.ts'
import type { VerifyOobPromotionView } from '../../verify-claims.ts'
import type {
  VerifyRpcSessionOptions,
  RpcPayload,
  HostExchangeProvenance,
} from './verify-rpc-types.ts'

export const VERIFY_RPC_SDK_VERSION = 'kovo_verify/v8'

export const VERIFY_SDK_HEADER = 'x-kovo-sdk-version'

const MAX_RPC_BODY_BYTES = 4 * 1024 * 1024

export abstract class VerifyRpcSessionBase {
  protected abstract dispatch(payload: RpcPayload, nonce: string): Promise<unknown>
  /** Deep Plane-2 `CanaryVault` scrub (implemented where the vault lives); every worker-facing view passes through it. */
  protected abstract scrubPlane2View<T>(value: T, depth?: number): T

  readonly nonce: string
  readonly transcript: TranscriptStore
  readonly capabilityVault: DerivedCapabilityVault
  readonly safetyBudgets: RunSafetyBudgets
  protected readonly options: VerifyRpcSessionOptions
  protected readonly admissionEngine: RequestAdmissionEngine
  protected readonly compositeSigningKey: string
  protected readonly egress: EgressSanitizer
  protected readonly kernelSanitizer: EgressSanitizer
  protected readonly rawBodies = new Map<string, string>()
  protected readonly rawResponseHeaders = new Map<string, Record<string, string>>()
  protected readonly exchangeProvenance = new Map<string, HostExchangeProvenance>()
  protected readonly hmacDerivations = new Map<string, HostCryptoAttestation>()
  protected readonly jwtDerivations = new Map<string, HostCryptoAttestation>()
  protected readonly asyncPollRecords = new Map<string, HostAsyncPollRecord>()
  protected readonly mutatedSessions = new Set<string>()
  protected readonly mutatedSessionEntities = new Set<string>()
  protected readonly mutatedSessionRoutes = new Set<string>()
  protected readonly mintedCanaries = new Map<
    string,
    { token: string; canaryId: string; runId: string; attemptId: string; mintedAtMs: number }
  >()
  protected readonly sessionMintLedger: NonNullable<VerifyRpcSessionOptions['hostMintLedger']> = []
  protected readonly sessionOobSubscriptions = new Map<
    string,
    { token: string; canaryId: string }
  >()
  protected readonly bufferedOobPromotions: VerifyOobPromotionView[] = []
  protected readonly sealAttemptsByExchange = new Map<string, number>()
  protected readonly sessionSealedHandles = new Set<string>()
  protected readonly pendingHandlers = new Set<Promise<void>>()
  protected readonly sessionAbort = new AbortController()
  protected totalSealAttempts = 0
  protected lastHostTsMs = 0
  protected server: ReturnType<typeof createServer> | null = null
  protected hostDirValue = ''
  protected socketPathValue = ''
  protected tokenValue = ''
  protected started = false
  protected closePromise: Promise<void> | null = null

  constructor(options: VerifyRpcSessionOptions, getKernelSecrets: () => NamedSecret[]) {
    this.options = options
    this.admissionEngine =
      options.admissionEngine ??
      (typeof options.broker?.getAdmissionEngine === 'function'
        ? options.broker.getAdmissionEngine()
        : defaultRequestAdmissionEngine)
    this.nonce = options.nonce ?? randomBytes(12).toString('hex')
    this.transcript = new TranscriptStore(undefined, { runId: options.runId })
    this.compositeSigningKey = randomBytes(32).toString('hex')
    const safeRunId = /^[A-Za-z0-9._-]{1,128}$/.test(options.runId)
      ? options.runId
      : options.runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
    this.safetyBudgets = resolveRunSafetyBudgets({
      overrides: {
        ...options.safetyBudgets,
        ...(options.maxSealsPerRun !== undefined ? { maxSealsPerRun: options.maxSealsPerRun } : {}),
        ...(options.maxSealsPerEndpoint !== undefined
          ? { maxSealsPerEndpoint: options.maxSealsPerEndpoint }
          : {}),
        ...(options.maxCompositeVerifiesPerRun !== undefined
          ? { maxCompositeVerifiesPerRun: options.maxCompositeVerifiesPerRun }
          : {}),
      },
    })
    this.capabilityVault =
      options.capabilityVault ??
      new DerivedCapabilityVault({
        runId: safeRunId,
        maxEntries: this.safetyBudgets.maxVaultEntries,
        maxSealAttempts: this.safetyBudgets.maxSealAttempts,
        ...(options.capabilityPersistPath ? { persistPath: options.capabilityPersistPath } : {}),
      })
    this.kernelSanitizer = new EgressSanitizer({ secrets: getKernelSecrets })
    this.egress = new EgressSanitizer({
      secrets: getKernelSecrets,
      capabilityVaults: [this.capabilityVault],
    })
  }

  protected nextHostTimestampMs(): number {
    const now = Date.now()
    this.lastHostTsMs = now >= this.lastHostTsMs ? now : this.lastHostTsMs
    return this.lastHostTsMs
  }

  protected getOrCreateProvenance(
    exchangeId: string,
    timestampMs?: number,
  ): HostExchangeProvenance {
    let prov = this.exchangeProvenance.get(exchangeId)
    if (!prov) {
      prov = {
        timestampMs: timestampMs ?? this.nextHostTimestampMs(),
        emittedCapabilities: new Set<string>(),
        observedResponseDigests: new Set<string>(),
        consumedCapabilities: new Set<string>(),
        injectedRequestDigests: new Set<string>(),
        cryptoAttestations: [],
        correlationIds: new Set<string>(),
      }
      this.exchangeProvenance.set(exchangeId, prov)
    }
    return prov
  }

  get hostDir(): string {
    return this.hostDirValue
  }
  get socketPath(): string {
    return this.socketPathValue
  }
  get token(): string {
    return this.tokenValue
  }

  /** Environment + mount descriptor handed to the worker container. */
  mount(): {
    hostDir: string
    socketPath: string
    containerDir: string
    socketEnv: string
    tokenEnv: string
    contextEnv: string
  } {
    return {
      hostDir: this.hostDirValue,
      socketPath: this.socketPathValue,
      containerDir: VERIFY_RPC_CONTAINER_DIR,
      socketEnv: `${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_SOCKET_NAME}`,
      tokenEnv: `${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_TOKEN_NAME}`,
      contextEnv: `${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_CONTEXT_NAME}`,
    }
  }

  async start(): Promise<this> {
    if (this.started) return this
    const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
    const ownerOnly = hostUid === 10001 || hostUid === 0
    const dirMode = ownerOnly ? 0o700 : 0o750
    const fileMode = ownerOnly ? 0o600 : 0o640
    const sockMode = ownerOnly ? 0o600 : 0o660
    const configured = this.options.hostDir
    if (configured) {
      mkdirSync(configured, { recursive: true, mode: dirMode })
      this.hostDirValue = configured
    } else {
      const scratchRaw = resolveVerifyRpcScratchRoot()
      if (scratchRaw) {
        const scratchRoot = resolve(scratchRaw)
        if (scratchRoot === '/') throw new Error('KOVO_CONTAINER_SCRATCH_DIR must not be root "/".')
        mkdirSync(scratchRoot, { recursive: true, mode: dirMode })
        this.hostDirValue = mkdtempSync(join(scratchRoot, 'kovo-verify-rpc-'))
      } else {
        const tmpfsBase = existsSync('/dev/shm') ? '/dev/shm' : tmpdir()
        try {
          this.hostDirValue = mkdtempSync(join(tmpfsBase, 'kovo-verify-rpc-'))
        } catch {
          this.hostDirValue = mkdtempSync(join(tmpdir(), 'kovo-verify-rpc-'))
        }
      }
    }
    // Group-scoped (0750/0640/0660 paired with container --group-add <hostGid>) or owner-only
    // (0700/0600 when UID 10001/0): eliminates world-readable/writable modes while bypassing umask 0077.
    chmodSync(this.hostDirValue, dirMode)
    if (hostUid === 0) {
      try {
        chownSync(this.hostDirValue, 10001, 10001)
      } catch {
        /* non-fatal */
      }
    }
    this.socketPathValue = join(this.hostDirValue, VERIFY_RPC_SOCKET_NAME)
    this.tokenValue = randomBytes(24).toString('hex')
    const tokenPath = join(this.hostDirValue, VERIFY_RPC_TOKEN_NAME)
    writeFileSync(tokenPath, this.tokenValue + '\n', { mode: fileMode })
    chmodSync(tokenPath, fileMode)
    if (hostUid === 0) {
      try {
        chownSync(tokenPath, 10001, 10001)
      } catch {
        /* non-fatal */
      }
    }
    const context = {
      nonce: this.nonce,
      runId: this.options.runId,
      assignmentId: this.options.assignmentId,
      targetOrigins: this.options.targetOrigins ?? [],
      sdkVersion: VERIFY_RPC_SDK_VERSION,
    }
    const contextPath = join(this.hostDirValue, VERIFY_RPC_CONTEXT_NAME)
    writeFileSync(contextPath, JSON.stringify(context, null, 2), { mode: fileMode })
    chmodSync(contextPath, fileMode)
    if (hostUid === 0) {
      try {
        chownSync(contextPath, 10001, 10001)
      } catch {
        /* non-fatal */
      }
    }

    const server = createServer((req, res) => {
      const p = this.handle(req, res).finally(() => {
        this.pendingHandlers.delete(p)
      })
      this.pendingHandlers.add(p)
    })
    server.on('clientError', (_err, socket) => {
      try {
        socket.destroy()
      } catch {
        /* ignore */
      }
    })
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        server.off('listening', onListening)
        reject(err)
      }
      const onListening = () => {
        server.off('error', onError)
        resolve()
      }
      server.once('error', onError)
      server.once('listening', onListening)
      server.listen(this.socketPathValue)
    })
    try {
      chmodSync(this.socketPathValue, sockMode)
    } catch (error) {
      // REPL-1: never leave a listening socket or the token/context hostDir behind on a post-listen failure.
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
      try {
        rmSync(this.hostDirValue, { recursive: true, force: true })
      } catch {
        /* best-effort cleanup; the original error is rethrown */
      }
      throw error
    }
    if (hostUid === 0) {
      try {
        chownSync(this.socketPathValue, 10001, 10001)
      } catch {
        /* non-fatal */
      }
    }
    this.server = server
    this.started = true
    return this
  }

  async drainPending(timeoutMs = 500): Promise<number> {
    if (this.pendingHandlers.size === 0) return 0
    await Promise.race([
      Promise.allSettled([...this.pendingHandlers]),
      new Promise<void>(r => setTimeout(r, timeoutMs)),
    ])
    return this.pendingHandlers.size
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise
    this.sessionAbort.abort(new Error('Verification RPC session closed.'))
    const server = this.server
    this.server = null
    return (this.closePromise = (async () => {
      if (server) {
        server.closeAllConnections?.()
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
      if (this.pendingHandlers.size > 0) await Promise.allSettled([...this.pendingHandlers])
      try {
        rmSync(this.hostDirValue, { recursive: true, force: true })
      } catch {
        /* ignore */
      }
    })())
  }

  protected async handle(req: IncomingMessage, res: ServerResponse) {
    const reply = (status: number, body: unknown) => {
      if (res.writableEnded || res.destroyed) return
      const text = JSON.stringify(body)
      res.writeHead(status, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(text),
      })
      res.end(text)
    }
    if (this.sessionAbort.signal.aborted)
      return reply(503, { ok: false, error: 'Verification RPC session closed.' })
    if (req.method !== 'POST' || (req.url ?? '') !== '/rpc')
      return reply(404, { ok: false, error: 'Unknown verification RPC endpoint.' })
    const expectedToken = Buffer.from(this.tokenValue),
      providedBuf = Buffer.from(String(req.headers[VERIFY_RPC_HEADER] ?? ''))
    if (
      providedBuf.length !== expectedToken.length ||
      !timingSafeEqual(providedBuf, expectedToken)
    ) {
      return reply(403, { ok: false, error: 'Invalid verification RPC capability.' })
    }
    const nonce = String(req.headers[VERIFY_NONCE_HEADER] ?? '')
    if (nonce !== this.nonce) {
      return reply(403, {
        ok: false,
        error: 'Stale verification nonce; scripts must run inside a fresh attempt session.',
      })
    }
    const providedSdk = req.headers[VERIFY_SDK_HEADER]
    if (providedSdk !== undefined && String(providedSdk).trim() !== VERIFY_RPC_SDK_VERSION)
      return reply(403, {
        ok: false,
        error: `Verification SDK version mismatch: expected ${VERIFY_RPC_SDK_VERSION}, got ${String(providedSdk).trim() || '<empty>'}.`,
      })
    const limit = this.options.maxRpcBodyBytes ?? MAX_RPC_BODY_BYTES
    let body = ''
    try {
      for await (const chunk of req) {
        body += chunk
        if (Buffer.byteLength(body) > limit)
          return reply(413, { ok: false, error: 'Verification RPC payload exceeds the limit.' })
      }
    } catch {
      return reply(400, { ok: false, error: 'Verification RPC payload could not be read.' })
    }
    let payload: RpcPayload
    try {
      payload = JSON.parse(body) as RpcPayload
    } catch {
      return reply(400, { ok: false, error: 'Invalid JSON RPC payload.' })
    }
    try {
      const result = await this.dispatch(payload, nonce)
      return reply(200, { ok: true, result })
    } catch (error) {
      return reply(200, {
        ok: false,
        error: this.scrub(
          error instanceof Error ? error.message : 'Verification RPC failed.',
        ).slice(0, 600),
      })
    }
  }

  protected handleTranscript(args: Record<string, unknown>): unknown {
    const action = typeof args.action === 'string' ? args.action : 'list'
    if (action === 'get') {
      const id = typeof args.exchangeId === 'string' ? args.exchangeId : ''
      const record = this.transcript.get(id)
      if (!record) throw new Error('Unknown exchange id.')
      const rawBody = this.rawBodies.get(id) ?? this.transcript.body(id)
      const respDig = rawBody !== undefined ? this.workerBodyDigest(rawBody) : null
      const rawReqBody =
        this.exchangeProvenance.get(id)?.rawRequestBody ?? this.transcript.requestBody(id)
      const reqDig = rawReqBody !== undefined ? this.workerBodyDigest(rawReqBody) : null
      // R3-H-2 / R4-H-4: Worker-facing request & response bodySha256/bodyBytes reflect ONLY worker-visible scrubbed bodies.
      const safeRecord = {
        ...record,
        ...(record.request && reqDig
          ? {
              request: {
                ...record.request,
                bodySha256: reqDig.bodySha256,
                bodyBytes: reqDig.bodyBytes,
              },
            }
          : {}),
        ...(record.response && respDig
          ? {
              response: {
                ...record.response,
                bodySha256: respDig.bodySha256,
                bodyBytes: respDig.bodyBytes,
              },
            }
          : {}),
      }
      // BH7: transcript reads cross into Plane-2 like any exchange view — reflected canary plaintext maps back to handles.
      return this.scrubPlane2View(
        this.scrubRecord({
          record: safeRecord,
          body: respDig ? respDig.scrubbedBody : null,
          digest: this.transcript.digest(),
          signaturesValid: this.transcript.verifySignatures(),
        }),
      )
    }
    if (action === 'digest') {
      return {
        digest: this.transcript.digest(),
        signaturesValid: this.transcript.verifySignatures(),
        count: this.transcript.size,
      }
    }
    return this.scrubPlane2View(
      this.scrubRecord({
        exchanges: this.transcript.summaries(),
        digest: this.transcript.digest(),
        signaturesValid: this.transcript.verifySignatures(),
        nonce: this.nonce,
        runId: this.options.runId,
      }),
    )
  }

  protected scopeOrigin(raw: unknown): { origin: string; url: URL } {
    const requested =
      typeof raw === 'string' && raw.length > 0 ? raw : this.options.targetOrigins?.[0]
    if (!requested) throw new Error('No target origin is configured for this verification session.')
    const decision = this.admissionEngine.admitOrigin(requested, this.options.grant)
    if (!decision.allowed || !decision.normalizedOrigin || !decision.parsedUrl)
      throw new Error(decision.reason)
    return { origin: decision.normalizedOrigin, url: decision.parsedUrl }
  }

  protected scrub(text: string): string {
    return this.egress.redactText(text, 'worker_rpc')
  }
  protected workerBodyDigest(rawBody: string | null | undefined) {
    return computeWorkerVisibleBodyDigest(rawBody, text => redact(this.scrub(text)))
  }
  protected scrubRecord<T>(value: T): T {
    return sanitizeWorkerFacingObject(
      this.egress.sanitizeValue(value, 'worker_rpc'),
      this.compositeSigningKey,
    )
  }

  // R3-C-3: Kernel request plane uses exact host/persona/grant secret scrubbing ONLY — zero heuristic key-name redaction so secret-named query/body echoes cannot bypass anti-reflection.
  protected scrubKernel(text: string): string {
    return this.kernelSanitizer.redactSecrets(text)
  }
  protected scrubKernelHeaderMap(headers: Record<string, string>): Record<string, string> {
    return Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, this.scrubKernel(v)]))
  }

  protected resolveImmutableSlot(hopReceiptId: string, requestedSlot: string): string {
    const baseHandle = `cap:hop_${hopReceiptId}:${requestedSlot}`
    if (this.sessionSealedHandles.has(baseHandle)) {
      throw new Error(
        `Capability handle "${baseHandle}" is immutable and already sealed in this session; choose a distinct hopReceiptId or slot.`,
      )
    }
    if (!this.capabilityVault.hasEverSealed(baseHandle)) return requestedSlot
    const suffix =
      this.nonce.replace(/[^A-Za-z0-9]/g, '').slice(0, 6) || randomBytes(3).toString('hex')
    let candidate = `${requestedSlot.slice(0, 56)}_${suffix}`
    let attempt = 2
    while (this.capabilityVault.hasEverSealed(`cap:hop_${hopReceiptId}:${candidate}`)) {
      candidate = `${requestedSlot.slice(0, 52)}_${suffix}_${attempt++}`
    }
    return candidate
  }
}
