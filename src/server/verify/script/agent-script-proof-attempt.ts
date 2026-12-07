/**
 * Per-attempt worker session for agent-script proofs: a request-body-observing broker proxy, a
 * `VerifyRpcServer` subclass that captures host-verified composite bundles (no monkey-patching),
 * and the `openAttempt` callback `verifyScript` drives for each fresh session.
 */
import { rmSync } from 'node:fs'
import type { BrokerHttpRequest, Grant } from '../../boundary/transport/broker.ts'
import {
  compositeProofReceiptSchema,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
} from '../../composite-receipt.ts'
import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
import type { EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { VerifyRpcServer, type VerifyAttemptSession } from '../rpc/verify-rpc.ts'
import type { VerifyRpcSessionOptions } from '../rpc/verify-rpc-types.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type {
  AgentScriptAttemptCapture,
  AgentScriptProofParams,
} from './agent-script-proof-types.ts'
import {
  correlateCapturedRequestBodies,
  extractHopActors,
  normalizeCompositeForBundle,
  type CapturedRequestBody,
} from './agent-script-proof-transcript.ts'

/** Subclass capturing host-verified CompositeProofReceipt bundles without instance monkey-patching. */
class CapturingVerifyRpcServer extends VerifyRpcServer {
  private readonly verifiedComposites: V8CompositeProofBundle[] = []

  override verifyComposite(
    rawReceipt: unknown,
    options?: Omit<CompositeVerifyOptions, 'signingKey'>,
  ): CompositeReceiptVerification {
    const verification = super.verifyComposite(rawReceipt, options)
    const parsed = compositeProofReceiptSchema.safeParse(rawReceipt)
    if (parsed.success) {
      const hostTranscript = this.buildHostSignedTranscript()
      const normalized = verification.confirmed
        ? normalizeCompositeForBundle(parsed.data, verification)
        : parsed.data
      this.verifiedComposites.push({
        receipt: normalized,
        verification,
        hopActors: extractHopActors(normalized, hostTranscript),
      })
    }
    return verification
  }

  getVerifiedComposites(): readonly V8CompositeProofBundle[] {
    return this.verifiedComposites
  }
}

/** Shared per-run state + facade-owned resolvers the attempt opener closes over. */
export interface AgentScriptAttemptOpenerDeps {
  readonly params: AgentScriptProofParams
  readonly vault: DerivedCapabilityVault
  readonly workerSanitizer: EgressSanitizer
  readonly attempts: Map<1 | 2, AgentScriptAttemptCapture>
  /** Per-attempt RPC host directory (resolved by the facade from the process environment). */
  readonly resolveRpcHostDir: (attempt: 1 | 2) => string | undefined
  /** Effective composite verify options (explicit params, else derived from the grant). */
  /** The run's out-of-root FS sentinel view (`ctx.prove.fileBoundary`), when the target is a local lab. */
  readonly resolveFsSentinel?: () => VerifyRpcSessionOptions['fsSentinel']
  readonly resolveCompositeVerifyOptions: () =>
    | Omit<CompositeVerifyOptions, 'signingKey'>
    | undefined
}

export function createAgentScriptAttemptOpener(
  deps: AgentScriptAttemptOpenerDeps,
): (input: { attempt: 1 | 2; nonce: string }) => Promise<VerifyAttemptSession> {
  const { params, vault, workerSanitizer, attempts } = deps
  return async (input: { attempt: 1 | 2; nonce: string }): Promise<VerifyAttemptSession> => {
    const capturedReqBodies: CapturedRequestBody[] = []
    const recordReqBody = (req: BrokerHttpRequest) => {
      if (typeof req.body === 'string' && req.body.length > 0) {
        capturedReqBodies.push({
          method: (req.method || 'GET').toUpperCase(),
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          body: req.body,
        })
      }
    }
    const observingBroker = new Proxy(params.broker, {
      get(target, prop) {
        if (prop === 'executeHttp') {
          return (req: BrokerHttpRequest, grant: Grant, signal: AbortSignal) => {
            recordReqBody(req)
            return target.executeHttp(req, grant, signal)
          }
        }
        if (prop === 'executeBatch') {
          return (reqs: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal) => {
            for (const req of reqs) recordReqBody(req)
            return target.executeBatch(reqs, grant, signal)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
    const rpcHostDir = deps.resolveRpcHostDir(input.attempt)
    const effectiveCompositeVerifyOptions = deps.resolveCompositeVerifyOptions()
    const fsSentinel = deps.resolveFsSentinel?.()
    const server = new CapturingVerifyRpcServer({
      broker: observingBroker,
      grant: params.grant,
      runId: params.runId,
      assignmentId: params.assignmentId,
      nonce: input.nonce,
      targetOrigins: [...params.targetOrigins],
      capabilityVault: vault,
      ...(rpcHostDir ? { hostDir: rpcHostDir } : {}),
      ...(params.canaryBroker ? { canary: params.canaryBroker } : {}),
      ...(params.hostMintLedger ? { hostMintLedger: params.hostMintLedger } : {}),
      ...(params.findingSink ? { findingSink: params.findingSink } : {}),
      ...(params.exchangeRecorder ? { exchangeRecorder: params.exchangeRecorder } : {}),
      ...(params.capturedWireStore ? { capturedWireStore: params.capturedWireStore } : {}),
      ...(params.defaultVulnClass ? { defaultVulnClass: params.defaultVulnClass } : {}),
      ...(fsSentinel ? { fsSentinel } : {}),
      ...(effectiveCompositeVerifyOptions
        ? { compositeVerifyOptions: effectiveCompositeVerifyOptions }
        : {}),
    })
    try {
      await server.start()
    } catch (error) {
      if (rpcHostDir) {
        try {
          rmSync(rpcHostDir, { recursive: true, force: true })
        } catch {
          /* ignore */
        }
      }
      throw error
    }
    let session: Awaited<ReturnType<WorkerBackend['openSession']>>
    try {
      session = await params.backend.openSession(
        `${params.assignmentId}-verify-${input.attempt}`,
        params.signal,
        { rpcMountDir: server.hostDir },
      )
    } catch (error) {
      await server.close().catch(() => undefined)
      throw error
    }
    const verify = session.verifyScript
    if (!verify) {
      await session.close().catch(() => undefined)
      await server.close().catch(() => undefined)
      throw new Error('This worker backend cannot execute Layer-3 verification scripts.')
    }
    return {
      nonce: input.nonce,
      ...(params.runId ? { runId: params.runId } : {}),
      transcript: server.transcript,
      async execute(candidate, signal) {
        const execution = await verify(
          {
            runtime: candidate.runtime,
            code: candidate.code,
            nonce: input.nonce,
            ...(params.timeoutMs ? { timeoutMs: params.timeoutMs } : {}),
          },
          signal,
        )
        await server.drainPending()
        const resObj =
          execution.result &&
          typeof execution.result === 'object' &&
          !Array.isArray(execution.result)
            ? (execution.result as Record<string, unknown>)
            : {}
        if (server.getVerifiedComposites().length === 0) {
          const directComposite = resObj.compositeReceipt ?? resObj.compositeProofReceipt
          if (directComposite && typeof directComposite === 'object') {
            server.verifyComposite(directComposite)
          }
        }
        const claims = Array.isArray(resObj.claims)
          ? resObj.claims.filter(
              (claim): claim is Record<string, unknown> =>
                Boolean(claim) && typeof claim === 'object' && !Array.isArray(claim),
            )
          : []
        const hostTranscript = server.buildHostSignedTranscript()
        const rawRequestBodies = correlateCapturedRequestBodies(
          server.transcript,
          capturedReqBodies,
        )
        const factLog = HostFactLog.fromTranscriptStore(server.transcript, {
          rawRequestBodies,
          hostTranscript,
          sanitizer: workerSanitizer,
          ...(params.runId ? { runId: params.runId } : {}),
        })
        attempts.set(input.attempt, {
          claims,
          transcript: server.transcript,
          factLog,
          hostTranscript,
          composites: [...server.getVerifiedComposites()],
          evaluateSingleHop: built => server.evaluateSingleHopReceipt(built.factLog, built),
          title:
            typeof resObj.title === 'string' && resObj.title.trim() ? resObj.title.trim() : null,
          severity:
            typeof resObj.severity === 'string' && resObj.severity.trim()
              ? resObj.severity.trim()
              : null,
          description:
            typeof resObj.description === 'string' && resObj.description.trim()
              ? resObj.description.trim()
              : null,
        })
        return {
          result: execution.result,
          stdout: execution.stdout,
          stderr: execution.stderr,
          exitCode: execution.exitCode,
          durationMs: execution.durationMs,
          timedOut: execution.timedOut,
        }
      },
      async close() {
        await session.close().catch(() => undefined)
        await server.close().catch(() => undefined)
      },
    }
  }
}
