/**
 * Shared types of the `VerifyRpcServer` class chain (public session/browser contracts re-exported
 * by `verify-rpc.ts`).
 */
import type {
  Grant,
  RequestBroker,
  WireCredentialProvenance,
} from '../../boundary/transport/broker.ts'
import type { RequestAdmissionEngine } from '../../boundary/transport/request-admission.ts'
import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import type { RunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { CompositeVerifyOptions, HostCryptoAttestation } from '../../composite-receipt.ts'
import type { RoleName } from '../../oracle-invariants.ts'
import type { HostAuthPlacement } from '../script/verify-support.ts'
import type { VerifyTranscriptRequest, VerifyCanaryBroker } from '../../verify-claims.ts'
import type { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import type { FindingSink } from '../finding-sink.ts'
import type { WireExchange } from '../exchange-recorder.ts'
import type { ExploreCapturedWireStore } from './explore-rpc-captured.ts'
import type { LabFsSentinelHostView } from '../../runtime/lab/lab-runner-types.ts'

declare module '../../verify-claims.ts' {
  interface VerifyTranscriptRequest {
    /** R3-H-5: Explicit host-derived wire credential placement stamped from injection + wire provenance. */
    credentialPlacement?: HostAuthPlacement
    /** H-14 / R3-H-5: Broker-observed non-secret wire credential provenance. */
    wireCredentialProvenance?: WireCredentialProvenance
  }
}

export interface VerifyBrowserRequest {
  url: string
  origin: string
  personaHandle: string | null
  /** Injected host-side; never echoed to the script. */
  headers: Record<string, string>
  waitForSelector?: string
  timeoutMs: number
}

export interface VerifyBrowserResult {
  status: number
  url: string
  html: string
  title?: string
  /** Sentinels the *host-controlled* browser observed (e.g. an executed `alert`). */
  executedSentinels?: string[]
}

/** Host request for an isolated Chromium page on `canaryOrigin` that `fetch`es `targetUrl` with `credentials: 'include'`. */
export interface VerifyCrossOriginReadRequest {
  targetUrl: string
  canaryOrigin: string
  method: string
  personaHandle: string | null
  timeoutMs: number
}

/** What the isolated page script could read cross-origin (`bodyText` only when the browser let it through). */
export interface VerifyCrossOriginReadResult {
  engine: 'chromium'
  isolated: boolean
  crossOriginRead: boolean
  bodyText: string
}

export interface VerifyBrowserDriver {
  open(request: VerifyBrowserRequest, signal: AbortSignal): Promise<VerifyBrowserResult>
  /** Optional isolated cross-origin credentialed read (`prove.headerContract`); absent => no browser witness (fail closed). */
  crossOriginRead?(
    request: VerifyCrossOriginReadRequest,
    signal: AbortSignal,
  ): Promise<VerifyCrossOriginReadResult>
}

/** Plane-1 host wire view of one sent exchange (exact request, monotonic host seq, digest-masked credentials). */
/** Run FS sentinel view with the origin whose filesystem holds it (`UniversalProveHost.fsSentinel`). */
export interface HostFsSentinelView extends LabFsSentinelHostView {
  readonly origin: string
}

export interface HostWireRecord {
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly principal: string
  readonly credentialFingerprint: string
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
}

/** Host-witnessed promoted session arm (`ctx.promoteCapability`): a Plane-1 leaf sealed into capability custody. */
export interface PromotedArm {
  readonly arm: string
  readonly handle: string
  readonly target: 'bearer' | 'header' | 'cookie'
  readonly headerName?: string
  readonly cookieName?: string
  readonly sourceExchangeId: string
  readonly leafPath: string
}

export interface VerifyRpcSessionOptions {
  /** RequestBroker is used for the HTTP path (scope, approvals, credentials, redaction). */
  broker: RequestBroker
  grant: Grant
  runId: string
  assignmentId: string
  /** Fresh per attempt; echoed by the SDK and required on every RPC call. */
  nonce?: string
  /** Origins advertised to the script (absolute URLs are still re-checked by the grant). */
  targetOrigins?: string[]
  browser?: VerifyBrowserDriver
  canary?: VerifyCanaryBroker
  hostMintLedger?: Parameters<typeof mintTenancyCanaryIntoLedger>[2] // run-scoped `kovo_tc_` tenancy-canary mint ledger (`mint_tenancy_canary`); session-local when omitted
  /** Host directory holding the socket, token and context. Created when omitted. */
  hostDir?: string
  maxRpcBodyBytes?: number
  /** Optional timeout for a single HTTP/h2/browser call. */
  callTimeoutMs?: number
  /** Optional shared per-run DerivedCapabilityVault; a fresh run-scoped vault is created when omitted. */
  capabilityVault?: DerivedCapabilityVault
  /** Optional 0600 file path for DerivedCapabilityVault persistence when capabilityVault is omitted. */
  capabilityPersistPath?: string
  /** Host-enforced CompositeProofReceipt verification options (never overridable by RPC callers). */
  compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  /** Maximum `capability.seal` attempts allowed per exchangeId (default 12, C-3 anti-oracle cap). */
  maxSealsPerExchange?: number
  /** Maximum `capability.seal` / crypto derivation calls allowed across the entire run (default 4096). */
  maxSealsPerRun?: number
  /** Maximum `capability.seal` calls allowed per (origin+path+persona) endpoint per run (default 256). */
  maxSealsPerEndpoint?: number
  /** Maximum `composite.verify` RPC calls allowed across the entire run (default from RunSafetyBudgets). */
  maxCompositeVerifiesPerRun?: number
  /** Maximum `async.awaitResult` RPC calls allowed across the entire run (R3-H-2). */
  maxAsyncPollCallsPerRun?: number
  /** Maximum `async.awaitResult` individual poll attempts allowed across the entire run (R3-H-2). */
  maxAsyncPollAttemptsPerRun?: number
  /** Optional unified RunSafetyBudgets policy overrides resolved via `resolveRunSafetyBudgets`. */
  safetyBudgets?: Partial<RunSafetyBudgets>
  /** Canonical request admission engine (defaults to the broker's engine). */
  admissionEngine?: RequestAdmissionEngine
  /** Run FindingSink: universal `ctx.prove.*` kernel confirmations persist through it when present. */
  findingSink?: FindingSink
  /**
   * Run-bound exchange recorder (`recordWireExchange` with run/assignment/secrets bound by the caller): every Plane-1
   * exchange a sink-persisted universal `ctx.prove.*` receipt cites is stored through it, so the confirmed finding
   * cites real `broker_exchanges` ids instead of ephemeral transcript ids.
   */
  exchangeRecorder?: { record(exchange: WireExchange): { readonly id: string } }
  /**
   * Captured working wire templates (live: the run's Plane-1 `capturedWireVault`): `ctx.prove.*({ captureId })` request
   * specs seed from them, and the explore server's `ctx.captured()` / `ctx.replay()` list and re-send them.
   */
  capturedWireStore?: ExploreCapturedWireStore
  /** The run's out-of-root FS sentinel host view (local lab runs; `ctx.prove.fileBoundary`). */
  fsSentinel?: LabFsSentinelHostView
  /** Submission oracle / vulnClass threaded into `ctx.prove.*` handlers (claim class when the script omits it). */
  defaultVulnClass?: string
}

export interface RpcPayload {
  op?: string
  args?: Record<string, unknown>
}

export interface AuthCapabilityActor {
  handle: string
  roleLabel: string | null
  role: RoleName | null
  tenant: string | null
}

export interface HostExchangeProvenance {
  timestampMs: number
  emittedCapabilities: Set<string>
  observedResponseDigests: Set<string>
  consumedCapabilities: Set<string>
  injectedRequestDigests: Set<string>
  cryptoAttestations: HostCryptoAttestation[]
  entityId?: string
  correlationIds: Set<string>
  evidenceRole?: string
  cleanSession?: boolean
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  rawRequestBody?: string
  rawRequestOrigin?: string
  rawRequestParts?: string[]
  kernelPathAndQuery?: string
  kernelRequestHeaders?: Record<string, string>
  kernelRequestBody?: string
  authCapabilityActor?: AuthCapabilityActor
  wireCredentialProvenance?: WireCredentialProvenance
  authPlacement?: HostAuthPlacement
  carrierText?: string
  raceBatchId?: string
}
