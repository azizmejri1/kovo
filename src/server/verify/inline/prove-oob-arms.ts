/**
 * `prove.oob` arm assembly (split from `verify-prove-handlers-oob-race.ts`): resume the function-form finish
 * arms, send the object-form arms, and render the ordered proof transcript rows.
 */
import { asRecord } from '../../verify-claims.ts'
import {
  type ProveHttpExchangeResult,
  type ProveHandlerHost,
  proofEntry,
} from './verify-prove-handlers-shared.ts'
import {
  mintOobSsrfCanaries,
  oobImdsBoundaryUnavailable,
  renderOobSsrfPlaceholders,
  type OobSsrfCanaries,
} from './oob-ssrf-canaries.ts'
import { executeOobObjectArms } from './prove-oob-kernel-custody.ts'
import { unpackOobFinishArgs } from './oob-ssrf-readback-step.ts'

type OobHandle = { exchangeId: string; token: string; url: string; dnsHost: string }
type OobSubscription = { subscriptionId?: string; createdAt?: number; status?: string }
type OobArm = ProveHttpExchangeResult | null
interface OobArms {
  handle: OobHandle
  subscription: OobSubscription
  injection: OobArm
  inertTwin: OobArm
  probeReadback: OobArm
  controlReadback: OobArm
  injectionError: string | null
  ssrfCanaries: OobSsrfCanaries
  /** Set when the arms were refused before any target exchange was sent. */
  refusedBy?: 'oob_imds_boundary_unavailable'
}

/** `phase: 'finish'`: rebuild the start-phase handle and the arms the function-form `inject(handle)` already sent. */
export function resumeOobFinishArms(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  oobVulnClass: string,
): OobArms {
  const h = asRecord(args.handle)
  if (!h || typeof h.exchangeId !== 'string' || typeof h.token !== 'string') {
    throw new Error('prove.oob finish requires handle from prove.oob start.')
  }
  const handle = {
    exchangeId: h.exchangeId,
    token: h.token,
    url: String(h.url ?? ''),
    dnsHost: String(h.dnsHost ?? ''),
  }
  const { injection, inertControl, probeReadback, controlReadback } = unpackOobFinishArgs(args)
  const ssrfCanaries = host.transcript.get(handle.exchangeId)
    ? mintOobSsrfCanaries(host.canaryBroker, host.runId, oobVulnClass, args.handle, {
        handle,
        force: Boolean(h.readbackUrl || h.readbackJsonUrl || h.imdsUrl),
      })
    : { readback: null, imds: null }
  return {
    handle,
    subscription: (asRecord(args.subscription) ?? {}) as OobSubscription,
    injection,
    inertTwin: inertControl,
    probeReadback,
    controlReadback,
    injectionError:
      typeof args.injectionError === 'string' && args.injectionError ? args.injectionError : null,
    ssrfCanaries,
  }
}

/** Object-form `inject`: mint SSRF canaries for the fresh handle, render placeholders, and send the host arms. */
export async function runOobObjectArms(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  started: { handle: OobHandle; subscription: OobSubscription },
  opts: {
    readonly readbackSpec: unknown
    readonly explicitPersona: string | null | undefined
    readonly immediateMs: number
    readonly nonce: string
    readonly oobVulnClass: string
  },
): Promise<OobArms> {
  const { handle } = started
  const ssrfCanaries = mintOobSsrfCanaries(
    host.canaryBroker,
    host.runId,
    opts.oobVulnClass,
    args.inject,
    { handle },
  )
  if (oobImdsBoundaryUnavailable(args.inject, ssrfCanaries)) {
    return {
      ...started,
      injection: null,
      inertTwin: null,
      probeReadback: null,
      controlReadback: null,
      injectionError: null,
      ssrfCanaries,
      refusedBy: 'oob_imds_boundary_unavailable',
    }
  }
  const defaultCanaryUrl = ssrfCanaries.readback?.url ?? handle.url
  const render = (tpl: string) =>
    renderOobSsrfPlaceholders(tpl, ssrfCanaries)
      .split('{{canaryUrl}}')
      .join(defaultCanaryUrl)
      .split('{{canaryToken}}')
      .join(handle.token)
      .split('{{canaryHost}}')
      .join(handle.dnsHost)
  const executed = await executeOobObjectArms(host, {
    injectSpec: args.inject,
    readbackSpec: opts.readbackSpec,
    render,
    ssrfCanaries,
    ...(opts.explicitPersona ? { defaultPersona: opts.explicitPersona } : {}),
    immediateMs: opts.immediateMs,
    nonce: opts.nonce,
  })
  return { ...started, ...executed, ssrfCanaries }
}

/** Fail-closed `prove.oob` result for arms refused before any target exchange (no literal placeholders sent). */
export function oobArmsRefused(
  arms: OobArms,
  refusedBy: NonNullable<OobArms['refusedBy']>,
): Record<string, unknown> {
  const { handle, subscription } = arms
  return {
    ok: false,
    confirmed: false,
    claims: [],
    endpoint: null,
    token: handle.token,
    url: handle.url,
    dnsHost: handle.dnsHost,
    hit: false,
    stage: 'none',
    promoted: false,
    subscriptionId: subscription.subscriptionId ?? null,
    exchanges: { mint: handle.exchangeId, injection: null, wait: null },
    rejectedBy: refusedBy,
    missingEvidence: ['imds_metadata_target'],
    reason:
      'The inject template references {{imdsUrl}}/{{imdsBaseUrl}}, but this run has no simulated IMDS target; ' +
      'no probe was sent. Use {{readbackUrl}} or {{canaryUrl}} instead.',
    transcriptSummary: oobProofTranscript(arms, undefined, false),
  }
}

/** Ordered `transcriptSummary` rows of a settled `prove.oob` (mint, subscribe, control/probe arms, wait). */
export function oobProofTranscript(
  arms: OobArms,
  waitExchangeId: string | undefined,
  hit: boolean,
): Array<Record<string, unknown>> {
  const { handle, subscription, inertTwin, controlReadback, injection, probeReadback } = arms
  const mintEntry = {
    exchangeId: handle.exchangeId,
    role: 'oob_mint',
    personaHandle: null,
    method: 'MINT',
    pathAndQuery: '/',
    status: null,
    durationMs: 0,
  }
  return [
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
    ...(inertTwin ? [proofEntry('oob_inert_control', inertTwin)] : []),
    ...(controlReadback ? [proofEntry('oob_control_readback', controlReadback)] : []),
    ...(injection ? [proofEntry('oob_injection', injection)] : []),
    ...(probeReadback ? [proofEntry('oob_probe_readback', probeReadback)] : []),
    ...(waitExchangeId
      ? [
          {
            exchangeId: waitExchangeId,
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
  ]
}
