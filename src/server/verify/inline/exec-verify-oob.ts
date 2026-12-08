/**
 * Late async OOB callback promotion for inline verification (split from `exec-verify.ts`): run-scoped
 * request-side carrier records and ProofReceipt verification of durable `pending_oob` promotions
 * (persistence of the resulting finding lives in `exec-verify-finding-store.ts`).
 */
import { eq } from 'drizzle-orm'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { buildOobReceipt, verifyReceipt, type ReceiptOobEvent } from '../../proof-receipt.ts'
import { canaries } from '../../storage/schema.ts'
import type { Run, Store } from '../../store.ts'
import { probeCanaryClass } from './exec-verify-finding-identity.ts'
import type { OobReceiptFindingInput } from './exec-verify-finding-store.ts'

/** H-20: Run-scoped request-side carrier recorded for late async OOB callback promotion. */
export interface OobCarrierRecord {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  status: number
  personaHandle: string | null
  assignmentId: string | null
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  requestBody: string
  responseBody: string
}

/** Host seams `convertOobPromotionsToFindings` needs from the owning `ExecVerifier`. */
export interface OobPromotionDeps {
  storage: Store
  approvedOriginsSet: (run: Run) => Set<string>
  getOobCarrier: (runId: string, token: string) => OobCarrierRecord | undefined
  persistReceiptFinding: (run: Run, input: OobReceiptFindingInput) => boolean
}

export function convertOobPromotionsToFindings(
  deps: OobPromotionDeps,
  runId: string,
  promotions: ReturnType<CanaryBroker['promoteLate']>,
): number {
  if (promotions.length === 0) return 0
  let run: Run
  try {
    run = deps.storage.run(runId)
  } catch {
    return 0
  }
  if (run.status !== 'running') return 0
  const approved = deps.approvedOriginsSet(run)
  let converted = 0
  for (const promotion of promotions) {
    const subscription = promotion.subscription
    let canary: typeof canaries.$inferSelect | undefined
    try {
      canary = deps.storage.db
        .select()
        .from(canaries)
        .where(eq(canaries.id, subscription.canaryId))
        .get()
    } catch {
      canary = undefined
    }
    if (!canary) continue
    const classified = probeCanaryClass(canary.purpose)
    if (!classified) continue
    if (!approved.has(classified.origin)) continue
    // H-20: The exact request that carried the canary is the causal binding; consult the
    // run-scoped request-side carrier map first (captures `prove.oob` / `kovo_verify` injections
    // that bypass `broker_exchanges`), then fall back to stored exchanges using request-side
    // fields ONLY (never echo-only response bodies).
    const recordedCarrier = deps.getOobCarrier(runId, subscription.token)
    let carrier:
      | {
          id: string
          origin: string
          method: string
          pathAndQuery: string
          status: number
          personaHandle: string | null
          assignmentId: string | null
          reqHeaders: Record<string, string>
          respHeaders: Record<string, string>
          bodyPreview: string
          requestBody?: string
        }
      | undefined
    if (recordedCarrier && approved.has(recordedCarrier.origin)) {
      const reqSide = `${recordedCarrier.pathAndQuery}\n${JSON.stringify(recordedCarrier.reqHeaders ?? {})}\n${recordedCarrier.requestBody ?? ''}`
      if (reqSide.includes(subscription.token)) {
        carrier = {
          id: recordedCarrier.exchangeId,
          origin: recordedCarrier.origin,
          method: recordedCarrier.method,
          pathAndQuery: recordedCarrier.pathAndQuery,
          status: recordedCarrier.status,
          personaHandle: recordedCarrier.personaHandle,
          assignmentId: recordedCarrier.assignmentId,
          reqHeaders: recordedCarrier.reqHeaders,
          respHeaders: recordedCarrier.respHeaders,
          bodyPreview: recordedCarrier.responseBody.slice(0, 4_096),
          requestBody: recordedCarrier.requestBody,
        }
      }
    }
    if (!carrier) {
      try {
        // C7: SQL-pushed request-side carrier lookup over the whole run (no 100-row FTS/LIKE window).
        const [found] = deps.storage.findingsRepo.findExchangesWithRequestCarrier(
          runId,
          subscription.token,
          { approvedOrigins: approved, limit: 1 },
        )
        if (found) {
          carrier = {
            id: found.id,
            origin: found.origin,
            method: found.method,
            pathAndQuery: found.pathAndQuery,
            status: found.status,
            personaHandle: found.personaHandle,
            assignmentId: found.assignmentId,
            reqHeaders: found.reqHeaders ?? {},
            respHeaders: found.respHeaders ?? {},
            bodyPreview: found.bodyPreview,
          }
        }
      } catch {
        carrier = undefined
      }
    }
    if (!carrier) continue
    const receipt = buildOobReceipt({
      vulnClass: classified.vulnClass,
      origin: classified.origin,
      method: carrier.method,
      pathAndQuery: carrier.pathAndQuery,
      ...(classified.param ? { param: classified.param } : {}),
      exchangeIds: [carrier.id],
      oobEventId: subscription.id,
      claimedDelta: `The target fetched the injected ${classified.vulnClass.toUpperCase()} canary after its HTTP response (durable ${promotion.stage} callback).`,
    })
    const oobEvent: ReceiptOobEvent = {
      id: subscription.id,
      callbackId: promotion.callback.callbackId,
      canaryId: subscription.canaryId,
      token: subscription.token,
      targetOrigin: classified.origin,
      delivered: true,
      stage: promotion.stage,
      receivedAtMs: promotion.callback.receivedAt,
      latencyMs: promotion.latencyMs,
    }
    let body = carrier.bodyPreview
    if (carrier.requestBody === undefined) {
      try {
        body = deps.storage.getExchange(runId, carrier.id).body
      } catch {
        /* preview is enough */
      }
    }
    const carrierText = [
      carrier.pathAndQuery,
      JSON.stringify(carrier.reqHeaders ?? {}),
      carrier.requestBody ?? '',
    ]
      .filter(Boolean)
      .join('\n')
    const verification = verifyReceipt(receipt, {
      entries: [
        {
          exchangeId: carrier.id,
          step: {
            id: carrier.id,
            arm: 'probe',
            method: carrier.method,
            route: carrier.pathAndQuery.split('?')[0] ?? carrier.pathAndQuery,
            pathAndQuery: carrier.pathAndQuery,
            status: carrier.status,
            actor: {
              handle: carrier.personaHandle,
              role: null,
              tenant: null,
              auth: 'unknown',
              sameSite: null,
            },
            body,
            requestHeaders: carrier.reqHeaders ?? null,
            responseHeaders: carrier.respHeaders ?? null,
          },
          carrierText,
        },
      ],
      oobEvents: [oobEvent],
    })
    if (!verification.confirmed) {
      try {
        deps.storage.event(
          runId,
          'oob.receipt_rejected',
          `OOB promotion for canary ${subscription.canaryId} did not verify: ${verification.reason}`,
          {
            canaryId: subscription.canaryId,
            subscriptionId: subscription.id,
            reason: verification.reason,
          },
        )
      } catch {
        /* store closed */
      }
      continue
    }
    try {
      if (
        deps.persistReceiptFinding(run, {
          vulnClass: classified.vulnClass,
          origin: classified.origin,
          param: classified.param,
          carrier,
          receipt,
          verification,
          subscriptionId: subscription.id,
        })
      )
        converted += 1
    } catch {
      /* persistence is best-effort; never fail the drain */
    }
  }
  return converted
}
