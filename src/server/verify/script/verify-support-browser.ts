/**
 * Verify-layer browser adapter: the `ScopedBrowser` / `VerifyBrowserDriver` structural shapes and the
 * read-only adapter that wraps a run-scoped `ScopedBrowser` as a `VerifyBrowserDriver`.
 * Split out of `verify-support.ts` (which owns the run/grant registry and re-exports these types).
 */
import type { Grant } from '../../boundary/transport/broker.ts'

// ---------------------------------------------------------------------------
// P1 #6: ScopedBrowser -> VerifyBrowserDriver adapter & run/grant registry
// ---------------------------------------------------------------------------

export interface ScopedBrowserLike {
  visitPage(
    req: {
      origin: string
      pathAndQuery: string
      persona?: string
      runId?: string
      assignmentId?: string
      selector?: string
      timeoutMs?: number
      readOnlyMode?: boolean
    },
    grant: Grant,
    signal: AbortSignal,
  ): Promise<{
    finalUrl: string
    title: string
    status: number | null
    domSnippet: string
    canaryCheck?: { token: string | null; triggered: boolean; attested?: boolean }
    attestedSinks?: string[]
    attestation?: { verified: boolean; attestedSinks: string[] }
  }>
}

export interface VerifyBrowserDriverLike {
  open(
    request: {
      url: string
      origin: string
      personaHandle: string | null
      headers: Record<string, string>
      waitForSelector?: string
      timeoutMs: number
    },
    signal: AbortSignal,
  ): Promise<{
    status: number
    url: string
    html: string
    title?: string
    executedSentinels?: string[]
  }>
}

/** Wrap a `ScopedBrowser` instance as a `VerifyBrowserDriver` for `VerifyRpcServer` (`ctx.browser()`). */
export function createScopedBrowserVerifyDriver(
  browser: ScopedBrowserLike,
  ctx: { grant: Grant; runId: string; assignmentId: string },
): VerifyBrowserDriverLike {
  return {
    async open(request, signal) {
      const parsed = new URL(request.url)
      const pathAndQuery = `${parsed.pathname}${parsed.search}${parsed.hash}`
      const visit = await browser.visitPage(
        {
          origin: request.origin,
          pathAndQuery,
          ...(request.personaHandle ? { persona: request.personaHandle } : {}),
          runId: ctx.runId,
          assignmentId: ctx.assignmentId,
          ...(request.waitForSelector ? { selector: request.waitForSelector } : {}),
          timeoutMs: request.timeoutMs,
          readOnlyMode: true,
        },
        ctx.grant,
        signal,
      )
      const sentinels = new Set<string>()
      for (const sink of visit.attestedSinks ?? []) if (sink) sentinels.add(sink)
      if (visit.attestation?.verified) {
        for (const sink of visit.attestation.attestedSinks ?? []) if (sink) sentinels.add(sink)
      }
      if (visit.canaryCheck?.attested && visit.canaryCheck.token) {
        sentinels.add(visit.canaryCheck.token)
      }
      return {
        status: visit.status ?? 200,
        url: visit.finalUrl || request.url,
        html: visit.domSnippet ?? '',
        ...(visit.title ? { title: visit.title } : {}),
        executedSentinels: [...sentinels],
      }
    },
  }
}
