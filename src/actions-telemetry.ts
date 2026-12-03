/**
 * Server actions for strictly opt-in anonymous telemetry (consent, exact payload preview, ID reset).
 * Kept in its own module so `src/actions.ts` stays untouched; server code is loaded lazily so the
 * client bundle never pulls in `./server/*` (all capture happens server-side in `src/server/orchestration/telemetry/telemetry.ts`).
 */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'

export type { TelemetryState } from './server/app/rpc/telemetry.ts'

export const getTelemetryStateAction = createServerFn({ method: 'GET' })
  .handler(async () => {
    const { actionContext, telemetryRpc } = await import('./server/app/rpc/telemetry.ts')
    return telemetryRpc.getTelemetryState(actionContext())
  })

export const setTelemetryConsentAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    consent: z.enum(['enabled', 'disabled']),
    dismissPostRunPrompt: z.boolean().optional(),
  }))
  .handler(async ({ data }) => {
    const { actionContext, telemetryRpc } = await import('./server/app/rpc/telemetry.ts')
    return telemetryRpc.setTelemetryConsent(actionContext(), data)
  })

export const resetTelemetryIdAction = createServerFn({ method: 'POST' })
  .handler(async () => {
    const { actionContext, telemetryRpc } = await import('./server/app/rpc/telemetry.ts')
    return telemetryRpc.resetTelemetryId(actionContext())
  })
