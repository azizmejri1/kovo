/** RPC handlers for opt-in anonymous telemetry consent, payload preview, and install-ID reset (`src/actions-telemetry.ts`). */
import { getTelemetryState, resetTelemetryInstallId, setTelemetryConsent } from '../../orchestration/telemetry/telemetry.ts'
import type { ActionContext } from '../action-context.ts'

export { actionContext } from '../action-context.ts'
export type { TelemetryState } from '../../orchestration/telemetry/telemetry.ts'

function getTelemetryStateHandler({ store }: ActionContext) {
  return getTelemetryState(store())
}

async function setTelemetryConsentHandler(
  { store }: ActionContext,
  data: { consent: 'enabled' | 'disabled'; dismissPostRunPrompt?: boolean },
) {
  const db = store()
  await setTelemetryConsent(db, data.consent, { dismissPostRunPrompt: data.dismissPostRunPrompt === true })
  return getTelemetryState(db)
}

function resetTelemetryIdHandler({ store }: ActionContext) {
  const db = store()
  resetTelemetryInstallId(db)
  return getTelemetryState(db)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const telemetryRpc = Object.freeze({
  getTelemetryState: getTelemetryStateHandler,
  setTelemetryConsent: setTelemetryConsentHandler,
  resetTelemetryId: resetTelemetryIdHandler,
})
