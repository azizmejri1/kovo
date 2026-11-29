/** RPC handlers for IdP-agnostic Browser Session personas (`src/actions-auth-capture.ts`). */
import {
  registerBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaFromAction,
} from '../../boundary/auth/browser-session-auth.ts'
import type { ActionContext } from '../action-context.ts'

export { actionContext } from '../action-context.ts'

export function registerBrowserSessionPersona(
  { store }: ActionContext,
  data: Parameters<typeof registerBrowserSessionPersonaFromAction>[1],
) {
  return registerBrowserSessionPersonaFromAction(store(), data)
}

export function updateBrowserSessionPersona(
  { store }: ActionContext,
  data: Parameters<typeof updateBrowserSessionPersonaFromAction>[1],
) {
  return updateBrowserSessionPersonaFromAction(store(), data)
}
