/** RPC handlers for project personas: vault CRUD and live sign-in verification (`src/actions.ts`). */
import {
  createProjectPersona,
  deleteProjectPersona,
  listProjectPersonas,
  updateProjectPersona,
} from '../../boundary/custody/vault.ts'
import { testPersonaAuth } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'

function listPersonas({ store }: ActionContext, data: { projectId: string }) {
  return listProjectPersonas(store(), data.projectId)
}

function registerPersona({ store }: ActionContext, data: Parameters<typeof createProjectPersona>[1]) {
  return createProjectPersona(store(), data)
}

function updatePersona({ store }: ActionContext, data: Parameters<typeof updateProjectPersona>[1]) {
  return updateProjectPersona(store(), data)
}

function removePersona({ store }: ActionContext, data: Parameters<typeof deleteProjectPersona>[1]) {
  return deleteProjectPersona(store(), data)
}

function checkPersonaAuth({ store, execution }: ActionContext, data: Parameters<typeof testPersonaAuth>[2]) {
  return testPersonaAuth(store(), execution().broker, data, execution().personaAuth)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const personasRpc = Object.freeze({
  listPersonas,
  registerPersona,
  updatePersona,
  removePersona,
  checkPersonaAuth,
})
