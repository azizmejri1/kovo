/**
 * Server functions for Settings → Code Auditor backend (Dual-Role Code Auditor). Kept in their own module so
 * `src/actions.ts` stays untouched; handlers load lazily, so the client bundle never pulls in `./server/*`.
 * Validators come from the client-safe `code-auditor-settings.ts` schema the server also parses the stored value with.
 */
import { createServerFn } from '@tanstack/react-start'
import {
  codeAuditorBackendSettings,
  codeAuditorBridgeHealthInput,
} from './shared/code-auditor-settings.ts'

export const getCodeAuditorBackendAction = createServerFn({ method: 'GET' }).handler(async () => {
  const [{ actionContext }, { modelsRpc }] = await Promise.all([
    import('./server/app/action-context.ts'),
    import('./server/app/rpc/models.ts'),
  ])
  return modelsRpc.codeAuditorBackendState(actionContext())
})

export const saveCodeAuditorBackendAction = createServerFn({ method: 'POST' })
  .validator(codeAuditorBackendSettings)
  .handler(async ({ data }) => {
    const [{ actionContext }, { modelsRpc }] = await Promise.all([
      import('./server/app/action-context.ts'),
      import('./server/app/rpc/models.ts'),
    ])
    return modelsRpc.saveCodeAuditorBackend(actionContext(), data)
  })

export const testCliBridgeHealthAction = createServerFn({ method: 'POST' })
  .validator(codeAuditorBridgeHealthInput)
  .handler(async ({ data }) => {
    const { modelsRpc } = await import('./server/app/rpc/models.ts')
    return modelsRpc.testCliBridgeHealth(data)
  })
