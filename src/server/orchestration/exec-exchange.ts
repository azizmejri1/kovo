import type { SecretMatch } from '../redact.ts'
import { recordProfileFailure, recordProfileSuccess } from '../runtime/llm/model-settings.ts'
import type { Store } from '../store.ts'

export {
  ExecServiceModule,
  createExchangeRecorder,
  findFindingRow,
  findPatchableFindingRow,
  recordBrokerExchange,
  recordReportedFindingCoverage,
  type ExecActiveJob,
  type ExecCapture,
  type ExecCoreServices,
  type ExecReviewInput,
  type ExecTier3ApprovalInput,
  type RecordBrokerExchangeOptions,
} from '../verify/inline/exec-verify-exchange.ts'

/** Public (secret-free) persona descriptor; keeps structured `privilege` / `tenantRef` for privilege ranking. */
export interface PublicGrantPersona {
  handle: string
  roleLabel: string
  originAllowlist: string[]
  privilege: string | null
  tenantRef: string | null
  configIndex: number
}

export type ExecCoordinatorTask = { controller: AbortController; goalRevision: number; scopeRevision?: number }

export type ExchangeSecretCapabilityKind = 'signing_material' | 'scoped_token'

export interface ExchangeSecretPromotionInput {
  runId: string; origin: string; method: string; pathAndQuery: string; status: number
  personaHandle?: string | null; secretMatches?: readonly SecretMatch[] | null; exchangeId?: string
}

export function llmRunHooks(storage: Store, runId: string) {
  return {
    runId,
    onUsage: (u: { costUsd: number; inputTokens: number; outputTokens: number }) =>
      storage.recordLlmSpend(runId, { usd: u.costUsd, tokens: u.inputTokens + u.outputTokens }),
    onProfileSuccess: (id: string) => recordProfileSuccess(id, storage),
    onProfileFailure: (id: string, err: string | Error, hard: boolean) => recordProfileFailure(id, err, hard, storage),
  }
}
