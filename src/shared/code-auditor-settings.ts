/**
 * Client-safe schema for the persisted Dual-Role Code Auditor backend setting (Settings → Code Auditor backend).
 * Shared by the server-function validator (`src/actions-code-auditor.ts`) and the server-side parser of the stored
 * value (`src/server/app/rpc/models.ts`), so the UI, the RPC and the store can never drift.
 *
 * The setting never carries a secret: the bridge bearer token stays in the server environment
 * (`KOVO_CLI_BRIDGE_TOKEN`) and the UI only learns whether one is configured.
 */
import { z } from 'zod'
import { id } from '../domain.ts'

export const CODE_AUDITOR_CLI_PROVIDERS = ['claude', 'codex', 'gemini'] as const
export type CodeAuditorCliProvider = (typeof CODE_AUDITOR_CLI_PROVIDERS)[number]

export const CODE_AUDITOR_CLI_PROVIDER_LABELS: Readonly<Record<CodeAuditorCliProvider, string>> = {
  claude: 'Claude Code',
  codex: 'Codex CLI',
  gemini: 'Gemini CLI',
}

const escalation = z.enum(['selective', 'all'])
export type CodeAuditorEscalationSetting = z.output<typeof escalation>

export const codeAuditorBackendSettings = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('default') }),
  z.object({ kind: z.literal('profile'), profileId: id, escalation }),
  z.object({
    kind: z.literal('cli_bridge'),
    provider: z.enum(CODE_AUDITOR_CLI_PROVIDERS),
    /** Optional CLI model override; empty means the CLI's own default. */
    model: z
      .string()
      .trim()
      .max(80)
      .regex(/^[a-zA-Z0-9._:/-]*$/, 'Model override may only use letters, digits and . _ : / -'),
    /** `unix:///abs/socket` or `http://127.0.0.1:<port>`; the server re-validates it as loopback-only. */
    bridgeAddr: z.string().trim().min(1).max(512),
    escalation,
  }),
])
export type CodeAuditorBackendSettings = z.output<typeof codeAuditorBackendSettings>
export type CodeAuditorBackendKind = CodeAuditorBackendSettings['kind']

export const DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS: CodeAuditorBackendSettings = { kind: 'default' }

export const codeAuditorBridgeHealthInput = z.object({
  bridgeAddr: z.string().trim().min(1).max(512),
  provider: z.enum(CODE_AUDITOR_CLI_PROVIDERS),
})

/** What Settings renders: the saved backend plus whether the server holds a bridge token (never the token). */
export interface CodeAuditorBackendState {
  readonly settings: CodeAuditorBackendSettings
  readonly bridgeTokenConfigured: boolean
}

/** Fixed, secret-free outcome of a bridge `GET /v1/health` probe (never the address, socket path or token). */
export interface CodeAuditorBridgeHealth {
  readonly status: 'ok' | 'unavailable'
  readonly reason:
    | 'ok'
    | 'invalid_address'
    | 'token_missing'
    | 'bridge_unreachable'
    | 'provider_unavailable'
  readonly providers: Readonly<Record<CodeAuditorCliProvider, boolean>>
}
