/**
 * `kovo scan` Dual-Role Code Auditor flags (split from `scripts/cli.ts`): parse + validate the opt-in auditor backend.
 * No flag => the default single-model auditor. Misconfiguration (unknown provider, non-loopback bridge address,
 * missing / short bridge token, conflicting flags) fails before any SQLite / engine work; the token is never echoed.
 */
import {
  CLI_BRIDGE_PROVIDER_NAMES,
  createCliBridgeClient,
  type CliBridgeProviderName,
} from '../../src/server/runtime/llm/cli-bridge-client.ts'
import { runtimeConfigEnv } from '../../src/server/core/config/index.ts'
import {
  DEFAULT_CODE_AUDITOR_BACKEND,
  type CodeAuditorBackendConfig,
  type CodeAuditorEscalation,
} from '../../src/server/engine/code-auditor-backend.ts'

export const AUDITOR_BACKEND_HELP: readonly string[] = [
  '  --auditor-profile <id|name> Dual-role auditor: run Code Auditor missions on this model profile (hunters stay on',
  '                             the primary profile). Default: one model for everything',
  '  --auditor-cli-bridge <addr> Opt-in: route auditor missions to the host read-only CLI bridge',
  '                             (scripts/kovo-cli-bridge.mjs) at unix:///<socket> or http://127.0.0.1:<port>',
  '  --auditor-cli-provider <p> Bridge CLI: claude|codex|gemini (default: claude)',
  '  --auditor-cli-model <m>    Bridge CLI model override',
  '  --auditor-cli-token-file <path> Bridge bearer token file (default: $KOVO_CLI_BRIDGE_TOKEN)',
  '  --auditor-escalation <e>   all (every mission + skeptic) | selective (Tier A/D missions + Gate-B skeptic only)',
  '                             on the auditor backend; failures always fall back to the primary model',
]

const FLAGS = [
  '--auditor-profile',
  '--auditor-cli-bridge',
  '--auditor-cli-provider',
  '--auditor-cli-model',
  '--auditor-cli-token-file',
  '--auditor-escalation',
] as const
type AuditorFlag = (typeof FLAGS)[number]
export type AuditorBackendFlags = Partial<Record<AuditorFlag, string>>

export const isAuditorBackendFlag = (arg: string): arg is AuditorFlag =>
  (FLAGS as readonly string[]).includes(arg)

const MODEL_RE = /^[a-zA-Z0-9._:/-]{1,80}$/

/** Resolve the collected flags into the run's auditor backend (validates the bridge address + token up front). */
export function resolveAuditorBackendFlags(
  flags: AuditorBackendFlags,
  noLlm: boolean,
  env: Readonly<Record<string, string | undefined>> = runtimeConfigEnv(),
): CodeAuditorBackendConfig {
  const profile = flags['--auditor-profile']?.trim()
  const bridge = flags['--auditor-cli-bridge']?.trim()
  const escalationRaw = flags['--auditor-escalation']
  if (!profile && !bridge) {
    const stray = FLAGS.filter(f => flags[f] !== undefined)
    if (stray.length > 0)
      throw new Error(`${stray.join(', ')} require --auditor-profile or --auditor-cli-bridge.`)
    return DEFAULT_CODE_AUDITOR_BACKEND
  }
  if (noLlm)
    throw new Error('Auditor backend flags drive the agentic Code Auditor; not with --no-llm.')
  if (profile && bridge)
    throw new Error('Pass only one of --auditor-profile or --auditor-cli-bridge.')
  if (escalationRaw !== undefined && escalationRaw !== 'all' && escalationRaw !== 'selective')
    throw new Error('--auditor-escalation must be all or selective.')
  const escalation = escalationRaw as CodeAuditorEscalation | undefined
  const esc = escalation ? { escalation } : {}
  if (profile) {
    const cliOnly = FLAGS.filter(f => f.startsWith('--auditor-cli-') && flags[f] !== undefined)
    if (cliOnly.length > 0) throw new Error(`${cliOnly.join(', ')} require --auditor-cli-bridge.`)
    return { kind: 'profile', profileId: profile, ...esc }
  }
  const provider = (flags['--auditor-cli-provider'] ?? 'claude') as CliBridgeProviderName
  if (!CLI_BRIDGE_PROVIDER_NAMES.includes(provider))
    throw new Error(
      `--auditor-cli-provider must be one of ${CLI_BRIDGE_PROVIDER_NAMES.join(', ')}.`,
    )
  const model = flags['--auditor-cli-model']
  if (model !== undefined && !MODEL_RE.test(model))
    throw new Error('--auditor-cli-model has an invalid model id.')
  const tokenFile = flags['--auditor-cli-token-file']
  // Fail fast on a bad address / unreadable or short token (the client throws secret-free messages).
  createCliBridgeClient({ addr: bridge!, ...(tokenFile ? { tokenFile } : {}), env })
  return {
    kind: 'cli_bridge',
    provider,
    bridgeAddr: bridge!,
    ...(model ? { model } : {}),
    ...(tokenFile ? { tokenFile } : {}),
    ...esc,
  }
}
