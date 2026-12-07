/** Type surface for `cli-bridge-core.mjs` (opt-in host-side read-only CLI agent bridge). */
import type { SpawnOptions } from 'node:child_process'
import type { Server } from 'node:http'

export type CliBridgeProvider = 'claude' | 'codex' | 'gemini'
export interface ProviderSpawnInput {
  readonly provider: string
  readonly model?: string
  readonly systemPrompt: string
  readonly userPrompt: string
  readonly outputJsonSchema?: Record<string, unknown>
  readonly maxTurns?: number
  readonly cwd: string
  readonly env?: Record<string, string | undefined>
  readonly bin?: string
}
export interface ProviderSpawnSpec {
  readonly provider: string
  readonly bin: string
  readonly args: readonly string[]
  readonly stdin: string
  readonly options: SpawnOptions & {
    readonly cwd: string
    readonly env: Record<string, string>
    readonly shell: false
  }
}
export interface CliBridgeServerOptions {
  readonly token: string
  readonly snapshotsRoot?: string
  readonly maxConcurrency?: number
  readonly bins?: Partial<Record<string, string>>
  readonly env?: Record<string, string | undefined>
  readonly tmpRoot?: string
  readonly killGraceMs?: number
  readonly minTimeoutMs?: number
}
export interface CliBridgeServer {
  readonly server: Server
  readonly maxConcurrency: number
  readonly activeMissions: number
  providers(): Record<CliBridgeProvider, { available: boolean }>
  close(): Promise<void>
}
export declare const CLI_BRIDGE_PROTOCOL_VERSION: 1
export declare const CLI_BRIDGE_PROVIDERS: readonly CliBridgeProvider[]
export declare const CLAUDE_READ_ONLY_TOOLS: string
export declare function buildProviderSpawnSpec(input: ProviderSpawnInput): ProviderSpawnSpec
export declare function createCliBridgeServer(opts: CliBridgeServerOptions): CliBridgeServer
export declare function listenCliBridge(
  bridge: CliBridgeServer,
  target: { socket?: string; port?: number },
): Promise<string>
