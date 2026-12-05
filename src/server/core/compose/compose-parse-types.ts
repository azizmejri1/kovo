/** Public Compose parse types and the fail-closed `ComposeParseError` (re-exported by `compose-parse.ts`). */
export class ComposeParseError extends Error {
  readonly lineNumber?: number

  constructor(message: string, lineNumber?: number) {
    super(
      lineNumber === undefined
        ? `Compose parse error: ${message}`
        : `Compose parse error (line ${lineNumber}): ${message}`,
    )
    this.name = 'ComposeParseError'
    this.lineNumber = lineNumber
  }
}

export interface ComposeParseOptions {
  /** Explicit interpolation environment map (e.g. from a compose `.env` file). Defaults to `{}` and never reads host `process.env`. */
  env?: Record<string, string | undefined>
  /** Hard cap on `services` entries. Defaults to 6 (LabRunner container budget). */
  maxServices?: number
  maxBytes?: number
}

export interface ComposeVolumeSpec {
  type: 'bind' | 'volume' | 'tmpfs'
  source?: string
  target?: string
  readOnly?: boolean
  raw: string
}

export interface ComposeHealthcheckSpec {
  test?: string | string[]
  intervalMs?: number
  timeoutMs?: number
  retries?: number
  startPeriodMs?: number
  disabled?: boolean
}

export interface ComposeBuildSpec {
  context: string
  dockerfile?: string
  target?: string
  args?: Record<string, string>
}

export interface NormalizedComposeService {
  name: string
  image?: string
  build?: ComposeBuildSpec
  command?: string | string[]
  entrypoint?: string | string[]
  environment?: Record<string, string>
  expose: number[]
  ports: string[]
  dependsOn: string[]
  volumes: ComposeVolumeSpec[]
  healthcheck?: ComposeHealthcheckSpec
  networks: string[]
  networkAliases: string[]
  user?: string
  workingDir?: string
  restart?: string
}

export interface ComposeServiceSource {
  name: string
  /** Raw (interpolated) service mapping; used by the lab-runner security scan. */
  config: Record<string, unknown>
  /** Normalized structural view of the same service. */
  normalized: NormalizedComposeService
}

export interface ParsedComposeDocument {
  version?: string
  name?: string
  services: ComposeServiceSource[]
}
