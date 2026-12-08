/**
 * `cli_bridge` frontier missions of the Dual-Role Code Auditor (`code-auditor-backend.ts`): ONE read-only CLI session
 * (`scripts/kovo-cli-bridge.mjs`, jailed to the run's repo snapshot) per frontier mission. The bridge answers with the
 * `emit_blueprint` arguments verbatim (one schema, never a copy) plus guard contracts; `bridgeMissionActions` turns
 * them into the ordered host actions a model turn would have issued (a host `read_source` anchor ahead of each
 * `emit_blueprint`), so every candidate walks the identical Gate A + Gate B admission path.
 */
import { createHash } from 'node:crypto'
import { basename } from 'node:path'
import {
  CODE_AUDITOR_POOL_BOUNDS,
  CODE_AUDITOR_SKEPTIC_BOUNDS,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CliBridgeClient } from '../runtime/llm/cli-bridge-client.ts'
import type { CodeAuditorBackendConfig } from './code-auditor-backend.ts'
import { EMIT_BLUEPRINT_TOOL, text } from './code-auditor-emit.ts'
import {
  CODE_AUDITOR_MISSION_SYSTEM_PREFIX,
  posixRepoPath,
  type CodeAuditorMission,
} from './code-auditor-missions.ts'
import type { GuardContract } from './swarm-blueprint-gate.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'
import { READ_SOURCE_TOOL } from './tools/registry.ts'

type CliBridgeBackendConfig = Extract<CodeAuditorBackendConfig, { readonly kind: 'cli_bridge' }>

export type BridgeMissionOutcome =
  | {
      readonly ok: true
      readonly actions: readonly SwarmWorkerAction[]
      readonly guardContracts: readonly GuardContract[]
      /** Blueprints past the per-mission cap (reported, never silently dropped). */
      readonly truncated: number
    }
  | { readonly ok: false; readonly reason: string }

export interface BridgeMissionInput {
  readonly mission: CodeAuditorMission
  readonly kickoff: string
  readonly origins: readonly string[]
  readonly signal: AbortSignal
  readonly deadlineAt?: number
}

const BRIDGE_GUARD_CONTRACT_SCHEMA = {
  type: 'object',
  properties: {
    guardSymbol: { type: 'string' },
    file: { type: 'string' },
    line: { type: 'number' },
    summary: { type: 'string' },
  },
  required: ['guardSymbol', 'file', 'summary'],
  additionalProperties: false,
} as const

/** Bridge output contract: `emit_blueprint` arguments verbatim (one schema, never a copy) + guard contracts. */
const BRIDGE_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    blueprints: { type: 'array', items: EMIT_BLUEPRINT_TOOL.parameters },
    guardContracts: { type: 'array', items: BRIDGE_GUARD_CONTRACT_SCHEMA },
  },
  required: ['blueprints', 'guardContracts'],
  additionalProperties: false,
}

const BRIDGE_OUTPUT_RULES =
  'You run read-only inside the repository checkout (no network, no writes, no execution). Audit the mission ' +
  'targets below by reading the source, then answer with ONE JSON object {"blueprints": [...], "guardContracts": ' +
  '[...]} and nothing else. Each blueprint carries the emit_blueprint arguments: ' +
  EMIT_BLUEPRINT_TOOL.description +
  ' Each guardContract is {guardSymbol, file, line, summary} for a guard whose enforced contract you verified in ' +
  'source. Use repo-relative paths of files you actually read; return empty arrays when nothing qualifies.'

const EMIT_ARG_KEYS: readonly string[] = Object.keys(
  (EMIT_BLUEPRINT_TOOL.parameters as { properties: Record<string, unknown> }).properties,
)

/** The bridge's opaque snapshot id for the run's repo checkout (its directory name), when it is a valid id. */
/** Bridge task-ID contract: ASCII-safe, `<= 128` chars (the bridge rejects ids > 200 with `invalid_task_id`). */
const BRIDGE_TASK_ID_MAX = 128
const BRIDGE_TASK_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/
const BRIDGE_TASK_ID_HASH_HEX = 16

/**
 * Deterministic bridge task ID for a mission ID. Ids already matching the bridge-safe charset pass through
 * unchanged; anything else becomes `<slug>~<sha256-16>` of the ORIGINAL id. `~` is outside the pass-through
 * charset, so a rewritten id can never collide with a pass-through id, and distinct originals differ by hash.
 */
export function bridgeTaskId(missionId: string): string {
  if (BRIDGE_TASK_ID_RE.test(missionId)) return missionId
  const hash = createHash('sha256')
    .update(missionId)
    .digest('hex')
    .slice(0, BRIDGE_TASK_ID_HASH_HEX)
  const slug = missionId
    .replace(/[^A-Za-z0-9._:-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, BRIDGE_TASK_ID_MAX - BRIDGE_TASK_ID_HASH_HEX - 1)
  return `${slug || 'mission'}~${hash}`
}

const snapshotIdOf = (repoDir: string): string | undefined => {
  const id = repoDir ? basename(repoDir) : ''
  return /^[a-zA-Z0-9_-]{1,128}$/.test(id) ? id : undefined
}

const asRecord = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined

/** A host `read_source` of the skeptic-radius window around a cited line (the file head when uncited). */
function readWindow(path: string, line: number | undefined): SwarmWorkerAction {
  const radius = CODE_AUDITOR_SKEPTIC_BOUNDS.sliceRadiusLines
  const at = typeof line === 'number' && line > 0 ? Math.floor(line) : 1
  return {
    tool: READ_SOURCE_TOOL.name,
    path,
    startLine: Math.max(1, at - radius),
    endLine: at + radius,
  }
}

/**
 * Bridge JSON -> the ordered host actions one model turn would have issued: a host `read_source` of each cited sink
 * window (the Gate A read anchor + line bound come from the host's own read) ahead of its `emit_blueprint`.
 */
function bridgeMissionActions(
  output: unknown,
): Omit<Extract<BridgeMissionOutcome, { ok: true }>, 'ok'> {
  const o = asRecord(output)
  const blueprints = Array.isArray(o?.blueprints) ? o.blueprints : []
  const cap = CODE_AUDITOR_POOL_BOUNDS.missionMaxTurns
  const actions: SwarmWorkerAction[] = []
  const anchored = new Set<string>()
  for (const raw of blueprints.slice(0, cap)) {
    const bp = asRecord(raw)
    if (!bp) continue
    const args = Object.fromEntries(
      EMIT_ARG_KEYS.filter(k => bp[k] !== undefined).map(k => [k, bp[k]]),
    )
    const sinkFile = text(bp.sinkFile)
    if (sinkFile && !anchored.has(posixRepoPath(sinkFile))) {
      anchored.add(posixRepoPath(sinkFile))
      actions.push(readWindow(sinkFile, typeof bp.sinkLine === 'number' ? bp.sinkLine : undefined))
    }
    actions.push({ ...args, tool: EMIT_BLUEPRINT_TOOL.name })
  }
  const guardContracts: GuardContract[] = []
  for (const raw of Array.isArray(o?.guardContracts) ? o.guardContracts.slice(0, cap) : []) {
    const g = asRecord(raw)
    const guardSymbol = text(g?.guardSymbol)
    const file = text(g?.file)
    const summary = text(g?.summary)
    if (!guardSymbol || !file || !summary) continue
    const line = g?.line
    // The host re-reads each cited guard file (admission needs a successful host read: `admitBridgeGuardContracts`).
    if (!anchored.has(posixRepoPath(file))) {
      anchored.add(posixRepoPath(file))
      actions.push(readWindow(file, typeof g?.line === 'number' ? g.line : undefined))
    }
    guardContracts.push({
      guardSymbol,
      file: posixRepoPath(file),
      ...(typeof line === 'number' && Number.isInteger(line) && line > 0 ? { line } : {}),
      summary: summary.slice(0, CODE_AUDITOR_SKEPTIC_BOUNDS.reasonChars),
    })
  }
  return { actions, guardContracts, truncated: Math.max(0, blueprints.length - cap) }
}

/**
 * Admit bridge guard contracts into the run's advisory contract list (rendered into later mission kickoffs): only
 * contracts on a host-anchored file (`isAnchored`), deduped by guard symbol + file. Returns the admitted count.
 */
export function admitBridgeGuardContracts(
  contracts: GuardContract[],
  incoming: readonly GuardContract[],
  isAnchored: (file: string) => boolean,
): number {
  let admitted = 0
  for (const c of incoming) {
    if (!isAnchored(c.file)) continue
    if (contracts.some(k => k.guardSymbol === c.guardSymbol && k.file === c.file)) continue
    contracts.push(c)
    admitted += 1
  }
  return admitted
}

export function bridgeMissionRunner(
  client: CliBridgeClient,
  config: CliBridgeBackendConfig,
  repoDir: string,
): (input: BridgeMissionInput) => Promise<BridgeMissionOutcome> {
  let healthy: Promise<string | null> | undefined
  const health = (signal: AbortSignal): Promise<string | null> =>
    (healthy ??= client
      .health(signal)
      .then(h =>
        !h.ok ? 'bridge_unreachable' : h.providers[config.provider] ? null : 'cli_unavailable',
      ))
  return async input => {
    const repoSnapshotId = snapshotIdOf(repoDir)
    if (!repoSnapshotId) return { ok: false, reason: 'no_repo_snapshot' }
    const remainingMs = input.deadlineAt !== undefined ? input.deadlineAt - Date.now() : undefined
    if (remainingMs !== undefined && remainingMs <= 0) return { ok: false, reason: 'deadline' }
    const unhealthy = await health(input.signal)
    if (unhealthy) return { ok: false, reason: unhealthy }
    const origins = `In-scope origins: ${input.origins.join(', ') || '(none)'}`
    const res = await client.runReadOnlyAgent(
      {
        taskId: bridgeTaskId(input.mission.id),
        provider: config.provider,
        ...(config.model ? { model: config.model } : {}),
        systemPrompt: [CODE_AUDITOR_MISSION_SYSTEM_PREFIX, BRIDGE_OUTPUT_RULES, origins].join('\n'),
        userPrompt: input.kickoff,
        repoSnapshotId,
        outputJsonSchema: BRIDGE_OUTPUT_SCHEMA,
        maxTurns: CODE_AUDITOR_POOL_BOUNDS.missionMaxTurns,
        ...(remainingMs !== undefined ? { timeoutMs: remainingMs } : {}),
      },
      input.signal,
    )
    if (res.status !== 'ok') return { ok: false, reason: res.reason }
    if (res.outputJson === undefined) return { ok: false, reason: 'invalid_json_output' }
    return { ok: true, ...bridgeMissionActions(res.outputJson) }
  }
}
