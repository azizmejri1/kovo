/**
 * `cli_bridge` frontier missions of the Dual-Role Code Auditor (`code-auditor-backend.ts`): ONE read-only CLI session
 * (`scripts/kovo-cli-bridge.mjs`, jailed to the run's repo snapshot) per frontier mission, told by the SAME unified
 * system prompt as the in-process worker (`renderCodeAuditorSystemPrompt({ mode: 'cli_bridge' })`). The bridge answers
 * with the `emit_blueprint` arguments verbatim (one schema, never a copy) plus an optional `kovo.cam.recipe/v1` recipe
 * per blueprint and guard contracts; `bridgeMissionActions` turns them into the ordered host actions a model turn
 * would have issued (a host `read_source` anchor ahead of each `emit_blueprint`), so every candidate walks the
 * identical Gate A + Gate B admission path.
 *
 * Host preflight + bounded repair: each blueprint is preflighted (recipe canonicalization via `canonicalizeRecipeDraft`,
 * the `emit_blueprint` argument contract, and a sink file that exists inside the snapshot). When >= 1 is refused,
 * ONLY the refused items + their exact host error codes go back to the CLI for ONE repair session of at most
 * `BRIDGE_REPAIR_MAX_TURNS` turns; whatever still fails is counted in `rejectedByReason` (never silently dropped).
 */
import { createHash } from 'node:crypto'
import { mkdirSync, readlinkSync, realpathSync, statSync, symlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path'
import {
  BRIDGE_REPAIR_MAX_TURNS,
  CODE_AUDITOR_POOL_BOUNDS,
  CODE_AUDITOR_SKEPTIC_BOUNDS,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import type {
  CliBridgeClient,
  CliBridgeMissionResult,
  CliBridgeUsage,
} from '../runtime/llm/cli-bridge-client.ts'
import type { CodeAuditorBackendConfig } from './code-auditor-backend.ts'
import { BLUEPRINT_PROOF_PATHS, EMIT_BLUEPRINT_TOOL, text } from './code-auditor-emit.ts'
import { posixRepoPath, type CodeAuditorMission } from './code-auditor-missions.ts'
import { renderCodeAuditorSystemPrompt } from './code-auditor-prompts.ts'
import {
  CAM_RECIPE_JSON_SCHEMA,
  canonicalizeRecipeDraft,
  type CamVerificationRecipeV1,
} from './code-auditor-recipe.ts'
import type { GuardContract } from './swarm-blueprint-gate.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'
import { READ_SOURCE_TOOL } from './tools/registry.ts'

type CliBridgeBackendConfig = Extract<CodeAuditorBackendConfig, { readonly kind: 'cli_bridge' }>

/** Secret-free blueprint funnel of one bridge mission (host error codes only, never paths or bodies). */
export interface BridgeMissionFunnel {
  /** Blueprints the first bridge session offered (within the per-mission cap). */
  readonly blueprintsOffered: number
  /** `emit_blueprint` actions handed to host admission (first pass + repaired). */
  readonly blueprintsEmitted: number
  /** Blueprints whose `kovo.cam.recipe/v1` recipe canonicalized (its wire target / anchors drive the emit args). */
  readonly recipesCanonicalized: number
  /** Host error code -> blueprints still refused after the (optional) repair session. */
  readonly rejectedByReason: Readonly<Record<string, number>>
  /** The repair session, when >= 1 blueprint failed preflight. */
  readonly repair?: {
    readonly requested: number
    readonly repaired: number
    readonly status: 'ok' | 'failed'
    readonly reason?: string
  }
}

export type BridgeMissionOutcome =
  | {
      readonly ok: true
      readonly actions: readonly SwarmWorkerAction[]
      readonly guardContracts: readonly GuardContract[]
      /** Blueprints past the per-mission cap (reported, never silently dropped). */
      readonly truncated: number
      readonly funnel: BridgeMissionFunnel
      /** Summed CLI usage of the mission session (+ its repair session). */
      readonly usage?: CliBridgeUsage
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

const EMIT_PARAMETERS = EMIT_BLUEPRINT_TOOL.parameters as {
  readonly properties: Record<string, unknown>
}

/** A bridge blueprint: the `emit_blueprint` arguments verbatim + an optional strict `kovo.cam.recipe/v1` recipe. */
const BRIDGE_BLUEPRINT_SCHEMA: Record<string, unknown> = {
  ...EMIT_BLUEPRINT_TOOL.parameters,
  properties: { ...EMIT_PARAMETERS.properties, recipe: CAM_RECIPE_JSON_SCHEMA },
}

/** Bridge output contract: bridge blueprints + guard contracts (the footer of the unified `cli_bridge` prompt). */
const BRIDGE_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    blueprints: { type: 'array', items: BRIDGE_BLUEPRINT_SCHEMA },
    guardContracts: { type: 'array', items: BRIDGE_GUARD_CONTRACT_SCHEMA },
  },
  required: ['blueprints', 'guardContracts'],
  additionalProperties: false,
}

const EMIT_ARG_KEYS: readonly string[] = Object.keys(EMIT_PARAMETERS.properties)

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

// ---------------------------------------------------------------------------------------------------------------
// Repo snapshot id: the checkout's own directory name, or an owner-only registered link for external / dotted ones.
// ---------------------------------------------------------------------------------------------------------------

/** The bridge's opaque snapshot-id contract (`scripts/lib/cli-bridge-core.mjs` `SNAPSHOT_ID_RE`). */
const SNAPSHOT_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/
/** Registered-link directory under the bridge snapshots root (`cli-bridge-core.mjs` `SNAPSHOT_LINKS_DIR`). */
const SNAPSHOT_LINKS_DIR = '.kovo-links'
const SNAPSHOT_ID_HASH_HEX = 16

type SnapshotResolution = { readonly id: string } | { readonly reason: string }

const fsCode = (err: unknown): string | undefined =>
  err && typeof err === 'object' && 'code' in err ? String(err.code) : undefined
const isMissing = (err: unknown): boolean => ['ENOENT', 'ENOTDIR'].includes(fsCode(err) ?? '')

/** The bridge's default snapshots root (`kovo-cli-bridge.mjs`): `${KOVO_DATA_DIR:-~/.kovo}/scratch`. */
function bridgeSnapshotsRoot(): string {
  const dataDir = runtimeConfigEnv().KOVO_DATA_DIR?.trim()
  return join(dataDir || join(homedir(), '.kovo'), 'scratch')
}

function realDir(path: string): string | undefined {
  try {
    const real = realpathSync(path)
    return statSync(real).isDirectory() ? real : undefined
  } catch (err) {
    if (isMissing(err)) return undefined
    throw err
  }
}

/**
 * Register an external or non-id-safe checkout as `<root>/.kovo-links/<slug>-<sha256(realpath)-16>` -> realpath (an
 * owner-only link the bridge resolves; the id never carries the path). Idempotent; a link already pointing
 * elsewhere fails closed (`repo_snapshot_link_conflict`).
 */
function registerSnapshotLink(real: string, root: string): SnapshotResolution {
  const hash = createHash('sha256').update(real).digest('hex').slice(0, SNAPSHOT_ID_HASH_HEX)
  const slug = basename(real)
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, BRIDGE_TASK_ID_MAX - SNAPSHOT_ID_HASH_HEX - 1)
  const id = `${slug || 'repo'}-${hash}`
  const link = join(root, SNAPSHOT_LINKS_DIR, id)
  try {
    mkdirSync(dirname(link), { recursive: true, mode: 0o700 })
    symlinkSync(real, link, 'dir')
  } catch (err) {
    const code = fsCode(err)
    if (code === 'EEXIST')
      return readlinkSync(link) === real ? { id } : { reason: 'repo_snapshot_link_conflict' }
    if (code === 'EACCES' || code === 'EPERM' || code === 'EROFS' || isMissing(err))
      return { reason: 'repo_snapshot_link_failed' }
    throw err
  }
  return { id }
}

/**
 * The checkout's snapshot ids, in order: its directory name when id-safe (the bridge resolves it when the checkout
 * sits in its snapshots root), then (for an external checkout, or always for a dotted one) a registered link id.
 */
function snapshotCandidates(repoDir: string): () => SnapshotResolution[] {
  let cached: SnapshotResolution[] | undefined
  return () => {
    if (cached) return cached
    const real = repoDir ? realDir(repoDir) : undefined
    if (!real) return (cached = [{ reason: 'no_repo_snapshot' }])
    const root = bridgeSnapshotsRoot()
    const base = basename(real)
    const inRoot = dirname(real) === realDir(root)
    const out: SnapshotResolution[] = SNAPSHOT_ID_RE.test(base) ? [{ id: base }] : []
    if (!inRoot || out.length === 0) out.push(registerSnapshotLink(real, root))
    return (cached = out)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Host preflight: recipe canonicalization + the emit_blueprint argument contract + a sink inside the snapshot.
// ---------------------------------------------------------------------------------------------------------------

type Rec = Record<string, unknown>
const asRecord = (v: unknown): Rec | undefined =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Rec) : undefined

type Preflight =
  | { readonly ok: true; readonly args: Rec; readonly canonicalized: boolean }
  | { readonly ok: false; readonly code: string; readonly field: string; readonly detail: string }

function refuse(code: string, field: string, detail: string): Preflight {
  return { ok: false, code, field, detail }
}

/** A canonical recipe drives the wire target + source anchors of its blueprint (model prose fields are kept). */
function recipeEmitArgs(recipe: CamVerificationRecipeV1, args: Rec): Rec {
  const { wireTarget: wt, defect, guardAnchor: g } = recipe
  return {
    ...args,
    vulnClass: text(args.vulnClass) ?? defect.vulnClass,
    method: wt.method,
    endpoint: wt.endpoint,
    ...(wt.origin ? { origin: wt.origin } : {}),
    ...(wt.operation ? { operation: wt.operation } : {}),
    sinkFile: g.sinkFile,
    sinkLine: g.sinkLine,
    proofPath: defect.proveMethod,
    oracleId: text(args.oracleId) ?? defect.oracle,
    ...(g.traceChain.length ? { traceChain: g.traceChain } : {}),
    ...(g.guardChain.length ? { guardChain: g.guardChain } : {}),
    helperSymbol: text(args.helperSymbol) ?? g.handlerSymbol,
    ...(g.siblingGuardFile && !text(args.guardFile) ? { guardFile: g.siblingGuardFile } : {}),
  }
}

/** The cited sink as a file inside the snapshot (`UNREAD_SINK_FILE` / `SINK_OUTSIDE_REPO` otherwise). */
function sinkPreflight(sinkFile: string, repoDir: string, repoReal: string): Preflight | null {
  const abs = resolve(repoReal, isAbsolute(sinkFile) ? sinkFile : posixRepoPath(sinkFile))
  if (!abs.startsWith(repoReal + sep) && !abs.startsWith(resolve(repoDir) + sep))
    return refuse('SINK_OUTSIDE_REPO', 'sinkFile', 'sinkFile must be a repo-relative file you read')
  let real: string
  try {
    real = realpathSync(abs)
  } catch (err) {
    if (!isMissing(err)) throw err
    return refuse(
      'UNREAD_SINK_FILE',
      'sinkFile',
      'sinkFile does not exist in the repository checkout',
    )
  }
  if (!real.startsWith(repoReal + sep))
    return refuse('SINK_OUTSIDE_REPO', 'sinkFile', 'sinkFile must be a repo-relative file you read')
  if (!statSync(real).isFile())
    return refuse(
      'UNREAD_SINK_FILE',
      'sinkFile',
      'sinkFile must name a source file, not a directory',
    )
  return null
}

function preflightBlueprint(raw: unknown, repoDir: string, repoReal: string): Preflight {
  const bp = asRecord(raw)
  if (!bp) return refuse('INVALID_ARGS', 'blueprint', 'each blueprint must be a JSON object')
  let args: Rec = Object.fromEntries(
    EMIT_ARG_KEYS.filter(k => bp[k] !== undefined).map(k => [k, bp[k]]),
  )
  let canonicalized = false
  if (bp.recipe !== undefined) {
    const r = canonicalizeRecipeDraft(bp.recipe, { repoDir })
    if (!r.ok) return refuse(r.code, `recipe.${r.field}`, 'the recipe violates kovo.cam.recipe/v1')
    args = recipeEmitArgs(r.recipe, args)
    canonicalized = true
  }
  const method = text(args.method)?.toUpperCase()
  const sinkFile = text(args.sinkFile)
  if (!text(args.vulnClass) || !method || !/^[A-Z]+$/.test(method))
    return refuse('INVALID_ARGS', 'method', 'blueprint needs vulnClass and a real HTTP verb')
  if (!text(args.endpoint)?.startsWith('/'))
    return refuse(
      'INVALID_ARGS',
      'endpoint',
      'endpoint must be an origin-relative path starting with /',
    )
  if (!sinkFile) return refuse('INVALID_ARGS', 'sinkFile', 'blueprint needs sinkFile')
  const proof = text(args.proofPath)?.replace(/^(ctx\.)?prove\./, '')
  if (proof !== undefined && !BLUEPRINT_PROOF_PATHS.includes(proof))
    return refuse('INVALID_ARGS', 'proofPath', 'proofPath must name a staged ctx.prove.* method')
  return sinkPreflight(sinkFile, repoDir, repoReal) ?? { ok: true, args, canonicalized }
}

// ---------------------------------------------------------------------------------------------------------------
// Bridge JSON -> ordered host actions.
// ---------------------------------------------------------------------------------------------------------------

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

const blueprintsOf = (output: unknown): unknown[] => {
  const o = asRecord(output)
  return Array.isArray(o?.blueprints) ? o.blueprints : []
}

function guardContractsOf(output: unknown, cap: number): GuardContract[] {
  const o = asRecord(output)
  const out: GuardContract[] = []
  for (const raw of Array.isArray(o?.guardContracts) ? o.guardContracts.slice(0, cap) : []) {
    const g = asRecord(raw)
    const guardSymbol = text(g?.guardSymbol)
    const file = text(g?.file)
    const summary = text(g?.summary)
    if (!guardSymbol || !file || !summary) continue
    const line = g?.line
    out.push({
      guardSymbol,
      file: posixRepoPath(file),
      ...(typeof line === 'number' && Number.isInteger(line) && line > 0 ? { line } : {}),
      summary: summary.slice(0, CODE_AUDITOR_SKEPTIC_BOUNDS.reasonChars),
    })
  }
  return out
}

/**
 * Preflighted emit args + guard contracts -> the ordered host actions one model turn would have issued: a host
 * `read_source` of each cited sink window (the Gate A read anchor + line bound come from the host's own read) ahead of
 * its `emit_blueprint`; each cited guard file is re-read too (`admitBridgeGuardContracts` needs a host read).
 */
function bridgeMissionActions(
  emits: readonly Rec[],
  guardContracts: readonly GuardContract[],
): SwarmWorkerAction[] {
  const actions: SwarmWorkerAction[] = []
  const anchored = new Set<string>()
  const anchor = (file: string, line: unknown): void => {
    if (anchored.has(posixRepoPath(file))) return
    anchored.add(posixRepoPath(file))
    actions.push(readWindow(file, typeof line === 'number' ? line : undefined))
  }
  for (const args of emits) {
    const sinkFile = text(args.sinkFile)
    if (sinkFile) anchor(sinkFile, args.sinkLine)
    actions.push({ ...args, tool: EMIT_BLUEPRINT_TOOL.name })
  }
  for (const g of guardContracts) anchor(g.file, g.line)
  return actions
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

function addUsage(
  a: CliBridgeUsage | undefined,
  b: CliBridgeUsage | undefined,
): CliBridgeUsage | undefined {
  if (!a || !b) return a ?? b
  const sum = (x?: number, y?: number): number | undefined =>
    x === undefined && y === undefined ? undefined : (x ?? 0) + (y ?? 0)
  const inputTokens = sum(a.inputTokens, b.inputTokens)
  const outputTokens = sum(a.outputTokens, b.outputTokens)
  const costUsd = sum(a.costUsd, b.costUsd)
  return {
    ...(inputTokens !== undefined ? { inputTokens } : {}),
    ...(outputTokens !== undefined ? { outputTokens } : {}),
    ...(costUsd !== undefined ? { costUsd } : {}),
  }
}

/** The repair session's user prompt: ONLY the refused items + their exact host error codes. */
function repairPrompt(
  rejected: readonly { raw: unknown; refusal: Extract<Preflight, { ok: false }> }[],
): string {
  const items = rejected.map(({ raw, refusal }) => ({
    error: refusal.code,
    field: refusal.field,
    detail: refusal.detail,
    blueprint: raw,
  }))
  return [
    'Host repair pass: the host refused the blueprints below before admission (error = exact host error code).',
    'Fix ONLY these items: re-read the cited source when needed, then answer with ONE JSON object ' +
      '{"blueprints": [...], "guardContracts": []} holding each corrected blueprint (omit an item you cannot fix).',
    JSON.stringify(items),
  ].join('\n')
}

const isOk = (
  res: CliBridgeMissionResult,
): res is Extract<CliBridgeMissionResult, { status: 'ok' }> => res.status === 'ok'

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
  const snapshots = snapshotCandidates(repoDir)
  /** The first snapshot id the bridge resolved (later missions skip the probe order). */
  let resolvedSnapshot: string | undefined
  return async input => {
    const candidates = snapshots()
    const ids = resolvedSnapshot
      ? [resolvedSnapshot]
      : candidates.flatMap(c => ('id' in c ? [c.id] : []))
    if (ids.length === 0) {
      const first = candidates[0]
      return { ok: false, reason: first && 'reason' in first ? first.reason : 'no_repo_snapshot' }
    }
    const remaining = (): number | undefined =>
      input.deadlineAt !== undefined ? input.deadlineAt - Date.now() : undefined
    if ((remaining() ?? 1) <= 0) return { ok: false, reason: 'deadline' }
    const unhealthy = await health(input.signal)
    if (unhealthy) return { ok: false, reason: unhealthy }
    const systemPrompt = renderCodeAuditorSystemPrompt({
      mode: 'cli_bridge',
      toolNames: [],
      origins: input.origins,
    })
    const ask = (taskId: string, userPrompt: string, snapshot: string, maxTurns: number) => {
      const timeoutMs = remaining()
      return client.runReadOnlyAgent(
        {
          taskId,
          provider: config.provider,
          ...(config.model ? { model: config.model } : {}),
          systemPrompt,
          userPrompt,
          repoSnapshotId: snapshot,
          outputJsonSchema: BRIDGE_OUTPUT_SCHEMA,
          maxTurns,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        },
        input.signal,
      )
    }
    const maxTurns = CODE_AUDITOR_POOL_BOUNDS.missionMaxTurns
    let res: CliBridgeMissionResult = { status: 'error', reason: 'no_repo_snapshot' }
    let snapshot = ids[0]!
    for (const id of ids) {
      snapshot = id
      res = await ask(bridgeTaskId(input.mission.id), input.kickoff, id, maxTurns)
      // An id-safe checkout outside the bridge root 404s on its bare name: retry on its registered link.
      if (res.status === 'ok' || res.reason !== 'repo_snapshot_not_found') break
    }
    if (!isOk(res)) return { ok: false, reason: res.reason }
    resolvedSnapshot = snapshot
    if (res.outputJson === undefined) return { ok: false, reason: 'invalid_json_output' }
    const repoReal = realDir(repoDir)
    if (!repoReal) return { ok: false, reason: 'no_repo_snapshot' }

    const cap = maxTurns
    const offered = blueprintsOf(res.outputJson)
    let truncated = Math.max(0, offered.length - cap)
    const emits: Rec[] = []
    let recipesCanonicalized = 0
    const rejected: { raw: unknown; refusal: Extract<Preflight, { ok: false }> }[] = []
    const preflight = (raw: unknown): void => {
      const p = preflightBlueprint(raw, repoDir, repoReal)
      if (!p.ok) return void rejected.push({ raw, refusal: p })
      emits.push(p.args)
      if (p.canonicalized) recipesCanonicalized += 1
    }
    for (const raw of offered.slice(0, cap)) preflight(raw)
    const guardContracts = guardContractsOf(res.outputJson, cap)
    let usage = res.usage
    let repair: BridgeMissionFunnel['repair']
    if (rejected.length > 0 && !input.signal.aborted && (remaining() ?? 1) > 0) {
      const pending = rejected.splice(0)
      const requested = pending.length
      const fixed = await ask(
        bridgeTaskId(`${input.mission.id}:repair`),
        repairPrompt(pending),
        snapshot,
        BRIDGE_REPAIR_MAX_TURNS,
      )
      if (isOk(fixed)) usage = addUsage(usage, fixed.usage)
      if (isOk(fixed) && fixed.outputJson !== undefined) {
        const before = emits.length
        const repairedRaw = blueprintsOf(fixed.outputJson)
        truncated += Math.max(0, repairedRaw.length - requested)
        // Re-refused repairs land back in `rejected`; items the answer omitted keep their first-pass code.
        for (const raw of repairedRaw.slice(0, requested)) preflight(raw)
        const repaired = emits.length - before
        rejected.push(...pending.slice(repaired + rejected.length))
        guardContracts.push(
          ...guardContractsOf(fixed.outputJson, Math.max(0, cap - guardContracts.length)),
        )
        repair = { requested, repaired, status: 'ok' }
      } else {
        rejected.push(...pending)
        const reason = isOk(fixed) ? 'invalid_json_output' : fixed.reason
        repair = { requested, repaired: 0, status: 'failed', reason }
      }
    }
    const rejectedByReason: Record<string, number> = {}
    for (const { refusal } of rejected)
      rejectedByReason[refusal.code] = (rejectedByReason[refusal.code] ?? 0) + 1
    return {
      ok: true,
      actions: bridgeMissionActions(emits, guardContracts),
      guardContracts,
      truncated,
      funnel: {
        blueprintsOffered: Math.min(offered.length, cap),
        blueprintsEmitted: emits.length,
        recipesCanonicalized,
        rejectedByReason,
        ...(repair ? { repair } : {}),
      },
      ...(usage ? { usage } : {}),
    }
  }
}
