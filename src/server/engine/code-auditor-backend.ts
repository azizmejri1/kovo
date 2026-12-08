/**
 * Dual-Role Code Auditor backend: WHICH model reasons for a CAM mission (never how its output is admitted).
 *
 *   - `default`    — today's single-model path (the reasoning pool, falling back to the tactical pool). Default.
 *   - `profile`    — a separate configured API model profile becomes the run's ONLY reasoning profile
 *                    (`splitCodeAuditorProfiles`): frontier missions ride it through the existing `ReasoningPoolGovernor`,
 *                    while primary missions (and every hunter) stay on the tactical (Flash) pool.
 *   - `cli_bridge` — the opt-in host bridge (`scripts/kovo-cli-bridge.mjs`) runs a frontier mission as ONE read-only
 *                    CLI agent session; its JSON output becomes ordered host `read_source` + `emit_blueprint` actions.
 *
 * Escalation (`codeAuditorLaneFor`): `all` sends every mission + the Gate-B skeptic to the frontier backend;
 * `selective` sends only Tier-A trust-boundary missions, Tier-D variant sweeps and the Gate-B skeptic there (Tier B/C
 * broad missions stay on the primary Flash driver). A `cli_bridge` backend escalates missions only: its Gate-B
 * skeptic always rides the fast in-process API port (a short tool-less verdict never pays a cold CLI spawn).
 *
 * Fail-safe: a bridge `fallback` / `error` (safety stop, rate limit, timeout, busy, unavailable) or a frontier driver
 * error emits `swarm.code_auditor.backend_fallback` (`{ missionId, backend, provider: 'custom', reason }`: zero
 * URLs / paths / secrets) and the SAME mission runs on the primary driver, so the scan never stalls.
 *
 * Every candidate, whichever backend produced it, walks the identical admission path (Gate A + Gate B skeptic in
 * `code-auditor-emit.ts`) and then a live hunter + the deterministic confirmation kernel: blueprints stay leads.
 *
 * The run's config rides a run-id registry (`armRunCodeAuditorBackend`, armed by the CLI and disarmed when the run's
 * turn source settles), so no engine dependency grows a new optional field.
 */
import { runtimeConfigEnv } from '../core/config/index.ts'
import {
  createCliBridgeClient,
  type CliBridgeProviderName,
} from '../runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import {
  bridgeMissionRunner,
  type BridgeMissionInput,
  type BridgeMissionOutcome,
} from './code-auditor-bridge-mission.ts'
import type { CodeAuditorMissionTier } from './code-auditor-missions.ts'
import type { SkepticLlmPort } from './code-auditor-skeptic.ts'
import type { CodeAuditorTurnDriver } from './code-auditor-worker.ts'

export type CodeAuditorEscalation = 'all' | 'selective'

export type CodeAuditorBackendConfig =
  | { readonly kind: 'default' }
  | {
      readonly kind: 'profile'
      /** Model profile id or (unique) name. */
      readonly profileId: string
      readonly escalation?: CodeAuditorEscalation
    }
  | {
      readonly kind: 'cli_bridge'
      readonly provider: CliBridgeProviderName
      readonly model?: string
      /** `unix:///abs/socket` or `http://127.0.0.1:<port>` (never leaves this module's client). */
      readonly bridgeAddr: string
      readonly tokenFile?: string
      readonly escalation?: CodeAuditorEscalation
    }

export const DEFAULT_CODE_AUDITOR_BACKEND: CodeAuditorBackendConfig = Object.freeze({
  kind: 'default',
})

const armedBackends = new Map<string, CodeAuditorBackendConfig>()

/** Arm a run's auditor backend before it starts (a `default` config clears any arming). */
export function armRunCodeAuditorBackend(runId: string, config: CodeAuditorBackendConfig): void {
  if (config.kind === 'default') armedBackends.delete(runId)
  else armedBackends.set(runId, config)
}

export function disarmRunCodeAuditorBackend(runId: string): void {
  armedBackends.delete(runId)
}

export const armedRunCodeAuditorBackend = (runId: string): CodeAuditorBackendConfig =>
  armedBackends.get(runId) ?? DEFAULT_CODE_AUDITOR_BACKEND

/** Auditor work a backend routes: a mission tier, or the Gate-B skeptic check. */
export type CodeAuditorWork = CodeAuditorMissionTier | 'skeptic'
export type CodeAuditorLane = 'primary' | 'frontier'

/** Tier A (high-ambiguity trust files) and Tier D (variant sweeps) escalate under `selective`. */
const SELECTIVE_FRONTIER_TIERS: ReadonlySet<CodeAuditorWork> = new Set<CodeAuditorWork>([
  'A',
  'D',
  'skeptic',
])

export function codeAuditorLaneFor(
  config: CodeAuditorBackendConfig,
  work: CodeAuditorWork,
): CodeAuditorLane {
  if (config.kind === 'default') return 'primary'
  if ((config.escalation ?? 'all') === 'all') return 'frontier'
  return SELECTIVE_FRONTIER_TIERS.has(work) ? 'frontier' : 'primary'
}

/** The enabled profile an operator named (exact id first, then a unique name); throws when absent or ambiguous. */
export function resolveAuditorProfile(
  profiles: readonly ResolvedModelProfile[],
  idOrName: string,
): ResolvedModelProfile {
  const enabled = profiles.filter(p => p.enabled)
  const byId = enabled.find(p => p.id === idOrName)
  if (byId) return byId
  const byName = enabled.filter(p => p.name === idOrName)
  if (byName.length === 1) return byName[0]!
  throw new Error(
    byName.length > 1
      ? 'auditor profile name is ambiguous; pass the profile id instead'
      : 'auditor profile not found among the enabled model profiles',
  )
}

/**
 * The run's profile list with the auditor profile as its ONLY reasoning profile (other reasoning profiles are
 * disabled for this run); identity for every non-`profile` backend. Throws when the profile cannot be resolved.
 */
export function splitCodeAuditorProfiles(
  profiles: readonly ResolvedModelProfile[],
  config: CodeAuditorBackendConfig,
): readonly ResolvedModelProfile[] {
  if (config.kind !== 'profile') return profiles
  const target = resolveAuditorProfile(profiles, config.profileId)
  return profiles.map(p =>
    p.id === target.id
      ? { ...p, roleAffinity: 'reasoning' as const }
      : p.roleAffinity === 'reasoning'
        ? { ...p, enabled: false }
        : p,
  )
}

/** One turn-driver adapter per (pool role, tool surface): the coordinator's `turnDriverFor`. */
export type AuditorDriverFor = (
  role: 'tactical' | 'reasoning',
  toolNames: readonly string[],
) => CodeAuditorTurnDriver

export type BackendEventSink = (kind: string, detail: Readonly<Record<string, unknown>>) => void

/** The run's frontier backend ports (absent for `default`). */
export interface CodeAuditorBackendRuntime {
  readonly kind: 'profile' | 'cli_bridge'
  laneFor(work: CodeAuditorWork): CodeAuditorLane
  /** `profile`: the frontier multi-turn driver (the reasoning pool bound to the auditor profile). */
  readonly frontierDriver?: CodeAuditorTurnDriver
  /** `cli_bridge`: one read-only CLI session per frontier mission. */
  runBridgeMission?(input: BridgeMissionInput): Promise<BridgeMissionOutcome>
  /** Structured, secret-free `backend_fallback` telemetry (the caller then runs the work on the primary driver). */
  fallback(missionId: string, reason: string): void
}

export const CODE_AUDITOR_BACKEND_FALLBACK = 'swarm.code_auditor.backend_fallback'
export const CODE_AUDITOR_RECIPES_CANONICALIZED = 'swarm.code_auditor.recipes_canonicalized'
export const CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED = 'swarm.code_auditor.bridge_repair_executed'
const REASON_RE = /^[a-z0-9_.:-]{1,64}$/i
const reasonOf = (reason: string): string => (REASON_RE.test(reason) ? reason : 'unknown')

/**
 * Secret-free bridge funnel telemetry of one served mission (host error codes, counts and CLI usage only):
 * `recipes_canonicalized` on every served mission, `bridge_repair_executed` when the repair session ran.
 */
function emitBridgeFunnel(
  onEvent: BackendEventSink,
  missionId: string,
  out: BridgeMissionOutcome,
): void {
  if (!out.ok) return
  const { funnel } = out
  const usage = out.usage ? { usage: out.usage } : {}
  const rejectedByReason = Object.fromEntries(
    Object.entries(funnel.rejectedByReason).map(([code, n]) => [reasonOf(code), n]),
  )
  onEvent(CODE_AUDITOR_RECIPES_CANONICALIZED, {
    missionId,
    canonicalized: funnel.recipesCanonicalized,
    blueprintsOffered: funnel.blueprintsOffered,
    blueprintsEmitted: funnel.blueprintsEmitted,
    rejectedByReason,
    ...usage,
  })
  if (!funnel.repair) return
  onEvent(CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED, {
    missionId,
    requested: funnel.repair.requested,
    repaired: funnel.repair.repaired,
    status: funnel.repair.status,
    ...(funnel.repair.reason ? { reason: reasonOf(funnel.repair.reason) } : {}),
    rejectedByReason,
  })
}

/** A Gate-B skeptic port over a tool-less one-shot turn (a fresh session per call). */
function turnDriverSkeptic(oneShot: CodeAuditorTurnDriver, label: string): SkepticLlmPort {
  let seq = 0
  return {
    complete: async req => {
      const res = await oneShot({
        workerId: `${label}-${++seq}`,
        turn: 1,
        system: req.system,
        messages: [{ role: 'user', content: req.user }],
        signal: req.signal,
      })
      if (res.terminated !== undefined)
        throw new Error(`skeptic turn terminated (${res.terminated})`)
      return { text: res.text ?? '' }
    },
  }
}

/** A frontier skeptic that falls back to the primary one on any frontier failure (never on an abort). */
function escalatedSkeptic(
  frontier: (
    req: Parameters<SkepticLlmPort['complete']>[0],
  ) => Promise<string | { reason: string }>,
  primary: SkepticLlmPort,
  fallback: (missionId: string, reason: string) => void,
): SkepticLlmPort {
  return {
    complete: async req => {
      let out: string | { reason: string }
      try {
        out = await frontier(req)
      } catch (err) {
        if (req.signal.aborted) throw err
        out = { reason: 'frontier_driver_error' }
      }
      if (typeof out === 'string') return { text: out }
      // The skeptic's own timeout / the run abort fired: the Gate-B fail-safe owns it, no primary re-ask.
      if (req.signal.aborted) throw new Error(`skeptic aborted (${out.reason})`)
      fallback('skeptic', out.reason)
      return primary.complete(req)
    },
  }
}

export interface CodeAuditorBackendPorts {
  /** The primary mission driver (`runtime.driver`). */
  readonly driver: CodeAuditorTurnDriver
  readonly skeptic: SkepticLlmPort
  readonly backend?: CodeAuditorBackendRuntime
}

/**
 * Build the run's auditor ports for its armed backend. `default` reproduces the single-model wiring exactly (the
 * reasoning-pool mission driver + a tool-less reasoning skeptic turn). Throws on a misconfigured bridge (fail fast).
 */
export function buildCodeAuditorBackendPorts(input: {
  readonly config: CodeAuditorBackendConfig
  readonly repoDir: string
  readonly toolNames: readonly string[]
  readonly driverFor: AuditorDriverFor
  readonly onEvent: BackendEventSink
}): CodeAuditorBackendPorts {
  const { config, driverFor, toolNames } = input
  const skepticLabel = 'code_auditor-skeptic'
  if (config.kind === 'default') {
    const driver = driverFor('reasoning', toolNames)
    return { driver, skeptic: turnDriverSkeptic(driverFor('reasoning', []), skepticLabel) }
  }
  const laneFor = (work: CodeAuditorWork): CodeAuditorLane => codeAuditorLaneFor(config, work)
  const cliProvider = config.kind === 'cli_bridge' ? { cliProvider: config.provider } : {}
  const fallback = (missionId: string, reason: string): void =>
    input.onEvent(CODE_AUDITOR_BACKEND_FALLBACK, {
      missionId,
      backend: config.kind,
      provider: 'custom',
      ...cliProvider,
      reason: reasonOf(reason),
    })
  input.onEvent('swarm.code_auditor.backend_bound', {
    backend: config.kind,
    escalation: config.escalation ?? 'all',
    provider: 'custom',
    ...cliProvider,
  })
  // `profile`: the auditor profile is the run's only reasoning profile, so the primary lane is the tactical pool.
  const primaryRole = config.kind === 'profile' ? 'tactical' : 'reasoning'
  const driver = driverFor(primaryRole, toolNames)
  const primarySkeptic = turnDriverSkeptic(driverFor(primaryRole, []), skepticLabel)
  if (config.kind === 'profile') {
    const escalateSkeptic = laneFor('skeptic') === 'frontier'
    const frontierSkeptic = turnDriverSkeptic(
      driverFor('reasoning', []),
      `${skepticLabel}-frontier`,
    )
    return {
      driver,
      skeptic: escalateSkeptic
        ? escalatedSkeptic(
            async req => (await frontierSkeptic.complete(req)).text,
            primarySkeptic,
            fallback,
          )
        : primarySkeptic,
      backend: {
        kind: 'profile',
        laneFor,
        frontierDriver: driverFor('reasoning', toolNames),
        fallback,
      },
    }
  }
  const client = createCliBridgeClient({
    env: runtimeConfigEnv(),
    addr: config.bridgeAddr,
    ...(config.tokenFile ? { tokenFile: config.tokenFile } : {}),
  })
  const runMission = bridgeMissionRunner(client, config, input.repoDir)
  // The Gate-B skeptic is a short tool-less verdict: it always rides the in-process API port (never a cold CLI spawn).
  return {
    driver,
    skeptic: primarySkeptic,
    backend: {
      kind: 'cli_bridge',
      laneFor,
      runBridgeMission: async mission => {
        const out = await runMission(mission)
        emitBridgeFunnel(input.onEvent, mission.mission.id, out)
        return out
      },
      fallback,
    },
  }
}
