/**
 * Host role premises for a `verify_finding` RBAC witness verdict (never from investigator prose):
 *   - C17-E7 on-demand AST sibling-guard attestation when the investigator cites `handlerRef` + `siblingRef`
 *     (adds ONLY kernel-bindable premises, re-keyed to the replayed probe; an attested router-directory admin sibling
 *     guard binds per round; a GraphQL resolver sibling group binds its `scope: 'target'` guard);
 *   - C25 auto-resolution when both refs are omitted, or when cited refs bind nothing on an RBAC (or omitted) oracle
 *     with no premise yet (no router sibling guard either) for a non-read operation, or for a read whose cited handler
 *     already enforces its own guard (`handler_not_weaker`: only its OWN premise binds on a read): the ONE authoritative
 *     `resolveVerifiedRolePremise` lookup over the run repo's extracted policy model, bound to the replayed probe's
 *     operation key and converted through the shared `buildHostRolePremisesFromPolicy` (a guard whose evidence does not
 *     name the role binds nothing; an attested sibling-handler premise binds only the mutation-scoped premises it derives).
 * The lookup reads the run session's ONE scoped policy model (`attachSessionPolicySurface`, no per-verdict re-walk) and binds
 * the probe's normalized operation identity (`premiseKeyCandidates`: tRPC method twin, deployed mount prefix stripped) only
 * when the exact key has no premise; a read binds only its OWN guard that way.
 * The kernel still runs with `attestedPremiseOnly: true` (no role-defining inference) and re-validates every premise.
 */
import { resolve as resolvePath } from 'node:path'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import {
  CAM_GUARD_ANCHOR_HOST_VERIFIED,
  verifyCamGuardAnchor,
  type CamGuardAnchorInput,
} from '../../discovery/audit/cam-guard-anchor-verifier.ts'
import {
  attestSiblingRolePremise,
  rebindServerActionInModel,
  resolveVerifiedRolePremise,
  type VerifiedRolePremise,
} from '../../discovery/audit/sibling-role-attestation.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../../discovery/audit/policy-model-extractor.ts'
import type { NextServerActionBinding } from '../../discovery/audit/policy-schema-premises.ts'
import {
  READ_OPERATION_KEY_RE as READ_OPERATION_RE,
  routerSiblingPremiseEligible,
  type SiblingProbeShape,
} from '../../discovery/audit/sibling-premise-eligibility.ts'
import type { IntraTenantRbacExchange, IntraTenantRolePremise } from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { buildRecordedExchangesFromFactLog } from '../../verify/adjudicator/transcript-adjudicator.ts'
import { decodeFact } from '../../verify/inline/choreograph-primitives.ts'
import {
  DYNAMIC_PREMISE_EVALUATED_COUNTER,
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../../verify/inline/live-dynamic-role-premises.ts'
import {
  attackerProbeOf,
  replayedProbeOperationKey,
} from '../../verify/compiler/probe-operation-key.ts'
import {
  dynamicPremiseTierCounter,
  type RouterSiblingGuard,
  type VerifyTelemetryCounterEvent,
} from '../../verify/compiler/trace-to-kernel.ts'
import type { WitnessReplaySuccess } from '../../verify/compiler/trace-witness-plan.ts'
import type { LiveRoleDenialLedger } from '../live-role-denial-ledger.ts'
import { buildHostRolePremisesFromPolicy } from '../../verify/inline/live-tenancy-verifier.ts'
import { operationKeyMatchesProbe } from '../../verify/inline/role-premise-coverage.ts'
import {
  CAM_GUARD_ANCHOR_REJECTED,
  resolveCamAnchorRef,
  type CamGuardAnchorRejectedEvent,
} from './verify-finding-cam-anchors.ts'
import {
  bindsThroughCandidate,
  premiseKeyCandidates,
  registerLiveActionRebinder,
} from '../../verify/inline/role-premise-projection.ts'
// C32: the ONE live Server Action write-back (CAM on-demand pairing + REPL `ctx.nextAction`) into attached surfaces.
export {
  LIVE_ACTION_PREMISE_REBOUND_EVENT,
  rebindLiveServerAction,
} from '../../verify/inline/role-premise-projection.ts'
import { matchHostRolePremise } from '../../verify/inline/role-premise-matcher.ts'

export interface HostPremisesAttestedEvent {
  readonly type: 'swarm.verify_finding.host_premises_attested'
  readonly handlerRef: string
  readonly siblingRef: string
  readonly attested: boolean
  readonly kernelBindable: boolean
}

/** C25: an omitted-ref RBAC verdict consulted the verified role premise of the replayed operation. */
export interface HostPremisesResolvedEvent {
  readonly type: 'swarm.verify_finding.host_premises_resolved'
  readonly resolved: boolean
  readonly premiseKind: VerifiedRolePremise['kind'] | null
  readonly bound: number
}

export interface VerifyFindingPremiseDeps {
  readonly repoRoot?: string | null
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Phase-0 live Server Actions: bind `POST <page>#next-action:<id>` onto matching static `'use server'` leads. */
  readonly runtimeServerActions?: readonly NextServerActionBinding[]
  /** CAM blueprint `file:line` guard anchors verified directly in the mounted repo via AST. */
  readonly camGuardAnchors?: readonly CamGuardAnchorInput[]
  /** Run-scoped same-tenant denial ledger / plain-data witnesses for dynamic RBAC premise fallback. */
  readonly liveRoleDenialLedger?: LiveRoleDenialLedger
  readonly liveDenialWitnesses?: readonly LiveDynamicDenialWitness[]
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
  /** Run trace counter sink (`RunGraph.trace` through `countSeamCounter`). */
  readonly count?: (counter: string, n?: number) => void
  readonly emit?: (
    event:
      | HostPremisesAttestedEvent
      | HostPremisesResolvedEvent
      | VerifyTelemetryCounterEvent
      | CamGuardAnchorRejectedEvent,
  ) => void
}

const RBAC_ORACLE = 'intra_tenant_rbac_bfla'
/**
 * RBAC oracles whose failed sibling citation falls back to the operation's own verified premise; an omitted oracle is an RBAC
 * verdict too (as for omitted refs), while an explicit non-RBAC oracle (`idor`, `tenancy_canary`) never falls back.
 */
const RBAC_FALLBACK_ORACLES: ReadonlySet<string> = new Set([RBAC_ORACLE, 'bfla'])
// Read operations take the cited-ref fallback only when the cited handler is not weaker than its sibling (it carries its
// own guard) or a cited sibling guard can never bind: `resolveVerifiedRolePremise` binds only the OWN premise on a read.

/** The run session's ONE scoped policy model (`SessionStaticSurface`) plus the deployed app's framework mount prefixes. */
export interface SessionPolicySurface {
  readonly policyModel: PolicyModel
  readonly mountPrefixes: readonly string[]
}
/** A session's attached surface (`base`, its detach identity) and its live view after mid-run Server Action pairings. */
interface LiveSessionSurface {
  readonly base: SessionPolicySurface
  live: SessionPolicySurface
}
/** Live run sessions' policy surfaces per repo root (latest attach wins; detached on session release). */
const sessionPolicies = new Map<string, LiveSessionSurface[]>()
/** One key per repo: trimmed + absolute (an untrimmed / relative attach and a trimmed lookup share the session surface). */
const policyRepoKey = (repoRoot: string): string => resolvePath(repoRoot.trim())

/**
 * Attach a session's policy surface for `repoRoot`; the returned detach is idempotent (called by the session's release).
 * The session also registers its live rebinder: a mid-run Server Action pairing (`rebindLiveServerAction`) re-binds the
 * export's static premises / leads onto `POST <page>#next-action:<id>` in this session's live view (never a re-walk).
 */
export function attachSessionPolicySurface(
  repoRoot: string,
  surface: SessionPolicySurface,
): () => void {
  const entry: LiveSessionSurface = { base: surface, live: surface }
  const key = policyRepoKey(repoRoot)
  sessionPolicies.set(key, [...(sessionPolicies.get(key) ?? []), entry])
  const unregister = registerLiveActionRebinder(repoRoot, pairing => {
    const res = rebindServerActionInModel(entry.live.policyModel, pairing)
    if (res.rebound > 0) entry.live = { ...entry.live, policyModel: res.model }
    return res.rebound
  })
  return () => {
    unregister()
    const rest = (sessionPolicies.get(key) ?? []).filter(s => s !== entry)
    if (rest.length) sessionPolicies.set(key, rest)
    else sessionPolicies.delete(key)
  }
}

/**
 * The repo's policy surface: the attached run session's scoped model (built ONCE by `buildSessionStaticSurface`, never
 * re-walked per verdict), else (isolated callers with no session attached) one unscoped extraction for this call only.
 */
function policySurfaceFor(
  repoRoot: string,
  runtimeServerActions?: readonly NextServerActionBinding[],
): SessionPolicySurface {
  const attached = sessionPolicies.get(policyRepoKey(repoRoot))?.at(-1)?.live
  if (attached) return attached
  const policyModel = extractPolicyModel({
    repoRoot,
    ...(runtimeServerActions && runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
  })
  return { policyModel, mountPrefixes: [] }
}

/**
 * The verified role premise of `operationKey`: the exact key first, then its normalized operation identities
 * (`premiseKeyCandidates`: tRPC method twin, deployed mount prefix stripped). Through a normalized identity a read binds only
 * its OWN guard, never a sibling inference; `rebound` marks a premise resolved under a normalized key.
 */
function verifiedPremiseOf(
  surface: SessionPolicySurface,
  operationKey: string,
): { readonly verified: VerifiedRolePremise; readonly rebound: boolean } | undefined {
  const isRead = READ_OPERATION_RE.test(operationKey)
  const [exactKey, ...normalized] = premiseKeyCandidates(operationKey, surface.mountPrefixes)
  const exact = resolveVerifiedRolePremise(surface.policyModel, exactKey!)
  if (exact) return { verified: exact, rebound: false }
  // Normalized identities must agree on ONE guard site (two mount strips resolving to different guards: fail closed).
  const hits = normalized
    .map(key => resolveVerifiedRolePremise(surface.policyModel, key))
    .filter(
      (v): v is VerifiedRolePremise => v !== undefined && bindsThroughCandidate(v.kind, isRead),
    )
  const sites = new Set(hits.map(v => `${v.file}:${v.line}:${v.requiredRole}`))
  return sites.size === 1 ? { verified: hits[0]!, rebound: true } : undefined
}

/** Verified role premise of `operationKey` as kernel premises re-keyed to the replayed probe (fail-closed: `[]`). */
export function autoResolvedRolePremises(
  repoRoot: string,
  operationKey: string,
  runtimeServerActions?: readonly NextServerActionBinding[],
): {
  readonly premises: readonly IntraTenantRolePremise[]
  readonly kind: HostPremisesResolvedEvent['premiseKind']
} {
  const hit = verifiedPremiseOf(policySurfaceFor(repoRoot, runtimeServerActions), operationKey)
  if (!hit) return { premises: [], kind: null }
  const { verified, rebound } = hit
  const built = buildHostRolePremisesFromPolicy([
    {
      kind: verified.kind,
      // An attested sibling premise binds its lattice guard to the resource group the extractor attested.
      resource:
        verified.kind === 'sibling_handler_premise'
          ? verified.resource
          : `${verified.file}:${verified.line}`,
      operationHint: verified.operationKey,
      requiredRoles: [verified.requiredRole],
      file: verified.file,
      line: verified.line,
      evidenceSummary: verified.evidenceSummary,
      // `resolveVerifiedRolePremise` returns a sibling premise only when a verified sibling guard attests it.
      siblingAttested: verified.kind === 'sibling_handler_premise',
    },
  ])
  // A multiplexed sibling group carries its own host-attested `scope: 'target'` guard (kernel re-validates it), which
  // supersedes the projected target guard of the same group.
  const host = verified.kernelPremise ? [verified.kernelPremise as IntraTenantRolePremise] : []
  const own = host.length
    ? built.filter(p => p.kind !== 'whitebox_guard' || p.scope !== 'target')
    : built
  const rekey = (p: IntraTenantRolePremise): IntraTenantRolePremise =>
    rebound && p.kind === 'schema_role_annotation'
      ? { ...p, operationKey, operationRef: operationKey }
      : { ...p, operationKey }
  return { premises: [...own, ...host].map(rekey), kind: verified.kind }
}

/** Replay view the premise resolver reads (the attacker persona is the router sibling guard's non-self actor subject). */
type PremiseReplay = Pick<WitnessReplaySuccess, 'operationKey' | 'rounds'> &
  Partial<Pick<WitnessReplaySuccess, 'attackerPersona'>>

/** The first replayed attacker probe decoding to `operationKey` (protocol-aware premise binding), else the bare key. */
function replayedProbeRequest(
  replay: PremiseReplay,
  operationKey: string,
): DecodedRequest | string {
  for (const round of replay.rounds) {
    const probe = attackerProbeOf(round)
    const decoded = probe ? decodeFact(probe) : null
    if (decoded?.operationKey === operationKey) return decoded
  }
  return operationKey
}

/** Decoded template + concrete wire path of every round's replayed attacker probe (rounds without one are skipped). */
function replayedProbeShapes(replay: PremiseReplay): SiblingProbeShape[] {
  return replay.rounds.flatMap(round => {
    const probe = attackerProbeOf(round)
    return probe
      ? [{ pathTemplate: decodeFact(probe).key.pathTemplate, concretePath: probe.pathAndQuery }]
      : []
  })
}

const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0,
  readonly: 0,
  viewer: 0,
  member: 1,
  user: 1,
  editor: 2,
  manager: 2,
  billing: 2,
  admin: 3,
  owner: 4,
  superadmin: 5,
})
const normStr = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''

function roleInfoOf(
  persona: string | null | undefined,
  personas: ReadonlyMap<string, ResolvedPersona>,
):
  | { readonly role: string | null; readonly roleRank: number; readonly tenant: string | null }
  | undefined {
  const key = normStr(persona)
  if (!key) return undefined
  const found =
    personas.get(persona ?? '') ?? [...personas.values()].find(p => normStr(p.handle) === key)
  if (!found) return undefined
  const cls = classifyPersonaMetadata({
    handle: found.handle,
    roleLabel: found.roleLabel,
    privilege: found.privilege ?? null,
    tenantRef: found.tenantRef ?? null,
  })
  const role = normStr(found.privilege) || normStr(cls.privilege) || null
  const tenant = normStr(found.tenantRef) || normStr(cls.tenants[0]) || null
  return { role, roleRank: role ? (ROLE_RANK[role] ?? -1) : -1, tenant }
}

type CamCandidate = CamGuardAnchorInput & { readonly source: 'cited' | 'projected' }

function resolveCamGuardFallback(
  repoRoot: string,
  operationKey: string,
  args: {
    readonly handlerRef?: string
    readonly siblingRef?: string
    readonly camGuardAnchors?: readonly CamGuardAnchorInput[]
  },
  deps: VerifyFindingPremiseDeps,
  replay: PremiseReplay,
  base: IntraTenantRolePremise[],
): {
  readonly premises: readonly IntraTenantRolePremise[]
  readonly routerSiblingGuard?: RouterSiblingGuard
} | null {
  const probeReq = replayedProbeRequest(replay, operationKey)
  const reject = (
    reason: string,
    scope: 'target' | 'sibling',
    source: 'cited' | 'projected',
  ): void => {
    deps.emit?.({
      type: 'swarm.verify_finding.cam_guard_anchor_rejected',
      counter: CAM_GUARD_ANCHOR_REJECTED,
      reason,
      scope,
      source,
    })
  }
  const cited = (ref: string | undefined, scope: 'target' | 'sibling'): CamCandidate[] => {
    const res = resolveCamAnchorRef(repoRoot, ref)
    if (res === null) return []
    if ('rejected' in res) {
      reject(res.rejected, scope, 'cited')
      return []
    }
    return [{ anchor: res.anchor, operationKey, scope, source: 'cited' }]
  }
  // Projected (session route-IR) anchors bind only the replayed operation (the shared protocol-aware matcher), re-keyed
  // onto the probe; anchors of other operations are never verified here (no premise keyed to a foreign operation).
  const projected = (deps.camGuardAnchors ?? []).flatMap((a): CamCandidate[] =>
    !a.operationKey.trim() ||
    (typeof probeReq === 'string'
      ? a.operationKey.trim() === probeReq
      : operationKeyMatchesProbe(a.operationKey.trim(), probeReq))
      ? [{ ...a, operationKey, source: 'projected' }]
      : [],
  )
  const anchors: CamCandidate[] = [
    ...(args.camGuardAnchors ?? []).map(a => ({ ...a, source: 'cited' as const })),
    ...projected,
    ...cited(args.handlerRef, 'target'),
    ...cited(args.siblingRef, 'sibling'),
  ]
  for (const { source, ...cand } of anchors) {
    const res = verifyCamGuardAnchor(
      repoRoot,
      { ...cand, operationKey: cand.operationKey || operationKey },
      {
        count: counter => {
          deps.count?.(counter)
          deps.emit?.({
            type: 'swarm.verify_finding.telemetry_counter',
            counter: counter ?? CAM_GUARD_ANCHOR_HOST_VERIFIED,
            oracleId: RBAC_ORACLE,
          })
        },
      },
    )
    if (!res.verified) {
      reject(res.reason, cand.scope ?? 'target', source)
      continue
    }
    if (res.scope === 'target')
      return { premises: [...base, res.premise as IntraTenantRolePremise] }
    if (
      routerSiblingPremiseEligible({
        operationKey,
        requiredRole: res.requiredRole,
        actorSubject: replay.attackerPersona,
        probes: replayedProbeShapes(replay),
      })
    ) {
      return {
        premises: base,
        routerSiblingGuard: {
          file: res.file,
          line: res.line,
          symbol: res.symbol,
          guardPattern: res.guardPattern,
          requiredRole: res.requiredRole,
        },
      }
    }
  }
  return null
}

function resolveDynamicLedgerFallback(
  operationKey: string,
  deps: VerifyFindingPremiseDeps,
  replay: PremiseReplay,
  base: IntraTenantRolePremise[],
): { readonly premises: readonly IntraTenantRolePremise[] } {
  const witnesses = deps.liveDenialWitnesses ?? deps.liveRoleDenialLedger?.witnesses()
  if (!witnesses?.length || !deps.personas?.size) return { premises: base }
  const personas = deps.personas
  let resolvedPremise: IntraTenantRolePremise | null = null
  for (const round of replay.rounds) {
    const probeFact = attackerProbeOf(round)
    if (!probeFact) continue
    const probeReq = decodeFact(probeFact)
    const probeInfo = roleInfoOf(probeFact.actor, personas)
    if (!probeInfo?.tenant) continue
    const recorded = buildRecordedExchangesFromFactLog(round.factLog)
    const toEx = (ex: (typeof recorded)[number], seq: number): IntraTenantRbacExchange => {
      const info = roleInfoOf(ex.persona, personas)
      const [path, qs] = ex.pathAndQuery.split('?')
      return {
        exchangeId: ex.exchangeId,
        seq,
        origin: ex.origin,
        method: ex.method,
        path: path || '/',
        ...(qs ? { query: Object.fromEntries(new URLSearchParams(qs)) } : {}),
        ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
        ...(ex.requestJson !== undefined
          ? { requestBody: ex.requestJson }
          : ex.requestBody !== undefined
            ? { requestBody: ex.requestBody }
            : {}),
        status: ex.status,
        ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
        ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
        ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
        actorPersona: ex.persona ?? null,
        actorTenant: info?.tenant ?? null,
        actorRole: info?.role ?? null,
      }
    }
    const allEx = recorded.map((e, i) => toEx(e, i + 1))
    const probeEx = allEx.find(e => e.exchangeId === probeFact.exchangeId)
    if (!probeEx) continue
    const dyn = resolveLiveDynamicRolePremise({
      probe: probeEx,
      probeReq,
      allExchanges: allEx,
      witnesses,
      roleOf: p => roleInfoOf(p, personas),
      probeRank: probeInfo.roleRank,
      tenant: probeInfo.tenant,
    })
    if (!dyn) continue
    // C32-E6: run-trace parity with Plane-1 `onCounter` (each resolved round is one dynamic-premise kernel evaluation in
    // `settleKernelVerdict`, whose per-evaluation events carry the same counter + tier on the verify event stream).
    deps.count?.(DYNAMIC_PREMISE_EVALUATED_COUNTER)
    deps.count?.(dynamicPremiseTierCounter(dyn.premise.kind))
    const minSeq = round.factLog.orderedExchanges()[0]?.seq ?? 1
    const step = minSeq >= 1 ? 0.1 : 1
    let nextSeq = minSeq - step * (dyn.injectedExchanges.length + 1)
    for (const inj of dyn.injectedExchanges) {
      nextSeq += step
      if (round.factLog.getExchange(inj.exchangeId)) continue
      const info = roleInfoOf(inj.persona, personas)
      round.factLog.recordExchange({
        seq: nextSeq,
        exchangeId: inj.exchangeId,
        origin: inj.origin,
        method: inj.method,
        pathAndQuery: inj.pathAndQuery,
        status: inj.status,
        requestHeaders: inj.requestHeaders ?? {},
        rawRequestBody:
          inj.requestBody ??
          (inj.requestJson !== undefined ? JSON.stringify(inj.requestJson) : null),
        responseHeaders: inj.responseHeaders ?? {},
        rawResponseBody:
          inj.responseBody ??
          (inj.responseJson !== undefined ? JSON.stringify(inj.responseJson) : null),
        actor: inj.persona ?? null,
        ...(info?.tenant ? { actorTenant: info.tenant } : {}),
        ...(info?.role ? { actorRole: info.role as never } : {}),
        arm: 'control',
      })
    }
    resolvedPremise ??= { ...dyn.premise, operationKey }
  }
  return resolvedPremise ? { premises: [...base, resolvedPremise] } : { premises: base }
}

/**
 * Host role premises for one replayed operation (attested refs, else auto-resolved for RBAC verdicts, else host-verified
 * CAM guard anchor or live same-tenant denial ledger dynamic premise), keyed on the replayed probe's operation identity.
 */
export function resolveHostRolePremises(
  args: {
    readonly handlerRef?: string
    readonly siblingRef?: string
    readonly camGuardAnchors?: readonly CamGuardAnchorInput[]
  },
  deps: VerifyFindingPremiseDeps,
  replay: PremiseReplay,
  oracle: string | undefined,
): { premises: readonly IntraTenantRolePremise[]; routerSiblingGuard?: RouterSiblingGuard } {
  const operationKey = replayedProbeOperationKey(replay)
  const base = [...(deps.hostRolePremises ?? [])]
  const handlerRef = args.handlerRef?.trim(),
    siblingRef = args.siblingRef?.trim()
  const isRbacOracle = oracle === undefined || RBAC_FALLBACK_ORACLES.has(oracle)
  const finalizeFallback = (
    cur: readonly IntraTenantRolePremise[],
    guard?: RouterSiblingGuard,
  ): { premises: readonly IntraTenantRolePremise[]; routerSiblingGuard?: RouterSiblingGuard } => {
    if (
      guard ||
      !isRbacOracle ||
      matchHostRolePremise(cur, replayedProbeRequest(replay, operationKey))
    ) {
      return { premises: cur, ...(guard ? { routerSiblingGuard: guard } : {}) }
    }
    if (deps.repoRoot) {
      const cam = resolveCamGuardFallback(deps.repoRoot, operationKey, args, deps, replay, [...cur])
      if (cam) return cam
    }
    return resolveDynamicLedgerFallback(operationKey, deps, replay, [...cur])
  }
  if (!deps.repoRoot) return finalizeFallback(base)
  const repoRoot = deps.repoRoot
  /** C25 lookup of the replayed operation's verified role premise (skipped when a premise already binds it). */
  const autoResolve = (): {
    premises: readonly IntraTenantRolePremise[]
    routerSiblingGuard?: RouterSiblingGuard
  } => {
    if (matchHostRolePremise(base, replayedProbeRequest(replay, operationKey)))
      return { premises: base }
    const auto = autoResolvedRolePremises(repoRoot, operationKey, deps.runtimeServerActions)
    deps.emit?.({
      type: 'swarm.verify_finding.host_premises_resolved',
      resolved: auto.kind !== null,
      premiseKind: auto.kind,
      bound: auto.premises.length,
    })
    return finalizeFallback([...base, ...auto.premises])
  }
  if (!handlerRef || !siblingRef)
    return oracle === undefined || oracle === RBAC_ORACLE ? autoResolve() : { premises: base }
  const res = attestSiblingRolePremise(deps.repoRoot, handlerRef, siblingRef, {
    operationKey,
    model: policySurfaceFor(repoRoot, deps.runtimeServerActions).policyModel, // the session's one walk
  })
  // C21: an attested same-file / router-directory admin sibling guard binds per round as a `tenant_resource_admin`
  // lattice premise (the kernel re-validates rank, non-self subject and router prefix on every replayed probe).
  const p = res.attested ? res.premise : null
  // A sibling guard the kernel can never accept on these probes (read, sub-admin role, short / self subject) must not
  // shadow the operation's own verified premise: it binds nothing and the cited refs fall back like a failed citation.
  const sibling = p?.kind === 'whitebox_guard' && p.scope === 'sibling' ? p : null
  const siblingBindable =
    sibling !== null &&
    routerSiblingPremiseEligible({
      operationKey,
      requiredRole: sibling.requiredRole,
      actorSubject: replay.attackerPersona,
      probes: replayedProbeShapes(replay),
    })
  const routerSiblingGuard: RouterSiblingGuard | undefined =
    sibling && siblingBindable
      ? {
          file: sibling.file,
          line: sibling.line,
          symbol: sibling.symbol,
          guardPattern: sibling.guardPattern,
          requiredRole: sibling.requiredRole,
        }
      : undefined
  deps.emit?.({
    type: 'swarm.verify_finding.host_premises_attested',
    handlerRef,
    siblingRef,
    attested: res.attested,
    kernelBindable: res.attested ? res.kernelBindable || routerSiblingGuard !== undefined : false,
  })
  if (res.attested && res.kernelBindable)
    base.push({ ...res.premise, operationKey } as IntraTenantRolePremise)
  else if (
    !routerSiblingGuard &&
    isRbacOracle &&
    (!READ_OPERATION_RE.test(operationKey) ||
      (sibling !== null && !siblingBindable) ||
      (!res.attested && res.reason === 'handler_not_weaker'))
  )
    return autoResolve() // cited refs bound nothing: own verified premise, else CAM guard anchor or live denial ledger
  return finalizeFallback(base, routerSiblingGuard)
}
