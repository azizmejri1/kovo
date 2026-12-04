/**
 * Clean-replay pass helpers for `executeExperimentPlan` (shared by `--no-llm` and agentic `run_experiment`).
 *
 * Every clean replay pass adjudicates its OWN fresh `HostFactLog`, so it must also mint and prove its OWN fresh canary.
 * Reusing pass 1's token leaves pass 2 with a mint anchored at a pass-1 exchange that is absent from pass 2's log
 * (`canary_unminted` / `victim_setup_exchange_id_mismatch`, auto-destroying a valid pass-1 confirm) and lets pass 2
 * "reproduce" by re-reading pass 1's artifact. Pass 0 runs the plan's own (fresh, unbound) host mint; every later pass
 * rewrites each host-minted canary the plan's requests carry to a fresh 128-bit token minted by the single host
 * primitive (`mintTenancyCanaryIntoLedger`) as an UNBOUND clone of the same mint spec (owner, tenant, purpose), so the
 * pass binds it at its own first host-recorded carrier. Ownership ambiguity survives rotation (fail-closed).
 *
 * A replay pass's `victim_setup` creates a NEW object, so later arms that addressed pass 0's created object by id are
 * rebound (exact path segment / query value / JSON scalar, never a substring) to the id this pass's create returned.
 * Both rewrites only shape the requests the host sends; every pass is still adjudicated by the untouched kernel over
 * its own complete host transcript, so a shaping miss can only cost a replay (reject), never confirm.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostExchangeFactInput } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import type { ExperimentArm, ExperimentPlan } from './transcript-adjudicator.ts'
import { parseJsonSafe } from './v11-claim-adjudicator.ts'

/** Host-minted mint purposes whose token a replay pass re-mints (server-assigned baseline ids cannot be re-minted). */
const ROTATABLE_PURPOSES: ReadonlySet<HostCanaryMintRecord['purpose']> = new Set(['victim_seed', 'attacker_mutation'])

export interface ReplayPassPlan {
  readonly plan: ExperimentPlan
  /** Original canary -> this pass's fresh token (empty on pass 0 or when no request carries a host mint). */
  readonly rotated: ReadonlyMap<string, string>
}

const armRequestText = (a: ExperimentArm): string =>
  [a.path, ...Object.values(a.query ?? {}), ...Object.values(a.headers ?? {}), a.body ?? ''].join('\n')
const mapValues = (r: Readonly<Record<string, string>>, f: (s: string) => string): Record<string, string> =>
  Object.fromEntries(Object.entries(r).map(([k, v]) => [k, f(v)]))

/** The plan for replay pass `passIndex` (0-based): pass 0 is the plan itself; later passes carry fresh per-pass canaries. */
export function planForReplayPass(
  plan: ExperimentPlan, passIndex: number, personas: ReadonlyMap<string, ResolvedPersona>,
): ReplayPassPlan {
  if (passIndex <= 0) return { plan, rotated: new Map() }
  const candidates = [plan.privilegedWitnessCandidates, plan.baselineCollectionCandidates, plan.victimSeedCandidates]
  const requestText = [...plan.arms, ...candidates.flatMap(c => c ?? [])].map(armRequestText).join('\n')
  const rotated = new Map<string, string>()
  for (const m of plan.hostMintLedger ?? []) {
    if (rotated.has(m.canary) || !ROTATABLE_PURPOSES.has(m.purpose) || !requestText.includes(m.canary)) continue
    const fresh = mintTenancyCanaryIntoLedger({ purpose: m.purpose, principalId: m.ownerPersona }, personas, [])
    if (fresh) rotated.set(m.canary, fresh.token)
  }
  if (rotated.size === 0) return { plan, rotated }
  const longestFirst = [...rotated.keys()].sort((a, b) => b.length - a.length)
  const sub = (s: string): string => longestFirst.reduce((acc, k) => acc.replaceAll(k, rotated.get(k)!), s)
  const subArm = (a: ExperimentArm): ExperimentArm => ({
    ...a, path: sub(a.path), ...(a.query ? { query: mapValues(a.query, sub) } : {}),
    ...(a.headers ? { headers: mapValues(a.headers, sub) } : {}), ...(a.body !== undefined ? { body: sub(a.body) } : {}),
  })
  const hostMintLedger = (plan.hostMintLedger ?? []).map((m): HostCanaryMintRecord => {
    const fresh = rotated.get(m.canary)
    if (fresh === undefined) return m
    const { mintedInExchangeId: _boundTo, mintedSeq: _boundSeq, ...spec } = m
    return { ...spec, canary: fresh }
  })
  return {
    rotated,
    plan: {
      ...plan, arms: plan.arms.map(subArm), hostMintLedger,
      ...(plan.flowCanary ? { flowCanary: rotated.get(plan.flowCanary) ?? plan.flowCanary } : {}),
      ...(plan.privilegedWitnessCandidates ? { privilegedWitnessCandidates: plan.privilegedWitnessCandidates.map(subArm) } : {}),
      ...(plan.baselineCollectionCandidates ? { baselineCollectionCandidates: plan.baselineCollectionCandidates.map(subArm) } : {}),
      ...(plan.victimSeedCandidates ? { victimSeedCandidates: plan.victimSeedCandidates.map(subArm) } : {}),
    },
  }
}

/**
 * Host actor facts of one experiment arm: the vault persona's tenant / privilege, falling back to the authoritative
 * `classifyPersonaMetadata` tenant and the persona role label when the vault record is sparse.
 */
export function experimentActorFacts(
  persona: string | null, personas: ReadonlyMap<string, ResolvedPersona>,
): Pick<HostExchangeFactInput, 'actor' | 'actorTenant' | 'actorRole' | 'actorRoleLabel'> {
  if (persona === null) return { actor: null }
  const pRec = personas.get(persona)
  if (!pRec) return { actor: persona }
  const tenant = pRec.tenantRef || classifyPersonaMetadata(pRec).tenants[0]
  return {
    actor: persona, ...(tenant ? { actorTenant: tenant } : {}),
    ...(pRec.privilege ? { actorRole: pRec.privilege as HostExchangeFact['actorRole'] } : pRec.roleLabel ? { actorRoleLabel: pRec.roleLabel } : {}),
  }
}

const PRIMARY_ID_KEY_RE = /^(?:id|uuid|uid|objectid|nodeid)$/
const MAX_ID_WALK_DEPTH = 8
const MAX_ID_WALK_ITEMS = 64

/** Identity of the object a create response returned: the single primary id of the canary-carrying object(s), else the response's only primary id. */
export function createdObjectId(responseBody: string | null | undefined, canaries: readonly string[]): string | null {
  const all = new Set<string>(), carrying = new Set<string>()
  const walk = (node: unknown, depth: number): void => {
    if (depth > MAX_ID_WALK_DEPTH || node === null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node.slice(0, MAX_ID_WALK_ITEMS)) walk(x, depth + 1); return }
    const entries = Object.entries(node as Record<string, unknown>)
    const ids = entries.filter(([k, v]) => PRIMARY_ID_KEY_RE.test(k.toLowerCase().replace(/[_-]+/g, '')) && (typeof v === 'string' || typeof v === 'number'))
      .map(([, v]) => String(v).trim()).filter(v => v.length > 0)
    for (const id of ids) all.add(id)
    if (entries.some(([, v]) => typeof v === 'string' && canaries.some(c => v.includes(c)))) for (const id of ids) carrying.add(id)
    for (const [, v] of entries) walk(v, depth + 1)
  }
  walk(parseJsonSafe(responseBody), 0)
  const pick = carrying.size > 0 ? carrying : all
  return pick.size === 1 ? [...pick][0]! : null
}

const safeDecode = (s: string): string => { try { return decodeURIComponent(s) } catch { return s } }

/** `arm` with every exact reference to object id `from` (path segment, query value, JSON body scalar) rebound to `to`. */
export function rebindObjectId(arm: ExperimentArm, from: string, to: string): ExperimentArm {
  if (!from || from === to) return arm
  const [pathOnly = '', ...rest] = arm.path.split('?')
  const segs = pathOnly.split('/').map(seg => (seg && safeDecode(seg) === from ? encodeURIComponent(to) : seg)).join('/')
  const qs = rest.join('?').split('&').map(kv => {
    const eq = kv.indexOf('=')
    return eq >= 0 && safeDecode(kv.slice(eq + 1)) === from ? `${kv.slice(0, eq + 1)}${encodeURIComponent(to)}` : kv
  }).join('&')
  const query = arm.query ? Object.fromEntries(Object.entries(arm.query).map(([k, v]) => [k, v === from ? to : v])) : undefined
  let body = arm.body
  const json = body !== undefined && (body.trim().startsWith('{') || body.trim().startsWith('[')) ? parseJsonSafe(body) : undefined
  if (json !== undefined) {
    let changed = false
    const asNumber = /^-?\d+$/.test(to) ? Number(to) : null
    const map = (node: unknown, depth: number): unknown => {
      if (depth > MAX_ID_WALK_DEPTH) return node
      if (typeof node === 'string') { if (node === from) { changed = true; return to } return node }
      if (typeof node === 'number') { if (String(node) === from) { changed = true; return asNumber ?? to } return node }
      if (Array.isArray(node)) return node.map(x => map(x, depth + 1))
      if (node && typeof node === 'object') return Object.fromEntries(Object.entries(node as Record<string, unknown>).map(([k, v]) => [k, map(v, depth + 1)]))
      return node
    }
    const next = map(json, 0)
    if (changed) body = JSON.stringify(next)
  }
  return { ...arm, path: rest.length > 0 ? `${segs}?${qs}` : segs, ...(query ? { query } : {}), ...(body !== undefined ? { body } : {}) }
}

/**
 * Per-experiment created-object binder: pass 0 records the id its first `victim_setup` created; every later pass
 * rebinds the arms that follow its own `victim_setup` from that id to the id the pass itself created.
 */
export class ReplayCreatedObjectBinder {
  private anchorId: string | null = null
  forPass(passIndex: number, canaries: readonly string[]): { shape(arm: ExperimentArm): ExperimentArm; observe(arm: ExperimentArm, responseBody: string | null): void } {
    let seen = false, createdId: string | null = null
    return {
      shape: arm => (passIndex > 0 && this.anchorId !== null && createdId !== null ? rebindObjectId(arm, this.anchorId, createdId) : arm),
      observe: (arm, responseBody) => {
        if (arm.role !== 'victim_setup' || seen) return
        seen = true
        createdId = createdObjectId(responseBody, canaries)
        if (passIndex === 0) this.anchorId = createdId
      },
    }
  }
}
