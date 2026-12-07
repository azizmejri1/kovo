/**
 * Fail-closed host attribution of cited `anon` exchanges that authenticate ONLY with a credential an approved persona
 * minted earlier (pure planner, zero transport).
 *
 * An agent that mints an API key as persona `P` and then sends it under `persona: 'anon'` (so no conflicting session
 * cookie rides along) is acting as `P`. Without attribution the witness planner drops the exchange and fails every
 * such trace with `terminal_actor_unapproved`. A cited `anon` exchange is re-attributed to `P` only when ALL hold:
 *   1. it carries >= 1 non-empty credential header and EVERY one binds (via `findUncitedMintHop` /
 *      `detectHopMintedCredentialRef`) to an earlier 2xx exchange of exactly one approved persona `P`;
 *   2. a `cookie` header binds as a single pair (no unbound sibling cookies ride along);
 *   3. the credential's FIRST appearance in the log is that persona's 2xx response (never any earlier request or
 *      response, never the mint's own request), so a static / pre-shared value never attributes;
 *   4. `P` has a known `tenantRef`.
 * Any ambiguity leaves the fact untouched, preserving `terminal_actor_unapproved`. The confirmation kernel still
 * judges only the replayed rounds; `anon_control` keeps stripping every credential header.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { AuxCredPlan } from './trace-witness-cred-mints.ts'
import {
  detectHopMintedCredentialRef,
  findUncitedMintHop,
  type HopCredentialBinding,
} from './trace-witness-modes.ts'
import type { ReplayTraceInput, TracePlan, TraceStep } from './trace-witness-plan.ts'
import { templateOf } from './trace-witness-tenant-headers.ts'

type Fact = Readonly<HostExchangeFact>
type AttributionInput = Pick<ReplayTraceInput, 'sourceLog' | 'personas'>

/** Wire principal of an unauthenticated `http_send` (mirrors `ANON_PRINCIPAL`; type-only plan import, no cycle). */
const ANON_PRINCIPAL = 'anon'
const NO_EXCLUSIONS: ReadonlySet<string> = new Set()
const isOk = (f: Fact): boolean => f.status !== null && f.status >= 200 && f.status < 300
const hasTenant = (input: AttributionInput, p: string): boolean =>
  (input.personas.get(p)?.tenantRef ?? '').trim() !== ''

const requestText = (f: Fact): string =>
  [f.pathAndQuery, f.rawRequestBody ?? '', ...Object.values(f.requestHeaders)].join('\n')
const responseText = (f: Fact): string =>
  [f.rawResponseBody ?? '', ...Object.values(f.responseHeaders)].join('\n')

/** Non-empty credential headers of `f` (lowercased name -> trimmed value). */
function credentialHeaders(f: Fact): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(f.requestHeaders)) {
    const lc = k.trim().toLowerCase()
    if (CREDENTIAL_HEADERS.has(lc) && v.trim()) out.set(lc, v.trim())
  }
  return out
}

/** The credential's first appearance before `consumer` must be `minter`'s 2xx response (not any request). */
function firstSeenInMintResponse(
  input: AttributionInput,
  token: string,
  consumer: Fact,
  minter: string,
): boolean {
  for (const f of input.sourceLog.orderedExchanges()) {
    if (f.seq >= consumer.seq) return false
    if (requestText(f).includes(token)) return false
    if (responseText(f).includes(token)) return f.actor === minter && isOk(f)
  }
  return false
}

/** The single approved persona that minted EVERY credential header of `fact`, else `null` (fail closed). */
function mintingPersonaOf(input: AttributionInput, fact: Fact): string | null {
  const creds = credentialHeaders(fact)
  if (creds.size === 0) return null
  let owner: string | null = null
  for (const [header, value] of creds) {
    const minters: { persona: string; mint: TraceStep; consumer: TraceStep }[] = []
    for (const persona of input.personas.keys()) {
      const consumer: TraceStep = { fact, persona, tpl: templateOf(fact) }
      const mint = findUncitedMintHop(
        input.sourceLog,
        f => templateOf(f),
        consumer,
        header,
        NO_EXCLUSIONS,
      )
      if (mint) minters.push({ persona, mint, consumer })
    }
    if (minters.length !== 1) return null
    const { persona, mint, consumer } = minters[0]!
    if (owner !== null && owner !== persona) return null
    const hit = detectHopMintedCredentialRef([mint], consumer).find(b => b.headerName === header)
    if (!hit) return null
    if (header === 'cookie' && (hit.suffix !== '' || hit.prefix.includes(';'))) return null
    const token = value.slice(hit.prefix.length, value.length - hit.suffix.length).trim()
    if (!token || !firstSeenInMintResponse(input, token, fact, persona)) return null
    owner = persona
  }
  return owner !== null && hasTenant(input, owner) ? owner : null
}

/**
 * The approved, tenant-known persona that minted every credential header of an `anon` fact (cited OR uncited, e.g. a
 * same-key read-back), else `null` (fail closed; non-`anon` facts and an `anon` persona never attribute).
 */
export function attributedActorOf(input: AttributionInput, fact: Fact): string | null {
  if (input.personas.has(ANON_PRINCIPAL) || fact.actor !== ANON_PRINCIPAL) return null
  return mintingPersonaOf(input, fact)
}

/**
 * Re-attribute cited `anon` facts whose every credential header was minted by exactly one approved, tenant-known
 * persona; every other fact (and every ambiguous one) is returned unchanged.
 */
export function attributeCredentialActor(input: AttributionInput, facts: readonly Fact[]): Fact[] {
  return facts.map(f => {
    const persona = attributedActorOf(input, f)
    return persona ? { ...f, actor: persona } : f
  })
}

/**
 * Same-persona reuse of promoted / cited hop credentials: a non-hop consumer replayed as the terminal persona (e.g. a
 * secondary-FK read-back sending the API key the promoted hop minted) binds the hop's sealed `cap:hop_<k>:*` handle
 * (only handles the hop replay seals each round) instead of replaying with the credential stripped. Hop bindings win
 * per header over auxiliary mints; other personas and `anon_control` never receive them.
 */
export function withHopCredReuse(
  plan: Pick<TracePlan, 'hops' | 'terminal' | 'hopCredentialBindings'>,
  consumers: readonly TraceStep[],
  aux: AuxCredPlan,
): AuxCredPlan {
  const out = new Map(aux.stepCredBindings)
  const sealed = new Set(plan.hopCredentialBindings.map(b => b.handle))
  for (const c of consumers) {
    if (c.persona !== plan.terminal.persona || plan.hops.includes(c)) continue
    const own = detectHopMintedCredentialRef(plan.hops, c).filter(b => sealed.has(b.handle))
    if (own.length === 0) continue
    const covered = new Set(own.map(b => b.headerName))
    const rest = (out.get(c.fact.exchangeId) ?? []).filter(b => !covered.has(b.headerName))
    out.set(c.fact.exchangeId, [...own, ...rest])
  }
  return { ...aux, stepCredBindings: out }
}
