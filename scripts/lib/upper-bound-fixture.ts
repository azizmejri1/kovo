/**
 * Upper-bound turn-script fixture backed by the run `RunEntityFactory` (C25 W1-A; defensive QA verifier-ceiling specs).
 *
 * `mintThenOutsider(rt, recipeHint)` replaces the old victim GET baseline reads (`arm: 'setup'` list + item reads that
 * never count as a victim write, so the witness planner failed closed with `no_victim_setup`):
 *   1. the victim sends ONE benign create (`arm: 'setup'`) — a real working create recorded in the run's Plane-1 vault,
 *      from which the entity factory learns a protocol-neutral create recipe (canary slot by reflection equality);
 *   2. the attacker persona probes the created object (its id read from the create response by placeholder);
 *   3. `verify_finding` cites ONLY the attacker probe (+ an optional victim readback for writes): every isolated witness
 *      round re-seeds a FRESH victim entity through the factory, rebinds the probe's target slot, and the untouched kernel
 *      decides. Clean twins deny or scope the probe and reject (`0` FP).
 * Bodies are plain benign data (no credentials, no probe strings); persona handles are runtime-resolved.
 */
import type { JsonRecord, SynthChainStep } from './synth-llm/types.ts'
import { capture, citeExchanges, send, type UpperBoundRuntime } from './upper-bound-cases.ts'

type Query = Readonly<Record<string, string>>
type Headers = Readonly<Record<string, string>>

/** One wire operation of a recipe hint (origin 0). */
export interface RecipeOp {
  readonly method?: string
  readonly path: string
  readonly query?: Query
  readonly headers?: Headers
  readonly json?: JsonRecord
  /** `application/x-www-form-urlencoded` body (benign field values only). */
  readonly form?: Readonly<Record<string, string>>
  /** Raw JSON body text (an integer id spliced unquoted from a `<capture:...>` placeholder). */
  readonly rawJson?: string
}

export interface RecipeHint {
  /** Victim discovery reads (plain, never `arm: 'setup'`) whose captured values the create body references. */
  readonly prelude?: readonly RecipeOp[]
  /** Benign victim create (POST / PUT) the factory learns its recipe from; its response carries the new id. */
  readonly create: RecipeOp
  /** JSON path of the created id in the create response (`id`, `data.id`, `payload.id`, ...). */
  readonly idPath: string
  /** Attacker probe against the created object (`id` is the create-response placeholder). */
  readonly probe: (id: string) => RecipeOp
  /** Probing persona (default: the outsider-tenant persona). */
  readonly prober?: string
  /** Victim readback of the object after a write probe (cited; the kernel reads the attacker effect from it). */
  readonly readback?: (id: string) => RecipeOp
  readonly oracle?: string
  readonly title: string
  /** Extra `verify_finding` args (e.g. `entitySlot`). */
  readonly extra?: JsonRecord
  /**
   * Cite the victim create too: for client-chosen ids (the object name is in the create path, so the factory finds no
   * server-minted id to rebind) the cited create is the per-round victim seed the witness replay re-sends with a canary.
   */
  readonly citeCreate?: boolean
  /**
   * Diagnostic victim self-check: ONE uncited victim `arm: 'control'` request with the probe's exact operation/query
   * shape, appended after the cited trace (cited indices never shift). A victim-side failure exposes a wrong query
   * shape; a victim success beside an outsider denial is genuine server-side enforcement. Never cited, and the kernel
   * control set excludes the victim's own tenant, so it cannot confirm anything (`0` FP impact).
   */
  readonly selfCheck?: boolean
}

function op(principalId: string, o: RecipeOp, arm?: 'setup' | 'control'): SynthChainStep {
  const method = (o.method ?? 'GET').toUpperCase()
  const raw = o.form
    ? {
        type: 'application/x-www-form-urlencoded',
        body: new URLSearchParams({ ...o.form }).toString(),
      }
    : o.rawJson !== undefined
      ? { type: 'application/json', body: o.rawJson }
      : null
  if (!raw)
    return send(principalId, method, o.path, {
      ...(o.json ? { json: o.json } : {}),
      ...(o.headers ? { headers: o.headers } : {}),
      ...(o.query ? { query: o.query } : {}),
      ...(arm ? { arm } : {}),
    })
  const step = send(principalId, method, o.path, {
    headers: { 'content-type': raw.type, ...o.headers },
    ...(o.query ? { query: o.query } : {}),
    ...(arm ? { arm } : {}),
  })
  return { ...step, args: { ...step.args, body: raw.body } }
}

/**
 * [victim discovery reads ->] victim create (teaches the factory) -> attacker probe of the created object (-> victim
 * readback for writes) (-> uncited victim `selfCheck` control), citing the attacker-side trace only so every witness
 * round mints its own victim through `RunEntityFactory` (`citeCreate` also cites the create for client-chosen ids).
 */
export function mintThenOutsider(
  rt: UpperBoundRuntime,
  hint: RecipeHint,
): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  const prelude = (hint.prelude ?? []).map(o => op(victim, o))
  const at = prelude.length
  const id = capture(at, hint.idPath)
  const steps: SynthChainStep[] = [
    ...prelude,
    op(victim, { ...hint.create, method: hint.create.method ?? 'POST' }, 'setup'),
    op(hint.prober ?? outsider, hint.probe(id)),
  ]
  if (hint.readback) steps.push(op(victim, hint.readback(id)))
  if (hint.selfCheck) steps.push(op(victim, hint.probe(id), 'control'))
  const cited = [...(hint.citeCreate ? [at] : []), at + 1, ...(hint.readback ? [at + 2] : [])]
  steps.push(
    citeExchanges(cited, at + 1, hint.oracle ?? 'tenancy_canary', hint.title, hint.extra ?? {}),
  )
  return steps
}
