/**
 * Floor recipe engine — Tier-1 universal primitive decisions (Track A2). Host-signed transcript records
 * feed `evaluateUniversalPrimitive` for the typed floor recipes and the Cut 3e legacy-spec runners.
 * Split out of `floor-recipe-engine.ts`, which re-exports the public surface and owns `applyTier1Gate`.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { rolePrivilegeRank } from '../../floor-heuristics.ts'
import type {
  Cut3FloorRecipeArgs,
  Cut3FloorRecipeId,
  DisclosureArgs,
  FloorRecipeArgs,
  FloorRecipeId,
  OobCallbackArgs,
  PersistedMutationArgs,
} from './floor-recipes.ts'
import type { ReceiptTranscript } from '../../proof-receipt.ts'
import { evaluateUniversalPrimitive } from '../../v8-oracle-families.ts'
import type {
  HostSignedRecord,
  SignatureVerifier,
  UniversalEvidencePrimitive,
  UniversalPrimitiveDecision,
} from '../../v8-oracle-families.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'

export type PersistedFloorRecipeId = FloorRecipeId | Cut3FloorRecipeId
export type PersistedFloorRecipeArgs = FloorRecipeArgs | Cut3FloorRecipeArgs

// ---------------------------------------------------------------------------------------------
// Track D Cut 1 — Track A2 Tier-1 universal primitive gate (receipt -> terminal oracle -> primitive)
// ---------------------------------------------------------------------------------------------

const TIER1_MUTATION_CLASSES: ReadonlySet<string> = new Set([
  'mass_assignment',
  'workflow_bypass',
  'business_logic',
  'price_tampering',
  'csrf',
])
type Tier1Rec = { role: string; record: HostSignedRecord }
export type Tier1Signer = {
  sign: (r: Omit<HostSignedRecord, 'hostSignature'>) => HostSignedRecord
  verify: SignatureVerifier
}

/** Tier-1 primitive that must also confirm a recipe execution (null = the receipt rule alone gates it). */
export function tier1PrimitiveForRecipe(
  recipeId: PersistedFloorRecipeId,
  vulnClass: string,
): UniversalEvidencePrimitive | null {
  if (recipeId === 'disclosure') return 'access_differential'
  if (recipeId === 'oob_callback') return 'oob_and_execution_witness'
  return recipeId === 'persisted_mutation' && TIER1_MUTATION_CLASSES.has(vulnClass)
    ? 'state_delta_and_conservation'
    : null
}

const stableJson = (v: unknown): string =>
  v === null || typeof v !== 'object'
    ? (JSON.stringify(v) ?? 'null')
    : Array.isArray(v)
      ? `[${v.map(stableJson).join(',')}]`
      : `{${Object.entries(v as Record<string, unknown>)
          .filter(([, x]) => x !== undefined)
          .sort(([a], [b]) => (a < b ? -1 : 1))
          .map(([k, x]) => `${JSON.stringify(k)}:${stableJson(x)}`)
          .join(',')}}`

/** Per-evaluation host signer: every primitive input record is HMAC-bound to the host transcript and re-verified. */
export function tier1HostSigner(): Tier1Signer {
  const key = randomBytes(32),
    mac = (r: Omit<HostSignedRecord, 'hostSignature'>): Buffer =>
      createHmac('sha256', key).update(stableJson(r)).digest()
  return {
    sign: r => ({ ...r, hostSignature: mac(r).toString('hex') }),
    verify: ({ hostSignature, ...rest }) =>
      /^[0-9a-f]{64}$/.test(hostSignature) &&
      timingSafeEqual(Buffer.from(hostSignature, 'hex'), mac(rest)),
  }
}

/** Host transcript entries as signed records; timestamps are the host transcript order (never worker-supplied). */
export function tier1TranscriptRecords(
  transcript: ReceiptTranscript,
  signer: Tier1Signer,
): Tier1Rec[] {
  return (transcript.entries ?? []).map((e, i) => ({
    role: e.evidenceRole ?? e.step.evidenceRole ?? '',
    record: signer.sign({
      id: e.exchangeId,
      timestampMs: i + 1,
      status: e.step.status,
      method: e.step.method,
      ...((e.step.route ?? e.step.pathAndQuery) !== undefined
        ? { route: e.step.route ?? e.step.pathAndQuery }
        : {}),
      ...(e.step.pathAndQuery !== undefined ? { pathAndQuery: e.step.pathAndQuery } : {}),
      actorId: e.step.actor.handle ?? null,
      tenantId: e.step.actor.tenant ?? null,
      ...(e.step.body !== undefined ? { body: e.step.body } : {}),
      json: e.step.json,
      requestHeaders: e.step.requestHeaders ?? null,
      responseHeaders: e.step.responseHeaders ?? null,
    }),
  }))
}

const roleRec = (recs: readonly Tier1Rec[], role: string): HostSignedRecord =>
  recs.find(r => r.role === role)?.record as HostSignedRecord
const isScalar = (v: unknown): v is string | number | boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
function jsonHasField(
  node: unknown,
  key: string,
  value: string | number | boolean,
  depth = 0,
): boolean {
  if (!node || typeof node !== 'object' || depth > 6) return false
  if (Array.isArray(node)) return node.some(n => jsonHasField(n, key, value, depth + 1))
  const rec = node as Record<string, unknown>
  return (
    (Object.hasOwn(rec, key) && isScalar(rec[key]) && String(rec[key]) === String(value)) ||
    Object.values(rec).some(v => jsonHasField(v, key, value, depth + 1))
  )
}

/** Field binding: a probe-only body value must be newly persisted, and no control-write-only value may appear. */
export function mutationBindingError(
  args: Pick<PersistedMutationArgs, 'body' | 'baselineWrite'>,
  before: unknown,
  after: unknown,
): string | null {
  const control = args.baselineWrite?.body ?? {},
    newly = (k: string, v: unknown) =>
      isScalar(v) && jsonHasField(after, k, v) && !jsonHasField(before, k, v)
  if (Object.entries(control).some(([k, v]) => args.body[k] !== v && newly(k, v)))
    return 'control_write_value_leaked_into_readback'
  return Object.entries(args.body).some(([k, v]) => control[k] !== v && newly(k, v))
    ? null
    : 'probe_value_not_newly_persisted'
}

export function tier1Decision(
  primitive: UniversalEvidencePrimitive,
  args: PersistedFloorRecipeArgs,
  transcript: ReceiptTranscript,
): UniversalPrimitiveDecision {
  const signer = tier1HostSigner(),
    recs = tier1TranscriptRecords(transcript, signer),
    verifySignature = signer.verify
  if (primitive === 'access_differential') {
    const a = args as DisclosureArgs,
      control = roleRec(recs, 'denied_control'),
      variant = roleRec(recs, 'probe_request'),
      entitled = roleRec(recs, 'entitled_read')
    if (control && !control.actorId)
      return { primitive, required: true, satisfied: false, reason: 'anonymous_denied_control' }
    if (
      (a.owner.handle && a.probe.handle && a.owner.handle === a.probe.handle) ||
      (entitled?.actorId && variant?.actorId && entitled.actorId === variant.actorId)
    ) {
      return {
        primitive,
        required: true,
        satisfied: false,
        reason: 'probe_reuses_entitled_owner_actor',
      }
    }
    const deniedRank = rolePrivilegeRank(a.denied?.role),
      probeRank = rolePrivilegeRank(a.probe.role)
    const sameScope =
      (a.denied?.tenant && a.probe.tenant && a.denied.tenant === a.probe.tenant) ||
      (!a.denied?.tenant && !a.probe.tenant) ||
      (a.owner.tenant && a.probe.tenant && a.owner.tenant === a.probe.tenant)
    if (sameScope && deniedRank !== null && probeRank !== null && deniedRank < probeRank) {
      return {
        primitive,
        required: true,
        satisfied: false,
        reason: 'denied_control_lower_privilege_than_probe',
      }
    }
    return evaluateUniversalPrimitive(primitive, {
      control,
      variant,
      bindRoute: true,
      requireChronology: true,
      controlPrincipal: 'any',
      ownTenants: a.probe.tenant ? [a.probe.tenant] : [],
      verifySignature,
    })
  }
  if (primitive === 'oob_and_execution_witness') {
    const a = args as OobCallbackArgs,
      events = transcript.oobEvents ?? [],
      controlRec = recs.find(r => r.role === 'benign_control')?.record,
      triggerRec = roleRec(recs, 'injection_exchange')
    const hit = events.find(e => e.token === a.token && e.delivered),
      ctl = a.controlToken ? events.find(e => e.token === a.controlToken && e.delivered) : undefined
    if (
      hit &&
      (typeof hit.receivedAtMs !== 'number' ||
        !Number.isFinite(hit.receivedAtMs) ||
        typeof hit.injectedAtMs !== 'number' ||
        !Number.isFinite(hit.injectedAtMs))
    ) {
      return { primitive, required: true, satisfied: false, reason: 'missing_oob_host_timestamps' }
    }
    const resignTs = (
      r: HostSignedRecord | undefined,
      timestampMs: number,
    ): HostSignedRecord | undefined => {
      if (!r) return undefined
      const { hostSignature: _sig, ...rest } = r
      return signer.sign({ ...rest, timestampMs })
    }
    const trigger = hit && triggerRec ? resignTs(triggerRec, hit.injectedAtMs!)! : triggerRec
    const control = hit && controlRec ? resignTs(controlRec, hit.injectedAtMs! - 1) : controlRec
    const witness = hit
      ? signer.sign({ id: hit.id, timestampMs: hit.receivedAtMs, status: 200, surface: 'webhook' })
      : undefined
    return evaluateUniversalPrimitive(primitive, {
      kind: 'oob_callback',
      trigger,
      witness: witness as HostSignedRecord,
      hostCanary: a.token,
      observedCanary: hit?.token ?? null,
      ...(control ? { control, controlObservedCanary: ctl ? a.token : null } : {}),
      verifySignature,
    })
  }
  const a = args as PersistedMutationArgs,
    baselineReadback = roleRec(recs, 'baseline_read'),
    finalReadback = roleRec(recs, 'post_mutation_read')
  const decision = evaluateUniversalPrimitive('state_delta_and_conservation', {
    baselineReadback,
    finalReadback,
    actions: recs.filter(r => r.role === 'mutation_probe').map(r => r.record),
    structuralOnly: true,
    verifySignature,
  })
  const bindErr = decision.satisfied
    ? mutationBindingError(a, baselineReadback.json, finalReadback.json)
    : null
  return bindErr ? { ...decision, satisfied: false, reason: bindErr } : decision
}

const jsonOfExchange = (ex: BrokerExchangeResult): unknown => {
  if (!ex.mediaType.includes('json')) return undefined
  try {
    return JSON.parse(ex.body)
  } catch {
    return undefined
  }
}
/** Host-signed Tier-1 record for a runner exchange; the timestamp is the host call order. */
export function exchangeRecord(
  signer: Tier1Signer,
  id: string,
  ordinal: number,
  ex: BrokerExchangeResult,
  artifactDigest?: string,
): HostSignedRecord {
  return signer.sign({
    id,
    timestampMs: ordinal,
    status: ex.status,
    method: ex.method.toUpperCase(),
    route: ex.pathAndQuery.split('?')[0] || '/',
    pathAndQuery: ex.pathAndQuery,
    actorId: ex.personaHandle,
    body: ex.body,
    json: jsonOfExchange(ex),
    requestHeaders: ex.reqHeaders,
    responseHeaders: ex.respHeaders,
    ...(artifactDigest ? { artifactDigest } : {}),
  })
}

/** rce_proof Tier-1 verdict: host-evaluated expression (math/split) or OOB canary witness, with the benign control. */
export function rceWitnessDecision(input: {
  controlEx: BrokerExchangeResult
  probeEx: BrokerExchangeResult
  controlId: string
  probeId: string
  hostCanary: string
  expected?: string | undefined
  oob?: { triggered: boolean; controlTriggered: boolean; token: string } | undefined
}): UniversalPrimitiveDecision {
  const signer = tier1HostSigner(),
    control = exchangeRecord(signer, input.controlId, 1, input.controlEx),
    trigger = exchangeRecord(signer, input.probeId, 2, input.probeEx),
    oob = input.oob
  if (oob) {
    const witness = oob.triggered
      ? signer.sign({ id: `${input.probeId}:oob`, timestampMs: 3, status: 200, surface: 'webhook' })
      : undefined
    return evaluateUniversalPrimitive('oob_and_execution_witness', {
      kind: 'oob_callback',
      trigger,
      witness: witness as HostSignedRecord,
      hostCanary: oob.token,
      observedCanary: oob.triggered ? oob.token : null,
      control,
      controlObservedCanary: oob.controlTriggered ? oob.token : null,
      verifySignature: signer.verify,
    })
  }
  return evaluateUniversalPrimitive('oob_and_execution_witness', {
    kind: 'host_evaluated_expression',
    trigger,
    witness: trigger,
    hostCanary: input.hostCanary,
    ...(input.expected ? { expectedValue: input.expected } : {}),
    control,
    verifySignature: signer.verify,
  })
}

export const digestText = (text: string): string =>
  createHash('sha256').update(text).digest('hex').slice(0, 32)
const cacheExchangeRecord = (
  signer: Tier1Signer,
  id: string,
  ordinal: number,
  ex: BrokerExchangeResult,
  artifactDigest: string,
): HostSignedRecord => {
  const json = jsonOfExchange(ex)
  return signer.sign({
    id,
    timestampMs: ordinal,
    status: ex.status,
    method: ex.method.toUpperCase(),
    route: ex.pathAndQuery.split('?')[0] || '/',
    pathAndQuery: ex.pathAndQuery,
    actorId: ex.personaHandle,
    ...(json !== undefined ? { json, body: ex.body } : {}),
    requestHeaders: ex.reqHeaders,
    responseHeaders: ex.respHeaders,
    artifactDigest,
  })
}

/** cache_differential Tier-1 verdict: host-signed wire_framing_and_cache_differential (cache_priming). */
export function cacheDifferentialDecision(input: {
  controlEx: BrokerExchangeResult
  probeEx: BrokerExchangeResult
  verifyEx: BrokerExchangeResult
  controlId: string
  probeId: string
  verifyId: string
  victimDigest: string
  controlDigest: string
  verifyDigest: string
  controlContainsVictimData: boolean
  requireDistinctPrincipals?: boolean
}): UniversalPrimitiveDecision {
  const signer = tier1HostSigner()
  const control = cacheExchangeRecord(
    signer,
    input.controlId,
    1,
    input.controlEx,
    input.controlDigest,
  )
  const prime = cacheExchangeRecord(signer, input.probeId, 2, input.probeEx, input.victimDigest)
  const variant = cacheExchangeRecord(signer, input.verifyId, 3, input.verifyEx, input.verifyDigest)
  return evaluateUniversalPrimitive('wire_framing_and_cache_differential', {
    property: 'cache_priming',
    control,
    prime,
    variant,
    victimDigest: input.victimDigest,
    controlContainsVictimData: input.controlContainsVictimData,
    ...(input.requireDistinctPrincipals ? { requireDistinctPrincipals: true } : {}),
    verifySignature: signer.verify,
  })
}
