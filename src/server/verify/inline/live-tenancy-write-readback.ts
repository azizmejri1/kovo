/**
 * Tenancy-canary readback binding for the live verifier (pure, zero transport): the effective kernel mode and the
 * victim before / after readback pair fed to the UNTOUCHED tenancy kernel.
 *
 * Write mode binds `beforeRead` / `afterRead` on the SAME concrete read operation of the victim persona around the
 * probe. A victim create (`POST /tasks`) is never the `beforeRead` of a child readback (`GET /tasks/:id/notes`): that
 * mismatched pair could only ever fail `missing_or_invalid_after_readback`.
 */
import type { TenancyCanaryExchange, TenancyCanaryMode } from '../../kernel/index.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { sameConcretePathAndQuery } from './live-tenancy-baseline-helpers.ts'
import { isOpaqueReadbackAnchor } from './live-tenancy-opaque-readback.ts'

type Ex = TenancyCanaryExchange
interface ReadbackPair {
  readonly beforeRead: Ex | undefined
  readonly afterRead: Ex | undefined
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
const seqOf = (ex: Ex): number => ex.seq ?? 0
const isOk = (ex: Ex): boolean => ex.status >= 200 && ex.status < 300

/**
 * True when every procedure name reads as a side-effect-free accessor (`survey.getSummary`, `items.list`). Delegates to
 * the ONE authoritative RPC read-verb classifier (the JSON-RPC codec, incl. its compound-mutating veto such as
 * `getOrCreate*`) by decoding a synthetic JSON-RPC batch, so no second verb table exists here.
 */
export function rpcProcedureNamesAreRead(names: readonly string[]): boolean {
  if (names.length === 0) return false
  const body = names.map((method, id) => ({ jsonrpc: '2.0', id, method }))
  const dec = decodeProtocolRequest({
    origin: 'http://rpc.invalid',
    method: 'POST',
    path: '/rpc',
    body: names.length === 1 ? body[0] : body,
  })
  return dec.transport === 'jsonrpc' && dec.isReadOperation
}

export interface SemanticReadProbeInput {
  readonly decoded: Pick<DecodedRequest, 'transport' | 'opId' | 'isReadOperation' | 'subOperations'>
  readonly method: string
  /** Host-minted victim `victim_seed` canaries owned by a tenant other than the probe actor's. */
  readonly victimSeedCanaries: readonly string[]
  /** Host-minted `attacker_mutation` canaries owned by the probe actor's tenant. */
  readonly attackerMutationCanaries: readonly string[]
  readonly has: (token: string, scope: 'req' | 'res') => boolean
}

/**
 * Semantic read-vs-write of a tenancy probe, never from the HTTP verb alone: Next.js Server Actions, tRPC and
 * GraphQL travel over `POST` even for reads.
 * - The protocol codec's read verdict (GET/HEAD REST, GraphQL `query`, JSON-RPC accessor names) always wins.
 * - A probe carrying a host-minted attacker mutation canary is a write attempt.
 * - tRPC over POST is a read only when every procedure name is an accessor (shared RPC classifier).
 * - A Server Action id is opaque on the wire, so it is a read only on structural proof: the attacker response echoes a
 *   victim seed canary that the attacker request never carried (a lookup/ID-only call that leaked victim data).
 * - REST / GraphQL mutation / WS / JSON-RPC writes keep their codec verdict (write), so write-mode 0-FP stays intact.
 */
export function isSemanticReadProbe(p: SemanticReadProbeInput): boolean {
  if (p.decoded.isReadOperation || /^(?:GET|HEAD)$/i.test(p.method.trim())) return true
  if (p.attackerMutationCanaries.some(c => c && p.has(c, 'req'))) return false
  if (p.decoded.transport === 'trpc') {
    const ops = p.decoded.subOperations ?? [p.decoded.opId]
    return rpcProcedureNamesAreRead(ops.map(op => op.replace(/^trpc:/, '')))
  }
  if (p.decoded.transport === 'next-action')
    return p.victimSeedCanaries.some(c => Boolean(c) && p.has(c, 'res') && !p.has(c, 'req'))
  return false
}

/**
 * Kernel mode when no secondary-FK plan resolved: a requested `secondary_fk_write` without a plan (no FK pair or no
 * attacker mutation canary on the probe) settles on the probe-derived mode, never on an FK mode with no FK field.
 */
export function fallbackTenancyMode(
  requested: TenancyCanaryMode | undefined,
  probeIsRead: boolean,
  probeMethod: string,
): TenancyCanaryMode {
  if (requested && requested !== 'secondary_fk_write') return requested
  if (probeIsRead) return 'read'
  return probeMethod.toUpperCase() === 'DELETE' ? 'delete' : 'write'
}

/** Decoded operation identity of an exchange (transport + canonical `operationKey`). */
export interface ExchangeOpMeta {
  readonly transport: string
  readonly operationKey: string
}
export type ExchangeOpMetaOf = (ex: Ex) => ExchangeOpMeta

/**
 * Canonical request body text, or `null` when the body cannot be serialized (circular / BigInt). `null` is a fail-closed
 * sentinel: two unserializable bodies must never compare equal, so the caller treats it as "not the same target".
 */
const canonicalBody = (body: unknown): string | null => {
  if (body === undefined || body === null) return ''
  if (typeof body === 'string') return body.trim()
  try {
    return JSON.stringify(body) ?? null
  } catch {
    // Fail closed: an unserializable body has no comparable identity, so it never pairs as a readback target.
    return null
  }
}

/**
 * Same concrete readback target (parity with the kernel's `sameConcreteTarget`): same method, same `operationKey`, same
 * concrete path + query, and for multiplexed transports (Server Action / GraphQL / tRPC / JSON-RPC, which share one
 * page / endpoint path) the same canonical request body, so a different action on the same page never pairs.
 */
export function sameConcreteReadbackTarget(a: Ex, b: Ex, metaOf: ExchangeOpMetaOf): boolean {
  if (a.method.toUpperCase() !== b.method.toUpperCase() || !sameConcretePathAndQuery(a, b))
    return false
  const [ma, mb] = [metaOf(a), metaOf(b)]
  if (ma.operationKey !== mb.operationKey) return false
  if (ma.transport === 'rest') return true
  const [ba, bb] = [canonicalBody(a.requestBody), canonicalBody(b.requestBody)]
  // Fail closed: an unserializable multiplexed body cannot prove it is the same action / object.
  if (ba === null || bb === null) return false
  return ba === bb
}

/** First exchange of `anc`'s persona after the probe on the same concrete readback target (the anchor's readback). */
export function afterReadFor(
  all: readonly Ex[],
  probe: Ex,
  anc: Ex,
  metaOf: ExchangeOpMetaOf,
): Ex | undefined {
  return all.find(
    ex =>
      seqOf(ex) > seqOf(probe) &&
      norm(ex.actorPersona) === norm(anc.actorPersona) &&
      sameConcreteReadbackTarget(anc, ex, metaOf),
  )
}

/**
 * Delete-mode readback pair, decoupled from the owner anchor: a read anchor pairs with its own same-target readback;
 * a non-read anchor (the victim `POST` create / `victim_setup`) is NEVER the `beforeRead` (its post-probe "repeat" could
 * only fail `missing_or_invalid_after_readback`). Instead the victim persona's latest pre-probe 2xx read that ECHOES the
 * victim canary and has a post-probe same-target read pairs `readback_before` -> `readback_after` on that read
 * operation. With no such pair the bare anchor stays (the kernel fails closed on the missing readback).
 */
function deleteReadbackPair(p: {
  readonly allExchanges: readonly Ex[]
  readonly probe: Ex
  readonly anchor: Ex
  readonly canary: string
  readonly isRead: (ex: Ex) => boolean
  readonly echoes: (ex: Ex, canary: string) => boolean
  readonly metaOf: ExchangeOpMetaOf
}): ReadbackPair {
  const { allExchanges, probe, anchor, metaOf } = p
  const own: ReadbackPair = {
    beforeRead: anchor,
    afterRead: afterReadFor(allExchanges, probe, anchor, metaOf),
  }
  if (p.isRead(anchor) || !p.canary) return own
  const echoingReads = allExchanges
    .filter(
      ex =>
        norm(ex.actorPersona) === norm(anchor.actorPersona) &&
        seqOf(ex) < seqOf(probe) &&
        isOk(ex) &&
        p.isRead(ex) &&
        p.echoes(ex, p.canary),
    )
    .reverse()
  for (const before of echoingReads) {
    const after = afterReadFor(allExchanges, probe, before, metaOf)
    if (after && p.isRead(after)) return { beforeRead: before, afterRead: after }
  }
  return own
}

/**
 * Victim before / after readback pair. A resolved secondary-FK plan keeps its own pair; read mode has none; delete pairs
 * on the read operation, decoupled from a create anchor (`deleteReadbackPair`). Write mode keeps a read anchor that
 * has a same-path readback; otherwise it binds
 * the victim persona's latest pre-probe 2xx read that has a same-path read after the probe (one echoing the victim
 * canary first). With no such pair, `beforeRead` stays a read anchor or the bare anchor and `afterRead` is left unset
 * (never a non-read exchange), so the kernel fails closed on the missing readback.
 *
 * A Next.js Server Action is opaque on the wire (`isReadOperation` is always false), so in write mode a victim
 * Server Action exchange also serves as a readback when it is structurally not the probe's action, not the victim
 * create that minted the canary, carries no victim canary in its request, and has a post-probe 2xx same-target twin.
 * Its `beforeRead` side must also pass `isOpaqueReadbackAnchor` (2xx, echoes the victim canary): a non-echoing
 * navigation / list action is never bound, so with no echoing action readback the echoing create stays the anchor.
 */
export function pickTenancyReadbackPair(p: {
  readonly mode: TenancyCanaryMode
  readonly allExchanges: readonly Ex[]
  readonly probe: Ex
  readonly anchor: Ex | undefined
  readonly secFk: { readonly beforeReadExchange?: Ex; readonly afterReadExchange?: Ex } | null
  readonly canary: string
  readonly isRead: (ex: Ex) => boolean
  readonly echoes: (ex: Ex, canary: string) => boolean
  /** Victim canary carried in an exchange's REQUEST (a create / write that authored it is never a readback). */
  readonly requestHas: (ex: Ex, canary: string) => boolean
  readonly metaOf: ExchangeOpMetaOf
  readonly probeOpKey: string
  /** Exchange that minted the selected victim canary (the victim create), never a readback. */
  readonly mintedInExchangeId: string | undefined
}): ReadbackPair {
  const { mode, allExchanges, probe, anchor, metaOf } = p
  if (p.secFk)
    return { beforeRead: p.secFk.beforeReadExchange, afterRead: p.secFk.afterReadExchange }
  if (mode === 'read' || !anchor) return { beforeRead: undefined, afterRead: undefined }
  if (mode !== 'write') return deleteReadbackPair({ ...p, anchor })
  const isActionReadback = (ex: Ex): boolean => {
    const m = metaOf(ex)
    return (
      m.transport === 'next-action' &&
      m.operationKey !== p.probeOpKey &&
      ex.exchangeId !== p.mintedInExchangeId &&
      ex.exchangeId !== probe.exchangeId &&
      !(p.canary && p.requestHas(ex, p.canary))
    )
  }
  const readLike = (ex: Ex): boolean => p.isRead(ex) || isActionReadback(ex)
  // Before side: an opaque action anchors only when it echoes the victim canary (never a non-echoing page action).
  const beforeLike = (ex: Ex): boolean =>
    p.isRead(ex) || (isActionReadback(ex) && isOpaqueReadbackAnchor(ex, p.canary, p))
  const readAfter = (before: Ex): Ex | undefined =>
    allExchanges.find(
      ex =>
        seqOf(ex) > seqOf(probe) &&
        norm(ex.actorPersona) === norm(before.actorPersona) &&
        isOk(ex) &&
        readLike(ex) &&
        sameConcreteReadbackTarget(before, ex, metaOf),
    )
  const pairOf = (before: Ex): ReadbackPair | null => {
    const after = readAfter(before)
    return after ? { beforeRead: before, afterRead: after } : null
  }
  const own = beforeLike(anchor) ? pairOf(anchor) : null
  if (own) return own
  const reads = allExchanges
    .filter(
      ex =>
        norm(ex.actorPersona) === norm(anchor.actorPersona) &&
        seqOf(ex) < seqOf(probe) &&
        isOk(ex) &&
        beforeLike(ex),
    )
    .reverse()
  const echoing = p.canary ? reads.filter(ex => p.echoes(ex, p.canary)) : []
  for (const before of [...echoing, ...reads]) {
    const pair = pairOf(before)
    if (pair) return pair
  }
  return { beforeRead: anchor, afterRead: undefined }
}
