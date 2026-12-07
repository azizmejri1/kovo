/**
 * Authority-twin write-session custody and control-body synthesis for the host `mass_assignment` choreography
 * (moved from `non-authz-protocol-choreo.ts`): writer selection prefers a low-privilege persona over a cited
 * elevated actor and reports host-attested `WriterAuthority` (never LLM arguments). Pure structural logic.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { WriterAuthority } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import {
  benignShape,
  cloneJson,
  deleteJsonPath,
  EMAIL_SHAPE_RE,
  pathOnly,
  rotateUniqueEmails,
  scalarLeaves,
  setJsonPath,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import { decodedOperationKey, isDecodedRead } from './non-authz-decoded-op.ts'
import {
  choreoInputScope,
  isPlainObject,
  pickReadbackBenignLeaf,
} from './non-authz-choreo-envelope.ts'
import { extractProtocolInputScope } from './protocol-input-scope.ts'
import { isAuthenticatedActor } from './non-authz-readback-select.ts'

/** Low-privilege authenticated host persona a cited write may be re-issued under (lowest privilege first). */
export interface WriterPersona {
  readonly id: string
  readonly originAllowlist: readonly string[]
  /** Vault tenant of the persona (cross-tenant premise custody); absent = unknown. */
  readonly tenant?: string | null
}

export const sameWriteOp = (
  a: Readonly<HostExchangeFact>,
  b: Readonly<HostExchangeFact>,
): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  pathOnly(a.pathAndQuery) === pathOnly(b.pathAndQuery) &&
  decodedOperationKey(a) === decodedOperationKey(b)

export interface WriteSession {
  readonly fact: Readonly<HostExchangeFact>
  readonly actor: string
  /** Vault privilege of `actor`: a low-privilege persona, or any other authenticated cited actor. */
  readonly privilege: WriterAuthority['privilege']
  /** Cited elevated write to retry under when the low-privilege re-issue is auth-denied. */
  readonly fallback?: WriteSession
}

export const AUTH_ACTOR_REASON = 'requires_authenticated_actor'
export const AUTH_ACTOR_HINT =
  'The authority-twin kernel needs both writes by ONE authenticated session: cite the write as a logged-in ' +
  'low-privilege persona (or configure one) instead of an anonymous request.'

/**
 * Session custody for authority-twin writes (R3-05 writer authority). Order: (1) a cited write by a low-privilege
 * persona; (2) with `preferPersona`, the last cited write re-issued under the lowest-privilege in-scope persona (the
 * cited elevated write is kept as `fallback`); (3) a cited authenticated elevated actor; (4) without any authenticated
 * cite, the last write re-issued under a persona. `null` when no authenticated session exists (never anonymous).
 */
export function resolveWriteSession(
  candidates: readonly Readonly<HostExchangeFact>[],
  writers: readonly WriterPersona[],
  opts: { readonly preferPersona: boolean } = { preferPersona: false },
): WriteSession | null {
  const last = candidates.at(-1)
  if (!last) return null
  const lowPriv = new Set(writers.map(w => w.id))
  const authed = candidates.filter(f => sameWriteOp(f, last) && isAuthenticatedActor(f.actor))
  const lowCited = authed.findLast(f => lowPriv.has(f.actor!))
  if (lowCited) return { fact: lowCited, actor: lowCited.actor!, privilege: 'low_priv' }
  const persona = writers.find(
    w =>
      isAuthenticatedActor(w.id) &&
      (w.originAllowlist.length === 0 || w.originAllowlist.includes(last.origin)),
  )
  const cited = authed.at(-1)
  const elevated: WriteSession | null = cited
    ? { fact: cited, actor: cited.actor!, privilege: 'elevated' }
    : null
  if (persona && (opts.preferPersona || !elevated))
    return {
      fact: elevated?.fact ?? last,
      actor: persona.id,
      privilege: 'low_priv',
      ...(elevated ? { fallback: elevated } : {}),
    }
  return elevated
}

/** Host-attested writer authority for a resolved session (vault callback first, else the persona classification). */
export function writerAuthorityFor(
  session: WriteSession,
  writers: readonly WriterPersona[],
  authorityOf?: (principalId: string) => WriterAuthority | null,
): WriterAuthority {
  const attested = authorityOf?.(session.actor)
  if (attested && attested.principalId === session.actor) return attested
  const tenant = writers.find(w => w.id === session.actor)?.tenant ?? null
  return { hostVerified: true, principalId: session.actor, privilege: session.privilege, tenant }
}

/** Request-body root of any supported envelope (`extractProtocolInputScope`: object, GraphQL, tRPC, JSON array). */
export const inputRoot = (raw: string | null | undefined) =>
  extractProtocolInputScope(raw)?.root ?? null
/** `deleteJsonPath` that descends through an array root's element (Server Action args / batch frames). */
export function deleteAt(root: Record<string, unknown>, path: readonly string[]): void {
  const el = Array.isArray(root) && path.length > 1 ? (root as unknown[])[Number(path[0])] : null
  if (isPlainObject(el)) deleteJsonPath(el, path.slice(1))
  else deleteJsonPath(root, path)
}

export const inScope =
  (scope: readonly string[] | null) =>
  ([p]: ScalarLeaf): boolean =>
    !scope || (p.length > scope.length && scope.every((seg, i) => p[i] === seg))

/**
 * DTO write path per leaf key, from the variant and every same-operation session write in the same input scope: the
 * only places a readback value may be written back (never response-only keys copied into the write body).
 */
export function dtoPathsOf(
  variantFact: Readonly<HostExchangeFact>,
  sourceLog: HostFactLog,
  scope: readonly string[] | null,
): Map<string, readonly string[]> {
  const out = new Map<string, readonly string[]>()
  const writes = [
    variantFact,
    ...sourceLog.orderedExchanges().filter(f => sameWriteOp(f, variantFact) && !isDecodedRead(f)),
  ]
  for (const f of writes) {
    const input = choreoInputScope(f.rawRequestBody)
    const sameScope = (input?.scope ?? null)?.join('.') === scope?.join('.')
    if (!input || !sameScope) continue
    for (const [p] of scalarLeaves(input.root).filter(inScope(scope)))
      if (!out.has(p.at(-1)!)) out.set(p.at(-1)!, p)
  }
  return out
}

export function synthesizeControlBody(
  variantBody: Record<string, unknown>,
  restrictedLeaves: readonly ScalarLeaf[],
  beforeJson: unknown,
  ctrlSuffix: string,
  scope: readonly string[] | null,
  dto: { readonly paths: ReadonlyMap<string, readonly string[]>; readonly strict: boolean },
): { readonly body: Record<string, unknown>; readonly emailMap: Map<string, string> } {
  const restrictedPaths = restrictedLeaves.map(([p]) => p)
  const restrictedValues = new Set(restrictedLeaves.map(([, v]) => v))
  const body = cloneJson(variantBody) as Record<string, unknown>
  for (const p of restrictedPaths) deleteAt(body, p)
  const emailMap = rotateUniqueEmails(body, ctrlSuffix)
  // Nested copies of a restricted key anywhere in the input object (e.g. `data.role` + `data.settings.role`).
  const restrictedKeys = new Set(restrictedPaths.map(p => p.at(-1)!))
  for (const [p] of scalarLeaves(body).filter(inScope(scope)))
    if (restrictedKeys.has(p.at(-1)!)) deleteAt(body, p)
  // The kernel scans the WHOLE control body for the restricted value, so scrub outside the input scope too.
  for (const [p, v] of scalarLeaves(body)) {
    if (!restrictedValues.has(v)) continue
    if (typeof v === 'string') setJsonPath(body, p, `${v}_ctrl_${ctrlSuffix}`)
    else deleteAt(body, p)
  }
  if (!scalarLeaves(body).filter(inScope(scope)).some(benignShape)) {
    const chosen = pickReadbackBenignLeaf(beforeJson, restrictedLeaves, dto)
    if (chosen) {
      const [rp, bv] = chosen
      const bp = dto.paths.get(rp.at(-1)!) ?? (scope ? [...scope, rp.at(-1)!] : rp)
      const m = EMAIL_SHAPE_RE.exec(String(bv))
      const next = m ? `${m[1]}+kovo_${ctrlSuffix}@${m[2]}` : `${String(bv)}_${ctrlSuffix}`
      setJsonPath(body, bp, next)
      if (m) emailMap.set(String(bv), next)
    }
  }
  return { body, emailMap }
}
