/**
 * Pure arm helpers for host-claim `verify_finding` choreography: per-persona credential fingerprints, field-scope
 * persona selection, and protocol-decoded state readbacks (the same `dataPayload` view the kernel judges).
 */
import { createHash } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../verify/inline/verify-prove-handlers-shared.ts'

const ANON = 'anon'
const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * Host digest of the credential the broker presents for `persona` (`null` = anonymous): the minted session value when
 * present, else the persona identity (`id` + login email). Never the configured secret: browser personas share the
 * `'browser_session'` placeholder and seeded fixtures share passwords, which would collapse distinct principals.
 */
export function credentialFingerprint(
  persona: string | null,
  personas: ReadonlyMap<string, ResolvedPersona>,
): string | null {
  if (!persona || persona === ANON) return null
  const p = personas.get(persona)
  const session = p?.session?.value?.trim()
  const material = session || `${p?.id || persona}\u0000${p?.loginConfig?.email ?? ''}`
  return createHash('sha256').update(material).digest('hex').slice(0, 32)
}

/** Persona-privilege metadata view of a `[handle, persona]` entry (the shared `rankPersonasLowestPrivFirst` mapper). */
export const personaMetaOf = ([handle, p]: readonly [string, ResolvedPersona]) => ({
  handle,
  roleLabel: p.roleLabel,
  privilege: p.privilege ?? null,
  tenantRef: p.tenantRef ?? null,
})

/**
 * `field_scope_rls` principals: the low persona is the alternate-read actor; the privileged persona is the most
 * privileged same-tenant persona that is not the low one (ties prefer the recorded writer), else the recorded writer.
 */
export function pickFieldScopePersonas(
  writer: string | null,
  low: string | null,
  personas: ReadonlyMap<string, ResolvedPersona>,
): { privActor: string | null; lowActor: string | null } {
  if (!low || !personas.has(low)) return { privActor: writer, lowActor: low }
  const tenant = norm(personas.get(low)!.tenantRef)
  const ranked = rankPersonasLowestPrivFirst(
    [...personas.entries()].filter(
      ([id, p]) => id !== low && id !== ANON && norm(p.tenantRef) === tenant,
    ),
    personaMetaOf,
  )
  const top = ranked.at(-1)
  if (!top) return { privActor: writer, lowActor: low }
  const peers = ranked.filter(r => r.cls.rank === top.cls.rank).map(r => r.item[0])
  return { privActor: writer && peers.includes(writer) ? writer : top.item[0], lowActor: low }
}

/**
 * Value at `segs` in the protocol-decoded readback payload, mirroring the kernel's read view: REST reads the JSON body
 * (else the clean Flight data row); tRPC / GraphQL / RPC read the codec `dataPayload` of an `ok` response only.
 */
export function decodedStateValue(f: Readonly<HostExchangeFact>, segs: readonly string[]): unknown {
  const reqBody = parseJsonSafe(f.rawRequestBody) ?? f.rawRequestBody ?? undefined
  const req = decodeProtocolRequest({
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    headers: f.requestHeaders,
    ...(reqBody !== undefined ? { body: reqBody } : {}),
  })
  const raw = f.rawResponseBody ?? undefined
  let cur: unknown
  if (req.transport === 'rest')
    cur = parseJsonSafe(raw) ?? extractNextActionFlightData(f.responseHeaders, raw, f.origin)
  else {
    const res = decodeProtocolResponse(req, {
      status: f.status ?? 0,
      headers: f.responseHeaders,
      ...(raw !== undefined ? { body: raw } : {}),
    })
    cur = res.outcome === 'ok' ? res.dataPayload : undefined
  }
  for (const s of segs) {
    if (cur === null || typeof cur !== 'object' || !Object.hasOwn(cur, s)) return undefined
    cur = (cur as Record<string, unknown>)[s]
  }
  return cur
}
