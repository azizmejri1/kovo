/**
 * Witness replay request templates and auto tenant-header discovery (pure, zero transport; split from
 * `trace-witness-plan.ts`): broker-owned credential headers never ride a template, and a non-credential header is a
 * tenant header only when distinct tenants send distinct stable values for it.
 */
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeTemplate, type CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import { NON_TENANT_HEADERS } from './trace-witness-modes.ts'
import type { ReplayTraceInput } from './trace-witness-plan.ts'

const tenantOf = (input: ReplayTraceInput, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

export function templateOf(
  fact: Readonly<HostExchangeFact>,
  allow?: ReadonlySet<string>,
): CompiledRequestTemplate {
  const headers: Record<string, string> = {}
  const attested = new Set<string>()
  for (const [k, v] of Object.entries(fact.requestHeaders)) {
    const lower = k.toLowerCase()
    if (BROKER_OWNED_HEADERS.has(lower)) continue
    headers[k] = v
    if (allow?.has(lower) && !CREDENTIAL_HEADERS.has(lower)) attested.add(lower)
  }
  const body =
    fact.rawRequestBody !== null && fact.rawRequestBody.length > 0 ? fact.rawRequestBody : undefined
  return decodeTemplate({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    headers,
    ...(body !== undefined ? { body } : {}),
    ...(attested.size > 0 ? { allowHeaderNames: attested } : {}),
  })
}

export function discoverTenantHeaders(input: ReplayTraceInput) {
  const allow = new Set<string>()
  const byTenant = new Map<string, Map<string, string>>()
  const put = (t: string, h: string, v: string) => {
    if (!t || !v || CREDENTIAL_HEADERS.has(h)) return
    const m = byTenant.get(t) ?? byTenant.set(t, new Map()).get(t)!
    if (!m.has(h)) m.set(h, v)
  }
  for (const h of [...(input.allowHeaderNames ?? []), ...(input.observedTenantHeaders ?? [])]) {
    const lc = h.trim().toLowerCase()
    if (lc && !CREDENTIAL_HEADERS.has(lc)) allow.add(lc)
  }
  for (const r of input.personaLedger?.listTenantHeaders() ?? []) {
    const lc = r.headerName.trim().toLowerCase()
    if (lc && !CREDENTIAL_HEADERS.has(lc) && allow.add(lc))
      put(r.tenant.trim().toLowerCase(), lc, r.value.trim())
  }
  const perHdr = new Map<string, Map<string, Set<string>>>()
  for (const f of input.sourceLog.orderedExchanges()) {
    const t = f.actor ? tenantOf(input, f.actor) : ''
    if (!t) continue
    for (const [k, rawV] of Object.entries(f.requestHeaders)) {
      const lc = k.trim().toLowerCase()
      if (!rawV.trim() || NON_TENANT_HEADERS.has(lc)) continue
      const tm = perHdr.get(lc) ?? perHdr.set(lc, new Map()).get(lc)!
      ;(tm.get(t) ?? tm.set(t, new Set()).get(t)!).add(rawV.trim())
    }
  }
  for (const [lc, tm] of perHdr) {
    const uniq = [...tm.values()].filter(s => s.size === 1).map(s => [...s][0]!)
    if (tm.size >= 2 && new Set(uniq).size >= 2) allow.add(lc)
    const claimed = new Set(uniq)
    for (const [t, vs] of tm) {
      const own = vs.size === 1 ? [...vs] : [...vs].filter(v => !claimed.has(v))
      if (own.length === 1) put(t, lc, own[0]!)
    }
  }
  return { allow: allow.size > 0 ? allow : undefined, tenantHeadersByTenant: byTenant }
}
