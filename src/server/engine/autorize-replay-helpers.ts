/**
 * C24 Pass 1: Pure wire-frame replay helpers for `autorize-replay.ts` (`layer: engine`).
 *
 * Isolates header sanitization, concrete-entity targeting detection, tenant-header swap planning,
 * and `RequestCompiler` single-leaf mutation patching so `autorize-replay.ts` stays < 460L.
 */
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { compileVariant, decodeTemplate } from '../protocol/request-compiler.ts'
import type { AutorizeTenantHeaderSwap } from './autorize-diff.ts'
import { captureRequestHeaders } from './captured-wire-vault.ts'
import { TENANT_CONTEXT_HEADER_RE, type PersonaObjectLedger } from './persona-object-ledger.ts'

const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set(
  'host content-length connection transfer-encoding keep-alive te upgrade accept-encoding'.split(
    ' ',
  ),
)
const NON_PATCHABLE_LEAVES: ReadonlySet<string> = new Set(
  'id _id uuid guid slug token csrf xsrf password secret email url href role status type kind action method'.split(
    ' ',
  ),
)

export const normReplayTenant = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')
export const normReplayPersona = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase()

function isStructuralLeafName(name: string): boolean {
  const lc = name.trim().toLowerCase()
  return (
    NON_PATCHABLE_LEAVES.has(lc) || lc.endsWith('_id') || (name.endsWith('Id') && name.length > 2)
  )
}

export function stripHopByHopAndCreds(
  headers: Readonly<Record<string, string>>,
): Record<string, string> {
  const { headers: safe } = captureRequestHeaders(headers)
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(safe)) {
    const lc = k.toLowerCase()
    if (!HOP_BY_HOP_HEADERS.has(lc)) out[lc] = v
  }
  return out
}

export function withReplayHeaderOverride(
  base: Readonly<Record<string, string>>,
  headerName: string,
  value: string,
): Record<string, string> {
  const out: Record<string, string> = {}
  const target = headerName.toLowerCase()
  for (const [k, v] of Object.entries(base)) if (k.toLowerCase() !== target) out[k] = v
  out[target] = value
  return out
}

/** Patch ONE mutable non-structural string leaf via `RequestCompiler`, keeping protocol framing intact. */
export function patchMutationReplayLeaf(
  frame: CapturedWireFrame,
  headers: Readonly<Record<string, string>>,
  marker: string,
): { readonly pathAndQuery: string; readonly body?: string; readonly slotPath?: string } {
  if (!frame.isMutation || !frame.rawRequestBody) {
    return {
      pathAndQuery: frame.pathAndQuery,
      ...(frame.rawRequestBody !== null ? { body: frame.rawRequestBody } : {}),
    }
  }
  const tpl = decodeTemplate({
    origin: frame.origin,
    method: frame.method,
    path: frame.pathAndQuery,
    pathTemplate: frame.pathTemplate,
    headers,
    body: frame.rawRequestBody,
    transport: frame.transport,
  })
  const candidate = tpl.tree.leaves.find(
    leaf =>
      leaf.mutable &&
      leaf.kind === 'scalar' &&
      leaf.location === 'body' &&
      typeof leaf.value === 'string' &&
      leaf.value.trim().length > 0 &&
      !leaf.meta?.protocolControl &&
      !leaf.meta?.flightControlPart &&
      !leaf.meta?.flightSentinel &&
      !leaf.meta?.isTemplateParam &&
      !isStructuralLeafName(leaf.name) &&
      !frame.entityIds.includes(leaf.value.trim()),
  )
  if (!candidate) return { pathAndQuery: frame.pathAndQuery, body: frame.rawRequestBody }
  const compiled = compileVariant(tpl, { slotPath: candidate.path, value: marker })
  if (!compiled.ok) return { pathAndQuery: frame.pathAndQuery, body: frame.rawRequestBody }
  return {
    pathAndQuery: compiled.request.path,
    ...(compiled.request.body !== undefined ? { body: compiled.request.body } : {}),
    slotPath: candidate.path,
  }
}

export function frameTargetsConcreteEntity(frame: CapturedWireFrame): boolean {
  const concretePath = frame.pathAndQuery.split('?')[0] ?? frame.pathAndQuery
  const templatePath = frame.pathTemplate.split('?')[0] ?? frame.pathTemplate
  if (concretePath !== templatePath) return true
  const surface = `${frame.pathAndQuery}\n${frame.rawRequestBody ?? ''}`
  return frame.entityIds.some(id => id.length >= 3 && surface.includes(id))
}

export function detectTenantHeaderSwap(
  frame: CapturedWireFrame,
  victimPersona: string,
  victimTenant: string,
  attackerPersona: string,
  attackerTenant: string,
  ledger: PersonaObjectLedger | null | undefined,
): AutorizeTenantHeaderSwap | undefined {
  const all = ledger?.listTenantHeaders() ?? []
  const attP = normReplayPersona(attackerPersona)
  const attT = normReplayTenant(attackerTenant)
  const attVal = (hName: string): string | undefined =>
    all.find(h => h.headerName === hName && normReplayPersona(h.personaId) === attP)?.value ??
    all.find(h => h.headerName === hName && normReplayTenant(h.tenant) === attT)?.value
  const pair = (headerName: string, victimValue: string): AutorizeTenantHeaderSwap | undefined => {
    const attackerValue = attVal(headerName)
    return attackerValue && attackerValue.trim().toLowerCase() !== victimValue.toLowerCase()
      ? { headerName, victimValue, attackerValue }
      : undefined
  }
  for (const [k, rawVal] of Object.entries(frame.requestHeaders)) {
    const name = k.trim().toLowerCase()
    const val = rawVal.trim()
    if (!TENANT_CONTEXT_HEADER_RE.test(name) || !val) continue
    const hit = pair(name, val)
    if (hit) return hit
  }
  if (frameTargetsConcreteEntity(frame)) return undefined
  for (const vh of all) {
    if (vh.source === 'ledger_entity') continue
    if (
      normReplayPersona(vh.personaId) !== normReplayPersona(victimPersona) &&
      normReplayTenant(vh.tenant) !== normReplayTenant(victimTenant)
    )
      continue
    const hit = pair(vh.headerName, vh.value.trim())
    if (hit) return hit
  }
  return undefined
}
