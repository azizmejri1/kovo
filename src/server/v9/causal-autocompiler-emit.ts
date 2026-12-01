/**
 * V9-A4 Causal Chain Auto-Compiler emission helpers: `ReplaySpec` assembly and sealed-handle
 * `kovo_verify` snippet synthesis.
 *
 * Type-only imports from `./causal-autocompiler.ts` (zero runtime cycle), zero dynamic `RegExp`,
 * zero prose regexes, zero raw secret values in any emitted artifact.
 */
import { httpChainReplaySpecSchema } from '../../replay-spec.ts'
import type {
  BrokerExchangeRecord, CompiledReplaySpec, ControlDescriptor, DerivedCryptoBindingRecord,
  ImpactTier, ReadbackDescriptor, ReplayRequestDescriptor, TerminalSelection,
} from './causal-autocompiler.ts'

type ReplayStepDraft = CompiledReplaySpec['steps'][number]

const FORBIDDEN_HEADER_NAME_RE = /^(?:authorization|proxy-authorization|cookie)$/i
const AUTHORIZATION_HEADER_RE = /^authorization$/i
const JSON_PATH_RE = /^\$\.([A-Za-z0-9_.-]+)$/
const MUTATING_TIERS: ReadonlySet<ImpactTier> = new Set(['privileged_state_mutation', 'resource_mutation'])

export interface EmitCapInfo {
  handle: string
  minterExchangeId?: string
  derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }
  bindingLocation?: string
  sourceSelector?: string
}

export interface EmitHopModel {
  hopId: string
  exchange: BrokerExchangeRecord
  consumed: Array<{ cap: EmitCapInfo }>
  mintedHandles: string[]
  derivations: DerivedCryptoBindingRecord[]
  request: {
    origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown
    personaId?: string; extracts: Array<{ varName: string; from: 'header' | 'json'; selector: string }>
  }
}

export const compareStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const clampText = (text: string, max: number): string => (text.length <= max ? text : `${text.slice(0, Math.max(1, max - 3))}...`)

export function pathAndQueryOf(path: string, query?: Record<string, string>): string {
  if (!query || Object.keys(query).length === 0) return path
  const qs = Object.keys(query).sort(compareStr).map(k => `${encodeURIComponent(k)}=${encodeURIComponent(query[k]!)}`).join('&')
  return qs.length > 0 ? `${path}?${qs}` : path
}

function stepRequestOf(request: { origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown; personaId?: string }): ReplayStepDraft['request'] {
  return {
    origin: request.origin, method: request.method as ReplayStepDraft['request']['method'], pathAndQuery: request.pathAndQuery,
    ...(Object.keys(request.headers).length > 0 ? { headers: request.headers } : {}),
    ...(request.personaId !== undefined ? { persona: request.personaId } : {}),
    ...(request.body !== undefined ? (typeof request.body === 'string' ? { textBody: clampText(request.body, 32_768) } : { jsonBody: request.body }) : {}),
    followRedirects: false,
  }
}

function hopStepOf(hop: EmitHopModel, hopCtx: { index: number; total: number; tier: ImpactTier; family: string }): ReplayStepDraft {
  const isTerminalStep = hop.hopId === `hop_${hopCtx.index + 1}`, shortPath = clampText(hop.exchange.path, 160)
  const description = isTerminalStep ? `Terminal probe (${hopCtx.tier}): ${hop.exchange.method} ${shortPath} on resource family ${hopCtx.family}.`
    : `Causal hop ${hopCtx.index + 1}/${hopCtx.total}: ${hop.exchange.method} ${shortPath} (observed ${hop.exchange.status}; consumed ${hop.consumed.length} sealed capability binding(s); minted ${hop.mintedHandles.length}).`
  return {
    id: hop.hopId, role: isTerminalStep ? 'probe' : 'setup', description: clampText(description, 400),
    expectedStatus: hop.exchange.status, request: stepRequestOf(hop.request),
    ...(hop.request.extracts.length > 0 ? { extract: hop.request.extracts } : {}),
  }
}

function descriptorStepOf(id: string, role: ReplayStepDraft['role'], prefix: string, descriptor: { request: ReplayRequestDescriptor }, family: string): ReplayStepDraft {
  const request = descriptor.request
  return {
    id, role, description: clampText(`${prefix} (${family}): ${request.method} ${clampText(request.path, 160)}.`, 400),
    ...(role === 'control' ? { expectedStatus: [401, 403, 404] } : { expectedStatus: [200] }),
    request: stepRequestOf({
      origin: request.origin, method: request.method, pathAndQuery: pathAndQueryOf(request.path, request.query),
      headers: Object.fromEntries(Object.entries(request.headers ?? {}).filter(([name]) => !FORBIDDEN_HEADER_NAME_RE.test(name)).sort(([a], [b]) => compareStr(a, b))),
      body: request.body, personaId: request.personaId,
    }),
  }
}

/** Assemble and schema-validate the `http_chain` `ReplaySpec` for a compiled causal draft. */
export function buildReplaySpec(params: {
  terminal: TerminalSelection
  control: ControlDescriptor
  hops: readonly EmitHopModel[]
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  onInvalidSpec: (message: string) => Error
}): CompiledReplaySpec {
  const { terminal, control, hops, readbacks, onInvalidSpec } = params
  const mutating = MUTATING_TIERS.has(terminal.impactTier)
  const capCount = new Set(hops.flatMap(hop => [...hop.consumed.map(entry => entry.cap.handle), ...hop.mintedHandles])).size
  const title = clampText(`Auto-compiled causal chain: ${terminal.impactTier} via ${terminal.method} ${terminal.resourceFamily}`, 200)
  const severityRationale = clampText(`The ${terminal.impactTier} terminal on resource family ${terminal.resourceFamily} is reachable only through a ${hops.length}-hop capability chain; the paired control request is expected to be denied (401/403/404).`, 800)
  const impact = clampText(`A ${hops.length}-hop capability chain binding ${capCount} sealed capabilities unlocks ${terminal.method} ${terminal.resourceFamily}; the differential control on the same route fails with 401/403/404, demonstrating that the terminal lacks authorization enforcement.`, 1200)
  const remediation = clampText(`Enforce server-side authorization on the ${terminal.resourceFamily} route family: validate the acting persona's role and the terminal precondition; never accept chain-derived handles or capability bindings as proof of authorization.`, 1500)
  const recheckInstructions = clampText(`Replay the control step (${terminal.method} ${clampText(terminal.path, 120)}) with the base persona and confirm denial; then replay the hop chain and confirm the terminal no longer succeeds.`, 1000)
  const steps: ReplayStepDraft[] = [descriptorStepOf('control', 'control', control.source === 'observed' ? 'Differential control (observed)' : 'Differential control (synthesized)', control, terminal.resourceFamily)]
  for (let i = 0; i < hops.length; i += 1) {
    if (i === hops.length - 1 && readbacks.preMutation !== undefined) steps.push(descriptorStepOf('readback_pre', 'setup', `Pre-mutation readback (${readbacks.preMutation.source})`, readbacks.preMutation, terminal.resourceFamily))
    steps.push(hopStepOf(hops[i]!, { index: i, total: hops.length, tier: terminal.impactTier, family: terminal.resourceFamily }))
  }
  if (readbacks.postMutation !== undefined) steps.push(descriptorStepOf('readback_post', 'probe', `Post-mutation readback (${readbacks.postMutation.source})`, readbacks.postMutation, terminal.resourceFamily))
  const spec: CompiledReplaySpec = {
    version: 1, kind: 'http_chain', origin: terminal.origin, title, category: 'broken-access-control',
    cwe: mutating ? 'CWE-862' : 'CWE-200', severity: mutating ? 'high' : 'medium',
    severityRationale, impact, remediation, recheckInstructions, expectControlDenied: true, spaCatchallControl: false, steps,
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) throw onInvalidSpec(`Compiled replay draft failed Kovo's ReplaySpec validator (${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}).`)
  return spec
}

/** Synthesize a sealed-handle-only `kovo_verify` JavaScript snippet for the compiled chain. */
export function buildSnippet(params: {
  capsByHandle: ReadonlyMap<string, EmitCapInfo>
  hops: readonly EmitHopModel[]
  hopIdByExchange: ReadonlyMap<string, string>
  control: ControlDescriptor
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  title: string
}): string {
  const { capsByHandle, hops, hopIdByExchange, control, readbacks, title } = params
  const handleRef = (cap: EmitCapInfo): string => {
    const minterHop = cap.minterExchangeId !== undefined ? hopIdByExchange.get(cap.minterExchangeId) : undefined
    return cap.derivation !== undefined && minterHop !== undefined ? `${minterHop}_derived.${cap.derivation.kind === 'hash' ? 'handle' : 'derivedHandle'}` : JSON.stringify(cap.handle)
  }
  const httpLine = (id: string, request: ReplayRequestDescriptor, role: string): string => {
    const opts = [`method: ${JSON.stringify(request.method)}`, ...(request.personaId !== undefined ? [`as: ${JSON.stringify(request.personaId)}`] : []), `role: ${JSON.stringify(role)}`]
    return `const ${id} = await ctx.http(${JSON.stringify(`${request.origin}${pathAndQueryOf(request.path, request.query)}`)}, { ${opts.join(', ')} })`
  }
  const lines: string[] = ['// Auto-compiled causal replay draft (defensive differential verification; sealed cap:* handles only).']
  lines.push(httpLine('control', control.request, 'control'))
  for (const hop of hops) {
    if (hop.derivations.length > 0) {
      for (const derivation of hop.derivations) {
        const inputHandle = derivation.inputHandles[0] !== undefined ? capsByHandle.get(derivation.inputHandles[0])?.handle ?? derivation.inputHandles[0] : derivation.outputHandle
        const consumer = hops.find(h => h !== hop && h.consumed.some(entry => entry.cap.handle === derivation.outputHandle))
        const payload = consumer?.request.body !== undefined && typeof consumer.request.body !== 'string' ? JSON.stringify(consumer.request.body) : 'null'
        const inputRef = handleRef(capsByHandle.get(inputHandle) ?? { handle: inputHandle })
        lines.push(derivation.kind === 'hash' ? `const ${hop.hopId}_derived = await ctx.hash({ inputHandle: ${inputRef}, alg: 'sha256', encoding: 'hex' })` : `const ${hop.hopId}_derived = await ctx.hmac_sign({ secretHandle: ${inputRef}, payload: ${payload}, alg: 'sha256', encoding: 'hex' })`)
      }
      continue
    }
    const opts: string[] = [`method: ${JSON.stringify(hop.exchange.method)}`]
    const headers = Object.fromEntries(Object.entries(hop.request.headers).filter(([name, value]) => !FORBIDDEN_HEADER_NAME_RE.test(name) && !value.includes('{{')))
    const refs = hop.consumed.map(entry => ({ entry, ref: handleRef(entry.cap) }))
    const primary = refs.find(({ entry }) => entry.cap.bindingLocation !== undefined && AUTHORIZATION_HEADER_RE.test(entry.cap.bindingLocation!))
      ?? refs.find(({ ref }) => !ref.startsWith('"'))
      ?? refs.find(({ entry }) => entry.cap.bindingLocation === undefined)
      ?? null
    let capabilityOpt: string | null = null
    if (primary !== null) {
      const location = primary.entry.cap.bindingLocation
      if (location === undefined) capabilityOpt = `capability: { handle: ${primary.ref} }`
      else if (AUTHORIZATION_HEADER_RE.test(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'bearer' }`
      else if (JSON_PATH_RE.test(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'json', bodyField: ${JSON.stringify(JSON_PATH_RE.exec(location)![1]!)} }`
      else { capabilityOpt = `capability: { handle: ${primary.ref}, target: 'header', headerName: ${JSON.stringify(location)} }`; delete headers[location] }
    }
    if (Object.keys(headers).length > 0) opts.push(`headers: ${JSON.stringify(headers)}`)
    if (hop.request.body !== undefined) opts.push(typeof hop.request.body === 'string' ? `textBody: ${JSON.stringify(hop.request.body)}` : `json: ${JSON.stringify(hop.request.body)}`)
    if (capabilityOpt !== null) opts.push(capabilityOpt)
    if (hop.request.personaId !== undefined) opts.push(`as: ${JSON.stringify(hop.request.personaId)}`)
    opts.push(`role: 'probe'`)
    lines.push(`const ${hop.hopId} = await ctx.http(${JSON.stringify(`${hop.exchange.origin}${hop.request.pathAndQuery}`)}, { ${opts.join(', ')} })`)
  }
  if (readbacks.preMutation !== undefined) lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback'))
  if (readbacks.postMutation !== undefined) lines.push(httpLine('readback_post', readbacks.postMutation.request, 'readback'))
  lines.push(`return ctx.result({ title: ${JSON.stringify(title)} })`)
  return lines.join('\n')
}
