/**
 * Same-actor state-transition `kovo_verify` script builder for live `verify_chain` drafts (extracted verbatim from
 * `live-adapters.ts`): mutation -> terminal readback under one persona, with a clean-session control.
 */
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'

const STRIPPED_STATE_HDRS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'host',
  'content-length',
  'connection',
])
const ENTITY_ID_SEG_RE =
  /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,12}[_-][A-Za-z0-9_-]{2,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i
const VERSION_SEG_RE = /^v\d+$/i
const extractPathLiteralEntity = (pathAndQuery: string): string | undefined =>
  (pathAndQuery.split('?')[0] ?? '/')
    .split('/')
    .filter(Boolean)
    .find(seg => seg.length >= 3 && !VERSION_SEG_RE.test(seg) && ENTITY_ID_SEG_RE.test(seg))

export function buildSameActorStateTransitionScript(params: {
  mutEx: RecordedRequestExchange
  termEx: RecordedRequestExchange
  ctrlEx?: RecordedRequestExchange
  vulnClass: string
  persona: string
  runOrigin: string
  title: string
}): string {
  const { mutEx, termEx, ctrlEx, vulnClass, persona, runOrigin, title } = params
  const cleanHdrs = (h?: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(
      Object.entries(h ?? {}).filter(([k]) => !STRIPPED_STATE_HDRS.has(k.toLowerCase())),
    )
  const tgt = (ex: RecordedRequestExchange): string => {
    const pq = ex.pathAndQuery?.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery ?? ''}`
    return ex.origin.toLowerCase() === runOrigin.toLowerCase()
      ? JSON.stringify(pq)
      : `{ origin: ${JSON.stringify(ex.origin)}, path: ${JSON.stringify(pq)} }`
  }
  const optsOf = (ex: RecordedRequestExchange, extra: string[]): string => {
    const hdrs = cleanHdrs(ex.requestHeaders),
      body =
        ex.requestBody ??
        (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : undefined)
    return `{ ${[`method: ${JSON.stringify(ex.method.toUpperCase())}`, `as: ${JSON.stringify(persona)}`, ...(Object.keys(hdrs).length ? [`headers: ${JSON.stringify(hdrs)}`] : []), ...(body !== undefined ? [`body: ${JSON.stringify(body)}`] : []), ...extra].join(', ')} }`
  }
  const ctrlSrc = ctrlEx ?? termEx,
    entityId =
      extractPathLiteralEntity(mutEx.pathAndQuery) ??
      extractPathLiteralEntity(termEx.pathAndQuery) ??
      persona
  const impact = `Verified ${vulnClass} state transition (${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]} -> ${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}).`
  return [
    'export default async function (ctx) {',
    `  const ch = ctx.chain(${JSON.stringify(`v9-st-${vulnClass}`)}, ${JSON.stringify(vulnClass)})`,
    `  const ctrl = await ch.control(${tgt(ctrlSrc)}, ${optsOf(ctrlSrc, ['session: "ctrl_clean"'])})`,
    `  const step_1 = await ch.step(${tgt(mutEx)}, ${optsOf(mutEx, ['hopId: "step_1"', `entityId: ${JSON.stringify(entityId)}`, `claimedDelta: ${JSON.stringify(`${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]}`)}`])})`,
    `  const step_2 = await ch.step(${tgt(termEx)}, ${optsOf(termEx, ['hopId: "step_2"', `claimedDelta: ${JSON.stringify(`${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}`)}`])})`,
    `  ch.stateTransition({ fromHopId: "step_1", toHopId: "step_2", entityId: ${JSON.stringify(entityId)}, ablationExchange: ctrl })`,
    `  const proof = await ch.prove({ terminalHopId: "step_2", terminalExchange: step_2, control: ctrl, claimedImpact: ${JSON.stringify(impact)} })`,
    `  return ctx.result({ title: ${JSON.stringify(title.slice(0, 300))}, severity: "high", description: proof.reason || ${JSON.stringify(impact)} })`,
    '}',
  ].join('\n')
}
