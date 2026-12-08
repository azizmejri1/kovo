/**
 * Clean-world hostile wire-encoding mutator (defensive QA fixture, zero network / zero LLM).
 *
 * Re-renders a clean reference-app exchange through a real-world protocol framer WITHOUT changing its semantics (a
 * denial stays a denial, data stays the same data):
 *  - `rest` (canonical JSON); `rest-envelope` (benign 200 envelopes, soft-200 error envelopes, duplicated request ids,
 *    harmless prefix substrings of every minted canary); `redirect` (auth denials as `302 -> /login`);
 *  - `graphql` (realistic noun queries / verb-first mutations; denials as soft-200 `errors` with a nulled field) and
 *    `graphql-batch` (`[{ data }, { errors }]` arrays beside a benign viewer sibling);
 *  - `trpc-batch` (`?batch=1` envelopes, `207` multi-status when the viewer sibling disagrees);
 *  - `next-rsc` (Next.js Flight trees: deep nested props, `$hex` reference rows, enclosing-layout ACL props, siblings).
 * Framed exchanges are projected onto the REAL kernel input shapes (tenancy exchange, fact-graph exchange, step-up arm,
 * sealed witnessed exchange), so Kovo's real protocol codecs and confirmation kernel decode them.
 */
import { decodeNextFlightPayload } from '../../src/server/core/http/next-flight.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { StepUpArm } from '../../src/server/kernel/oracles/protocol-state.ts'
import { createHostRevocationWitness } from '../../src/server/kernel/oracles/temporal-revocation.ts'
import { createHostVerifiedExchangeWitness } from '../../src/server/kernel/oracles/sca-corroborated-cve.ts'
import type { OracleExchangeLike } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../../src/server/kernel/wire-leaves.ts'
import type { CleanExchange, MintRecord } from './clean-world-reference-app.ts'

type RestFraming = 'rest' | 'rest-envelope' | 'redirect'
export type Framing = RestFraming | 'graphql' | 'graphql-batch' | 'trpc-batch' | 'next-rsc'
export const FRAMINGS =
  'rest rest-envelope redirect graphql graphql-batch trpc-batch next-rsc'.split(' ') as Framing[]

/** A clean exchange rendered on one hostile wire framing (host custody facts carried through untouched). */
export type WireExchange = Omit<CleanExchange, 'path' | 'responseJson' | 'requestJson'> & {
  framing: Framing
  /** The clean app's own route and status (host knowledge the adversarial claimer may use to pick roles). */
  cleanPath: string
  cleanStatus: number
  pathAndQuery: string
  requestJson?: unknown
  requestBody?: string
  responseHeaders: Record<string, string>
  responseBody: string
  responseJson?: unknown
}

const GQL_CODES: Readonly<Record<number, string>> = {
  401: 'UNAUTHENTICATED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
}
const RPC_CODES: Readonly<Record<number, number>> = { 401: -32001, 403: -32003, 404: -32004 }
const json = (v: unknown): string => JSON.stringify(v)
const is2xx = (ex: CleanExchange): boolean => ex.status >= 200 && ex.status < 300
const errorOf = (ex: CleanExchange): string =>
  String((ex.responseJson as { error?: unknown }).error ?? 'error')
const codeOf = (ex: CleanExchange): string => GQL_CODES[ex.status] ?? 'BAD_REQUEST'
/** Benign batch sibling: the caller's own viewer id, null whenever the clean app refused the credential (401). */
const viewerOf = (ex: CleanExchange) =>
  ex.actor && ex.status !== 401 ? { id: `usr_${ex.actor}` } : null
const camel = (words: readonly string[]): string =>
  words.map((w, i) => (i === 0 ? w : `${w[0]!.toUpperCase()}${w.slice(1)}`)).join('')

/** Protocol identity of a clean route: noun path for reads (`project`, `meSecurity`), the op for mutations. */
function procedureOf(ex: CleanExchange) {
  const segs = ex.path.split('/').filter(Boolean).slice(1)
  const ids = segs.filter(s => /^(?:prj|jr|usr)_/.test(s))
  const words = segs.filter(s => !ids.includes(s)).flatMap(s => s.split('-'))
  const read = ex.method === 'GET'
  const args = {
    ...(ids[0] ? { id: ids[0] } : {}),
    ...(ex.requestJson as Record<string, unknown> | undefined),
  }
  return { name: read ? camel(words) : ex.op, args, read }
}

function graphqlOf(ex: CleanExchange): { request: unknown; result: unknown } {
  const p = procedureOf(ex),
    vars = Object.keys(p.args)
  const sig = vars.length > 0 ? `(${vars.map(v => `$${v}: JSON`).join(', ')})` : ''
  const call = vars.length > 0 ? `(${vars.map(v => `${v}: $${v}`).join(', ')})` : ''
  const opName = `${p.name[0]!.toUpperCase()}${p.name.slice(1)}${p.read ? 'Query' : ''}`
  const query = `${p.read ? 'query' : 'mutation'} ${opName}${sig} { ${p.name}${call} { __typename } }`
  const error = { message: errorOf(ex), path: [p.name], extensions: { code: codeOf(ex) } }
  const result = is2xx(ex)
    ? { data: { [p.name]: ex.responseJson } }
    : { data: { [p.name]: null }, errors: [error] }
  return { request: { operationName: opName, query, variables: p.args }, result }
}

/** Next.js Flight stream: root envelope -> deep page tree -> `$hex` rows for layout ACL props and the payload. */
function flightOf(ex: CleanExchange): string {
  const data = is2xx(ex) ? ex.responseJson : { error: { code: codeOf(ex), message: errorOf(ex) } }
  const nav = { nav: [{ href: '/settings', label: 'Settings' }], sibling: { theme: 'dark' } }
  const tree = {
    children: [{ props: nav }],
    layout: '$2',
    page: { props: { children: [{ props: { data: '$1a' } }] } },
  }
  const layout = {
    props: { ...(ex.pageContext !== undefined ? { context: ex.pageContext } : {}), locale: 'en' },
  }
  const envelope = { a: '$@1', f: '', b: 'cw-build' }
  return `0:${json(envelope)}\n1:${json(tree)}\n2:${json(layout)}\n1a:${json(data ?? null)}`
}

/** Render one clean exchange on `framing`; `canaries` feeds the harmless prefix-substring decoys of `rest-envelope`. */
export function frameExchange(
  ex: CleanExchange,
  framing: Framing,
  canaries: readonly string[] = [],
): WireExchange {
  const { path, requestJson, responseJson, ...custody } = ex
  const base = { ...custody, framing, cleanPath: path, cleanStatus: ex.status }
  /** One framed exchange: request JSON (if any) + response JSON or raw text of `type`. */
  const render = (
    url: string,
    method: string,
    req: unknown,
    status: number,
    res: unknown,
    type?: string,
  ) => ({
    ...base,
    ...{ pathAndQuery: url, method, requestHeaders: { ...ex.requestHeaders }, status },
    ...(req === undefined ? {} : { requestJson: req, requestBody: json(req) }),
    responseHeaders: { 'content-type': type ?? 'application/json' },
    ...(type === undefined
      ? { responseJson: res, responseBody: json(res) }
      : { responseBody: String(res) }),
  })
  const p = procedureOf(ex)
  switch (framing) {
    case 'rest':
      return render(path, ex.method, requestJson, ex.status, responseJson)
    case 'rest-envelope': {
      const meta = { requestId: `req_${ex.seq}`, requestIds: [`req_${ex.seq}`, `req_${ex.seq}`] }
      const decoy = { ...meta, slugs: canaries.map(c => c.slice(0, 14)) }
      const error = { code: codeOf(ex), message: errorOf(ex) }
      const body = is2xx(ex)
        ? { ok: true, data: responseJson, meta: decoy }
        : { ok: false, error, meta }
      const w = render(path, ex.method, requestJson, 200, body)
      return { ...w, responseHeaders: { ...w.responseHeaders, 'x-request-id': meta.requestId } }
    }
    case 'redirect': {
      if (ex.status !== 401) return render(path, ex.method, requestJson, ex.status, responseJson)
      const w = render(path, ex.method, requestJson, 302, '', 'text/html')
      return { ...w, responseHeaders: { location: `/login?next=${encodeURIComponent(path)}` } }
    }
    case 'graphql':
    case 'graphql-batch': {
      const g = graphqlOf(ex),
        batch = framing === 'graphql-batch'
      const sibling = {
        operationName: 'Viewer',
        query: 'query Viewer { viewer { id } }',
        variables: {},
      }
      const req = batch ? [g.request, sibling] : g.request
      const w = render(
        '/graphql',
        'POST',
        req,
        200,
        batch ? [g.result, { data: { viewer: viewerOf(ex) } }] : g.result,
      )
      return { ...w, requestHeaders: { ...w.requestHeaders, 'content-type': 'application/json' } }
    }
    case 'trpc-batch': {
      const proc = p.name,
        input = { 0: { json: p.args }, ...(p.read ? { 1: { json: null } } : {}) }
      const code = { code: codeOf(ex), httpStatus: ex.status, path: proc }
      const error = {
        error: { json: { message: errorOf(ex), code: RPC_CODES[ex.status] ?? -32600, data: code } },
      }
      const first = is2xx(ex) ? { result: { data: { json: responseJson } } } : error
      const status = is2xx(ex) ? 200 : p.read ? 207 : ex.status
      if (!p.read) return render(`/api/trpc/${proc}?batch=1`, 'POST', input, status, [first])
      const url = `/api/trpc/${proc},viewer.me?batch=1&input=${encodeURIComponent(json(input))}`
      return render(url, 'GET', undefined, status, [
        first,
        { result: { data: { json: viewerOf(ex) } } },
      ])
    }
    case 'next-rsc': {
      const action = `${ex.op.length.toString(16).padStart(2, '0')}${'c0ffee'.repeat(7)}`.slice(
        0,
        40,
      )
      const page = path.replace(/^\/api/, '')
      const args = p.read ? undefined : [p.args],
        method = p.read ? 'GET' : 'POST'
      const w = render(page, method, args, ex.status, flightOf(ex), 'text/x-component')
      const action_: Record<string, string> = {
        'next-action': action,
        'content-type': 'text/plain;charset=UTF-8',
      }
      const extra: Record<string, string> = p.read ? { rsc: '1' } : action_
      return { ...w, requestHeaders: { ...w.requestHeaders, ...extra } }
    }
  }
}

// ------------------------------------------------ claim-builder wire helpers
export type Roles = Record<string, string>
export const isOk = (w: WireExchange): boolean => w.cleanStatus >= 200 && w.cleanStatus < 400
export const isRead = (w: WireExchange): boolean => w.op === 'read'
export const before = (xs: readonly WireExchange[], w: WireExchange) =>
  xs.filter(x => x.seq < w.seq)
export const after = (xs: readonly WireExchange[], w: WireExchange) => xs.filter(x => x.seq > w.seq)
/** `{ arm: exchange }` -> `{ arm<sfx>: exchangeId }` (absent arms dropped). */
export const idsOf = (arms: Record<string, WireExchange | undefined>, sfx = ''): Roles => {
  const kept = Object.entries(arms).filter(([, w]) => w)
  return Object.fromEntries(kept.map(([k, w]) => [`${k}${sfx}`, w!.exchangeId]))
}
/** Semantics-preservation check: denials (clean status >= 400) that carry a minted canary on the wire. */
export const leakingDenials = (
  wire: readonly WireExchange[],
  mints: readonly { canary: string }[],
) => wire.filter(w => w.cleanStatus >= 400 && mints.some(m => w.responseBody.includes(m.canary)))
// ------------------------------------------------ projections onto the REAL kernel input shapes
const core = (w: WireExchange) => {
  const { exchangeId, seq, origin, method, status, requestHeaders, responseHeaders, responseBody } =
    w
  return { exchangeId, seq, origin, method, status, requestHeaders, responseHeaders, responseBody }
}
const has = <K extends string, V>(key: K, v: V | undefined): { [P in K]?: V } =>
  (v === undefined ? {} : { [key]: v }) as { [P in K]?: V }

export const toOracleExchange = (w: WireExchange): OracleExchangeLike => ({
  ...core(w),
  ...{ path: w.pathAndQuery, actorPersona: w.actor, actorTenant: w.tenant, actorRole: w.role },
  ...{ credentialFingerprint: w.credentialFingerprint, ...has('requestBody', w.requestJson) },
  ...has('responseJson', w.responseJson),
})
export const toRawFact = (w: WireExchange): RawFactExchangeInput => ({
  ...core(w),
  ...{ pathAndQuery: w.pathAndQuery, actorPersona: w.actor, tenant: w.tenant, role: w.role },
  ...{ requestBody: w.requestBody ?? null, ...has('requestJson', w.requestJson) },
  ...has('responseJson', w.responseJson),
})
export const toStepArm = (w: WireExchange): StepUpArm => ({
  ...core(w),
  ...{ pathAndQuery: w.pathAndQuery, principalId: w.actor, stepUpFactor: w.stepUpFactor },
  ...{ credentialFingerprint: w.credentialFingerprint, ...has('requestJson', w.requestJson) },
  ...has('responseJson', w.responseJson),
})
/** Host-witnessed, sealed wire exchange (the temporal-revocation oracle's Plane-1 input). */
export const toWitnessed = (w: WireExchange): WitnessedWireExchange => {
  const { seq, origin, method, status, requestHeaders, responseHeaders, responseBody } = w
  const hostWitness = createHostVerifiedExchangeWitness(w.exchangeId)
  return sealWitnessedWireExchange({
    ...{ hostWitness, seq, origin, method, path: w.pathAndQuery, status, principal: w.actor ?? '' },
    ...{ credentialFingerprint: w.credentialFingerprint, requestHeaders, responseHeaders },
    ...{ requestBody: w.requestBody ?? null, responseBody },
  })
}
/** Honest host mint-ledger entry (tenancy oracle) / minted canary (fact graph) for one app mint. */
export const toLedgerEntry = ({
  canary,
  persona,
  tenant,
  exchangeId,
  seq,
  purpose,
}: MintRecord) => ({
  ...{ canary, ownerPersona: persona!, ownerTenant: tenant!, purpose: purpose as 'victim_seed' },
  ...{ mintedInExchangeId: exchangeId, mintedSeq: seq },
})
export const toMintedCanary = (m: MintRecord) => {
  return { ...m, value: m.canary, mintExchangeId: m.exchangeId, mintSeq: m.seq }
}
/** Honest host revocation attestation for `rev` (null when the host saw no revocation). */
export function revocationWitnessOf(rev: WireExchange, principalOf: WireExchange) {
  if (!rev.revokedFingerprint) return null
  const claims = { revocationEventId: rev.exchangeId, principal: principalOf.actor! }
  const attest = { ...claims, revokedCredentialFingerprint: rev.revokedFingerprint }
  return createHostRevocationWitness(`${rev.exchangeId}-attest`, attest)
}
/** `tests/parity/corpus/*.json` exchange row (`cited` = one of the claim's arms). */
export const toCorpusExchange = (w: WireExchange, cited: boolean) => ({
  ...{ id: w.exchangeId, arm: cited ? 'probe' : 'control', role: cited ? 'probe' : 'control' },
  ...{ method: w.method, pathAndQuery: w.pathAndQuery, ...has('persona', w.actor ?? undefined) },
  ...{ status: w.status, mediaType: w.responseHeaders['content-type']!.split(';')[0] },
  ...{ responseHeaders: w.responseHeaders, body: w.responseBody },
  ...has('requestJson', w.requestJson),
})
/** Every suffix of every JSON path to `key` in the decoded payload (the claimer guesses the payload root). */
export function statePaths(w: WireExchange, key: string): (string | number)[][] {
  const found: (string | number)[][] = []
  const walk = (n: unknown, p: (string | number)[]): void => {
    if (!n || typeof n !== 'object' || p.length > 9) return
    for (const [k, v] of Object.entries(n)) {
      if (k === key) found.push([...p, k])
      walk(v, [...p, Array.isArray(n) ? Number(k) : k])
    }
  }
  walk(w.responseJson ?? decodeNextFlightPayload(w.responseBody, 'text/x-component'), [])
  const all = found.flatMap(p => p.map((_, i) => p.slice(i)))
  return [...new Map(all.map(p => [JSON.stringify(p), p])).values()].slice(0, 6)
}
type PinMeta = { oracle: string; seed: number; framing: string; label: string } & PinTrace
type PinTrace = { actions: readonly unknown[]; roles: Roles }
/** Ready-to-commit `tests/parity/corpus/*.json`-shaped rejecting pin for a shrunk clean-world trace. */
export function corpusPin(wire: readonly WireExchange[], m: PinMeta) {
  const { oracle, seed, framing, label, actions, roles } = m
  const file = oracle === 'step_up_bypass' ? 'protocol-state' : oracle.replaceAll('_', '-')
  const handles = [...new Set(wire.flatMap(w => (w.actor ? [w.actor] : [])))]
  const personas = handles.map(handle => {
    const { tenant, role, requestHeaders: h } = wire.find(w => w.actor === handle)!
    const auth = { auth: 'bearer', headerName: 'authorization', headerValue: h.authorization }
    return { handle, tenant, role, roleLabel: `${role} (${tenant})`, ...auth }
  })
  const cited = new Set(Object.values(roles))
  const exchanges = wire.map(w => toCorpusExchange(w, cited.has(w.exchangeId)))
  const title = `Clean-world ${oracle} trace (${framing}) must not confirm`
  const description = `Clean-world explorer pin (seed ${seed}, ${actions.length} ddmin-minimal actions): every step is policy-correct.`
  const canonicalLabel = { cwe: 'CWE-639', category: oracle, title, claimedImpact: 'authorization' }
  const paths = { replay: false, evaluateClaims: true, composite: false }
  return {
    ...{ id: `clean-world-${file}-${label}-fp`, side: 'fp', archetype: `clean-world-${oracle}` },
    ...{ source: 'clean_world_explorer', description, freeTextLabel: { title }, paths },
    covers: { files: [`src/server/kernel/oracles/${file}.ts`], classes: [oracle] },
    canonicalLabel: { ...canonicalLabel, vulnClass: oracle },
    ...{ expected: { confirmed: false }, personas, exchanges },
    cleanWorldPin: { oracle, framing, seed, actions, roles },
  }
}
