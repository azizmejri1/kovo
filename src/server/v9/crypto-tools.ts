/**
 * V9-B6 Host-side capability handle substitution & cryptographic signing helpers.
 *
 * Resolves opaque `cap:cap<N>` handles in outgoing `http_send` / `race_burst` requests against
 * `ProxyGrid`'s host-private capability vault (fail-closed on unknown handles; raw secret values
 * never reach model transcripts), executes host-side `hmac_sign` with `CryptoAttestation` +
 * capability usage recording, and links forged HMAC signatures back to `DerivedCryptoBindingRecord`
 * edges for `CausalChainAutoCompiler`.
 *
 * Leaf helper: type-only sibling imports (zero runtime cycles), zero raw `fetch()`, zero dynamic
 * `RegExp`, zero prose regexes.
 */
import { createHash, createHmac } from 'node:crypto'
import type { DerivedCryptoBindingRecord } from './causal-autocompiler.ts'
import type { InvestigatorAction } from './option7-coordinator.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import type { CryptoAttestation, ProxyGrid } from './proxy-grid.ts'

export interface SubstitutedCapabilityUsage {
  readonly capabilityId: string
  readonly location: 'path' | 'query' | 'header' | 'body'
}

export type RequestSubstitutionResult =
  | {
    readonly ok: true
    readonly path: string
    readonly query?: Record<string, string>
    readonly headers: Record<string, string>
    readonly body?: string
    readonly usages: readonly SubstitutedCapabilityUsage[]
    readonly usedCapabilityIds: readonly string[]
  }
  | {
    readonly ok: false
    readonly unknownHandles: readonly string[]
  }

const WRAPPED_CAP_ID_RE = /^cap:(cap\d+)$/
const SUPPORTED_ALGS: ReadonlySet<string> = new Set(['sha256', 'sha512'])
const SUPPORTED_ENCODINGS: ReadonlySet<string> = new Set(['hex', 'base64'])

let hmacAttestationSeq = 0

function sha256Prefix(value: string): string {
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16)}`
}

/** Accept either bare `cap1` or opaque `cap:cap1` handle; pass through other non-empty strings for fail-closed lookup. */
export function normalizeCapabilityId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const wrapped = WRAPPED_CAP_ID_RE.exec(trimmed)
  return wrapped ? wrapped[1]! : trimmed
}

/**
 * Substitute every `cap:cap<N>` handle in `path`, `query`, `headers`, and `body` using `grid`'s
 * host-private capability vault. Returns `{ ok: false, unknownHandles }` fail-closed if any handle
 * is unknown; never modifies caller objects in place.
 */
export function substituteRequestCapabilities(
  grid: ProxyGrid,
  input: {
    readonly path: string
    readonly query?: Readonly<Record<string, string>>
    readonly headers: Readonly<Record<string, string>>
    readonly body?: string
  },
): RequestSubstitutionResult {
  const unknown = new Set<string>()
  const usages: SubstitutedCapabilityUsage[] = []
  const usedIds = new Set<string>()
  const usageSeen = new Set<string>()

  const track = (ids: readonly string[], location: SubstitutedCapabilityUsage['location']): void => {
    for (const id of ids) {
      usedIds.add(id)
      const k = `${id}:${location}`
      if (!usageSeen.has(k)) {
        usageSeen.add(k)
        usages.push({ capabilityId: id, location })
      }
    }
  }

  const subPath = grid.substituteCapabilityHandles(input.path)
  for (const u of subPath.unknownHandles) unknown.add(u)
  track(subPath.usedCapabilityIds, 'path')

  let resolvedQuery: Record<string, string> | undefined
  if (input.query !== undefined) {
    resolvedQuery = {}
    for (const [k, v] of Object.entries(input.query)) {
      const subVal = grid.substituteCapabilityHandles(v)
      for (const u of subVal.unknownHandles) unknown.add(u)
      track(subVal.usedCapabilityIds, 'query')
      resolvedQuery[k] = subVal.resolved
    }
  }

  const resolvedHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(input.headers)) {
    const subVal = grid.substituteCapabilityHandles(v)
    for (const u of subVal.unknownHandles) unknown.add(u)
    track(subVal.usedCapabilityIds, 'header')
    resolvedHeaders[k] = subVal.resolved
  }

  let resolvedBody: string | undefined
  if (input.body !== undefined) {
    const subBody = grid.substituteCapabilityHandles(input.body)
    for (const u of subBody.unknownHandles) unknown.add(u)
    track(subBody.usedCapabilityIds, 'body')
    resolvedBody = subBody.resolved
  }

  if (unknown.size > 0) return { ok: false, unknownHandles: [...unknown] }
  return {
    ok: true,
    path: subPath.resolved,
    ...(resolvedQuery !== undefined ? { query: resolvedQuery } : {}),
    headers: resolvedHeaders,
    ...(resolvedBody !== undefined ? { body: resolvedBody } : {}),
    usages,
    usedCapabilityIds: [...usedIds],
  }
}

/** Detect host-recorded HMAC signatures carried inside an outgoing request and emit derived crypto bindings. */
export function collectDerivedCryptoBindings(
  grid: ProxyGrid,
  input: {
    readonly path: string
    readonly query?: Readonly<Record<string, string>>
    readonly headers: Readonly<Record<string, string>>
    readonly body?: string
  },
): { readonly bindings: readonly DerivedCryptoBindingRecord[]; readonly capabilityIds: readonly string[] } {
  const bindings: DerivedCryptoBindingRecord[] = []
  const seen = new Set<string>()
  const capIds = new Set<string>()

  const scan = (text: string, bindingLocation: string): void => {
    for (const att of grid.matchSignatureAttestations(text)) {
      const key = `${att.attestationId}:${bindingLocation}`
      if (seen.has(key)) continue
      seen.add(key)
      capIds.add(att.capabilityId)
      bindings.push({
        kind: 'hmac',
        alg: att.algorithm,
        inputHandles: [att.handle],
        outputHandle: att.derivedHandle,
        bindingLocation,
      })
    }
  }

  for (const [k, v] of Object.entries(input.headers)) scan(v, `header:${k.toLowerCase()}`)
  if (input.query) for (const [k, v] of Object.entries(input.query)) scan(v, `query:${k}`)
  if (input.body) scan(input.body, 'body')
  scan(input.path, 'path')

  return { bindings, capabilityIds: [...capIds] }
}

/** Execute the host-side `hmac_sign` tool against a vaulted capability key without revealing raw key material. */
export function executeHmacSign(
  ctx: Option7ToolContext,
  action: Extract<InvestigatorAction, { tool: 'hmac_sign' }>,
): string {
  const capId = normalizeCapabilityId(action.capabilityId)
  if (!capId) {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'INVALID_TOOL_ARGS',
      message: 'hmac_sign requires a non-empty capabilityId (e.g. "cap1" or "cap:cap1").',
      hint: 'Pass a vaulted signing_key capabilityId minted earlier in this run.', wireSent: false,
    })
  }
  const secretEntry = ctx.grid.resolveCapabilitySecret(capId)
  const fallback = secretEntry ? undefined : ctx.vault.get(capId)
  const secretValue = secretEntry?.value ?? fallback?.value
  if (secretValue === undefined) {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'UNKNOWN_CAPABILITY',
      message: `unknown capabilityId '${capId}'`,
      hint: 'Only use capabilityIds previously minted in this run.', wireSent: false,
    })
  }
  if (typeof action.message !== 'string') {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'INVALID_TOOL_ARGS',
      message: 'hmac_sign requires message to be a string.',
      hint: 'Pass the exact UTF-8 payload string to sign.', wireSent: false,
    })
  }
  const rawAlg = typeof action.algorithm === 'string' && action.algorithm.trim().length > 0 ? action.algorithm.trim().toLowerCase() : 'sha256'
  if (!SUPPORTED_ALGS.has(rawAlg)) {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'INVALID_TOOL_ARGS',
      message: `unsupported hmac_sign algorithm '${rawAlg}'`,
      hint: 'Use algorithm "sha256" or "sha512".', wireSent: false,
    })
  }
  const rawEnc = typeof action.encoding === 'string' && action.encoding.trim().length > 0 ? action.encoding.trim().toLowerCase() : 'hex'
  if (!SUPPORTED_ENCODINGS.has(rawEnc)) {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'INVALID_TOOL_ARGS',
      message: `unsupported hmac_sign encoding '${rawEnc}'`,
      hint: 'Use encoding "hex" or "base64".', wireSent: false,
    })
  }
  const subMsg = ctx.grid.substituteCapabilityHandles(action.message)
  if (subMsg.unknownHandles.length > 0) {
    return JSON.stringify({
      ok: false, tool: 'hmac_sign', errorCode: 'UNKNOWN_CAPABILITY',
      message: `unknown capability handle(s) in message: ${subMsg.unknownHandles.join(', ')}`,
      hint: 'Only embed cap:cap<N> handles previously minted in this run.', wireSent: false,
    })
  }
  const algorithm = rawAlg as 'sha256' | 'sha512'
  const encoding = rawEnc as 'hex' | 'base64'
  const signature = createHmac(algorithm, secretValue).update(subMsg.resolved, 'utf8').digest(encoding)
  const seq = ++hmacAttestationSeq
  const attestationId = `hmac_${seq}`
  const attestation: CryptoAttestation = {
    attestationId,
    kind: 'hmac',
    capabilityId: capId,
    handle: `cap:${capId}`,
    algorithm,
    encoding,
    messageDigest: sha256Prefix(subMsg.resolved),
    signatureDigest: sha256Prefix(signature),
    derivedHandle: `cap:hmac_${seq}`,
    createdAt: ctx.now(),
  }
  ctx.grid.recordCryptoAttestation(attestation, signature)
  ctx.grid.recordCapabilityUsage({
    capabilityId: capId,
    handle: `cap:${capId}`,
    exchangeId: attestationId,
    location: 'crypto_hmac',
    usedAt: ctx.now(),
  })
  return JSON.stringify({
    ok: true,
    signature,
    capabilityId: capId,
    algorithm,
    encoding,
    attestationId,
  })
}
