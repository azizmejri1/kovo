/**
 * Derived Credential Context Provenance (`src/server/core/auth/credential-provenance.ts`).
 *
 * Tracks host-observed credential derivation lineage (`parentPersona -> mintedApiKey/signingToken`)
 * linked to `HostFactLog` exchange IDs & monotonic sequence numbers, strictly outside
 * `src/server/kernel/*` and strictly in the `core` layer (zero raw secret retention — digests only).
 */
import { createHash } from 'node:crypto'

export type DerivedCredentialKind =
  | 'api_key'
  | 'bearer_token'
  | 'signing_token'
  | 'session_cookie'
  | 'signed_url'
  | 'scoped_header'

export type DerivedCredentialTransport = 'bearer' | 'header' | 'cookie' | 'query' | 'hmac_sign' | 'body'

export interface DerivedCredentialContext {
  readonly contextId: string
  readonly capabilityHandle?: string
  readonly parentPersona: string
  readonly parentTenant: string | null
  readonly parentRole: string | null
  readonly parentContextId: string | null
  readonly mintedExchangeId: string
  readonly mintedSeq: number
  readonly kind: DerivedCredentialKind
  readonly transport: DerivedCredentialTransport
  readonly headerName?: string
  readonly origin: string
  readonly allowedOrigins?: readonly string[]
  readonly valueDigest: string
  readonly createdAtMs: number
}

export interface DerivedCredentialRegistrationInput {
  readonly contextId?: string
  readonly capabilityHandle?: string
  readonly parentPersona: string
  readonly parentTenant?: string | null
  readonly parentRole?: string | null
  readonly parentContextId?: string | null
  readonly mintedExchangeId: string
  readonly mintedSeq: number
  readonly kind: DerivedCredentialKind
  readonly transport: DerivedCredentialTransport
  readonly headerName?: string
  readonly origin: string
  readonly allowedOrigins?: readonly string[]
  /** Raw secret (hashed to SHA-256 and never persisted) OR a pre-hashed 64-hex `valueDigest`. */
  readonly rawSecret?: string
  readonly valueDigest?: string
  readonly createdAtMs?: number
}

export interface DerivedCredentialLineage {
  readonly context: DerivedCredentialContext
  readonly rootPersona: string
  readonly rootTenant: string | null
  readonly rootRole: string | null
  readonly mintedExchangeIds: readonly string[]
  readonly chain: readonly DerivedCredentialContext[]
  readonly depth: number
}

export interface ResolvedFactActorProvenance {
  readonly effectivePersona: string | null
  readonly effectiveTenant: string | null
  readonly effectiveRole: string | null
  readonly derivedFromContextId: string | null
  readonly mintedExchangeId: string | null
  readonly lineage: DerivedCredentialLineage | null
}

const HEX_SHA256_RE = /^[0-9a-f]{64}$/i
const REDACTED_TOKEN_RE = /\[redacted(?::[^\]]*)?\]|\[redacted\b/i
const MAX_LINEAGE_DEPTH = 12
const MAX_CONTEXTS_PER_RUN = 1024

function normOrigin(raw: string): string {
  const trimmed = raw.trim().toLowerCase()
  return trimmed.endsWith('/') && trimmed.length > 1 ? trimmed.slice(0, -1) : trimmed
}

function normNullable(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null
  const t = raw.trim()
  return t.length > 0 ? t : null
}

/** Deterministic SHA-256 hex digest of a credential value (fail-closed on empty or redacted values). */
export function digestCredentialValue(rawSecret: string): string {
  const trimmed = typeof rawSecret === 'string' ? rawSecret.trim() : ''
  if (trimmed.length === 0) {
    throw new Error('CredentialProvenance: cannot digest an empty credential value (fail-closed).')
  }
  if (REDACTED_TOKEN_RE.test(trimmed)) {
    throw new Error('CredentialProvenance: cannot register a vault-redacted placeholder as a credential value (fail-closed).')
  }
  return createHash('sha256').update(trimmed, 'utf8').digest('hex')
}

export function normalizeCapabilityHandleKey(handle: string): string {
  const t = handle.trim()
  if (!t) return ''
  return t.startsWith('cap:') ? t : `cap:${t}`
}

/**
 * Run-scoped provenance registry for derived credentials (`parentPersona -> mintedApiKey/signingToken`).
 * Never stores raw secrets; binds every derived credential to its minting host exchange ID & digest.
 */
export class CredentialProvenanceStore {
  private readonly byContextId = new Map<string, DerivedCredentialContext>()
  private readonly byHandle = new Map<string, string>()
  private readonly byDigest = new Map<string, string>()
  private seqCounter = 0

  registerDerived(input: DerivedCredentialRegistrationInput): DerivedCredentialContext {
    const parentPersona = (input.parentPersona ?? '').trim()
    if (!parentPersona) {
      throw new Error('CredentialProvenance: parentPersona is required (fail-closed).')
    }
    const mintedExchangeId = (input.mintedExchangeId ?? '').trim()
    if (!mintedExchangeId) {
      throw new Error('CredentialProvenance: mintedExchangeId is required (fail-closed).')
    }
    if (!Number.isFinite(input.mintedSeq) || input.mintedSeq < 0) {
      throw new Error('CredentialProvenance: mintedSeq must be a finite non-negative number (fail-closed).')
    }
    const origin = normOrigin(input.origin ?? '')
    if (!origin) {
      throw new Error('CredentialProvenance: origin is required (fail-closed).')
    }

    let valueDigest: string
    if (typeof input.valueDigest === 'string' && HEX_SHA256_RE.test(input.valueDigest.trim())) {
      valueDigest = input.valueDigest.trim().toLowerCase()
    } else if (typeof input.rawSecret === 'string') {
      valueDigest = digestCredentialValue(input.rawSecret)
    } else {
      throw new Error('CredentialProvenance: rawSecret or 64-hex valueDigest is required (fail-closed).')
    }

    const parentContextId = normNullable(input.parentContextId)
    const parentCtx = parentContextId ? this.byContextId.get(parentContextId) : undefined
    const contextId = normNullable(input.contextId) ?? `dcred_${++this.seqCounter}`
    const capabilityHandle = input.capabilityHandle ? normalizeCapabilityHandleKey(input.capabilityHandle) : undefined

    const record: DerivedCredentialContext = Object.freeze({
      contextId,
      ...(capabilityHandle ? { capabilityHandle } : {}),
      parentPersona,
      parentTenant: normNullable(input.parentTenant) ?? parentCtx?.parentTenant ?? null,
      parentRole: normNullable(input.parentRole) ?? parentCtx?.parentRole ?? null,
      parentContextId: parentCtx ? parentCtx.contextId : parentContextId,
      mintedExchangeId,
      mintedSeq: Math.floor(input.mintedSeq),
      kind: input.kind,
      transport: input.transport,
      ...(input.headerName?.trim() ? { headerName: input.headerName.trim() } : {}),
      origin,
      ...(input.allowedOrigins && input.allowedOrigins.length > 0
        ? { allowedOrigins: Object.freeze([...new Set(input.allowedOrigins.map(normOrigin).filter(Boolean))]) }
        : {}),
      valueDigest,
      createdAtMs: typeof input.createdAtMs === 'number' && Number.isFinite(input.createdAtMs) ? input.createdAtMs : Date.now(),
    })

    if (!this.byContextId.has(contextId) && this.byContextId.size >= MAX_CONTEXTS_PER_RUN) {
      const oldestKey = this.byContextId.keys().next().value
      if (oldestKey) this.byContextId.delete(oldestKey)
    }
    this.byContextId.set(contextId, record)
    if (capabilityHandle) this.byHandle.set(capabilityHandle, contextId)
    this.byDigest.set(valueDigest, contextId)
    return record
  }

  resolveByContextId(contextId: string | null | undefined): DerivedCredentialContext | null {
    if (!contextId) return null
    return this.byContextId.get(contextId.trim()) ?? null
  }

  resolveByCapabilityHandle(handle: string | null | undefined): DerivedCredentialContext | null {
    if (!handle) return null
    const norm = normalizeCapabilityHandleKey(handle)
    const ctxId = this.byHandle.get(norm) ?? this.byHandle.get(handle.trim())
    return ctxId ? (this.byContextId.get(ctxId) ?? null) : null
  }

  resolveByDigest(valueDigest: string | null | undefined): DerivedCredentialContext | null {
    if (!valueDigest) return null
    const ctxId = this.byDigest.get(valueDigest.trim().toLowerCase())
    return ctxId ? (this.byContextId.get(ctxId) ?? null) : null
  }

  /** Resolve a derived credential's full ancestor chain back to its root parent persona (cycle-safe). */
  resolveLineage(contextIdOrHandle: string | null | undefined): DerivedCredentialLineage | null {
    const start = this.resolveByContextId(contextIdOrHandle) ?? this.resolveByCapabilityHandle(contextIdOrHandle)
    if (!start) return null
    const chain: DerivedCredentialContext[] = [start]
    const visited = new Set<string>([start.contextId])
    let cur = start
    while (cur.parentContextId && chain.length < MAX_LINEAGE_DEPTH) {
      if (visited.has(cur.parentContextId)) break
      const next = this.byContextId.get(cur.parentContextId)
      if (!next) break
      visited.add(next.contextId)
      chain.push(next)
      cur = next
    }
    const root = chain[chain.length - 1]!
    const mintedExchangeIds = [...new Set(chain.slice().reverse().map(c => c.mintedExchangeId))]
    return Object.freeze({
      context: start,
      rootPersona: root.parentPersona,
      rootTenant: root.parentTenant,
      rootRole: root.parentRole,
      mintedExchangeIds: Object.freeze(mintedExchangeIds),
      chain: Object.freeze(chain),
      depth: chain.length,
    })
  }

  /**
   * Resolve effective actor/tenant/role provenance for a host-recorded exchange that consumed a
   * derived credential (API key, bearer token, or signing token). Never weakens explicit persona
   * attribution; only fills missing/anon actor attribution when host-tracked provenance exists.
   */
  resolveFactActorProvenance(fact: {
    readonly actorPersona?: string | null
    readonly actorTenant?: string | null
    readonly actorRole?: string | null
    readonly consumedCapabilities?: readonly string[]
    readonly injectedRequestDigests?: readonly string[]
    readonly derivedCredentialId?: string | null
  }): ResolvedFactActorProvenance {
    const explicitPersona = normNullable(fact.actorPersona)
    const explicitNonAnon = explicitPersona !== null && explicitPersona.toLowerCase() !== 'anon' && explicitPersona.toLowerCase() !== 'anonymous'

    let lineage: DerivedCredentialLineage | null = null
    if (fact.derivedCredentialId) {
      lineage = this.resolveLineage(fact.derivedCredentialId)
    }
    if (!lineage && fact.consumedCapabilities) {
      for (const cap of fact.consumedCapabilities) {
        const found = this.resolveLineage(cap)
        if (found) { lineage = found; break }
      }
    }
    if (!lineage && fact.injectedRequestDigests) {
      for (const dig of fact.injectedRequestDigests) {
        const ctx = this.resolveByDigest(dig)
        if (ctx) { lineage = this.resolveLineage(ctx.contextId); break }
      }
    }

    if (!lineage) {
      return {
        effectivePersona: explicitPersona,
        effectiveTenant: normNullable(fact.actorTenant),
        effectiveRole: normNullable(fact.actorRole),
        derivedFromContextId: null,
        mintedExchangeId: null,
        lineage: null,
      }
    }

    return {
      effectivePersona: explicitNonAnon ? explicitPersona : lineage.rootPersona,
      effectiveTenant: normNullable(fact.actorTenant) ?? lineage.rootTenant,
      effectiveRole: normNullable(fact.actorRole) ?? lineage.rootRole,
      derivedFromContextId: lineage.context.contextId,
      mintedExchangeId: lineage.context.mintedExchangeId,
      lineage,
    }
  }

  /** Secret-free frozen snapshot of all derived credential contexts in this run. */
  snapshot(): readonly DerivedCredentialContext[] {
    return Object.freeze([...this.byContextId.values()])
  }

  get size(): number {
    return this.byContextId.size
  }
}
