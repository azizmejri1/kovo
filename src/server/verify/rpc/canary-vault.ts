/**
 * Blind host-substituted `CanaryVault` (Council 23 Move 4, defensive benign-canary verification).
 *
 * Plane-2 sandbox code only ever holds opaque, format-preserving handles (`{{kovo_canary:<id>}}`). Each handle is
 * backed by a host-only 128-bit random secret bound to one `(persona, arm, round)` triple:
 *   - `expandCanaryRefsForWire` substitutes the plaintext ONLY on the outbound wire request, and ONLY when the
 *     request's `(persona, arm, round)` equals the handle's binding (a cross-persona / cross-round reuse throws);
 *   - `scrubPlane2Body` maps any plaintext secret (and any >= `FRAGMENT_CHARS` fragment of its random core, so a
 *     target that reflects the canary split across fields cannot launder it back) to the opaque handle before a
 *     response crosses back into Plane-2.
 * Handle ids are HMAC(key, freshStateId | binding | secret): a non-empty key is mandatory and every attempt uses a
 * fresh `freshStateId`, so ids never repeat across rounds or sessions.
 */
import { createHmac, randomBytes } from 'node:crypto'

export type CanaryFormat = 'token' | 'origin'
export interface CanaryBinding {
  readonly persona: string
  readonly arm: string
  readonly round: number
}
interface CanaryEntry {
  readonly id: string
  readonly ref: string
  readonly secret: string
  readonly core: string
  readonly binding: CanaryBinding
}
export interface CanaryVault {
  readonly freshStateId: string
  readonly counters: {
    'rpc.canary_vault.wire_substitutions': number
    'rpc.canary_vault.plane2_redactions': number
  }
  /** Host round the next wire request is bound to (`0` outside a `ctx.prove.*` round). */
  round: number
  /** Last round number issued by `beginCanaryRound` (rounds never repeat within a vault). */
  roundSeq: number
  readonly entries: Map<string, CanaryEntry>
  readonly hmacKey: string
}

const REF_RE = /\{\{kovo_canary:([0-9a-f]{24})\}\}/g
// kovo-cap: physical:CANARY_FRAGMENT_CHARS — shortest secret-core fragment treated as a laundered canary piece.
const FRAGMENT_CHARS = 8
const CANARY_HOST_SUFFIX = '.canary.kovo.invalid'

const bindingKey = (b: CanaryBinding): string => `${b.persona}\u0000${b.arm}\u0000${b.round}`
const cleanBinding = (b: CanaryBinding): CanaryBinding => ({
  persona: (b.persona || 'anonymous').trim() || 'anonymous',
  arm: (b.arm || 'probe').trim() || 'probe',
  round: Number.isSafeInteger(b.round) && b.round >= 0 ? b.round : 0,
})

/** New vault; throws on an empty HMAC key or fresh-state id (fail closed, never a guessable id space). */
export function createCanaryVault(opts: { hmacKey: string; freshStateId: string }): CanaryVault {
  if (typeof opts.hmacKey !== 'string' || !opts.hmacKey.trim()) {
    throw new Error('CanaryVault requires a non-empty HMAC key.')
  }
  if (typeof opts.freshStateId !== 'string' || !opts.freshStateId.trim()) {
    throw new Error('CanaryVault requires a non-empty freshStateId.')
  }
  return {
    hmacKey: opts.hmacKey,
    freshStateId: opts.freshStateId.trim(),
    counters: { 'rpc.canary_vault.wire_substitutions': 0, 'rpc.canary_vault.plane2_redactions': 0 },
    round: 0,
    roundSeq: 0,
    entries: new Map(),
  }
}

/** Open a fresh isolated round: later wire requests bind to it until `endCanaryRound`. */
export function beginCanaryRound(vault: CanaryVault): number {
  vault.roundSeq += 1
  vault.round = vault.roundSeq
  return vault.round
}

/** Close the current round: handles minted for it no longer expand on any wire request. */
export function endCanaryRound(vault: CanaryVault): void {
  vault.round = 0
}

/** Mint one opaque handle bound to `(persona, arm, round)`; the plaintext never leaves the host. */
export function mintCanaryRef(
  vault: CanaryVault,
  binding: CanaryBinding,
  format: CanaryFormat = 'token',
): string {
  const b = cleanBinding(binding)
  const core = randomBytes(16).toString('hex')
  const secret = format === 'origin' ? `https://kc-${core}${CANARY_HOST_SUFFIX}` : `kc_${core}`
  const id = createHmac('sha256', vault.hmacKey)
    .update(`${vault.freshStateId}\u0000${bindingKey(b)}\u0000${secret}`)
    .digest('hex')
    .slice(0, 24)
  const ref = `{{kovo_canary:${id}}}`
  vault.entries.set(id, { id, ref, secret, core, binding: b })
  return ref
}

/** Host-only plaintext of a handle (oracle inputs); `null` for unknown handles. */
export function canarySecretForRef(vault: CanaryVault, ref: string): string | null {
  const m = /^\{\{kovo_canary:([0-9a-f]{24})\}\}$/.exec(ref.trim())
  return (m && vault.entries.get(m[1]!)?.secret) ?? null
}

/**
 * Expand every handle in an outbound wire string. A handle minted for another `(persona, arm, round)` or unknown to
 * this vault throws (the request is never sent), so a sandbox cannot replay a canary across arms or rounds.
 */
export function expandCanaryRefsForWire(
  vault: CanaryVault,
  text: string,
  binding: CanaryBinding,
): string {
  if (!text.includes('{{kovo_canary:')) return text
  const want = bindingKey(cleanBinding(binding))
  return text.replace(REF_RE, (_m, id: string) => {
    const entry = vault.entries.get(id)
    if (!entry)
      throw new Error('canary_ref_unknown: the canary handle was not minted by this host session.')
    if (bindingKey(entry.binding) !== want) {
      throw new Error(
        'canary_ref_binding_mismatch: canary handles expand only for the persona, arm and round they were minted for.',
      )
    }
    vault.counters['rpc.canary_vault.wire_substitutions'] += 1
    return entry.secret
  })
}

/** Replace plaintext canary secrets (and laundered core fragments) with their opaque handle before Plane-2. */
export function scrubPlane2Body(vault: CanaryVault, text: string): string {
  if (!text || vault.entries.size === 0) return text
  let out = text
  for (const entry of vault.entries.values()) {
    if (out.includes(entry.secret)) {
      out = out.split(entry.secret).join(entry.ref)
      vault.counters['rpc.canary_vault.plane2_redactions'] += 1
    }
    if (out.includes(entry.core)) {
      out = out.split(entry.core).join(entry.ref)
      vault.counters['rpc.canary_vault.plane2_redactions'] += 1
    }
    for (let i = 0; i + FRAGMENT_CHARS <= entry.core.length; i++) {
      const frag = entry.core.slice(i, i + FRAGMENT_CHARS)
      if (!out.includes(frag)) continue
      out = out.split(frag).join(`{{kovo_canary:${entry.id}:fragment}}`)
      vault.counters['rpc.canary_vault.plane2_redactions'] += 1
    }
  }
  return out
}
