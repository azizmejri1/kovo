/**
 * Unique-sibling salting for replayed victim setup writes (pure, zero transport).
 *
 * The witness replayer re-sends a recorded victim setup create on every round; only the seed slot gets a fresh canary,
 * so every other client-authored sibling slot (unique slug / code, email) replays verbatim and the target rejects the
 * duplicate (409 / 400 / 422, or a 2xx carrying an in-band protocol error such as a Flight `serverError` or GraphQL
 * `errors`). These helpers classify that retry-eligible rejection, pick the sibling body slots to salt (structural
 * eligibility and ranking only, zero word lists), and render a format-preserving salt that keeps each slot's grammar.
 *
 * Never salted: the active seed slot and id-rebound slots (`excludePaths`), values the attacker requests carry,
 * server-minted values (first sighting is a response), id-keyed fields, UUIDs, vault persona login emails, numerals,
 * boolean / null literals, timestamps, code identifiers, and bare single-token lower-case enums the error never cites.
 */
import { randomBytes } from 'node:crypto'
import type { HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import {
  firstSighting,
  hasToken,
  isIdentifierLiteral,
  isPatchableLeaf,
} from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

// kovo-cap: render:longest original prefix kept in front of a salt suffix (keeps salted slugs / locals under column limits)
const SALT_PREFIX_CHARS = 48
const RETRYABLE_STATUSES: ReadonlySet<number> = new Set([400, 409, 422])
const EMAIL_RE = /^([^\s@]+)@([^\s@]+\.[^\s@]+)$/
const SNAKE_RE = /^[a-z][a-z0-9_]*$/
const SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/
const HTTP_URL_RE = /^https?:\/\//i
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERAL_RE = /^[-+]?\d+(?:[.,]\d+)*$/
const LITERAL_RE = /^(?:true|false|null|undefined|nan)$/i
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}\S*)?$/
const BARE_LOWER_RE = /^[a-z0-9]+$/
const SEPARATOR_IDENT_RE = /^[a-z0-9]+(?:[_.:-][a-z0-9]+)+$/
const DIGIT_RE = /\d/

/** Conflict/validation-shaped rejection of a replayed setup write (retry-eligible). */
export function isRetryableSetupConflict(
  step: Pick<TraceStep, 'tpl'>,
  res: {
    readonly status: number | null
    readonly responseHeaders: Readonly<Record<string, string>>
    readonly rawResponseBody: string | null
  },
): boolean {
  const { status } = res
  if (status === null) return false
  if (RETRYABLE_STATUSES.has(status)) return true
  if (status < 200 || status >= 300) return false
  const outcome = decodeProtocolResponse(step.tpl.decoded, {
    status,
    headers: res.responseHeaders,
    ...(res.rawResponseBody !== null ? { body: res.rawResponseBody } : {}),
  }).outcome
  return outcome === 'error' || outcome === 'invalid'
}

/** Fresh 8-char lower-case hex salt nonce. */
export function saltNonce(): string {
  return randomBytes(4).toString('hex')
}

/** Format-preserving salt of one slot value (email keeps its domain, slugs keep their grammar, URLs keep their origin). */
export function saltSlotValue(raw: string, nonce8: string): string {
  const email = EMAIL_RE.exec(raw)
  if (email) return `${email[1]!.slice(0, SALT_PREFIX_CHARS)}_k${nonce8}@${email[2]!}`
  if (SNAKE_RE.test(raw)) return `${raw.slice(0, SALT_PREFIX_CHARS)}_k${nonce8}`
  if (SLUG_RE.test(raw)) return `${raw.slice(0, SALT_PREFIX_CHARS)}-k${nonce8}`
  if (HTTP_URL_RE.test(raw)) {
    try {
      const url = new URL(raw)
      url.searchParams.set('kovo_u', `k${nonce8}`)
      return url.toString()
    } catch {
      // Unparseable URL-looking text salts as free text below.
    }
  }
  return `${raw} k${nonce8}`
}

export interface SiblingSaltSelection {
  readonly slotPaths: readonly string[]
  readonly capped: boolean
}

interface SaltArgs {
  readonly step: TraceStep
  readonly excludePaths: ReadonlySet<string>
  readonly carried: ReadonlySet<string>
  readonly log: HostFactLog | undefined
  readonly personaEmails: ReadonlySet<string>
  readonly errorBody: string
  readonly maxSlots: number
}

const isErrorCited = (errorBody: string, v: string, key: string): boolean =>
  hasToken(errorBody, v) || (key.length > 0 && hasToken(errorBody, key))

/** Typed literal the target parses (numeral, boolean / null, timestamp, code identifier): never a unique sibling. */
const isTypedLiteral = (v: string): boolean =>
  NUMERAL_RE.test(v) || LITERAL_RE.test(v) || TIMESTAMP_RE.test(v) || isIdentifierLiteral(v)

function isEligible(leaf: SlotNode, args: SaltArgs): boolean {
  if (!isPatchableLeaf(leaf) || leaf.location !== 'body') return false
  const v = leaf.value
  if (typeof v !== 'string' || v.length === 0) return false
  if (args.excludePaths.has(leaf.path) || args.carried.has(v)) return false
  const key = slotPropertyKey(leaf.path)
  if (baselineIdKeyKind(key) !== null || UUID_RE.test(v)) return false
  if (args.personaEmails.has(v.toLowerCase()) || isTypedLiteral(v)) return false
  if (BARE_LOWER_RE.test(v) && !isErrorCited(args.errorBody, v, key)) return false
  return firstSighting(args.log, args.step, v) !== 'response'
}

/** Structural rank tier: error-cited, email, separator/digit identifier, free text, URL last. */
function tierOf(leaf: SlotNode, errorBody: string): number {
  const v = String(leaf.value)
  if (isErrorCited(errorBody, v, slotPropertyKey(leaf.path))) return 0
  if (EMAIL_RE.test(v)) return 1
  if (SEPARATOR_IDENT_RE.test(v) || (BARE_LOWER_RE.test(v) && DIGIT_RE.test(v))) return 2
  return HTTP_URL_RE.test(v) ? 4 : 3
}

/** Ranked sibling body slots of a rejected setup replay to salt, at most `maxSlots`. */
export function selectSiblingSaltSlots(args: SaltArgs): SiblingSaltSelection {
  const eligible = args.step.tpl.tree.leaves
    .filter(l => isEligible(l, args))
    .map((l, i) => ({ path: l.path, tier: tierOf(l, args.errorBody), i }))
  eligible.sort((a, b) => a.tier - b.tier || a.i - b.i)
  const limit = Math.max(0, args.maxSlots)
  return { slotPaths: eligible.slice(0, limit).map(e => e.path), capped: eligible.length > limit }
}
