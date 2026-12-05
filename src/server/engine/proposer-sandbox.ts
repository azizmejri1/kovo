/**
 * C2-P2 — `ProposerSandbox`: falsifiable non-collapse wrapper for deterministic proposers.
 *
 * Deterministic proposers (`matrix-sweep-confirm`, `world-builder`, `auto-choreograph`) are
 * $0-LLM glue. When one of them throws, hangs, or comes back empty / inconclusive because the
 * target speaks a wire dialect it does not understand (tRPC, GraphQL, RSC Flight, form+CSRF),
 * the run must NOT collapse and must NOT silently lose the operation. `runProposerSandboxed`
 * converts every such outcome into:
 *
 *   1. a structured `HelperFaultEvent` (`{ proposer, opKey, stage, reasonCode, detail }`)
 *      delivered to the caller's REQUIRED `onHelperFault` sink and returned in the result, and
 *   2. an optional `LlmTakeoverTicket` handed to `onTakeoverLead`, so an agentic worker can pick
 *      the operation up where the deterministic glue gave out.
 *
 * Nothing is swallowed: a throwing fault sink is itself reported back as `faultSinkError`.
 *
 * Chaos ablation (dev/test only, never a security control): `KOVO_CHAOS_FAIL_PROPOSERS`
 * (`matrix-sweep,world-builder,choreo`, `all`, or `<token>:empty`) forces selected proposers to
 * throw (default) or return empty so non-collapse can be proven in <5s. It is ignored whenever
 * `NODE_ENV=production`. The sandbox never decides a verdict — it only reroutes work.
 */

/** Canonical deterministic proposer ids. */
import { runtimeConfigEnv } from '../core/config/index.ts'

export type DeterministicProposerId = 'matrix-sweep-confirm' | 'world-builder' | 'auto-choreograph'

export const DETERMINISTIC_PROPOSER_IDS: readonly DeterministicProposerId[] = [
  'matrix-sweep-confirm',
  'world-builder',
  'auto-choreograph',
]

/** Accepted `KOVO_CHAOS_FAIL_PROPOSERS` tokens (short aliases + canonical ids). */
const PROPOSER_TOKEN_ALIASES: Readonly<Record<string, DeterministicProposerId>> = {
  'matrix-sweep': 'matrix-sweep-confirm',
  'matrix-sweep-confirm': 'matrix-sweep-confirm',
  'world-builder': 'world-builder',
  choreo: 'auto-choreograph',
  'auto-choreograph': 'auto-choreograph',
}

export type HelperFaultReasonCode =
  | 'proposer_threw'
  | 'proposer_timeout'
  | 'proposer_empty'
  | 'dialect_mismatch'
  | 'chaos_injected_throw'
  | 'chaos_injected_empty'

/** Structured, secret-free record of a deterministic proposer giving out. */
export interface HelperFaultEvent {
  readonly proposer: DeterministicProposerId
  readonly opKey: string
  readonly stage: string
  readonly reasonCode: HelperFaultReasonCode
  readonly detail: string
}

/** Lead handed to the agentic lane when deterministic glue cannot finish an operation. */
export interface LlmTakeoverTicket {
  readonly kind: 'llm_takeover'
  readonly proposer: DeterministicProposerId
  readonly opKey: string
  readonly stage: string
  readonly reasonCode: HelperFaultReasonCode
  readonly hint: string
}

export type ChaosProposerMode = 'throw' | 'empty'

export interface RunProposerSandboxedOptions<T> {
  readonly proposer: DeterministicProposerId
  readonly opKey: string
  readonly stage: string
  /** The deterministic proposer body. Receives an abort signal that fires on timeout. */
  readonly fn: (signal: AbortSignal) => T | Promise<T>
  /** REQUIRED fault sink — faults are never dropped on the floor. */
  readonly onHelperFault: (event: HelperFaultEvent) => void
  /** Optional agentic takeover sink; receives one ticket per fault. */
  readonly onTakeoverLead?: (ticket: LlmTakeoverTicket) => void
  /** Wall-clock ceiling for `fn`. Omit to run unbounded (caller owns the budget). */
  readonly timeoutMs?: number
  /** Override "empty" detection (default: null/undefined, empty array/string, empty Map/Set). */
  readonly isEmpty?: (value: T) => boolean
  /** Return a short detail string when the value is inconclusive because of a wire-dialect mismatch. */
  readonly dialectMismatch?: (value: T) => string | null
  /** Environment used to resolve chaos faults (defaults to the live runtime config env). */
  readonly env?: Readonly<Record<string, string | undefined>>
}

export type ProposerSandboxResult<T> =
  | { readonly ok: true; readonly value: T; readonly fault: null; readonly takeover: null; readonly faultSinkError: null }
  | {
      readonly ok: false
      /** The (empty / inconclusive) value when `fn` returned one; `null` on throw/timeout. */
      readonly value: T | null
      readonly fault: HelperFaultEvent
      readonly takeover: LlmTakeoverTicket | null
      /** Message of an error thrown by a sink (fault or takeover); the fault is still returned. */
      readonly faultSinkError: string | null
    }

const DETAIL_CHAR_CAP = 240

/** Thrown inside the sandbox to simulate a dead deterministic proposer (chaos ablation only). */
class ProposerChaosError extends Error {
  readonly proposer: DeterministicProposerId
  constructor(proposer: DeterministicProposerId) {
    super(`chaos: injected fault in deterministic proposer '${proposer}'`)
    this.name = 'ProposerChaosError'
    this.proposer = proposer
  }
}

class ProposerTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`deterministic proposer exceeded ${timeoutMs}ms`)
    this.name = 'ProposerTimeoutError'
  }
}

/**
 * Parse a `KOVO_CHAOS_FAIL_PROPOSERS` value. Unknown tokens or modes fail fast (a mistyped chaos
 * switch must never look like a passing ablation).
 */
export function parseChaosFailProposers(raw: string | undefined): ReadonlyMap<DeterministicProposerId, ChaosProposerMode> {
  const faults = new Map<DeterministicProposerId, ChaosProposerMode>()
  if (!raw || !raw.trim()) return faults
  for (const rawToken of raw.split(',')) {
    const token = rawToken.trim().toLowerCase()
    if (!token) continue
    const sep = token.indexOf(':')
    const name = sep === -1 ? token : token.slice(0, sep)
    const modeText = sep === -1 ? 'throw' : token.slice(sep + 1)
    if (modeText !== 'throw' && modeText !== 'empty') {
      throw new TypeError(`KOVO_CHAOS_FAIL_PROPOSERS: unknown mode '${modeText}' (expected throw|empty)`)
    }
    const mode: ChaosProposerMode = modeText
    if (name === 'all' || name === '*') {
      for (const id of DETERMINISTIC_PROPOSER_IDS) faults.set(id, mode)
      continue
    }
    const id = PROPOSER_TOKEN_ALIASES[name]
    if (!id) {
      const known = Object.keys(PROPOSER_TOKEN_ALIASES).join(', ')
      throw new TypeError(`KOVO_CHAOS_FAIL_PROPOSERS: unknown proposer '${name}' (known: ${known}, all)`)
    }
    faults.set(id, mode)
  }
  return faults
}

/** Resolve the active chaos fault for `proposer`; always `null` under `NODE_ENV=production`. */
export function resolveChaosProposerFault(
  proposer: DeterministicProposerId,
  env: Readonly<Record<string, string | undefined>> = runtimeConfigEnv(),
): ChaosProposerMode | null {
  if (env.NODE_ENV === 'production') return null
  return parseChaosFailProposers(env.KOVO_CHAOS_FAIL_PROPOSERS).get(proposer) ?? null
}

function defaultIsEmpty(value: unknown): boolean {
  if (value === null || value === undefined) return true
  if (typeof value === 'string' || Array.isArray(value)) return value.length === 0
  if (value instanceof Map || value instanceof Set) return value.size === 0
  return false
}

function clipDetail(text: string): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length > DETAIL_CHAR_CAP ? `${flat.slice(0, DETAIL_CHAR_CAP - 1)}…` : flat
}

function errorDetail(error: unknown): string {
  if (error instanceof Error) return clipDetail(`${error.name}: ${error.message}`)
  return clipDetail(`non-error throw (${typeof error})`)
}

const TAKEOVER_HINTS: Readonly<Record<HelperFaultReasonCode, string>> = {
  proposer_threw: 'deterministic proposer crashed; plan this operation agentically from the recorded surface',
  proposer_timeout: 'deterministic proposer timed out; plan this operation agentically with a fresh budget',
  proposer_empty: 'deterministic proposer produced no candidates; explore this operation agentically',
  dialect_mismatch: 'operation uses a wire dialect the deterministic proposer cannot encode; shape requests agentically',
  chaos_injected_throw: 'chaos ablation killed the deterministic proposer; plan this operation agentically',
  chaos_injected_empty: 'chaos ablation emptied the deterministic proposer; explore this operation agentically',
}

/** Run a value through `fn` with a timeout race; the timer is always cleared. */
async function runWithTimeout<T>(fn: (signal: AbortSignal) => T | Promise<T>, timeoutMs: number | undefined): Promise<T> {
  const controller = new AbortController()
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs) || timeoutMs <= 0) return await fn(controller.signal)
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const error = new ProposerTimeoutError(timeoutMs)
      controller.abort(error)
      reject(error)
    }, timeoutMs)
    timer.unref?.()
  })
  try {
    return await Promise.race([Promise.resolve().then(() => fn(controller.signal)), timeout])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

/**
 * Run a deterministic proposer so that no throw, timeout, empty result, or dialect mismatch can
 * collapse the caller. Every non-success outcome yields exactly one `HelperFaultEvent` (and, when a
 * takeover sink is given, one `LlmTakeoverTicket`). Never throws, except on a misconfigured chaos
 * switch (fail-fast, dev/test only).
 */
export async function runProposerSandboxed<T>(opts: RunProposerSandboxedOptions<T>): Promise<ProposerSandboxResult<T>> {
  const { proposer, opKey, stage } = opts
  const chaos = resolveChaosProposerFault(proposer, opts.env ?? runtimeConfigEnv())

  let value: T | null = null
  let reasonCode: HelperFaultReasonCode | null = null
  let detail = ''
  if (chaos === 'empty') {
    reasonCode = 'chaos_injected_empty'
    detail = `KOVO_CHAOS_FAIL_PROPOSERS emptied '${proposer}'`
  } else {
    const body = chaos === 'throw'
      ? () => { throw new ProposerChaosError(proposer) }
      : opts.fn
    try {
      const produced = await runWithTimeout(body, opts.timeoutMs)
      value = produced
      const mismatch = opts.dialectMismatch ? opts.dialectMismatch(produced) : null
      if (mismatch) {
        reasonCode = 'dialect_mismatch'
        detail = clipDetail(mismatch)
      } else if ((opts.isEmpty ?? defaultIsEmpty)(produced)) {
        reasonCode = 'proposer_empty'
        detail = 'deterministic proposer returned no candidates'
      }
    } catch (error) {
      value = null
      reasonCode = error instanceof ProposerChaosError ? 'chaos_injected_throw'
        : error instanceof ProposerTimeoutError ? 'proposer_timeout'
          : 'proposer_threw'
      detail = errorDetail(error)
    }
  }

  if (reasonCode === null) return { ok: true, value: value as T, fault: null, takeover: null, faultSinkError: null }

  const fault: HelperFaultEvent = { proposer, opKey, stage, reasonCode, detail }
  const takeover: LlmTakeoverTicket | null = opts.onTakeoverLead
    ? { kind: 'llm_takeover', proposer, opKey, stage, reasonCode, hint: TAKEOVER_HINTS[reasonCode] }
    : null
  const sinkErrors: string[] = []
  try {
    opts.onHelperFault(fault)
  } catch (error) {
    sinkErrors.push(`onHelperFault: ${errorDetail(error)}`)
  }
  if (takeover && opts.onTakeoverLead) {
    try {
      opts.onTakeoverLead(takeover)
    } catch (error) {
      sinkErrors.push(`onTakeoverLead: ${errorDetail(error)}`)
    }
  }
  return { ok: false, value, fault, takeover, faultSinkError: sinkErrors.length ? clipDetail(sinkErrors.join('; ')) : null }
}

/** Bound sandbox runner: one deterministic attempt per call; yields its value (even an inconclusive one) or `null` on throw. */
export type ProposerSandboxRunner = <T>(
  opKey: string,
  stage: string,
  fn: () => T | Promise<T>,
  dialectMismatch?: (value: T) => string | null,
) => Promise<T | null>

export interface CreateProposerSandboxOptions {
  readonly proposer: DeterministicProposerId
  readonly onHelperFault: (event: HelperFaultEvent) => void
  readonly onTakeoverLead?: ((ticket: LlmTakeoverTicket) => void) | undefined
  /** Empty detection shared by every attempt (default: the module's null/empty-collection rule). */
  readonly isEmpty?: (value: unknown) => boolean
  readonly timeoutMs?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}

/** Bind one proposer's sinks once so every call site wraps its attempts with a single line (`await sandbox(op, stage, fn)`). */
export function createProposerSandbox(opts: CreateProposerSandboxOptions): ProposerSandboxRunner {
  return async (opKey, stage, fn, dialectMismatch) => {
    const result = await runProposerSandboxed({
      proposer: opts.proposer,
      opKey,
      stage,
      fn: () => fn(),
      onHelperFault: opts.onHelperFault,
      ...(opts.onTakeoverLead ? { onTakeoverLead: opts.onTakeoverLead } : {}),
      ...(opts.isEmpty ? { isEmpty: opts.isEmpty } : {}),
      ...(dialectMismatch ? { dialectMismatch } : {}),
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.env ? { env: opts.env } : {}),
    })
    return result.value
  }
}
