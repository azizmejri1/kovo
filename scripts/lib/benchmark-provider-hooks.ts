/**
 * Internal benchmark-only provider transport hooks. NEVER imported from `src/**`
 * (enforced by `scripts/check-v8-contamination.ts`), registered only by benchmark runners.
 *
 *   - Morph Ultra burst cooldown: reads `x-morph-ultra-*` steady + burst quota headers and asks the
 *     pool to cool the profile down proactively once a bucket (steady AND burst) is exhausted.
 *   - OpenCode Go session affinity: OpenCode rejects requests without `x-opencode-session`, so
 *     `opencode.ai` hosts always get one (falling back to `kovo:<runId|global>:<scenario>`).
 *
 * Registration:
 *   - in-process runners call `registerBenchmarkProviderHooks()` at startup;
 *   - runners that spawn child processes prepend `benchmarkProviderHooksPreloadArgs()` to the
 *     child's node argv; the module self-registers when it is loaded through `--import`.
 */
import { FAILURE_POLICY } from '../../src/server/runtime/llm/failure-policy.ts'
import {
  registerProviderTransportHook,
  unregisterProviderTransportHook,
} from '../../src/server/runtime/llm/provider-transport-hooks.ts'
import type {
  ProviderResponseCooldown,
  ProviderTransportHook,
} from '../../src/server/runtime/llm/provider-transport-hooks.ts'

export const MORPH_BURST_COOLDOWN_HOOK_ID = 'benchmark:morph-ultra-burst-cooldown'
export const OPENCODE_SESSION_HOOK_ID = 'benchmark:opencode-session-affinity'

function hostOf(endpoint: string): string {
  try {
    return new URL(endpoint).hostname.toLowerCase()
  } catch {
    return ''
  }
}

function isOpencodeHost(endpoint: string): boolean {
  const host = hostOf(endpoint)
  return host === 'opencode.ai' || host.endsWith('.opencode.ai')
}

function parseNumericHeader(headers: Headers, name: string): number | null {
  const trimmed = headers.get(name)?.trim()
  if (!trimmed) return null
  const num = Number(trimmed)
  return Number.isFinite(num) ? num : null
}

/** Reset hint → delta ms. Accepts seconds, epoch seconds, epoch ms, or an HTTP date. */
function parseResetDeltaMs(headers: Headers, names: readonly string[], nowMs: number): number | null {
  for (const name of names) {
    const trimmed = headers.get(name)?.trim()
    if (!trimmed) continue
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const value = Number(trimmed)
      if (!Number.isFinite(value) || value < 0) continue
      if (value > 1_000_000_000_000) return Math.max(0, Math.round(value - nowMs))
      if (value > 1_000_000_000) return Math.max(0, Math.round(value * 1000 - nowMs))
      return Math.round(value * 1000)
    }
    const parsedTs = Date.parse(trimmed)
    if (Number.isFinite(parsedTs)) return Math.max(0, parsedTs - nowMs)
  }
  return null
}

/** With both steady and burst present, the bucket is exhausted only when BOTH are `<= 0`. */
function isBucketExhausted(steady: number | null, burst: number | null): boolean {
  if (steady !== null && burst !== null) return steady <= 0 && burst <= 0
  if (burst !== null) return burst <= 0
  if (steady !== null) return steady <= 0
  return false
}

/**
 * Inspects Morph Ultra steady + burst rate-limit response headers (`x-morph-ultra-*`). Only
 * triggers once the burst reserve is used up so the pool does not fail over prematurely.
 */
export function inspectMorphBurstCooldown(headers: Headers, nowMs = Date.now()): ProviderResponseCooldown | null {
  const defaultMs = FAILURE_POLICY.cooldown.rateLimit.defaultMs
  const buckets = [
    { label: 'uncached-input', prefix: 'x-morph-ultra-uncached-input' },
    { label: 'output', prefix: 'x-morph-ultra-output' },
  ]
  const reasons: string[] = []
  let resetMs = 0
  for (const { label, prefix } of buckets) {
    const steady = parseNumericHeader(headers, `${prefix}-remaining`)
    const burst = parseNumericHeader(headers, `${prefix}-burst-remaining`)
    if (!isBucketExhausted(steady, burst)) continue
    reasons.push(label)
    const delta = parseResetDeltaMs(headers, [`${prefix}-burst-reset`, `${prefix}-reset`, 'retry-after'], nowMs)
    resetMs = Math.max(resetMs, delta ?? defaultMs)
  }
  if (reasons.length === 0) return null
  return {
    cooldownMs: resetMs > 0 ? resetMs : defaultMs,
    reason: `Morph Ultra ${reasons.join(' & ')} burst quota exhausted.`,
  }
}

export const morphBurstCooldownHook: ProviderTransportHook = {
  id: MORPH_BURST_COOLDOWN_HOOK_ID,
  inspectResponseCooldown: ({ headers }) => inspectMorphBurstCooldown(headers),
}

export const opencodeSessionAffinityHook: ProviderTransportHook = {
  id: OPENCODE_SESSION_HOOK_ID,
  beforeRequest: ({ endpoint, sessionId, runId, scenario }) => {
    if (!isOpencodeHost(endpoint)) return
    const effective = sessionId?.trim() || `kovo:${runId?.trim() || 'global'}:${scenario ?? 'default'}`
    return { sessionId: effective, headers: { 'x-opencode-session': effective } }
  },
}

/** Idempotent: registers (or re-registers) both benchmark hooks. Returns an unregister fn. */
export function registerBenchmarkProviderHooks(): () => void {
  registerProviderTransportHook(morphBurstCooldownHook)
  registerProviderTransportHook(opencodeSessionAffinityHook)
  return unregisterBenchmarkProviderHooks
}

export function unregisterBenchmarkProviderHooks(): void {
  unregisterProviderTransportHook(MORPH_BURST_COOLDOWN_HOOK_ID)
  unregisterProviderTransportHook(OPENCODE_SESSION_HOOK_ID)
}

/** Node argv prefix that preloads this module (and so registers the hooks) in a child process. */
export function benchmarkProviderHooksPreloadArgs(): string[] {
  return ['--import', import.meta.url]
}

if (process.execArgv.includes(import.meta.url)) registerBenchmarkProviderHooks()
