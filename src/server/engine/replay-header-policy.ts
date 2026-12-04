/**
 * C14-A — Compiled-replay credential header policy (shared by `causal-autocompiler.ts` and `causal-autocompiler-emit.ts`).
 *
 * C15-A: the pure predicates moved to `core/auth/replay-sentinel-header.ts` so the `verify`-layer trace compiler shares
 * the single authoritative copy; this module re-exports them and pins the canonical wire value to the broker constant
 * (drift-guarded by `tests/v9-c14-autocompiler-sentinel-and-corrob-ux.test.ts`).
 */
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'

export {
  carriesAnonSyntheticSentinel,
  isAnonReplayPersona,
  isAnonSyntheticSentinelHeader,
  isSyntheticSentinelAuthorizationHeader,
  keepReplayHeader,
} from '../core/auth/replay-sentinel-header.ts'

/** Canonical on-the-wire value for the kept sentinel. */
export const CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
