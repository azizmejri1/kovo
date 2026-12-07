/**
 * Non-AuthZ proof diagnostic ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * `maxNamedHandles`: eligible non-privileged persona handles named in an `oob_privileged_persona_forbidden`
 * rejection reason. Overflow is never silently clipped: the remainder is counted in `omitted` and rendered
 * as `(+N more)` in the reason so the truncation stays visible in the receipt.
 */
export const OOB_PERSONA_HINT_BUDGETS = Object.freeze({
  maxNamedHandles: 4,
} as const)
