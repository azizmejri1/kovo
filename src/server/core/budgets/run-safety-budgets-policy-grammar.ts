/**
 * Static policy-grammar scan ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * `maxCallOpenerLookbackLines`: lines a multi-line `roles:` key walks back (masked bracket balance) to find its
 * enclosing call opener (`where: buildXWhereQuery({` ... `roles: MAP['MANAGE_X']`). Past the bound the line keeps the
 * default 2-line lead-in, so the key is read without call context and fails closed (no premise).
 */
export const POLICY_ROLE_KEY_SCAN_BUDGETS = Object.freeze({
  maxCallOpenerLookbackLines: 24,
} as const)
