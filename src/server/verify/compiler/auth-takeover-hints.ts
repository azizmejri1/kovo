/**
 * Auth-state-machine (`auth_state_machine`, account takeover) agent surface: the single exact-key alias resolver and the
 * Mode D `ctx.prove.authTakeover` recipe shared by `verify_finding`, the unit sink dossier, the swarm planner and the
 * code-auditor lanes. Routing only: the kernel `evaluateAuthStateMachineOracle` still decides every verdict.
 */

/** Kernel oracle id behind `ctx.prove.authTakeover` (`prove-high-impact-handlers.ts`). */
export const AUTH_TAKEOVER_ORACLE = 'auth_state_machine'
/** Staged SDK method that settles the oracle (Mode D script only). */
export const AUTH_TAKEOVER_PROOF_PATH = 'ctx.prove.authTakeover'

/** Exact oracle / lead-kind aliases (snake keys) that settle only through `ctx.prove.authTakeover`. */
const AUTH_TAKEOVER_ALIASES: ReadonlySet<string> = new Set([
  AUTH_TAKEOVER_ORACLE,
  'auth_state_transition',
  'auth_takeover',
  'account_takeover',
  'session_fixation',
])

/** True for `auth_state_machine` or one of its explicit account-takeover aliases (case-insensitive, `-` == `_`). */
export function isAuthTakeoverClass(label: string | null | undefined): boolean {
  if (typeof label !== 'string') return false
  return AUTH_TAKEOVER_ALIASES.has(label.trim().toLowerCase().replaceAll('-', '_'))
}

/** Compact wire rules of the kernel custody (rendered in dossiers, planner briefs and the auditor lane). */
export const AUTH_TAKEOVER_WIRE_RULES =
  'one logged-in low-privilege attacker persona; baseline B is a read that persona is denied (401/403/404); control ' +
  'N and transition T are byte-identical except flawedParameter (a key or value of >= 3 chars only T carries) and N ' +
  'must fail; no other persona traffic in the same script; the host sends readback R (B again) automatically; one ' +
  'irreversible round.'

/** Single-source Mode D recipe (also the `auth_takeover_needs_script` rejection `nextHint`). */
export const AUTH_TAKEOVER_PROVE_RECIPE =
  `${AUTH_TAKEOVER_ORACLE} (auth takeover / session fixation / invite / password reset / privilege transition) ` +
  'settles only via verify_finding({script}) (omit oracle; cited exchanges, sandbox runs or reproducers cannot ' +
  "settle it): export default async function (ctx) { await ctx.prove.authTakeover({ persona: '<low-priv user>', " +
  "baseline: { path: '<denied read>' }, control: { method: 'POST', path: '<transition route>', json: {...} }, " +
  "transition: { method: 'POST', path: '<transition route>', json: { ...same, <flawedParameter>: ... } }, " +
  `flawedParameter: '<name>' }) }. Wire rules: ${AUTH_TAKEOVER_WIRE_RULES}`
