/**
 * Dual-principal binding (`dual_principal_binding`, two-person invite hijack and OAuth state-swap) agent surface: the
 * single exact-key alias resolver and the Mode D `ctx.prove.bindingHijack` recipe shared by `verify_finding`, dossiers,
 * and planner lanes. Routing only: the kernel `evaluateDualPrincipalBindingOracle` decides every verdict.
 */

/** Kernel oracle id behind `ctx.prove.bindingHijack` (`prove-dual-binding-handlers.ts`). */
export const DUAL_BINDING_ORACLE = 'dual_principal_binding'
/** Staged SDK method that settles the oracle (Mode D script only). */
export const DUAL_BINDING_PROOF_PATH = 'ctx.prove.bindingHijack'

/** Exact oracle / lead-kind aliases (snake keys) that settle only through `ctx.prove.bindingHijack`. */
const DUAL_BINDING_ALIASES: ReadonlySet<string> = new Set([
  DUAL_BINDING_ORACLE,
  'binding_hijack',
  'invite_hijack',
  'oauth_state_swap',
  'invite_token_hijack',
  'oauth_account_link_swap',
])

/** True for `dual_principal_binding` or one of its explicit dual-principal aliases (case-insensitive, `-` == `_`). */
export function isDualBindingClass(label: string | null | undefined): boolean {
  if (typeof label !== 'string') return false
  return DUAL_BINDING_ALIASES.has(label.trim().toLowerCase().replaceAll('-', '_'))
}

/** Compact wire rules of the kernel custody (rendered in dossiers, planner briefs and auditor lanes). */
export const DUAL_BINDING_WIRE_RULES =
  'two distinct authenticated principals (grantor G and actor A) on one origin; invite_hijack sends a host-minted ' +
  'non-persona {{recipientEmail}}/{{recipientLeaf}} echoed on inviteCreate, pairs redeem({{inviteToken}}) with a ' +
  'denied same-shape bogus-token control, forbids grantor mutations in the window, and verifies A appears in G ' +
  'afterRead; oauth_state_swap mints >=12-char state only to A, proves anon callback denial/login redirect, and ' +
  'verifies G afterRead gains A identity leaf; one irreversible round.'

/** Single-source Mode D recipe for `dual_principal_binding`. */
export const DUAL_BINDING_PROVE_RECIPE =
  `${DUAL_BINDING_ORACLE} (two-person invite hijack / OAuth state-swap account link) settles only via ` +
  'verify_finding({script}) (omit oracle): export default async function (ctx) { await ctx.prove.bindingHijack({ ' +
  "mode: 'invite_hijack', grantorPersona: '<grantor>', actorPersona: '<actor>', " +
  "inviteCreate: { method: 'POST', path: '<create>', json: { email: '{{recipientEmail}}' } }, " +
  "readback: { path: '<members>' }, redeem: { method: 'POST', path: '<accept>', json: { token: '{{inviteToken}}', " +
  "displayName: '{{actorCanary}}' } }, tokenLeafPath: 'json:$.id' }) } (or mode: 'oauth_state_swap' with " +
  `oauthStart, readback, callback carrying '{{oauthState}}'). Wire rules: ${DUAL_BINDING_WIRE_RULES}`
