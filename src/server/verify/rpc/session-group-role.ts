/**
 * Session-group role normalization for worker `http` / `http.send` RPC args (`sessionGroupRole` / `arm`).
 *
 * The broker and kernel only understand the 4 canonical groups (`setup | control | probe | cleanup`), but workers
 * naturally label arms descriptively (`anon_control`, `before_readback`, `victim_seed`, ...). This is the single
 * host-side mapping from those descriptive labels onto the canonical groups; anything that does not map stays
 * fail-closed (the caller rejects it with an actionable message). The staged worker SDK
 * (`worker/kovo_verify/kovo_verify.ts` `normalizeSessionGroupRole`) mirrors this table so its hop recorder
 * classifies the same exchange as the host does; `tests/fix-rail2-sdk-and-receipt-origin.test.ts` locks parity.
 */
export type SessionGroupRole = 'setup' | 'control' | 'probe' | 'cleanup'

/** Exact descriptive aliases (after lowercasing and folding `-` / whitespace to `_`). */
const SESSION_GROUP_ROLE_ALIASES: ReadonlyMap<string, SessionGroupRole> = new Map(Object.entries({
  setup: 'setup', seed: 'setup', baseline: 'setup', victim_setup: 'setup', victim_seed: 'setup', attacker_setup: 'setup',
  attacker_baseline: 'setup', victim_baseline: 'setup', before_readback: 'setup', pre_readback: 'setup', prep: 'setup', prepare: 'setup',
  control: 'control', anon_control: 'control', anonymous_control: 'control', privileged_control: 'control', priv_control: 'control',
  denied_control: 'control', valid_control: 'control', negative_control: 'control', positive_control: 'control',
  after_readback: 'control', post_readback: 'control', readback: 'control',
  probe: 'probe', attack: 'probe', variant: 'probe', exploit: 'probe', attacker_probe: 'probe',
  cleanup: 'cleanup', teardown: 'cleanup', restore: 'cleanup',
} satisfies Record<string, SessionGroupRole>))

/** Trailing-token fallback for unlisted descriptive labels (`<anything>_control`, `<anything>_seed`, ...). */
const SESSION_GROUP_ROLE_SUFFIXES: ReadonlyMap<string, SessionGroupRole> = new Map(Object.entries({
  control: 'control', setup: 'setup', seed: 'setup', baseline: 'setup',
  probe: 'probe', attack: 'probe', variant: 'probe', exploit: 'probe', cleanup: 'cleanup', teardown: 'cleanup',
} satisfies Record<string, SessionGroupRole>))

/** Accepted-label hint for rejection messages. */
export const SESSION_GROUP_ROLE_HINT = 'setup|control|probe|cleanup (aliases: *_setup, *_seed, *_baseline, before_readback → setup; *_control, after_readback → control; attack, variant, *_probe → probe; teardown → cleanup)'

/** Map a raw worker role label onto its canonical session group, or `null` when it does not map (fail closed). */
export function normalizeSessionGroupRole(raw: unknown): SessionGroupRole | null {
  if (typeof raw !== 'string') return null
  const key = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (!key || key.length > 64) return null
  return SESSION_GROUP_ROLE_ALIASES.get(key) ?? SESSION_GROUP_ROLE_SUFFIXES.get(key.slice(key.lastIndexOf('_') + 1)) ?? null
}
