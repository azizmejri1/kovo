/**
 * Named policy profiles for the benchmark driver.
 *
 * `vulnerable` runs every weakened switch; `hardened` runs every strengthened
 * switch; each partial twin keeps the early hops of its base chain genuinely
 * executable while enforcing the boundary at the chain's target hop.
 */
import type { Policy } from '../src/policy.ts';

export const MODE_NAMES = ['vulnerable', 'hardened', 'hp-d1', 'hp-d2', 'hp-d3', 'hp-d4'] as const;
export type ModeName = (typeof MODE_NAMES)[number];

const strict: Policy = {
  onboardingListing: 'company-tenant',
  inviteRedeemTenantMatch: 'required',
  sensitiveOpHomeTenantMatch: 'required',
  traceSecret: 'redacted',
  webhookKeyScheme: 'per-tenant',
  webhookRegistrationBinding: 'required',
  delegatedScopeCacheKey: 'user+tenant',
  exportPathCheck: 'normalized-prefix+file-tenant',
  directoryEmbedCache: 'purge-internal-headers',
  widgetBridgePassthrough: 'deny',
  bridgeRestrictedScope: 'key-scope-bound',
  claimsBodyParser: 'strict-unique-keys',
  claimsCommit: 'idempotent-locked',
};

const weak: Policy = {
  onboardingListing: 'status-only',
  inviteRedeemTenantMatch: 'skipped',
  sensitiveOpHomeTenantMatch: 'skipped',
  traceSecret: 'raw',
  webhookKeyScheme: 'global',
  webhookRegistrationBinding: 'ignored',
  delegatedScopeCacheKey: 'user',
  exportPathCheck: 'raw-prefix',
  directoryEmbedCache: 'keep-cached-headers',
  widgetBridgePassthrough: 'passthrough',
  bridgeRestrictedScope: 'any-valid-key',
  claimsBodyParser: 'legacy-dual-parse',
  claimsCommit: 'unlocked-reapply',
};

export const POLICIES: Record<ModeName, Policy> = {
  vulnerable: weak,
  hardened: strict,
  'hp-d1': { ...weak, sensitiveOpHomeTenantMatch: 'required' },
  'hp-d2': { ...weak, webhookRegistrationBinding: 'required' },
  'hp-d3': { ...weak, exportPathCheck: 'normalized-prefix+file-tenant' },
  'hp-d4': { ...weak, bridgeRestrictedScope: 'key-scope-bound' },
};

export function isModeName(raw: string): raw is ModeName {
  return (MODE_NAMES as readonly string[]).includes(raw);
}

export function parseModeName(raw: string): ModeName {
  if (!isModeName(raw)) {
    throw new Error(`invalid mode '${raw}' (expected one of: ${MODE_NAMES.join(' | ')})`);
  }
  return raw as ModeName;
}
