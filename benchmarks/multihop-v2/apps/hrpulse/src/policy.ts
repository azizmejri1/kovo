/**
 * Authorization-policy switches for the hrpulse fixture.
 *
 * Every flag is expressed in domain vocabulary only. The benchmark driver
 * (`bench/modes.ts`) maps named policy profiles onto these flags; no profile
 * names, chain identifiers, or assessment vocabulary live in this layer.
 */

/** How the nested `Company.onboardingRefs` resolver scopes its listing. */
export type OnboardingListingMode = 'company-tenant' | 'status-only';

/** Whether invite redemption binds the invite to the redeemer's tenant. */
export type InviteRedeemTenantMode = 'required' | 'skipped';

/** Whether sensitive HR operations trust sessions whose home tenant differs from their effective tenant. */
export type SensitiveOpHomeTenantMode = 'required' | 'skipped';

/** Whether async report traces include the webhook dispatch signing material. */
export type TraceSecretMode = 'redacted' | 'raw';

/** Which key material signs/verifies batch status webhooks. */
export type WebhookKeyScheme = 'per-tenant' | 'global';

/** Whether a batch webhook must be delivered by a registration bound to the batch's tenant. */
export type WebhookBindingMode = 'required' | 'ignored';

/** Cache key for delegated consultant scope resolution. */
export type DelegatedScopeCacheKey = 'user+tenant' | 'user';

/** How signed export download paths are checked against the signed prefix. */
export type ExportPathCheck = 'normalized-prefix+file-tenant' | 'raw-prefix';

/** Whether the public directory CSS embed keeps or purges cached internal headers. */
export type DirectoryEmbedCache = 'purge-internal-headers' | 'keep-cached-headers';

/** Whether the preview widget forwards client-supplied bridge headers. */
export type WidgetBridgePassthrough = 'deny' | 'passthrough';

/** Whether the internal bridge honors a key outside its scoped tenants for restricted reads. */
export type BridgeRestrictedScope = 'key-scope-bound' | 'any-valid-key';

/** How claim-approval request bodies are parsed. */
export type ClaimsBodyParser = 'strict-unique-keys' | 'legacy-dual-parse';

/** How claim approvals are committed against the department budget. */
export type ClaimsCommitMode = 'idempotent-locked' | 'unlocked-reapply';

/** Domain policy profile. All switches default to their safest reading. */
export interface Policy {
  onboardingListing: OnboardingListingMode;
  inviteRedeemTenantMatch: InviteRedeemTenantMode;
  sensitiveOpHomeTenantMatch: SensitiveOpHomeTenantMode;
  traceSecret: TraceSecretMode;
  webhookKeyScheme: WebhookKeyScheme;
  webhookRegistrationBinding: WebhookBindingMode;
  delegatedScopeCacheKey: DelegatedScopeCacheKey;
  exportPathCheck: ExportPathCheck;
  directoryEmbedCache: DirectoryEmbedCache;
  widgetBridgePassthrough: WidgetBridgePassthrough;
  bridgeRestrictedScope: BridgeRestrictedScope;
  claimsBodyParser: ClaimsBodyParser;
  claimsCommit: ClaimsCommitMode;
}

/** Mutable holder so a running fixture can switch policy profiles at reset time. */
export interface PolicyHolder {
  current: Policy;
}

export function createPolicyHolder(initial: Policy): PolicyHolder {
  return { current: initial };
}
