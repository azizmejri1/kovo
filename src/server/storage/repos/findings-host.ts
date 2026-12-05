/**
 * Type-only host port of `FindingsRepository` (`./findings.ts`) for its free-function sub-modules
 * (`findings-chain-upsert.ts`, `findings-endpoints.ts`). The facade hands over one frozen object of
 * late-bound forwarders, so sub-modules never import the facade at runtime and overridden methods
 * still dispatch through the repository instance.
 */
import type { FindingsRepository } from './findings.ts'

export interface FindingsFacadeHost {
  readonly session: FindingsRepository['session']
  readonly recentRouteNon404: FindingsRepository['recentRouteNon404']
  readonly assertTenantRun: FindingsRepository['assertTenantRun']
  readonly resolveRunOriginPolicy: FindingsRepository['resolveRunOriginPolicy']
  readonly findDuplicateChainFinding: FindingsRepository['findDuplicateChainFinding']
  readonly preserveMergedSecondaryReceipts: FindingsRepository['preserveMergedSecondaryReceipts']
  readonly isAuthorizedHostBackingKind: FindingsRepository['isAuthorizedHostBackingKind']
  readonly isScriptHarnessCaller: FindingsRepository['isScriptHarnessCaller']
  readonly assertConfirmationEvidence: FindingsRepository['assertConfirmationEvidence']
  readonly upsertEndpoint: FindingsRepository['upsertEndpoint']
  readonly updateEndpointCoverage: FindingsRepository['updateEndpointCoverage']
}
