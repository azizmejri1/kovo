/**
 * Asset classification provenance helpers for `ProjectsRepository` (discovery-classified vs
 * operator-owned `project_assets` rows) and the reclassification input/result contracts.
 */
import type { DnsSource } from '../../domain.ts'

/**
 * Asset classification provenance (no schema column): a `project_assets` row is
 * **discovery-classified** — and therefore eligible for automated reclassification — only when it
 * carries classifier evidence (`dns_source`) AND its `source` is one of the automated classifier
 * writers below. Everything else (project seeds, Inventory → Add host, run `candidate` command,
 * worker suggestions without DNS evidence, and any row the operator re-classified via
 * `updateProjectAsset`) is operator-owned and is never silently flipped.
 *
 * Writers: `subdomain_discovery` / `phase0_ct_discovery` / `phase0_subdomain_discovery`
 * (`discovery/surface/subdomain-discovery.ts` `isDiscoveredSubdomainSource`) and passive DNS
 * import (`shared/passive-dns.ts` `parseDnsInventory` → `DNS export · <types>`). Drift between
 * these writers and this list is pinned by `tests/asset-reconcile-3p.test.ts`.
 */
const AUTOMATED_CLASSIFIER_SOURCES: ReadonlySet<string> = new Set([
  'subdomain_discovery',
  'phase0_ct_discovery',
  'phase0_subdomain_discovery',
])
const AUTOMATED_DNS_IMPORT_SOURCE_PREFIX = 'DNS export · '
/** Prefix stamped onto `source` when the operator explicitly re-classifies a discovery row. */
export const OPERATOR_CLASSIFIED_SOURCE_PREFIX = 'Operator classified · '

export function isDiscoveryClassifiedAsset(asset: {
  source: string
  dnsSource?: DnsSource | null
}): boolean {
  if (!asset.dnsSource) return false
  return (
    AUTOMATED_CLASSIFIER_SOURCES.has(asset.source) ||
    asset.source.startsWith(AUTOMATED_DNS_IMPORT_SOURCE_PREFIX)
  )
}

export function operatorClassifiedSource(source: string): string {
  if (source.startsWith(OPERATOR_CLASSIFIED_SOURCE_PREFIX)) return source
  return `${OPERATOR_CLASSIFIED_SOURCE_PREFIX}${source}`.slice(0, 160)
}

export function dnsSourceKey(value: DnsSource | null | undefined): string {
  if (!value) return ''
  return JSON.stringify({
    zone: value.zone,
    recordTypes: [...value.recordTypes].sort(),
    externalAliases: [...value.externalAliases].sort(),
  })
}

export interface AssetClassificationInput {
  thirdParty: boolean
  /** Short machine reason (e.g. `third_party_cname`); recorded on the `asset.reclassified` event. */
  thirdPartyReason?: string
  /** Fresh classifier evidence; `undefined` keeps the stored value. */
  dnsSource?: DnsSource | null
  classifierVersion?: string
}

export type AssetReclassificationResult =
  | {
      changed: false
      reason: 'not_found' | 'operator_owned' | 'unchanged'
      assetId?: string
      prevThirdParty?: boolean
    }
  | {
      changed: true
      assetId: string
      origin: string
      prevThirdParty: boolean
      nextThirdParty: boolean
      dnsSourceUpdated: boolean
      includeSubdomains: boolean
      removedFromDefaultScope: boolean
    }
