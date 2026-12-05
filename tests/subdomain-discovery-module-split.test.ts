import assert from 'node:assert/strict'
import test from 'node:test'
import * as facade from '../src/server/discovery/surface/subdomain-discovery.ts'
import * as apply from '../src/server/discovery/surface/subdomain-discovery-apply.ts'
import * as candidates from '../src/server/discovery/surface/subdomain-discovery-candidates.ts'
import * as hosts from '../src/server/discovery/surface/subdomain-discovery-hosts.ts'
import {
  discoverSubdomainsForOrigins,
  type DiscoveredSubdomain,
  type DnsLookupResult,
  type SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'

const FACADE_VALUE_EXPORTS = [
  'CLERK_FRONTEND_API_VENDOR',
  'COMMON_SUBDOMAIN_PREFIXES',
  'THIRD_PARTY_SAAS_CNAME_SUFFIXES',
  'apexDomainOfHost',
  'applyDiscoveredSubdomainsToRun',
  'autoAdmitAnchorForOrigin',
  'classifyThirdPartyCname',
  'collapseSprawlCandidates',
  'defaultSubdomainDnsResolver',
  'discoverSubdomainsForOrigins',
  'extractCertspotterCandidates',
  'extractCtCandidates',
  'extractDiscoverableApex',
  'extractHackerTargetCandidates',
  'formatSubdomainOrigin',
  'icannRegistrableDomain',
  'isDiscoveredSubdomainSource',
  'isMultiTenantPublicSuffix',
  'isMultiTenantSaasHost',
  'isMultiTenantSaasOrigin',
  'isPublicDiscoverableOrigin',
  'isSharedPaasHost',
  'isSharedPaasOrigin',
  'matchesAutoAdmitAnchor',
  'rankDiscoveredAssets',
  'rankScopeAssets',
  'registrableApex',
  'runDiscoverySubdomainsForRun',
]

const json = (body: unknown) =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })

function dnsFrom(live: Record<string, DnsLookupResult>, seen: string[] = []): SubdomainDnsResolver {
  return async host => {
    seen.push(host)
    return live[host] ?? { cnames: [], addresses: [] }
  }
}

test('facade keeps the exact runtime export surface and re-exports sub-module bindings by identity', () => {
  assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  assert.equal(facade.classifyThirdPartyCname, hosts.classifyThirdPartyCname)
  assert.equal(facade.COMMON_SUBDOMAIN_PREFIXES, hosts.COMMON_SUBDOMAIN_PREFIXES)
  assert.equal(facade.formatSubdomainOrigin, hosts.formatSubdomainOrigin)
  assert.equal(facade.collapseSprawlCandidates, candidates.collapseSprawlCandidates)
  assert.equal(facade.applyDiscoveredSubdomainsToRun, apply.applyDiscoveredSubdomainsToRun)
  assert.equal(facade.rankDiscoveredAssets, facade.rankScopeAssets)
})

test('multi-apex pass keeps per-apex source state isolated and streams every host exactly once', async () => {
  const fetchFn: typeof fetch = async input => {
    const url = String(input)
    if (url.includes('crt.sh') && url.includes('split-alpha.example')) {
      return json([{ name_value: 'api.split-alpha.example\nwww.split-alpha.example' }])
    }
    if (url.includes('certspotter.com') && url.includes('split-beta.example')) {
      return json([{ dns_names: ['portal.split-beta.example', 'dead.split-beta.example'] }])
    }
    if (url.includes('hackertarget.com') && url.includes('split-alpha.example')) {
      throw new Error('hostsearch socket reset')
    }
    if (url.includes('hackertarget.com')) return new Response('', { status: 200 })
    return json([])
  }
  const live: Record<string, DnsLookupResult> = {
    'api.split-alpha.example': { cnames: [], addresses: ['203.0.113.10'] },
    'www.split-alpha.example': { cnames: [], addresses: ['203.0.113.11'] },
    'portal.split-beta.example': { cnames: ['tenant.zendesk.com'], addresses: ['203.0.113.12'] },
  }
  const batches: DiscoveredSubdomain[][] = []
  const res = await discoverSubdomainsForOrigins(
    ['https://split-alpha.example', 'https://split-beta.example:8443'],
    {
      fetchImpl: fetchFn,
      dnsResolver: dnsFrom(live),
      wildcardProbeLabel: 'kovo-split-probe',
      retryDelayMs: 0,
      onBatch: batch => batches.push(batch),
    },
  )

  assert.deepEqual(res.queriedApexes, ['split-alpha.example', 'split-beta.example'])
  assert.deepEqual(res.wildcardApexes, [])
  assert.deepEqual(res.discovered.map(d => [d.origin, d.apexDomain, d.parentOrigin]).sort(), [
    ['https://api.split-alpha.example', 'split-alpha.example', 'https://split-alpha.example'],
    [
      'https://portal.split-beta.example:8443',
      'split-beta.example',
      'https://split-beta.example:8443',
    ],
    ['https://www.split-alpha.example', 'split-alpha.example', 'https://split-alpha.example'],
  ])
  const byHost = new Map(res.discovered.map(d => [d.hostname, d]))
  assert.deepEqual([...(byHost.get('www.split-alpha.example')?.sources ?? [])].sort(), [
    'crt.sh',
    'dns_sweep',
  ])
  assert.deepEqual([...(byHost.get('api.split-alpha.example')?.sources ?? [])].sort(), [
    'crt.sh',
    'dns_sweep',
  ])
  assert.deepEqual([...(byHost.get('portal.split-beta.example')?.sources ?? [])].sort(), [
    'certspotter',
    'dns_sweep',
  ])
  assert.equal(byHost.get('portal.split-beta.example')?.thirdParty, true)
  assert.equal(byHost.get('portal.split-beta.example')?.thirdPartyVendor, 'zendesk.com')

  assert.equal(res.warnings.length, 1)
  assert.match(
    res.warnings[0]!,
    /^Passive subdomain discovery issues for split-alpha\.example: hackertarget lookup failed: /,
  )

  const streamed = batches
    .flat()
    .map(d => d.origin)
    .sort()
  assert.deepEqual(
    streamed,
    res.discovered.map(d => d.origin).sort(),
    'every host streams through onBatch exactly once',
  )
})

test('wildcard apex skips the prefix sweep and flags wildcard-equivalent CT hosts', async () => {
  const wildcardDns: DnsLookupResult = { cnames: [], addresses: ['198.51.100.7'] }
  const live: Record<string, DnsLookupResult> = {
    'kovo-split-wild.split-wild.example': wildcardDns,
    'echo.split-wild.example': wildcardDns,
    'real.split-wild.example': { cnames: [], addresses: ['198.51.100.8'] },
  }
  const seen: string[] = []
  const fetchFn: typeof fetch = async input =>
    String(input).includes('crt.sh')
      ? json([
          { name_value: 'echo.split-wild.example' },
          { common_name: 'real.split-wild.example' },
        ])
      : String(input).includes('hackertarget')
        ? new Response('', { status: 200 })
        : json([])
  const res = await discoverSubdomainsForOrigins(['https://split-wild.example'], {
    fetchImpl: fetchFn,
    dnsResolver: dnsFrom(live, seen),
    wildcardProbeLabel: 'kovo-split-wild',
    retryDelayMs: 0,
  })
  assert.deepEqual(res.wildcardApexes, ['split-wild.example'])
  const sweepPrefixLookups = seen.filter(
    h => h === 'status.split-wild.example' || h === 'mail.split-wild.example',
  )
  assert.deepEqual(sweepPrefixLookups, [], 'wildcard apex never runs the common-prefix sweep')
  const byHost = new Map(res.discovered.map(d => [d.hostname, d]))
  assert.equal(byHost.get('echo.split-wild.example')?.wildcardOnly, true)
  assert.equal(byHost.get('real.split-wild.example')?.wildcardOnly, undefined)
})

test('local apex under allowLocal runs the DNS sweep only and honours maxCandidates', async () => {
  let fetchCalls = 0
  const fetchFn: typeof fetch = async () => {
    fetchCalls += 1
    return json([])
  }
  const live: Record<string, DnsLookupResult> = {}
  for (const prefix of ['api', 'app', 'admin', 'docs']) {
    live[`${prefix}.split-lab.internal`] = { cnames: [], addresses: ['10.0.0.5'] }
  }
  const res = await discoverSubdomainsForOrigins(['http://split-lab.internal:8080'], {
    fetchImpl: fetchFn,
    dnsResolver: dnsFrom(live),
    wildcardProbeLabel: 'kovo-split-local',
    allowLocal: true,
    maxCandidates: 2,
  })
  assert.equal(fetchCalls, 0, 'local apexes never reach public CT/OSINT sources')
  assert.deepEqual(res.queriedApexes, ['split-lab.internal'])
  assert.equal(res.discovered.length, 2)
  for (const d of res.discovered) {
    assert.equal(d.origin, `http://${d.hostname}:8080`)
    assert.deepEqual(d.sources, ['dns_sweep'])
  }
})
