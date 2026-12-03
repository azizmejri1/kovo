import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { Store } from '../src/server/store.ts'
import {
  apexDomainOfHost,
  applyDiscoveredSubdomainsToRun,
  classifyThirdPartyCname,
  CLERK_FRONTEND_API_VENDOR,
  discoverSubdomainsForOrigins,
  extractCtCandidates,
  extractDiscoverableApex,
  THIRD_PARTY_SAAS_CNAME_SUFFIXES,
  type SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'

function tempStore(prefix: string): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  return { dir, store: new Store(dir) }
}

test('local-lab, localhost, IP literals, and internal suffixes skip with zero network calls; public HTTP and non-443 origins stay discoverable', async () => {
  let fetchCalls = 0
  let dnsCalls = 0
  const stubFetch: typeof fetch = async () => {
    fetchCalls += 1
    return new Response('[]', { status: 200 })
  }
  const stubDns: SubdomainDnsResolver = async () => {
    dnsCalls += 1
    return { cnames: [], addresses: ['93.184.216.34'] }
  }

  const skippedInputs = [
    'http://localhost:3000',
    'https://localhost',
    'http://127.0.0.1:4101',
    'https://127.0.0.1',
    'https://[::1]',
    'https://10.0.0.15',
    'https://shopflow.local',
    'https://api.service.internal',
    'https://app.acme.test',
    'https://staging.acme.invalid',
  ]

  for (const origin of skippedInputs) {
    assert.equal(extractDiscoverableApex(origin), null, `expected ${origin} to be skipped`)
  }
  assert.equal(extractDiscoverableApex('https://app.example.com'), 'example.com')
  // Public http:// and explicit non-443 origins are preserved by design (see
  // tests/wavea-psl-subdomain.test.ts "non-443 staging ports and http scheme").
  assert.equal(extractDiscoverableApex('http://example.com'), 'example.com')
  assert.equal(extractDiscoverableApex('https://example.com:8443'), 'example.com')
  assert.equal(extractDiscoverableApex('https://app.acme.co.uk'), 'acme.co.uk')
  assert.equal(apexDomainOfHost('api.shop.example.com'), 'example.com')

  const result = await discoverSubdomainsForOrigins(skippedInputs, {
    fetchImpl: stubFetch,
    dnsResolver: stubDns,
  })
  assert.equal(fetchCalls, 0)
  assert.equal(dnsCalls, 0)
  assert.deepEqual(result.queriedApexes, [])
  assert.deepEqual(result.discovered, [])
  assert.equal(result.skippedOrigins.length, skippedInputs.length)
})

test('CT candidate parsing normalizes wildcards, dedupes, includes www, filters invalid/foreign hosts, and caps at 40', () => {
  const entries = [
    { name_value: '*.api.acme.example\napi.acme.example\nAPP.ACME.EXAMPLE.', common_name: 'auth.acme.example' },
    { name_value: 'evil.otherdomain.example\nnot a host\nuser@acme.example\nacme.example' },
    ...Array.from({ length: 80 }, (_, i) => ({
      name_value: `svc-${String(i + 1).padStart(3, '0')}.acme.example`,
    })),
  ]

  const excluded = new Set(['acme.example'])
  const candidates = extractCtCandidates(entries, 'acme.example', excluded, 40)

  assert.equal(candidates.length, 40)
  assert.equal(new Set(candidates).size, 40)
  assert.ok(candidates.includes('www.acme.example'))
  assert.ok(candidates.includes('api.acme.example'))
  assert.ok(candidates.includes('app.acme.example'))
  assert.ok(candidates.includes('auth.acme.example'))
  assert.equal(candidates.some(h => h.includes('*') || h.includes('@') || !h.endsWith('.acme.example')), false)
  assert.equal(candidates.includes('acme.example'), false)
})

test('classifyThirdPartyCname flags managed vendor SaaS CNAMEs while keeping first-party hosting/CDN CNAMEs first-party', () => {
  // Every curated managed vendor SaaS suffix must classify as thirdParty: true
  for (const suffix of THIRD_PARTY_SAAS_CNAME_SUFFIXES) {
    const exact = classifyThirdPartyCname([suffix])
    assert.equal(exact.thirdParty, true, `expected ${suffix} to be third-party`)
    assert.equal(exact.matchedVendor, suffix)

    const nested = classifyThirdPartyCname([`customer-123.${suffix}.`])
    assert.equal(nested.thirdParty, true, `expected customer-123.${suffix} to be third-party`)
    assert.equal(nested.matchedVendor, suffix)
    assert.equal(nested.cnameTarget, `customer-123.${suffix}`)
  }

  // First-party PaaS / CDN hosting CNAMEs must remain thirdParty: false
  const firstPartyCnames = [
    'cname.vercel-dns.com',
    'my-app.vercel.app',
    'd111111abcdef8.cloudfront.net',
    'acme-api.onrender.com',
    'acme-web.fly.dev',
    'acme-prod.netlify.app',
    'dualstack.a.sni.global.fastly.net',
    'example.com.cdn.cloudflare.net',
    'acme-api.us-east-1.elb.amazonaws.com',
    'acme-portal.azurewebsites.net',
    'acme-svc-abc-uc.a.run.app',
  ]
  for (const cname of firstPartyCnames) {
    const res = classifyThirdPartyCname([cname])
    assert.equal(res.thirdParty, false, `expected first-party PaaS/CDN ${cname} to stay thirdParty: false`)
    assert.equal(res.matchedVendor, null)
    assert.equal(res.cnameTarget, cname)
  }
})

test('numbered Vercel per-project DNS apexes (*.vercel-dns-NNN.com) stay first-party; look-alike apexes do not', () => {
  for (const cname of ['05a3dddf27bd1086.vercel-dns-016.com', 'cname.vercel-dns-017.com.', 'abc.vercel-dns.com']) {
    const res = classifyThirdPartyCname([cname], 'api.dyad-like.example')
    assert.equal(res.thirdParty, false, `expected Vercel ${cname} to stay first-party`)
    assert.equal(res.matchedVendor, null)
  }
  for (const cname of ['x.vercel-dns-evil.com', 'x.myvercel-dns-016.com', 'x.vercel-dns-016.net']) {
    assert.equal(classifyThirdPartyCname([cname], 'api.dyad-like.example').thirdParty, true, `${cname} is not Vercel`)
  }

  // The broker's dangling-CNAME provider table must recognize the same numbered Vercel apexes.
  const brokerSrc = readFileSync(resolve(import.meta.dirname, '..', 'src/server/boundary/transport/broker.ts'), 'utf8')
  const literal = /provider: 'Vercel', cname: \/(.+)\/i \}/.exec(brokerSrc)
  assert.ok(literal, 'expected the Vercel dangling-CNAME signature in broker.ts')
  const vercelRe = new RegExp(literal[1]!, 'i')
  assert.equal(vercelRe.test('05a3dddf27bd1086.vercel-dns-016.com'), true)
  assert.equal(vercelRe.test('cname.vercel-dns.com.'), true)
  assert.equal(vercelRe.test('x.vercel-dns-evil.com'), false)
})

test('Clerk auth proxies classify third-party: *.clerk.services CNAMEs and Cloudflare-flattened clerk.<apex>', () => {
  const services = classifyThirdPartyCname(['accounts.clerk.services'], 'accounts.dyad-like.example')
  assert.equal(services.thirdParty, true)
  assert.equal(services.matchedVendor, 'clerk.services')
  assert.equal(classifyThirdPartyCname(['frontend-api.clerk.services.'], 'clerk.dyad-like.example').thirdParty, true)
  assert.equal(classifyThirdPartyCname(['x.clerk.accounts.dev'], 'auth.dyad-like.example').thirdParty, true)

  // Proxied FAPI host: resolver sees no CNAME, the `clerk.<registrable apex>` label is the signal.
  for (const host of ['clerk.dyad-like.example', 'clerk.acme.co.uk']) {
    const res = classifyThirdPartyCname([], host)
    assert.equal(res.thirdParty, true, `${host} is a Clerk Frontend API proxy`)
    assert.equal(res.matchedVendor, CLERK_FRONTEND_API_VENDOR)
    assert.equal(res.externalCname, false)
  }

  // Conservative: generic auth labels and nested `clerk.` labels are never inferred third-party.
  for (const host of ['login.dyad-like.example', 'accounts.dyad-like.example', 'clerk.api.dyad-like.example', 'myclerk.dyad-like.example']) {
    assert.equal(classifyThirdPartyCname([], host).thirdParty, false, `${host} must stay first-party`)
  }
  assert.equal(classifyThirdPartyCname([]).thirdParty, false)
})

test('discoverSubdomainsForOrigins tags numbered-Vercel apps first-party and Clerk proxies third-party', async () => {
  const stubFetch: typeof fetch = async () => new Response('[]', { status: 200 })
  const dnsTable: Record<string, { cnames: string[]; addresses: string[] }> = {
    'api.dyad-like.example': { cnames: ['05a3dddf27bd1086.vercel-dns-016.com'], addresses: ['216.198.79.1'] },
    'hub.dyad-like.example': { cnames: ['9f1c2d3e4b5a6978.vercel-dns-017.com'], addresses: ['216.198.79.65'] },
    'clerk.dyad-like.example': { cnames: [], addresses: ['104.18.1.1'] },
    'accounts.dyad-like.example': { cnames: ['accounts.clerk.services'], addresses: ['104.18.2.2'] },
  }
  const stubDns: SubdomainDnsResolver = async host => dnsTable[host] ?? { cnames: [], addresses: [] }
  const res = await discoverSubdomainsForOrigins(['https://dyad-like.example'], {
    fetchImpl: stubFetch,
    dnsResolver: stubDns,
    retryDelayMs: 0,
  })
  const byHost = new Map(res.discovered.map(d => [d.hostname, d]))
  assert.equal(byHost.get('api.dyad-like.example')?.thirdParty, false)
  assert.equal(byHost.get('hub.dyad-like.example')?.thirdParty, false)
  assert.equal(byHost.get('clerk.dyad-like.example')?.thirdParty, true)
  assert.equal(byHost.get('clerk.dyad-like.example')?.thirdPartyVendor, CLERK_FRONTEND_API_VENDOR)
  assert.equal(byHost.get('accounts.dyad-like.example')?.thirdParty, true)
  assert.equal(byHost.get('accounts.dyad-like.example')?.thirdPartyVendor, 'clerk.services')
})

test('discoverSubdomainsForOrigins degrades gracefully on crt.sh 429/5xx and resolves live DNS with CNAME classification', async () => {
  const stubFetch429: typeof fetch = async () => new Response('Rate limited', { status: 429 })
  const stubDns: SubdomainDnsResolver = async host => {
    if (host === 'www.acme.example') return { cnames: ['cname.vercel-dns.com'], addresses: ['76.76.21.21'] }
    return { cnames: [], addresses: [] }
  }

  const degraded = await discoverSubdomainsForOrigins(['https://acme.example'], {
    fetchImpl: stubFetch429,
    dnsResolver: stubDns,
  })
  assert.deepEqual(degraded.queriedApexes, ['acme.example'])
  assert.equal(degraded.warnings.length, 1)
  assert.ok(degraded.warnings[0]!.includes('429'))
  assert.equal(degraded.discovered.length, 1)
  assert.equal(degraded.discovered[0]!.origin, 'https://www.acme.example')
  assert.equal(degraded.discovered[0]!.thirdParty, false)
})

test('wildcard *.domain opt-in auto-admits first-party subdomains while keeping third-party CNAMEs unapproved candidates', async () => {
  const { dir, store } = tempStore('kovo-sub-wildcard-')
  try {
    const proj = store.createProject({
      requestId: randomUUID(),
      name: 'Wildcard SaaS',
      seeds: ['https://acme.example'],
      environment: 'public',
      includeSubdomains: true,
    })

    // Seed asset must have includeSubdomains persisted as true
    const detail = store.projectDetail(proj.id)
    assert.equal(detail.assets.length, 1)
    assert.equal(detail.assets[0]!.includeSubdomains, true)

    const created = store.createRun({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess acme.example and subdomains',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const reviewRun = store.run(created.id)
    const seedCand = reviewRun.candidates.find(c => c.origin === 'https://acme.example')!
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [seedCand.id],
      expectedScopeRevision: reviewRun.scopeRevision,
      consent: true,
      saveProject: false,
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
    })

    const ctPayload = [
      { name_value: 'api.acme.example\napp.acme.example\ndocs.acme.example\nshop.acme.example\ndead.acme.example' },
    ]
    const stubFetch: typeof fetch = async () => new Response(JSON.stringify(ctPayload), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })
    const stubDns: SubdomainDnsResolver = async host => {
      switch (host) {
        case 'api.acme.example': return { cnames: ['acme-api.onrender.com'], addresses: ['216.24.57.1'] }
        case 'app.acme.example': return { cnames: ['cname.vercel-dns.com'], addresses: ['76.76.21.21'] }
        case 'www.acme.example': return { cnames: [], addresses: ['93.184.216.34'] }
        case 'docs.acme.example': return { cnames: ['hosting.gitbook.io'], addresses: ['104.18.0.1'] }
        case 'shop.acme.example': return { cnames: ['shops.myshopify.com'], addresses: ['23.227.38.74'] }
        default: return { cnames: [], addresses: [] } // NXDOMAIN / dead
      }
    }

    const approvedOrigins = new Set(['https://acme.example'])
    const discovered = await discoverSubdomainsForOrigins([...approvedOrigins], {
      fetchImpl: stubFetch,
      dnsResolver: stubDns,
    })
    const applied = applyDiscoveredSubdomainsToRun(store, created.id, discovered, approvedOrigins)

    // First-party live subdomains (including PaaS/CDN CNAMEs) are auto-admitted
    assert.deepEqual([...applied.admittedOrigins].sort(), [
      'https://api.acme.example',
      'https://app.acme.example',
      'https://www.acme.example',
    ])
    for (const origin of applied.admittedOrigins) {
      assert.equal(approvedOrigins.has(origin), true)
    }

    // Third-party SaaS CNAMEs stay UNAPPROVED candidates with externalAliases recorded
    assert.deepEqual([...applied.thirdPartyOrigins].sort(), [
      'https://docs.acme.example',
      'https://shop.acme.example',
    ])
    assert.equal(approvedOrigins.has('https://docs.acme.example'), false)
    assert.equal(approvedOrigins.has('https://shop.acme.example'), false)

    const updatedRun = store.run(created.id)
    const approvedOriginSet = new Set(
      updatedRun.candidates.filter(c => updatedRun.approved.includes(c.id)).map(c => c.origin),
    )
    assert.equal(approvedOriginSet.has('https://api.acme.example'), true)
    assert.equal(approvedOriginSet.has('https://app.acme.example'), true)
    assert.equal(approvedOriginSet.has('https://docs.acme.example'), false)
    assert.equal(approvedOriginSet.has('https://shop.acme.example'), false)

    const docsCand = updatedRun.candidates.find(c => c.origin === 'https://docs.acme.example')
    assert.ok(docsCand)
    assert.equal(docsCand.thirdParty, true)
    assert.equal(docsCand.source, 'phase0_ct_discovery')
    assert.deepEqual(docsCand.dnsSource?.externalAliases, ['hosting.gitbook.io'])

    // Project assets persist the CNAME metadata and allow explicit operator approval later
    const postAssets = store.projectDetail(proj.id).assets
    const docsAsset = postAssets.find(a => a.origin === 'https://docs.acme.example')
    assert.ok(docsAsset)
    assert.equal(docsAsset.thirdParty, true)
    assert.equal(store.project(proj.id).defaultScope.includes('https://docs.acme.example'), false)

    const approvedRes = store.updateProjectAssetScope({
      requestId: randomUUID(),
      projectId: proj.id,
      assetId: docsAsset.id,
      approveInDefaultScope: true,
    })
    assert.equal(approvedRes.approvedInDefaultScope, true)
    assert.equal(store.project(proj.id).defaultScope.includes('https://docs.acme.example'), true)

    // phase0.subdomains_discovered event emitted with structured counts
    const subEvent = store.client
      .prepare('SELECT kind, detail FROM events WHERE run_id = ? AND kind = ?')
      .get(created.id, 'phase0.subdomains_discovered') as { kind: string; detail: string | null } | undefined
    assert.ok(subEvent)
    const data = JSON.parse(subEvent.detail ?? '{}') as Record<string, unknown>
    assert.equal(data.admittedCount, 3)
    assert.equal(data.thirdPartyCount, 2)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('strict single-host mode (includeSubdomains: false) keeps discovered subdomains as unapproved candidates only', async () => {
  const { dir, store } = tempStore('kovo-sub-strict-')
  try {
    const proj = store.createProject({
      requestId: randomUUID(),
      name: 'Strict Host',
      seeds: ['https://strict.example'],
      environment: 'public',
    })
    assert.equal(store.projectDetail(proj.id).assets[0]!.includeSubdomains, false)

    const created = store.createRun({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess strict.example only',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const reviewRun = store.run(created.id)
    const seedCand = reviewRun.candidates[0]!
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [seedCand.id],
      expectedScopeRevision: reviewRun.scopeRevision,
      consent: true,
      saveProject: false,
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
    })

    const stubFetch: typeof fetch = async () => new Response(JSON.stringify([
      { name_value: 'api.strict.example' },
    ]), { status: 200, headers: { 'content-type': 'application/json' } })
    const stubDns: SubdomainDnsResolver = async host => ({
      cnames: [],
      addresses: host.endsWith('.strict.example') ? ['93.184.216.34'] : [],
    })

    const approvedOrigins = new Set(['https://strict.example'])
    const discovered = await discoverSubdomainsForOrigins([...approvedOrigins], {
      fetchImpl: stubFetch,
      dnsResolver: stubDns,
    })
    const applied = applyDiscoveredSubdomainsToRun(store, created.id, discovered, approvedOrigins)

    // Zero auto-admissions in strict single-host mode
    assert.deepEqual(applied.admittedOrigins, [])
    assert.equal(approvedOrigins.size, 1)
    assert.ok(applied.candidateOrigins.includes('https://api.strict.example'))

    const updatedRun = store.run(created.id)
    assert.equal(updatedRun.approved.length, 1)
    assert.ok(updatedRun.candidates.some(c => c.origin === 'https://api.strict.example'))
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
