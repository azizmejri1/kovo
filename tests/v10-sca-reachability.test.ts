/**
 * V10-P1 — zero-FP SCA subpath reachability + true advisory severity (hermetic, <5s):
 *   1. an advisory naming a vulnerable subpath that production source never imports is `not_applicable`
 *      (0 actionable leads, 0 candidate routes) even when the root package is imported and routes exist;
 *   2. a production import of that subpath is `imported_subpath` and keeps the advisory's own severity;
 *   3. polyglot reachability (Python submodules, settings app registries) and advisory subpath extraction;
 *   4. generic HTTP-framework advisories are never bound to unrelated mounted routes;
 *   5. the corroborator propagates the advisory severity (never inflates `low` -> `high`) and keeps `low`
 *      advisories inventory-only; 6. dependency advisories carry zero Wave-2 boost.
 * Synthetic benign fixtures and test-only advisory IDs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  classifyScaReachability, extractVulnerableSubpaths, scanAndCorrelateAppSca,
  type ScaAdvisoryEntry, type ScaCorrelatedLead,
} from '../src/server/engine/sca-config-correlator.ts'
import {
  evaluateModernSaasCorroboration, normalizeScaAdvisorySeverity,
  type HostRecordedExchange, type HostScaLeadRecord, type ModernSaasCorroboratorHost,
} from '../src/server/verify/inline/modern-saas-corroborator.ts'
import { extractScaLeadsFromResults } from '../src/server/engine/corroborated-verify.ts'
import { rankWave2Candidates, WAVE2_BOOST_WEIGHTS, wave2BoostOf, wave2WhiteboxSignal, type Wave2CandidateInput } from '../src/server/engine/wave2-priority.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/engine/asset-triage.ts'

const put = (root: string, rel: string, content: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
function withRepo(fn: (root: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v10-sca-'))
    mkdirSync(join(root, '.git'))
    try { await fn(root) } finally { rmSync(root, { recursive: true, force: true }) }
  }
}

const SUBPATH_ADVISORY = 'CVE-2026-126359'
const subpathAdvisory = (severity: ScaAdvisoryEntry['severity']): ScaAdvisoryEntry => ({
  id: `test-subpath-${severity}`, ecosystem: 'npm', packageName: 'hono', cveIds: [SUBPATH_ADVISORY], severity, vulnClass: 'xss',
  title: 'Synthetic style-helper injection in hono/css (test fixture)', affected: [{ fixed: '4.6.5' }], requiredSurfaces: ['redirect'],
})

/** Single-app repo: root `hono` import, a redirect-issuing session route, and a test-only import of the vulnerable subpath. */
function honoRepo(root: string): void {
  put(root, 'package.json', json({ name: 'svc', dependencies: { hono: '4.6.0' } }))
  put(root, 'package-lock.json', json({ lockfileVersion: 3, packages: { '': { dependencies: { hono: '4.6.0' } }, 'node_modules/hono': { version: '4.6.0' } } }))
  put(root, 'src/index.ts', [
    "import { Hono } from 'hono'",
    'const app = new Hono()',
    "app.get('/api/auth/session', c => c.redirect('/login'))",
    'export default app',
    '',
  ].join('\n'))
  put(root, 'tests/theme.test.ts', "import { css } from 'hono/css'\nexport const t = css``\n")
  put(root, 'src/theme.stories.tsx', "import { css } from 'hono/css'\n")
  put(root, 'node_modules/hono/dist/css/index.js', "export * from 'hono/css'\n")
}

const leadFor = (leads: readonly ScaCorrelatedLead[]): ScaCorrelatedLead => {
  const lead = leads.find(l => l.cveIds.includes(SUBPATH_ADVISORY))
  assert.ok(lead, 'subpath advisory lead present')
  return lead
}

test('FP regression: unused vulnerable subpath -> not_applicable, zero actionable leads, never bound to the session route', withRepo(async root => {
  honoRepo(root)
  for (const severity of ['low', 'medium', 'critical'] as const) {
    const r = await scanAndCorrelateAppSca(root, { catalog: [subpathAdvisory(severity)], trivy: 'off' })
    const lead = leadFor(r.leads)
    assert.equal(lead.reachability, 'not_applicable', `${severity}: test/story/vendored imports never count as production reachability`)
    assert.deepEqual(lead.vulnerableSubpaths, ['hono/css'])
    assert.equal(lead.matchStrength, 'dependency_only')
    assert.equal(lead.severity, severity, 'advisory severity is reported verbatim, never inflated')
    assert.deepEqual(lead.candidateRoutes, [])
    assert.match(lead.verificationHint, /Not applicable/)
    assert.equal(r.counts.confirmed + r.counts.plausible, 0, `${severity}: zero actionable corroborated leads`)
  }
}))

test('positive: production import of the vulnerable subpath -> imported_subpath with the true advisory severity', withRepo(async root => {
  honoRepo(root)
  put(root, 'packages/ui/src/theme.ts', "import { css } from 'hono/css'\nexport const card = css`padding: 4px;`\n")
  const medium = leadFor((await scanAndCorrelateAppSca(root, { catalog: [subpathAdvisory('medium')], trivy: 'off' })).leads)
  assert.equal(medium.reachability, 'imported_subpath', 'monorepo package import outside the app root still counts')
  assert.equal(medium.severity, 'medium')
  assert.equal(medium.matchStrength, 'confirmed_config_match')
  assert.ok(medium.configEvidence.some(e => e.file === 'packages/ui/src/theme.ts' && e.line === 1), 'import site is cited as evidence')
  assert.deepEqual(medium.candidateRoutes.map(c => c.path), ['/api/auth/session'], 'only routes mounted in redirect-issuing handlers')

  const low = leadFor((await scanAndCorrelateAppSca(root, { catalog: [subpathAdvisory('low')], trivy: 'off' })).leads)
  assert.equal(low.reachability, 'imported_subpath')
  assert.equal(low.severity, 'low', 'reachable low advisory keeps its low rating')
  assert.equal(low.matchStrength, 'dependency_only', 'low-severity advisories stay inventory-only (no live probe budget)')
  assert.deepEqual(low.candidateRoutes, [])

  // Host lead extraction forwards the advisory's own severity (critical/high never collapse to the `medium` default).
  for (const severity of ['high', 'critical'] as const) {
    const res = await scanAndCorrelateAppSca(root, { catalog: [subpathAdvisory(severity)], trivy: 'off' })
    const hostLeads = extractScaLeadsFromResults([res]).filter(l => l.record.advisoryId === SUBPATH_ADVISORY)
    assert.ok(hostLeads.length > 0, `${severity}: host lead extracted`)
    for (const l of hostLeads) assert.equal(l.record.severity, severity, `${severity}: host lead keeps the true advisory severity`)
  }
}))

test('generic framework advisories are never bound to unrelated mounted routes (no any-route fallback)', withRepo(async root => {
  put(root, 'package.json', json({ name: 'svc', dependencies: { express: '4.18.0' } }))
  put(root, 'package-lock.json', json({ lockfileVersion: 3, packages: { '': {}, 'node_modules/express': { version: '4.18.0' } } }))
  put(root, 'src/server.ts', [
    "import express from 'express'",
    'const app = express()',
    "app.get('/api/auth/session', (_q, r) => r.json({}))",
    "app.post('/api/items', (_q, r) => r.json([]))",
    '',
  ].join('\n'))
  const catalog: ScaAdvisoryEntry[] = [
    { id: 'test-redirect', ecosystem: 'npm', packageName: 'express', cveIds: ['CVE-2099-7001'], severity: 'medium', vulnClass: 'open_redirect',
      title: 'Synthetic redirect helper advisory', affected: [{ fixed: '4.19.2' }], requiredSurfaces: ['redirect'] },
    { id: 'test-generic', ecosystem: 'npm', packageName: 'express', cveIds: ['CVE-2099-7002'], severity: 'high', vulnClass: 'dependency_vuln',
      title: 'Synthetic generic framework advisory', affected: [{ fixed: '4.19.2' }], requiredSurfaces: [] },
  ]
  const r = await scanAndCorrelateAppSca(root, { catalog, trivy: 'off' })
  assert.equal(r.leads.length, 2)
  for (const lead of r.leads) {
    assert.equal(lead.reachability, 'imported_root')
    assert.equal(lead.matchStrength, 'dependency_only', `${lead.advisoryId}: no config-proven surface -> inventory-only`)
    assert.deepEqual(lead.candidateRoutes, [])
  }
}))

test('polyglot: Python submodule imports and settings app registries decide reachability', withRepo(async root => {
  const catalog: ScaAdvisoryEntry[] = [{
    id: 'test-py-admin', ecosystem: 'pypi', packageName: 'django', cveIds: ['CVE-2099-7101'], severity: 'high', vulnClass: 'access_control',
    title: 'Synthetic changelist filter flaw in django.contrib.admin', affected: [{ fixed: '4.2.9' }], requiredSurfaces: [],
  }]
  put(root, 'requirements.txt', 'Django==4.2.0\n')
  put(root, 'app/views.py', 'from django.http import JsonResponse\n')
  put(root, 'tests/test_admin.py', 'from django.contrib.admin import site\n')
  const unused = (await scanAndCorrelateAppSca(root, { catalog, trivy: 'off' })).leads[0]
  assert.equal(unused?.reachability, 'not_applicable', 'root import + test-only submodule import is not reachability')
  assert.deepEqual(unused?.vulnerableSubpaths, ['django.contrib.admin'])

  put(root, 'app/admin.py', 'from django.contrib import admin\nadmin.site.register(object)\n')
  assert.equal((await scanAndCorrelateAppSca(root, { catalog, trivy: 'off' })).leads[0]?.reachability, 'imported_subpath')

  rmSync(join(root, 'app/admin.py'))
  put(root, 'app/settings.py', "INSTALLED_APPS = [\n    'django.contrib.admin',\n    'django.contrib.auth',\n]\n")
  assert.equal((await scanAndCorrelateAppSca(root, { catalog, trivy: 'off' })).leads[0]?.reachability, 'imported_subpath', 'settings registry string')
}))

test('advisory subpath extraction and classification are polyglot and prose-safe', () => {
  assert.deepEqual(extractVulnerableSubpaths('npm', 'next', 'Image optimizer flaw in next/image when remotePatterns is broad'), ['next/image'])
  assert.deepEqual(extractVulnerableSubpaths('npm', 'express', 'Bug in express/lib/router and see github.com/expressjs/express/issues'), [], 'internal paths + URLs ignored')
  assert.deepEqual(extractVulnerableSubpaths('npm', '@scope/kit', 'Flaw in @scope/kit/server.'), ['@scope/kit/server'])
  assert.deepEqual(extractVulnerableSubpaths('pypi', 'pyjwt', 'See jwt.io; jwt.decode() accepts weak keys'), [], 'hostnames and callables stay root-reachable')
  assert.deepEqual(extractVulnerableSubpaths('go', 'github.com/gin-gonic/gin', 'Binding flaw in github.com/gin-gonic/gin/binding'), ['github.com/gin-gonic/gin/binding'])
  assert.deepEqual(extractVulnerableSubpaths('rubygems', 'actionpack', 'Flaw in actionpack/lib/action_dispatch/http/mime'), ['action_dispatch/http/mime'])

  const goIndex = { specs: new Map([['github.com/gin-gonic/gin/binding', { file: 'cmd/api/main.go', line: 4 }]]), truncated: false }
  const goRec = { ecosystem: 'go' as const, packageName: 'github.com/gin-gonic/gin', title: 'Flaw in github.com/gin-gonic/gin/binding' }
  assert.equal(classifyScaReachability(goRec, goIndex).tier, 'imported_subpath')
  assert.equal(classifyScaReachability(goRec, { specs: new Map(), truncated: false }).tier, 'not_applicable')
  assert.equal(classifyScaReachability(goRec, { specs: new Map(), truncated: true }).tier, 'declared_only', 'an incomplete index never proves absence')
  assert.equal(classifyScaReachability({ ...goRec, title: 'Generic router flaw' }, { specs: new Map(), truncated: false }).tier, 'declared_only')
})

// ---------------------------------------------------------------------------------------------------------
// Corroborator: true advisory severity, low stays inventory-only
// ---------------------------------------------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:48123'
const NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)
const exchange = (exchangeId: string, pathAndQuery: string, status: number, body: string, mediaType: string): HostRecordedExchange => ({
  exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery, status, mediaType, requestHeaders: {}, responseHeaders: { 'content-type': mediaType },
  responseBody: body, timestampMs: NOW_MS - 1_000, personaPrivilege: 'anon', actor: 'anon', personaHandle: 'anon',
})
const scaLead = (severity?: string): HostScaLeadRecord => ({
  advisoryId: SUBPATH_ADVISORY, packageName: 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0',
  vulnerableRange: { introduced: '1.0.0', fixed: '1.5.0' }, lockfilePath: 'package-lock.json', isDevOnly: false,
  configStatus: 'confirmed_config_match', configFile: 'src/feature-config.ts', matchedSymbolOrDirective: 'widget feature enabled',
  expectedRoutePattern: '/api/widgets/export', expectedMethod: 'POST', ...(severity !== undefined ? { severity } : {}),
})
const host = (lead: HostScaLeadRecord): ModernSaasCorroboratorHost => {
  const exchanges = [exchange('x-live', '/api/widgets/export', 200, '{"ok":true}', 'application/json'), exchange('x-neg', '/api/widgets/zz-missing', 404, 'Not Found', 'text/plain')]
  return {
    inScopeOrigins: [ORIGIN], now: () => NOW_MS, loadExchange: id => exchanges.find(e => e.exchangeId === id) ?? null,
    resolveScaLead: () => lead, resolveSignedUrlHandler: () => null,
  }
}
const scaReq = { kind: 'sca_corroborated_cve' as const, advisoryId: SUBPATH_ADVISORY, packageName: 'widget-kit', liveExchangeId: 'x-live', negativeControlExchangeId: 'x-neg' }

test('severity normalization never inflates: low stays low, moderate/unknown/absent -> medium', () => {
  assert.equal(normalizeScaAdvisorySeverity('low'), 'low')
  assert.equal(normalizeScaAdvisorySeverity('LOW '), 'low')
  assert.equal(normalizeScaAdvisorySeverity('moderate'), 'medium')
  assert.equal(normalizeScaAdvisorySeverity('unknown'), 'medium')
  assert.equal(normalizeScaAdvisorySeverity(undefined), 'medium')
  assert.equal(normalizeScaAdvisorySeverity('critical'), 'critical')
  assert.equal(normalizeScaAdvisorySeverity('high'), 'high')
})

test('corroborator: reachable low advisory is never inflated to high and never live-verified', () => {
  const out = evaluateModernSaasCorroboration(host(scaLead('low')), scaReq)
  assert.equal(out.confirmed, false)
  assert.equal(out.severity, 'low')
  assert.equal(out.findingOrigin, 'sca_inventory')
  assert.equal(out.verdict.rejectedBy, 'sca_low_severity_inventory_only')
  assert.equal(out.receiptRow, undefined)
})

test('corroborator: actionable advisories carry their own severity on every outcome path', () => {
  for (const [label, expected] of [['critical', 'critical'], ['high', 'high'], ['moderate', 'medium'], [undefined, 'medium']] as const) {
    const out = evaluateModernSaasCorroboration(host(scaLead(label)), scaReq)
    assert.equal(out.confirmed, true, `${label ?? 'absent'}: ${out.verdict.reason}`)
    assert.equal(out.severity, expected, `${label ?? 'absent'} -> ${expected}`)
    assert.equal(out.findingOrigin, 'sca_inventory')
    assert.ok(out.receiptRow)
  }
  const missing = evaluateModernSaasCorroboration({ ...host(scaLead('high')), resolveScaLead: () => null }, scaReq)
  assert.equal(missing.verdict.rejectedBy, 'host_sca_lead_not_found')
  assert.equal(missing.severity, 'medium', 'no lead -> conservative default, never a hardcoded high')
})

// ---------------------------------------------------------------------------------------------------------
// Wave 2: dependency advisories never outrank or starve behavioral leads
// ---------------------------------------------------------------------------------------------------------
const LIVE = 'https://api.example.test'
const hyp = (id: string, leadSignal: CodeAuditHypothesis['leadSignal']): CodeAuditHypothesis => ({
  id, origin: LIVE, method: 'POST', pathTemplate: '/api/x', assetKey: 'identity_access', category: 'identity_access', priority: 90, summary: id, leadSignal,
})
const card = (assetId: string, hyps: readonly CodeAuditHypothesis[]): CrownJewelAsset => ({
  assetId, category: 'identity_access', title: assetId, origins: [LIVE], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [],
  codeAuditHypotheses: [...hyps], asymmetryCount: 0, score: 1,
})
const cand = (asset: CrownJewelAsset, idx: number, score = 0): Wave2CandidateInput => ({
  asset, idx, score, wave2Slices: 0, scoreAtLastSlice: 0, touchedOrigins: new Set(), authBoundaryResponses: 0,
})

test('Wave 2: confirmed SCA leads weigh zero; behavioral leads keep the slots', () => {
  assert.equal(WAVE2_BOOST_WEIGHTS.scaConfirmed, 0)
  const scaHeavy = card('asset_sca', [hyp('s1', 'confirmed_config_match'), hyp('s2', 'confirmed_config_match'), hyp('s3', 'confirmed_config_match')])
  const behavioral = card('asset_behavioral', [hyp('b1', 'high_sibling_diff')])
  const sig = wave2WhiteboxSignal(scaHeavy, new Map(), 0)
  assert.equal(sig.scaConfirmed, 3, 'still counted for telemetry')
  assert.equal(wave2BoostOf(sig), 0)
  const opts = { edgeProtected: new Set<string>(), nextActionsByOrigin: new Map<string, number>(), maxPicks: 1 }
  assert.deepEqual(rankWave2Candidates([cand(scaHeavy, 0), cand(behavioral, 1)], opts).map(p => p.asset.assetId), ['asset_behavioral'])
  assert.deepEqual(rankWave2Candidates([cand(scaHeavy, 0, 2), cand(behavioral, 1, 2)], opts).map(p => p.asset.assetId), ['asset_behavioral'],
    'equal dynamic signal: the behavioral card wins the single slot')
})
