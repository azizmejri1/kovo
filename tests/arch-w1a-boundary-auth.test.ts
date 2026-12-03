/**
 * Wave 1 W1-A — boundary layer (`core/scope`, `boundary/egress`, `boundary/custody`,
 * `boundary/browser/launch`, `boundary/auth`) hermetic unit suite.
 *
 *   1. `AuthAdapter` SPI + `AuthAdapterRegistry` (built-ins, custom registration, unknown strategy,
 *      `PersonaAuthManager` dispatch through an injected registry/custody vault).
 *   2. `ScopeEvaluator` SPI parity with `core/scope/policy.ts`.
 *   3. `CustodyVault` SPI parity with custody/vault functions.
 *   4. `EgressBoundary` SPI parity + unified browser-context egress guard + hardened context options.
 *   5. D3=A pure `export *` shim export parity for all 9 moved modules.
 *   6. `scripts/path-moves.json` W1 -> W4-D ledger validation.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, relative, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import {
  inspectReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { personaLoginAdapters } from '../src/domain.ts'
import { browserSessionAuthAdapter } from '../src/server/boundary/auth/adapters/browser-session.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createAuthAdapterRegistry, defaultAuthAdapterRegistry } from '../src/server/boundary/auth/registry.ts'
import type {
  AuthAdapter,
  AuthAdapterContext,
  AuthStrategyHost,
  BrowserSessionAuthRequest,
  CredentialAuthAdapter,
  CredentialAuthRequest,
} from '../src/server/boundary/auth/spi.ts'
import {
  installBrowserContextEgressGuards,
  newHardenedBrowserContext,
  type BrowserGuardRoute,
  type BrowserGuardWebSocketRoute,
} from '../src/server/boundary/browser/launch.ts'
import * as derived from '../src/server/boundary/custody/derived.ts'
import * as principal from '../src/server/boundary/custody/principal.ts'
import { createCustodyVault, defaultCustodyVault } from '../src/server/boundary/custody/spi.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import * as gateway from '../src/server/boundary/egress/gateway.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import * as policy from '../src/server/core/scope/policy.ts'
import { createScopeEvaluator, defaultScopeEvaluator } from '../src/server/core/scope/spi.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LEDGER = loadRepoMoveLedger(REPO_ROOT)

const W1A_MOVES: Readonly<Record<string, string>> = {
  'src/server/scope-policy.ts': 'src/server/core/scope/policy.ts',
  'src/server/egress-gateway.ts': 'src/server/boundary/egress/gateway.ts',
  'src/server/egress-sanitizer.ts': 'src/server/boundary/egress/sanitizer.ts',
  'src/server/derived-custody.ts': 'src/server/boundary/custody/derived.ts',
  'src/server/principal-custody.ts': 'src/server/boundary/custody/principal.ts',
  'src/server/persona-vault.ts': 'src/server/boundary/custody/vault.ts',
  'src/server/chromium-launch.ts': 'src/server/boundary/browser/launch.ts',
  'src/server/persona-auth.ts': 'src/server/boundary/auth/persona-auth.ts',
  'src/server/browser-session-auth.ts': 'src/server/boundary/auth/browser-session-auth.ts',
}

function walkTs(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkTs(full))
    else if (/\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts')) out.push(full)
  }
  return out
}

function repoRel(abs: string): string {
  return relative(REPO_ROOT, abs).replace(/\\/g, '/')
}

// ---------------------------------------------------------------------------
// 1. AuthAdapter SPI + AuthAdapterRegistry
// ---------------------------------------------------------------------------

test('W1-A auth: default registry covers every explicit persona login adapter plus oidc and browser_session', () => {
  const explicit = personaLoginAdapters.filter(a => a !== 'auto')
  for (const id of explicit) {
    assert.equal(defaultAuthAdapterRegistry.get(id)?.requestKind, 'credential', `missing credential adapter ${id}`)
  }
  assert.equal(defaultAuthAdapterRegistry.get('oidc')?.requestKind, 'credential')
  assert.equal(defaultAuthAdapterRegistry.get('browser_session')?.requestKind, 'browser_session')
  assert.deepEqual(
    [...defaultAuthAdapterRegistry.ids()].sort(),
    [...explicit, 'oidc', 'browser_session'].sort(),
  )
  assert.equal(defaultAuthAdapterRegistry.has('auto'), false, "'auto' is resolved by detection, never registered")
  assert.equal(defaultAuthAdapterRegistry.get('saml'), undefined)
  assert.ok(Object.isFrozen(defaultAuthAdapterRegistry))
  for (const id of defaultAuthAdapterRegistry.ids()) assert.ok(Object.isFrozen(defaultAuthAdapterRegistry.get(id)))
})

function fakeHost(calls: string[]): AuthStrategyHost {
  const result = (adapterUsed: 'form' | 'browser_session') => ({ personaId: 'p', handle: 'h', adapterUsed, headerType: 'cookie' as const })
  const credential = (name: string) => async (r: CredentialAuthRequest) => { calls.push(`${name}:${r.targetOrigin}`); return result('form') }
  return {
    authenticateForm: credential('form'),
    authenticateJson: credential('json'),
    authenticateOidc: credential('oidc'),
    authenticateClerk: credential('clerk'),
    authenticateClerkClientCookie: credential('clerk_client'),
    authenticateSupabase: credential('supabase'),
    authenticateBrowserSession: async (_r, targetOrigin) => { calls.push(`browser_session:${targetOrigin}`); return result('browser_session') },
  }
}

function fakeContext(calls: string[]): AuthAdapterContext {
  return { host: fakeHost(calls), egress: defaultEgressBoundary, custody: defaultCustodyVault, scope: defaultScopeEvaluator }
}

test('W1-A auth: each built-in credential adapter dispatches to exactly its host strategy', async () => {
  const expected: Record<string, string> = { form: 'form', json: 'json', oidc: 'oidc', clerk: 'clerk', clerk_client: 'clerk_client', supabase: 'supabase' }
  for (const [id, hostName] of Object.entries(expected)) {
    const calls: string[] = []
    const adapter = defaultAuthAdapterRegistry.get(id)
    assert.ok(adapter && adapter.requestKind === 'credential')
    await adapter.authenticate({ kind: 'credential', targetOrigin: `https://${id}.example` } as CredentialAuthRequest, fakeContext(calls))
    assert.deepEqual(calls, [`${hostName}:https://${id}.example`])
  }
})

test('W1-A auth: browser_session adapter prefers an allowlisted verifyOrigin and otherwise falls back', async () => {
  const adapter = browserSessionAuthAdapter
  const base = {
    kind: 'browser_session',
    persona: { originAllowlist: ['https://app.example', 'https://admin.example:8443'] },
    defaultTargetOrigin: 'https://app.example',
    tenantId: null,
    persist: true,
  }
  const run = async (verifyOrigin: unknown) => {
    const calls: string[] = []
    await adapter.authenticate({ ...base, config: { verifyOrigin } } as unknown as BrowserSessionAuthRequest, fakeContext(calls))
    return calls
  }
  assert.deepEqual(await run('https://admin.example:8443/dashboard'), ['browser_session:https://admin.example:8443'])
  assert.deepEqual(await run('https://evil.example'), ['browser_session:https://app.example'])
  assert.deepEqual(await run('not a url'), ['browser_session:https://app.example'])
  assert.deepEqual(await run('   '), ['browser_session:https://app.example'])
  assert.deepEqual(await run(undefined), ['browser_session:https://app.example'])
})

test('W1-A auth: registry rejects duplicate/blank ids, and with() adds custom adapters immutably', () => {
  const custom: CredentialAuthAdapter = {
    id: 'saml',
    description: 'custom',
    requestKind: 'credential',
    authenticate: async () => ({ personaId: 'p', handle: 'h', adapterUsed: 'form', headerType: 'header' }),
  }
  const extended = defaultAuthAdapterRegistry.with(custom)
  assert.equal(extended.get('saml'), custom)
  assert.equal(defaultAuthAdapterRegistry.has('saml'), false, 'with() must not mutate the source registry')
  assert.equal(extended.ids().length, defaultAuthAdapterRegistry.ids().length + 1)
  assert.throws(() => extended.with(custom), /Duplicate auth adapter id "saml"/)
  assert.throws(() => createAuthAdapterRegistry([custom, custom]), /Duplicate/)
  assert.throws(() => createAuthAdapterRegistry([{ ...custom, id: '' }]), /non-empty trimmed/)
  assert.throws(() => createAuthAdapterRegistry([{ ...custom, id: ' saml ' }]), /non-empty trimmed/)
  assert.deepEqual(createAuthAdapterRegistry([]).ids(), [])
})

const TARGET_ORIGIN = 'https://app.w1a-boundary.example'

function seedJsonPersona(t: { after: (fn: () => void) => void }): { storage: Store; projectId: string; personaId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1a-auth-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({ requestId: randomUUID(), name: 'W1-A registry', seeds: [TARGET_ORIGIN], environment: 'public' })
  const { id: personaId } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'w1a_json',
    roleLabel: 'Registry User',
    originAllowlist: [TARGET_ORIGIN],
    authKind: 'login',
    loginConfig: { adapter: 'json', email: 'qa@w1a-boundary.example', loginUrl: `${TARGET_ORIGIN}/api/login` },
    secret: 'W1aBenignPass!1',
    canaryMarkers: [],
  })
  return { storage, projectId, personaId }
}

test('W1-A auth: PersonaAuthManager dispatches through an injected registry with the injected boundary SPIs', async t => {
  const { storage, projectId, personaId } = seedJsonPersona(t)
  const seen: Array<{ request: CredentialAuthRequest; context: AuthAdapterContext }> = []
  const spyJson: CredentialAuthAdapter = {
    id: 'json',
    description: 'spy',
    requestKind: 'credential',
    authenticate: async (request, context) => {
      seen.push({ request, context })
      return { personaId: request.persona.id, handle: request.persona.handle, adapterUsed: 'json', headerType: 'bearer' }
    },
  }
  const others = defaultAuthAdapterRegistry.ids().filter(id => id !== 'json').map(id => defaultAuthAdapterRegistry.get(id)!)
  const custody = createCustodyVault({ readLoginCredentials: () => ({ email: 'injected@w1a-boundary.example', password: 'injected-benign', mtimeMs: 0, ino: 0 }) })
  const egress = createEgressBoundary()
  const scope = createScopeEvaluator()
  const manager = new PersonaAuthManager({
    authAdapters: createAuthAdapterRegistry([spyJson, ...others]),
    custodyVault: custody,
    egressBoundary: egress,
    scopeEvaluator: scope,
    fetchImpl: async () => { throw new Error('spy adapter must short-circuit all transport') },
  })
  const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
  assert.equal(res.adapterUsed, 'json')
  assert.equal(seen.length, 1)
  const { request, context } = seen[0]!
  assert.equal(request.kind, 'credential')
  assert.equal(request.persona.handle, 'w1a_json')
  assert.equal(request.email, 'injected@w1a-boundary.example', 'credentials must be read through the injected CustodyVault')
  assert.equal(request.password, 'injected-benign')
  assert.equal(request.targetOrigin, TARGET_ORIGIN)
  assert.equal(request.persist, false)
  assert.equal(request.detectedClerkFapiOrigin, null)
  assert.equal(context.custody, custody)
  assert.equal(context.egress, egress)
  assert.equal(context.scope, scope)
  assert.ok(Object.isFrozen(context) && Object.isFrozen(context.host))
})

test('W1-A auth: unknown strategy fails closed with UNSUPPORTED_ADAPTER (no transport attempted)', async t => {
  const { storage, projectId, personaId } = seedJsonPersona(t)
  let fetched = 0
  const manager = new PersonaAuthManager({
    authAdapters: createAuthAdapterRegistry(defaultAuthAdapterRegistry.ids().filter(id => id !== 'json').map(id => defaultAuthAdapterRegistry.get(id)!)),
    fetchImpl: async () => { fetched += 1; return new Response('{}') },
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false }),
    (err: unknown) => err instanceof PersonaAuthError && err.code === 'UNSUPPORTED_ADAPTER' && err.message.includes('"json"'),
  )
  assert.equal(fetched, 0)
})

test('W1-A auth: built-in json adapter runs end-to-end through the default registry and host strategy', async t => {
  const { storage, projectId, personaId } = seedJsonPersona(t)
  const sessionCookie = 'w1a-benign-session-cookie-0123456789'
  const manager = new PersonaAuthManager({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>
      assert.equal(body.email, 'qa@w1a-boundary.example')
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'set-cookie': `session=${sessionCookie}; Path=/; HttpOnly; Secure` },
      })
    },
  })
  const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
  assert.equal(res.adapterUsed, 'json')
  assert.equal(res.headerType, 'cookie')
})

test('W1-A auth seam: registry costs <= 2 lines per adapter and adapters stay small, typed, and layer-clean', () => {
  const registrySrc = readFileSync(join(REPO_ROOT, 'src/server/boundary/auth/registry.ts'), 'utf8')
  const adaptersDir = join(REPO_ROOT, 'src/server/boundary/auth/adapters')
  const files = readdirSync(adaptersDir).filter(f => f.endsWith('.ts')).sort()
  assert.equal(files.length, defaultAuthAdapterRegistry.ids().length, 'one adapter file per registered strategy')
  for (const file of files) {
    const src = readFileSync(join(adaptersDir, file), 'utf8')
    assert.ok(src.split('\n').length <= 800, `${file} exceeds the 800-line cap`)
    const exportName = /export const (\w+AuthAdapter)\b/.exec(src)?.[1]
    assert.ok(exportName, `${file} must export one *AuthAdapter const`)
    const lines = registrySrc.split('\n').filter(line => new RegExp(`\\b${exportName}\\b`).test(line))
    assert.equal(lines.length, 2, `${exportName} must cost exactly one import + one list line in registry.ts`)
    const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true)
    for (const stmt of sf.statements) {
      if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
      assert.ok(stmt.importClause?.isTypeOnly, `${file}: adapters import only types (got value import from ${stmt.moduleSpecifier.text})`)
      assert.equal(stmt.moduleSpecifier.text, '../spi.ts', `${file}: adapters import only the auth SPI`)
    }
  }
})

// ---------------------------------------------------------------------------
// 2. ScopeEvaluator SPI
// ---------------------------------------------------------------------------

const SCOPE: ScopePolicy = {
  mode: 'staging_isolated',
  targetOrigins: ['https://app.example'],
  authOrigins: ['https://login.example'],
  assetOrigins: ['https://cdn.example'],
  routeDenylist: ['/admin'],
}

test('W1-A scope: default evaluator delegates 1:1 to core/scope/policy.ts', () => {
  const e = defaultScopeEvaluator
  assert.ok(Object.isFrozen(e))
  assert.equal(e.normalizeOrigin, policy.normalizeScopeOrigin)
  assert.equal(e.canonicalPathAndQuery, policy.canonicalPathAndQuery)
  assert.equal(e.originRole, policy.originRoleFor)
  assert.equal(e.isRouteDenylisted, policy.isRouteDenylisted)
  assert.equal(e.isReadOnlyMethod, policy.isReadOnlyHttpMethod)
  assert.equal(e.evaluateRequest, policy.evaluateScopeRequest)
  assert.equal(e.evaluateBrowserRequest, policy.evaluateBrowserScopeRequest)
  assert.equal(e.verifyManifest, policy.verifyScopeManifest)
  assert.equal('signManifest' in e || 'evaluateSignedRequest' in e, false, 'signed-scope enforcement stays keep-unwired')
})

test('W1-A scope: admitsOrigin is exact role admission over normalized origins', () => {
  const e = defaultScopeEvaluator
  assert.equal(e.admitsOrigin(SCOPE, 'https://app.example'), true)
  assert.equal(e.admitsOrigin(SCOPE, 'https://APP.example:443/'), true)
  assert.equal(e.admitsOrigin(SCOPE, 'https://login.example'), true)
  assert.equal(e.admitsOrigin(SCOPE, 'https://cdn.example'), true)
  assert.equal(e.admitsOrigin(SCOPE, 'https://sub.app.example'), false)
  assert.equal(e.admitsOrigin(SCOPE, 'http://app.example'), false)
  // Origin normalization discards userinfo/path (parity with `originRoleFor`); credentialed URLs are refused by egress, not scope.
  assert.equal(e.admitsOrigin(SCOPE, 'https://user:pw@app.example/x'), policy.originRoleFor(SCOPE, 'https://user:pw@app.example/x') !== null)
  assert.equal(e.admitsOrigin(SCOPE, 'javascript:alert(1)'), false)
  for (const origin of ['https://app.example', 'https://login.example', 'https://cdn.example', 'https://other.example']) {
    assert.equal(e.originRole(SCOPE, origin), policy.originRoleFor(SCOPE, origin))
  }
  assert.equal(e.isRouteDenylisted(SCOPE, '/admin/users'), policy.isRouteDenylisted(SCOPE, '/admin/users'))
  assert.equal(e.isRouteDenylisted(SCOPE, '/admin/users'), true)
  assert.equal(e.isRouteDenylisted(SCOPE, '/home'), false)
})

test('W1-A scope: overrides replace members and derived admitsOrigin follows overridden primitives', () => {
  const e = createScopeEvaluator({ originRole: () => 'target' })
  assert.equal(e.admitsOrigin(SCOPE, 'https://anything.example'), true)
  assert.equal(e.admitsOrigin(SCOPE, 'not-an-origin'), false, 'normalization still gates admission')
  const denyAll = createScopeEvaluator({ admitsOrigin: () => false })
  assert.equal(denyAll.admitsOrigin(SCOPE, 'https://app.example'), false)
  assert.equal(denyAll.evaluateRequest, policy.evaluateScopeRequest)
})

// ---------------------------------------------------------------------------
// 3. CustodyVault SPI
// ---------------------------------------------------------------------------

test('W1-A custody: default vault members are the canonical custody functions', () => {
  const v = defaultCustodyVault
  assert.ok(Object.isFrozen(v) && Object.isFrozen(v.budget))
  assert.equal(v.resolvePersonas, vault.resolveRunPersonas)
  assert.equal(v.readLoginCredentials, vault.readLoginCredentialFile)
  assert.equal(v.readBrowserSessionCredentials, vault.readBrowserSessionCredentialFile)
  assert.equal(v.personaSecrets, vault.personaSecrets)
  assert.equal(v.buildPersonaSecretNeedles, vault.buildPersonaSecretNeedles)
  assert.equal(v.createSecretNeedleBuilder, vault.createSecretNeedleBuilder)
  assert.equal(v.bundleSecrets, vault.bundleSecrets)
  assert.equal(v.assertOriginsWithinProjectScope, vault.assertOriginsWithinProjectScope)
  assert.equal(v.originMatchesAttachment, vault.originMatchesAttachment)
  assert.equal(v.formatHandle, derived.formatDerivedHandle)
  assert.equal(v.parseHandle, derived.parseDerivedHandle)
  assert.equal(v.isHandle, derived.isDerivedCapabilityHandle)
  assert.equal(v.scrubDerivedSecrets, derived.scrubDerivedSecrets)
  assert.equal(v.principalStore, principal.getPrincipalCustodyStore)
  assert.equal(v.mergeRunSecretsWithCustody, principal.mergeRunSecretsWithCustody)
  assert.equal(v.budget.consumeSeal, derived.consumeRunSealBudget)
  assert.equal(v.budget.consumeCompositeVerify, derived.consumeRunCompositeVerifyBudget)
  assert.equal(v.budget.usage, derived.getRunCustodyBudgetUsage)
  assert.equal(v.budget.has, derived.hasRunCustodyBudget)
  assert.equal(v.budget.reset, derived.resetRunCustodyBudgets)
})

test('W1-A custody: handles round-trip, budgets track per run, and overrides stay isolated', () => {
  const v = defaultCustodyVault
  const handle = v.formatHandle('hop-1', 'token')
  assert.equal(v.isHandle(handle), true)
  assert.deepEqual(v.parseHandle(handle), { hopReceiptId: 'hop-1', slot: 'token' })
  assert.equal(v.parseHandle('not-a-handle'), null)
  const runId = `w1a-budget-${randomUUID()}`
  try {
    assert.equal(v.budget.has(runId), false)
    v.budget.consumeSeal(runId, 'GET /a')
    assert.equal(v.budget.has(runId), true)
    assert.equal(v.budget.usage(runId).sealTotal, 1)
  } finally {
    v.budget.reset(runId)
  }
  assert.equal(v.budget.has(runId), false)
  const overridden = createCustodyVault({ parseHandle: () => null, budget: { has: () => true } })
  assert.equal(overridden.parseHandle(handle), null)
  assert.equal(overridden.budget.has(runId), true)
  assert.equal(overridden.budget.usage, derived.getRunCustodyBudgetUsage)
  assert.equal(defaultCustodyVault.parseHandle, derived.parseDerivedHandle)
})

// ---------------------------------------------------------------------------
// 4. EgressBoundary SPI + unified browser egress guard
// ---------------------------------------------------------------------------

test('W1-A egress: default boundary members are the canonical gateway functions (zero transport drift)', () => {
  const b = defaultEgressBoundary
  assert.ok(Object.isFrozen(b))
  assert.equal(b.fetch, gateway.egressFetch)
  assert.equal(b.fetchStream, gateway.egressFetchStream)
  assert.equal(b.http2, gateway.egressHttp2)
  assert.equal(b.rawHttp1, gateway.egressRawHttp1)
  assert.equal(b.createLoopbackProxy, gateway.createLoopbackProxy)
  assert.equal(b.classifyAddress, gateway.classifyAddress)
  assert.equal(b.classifyDetailedAddress, gateway.classifyDetailedAddress)
  assert.equal(b.createPinnedLookup, gateway.createPinnedLookup)
  assert.equal(b.resolveAndValidateHost, gateway.resolveAndValidateHost)
  assert.equal(b.resolveHost, gateway.defaultResolveHost)
  assert.equal(b.isLoopbackLiteral, gateway.isLoopbackLiteral)
  assert.equal(b.warnIfEnvProxyEnabled, gateway.warnIfEnvProxyEnabled)
  assert.equal(gateway.EgressGateway.egressFetch, gateway.egressFetch, 'legacy EgressGateway namespace is preserved')
  assert.equal(b.classifyAddress('169.254.169.254'), 'blocked')
  assert.equal(b.classifyAddress('127.0.0.1'), 'loopback')
  const stub = async () => new Response('stub')
  const overridden = createEgressBoundary({ fetch: stub as unknown as typeof gateway.egressFetch })
  assert.equal(overridden.fetch, stub)
  assert.equal(overridden.createLoopbackProxy, gateway.createLoopbackProxy)
})

test('W1-A egress: EgressBoundary runtime values are imported only inside boundary/{egress,auth}; auth never touches EgressGateway', () => {
  const allowed = /^src\/server\/boundary\/(?:egress|auth)\//
  const violations: string[] = []
  for (const abs of walkTs(join(REPO_ROOT, 'src'))) {
    const rel = repoRel(abs)
    const src = readFileSync(abs, 'utf8')
    // Sound text prefilter before the (expensive) AST parse: outside boundary/{egress,auth} a relative
    // specifier resolving to boundary/egress/{spi,index}.ts must spell an `egress/` path segment, and
    // the auth rule needs the identifier text. Files with neither cannot produce a violation.
    const mayImportSpi = !allowed.test(rel) && src.includes('egress/')
    const mayReferenceGateway = rel.startsWith('src/server/boundary/auth/') && src.includes('EgressGateway')
    if (!mayImportSpi && !mayReferenceGateway) continue
    const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true)
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
        const target = posix.normalize(posix.join(posix.dirname(rel), node.moduleSpecifier.text))
        const bindings = node.importClause?.namedBindings
        const valueNames = bindings && ts.isNamedImports(bindings)
          ? bindings.elements.filter(el => !el.isTypeOnly).map(el => (el.propertyName ?? el.name).text)
          : bindings ? ['*'] : []
        const spiValue = valueNames.some(n => n === '*' || n === 'defaultEgressBoundary' || n === 'createEgressBoundary')
        if (/^src\/server\/boundary\/egress\/(?:spi|index)\.ts$/.test(target) && spiValue && !allowed.test(rel)) {
          violations.push(`${rel}: value import of EgressBoundary SPI from ${node.moduleSpecifier.text}`)
        }
      }
      if (rel.startsWith('src/server/boundary/auth/') && ts.isIdentifier(node) && node.text === 'EgressGateway') {
        violations.push(`${rel}: references EgressGateway (use the injected EgressBoundary)`)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  assert.deepEqual(violations, [])
})

interface FakeContextLog {
  initScripts: string[]
  routeHandler?: (route: BrowserGuardRoute) => Promise<void> | void
  wsHandler?: (ws: BrowserGuardWebSocketRoute) => Promise<void> | void
}

function fakeGuardContext(opts: { route?: boolean; routeWebSocket?: boolean; addInitScript?: boolean } = {}) {
  const log: FakeContextLog = { initScripts: [] }
  const context = {
    ...(opts.addInitScript === false ? {} : { addInitScript: async (s: string) => { log.initScripts.push(s) } }),
    ...(opts.route === false ? {} : { route: async (_p: string, h: FakeContextLog['routeHandler']) => { log.routeHandler = h } }),
    ...(opts.routeWebSocket === false ? {} : { routeWebSocket: async (_p: string, h: FakeContextLog['wsHandler']) => { log.wsHandler = h } }),
  }
  return { context, log }
}

function fakeWs(url: string, opts: { connect?: boolean; connectThrows?: boolean } = {}) {
  const events: string[] = []
  const ws: BrowserGuardWebSocketRoute = {
    url: () => url,
    close: async o => { events.push(`close:${o?.code}:${o?.reason}`) },
    ...(opts.connect === false ? {} : {
      connectToServer: async () => {
        if (opts.connectThrows) throw new Error('upstream refused')
        events.push('connect')
      },
    }),
  }
  return { ws, events }
}

function fakeRoute(url: string, method = 'GET') {
  const events: string[] = []
  const route: BrowserGuardRoute = {
    request: () => ({ url: () => url, method: () => method }),
    continue: async () => { events.push('continue') },
    abort: async code => { events.push(`abort:${code}`) },
  }
  return { route, events }
}

test('W1-A browser guard: WebRTC is denied in-page and WebSockets are scope-checked on their HTTP(S) equivalent', async () => {
  const { context, log } = fakeGuardContext()
  const checked: string[] = []
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by test scope.',
    allowPlaintextWebSocket: url => url.hostname === '127.0.0.1',
    allowWebSocket: async url => { checked.push(url.href); return url.origin === 'https://app.example' || url.origin === 'http://127.0.0.1:9000' },
  })
  assert.equal(log.initScripts.length, 1)
  assert.ok(log.initScripts[0]!.includes('RTCPeerConnection') && log.initScripts[0]!.includes('WebTransport'))
  assert.equal(log.initScripts[0]!.includes('catch {'), false, 'guard scripts must not contain bare catch blocks')
  assert.equal(log.routeHandler, undefined, 'no requestGate => caller owns context.route')
  const ws = log.wsHandler!
  const cases: Array<[string, { connect?: boolean; connectThrows?: boolean }, string[]]> = [
    ['wss://app.example/socket', {}, ['connect']],
    ['wss://evil.example/socket', {}, ['close:1008:Blocked by test scope.']],
    ['ws://app.example/socket', {}, ['close:1008:Blocked by test scope.']],
    ['ws://127.0.0.1:9000/socket', {}, ['connect']],
    ['ws://127.0.0.1:9001/socket', {}, ['close:1008:Blocked by test scope.']],
    ['https://app.example/', {}, ['close:1008:Blocked by test scope.']],
    ['not a url', {}, ['close:1008:Blocked by test scope.']],
    ['wss://app.example/socket', { connect: false }, ['close:1008:Blocked by test scope.']],
    ['wss://app.example/socket', { connectThrows: true }, ['close:1008:Blocked by test scope.']],
  ]
  for (const [url, opts, expected] of cases) {
    const fake = fakeWs(url, opts)
    await ws(fake.ws)
    assert.deepEqual(fake.events, expected, url)
  }
  assert.ok(checked.includes('https://app.example/socket'), 'wss: is evaluated as https:')
  assert.equal(checked.some(href => href.startsWith('http://app.example')), false, 'plain ws: to a non-loopback host is rejected before scope evaluation')
})

test('W1-A browser guard: socket decision errors fail closed', async () => {
  const { context, log } = fakeGuardContext()
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'x',
    allowWebSocket: () => { throw new Error('policy exploded') },
  })
  const fake = fakeWs('wss://app.example/')
  await log.wsHandler!(fake.ws)
  assert.deepEqual(fake.events, ['close:1008:x'])
  const plaintext = fakeWs('ws://127.0.0.1/')
  await log.wsHandler!(plaintext.ws)
  assert.deepEqual(plaintext.events, ['close:1008:x'], 'plain ws: is denied when allowPlaintextWebSocket is omitted')
})

test('W1-A browser guard: shared request gate passes through prefixes, aborts unparseable/out-of-scope, continues in-scope', async () => {
  const { context, log } = fakeGuardContext()
  const seen: string[] = []
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'x',
    allowWebSocket: () => false,
    requestGate: {
      passthroughPrefixes: ['about:', 'data:'],
      allow: (parsed, method) => { seen.push(`${method} ${parsed.origin}`); return parsed.origin === 'https://app.example' && method !== 'DELETE' },
    },
  })
  const run = async (url: string, method?: string) => {
    const fake = fakeRoute(url, method)
    await log.routeHandler!(fake.route)
    return fake.events
  }
  assert.deepEqual(await run('about:blank'), ['continue'])
  assert.deepEqual(await run('data:text/plain,hi'), ['continue'])
  assert.deepEqual(await run('blob:https://evil.example/x'), ['abort:blockedbyclient'], 'blob: is not in this gate\'s passthrough list; its origin is scope-checked')
  assert.deepEqual(await run('https://app.example/ok'), ['continue'])
  assert.deepEqual(await run('https://app.example/ok', 'DELETE'), ['abort:blockedbyclient'])
  assert.deepEqual(await run('https://evil.example/'), ['abort:blockedbyclient'])
  assert.deepEqual(await run('::::'), ['abort:blockedbyclient'])
  assert.ok(seen.includes('GET https://app.example'))
})

test('W1-A browser guard: without routeWebSocket the socket constructors are denied in-page (fail closed)', async () => {
  const { context, log } = fakeGuardContext({ routeWebSocket: false })
  await installBrowserContextEgressGuards(context, { blockedReason: 'x', allowWebSocket: () => true })
  assert.equal(log.initScripts.length, 2)
  assert.ok(log.initScripts[1]!.includes("'WebSocket'"), 'second init script denies WebSocket constructors')
  const warnings: string[] = []
  const origWarn = console.warn
  console.warn = (msg: unknown) => { warnings.push(String(msg)) }
  try {
    const bare = fakeGuardContext({ routeWebSocket: false, addInitScript: false })
    await installBrowserContextEgressGuards(bare.context, { blockedReason: 'x', allowWebSocket: () => true })
  } finally {
    console.warn = origWarn
  }
  assert.equal(warnings.length, 1)
  assert.ok(warnings[0]!.includes('cannot be intercepted'))
})

test('W1-A browser guard: newHardenedBrowserContext enforces TLS, CSP, service-worker blocking and a loopback proxy', async () => {
  const created: Array<Record<string, unknown> | undefined> = []
  const browser = { newContext: async (options?: Record<string, unknown>) => { created.push(options); return { id: created.length } } }
  const good = { ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: 'block', proxy: { server: 'http://127.0.0.1:1' }, viewport: { width: 1, height: 1 } } as const
  assert.deepEqual(await newHardenedBrowserContext(browser, good), { id: 1 })
  assert.deepEqual(created[0], { ...good, bypassCSP: false })
  const bad: Array<Record<string, unknown>> = [
    { ...good, serviceWorkers: 'allow' },
    { ...good, ignoreHTTPSErrors: true },
    { ...good, bypassCSP: true },
    { ...good, proxy: undefined },
  ]
  for (const options of bad) {
    await assert.rejects(newHardenedBrowserContext(browser, options as unknown as typeof good), /Refusing to create a browser context/)
  }
  assert.equal(created.length, 1, 'rejected options never reach browser.newContext')
})

test('W1-A browser: chromium.launch and the egress-guard scripts live only in boundary/browser/launch.ts', () => {
  const launchRel = resolveCanonicalPath('src/server/chromium-launch.ts', LEDGER)
  assert.equal(launchRel, 'src/server/boundary/browser/launch.ts')
  const launchHits: string[] = []
  const guardScriptHits: string[] = []
  for (const abs of walkTs(join(REPO_ROOT, 'src/server'))) {
    const rel = repoRel(abs)
    const src = readFileSync(abs, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
    if (/\bchromium\.launch\s*\(/.test(src)) launchHits.push(rel)
    if (src.includes("['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport']")) guardScriptHits.push(rel)
  }
  assert.deepEqual(launchHits, [launchRel])
  const scopedBrowserRel = resolveCanonicalPath('src/server/scoped-browser.ts', LEDGER)
  assert.deepEqual(guardScriptHits.filter(rel => rel !== scopedBrowserRel), [launchRel])
})

// ---------------------------------------------------------------------------
// 5. D3=A shim retirement (W4-D deleted every flat shim; importers use the canonical module)
// ---------------------------------------------------------------------------

test('W1-A shims: every moved flat module shim is retired (W4-D) and its canonical module carries the runtime exports', async () => {
  for (const [from, to] of Object.entries(W1A_MOVES)) {
    assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
    const inspection = inspectReexportShim(join(REPO_ROOT, to))
    assert.equal(inspection.ok, false, `${to} must be the real module, not a re-export shim`)
    const canonicalMod = await import(join(REPO_ROOT, to)) as Record<string, unknown>
    assert.ok(Object.keys(canonicalMod).length > 0, `${to} must export its runtime surface`)
  }
})

// ---------------------------------------------------------------------------
// 6. Move ledger
// ---------------------------------------------------------------------------

test('W1-A ledger: path-moves.json records all 9 moves as W1 -> W4-D and validates against the tree', () => {
  for (const [from, to] of Object.entries(W1A_MOVES)) {
    const entries = LEDGER.moves.filter(m => m.from === from)
    assert.equal(entries.length, 1, `${from} must have exactly one ledger entry`)
    const entry = entries[0]!
    assert.deepEqual(
      { to: entry.to, wave: entry.wave, shimExpiresWave: entry.shimExpiresWave, kind: entry.kind },
      { to, wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move' },
    )
    assert.equal(resolveCanonicalPath(from, LEDGER), to)
  }
  // W4-D retired every shim, so the ledger validates past its W4-D expiry. `currentWave` only adds
  // expiry checks on top of the default validation, so one W5 pass covers the default pass too
  // (also asserted by arch-w4d-closeout "validateLedgerEntries passes at W5 with every shim retired").
  const validation = validateLedgerEntries(REPO_ROOT, LEDGER, { currentWave: 'W5' })
  assert.deepEqual(validation.errors, [])
  assert.equal(validation.ok, true)
})

test('W1-A layering: new SPI/registry/adapter files import only shared/core/boundary modules', () => {
  const newFiles = [
    'src/server/core/scope/spi.ts',
    'src/server/core/scope/index.ts',
    'src/server/boundary/egress/spi.ts',
    'src/server/boundary/egress/index.ts',
    'src/server/boundary/custody/spi.ts',
    'src/server/boundary/custody/index.ts',
    'src/server/boundary/auth/spi.ts',
    'src/server/boundary/auth/registry.ts',
    ...readdirSync(join(REPO_ROOT, 'src/server/boundary/auth/adapters')).map(f => `src/server/boundary/auth/adapters/${f}`),
  ]
  for (const rel of newFiles) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.ok(src.split('\n').length <= 800, `${rel} exceeds fileCaps.default`)
    const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true)
    for (const stmt of sf.statements) {
      if (!(ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
      const spec = stmt.moduleSpecifier.text
      assert.ok(spec.startsWith('.'), `${rel}: unexpected bare import ${spec}`)
      const target = posix.normalize(posix.join(posix.dirname(rel), spec))
      const layerOk = rel.startsWith('src/server/core/')
        ? target.startsWith('src/server/core/') || target.startsWith('src/shared/') || target === 'src/domain.ts'
        : /^src\/server\/(?:core|boundary)\//.test(target) || target.startsWith('src/shared/') || target === 'src/domain.ts'
      assert.ok(layerOk, `${rel}: import of ${target} leaves the shared/core/boundary layers`)
    }
  }
})
