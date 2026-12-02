import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  RequestAdmissionEngine,
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission.ts'
import { BrokerDenied, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import {
  findDeterministicHeaderViolation,
  isSyntheticInvalidProbeAuthorization,
  V9BrokerPolicyRejection,
} from '../src/server/v9/broker-policy.ts'
import { assertV9BrokerAdmissible } from '../src/server/v9/live-seam-helpers.ts'
import { runOption7V9Engine } from '../src/server/v9/option7-coordinator.ts'
import {
  applyBasePath,
  applyBasePathToRouteToken,
  ATTACKER_PROVENANCE_CONTROLLESS_HINT,
  loadRuntimeServerActionsFromStorage,
  type RuntimeServerAction,
} from '../src/server/v9/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import { runWhiteBoxPipeline } from '../src/server/v9/whitebox-pipeline.ts'
import type { TrivyRunner } from '../src/server/v9/sca-lockfile-scanner.ts'
import type { CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'

const APP_ORIGIN = 'https://app.example.test'
const API_ORIGIN = 'https://api.example.test'
const ACTION_HASH_CREATE = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
const ACTION_HASH_REVOKE = 'f0e1d2c3b4a5968778695a4b3c2d1e0f98765432'
const PUBLIC_ADDR = { address: '93.184.216.34', family: 4 as const }

function put(root: string, rel: string, content: string): void {
  const full = join(root, rel)
  mkdirSync(dirname(full), { recursive: true })
  writeFileSync(full, content, 'utf8')
}

function withTempDir(fn: (dir: string) => Promise<void> | void): () => Promise<void> {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c8a-'))
    try {
      await fn(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function makeFakeTrivy(pkg: string, version: string, advisoryId: string): TrivyRunner {
  const payload = JSON.stringify({
    Results: [{
      Target: 'package-lock.json',
      Type: 'npm',
      Vulnerabilities: [{
        VulnerabilityID: advisoryId,
        PkgName: pkg,
        InstalledVersion: version,
        FixedVersion: '3.70.0',
        Severity: 'HIGH',
        CweIDs: ['CWE-640'],
        Title: 'Weak password recovery / forgot-password token handling on auth collection',
      }],
    }],
  })
  return async () => ({ ok: true, stdout: payload, stderr: '' })
}

test('Fix 1: Phase-0 runtimeServerActions 40-hex IDs join into WB-1 nextjs_server_action hypotheses & prompt-views', withTempDir(async root => {
  put(root, 'package.json', JSON.stringify({ name: 'workspace', private: true, workspaces: ['apps/*'] }))
  put(root, 'apps/web/package.json', JSON.stringify({ name: 'web', dependencies: { next: '15.1.0', react: '19.0.0' } }))
  put(root, 'apps/web/next.config.mjs', 'export default { reactStrictMode: true }\n')
  put(root, 'apps/web/src/actions/tokens.ts', [
    "'use server'",
    "import { requireAdmin } from '../lib/auth'",
    "import { db } from '../lib/db'",
    'export async function revokeTokens(userId: string) { await requireAdmin(); return db.tokens.delete({ where: { userId } }) }',
    'export async function listTokens(userId: string) { await requireAdmin(); return db.tokens.findMany({ where: { userId } }) }',
    'export async function createTokens(userId: string) { return db.tokens.create({ data: { userId } }) }',
  ].join('\n'))
  put(root, 'apps/api/package.json', JSON.stringify({ name: 'api', dependencies: { express: '4.19.0' } }))
  put(root, 'apps/api/src/index.ts', "import express from 'express'\nconst app = express()\napp.get('/health', (_req, res) => res.json({ ok: true }))\n")

  const runtimeServerActions: RuntimeServerAction[] = [
    { origin: APP_ORIGIN, pagePath: '/studio/tokens', actionId: ACTION_HASH_CREATE, exportName: 'createTokens' },
    { origin: APP_ORIGIN, pagePath: '/studio/tokens', actionId: ACTION_HASH_REVOKE, exportName: 'revokeTokens' },
  ]

  const res = await runWhiteBoxPipeline({
    repoDir: root,
    allowedOrigins: [APP_ORIGIN, API_ORIGIN],
    allowedPersonas: ['anon', 'user-a'],
    runtimeServerActions,
    trivy: 'off',
    turnDriver: async req => {
      if (req.branchId.includes('web')) {
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: [{
            title: 'Unguarded Next.js Server Action createTokens',
            assetKey: 'identity_access',
            priority: 95,
            routes: ['POST action:createTokens'],
            steps: ['Invoke createTokens without admin session'],
            invariant: 'privilege_boundary',
            sourceFiles: ['apps/web/src/actions/tokens.ts:6'],
            evidenceSource: 'llm_audit',
            authState: 'anon',
            verificationHint: { requiredHeaders: ['Next-Action'], actionId: 'createTokens' },
          }],
        }] as never
      }
      return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] }] as never
    },
  })

  const matchedHyps = res.hypotheses.filter(h => h.verificationHint?.actionId === ACTION_HASH_CREATE)
  assert.ok(matchedHyps.length >= 1, `expected 40-hex actionId joined into hypotheses: ${JSON.stringify(res.hypotheses)}`)
  for (const h of matchedHyps) {
    assert.equal(h.method, 'POST')
    assert.equal(h.pathTemplate, '/studio/tokens', 'server action path resolves to concrete host pagePath')
    assert.equal(h.verificationHint?.actionId, ACTION_HASH_CREATE, 'actionId must be the 40-hex hash, never the JS export name')
    assert.ok(h.verificationHint?.requiredHeaders?.includes(`Next-Action: ${ACTION_HASH_CREATE}`), 'requiredHeaders must carry exact 40-hex Next-Action header')
    assert.match(h.verificationHint?.controlVsVariant ?? '', /NEVER the JS export name/i)
  }

  // Storage loader picks up Phase-0 `next_server_actions` note facts (supports pageRoute and pagePath).
  const loaded = loadRuntimeServerActionsFromStorage({
    listFacts: () => [{
      id: 'f1',
      kind: 'note',
      origin: APP_ORIGIN,
      data: {
        subkind: 'next_server_actions',
        origin: APP_ORIGIN,
        actions: [{ origin: APP_ORIGIN, pageRoute: '/studio/tokens', actionId: ACTION_HASH_CREATE, exportName: 'createTokens', headerHint: 'Next-Action' }],
      },
    }],
  }, 'run-1')
  assert.equal(loaded.length, 1)
  assert.equal(loaded[0]!.actionId, ACTION_HASH_CREATE)
  assert.equal(loaded[0]!.pagePath, '/studio/tokens')

  // Prompt view explicitly instructs workers to send the exact 40-hex hash, never the JS export name.
  const asset: CrownJewelAsset = {
    assetId: 'asset_tokens', category: 'identity_access', title: 'Tokens', origins: [APP_ORIGIN],
    routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
  }
  const prompt = renderAssetOwnerSystemPrompt({
    asset, principals: [], allowedOrigins: [APP_ORIGIN], hasSourceTools: true,
    codeAuditHypotheses: res.hypotheses, runtimeServerActions,
  })
  assert.ok(prompt.includes(ACTION_HASH_CREATE), 'prompt includes exact 40-hex Next-Action hash')
  assert.ok(prompt.includes('/studio/tokens'), 'prompt includes exact pagePath')
  assert.match(prompt, /ALWAYS send the exact 40-character hex hash in the Next-Action header/i)
  assert.match(prompt, /NEVER the JS function name/i)
}))

test('Fix 2: basePath (/hub) is preserved on LLM, sibling-diff, and SCA hypotheses without double-prefixing', withTempDir(async root => {
  // Pure helper invariants
  assert.equal(applyBasePath('/hub', '/api/users/forgot-password'), '/hub/api/users/forgot-password')
  assert.equal(applyBasePath('/hub', '/hub/api/users/forgot-password'), '/hub/api/users/forgot-password')
  assert.equal(applyBasePath('/hub/', '/hub'), '/hub')
  assert.equal(applyBasePath('/hub', '/'), '/hub')
  assert.equal(applyBasePath('/hub', '/hub-other/api'), '/hub/hub-other/api')
  assert.equal(applyBasePath('/hub', 'action:createTokens'), 'action:createTokens')
  assert.equal(applyBasePathToRouteToken('/hub', 'POST /api/graphql'), 'POST /hub/api/graphql')
  assert.equal(applyBasePathToRouteToken('/hub', 'POST /hub/api/graphql'), 'POST /hub/api/graphql')

  put(root, 'package.json', JSON.stringify({ name: 'mono', private: true, workspaces: ['apps/*'] }))
  put(root, 'package-lock.json', JSON.stringify({
    name: 'mono',
    lockfileVersion: 3,
    packages: {
      '': { name: 'mono' },
      'node_modules/payload': { version: '3.60.0' },
      'node_modules/next': { version: '15.1.0' },
    },
  }))
  put(root, 'apps/hub/package.json', JSON.stringify({
    name: 'hub',
    dependencies: { next: '15.1.0', payload: '3.60.0' },
  }))
  put(root, 'apps/hub/next.config.mjs', "export default { basePath: '/hub', reactStrictMode: true }\n")
  put(root, 'apps/hub/src/collections/Users.ts', [
    'export const Users = {',
    "  slug: 'users',",
    '  auth: { forgotPassword: { expiration: 3600 } },',
    '  access: { create: () => true },',
    '}',
  ].join('\n'))
  put(root, 'apps/hub/src/lib/auth.ts', [
    "import jwt from 'jsonwebtoken'",
    'export async function requireAuth(req: Request) {',
    "  return jwt.verify(req.headers.get('authorization') ?? '', process.env.KEY as string)",
    '}',
  ].join('\n'))
  put(root, 'apps/hub/src/lib/db.ts', "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\n")
  put(root, 'apps/hub/src/app/api/invoices/route.ts', "import { requireAuth } from '../../../lib/auth'\nimport { db } from '../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.create({ data: {} })) }\n")
  put(root, 'apps/hub/src/app/api/invoices/approve/route.ts', "import { requireAuth } from '../../../../lib/auth'\nimport { db } from '../../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.update({ where: { id: '1' }, data: {} })) }\n")
  put(root, 'apps/hub/src/app/api/invoices/archive/route.ts', "import { requireAuth } from '../../../../lib/auth'\nimport { db } from '../../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.delete({ where: { id: '1' } })) }\n")
  put(root, 'apps/hub/src/app/api/invoices/export/route.ts', "import { db } from '../../../../lib/db'\nexport async function POST() { return Response.json(await db.invoice.findMany()) }\n")
  put(root, 'apps/api/package.json', JSON.stringify({ name: 'api', dependencies: { express: '4.19.0' } }))
  put(root, 'apps/api/src/server.ts', "import express from 'express'\nconst app = express()\napp.get('/v1/ping', (_req, res) => res.json({ ok: true }))\n")

  const res = await runWhiteBoxPipeline({
    repoDir: root,
    allowedOrigins: [APP_ORIGIN, API_ORIGIN],
    allowedPersonas: ['anon', 'user-a'],
    liveRoutes: [{ origin: APP_ORIGIN, pathTemplate: '/hub' }, { origin: API_ORIGIN, pathTemplate: '/v1/ping' }],
    trivyRunner: makeFakeTrivy('payload', '3.60.0', 'CVE-2025-99991'),
    turnDriver: async req => {
      if (req.branchId.includes('hub')) {
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: [
            {
              title: 'Unprefixed LLM GraphQL route should inherit /hub basePath',
              assetKey: 'identity_access',
              priority: 92,
              routes: ['POST /api/graphql'],
              steps: ['Send GraphQL introspection and mutation check'],
              invariant: 'privilege_boundary',
              sourceFiles: ['apps/hub/src/collections/Users.ts:1'],
              evidenceSource: 'llm_audit',
              authState: 'anon',
            },
            {
              title: 'Already-prefixed LLM route must never double-prefix /hub/hub',
              assetKey: 'identity_access',
              priority: 85,
              routes: ['POST /hub/api/users'],
              steps: ['Check self-registration route'],
              invariant: 'privilege_boundary',
              sourceFiles: ['apps/hub/src/collections/Users.ts:4'],
              evidenceSource: 'llm_audit',
              authState: 'anon',
            },
          ],
        }] as never
      }
      return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] }] as never
    },
  })

  const hubHyps = res.hypotheses.filter(h => (h.appId ?? '').includes('hub'))
  assert.ok(hubHyps.length >= 3, `expected sibling_diff + sca_config + llm_audit hypotheses for hub: ${JSON.stringify(hubHyps.map(h => [h.evidenceSource, h.pathTemplate]))}`)

  const siblingDiff = hubHyps.find(h => h.evidenceSource === 'sibling_diff')
  const scaLead = hubHyps.find(h => h.evidenceSource === 'sca_config')
  const llmGraphql = hubHyps.find(h => h.evidenceSource === 'llm_audit' && (h.pathTemplate ?? '').includes('graphql'))
  const llmUsers = hubHyps.find(h => h.evidenceSource === 'llm_audit' && (h.pathTemplate ?? '').includes('users'))

  assert.equal(siblingDiff?.pathTemplate, '/hub/api/invoices/export', 'sibling-diff hypothesis preserves /hub basePath')
  assert.equal(scaLead?.pathTemplate, '/hub/api/users/forgot-password', 'SCA lead preserves /hub basePath')
  assert.equal(llmGraphql?.pathTemplate, '/hub/api/graphql', 'LLM hypothesis gets /hub basePath applied')
  assert.equal(llmUsers?.pathTemplate, '/hub/api/users', 'already-prefixed LLM hypothesis is never double-prefixed')
  for (const h of hubHyps) {
    assert.equal(h.basePath, '/hub')
    assert.ok(!(h.pathTemplate ?? '').startsWith('/hub/hub'), `must never double-prefix: ${h.pathTemplate}`)
    assert.ok(!(h.routeOrAction ?? '').includes('/hub/hub'), `routeOrAction must never double-prefix: ${h.routeOrAction}`)
  }

  const asset: CrownJewelAsset = {
    assetId: 'asset_hub', category: 'identity_access', title: 'Hub', origins: [APP_ORIGIN],
    routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
  }
  const prompt = renderAssetOwnerSystemPrompt({
    asset, principals: [], allowedOrigins: [APP_ORIGIN], hasSourceTools: true, codeAuditHypotheses: hubHyps,
  })
  assert.ok(prompt.includes('Active app basePath(s): /hub'), 'prompt header explicitly declares app basePath')
  assert.ok(prompt.includes('basePath=/hub'), 'dossier metadata includes basePath=/hub')
}))

test('Fix 3: repeated control-less attacker_provenance verify_chain calls are capped at 2 with clear pivot guidance', async () => {
  let verifierCalls = 0
  let turn = 0
  const toolOutputs: Array<Record<string, unknown>> = []

  let exSeq = 0
  const result = await runOption7V9Engine({
    runId: 'run-c8a-dedup',
    allowedOrigins: [API_ORIGIN],
    routes: [{
      routeKey: `${API_ORIGIN} POST /api/uploads/:id`,
      origin: API_ORIGIN,
      method: 'POST',
      pathTemplate: '/api/uploads/:id',
      authSchemes: [],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'user-a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
    ],
    transport: async req => {
      exSeq += 1
      const exchangeId = `ex_${exSeq}`
      // Initial control-less anon probes on 101/102 return 200; on /api/uploads/103 anon returns 401 while user-a returns 200.
      if (req.path === '/api/uploads/103' && req.principalId === 'anon') {
        return { status: 401, exchangeId, headers: {}, bodyText: '{"error":"unauthorized"}', durationMs: 5 }
      }
      return { status: 200, exchangeId, headers: {}, bodyText: '{"uploaded":true}', durationMs: 5, stateMutated: true }
    },
    verifier: async ({ draft }) => {
      verifierCalls += 1
      const hasAuthPersona = draft.hops.some(h => Boolean(h.personaId && h.personaId !== 'anon' && h.personaId !== 'anonymous'))
      const hasDeniedCtrl = draft.control.source === 'observed' && (draft.control.observedStatus === 401 || draft.control.observedStatus === 403)
      if (!hasAuthPersona && !hasDeniedCtrl) {
        return { verified: false, reason: 'attacker_provenance: control-less 200 endpoint has no authenticated attacker persona or denied control' }
      }
      return { verified: true, reason: 'Confirmed differential boundary with authenticated persona / denied control' }
    },
    turnDriver: async () => {
      turn += 1
      if (turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/101', body: '{}' }]
      if (turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
      if (turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/102', body: '{}' }]
      if (turn === 4) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }]
      if (turn === 5) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }]
      if (turn === 6) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
      // Now supply a real 401 denied control on the same normalized route -> cap must NOT block a real differential!
      if (turn === 7) return [{ tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/103', body: '{}' }]
      if (turn === 8) return [{ tool: 'http_send', principalId: 'user-a', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/103', body: '{}' }]
      if (turn === 9) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_4' }]
      return [{ tool: 'complete', summary: 'done' }]
    },
    onTurn: rec => {
      for (const entry of rec.entries) {
        if (entry.tool === 'verify_chain') {
          try { toolOutputs.push(JSON.parse(entry.result)) } catch { /* ignore */ }
        }
      }
    },
  })

  // Turns 2 & 4 ran verifier (2 control-less rejects); turns 5 & 6 hit fast cached denial (0 verifier calls); turn 9 ran verifier with real 401 control + persona -> confirmed!
  assert.equal(verifierCalls, 3, 'control-less retries capped at 2; only the 3rd call (with observed 401 control + persona) ran verifier again')
  assert.equal(result.confirmedFindings.length, 1, 'adding a real 401 control + persona escapes the control-less cap and confirms')

  const verifyResults = toolOutputs.filter(o => o.compiled === true && o.verified === false)
  assert.ok(verifyResults.length >= 4, `expected 4 rejected verify_chain results, got ${verifyResults.length}`)
  // First rejection immediately returns clear pivot guidance
  assert.equal(verifyResults[0]!.nextActionHint, ATTACKER_PROVENANCE_CONTROLLESS_HINT)
  assert.equal(verifyResults[0]!.cachedDenial, undefined)
  // 3rd and 4th identical control-less retries return fast cachedDenial=true without invoking verifier
  assert.equal(verifyResults[2]!.cachedDenial, true)
  assert.equal(verifyResults[2]!.nextActionHint, ATTACKER_PROVENANCE_CONTROLLESS_HINT)
  assert.equal(verifyResults[3]!.cachedDenial, true)
})

test('Fix 4: synthetic Authorization: Bearer kovo-invalid-probe allowed ONLY on anon arm; real tokens & persona arms strictly denied; prompt-views scoped to header_presence_only/missing_gateway_vs_siblings', async t => {
  const sentinelHeader = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
  const realJwt = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'

  // 1. Policy helper checks
  assert.equal(isSyntheticInvalidProbeAuthorization(sentinelHeader), true)
  assert.equal(isSyntheticInvalidProbeAuthorization(realJwt), false)
  assert.equal(isSyntheticInvalidProbeAuthorization(`${sentinelHeader}-extra`), false)
  assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true }), null, 'anon synthetic sentinel allowed')
  assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true, personaHandle: 'anon' }), null, 'explicit anon synthetic sentinel allowed')
  assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true, personaHandle: 'user-a' })?.reason, 'header_auth_direct', 'persona arm MUST deny synthetic sentinel')
  assert.equal(findDeterministicHeaderViolation({ Authorization: realJwt }, { includeAuthorization: true })?.reason, 'header_auth_direct', 'high-entropy JWT MUST be denied on anon')
  assert.equal(findDeterministicHeaderViolation({ Cookie: 'sid=abc' })?.reason, 'header_cookie_direct', 'Cookie remains strictly denied')

  // Live-seam pre-broker check denies direct Authorization on any persona arm
  const personaScopes = new Map([['user-a', { originAllowlist: [API_ORIGIN] }]])
  assert.throws(
    () => assertV9BrokerAdmissible(personaScopes, API_ORIGIN, 'user-a', { Authorization: sentinelHeader }),
    (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'header_auth_direct',
  )
  assert.doesNotThrow(() => assertV9BrokerAdmissible(personaScopes, API_ORIGIN, undefined, { Authorization: sentinelHeader }))

  // 2. RequestAdmissionEngine & validateCallerHeaders checks
  const engine = new RequestAdmissionEngine({ env: {} })
  const persona: ResolvedPersona = {
    handle: 'user-a',
    roleLabel: 'member',
    privilege: 'low',
    originAllowlist: [API_ORIGIN],
    session: { headers: { Authorization: 'Bearer real-vault-persona-secret-token' }, cookies: [], updatedAt: Date.now() },
  } as unknown as ResolvedPersona
  const grant: Grant = {
    origin: API_ORIGIN,
    tier: 2,
    maxRpsPerOrigin: 30,
    personas: new Map([[persona.handle, persona]]),
    secrets: [],
    canRead: o => o === API_ORIGIN,
    audit: () => undefined,
  }

  // Anon arm + exact synthetic sentinel -> ALLOW
  const anonSynth = engine.admit({ origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: sentinelHeader } }, grant)
  assert.equal(anonSynth.outcome, 'allow', `anon synthetic sentinel must be admitted: ${anonSynth.reason}`)

  // Anon arm + real/high-entropy JWT or arbitrary token or suffixed sentinel -> DENY
  for (const badAuth of [realJwt, 'Bearer secret-token-123456', `${sentinelHeader}-suffix`, 'Basic dXNlcjpwYXNz']) {
    const res = engine.admit({ origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: badAuth } }, grant)
    assert.equal(res.outcome, 'deny', `must deny arbitrary Authorization "${badAuth}"`)
    assert.equal(res.reasonCode, 'forbidden_header')
  }

  // Persona arm + synthetic sentinel -> STRICTLY DENIED (zero exceptions on persona arm!)
  const personaSynth = engine.admit({
    origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch',
    personaHandle: 'user-a', headers: { Authorization: sentinelHeader },
  }, grant)
  assert.equal(personaSynth.outcome, 'deny', 'persona arm must strictly deny direct Authorization even for kovo-invalid-probe')
  assert.equal(personaSynth.reasonCode, 'forbidden_header')

  // validateCallerHeaders respects allowSyntheticInvalidProbe=false
  const deniedByFlag = validateCallerHeaders({ Authorization: sentinelHeader }, { allowSyntheticInvalidProbe: false })
  assert.equal(deniedByFlag.ok, false)

  // 3. End-to-end RequestBroker.executeHttp test: anon sentinel reaches wire; persona arm & real JWT send zero bytes
  const wireHeaders: Array<Record<string, string>> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async (_url, _addr, _signal, req) => {
      wireHeaders.push({ ...(req?.headers ?? {}) })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  t.after(() => broker.closeTransport())

  const okRes = await broker.executeHttp(
    { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: sentinelHeader } },
    grant,
    AbortSignal.timeout(5_000),
  )
  assert.equal(okRes.status, 200)
  assert.equal(wireHeaders.length, 1)
  assert.equal(wireHeaders[0]!.authorization, sentinelHeader)
  assert.equal(okRes.wireCredentialProvenance?.source, 'caller_self_minted')
  assert.equal(okRes.wireCredentialProvenance?.personaHandle, null)

  await assert.rejects(
    () => broker.executeHttp(
      { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', persona: 'user-a', headers: { Authorization: sentinelHeader } },
      grant,
      AbortSignal.timeout(5_000),
    ),
    BrokerDenied,
  )
  await assert.rejects(
    () => broker.executeHttp(
      { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: realJwt } },
      grant,
      AbortSignal.timeout(5_000),
    ),
    BrokerDenied,
  )
  assert.equal(wireHeaders.length, 1, 'denied persona-arm and real-JWT requests must send zero wire bytes')

  // 4. prompt-views.ts documents Bearer kovo-invalid-probe ONLY for header_presence_only / missing_gateway_vs_siblings dossiers
  const asset: CrownJewelAsset = {
    assetId: 'asset_tools', category: 'compute_deploy', title: 'Tools', origins: [API_ORIGIN],
    routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
  }
  const gatewayHyp: CodeGuidedHypothesis = {
    id: 'h_gw', origin: API_ORIGIN, method: 'POST', pathTemplate: '/v1/tools/fetch',
    routeOrAction: 'POST /v1/tools/fetch', file: 'src/routes/tools.ts', line: 12,
    evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only',
    authState: 'anon', summary: 'missing_gateway_vs_siblings: POST /v1/tools/fetch checks header presence only',
  }
  const ordinaryHyp: CodeGuidedHypothesis = {
    id: 'h_ord', origin: API_ORIGIN, method: 'GET', pathTemplate: '/v1/reports',
    routeOrAction: 'GET /v1/reports', file: 'src/routes/reports.ts', line: 20,
    evidenceSource: 'llm_audit', authState: 'user', summary: 'Cross-tenant read check on /v1/reports',
  }

  const promptWithGateway = renderAssetOwnerSystemPrompt({
    asset, principals: [], allowedOrigins: [API_ORIGIN], hasSourceTools: true, codeAuditHypotheses: [gatewayHyp],
  })
  assert.ok(promptWithGateway.includes('Authorization: Bearer kovo-invalid-probe'), 'header_presence_only / missing_gateway_vs_siblings dossier includes synthetic probe instructions')

  const promptOrdinary = renderAssetOwnerSystemPrompt({
    asset, principals: [], allowedOrigins: [API_ORIGIN], hasSourceTools: true, codeAuditHypotheses: [ordinaryHyp],
  })
  assert.ok(!promptOrdinary.includes('kovo-invalid-probe'), 'ordinary dossiers must NOT include synthetic invalid-Bearer probe instructions')
})
