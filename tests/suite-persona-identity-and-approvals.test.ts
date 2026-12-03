// @isolated: merged slow typed-persona suite (2.9s seed) with sqlite migrations and loopback brokers
// @fixes R2-17
/**
 * Persona identity and state-change approval suite.
 *
 * Consolidates the former R2-17 typed-persona file (schema v12 `tenant_ref`/`privilege`, the single
 * authoritative `resolvePersonaIdentity()` with typed precedence and counted label fallbacks, opaque-label
 * ablation) and the v5.1 Tier-3 approval consumption contract for the ReplayVerifier (single-use approval
 * fingerprints; operator endpoint patterns never authorize RCE/upload proofs).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { resolveGitState } from '../scripts/bench-ledger.ts'
import {
  parseRealisticArgs,
  planCell,
  resolveObservedEffectiveConfigForRunner,
  writeRealisticCellLedgerRow,
} from '../scripts/benchmark-realistic.ts'
import { loadPersonaFile } from '../scripts/cli.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import type { ApprovedEndpointPattern } from '../src/domain.ts'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import {
  createBrowserSessionPersona,
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
  updateBrowserSessionPersona,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { authorizeStateChange, StateChangeApprovalLedger } from '../src/server/boundary/transport/approval-judge.ts'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { CapabilityLedger } from '../src/server/capability-ledger.ts'
import { signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { personaPicks } from '../src/server/discovery/detectors/deterministic-engine.ts'
import type { EnginePersona } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { actorFromPersona, assessImpactEvidence, resolvePersonaIdentity } from '../src/server/oracle-invariants.ts'
import type {
  ImpactStep,
  PersonaCredentialSource,
  PersonaIdentityFallbackCounter,
  PersonaIdentityInput,
} from '../src/server/oracle-invariants.ts'
import { Store, STORE_SCHEMA_VERSION } from '../src/server/store.ts'
import { hydrateV8OracleInput, resolveEntryIdentity } from '../src/server/v8-oracle-hydrate.ts'
import { evaluateClaims, TranscriptStore } from '../src/server/verify-claims.ts'
import { floorActorFor } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { syncVerifyArtifactsToLedger } from '../src/server/verify/inline/exec-verify.ts'
import { verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import type { AgentScriptProofResult } from '../src/server/verify/script/agent-script-proof.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/r2-17-persona-typed.test.ts.
describe('R2-17 typed persona identity', () => {
  /** W4-C1: per-test label-fallback counter injected into `resolvePersonaIdentity` (no global kernel state). */
  function makeFallbackCounter(): PersonaIdentityFallbackCounter {
    let count = 0
    return { get count() { return count }, record() { count += 1 } }
  }

  /** Count label fallbacks the single authoritative resolver records for the given typed/label persona inputs. */
  function countLabelFallbacks(inputs: readonly (PersonaIdentityInput | null | undefined)[]): number {
    const counter = makeFallbackCounter()
    for (const input of inputs) resolvePersonaIdentity(input, { counter })
    return counter.count
  }

  /** Resolver input carried by a host-signed transcript entry's typed actor metadata. */
  const entryIdentityInput = (e: Pick<HostTranscriptEntry, 'actorRoleLabel' | 'actorTenant' | 'actorPrivilege'>): PersonaIdentityInput => ({
    roleLabel: e.actorRoleLabel ?? null, tenantRef: e.actorTenant ?? null, privilege: e.actorPrivilege ?? null,
  })

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  function readRepo(relPath: string): string {
    return readFileSync(join(REPO_ROOT, relPath), 'utf8')
  }

  test('R2-17: schema v12 migration adds tenant_ref & privilege, verifies schema, and round-trips typed personas', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-17-v12-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))

    const origin = 'https://app.example.test'
    // 1. Seed a DB, then downgrade personas table to simulated v11 (missing tenant_ref & privilege).
    const initial = new Store(dir)
    const project = initial.createProject({
      requestId: randomUUID(),
      name: 'r2-17-migration-proj',
      seeds: [origin],
      environment: 'public',
    })
    const legacy = createProjectPersona(initial, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'legacy-owner',
      roleLabel: 'owner (acme)',
      originAllowlist: [origin],
      authKind: 'bearer',
      secret: 'tok-legacy-owner-123456',
      canaryMarkers: [],
    })
    initial.close()

    const rawDb = new DatabaseSync(join(dir, 'kovo.sqlite'))
    rawDb.exec('ALTER TABLE personas DROP COLUMN tenant_ref;')
    rawDb.exec('ALTER TABLE personas DROP COLUMN privilege;')
    rawDb.exec('PRAGMA user_version = 11;')
    const v11Cols = new Set(
      (rawDb.prepare('PRAGMA table_info(personas)').all() as Array<{ name: string }>).map(r => r.name),
    )
    assert.equal(v11Cols.has('tenant_ref'), false)
    assert.equal(v11Cols.has('privilege'), false)
    rawDb.close()

    // 2. Reopen with Store — v12 migration runs idempotently and Store.verifySchema() passes.
    const store = new Store(dir)
    t.after(() => { try { store.close() } catch { /* already closed */ } })
    const version = Number(
      (store.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version,
    )
    assert.equal(version, STORE_SCHEMA_VERSION)
    assert.equal(STORE_SCHEMA_VERSION, 13)
    Store.verifySchema(store.client)

    const v12Cols = new Set(
      (store.client.prepare('PRAGMA table_info(personas)').all() as Array<{ name: string }>).map(r => r.name),
    )
    assert.equal(v12Cols.has('tenant_ref'), true)
    assert.equal(v12Cols.has('privilege'), true)

    // Legacy row preserved with null typed fields.
    const listedBefore = listProjectPersonas(store, project.id)
    const legacyRow = listedBefore.find(p => p.id === legacy.id)
    assert.ok(legacyRow)
    assert.equal(legacyRow.tenantRef, null)
    assert.equal(legacyRow.privilege, null)

    // 3. Create opaque-label persona with typed tenantRef + privilege.
    const created = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'user-a',
      roleLabel: 'User A',
      tenantRef: 'acme',
      privilege: 'member',
      originAllowlist: [origin],
      authKind: 'bearer',
      secret: 'tok-user-a-123456',
      canaryMarkers: [],
    })

    const listed = listProjectPersonas(store, project.id)
    const pub = listed.find(p => p.id === created.id)
    assert.ok(pub)
    assert.equal(pub.roleLabel, 'User A')
    assert.equal(pub.tenantRef, 'acme')
    assert.equal(pub.privilege, 'member')

    const resolved = resolveRunPersonas(store, project.id, [created.id])
    const resPersona = resolved.get('user-a')
    assert.ok(resPersona)
    assert.equal(resPersona.tenantRef, 'acme')
    assert.equal(resPersona.privilege, 'member')

    // 4. Update typed fields, preserve when omitted, clear when explicitly null.
    updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'User A',
      tenantRef: 'globex',
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
    })
    const afterUpdate = listProjectPersonas(store, project.id).find(p => p.id === created.id)!
    assert.equal(afterUpdate.tenantRef, 'globex')
    assert.equal(afterUpdate.privilege, 'owner')

    updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'User A renamed',
      originAllowlist: [origin],
      authKind: 'bearer',
    })
    const afterOmit = listProjectPersonas(store, project.id).find(p => p.id === created.id)!
    assert.equal(afterOmit.tenantRef, 'globex')
    assert.equal(afterOmit.privilege, 'owner')

    updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'User A cleared',
      tenantRef: null,
      privilege: null,
      originAllowlist: [origin],
      authKind: 'bearer',
    })
    const afterClear = listProjectPersonas(store, project.id).find(p => p.id === created.id)!
    assert.equal(afterClear.tenantRef, null)
    assert.equal(afterClear.privilege, null)

    // 5. Browser session persona create/update also round-trips typed tenantRef & privilege.
    const browserCreated = createBrowserSessionPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'browser-b',
      roleLabel: 'User B',
      tenantRef: 'beta',
      privilege: 'admin',
      originAllowlist: [origin],
      storageState: {
        cookies: [{
          name: 'sid',
          value: 'browser-session-cookie-val-1234',
          domain: 'app.example.test',
          path: '/',
          expires: -1,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        }],
        origins: [],
      },
    })
    const browserPub = listProjectPersonas(store, project.id).find(p => p.id === browserCreated.id)!
    assert.equal(browserPub.tenantRef, 'beta')
    assert.equal(browserPub.privilege, 'admin')

    updateBrowserSessionPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: browserCreated.id,
      roleLabel: 'User B',
      tenantRef: 'gamma',
      privilege: 'viewer',
      originAllowlist: [origin],
    })
    const browserUpdated = resolveRunPersonas(store, project.id, [browserCreated.id]).get('browser-b')!
    assert.equal(browserUpdated.tenantRef, 'gamma')
    assert.equal(browserUpdated.privilege, 'viewer')
  })

  test('R2-17: resolvePersonaIdentity enforces typed precedence, owner->owner, fail-closed empty, and counted fallbacks', () => {
    const counter = makeFallbackCounter()
    assert.equal(counter.count, 0)

    // Typed fields beat opaque label with 0 fallbacks.
    const typedOpaque = resolvePersonaIdentity({
      roleLabel: 'User A',
      tenantRef: 'org_a',
      privilege: 'member',
    }, { counter })
    assert.deepEqual(typedOpaque, {
      privilege: 'member',
      role: 'member',
      tenant: 'org_a',
      tenants: ['org_a'],
      source: 'typed',
      usedLabelFallback: false,
    })
    assert.equal(counter.count, 0)

    // Typed fields override contradictory roleLabel with 0 fallbacks.
    const typedOverride = resolvePersonaIdentity({
      roleLabel: 'admin (evil)',
      tenantRef: 'Org_A',
      privilege: 'viewer',
    }, { counter })
    assert.equal(typedOverride.privilege, 'viewer')
    assert.equal(typedOverride.tenant, 'org_a')
    assert.deepEqual(typedOverride.tenants, ['org_a'])
    assert.equal(typedOverride.usedLabelFallback, false)
    assert.equal(counter.count, 0)

    // Single-tenant typed persona with opaque label has 0 fallbacks.
    const singleTenantTyped = resolvePersonaIdentity({
      roleLabel: 'Account 1',
      tenantRef: null,
      privilege: 'owner',
    }, { counter })
    assert.equal(singleTenantTyped.privilege, 'owner')
    assert.equal(singleTenantTyped.tenant, null)
    assert.equal(singleTenantTyped.source, 'typed')
    assert.equal(singleTenantTyped.usedLabelFallback, false)
    assert.equal(counter.count, 0)

    // Empty / opaque-without-typed inputs fail closed (NEVER invent 'member') and do not count as fallback.
    for (const emptyInput of [null, undefined, {}, { roleLabel: '' }, { roleLabel: 'Account Alpha' }]) {
      const res = resolvePersonaIdentity(emptyInput, { counter })
      assert.equal(res.privilege, null)
      assert.equal(res.role, null)
      assert.equal(res.tenant, null)
      assert.deepEqual(res.tenants, [])
      assert.equal(res.source, 'empty')
      assert.equal(res.usedLabelFallback, false)
    }
    assert.equal(counter.count, 0)

    // Legacy untyped label 'owner (acme)' resolves to privilege='owner', tenant='acme' and increments counter.
    const ownerFallback = resolvePersonaIdentity({ roleLabel: 'owner (acme)' }, { counter })
    assert.equal(ownerFallback.privilege, 'owner')
    assert.equal(ownerFallback.role, 'owner')
    assert.equal(ownerFallback.tenant, 'acme')
    assert.equal(ownerFallback.source, 'label_fallback')
    assert.equal(ownerFallback.usedLabelFallback, true)
    assert.equal(counter.count, 1)

    // Multi-tenant bracket label with typed primary keeps secondary memberships without counting a fallback.
    const multiTenantTyped = resolvePersonaIdentity({
      roleLabel: 'admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)',
      tenantRef: 'org_a',
      privilege: 'admin',
    }, { counter })
    assert.equal(multiTenantTyped.privilege, 'admin')
    assert.equal(multiTenantTyped.tenant, 'org_a')
    assert.deepEqual(multiTenantTyped.tenants, ['org_a', 'org_b'])
    assert.equal(multiTenantTyped.usedLabelFallback, false)
    assert.equal(counter.count, 1)
  })

  test('R2-17: opaque-label ablation produces identical cross-tenant authz confirmation with 0 label fallbacks', () => {
    const buildAuthzSteps = (personas: readonly PersonaCredentialSource[]): ImpactStep[] => {
      const actorA = actorFromPersona('acct_a', personas)
      const actorB = actorFromPersona('acct_b', personas)
      return [
        {
          id: 'ctl-1',
          arm: 'control',
          method: 'GET',
          route: '/api/invoices/inv-42',
          pathAndQuery: '/api/invoices/inv-42',
          status: 200,
          actor: actorA,
          json: { id: 'inv-42', tenantId: 'acme', ownerEmail: 'alice@acme.test', totalCents: 9400 },
        },
        {
          id: 'prb-1',
          arm: 'probe',
          method: 'GET',
          route: '/api/invoices/inv-42',
          pathAndQuery: '/api/invoices/inv-42',
          status: 200,
          actor: actorB,
          json: { id: 'inv-42', tenantId: 'acme', ownerEmail: 'alice@acme.test', totalCents: 9400 },
        },
      ]
    }

    // 1. Baseline: label-shaped personas ('member (acme)' / 'member (beta)').
    const labelShapedPersonas: PersonaCredentialSource[] = [
      { handle: 'acct_a', roleLabel: 'member (acme)', authKind: 'bearer' },
      { handle: 'acct_b', roleLabel: 'member (beta)', authKind: 'bearer' },
    ]
    const labelResult = assessImpactEvidence({
      impactClass: 'authorization',
      steps: buildAuthzSteps(labelShapedPersonas),
    })
    const labelFallbacks = countLabelFallbacks(labelShapedPersonas)
    assert.equal(labelResult.satisfied, true, 'label-shaped cross-tenant BOLA should confirm')
    assert.equal(labelFallbacks, 2, 'untyped label-shaped personas must record 2 label fallbacks')

    // 2. Opaque-label ablation: UI-style labels ('User A' / 'User B') + typed fields.
    const opaqueTypedPersonas: PersonaCredentialSource[] = [
      { handle: 'acct_a', roleLabel: 'User A', tenantRef: 'acme', privilege: 'member', authKind: 'bearer' },
      { handle: 'acct_b', roleLabel: 'User B', tenantRef: 'beta', privilege: 'member', authKind: 'bearer' },
    ]
    const opaqueTypedResult = assessImpactEvidence({
      impactClass: 'authorization',
      steps: buildAuthzSteps(opaqueTypedPersonas),
    })
    assert.equal(
      countLabelFallbacks(opaqueTypedPersonas),
      0,
      'opaque-label personas with typed tenantRef & privilege must incur ZERO label fallbacks',
    )
    assert.equal(opaqueTypedResult.satisfied, labelResult.satisfied)
    assert.equal(opaqueTypedResult.reason, labelResult.reason)

    // 3. Control: opaque-label personas WITHOUT typed fields fail closed (never invent tenant/role).
    const opaqueUntypedPersonas: PersonaCredentialSource[] = [
      { handle: 'acct_a', roleLabel: 'Account A', authKind: 'bearer' },
      { handle: 'acct_b', roleLabel: 'Account B', authKind: 'bearer' },
    ]
    const untypedActorA = actorFromPersona('acct_a', opaqueUntypedPersonas)
    const untypedActorB = actorFromPersona('acct_b', opaqueUntypedPersonas)
    assert.equal(untypedActorA.role, null)
    assert.equal(untypedActorA.tenant, null)
    assert.equal(untypedActorB.role, null)
    assert.equal(untypedActorB.tenant, null)
    const opaqueUntypedResult = assessImpactEvidence({
      impactClass: 'authorization',
      steps: buildAuthzSteps(opaqueUntypedPersonas),
    })
    assert.equal(opaqueUntypedResult.satisfied, false, 'untyped opaque personas without tenant/role must fail closed')

    // 4. Deterministic engine & floorActorFor preserve 'owner' privilege and typed tenant with 0 fallbacks.
    const enginePersonas: EnginePersona[] = [
      { handle: 'acct_owner', roleLabel: 'Account One', privilege: 'owner', tenant: 'acme' },
      { handle: 'acct_viewer', roleLabel: 'Account Two', privilege: 'viewer', tenant: 'acme' },
      { handle: 'acct_other', roleLabel: 'Account Three', privilege: 'owner', tenant: 'beta' },
    ]
    const picks = personaPicks(enginePersonas)
    assert.equal(picks.owner?.handle, 'acct_owner')
    assert.equal(picks.owner?.privilege, 'owner')
    assert.equal(picks.lower?.handle, 'acct_viewer')
    assert.equal(picks.crossTenant?.handle, 'acct_other')
    const floorActor = floorActorFor('acct_owner', enginePersonas)
    assert.equal(floorActor.role, 'owner')
    assert.equal(floorActor.tenant, 'acme')
    assert.equal(countLabelFallbacks(enginePersonas.map(p => ({ roleLabel: p.roleLabel, privilege: p.privilege ?? null, tenantRef: p.tenant ?? null }))), 0)
  })

  test('R2-17: static & CLI guards confirm single resolver wiring across floor lane, patch workflow, UI, and bench writers', t => {
    // exec-floor-lane uses resolvePersonaIdentity and has no local owner->member privilegeOf bug.
    const floorLaneSrc = readRepo(resolveCanonicalPath('src/server/exec-floor-lane.ts', loadRepoMoveLedger(REPO_ROOT)))
    assert.match(floorLaneSrc, /\bresolvePersonaIdentity\s*\(/)
    assert.doesNotMatch(floorLaneSrc, /const\s+privilegeOf\s*=\s*\(roleLabel:\s*string\)/)
    assert.doesNotMatch(floorLaneSrc, /owner\[-_ \]\?admin/)

    // patch-workflow uses resolvePersonaIdentity and never defaults unparsed roles to 'member'.
    const patchSrc = readRepo('src/server/remediation/patch-workflow.ts')
    assert.match(patchSrc, /\bresolvePersonaIdentity\s*\(/)
    assert.doesNotMatch(patchSrc, /parsed\.role\s*\|\|\s*'member'/)
    assert.doesNotMatch(patchSrc, /return\s*\{\s*handle:\s*personaHandle,\s*role:\s*'member'/)

    // PersonaFormModal exposes typed privilege & tenantRef inputs without reintroducing handle/canaryMarkers.
    const modalSrc = readRepo('src/components/project/PersonaFormModal.tsx')
    assert.match(modalSrc, /name="privilege"/)
    assert.match(modalSrc, /name="tenantRef"/)
    assert.doesNotMatch(modalSrc, /name=["']handle["']/)
    assert.doesNotMatch(modalSrc, /name=["']canaryMarkers["']/)

    // Both benchmark harness writers pass typed tenantRef and privilege fields.
    for (const scriptPath of [
      'scripts/benchmark-realistic.ts',
      'scripts/smoke-agentic.ts',
    ]) {
      const src = readRepo(scriptPath)
      assert.match(src, /\btenantRef\b/, `${scriptPath} must write typed tenantRef`)
      assert.match(src, /\bprivilege\b/, `${scriptPath} must write typed privilege`)
    }

    // CLI --persona JSON loader preserves typed tenantRef & privilege written by smoke-agentic.
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-17-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const credPath = join(dir, 'owner_a.json')
    writeFileSync(credPath, JSON.stringify({
      secret: 'tok-cli-owner-1234',
      authKind: 'bearer',
      roleLabel: 'User A',
      tenantRef: 'acme',
      privilege: 'owner',
      canaryMarkers: [],
    }), { mode: 0o600 })
    const parsed = loadPersonaFile(`owner_a:${credPath}`, ['https://app.example.test'], false)
    assert.equal(parsed.roleLabel, 'User A')
    assert.equal(parsed.tenantRef, 'acme')
    assert.equal(parsed.privilege, 'owner')
  })

  function collectServerTsFiles(dirAbs: string, out: string[] = []): string[] {
    for (const entry of readdirSync(dirAbs, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue
      const full = join(dirAbs, entry.name)
      if (entry.isDirectory()) collectServerTsFiles(full, out)
      else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full)
    }
    return out
  }

  function countAstParseRoleLabelCalls(filePath: string): number {
    const sourceText = readFileSync(filePath, 'utf8')
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    let count = 0
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const expr = node.expression
        if (
          (ts.isIdentifier(expr) && expr.text === 'parseRoleLabel')
          || (ts.isPropertyAccessExpression(expr) && expr.name.text === 'parseRoleLabel')
        ) {
          count += 1
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
    return count
  }

  function sendRpc(server: VerifyRpcServer, op: string, args: Record<string, unknown>): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    return new Promise((resolvePromise, reject) => {
      const body = JSON.stringify({ op, args })
      const req = httpRequest({
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      }, res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', chunk => { data += chunk })
        res.on('end', () => {
          try { resolvePromise(JSON.parse(data) as { ok: boolean; result?: unknown; error?: string }) } catch (err) { reject(err) }
        })
      })
      req.on('error', reject)
      req.end(body)
    })
  }

  test('R3-19: monotone AST ratchet enforces ZERO direct parseRoleLabel() calls outside oracle-invariants.ts', () => {
    // Strictly zero allowlist: all deferred parseRoleLabel() call sites in src/server/ are closed.
    const serverDir = join(REPO_ROOT, 'src', 'server')
    const actualCounts: Record<string, number> = {}
    let totalOutsideInvariants = 0
    for (const absPath of collectServerTsFiles(serverDir).sort()) {
      const rel = relative(REPO_ROOT, absPath).replace(/\\/g, '/')
      if (rel === 'src/server/oracle-invariants.ts') continue
      const calls = countAstParseRoleLabelCalls(absPath)
      if (calls > 0) {
        actualCounts[rel] = calls
        totalOutsideInvariants += calls
      }
    }

    for (const [rel, calls] of Object.entries(actualCounts)) {
      assert.equal(
        calls,
        0,
        `R3-19 ratchet violated: ${rel} has ${calls} parseRoleLabel() call(s), max allowed is 0`,
      )
    }
    assert.equal(
      totalOutsideInvariants,
      0,
      `R3-19 ratchet violated: total parseRoleLabel() calls outside oracle-invariants.ts = ${totalOutsideInvariants}, max allowed is 0`,
    )
    // Every R3-19 kernel file (including exec-verify & agent-script-proof) must have 0 direct parseRoleLabel() calls.
    for (const migrated of [
      resolveCanonicalPath('src/server/verify-rpc.ts', loadRepoMoveLedger(REPO_ROOT)),
      'src/server/verify-claims.ts',
      'src/server/v8-oracle-hydrate.ts',
      'src/server/host-fact-log.ts',
      'src/server/composite-receipt.ts',
      resolveCanonicalPath('src/server/floor-recipe-engine.ts', loadRepoMoveLedger(REPO_ROOT)),
      resolveCanonicalPath('src/server/exec-verify.ts', loadRepoMoveLedger(REPO_ROOT)),
      resolveCanonicalPath('src/server/agent-script-proof.ts', loadRepoMoveLedger(REPO_ROOT)),
    ]) {
      assert.equal(actualCounts[migrated] ?? 0, 0, `${migrated} must route through resolvePersonaIdentity (0 direct parseRoleLabel calls)`)
    }
    assert.equal(readRepo(resolveCanonicalPath('src/server/exec-verify.ts', loadRepoMoveLedger(REPO_ROOT))).includes('default_tenant'), false, 'exec-verify.ts must not collapse unknown tenants into default_tenant')
  })

  test('R3-19: VerifyRpcServer stamps host-signed actorTenant & actorPrivilege strictly from ResolvedPersona and confirms opaque-label cross-tenant claims with 0 fallbacks', async t => {
    const srv = createServer((req, res) => {
      const auth = String(req.headers.authorization ?? '')
      res.setHeader('content-type', 'application/json')
      if (req.url === '/api/invoices/inv-99') {
        if (auth === 'Bearer tok-alpha' || auth === 'Bearer tok-beta') {
          res.statusCode = 200
          res.end(JSON.stringify({ id: 'inv-99', tenantId: 'acme', ownerEmail: 'alice@acme.test', totalCents: 12500 }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not_found' }))
    })
    srv.listen(0, '127.0.0.1')
    await once(srv, 'listening')
    t.after(() => srv.close())
    const port = (srv.address() as AddressInfo).port
    const origin = `http://127.0.0.1:${port}`

    const grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([
        ['acct_alpha', {
          id: 'p-alpha', handle: 'acct_alpha', roleLabel: 'Account 1', tenantRef: 'acme', privilege: 'owner',
          originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-alpha', canaryMarkers: [],
        }],
        ['acct_beta', {
          id: 'p-beta', handle: 'acct_beta', roleLabel: 'Account 2', tenantRef: 'globex', privilege: 'member',
          originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-beta', canaryMarkers: [],
        }],
        ['acct_gamma', {
          id: 'p-gamma', handle: 'acct_gamma', roleLabel: 'Account 3', tenantRef: 'globex', privilege: 'viewer',
          originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-gamma', canaryMarkers: [],
        }],
      ]),
    })
    const broker = new RequestBroker()
    const rpc = new VerifyRpcServer({ broker, grant, runId: `r3-19-${randomUUID()}`, assignmentId: 'asgn-r3-19' })
    await rpc.start()
    t.after(async () => { await rpc.close() })

    // Attempt to spoof worker-supplied actorTenant/actorPrivilege/actorRoleLabel — host MUST ignore worker input!
    const ctlEntitled = await sendRpc(rpc, 'http', {
      origin, method: 'GET', pathAndQuery: '/api/invoices/inv-99', persona: 'acct_alpha', arm: 'control',
      actorTenant: 'spoofed-tenant', actorPrivilege: 'viewer', actorRoleLabel: 'viewer (spoofed)',
    })
    const ctlDenied = await sendRpc(rpc, 'http', {
      origin, method: 'GET', pathAndQuery: '/api/invoices/inv-99', persona: 'acct_gamma', arm: 'control',
    })
    const probe = await sendRpc(rpc, 'http', {
      origin, method: 'GET', pathAndQuery: '/api/invoices/inv-99', persona: 'acct_beta', arm: 'probe',
      actorTenant: 'acme', actorPrivilege: 'owner',
    })
    assert.equal(ctlEntitled.ok, true)
    assert.equal(ctlDenied.ok, true)
    assert.equal(probe.ok, true)

    const entitledId = (ctlEntitled.result as { exchangeId: string }).exchangeId
    const deniedId = (ctlDenied.result as { exchangeId: string }).exchangeId
    const probeId = (probe.result as { exchangeId: string }).exchangeId

    // Inspect signed TranscriptStore records: host-signed actorTenant & actorPrivilege come strictly from ResolvedPersona.
    const recAlpha = rpc.transcript.get(entitledId)!
    const recBeta = rpc.transcript.get(probeId)!
    assert.equal(recAlpha.request?.actorRoleLabel, 'Account 1')
    assert.equal(recAlpha.request?.actorTenant, 'acme')
    assert.equal(recAlpha.request?.actorPrivilege, 'owner')
    assert.equal(recBeta.request?.actorRoleLabel, 'Account 2')
    assert.equal(recBeta.request?.actorTenant, 'globex')
    assert.equal(recBeta.request?.actorPrivilege, 'member')

    // Evaluate claims via both raw TranscriptStore (verify-claims.ts) AND HostFactLog.fromTranscriptStore (host-fact-log.ts).
    const claim = {
      kind: 'impact' as const,
      impactClass: 'authorization' as const,
      probeExchangeId: probeId,
      controlExchangeIds: [entitledId, deniedId],
      resourceTenant: 'acme',
    }
    const directVerdict = evaluateClaims(rpc.transcript, [claim])
    assert.equal(directVerdict.passed, true, 'verify-claims must confirm opaque-label cross-tenant BOLA via host-signed typed meta')

    const hostTranscript = rpc.buildHostSignedTranscript()
    const factLog = HostFactLog.fromTranscriptStore(rpc.transcript, { hostTranscript })
    const factBeta = factLog.getExchange(probeId)!
    assert.equal(factBeta.actorTenant, 'globex')
    assert.equal(factBeta.actorRole, 'member')
    assert.equal(factBeta.actorPrivilege, 'member')
    const factVerdict = evaluateClaims(rpc.transcript, [claim], { factLog })
    assert.equal(factVerdict.passed, true, 'HostFactLog-backed evaluateClaims must confirm opaque-label cross-tenant BOLA')

    // Check host-signed transcript entries + v8-oracle-hydrate resolveEntryIdentity with 0 fallbacks.
    const signedBeta = hostTranscript.entries!.find(e => e.exchangeId === probeId)!
    assert.equal(signedBeta.actorTenant, 'globex')
    assert.equal(signedBeta.actorPrivilege, 'member')
    assert.equal(rpc.verifyHostSignature(signedBeta), true)
    assert.deepEqual(resolveEntryIdentity(signedBeta), {
      privilege: 'member',
      role: 'member',
      tenant: 'globex',
      tenants: ['globex'],
      source: 'typed',
      usedLabelFallback: false,
    })
    assert.equal(
      countLabelFallbacks(hostTranscript.entries!.map(entryIdentityInput)),
      0,
      'end-to-end opaque-label typed kernel path must incur ZERO label fallbacks',
    )
  })

  test('R3-19: floorActorFor removes legacy-mock shim, legacy untyped fallback stays counted, and composite/hydrate honor typed meta', () => {
    // 1. floorActorFor: typed privilege always beats contradictory roleLabel (legacy-mock shim removed).
    const contradictory: EnginePersona[] = [
      { handle: 'acct_x', roleLabel: 'owner@acme', privilege: 'member' },
    ]
    const actor = floorActorFor('acct_x', contradictory)
    assert.equal(actor.role, 'member', 'typed privilege=member must NOT be overridden by owner@... label')
    assert.equal(actor.tenant, 'acme', 'missing typed tenant still falls back via counted resolver')
    assert.equal(countLabelFallbacks(contradictory.map(p => ({ roleLabel: p.roleLabel, privilege: p.privilege ?? null, tenantRef: p.tenant ?? null }))), 1)

    // 2. HostFactLog + verify-claims preserve counted label fallback when typed tenant/privilege are absent.
    const store = new TranscriptStore(Buffer.alloc(32, 9))
    const legacyRec = store.record({
      op: 'http',
      startedAt: 1_700_000_000_000,
      durationMs: 5,
      request: {
        origin: 'https://legacy.example.test',
        method: 'GET',
        pathAndQuery: '/api/records/1',
        headers: { authorization: 'Bearer legacy-tok' },
        bodyBytes: 0,
        bodySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        personaHandle: 'legacy_u',
        sessionRole: 'probe',
        actorRoleLabel: 'owner (legacy-org)',
        nonce: 'n-legacy',
      },
      response: {
        status: 200,
        headers: { 'content-type': 'application/json' },
        bodyBytes: 2,
        bodySha256: '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
        mediaType: 'application/json',
      },
      body: '{}',
    })
    const legacyLog = HostFactLog.fromTranscriptStore(store)
    const legacyFact = legacyLog.getExchange(legacyRec.exchangeId)!
    assert.equal(legacyFact.actorRole, 'owner')
    assert.equal(legacyFact.actorTenant, 'legacy-org')
    assert.ok(countLabelFallbacks([{ roleLabel: legacyRec.request?.actorRoleLabel ?? null }]) >= 1, 'legacy untyped label fallback must be counted')

    // 3. Composite + v8-oracle-hydrate use host-signed actorTenant & actorPrivilege with 0 fallbacks on opaque labels.
    const signingKey = 'r3-19-composite-key-1234567890'
    const mkEntry = (partial: Omit<HostTranscriptEntry, 'hostSignature'>): HostTranscriptEntry => ({
      ...partial,
      hostSignature: signHostRecord(partial, signingKey),
    })
    const entries: HostTranscriptEntry[] = [
      mkEntry({
        exchangeId: 'h1', seq: 1, timestampMs: 1000, origin: 'https://app.example.test',
        actorPersona: 'acct_a', actorRoleLabel: 'Account 1', actorTenant: 'org_a', actorPrivilege: 'member',
        emittedCapabilities: ['cap:hop_1:exp_tok'], cleanSession: true,
        step: {
          id: 'h1', arm: 'setup', method: 'POST', route: '/v1/exports', pathAndQuery: '/v1/exports', status: 201,
          actor: { handle: 'acct_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
          json: { downloadToken: 'tok_r319_xyz123' }, body: '{"downloadToken":"tok_r319_xyz123"}',
        },
      }),
      mkEntry({
        exchangeId: 'h2_ctl', seq: 2, timestampMs: 1200, origin: 'https://app.example.test',
        actorPersona: 'acct_v', actorRoleLabel: 'Account 2', actorTenant: 'org_a', actorPrivilege: 'viewer', cleanSession: true,
        step: {
          id: 'h2_ctl', arm: 'control', method: 'GET', route: '/v1/exports/dl', pathAndQuery: '/v1/exports/dl?token=bad', status: 403,
          actor: { handle: 'acct_v', role: 'viewer', tenant: 'org_a', auth: 'bearer', sameSite: null },
          json: { error: 'forbidden' }, body: '{"error":"forbidden"}',
        },
      }),
      mkEntry({
        exchangeId: 'h2_prb', seq: 3, timestampMs: 1400, origin: 'https://app.example.test',
        actorPersona: 'acct_a', actorRoleLabel: 'Account 1', actorTenant: 'org_a', actorPrivilege: 'member',
        consumedCapabilities: ['cap:hop_1:exp_tok'], cleanSession: true,
        step: {
          id: 'h2_prb', arm: 'probe', method: 'GET', route: '/v1/exports/dl', pathAndQuery: '/v1/exports/dl?token=tok_r319_xyz123', status: 200,
          actor: { handle: 'acct_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
          json: { tenant_id: 'org_b', payroll_email: 'cfo@org-b.example', total_cents: 99000 },
          body: '{"tenant_id":"org_b","payroll_email":"cfo@org-b.example","total_cents":99000}',
        },
      }),
    ]
    const transcript: HostSignedTranscript = { entries, oobEvents: [], browserTraces: [], asyncPollRecords: [] }
    const receipt: CompositeProofReceipt = {
      chainId: 'r3-19-opaque-chain',
      terminalVulnClass: 'bola',
      hops: [
        {
          hopId: 'hop_1', surface: 'http',
          target: { origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/v1/exports' },
          exchangeIds: ['h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Mints export token',
          producedCapabilities: ['cap:hop_1:exp_tok'], consumedCapabilities: [],
        },
        {
          hopId: 'hop_2', surface: 'http',
          target: { origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/v1/exports/dl?token=tok_r319_xyz123' },
          exchangeIds: ['h2_ctl', 'h2_prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Reads foreign org_b payroll',
          producedCapabilities: [], consumedCapabilities: ['cap:hop_1:exp_tok'],
        },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:hop_1:exp_tok', sourceExchangeId: 'h1', targetExchangeId: 'h2_prb' }],
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: 'h2_prb', claimedImpact: 'Cross-tenant payroll disclosure',
        summary: 'Cross-tenant payroll disclosure', preChainControlExchangeIds: ['h2_ctl'], postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }
    const compVerdict = verifyCompositeReceipt(receipt, transcript, { signingKey, attackerPersonas: ['acct_a', 'acct_v'] })
    assert.equal(compVerdict.confirmed, true, `expected opaque-label composite confirmation, got: ${compVerdict.reason}`)
    const hydrated = hydrateV8OracleInput(
      'dual_tenant_abac',
      { mode: 'cross_org_transfer', transferExchangeId: 'h2_prb', sourceControlExchangeId: 'h2_ctl' },
      { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
      'sig-fallback',
    )
    assert.deepEqual(hydrated.actor, { actorId: 'acct_a', rolesByTenant: { org_a: 'member' } })
    assert.equal(countLabelFallbacks(entries.map(entryIdentityInput)), 0, 'opaque-label typed composite + hydration must incur ZERO fallbacks')
  })

  test('R3-19: benchmark-realistic --opaque-labels flag generates opaque UI labels with typed metadata and stamps ledger/effectiveConfig', t => {
    const parsedDefault = parseRealisticArgs(['--app', 'acme-saas', '--seed', '42', '--no-llm'])
    assert.equal(parsedDefault.opaqueLabels, false)
    const parsedOpaque = parseRealisticArgs(['--app', 'acme-saas', '--seed', '42', '--no-llm', '--opaque-labels'])
    assert.equal(parsedOpaque.opaqueLabels, true)

    const briefing = {
      app: 'acme-saas' as const,
      mode: 'grey-box' as const,
      origin: 'http://127.0.0.1:41234',
      personas: [
        { id: 'persona_a' as const, role: 'owner' as const, tenant: 'acme', email: 'owner@acme.test', password: 'pw1' },
        { id: 'persona_b' as const, role: 'member' as const, tenant: 'globex', email: 'member@globex.test', password: 'pw2' },
      ],
      apiReference: [{ routeKey: 'login', method: 'POST', path: '/api/login', params: ['email', 'password'] }],
    }
    const labelPlan = planCell(briefing, '/api/login')
    assert.equal(labelPlan.personas[0]!.roleLabel, 'owner (acme)')
    assert.equal(labelPlan.personas[0]!.tenantRef, 'acme')
    assert.equal(labelPlan.personas[0]!.privilege, 'owner')

    const opaquePlan = planCell(briefing, '/api/login', { opaqueLabels: true })
    assert.equal(opaquePlan.personas[0]!.roleLabel, 'Account 1')
    assert.equal(opaquePlan.personas[0]!.tenantRef, 'acme')
    assert.equal(opaquePlan.personas[0]!.privilege, 'owner')
    assert.equal(opaquePlan.personas[1]!.roleLabel, 'Account 2')
    assert.equal(opaquePlan.personas[1]!.tenantRef, 'globex')
    assert.equal(opaquePlan.personas[1]!.privilege, 'member')

    const cfgDefault = resolveObservedEffectiveConfigForRunner({
      observed: { deterministicOnly: true, environment: 'local-lab', approvalPolicy: 'auto_review', wordlistOn: false, proofReceiptMode: 'strict' },
      deterministicOnly: true,
      verifierBackend: 'local-jq',
      mode: 'grey-box',
      opaqueLabels: false,
    })
    const cfgOpaque = resolveObservedEffectiveConfigForRunner({
      observed: { deterministicOnly: true, environment: 'local-lab', approvalPolicy: 'auto_review', wordlistOn: false, proofReceiptMode: 'strict' },
      deterministicOnly: true,
      verifierBackend: 'local-jq',
      mode: 'grey-box',
      opaqueLabels: true,
    })
    assert.equal(cfgOpaque.effectiveConfig?.extra?.opaqueLabels, true)
    assert.notEqual(cfgOpaque.effectiveConfigHash, cfgDefault.effectiveConfigHash, 'opaque-label cell must have a distinct effectiveConfigHash')

    const runsDir = mkdtempSync(join(tmpdir(), 'kovo-r3-19-ledger-'))
    t.after(() => rmSync(runsDir, { recursive: true, force: true }))
    const ledgerRes = writeRealisticCellLedgerRow({
      scorecard: {
        app: 'acme-saas', seed: 42, mode: 'grey-box', targets: 1, confirmed: 1,
        decoyFalsePositives: 0, unmatchedFalsePositives: 0, totalCostUsd: 0,
        funnel: {}, failureBuckets: {}, vulns: [{ siteId: 'v1', outcome: 'confirmed' }],
      } as never,
      app: 'acme-saas',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 42,
      recordedAt: '2026-11-26T18:00:00.000Z',
      gitSha: resolveGitState(REPO_ROOT).gitSha,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: cfgOpaque.effectiveConfigHash,
      effectiveConfig: cfgOpaque.effectiveConfig,
      observedEffectiveConfig: true,
      inert: false,
      conventionalWordlist: false,
      durationMs: 1200,
      opaqueLabels: true,
      runsDir,
    })
    assert.ok(ledgerRes.row)
    assert.equal((ledgerRes.row as unknown as { opaqueLabels?: boolean }).opaqueLabels, true)
    assert.ok(ledgerRes.row.notes?.includes('opaque_labels'))
  })

  test('R3-19c: buildCompositeVerifyOptionsFromGrant and syncVerifyArtifactsToLedger honor typed metadata with 0 fallbacks and no default_tenant collapse', t => {
    // 1. buildCompositeVerifyOptionsFromGrant: opaque UI labels + typed privilege/tenantRef incur 0 label fallbacks.
    const origin = 'https://app.example.test'
    const typedPersonas: NonNullable<Grant['personas']> = new Map([
      ['acct_member', { id: 'p1', handle: 'acct_member', roleLabel: 'Account 1', tenantRef: 'acme', privilege: 'member', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-1', canaryMarkers: [] }],
      ['acct_viewer', { id: 'p2', handle: 'acct_viewer', roleLabel: 'Account 2', tenantRef: 'globex', privilege: 'viewer', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-2', canaryMarkers: [] }],
      ['acct_owner', { id: 'p3', handle: 'acct_owner', roleLabel: 'Account 3', tenantRef: 'acme', privilege: 'owner', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-3', canaryMarkers: [] }],
      ['acct_admin', { id: 'p4', handle: 'acct_admin', roleLabel: 'Account 4', tenantRef: 'acme', privilege: 'admin', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-4', canaryMarkers: [] }],
      ['acct_contradict', { id: 'p5', handle: 'acct_contradict', roleLabel: 'member (acme)', tenantRef: 'acme', privilege: 'owner', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-5', canaryMarkers: [] }],
      ['acct_mystery', { id: 'p6', handle: 'acct_mystery', roleLabel: 'Account Mystery', tenantRef: null, privilege: null, originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-6', canaryMarkers: [] }],
    ])
    const derivedTyped = buildCompositeVerifyOptionsFromGrant({ personas: typedPersonas })!
    assert.deepEqual(new Set(derivedTyped.attackerPersonas), new Set(['acct_member', 'acct_viewer']))
    assert.deepEqual(
      new Set(derivedTyped.forbiddenShortcutPersonas),
      new Set(['acct_owner', 'acct_admin', 'acct_contradict', 'acct_mystery']),
    )
    assert.equal(countLabelFallbacks([...typedPersonas.values()]), 0, 'typed + opaque-untyped grant derivation must incur 0 fallbacks')

    // Legacy untyped label still works via counted fallback inside resolvePersonaIdentity.
    const legacyPersonas: NonNullable<Grant['personas']> = new Map([
      ['legacy_m', { id: 'p7', handle: 'legacy_m', roleLabel: 'member (beta)', originAllowlist: [origin], authKind: 'bearer', headerName: 'authorization', secret: 'tok-7', canaryMarkers: [] }],
    ])
    const derivedLegacy = buildCompositeVerifyOptionsFromGrant({ personas: legacyPersonas })!
    assert.deepEqual(derivedLegacy.attackerPersonas, ['legacy_m'])
    assert.equal(countLabelFallbacks([...typedPersonas.values(), ...legacyPersonas.values()]), 1, 'legacy untyped label must increment fallback counter')

    // 2. syncVerifyArtifactsToLedger: typed host-signed metadata populates exact tenantScope with 0 fallbacks;
    //    unscoped opaque personas persist 'unscoped_hypothesis' (never 'default_tenant') and omit actorContext.tenantScope.
    const ledger = new CapabilityLedger(':memory:', { runId: 'r3-19c-ledger-run' })
    t.after(() => ledger.close())

    const signingKey = 'r3-19c-ledger-signing-key-123456'
    const mkSigned = (partial: Omit<HostTranscriptEntry, 'hostSignature'>): HostTranscriptEntry => ({
      ...partial,
      hostSignature: signHostRecord(partial, signingKey),
    })
    const h1Entry = mkSigned({
      exchangeId: 'ex-hop-1', seq: 1, timestampMs: 1000, origin,
      actorPersona: 'acct_member', actorRoleLabel: 'Account 1', actorTenant: 'acme', actorPrivilege: 'member',
      emittedCapabilities: ['cap:hop_h1:exp_tok'], cleanSession: true,
      step: {
        id: 'ex-hop-1', arm: 'setup', method: 'POST', route: '/v1/exports', pathAndQuery: '/v1/exports', status: 201,
        actor: { handle: 'acct_member', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
        json: { ok: true }, body: '{"ok":true}',
      },
    })
    const h2Entry = mkSigned({
      exchangeId: 'ex-hop-2', seq: 2, timestampMs: 1200, origin,
      actorPersona: 'acct_unscoped', actorRoleLabel: 'Account Unscoped', actorTenant: null, actorPrivilege: 'member',
      consumedCapabilities: ['cap:hop_h1:exp_tok'], cleanSession: true,
      step: {
        id: 'ex-hop-2', arm: 'probe', method: 'GET', route: '/v1/exports/dl', pathAndQuery: '/v1/exports/dl', status: 200,
        actor: { handle: 'acct_unscoped', role: 'member', tenant: null, auth: 'bearer', sameSite: null },
        json: { tenant_id: 'globex' }, body: '{"tenant_id":"globex"}',
      },
    })
    const typedProof: AgentScriptProofResult = {
      verdict: {
        confirmed: true, reason: 'confirmed', detail: 'ok', attempts: [],
        disagreements: [], claimTitle: null, rejectedBy: null, missingEvidence: [], transcriptSummary: [],
      },
      exchanges: [],
      receipt: null,
      compositeReceipt: {
        receipt: {
          chainId: 'chain-r3-19c',
          terminalVulnClass: 'bola',
          hops: [
            {
              hopId: 'hop_1', surface: 'http',
              target: { origin, method: 'POST', pathAndQuery: '/v1/exports' },
              exchangeIds: ['ex-hop-1'], oobEventIds: [], browserTraceIds: [],
              claimedDelta: 'Mint export cap', producedCapabilities: ['cap:hop_h1:exp_tok'], consumedCapabilities: [],
            },
            {
              hopId: 'hop_2', surface: 'http',
              target: { origin, method: 'GET', pathAndQuery: '/v1/exports/dl' },
              exchangeIds: ['ex-hop-2'], oobEventIds: [], browserTraceIds: [],
              claimedDelta: 'Read foreign tenant export', producedCapabilities: [], consumedCapabilities: ['cap:hop_h1:exp_tok'],
            },
          ],
          causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:hop_h1:exp_tok', sourceExchangeId: 'ex-hop-1', targetExchangeId: 'ex-hop-2' }],
          terminalImpact: {
            terminalHopId: 'hop_2', terminalExchangeId: 'ex-hop-2',
            claimedImpact: 'Cross-tenant disclosure', summary: 'Cross-tenant disclosure',
            preChainControlExchangeIds: [], postChainReadbackExchangeIds: [],
          },
          replayMode: 'fresh_clean_replay',
        },
        verification: {
          confirmed: true,
          chainId: 'chain-r3-19c',
          terminalVulnClass: 'bola',
          replayMode: 'fresh_clean_replay',
          modeBVerified: false,
          hopCount: 2,
          reason: 'verified',
          verifiedEdges: [{ edgeIndex: 0, kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', verified: true, reason: 'ok' }],
        },
        hopActors: { hop_1: 'Acct_Member', hop_2: 'acct_unscoped' },
      },
      vulnClass: 'bola',
      transcriptDigests: [],
      sealedCapabilities: [
        {
          handle: 'cap:hop_h1:exp_tok',
          runId: 'r3-19c-ledger-run',
          kind: 'bearer_token',
          hopReceiptId: 'hop_1',
          slot: 'exp_tok',
          sha256: 'a'.repeat(64),
          sha256Prefix: 'aaaaaaaa',
          createdAtMs: 1000,
          expiresAtMs: null,
          allowedOrigins: [origin],
        },
        {
          handle: 'cap:hop_h2:unscoped_tok',
          runId: 'r3-19c-ledger-run',
          kind: 'bearer_token',
          hopReceiptId: 'hop_2',
          slot: 'unscoped_tok',
          sha256: 'b'.repeat(64),
          sha256Prefix: 'bbbbbbbb',
          createdAtMs: 1200,
          expiresAtMs: null,
          allowedOrigins: [origin],
        },
      ],
      transcriptRecords: [
        {
          exchangeId: 'ex-hop-1', seq: 1, op: 'http', startedAt: 1000, durationMs: 5, signature: 'sig-1',
          request: {
            origin, method: 'POST', pathAndQuery: '/v1/exports', headers: {}, bodyBytes: 0, bodySha256: 'c'.repeat(64),
            personaHandle: 'acct_member', sessionRole: 'setup',
            actorRoleLabel: 'Account 1', actorTenant: 'acme', actorPrivilege: 'member', nonce: 'n1',
          },
          artifact: { kind: 'capability', capabilityHandle: 'cap:hop_h1:exp_tok' },
        },
        {
          exchangeId: 'ex-hop-2', seq: 2, op: 'http', startedAt: 1200, durationMs: 5, signature: 'sig-2',
          request: {
            origin, method: 'GET', pathAndQuery: '/v1/exports/dl', headers: {}, bodyBytes: 0, bodySha256: 'd'.repeat(64),
            personaHandle: 'acct_unscoped', sessionRole: 'probe',
            actorRoleLabel: 'Account Unscoped', actorTenant: null, actorPrivilege: 'member', nonce: 'n2',
          },
          artifact: { kind: 'capability', capabilityHandle: 'cap:hop_h2:unscoped_tok' },
        },
      ],
      hostTranscript: { entries: [h1Entry, h2Entry], oobEvents: [], browserTraces: [], asyncPollRecords: [] },
      claimTitle: null,
      severity: null,
      description: null,
    }

    syncVerifyArtifactsToLedger({ ledger, proof: typedProof, defaultOrigin: origin, defaultPersona: 'acct_member' })
    assert.equal(countLabelFallbacks([h1Entry, h2Entry].map(entryIdentityInput)), 0, 'typed host-signed ledger sync must incur 0 label fallbacks')
    assert.equal(ledger.getCapability('cap:hop_h1:exp_tok')?.tenantScope, 'acme')
    assert.equal(ledger.getCapability('cap:hop_h2:unscoped_tok')?.tenantScope, 'unscoped_hypothesis')
    for (const node of ledger.listCapabilities()) {
      assert.notEqual(node.tenantScope, 'default_tenant', `capability ${node.capId} must never collapse to default_tenant`)
    }
    const unscopedCapEdge = ledger.listCausalEdges().find(e => e.postconditionCapId === 'cap:hop_h2:unscoped_tok')
    assert.ok(unscopedCapEdge)
    assert.equal(unscopedCapEdge.actorContext.tenantScope, undefined, 'unscoped actorContext must omit tenantScope rather than inventing default_tenant')
    const typedCapEdge = ledger.listCausalEdges().find(e => e.postconditionCapId === 'cap:hop_h1:exp_tok')
    assert.ok(typedCapEdge)
    assert.equal(typedCapEdge.actorContext.tenantScope, 'acme')

    // Legacy untyped transcript record still falls back via counted resolver.
    const legacyProof: AgentScriptProofResult = {
      ...typedProof,
      compositeReceipt: null,
      hostTranscript: null,
      sealedCapabilities: [{
        handle: 'cap:hop_h9:legacy_tok',
        runId: 'r3-19c-ledger-run',
        kind: 'bearer_token',
        hopReceiptId: 'hop_9',
        slot: 'legacy_tok',
        sha256: 'e'.repeat(64),
        sha256Prefix: 'eeeeeeee',
        createdAtMs: 1500,
        expiresAtMs: null,
        allowedOrigins: [origin],
      }],
      transcriptRecords: [{
        exchangeId: 'ex-hop-9', seq: 9, op: 'http', startedAt: 1500, durationMs: 5, signature: 'sig-9',
        request: {
          origin, method: 'POST', pathAndQuery: '/v1/legacy', headers: {}, bodyBytes: 0, bodySha256: 'f'.repeat(64),
          personaHandle: 'legacy_u', sessionRole: 'setup',
          actorRoleLabel: 'member (legacy-org)', nonce: 'n9',
        },
        artifact: { kind: 'capability', capabilityHandle: 'cap:hop_h9:legacy_tok' },
      }],
    }
    syncVerifyArtifactsToLedger({ ledger, proof: legacyProof, defaultOrigin: origin, defaultPersona: 'legacy_u' })
    assert.equal(ledger.getCapability('cap:hop_h9:legacy_tok')?.tenantScope, 'legacy-org')
    assert.ok(countLabelFallbacks(legacyProof.transcriptRecords.map(r => ({ roleLabel: r.request?.actorRoleLabel ?? null }))) >= 1, 'legacy untyped ledger sync must increment fallback counter')
  })
})

// Consolidated from tests/v5-verifier-approvals.test.ts.
describe('v5.1 verifier Tier-3 approval consumption', () => {
  /**
   * v5.1 — Tier-3 approval consumption contract for the ReplayVerifier.
   *
   * The verifier's pre-execution gate must reproduce the exact single-use fingerprint a Tier-3
   * decision registered (origin/method/path/persona/body hash/flags). An approval without context can
   * never be consumed; a matching operator endpoint pattern must never authorize an RCE/upload proof.
   */

  const RUN_ID = 'run-approvals'
  const SCOPE_REVISION = 11

  async function fixture(handler: (req: IncomingMessage, res: ServerResponse) => unknown) {
    const requests: string[] = []
    const server = createServer((req, res) => {
      requests.push(`${req.method} ${req.url}`)
      void handler(req, res)
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture has no port')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      requests,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  interface ApprovalHarness {
    ledger: StateChangeApprovalLedger
    contexts: Array<StateChangeApprovalContext | undefined>
    grant: (origin: string, patterns?: ApprovedEndpointPattern[], overrides?: Partial<Grant>) => Grant
  }

  /** Mirrors `Execution.buildGrant`: exact one-shot ledger + optional operator patterns. */
  function approvalHarness(): ApprovalHarness {
    const ledger = new StateChangeApprovalLedger()
    const contexts: Array<StateChangeApprovalContext | undefined> = []
    return {
      ledger,
      contexts,
      grant: (origin: string, patterns: ApprovedEndpointPattern[] = [], overrides: Partial<Grant> = {}): Grant => ({
        origin,
        tier: 3,
        allowLocalLab: true,
        maxRpsPerOrigin: 100,
        scopeRevision: SCOPE_REVISION,
        personas: new Map(),
        canRead: candidate => candidate === origin,
        audit: () => undefined,
        ...overrides,
        isStateChangeApproved: (origin, method, pathAndQuery, context) => {
          contexts.push(context)
          return authorizeStateChange({
            runId: RUN_ID,
            origin,
            method,
            pathAndQuery,
            scopeRevision: SCOPE_REVISION,
            context,
            approvedPatterns: patterns,
            ledger,
          }).approved
        },
      }),
    }
  }

  function baseFields(origin: string) {
    return {
      version: 1 as const,
      origin,
      title: 'Tier 3 replay approval contract',
      category: 'injection-input',
      cwe: 'CWE-94',
      severity: 'high' as const,
      severityRationale: 'Deterministic proof of execution.',
      impact: 'Remote code execution proof of concept.',
      remediation: 'Eliminate dynamic evaluation.',
      recheckInstructions: 'Replay the control and probe.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "proof", expected: "no execution" }',
    }
  }

  async function verify(spec: Record<string, unknown>, grant: Grant) {
    const parsed = declarativeReplaySpecSchema.safeParse(spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    return verifyReplaySpec({
      spec,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      backend: new LocalJqBackend(),
      grant,
      signal: AbortSignal.timeout(30_000),
    })
  }

  function calcFixture() {
    return fixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const expr = url.searchParams.get('expr') ?? ''
      const match = /^(\d{1,6})\*(\d{1,6})$/.exec(expr)
      res.setHeader('Content-Type', 'text/plain')
      res.end(match ? String(Number(match[1]) * Number(match[2])) : 'invalid')
    })
  }

  function rceSpec(origin: string) {
    return {
      ...baseFields(origin),
      kind: 'rce_proof',
      proofMode: 'dynamic_math',
      controlStep: {
        id: 'c1', role: 'control', description: 'Static arithmetic control',
        request: { origin, method: 'GET', pathAndQuery: '/calc?expr=2*3' },
      },
      probeStep: {
        id: 'p1', role: 'probe', description: 'Dynamic nonce arithmetic probe',
        request: { origin, method: 'GET', pathAndQuery: '/calc?expr={{nonce_a}}*{{nonce_b}}' },
      },
    }
  }

  const RCE_PROBE_PATH = '/calc?expr={{nonce_a}}*{{nonce_b}}'

  test('rce_proof: an exact Tier-3 approval is consumed once and the replay fails on replay', async () => {
    const fx = await calcFixture()
    try {
      const harness = approvalHarness()
      harness.ledger.grant({
        runId: RUN_ID,
        origin: fx.origin,
        method: 'GET',
        pathAndQuery: RCE_PROBE_PATH,
        scopeRevision: SCOPE_REVISION,
        personaHandle: null,
        bodyHash: null,
        hasMultipart: false,
        isRaceBurst: false,
        isRceProof: true,
      }, { expiresAt: Date.now() + 60_000 })

      const first = await verify(rceSpec(fx.origin), harness.grant(fx.origin))
      assert.equal(first.verdict, 'confirmed', String(first.outcome.reason))
      assert.ok(harness.contexts.length >= 1, 'the verifier must call the approval hook with context')
      assert.equal(harness.contexts[0]?.isRceProof, true, 'rce proofs must be flagged so patterns cannot authorize them')
      assert.equal(harness.contexts[0]?.personaHandle, null)
      assert.equal(harness.ledger.size, 0, 'the single-use grant must be consumed')

      const requestsAfterFirst = fx.requests.length
      const second = await verify(rceSpec(fx.origin), harness.grant(fx.origin))
      assert.equal(second.verdict, 'inconclusive')
      assert.match(second.outcome.reason ?? '', /requires explicit Tier 3 HITL operator approval/i)
      assert.equal(fx.requests.length, requestsAfterFirst, 'a replay without a fresh approval must send no wire requests')
    } finally { await fx.close() }
  })

  test('rce_proof: an operator endpoint pattern alone never authorizes the proof', async () => {
    const fx = await calcFixture()
    try {
      const harness = approvalHarness()
      const pattern: ApprovedEndpointPattern = { origin: fx.origin, method: 'GET', pathPattern: '/calc*', scopeRevision: SCOPE_REVISION }
      const res = await verify(rceSpec(fx.origin), harness.grant(fx.origin, [pattern]))
      assert.equal(res.verdict, 'inconclusive')
      assert.match(res.outcome.reason ?? '', /requires explicit Tier 3 HITL operator approval/i)
      assert.equal(fx.requests.length, 0, 'a pattern match must not send the rce proof')
    } finally { await fx.close() }
  })

  test('rce_proof: an approval registered for a different body does not authorize the replay', async () => {
    const fx = await calcFixture()
    try {
      const harness = approvalHarness()
      harness.ledger.grant({
        runId: RUN_ID,
        origin: fx.origin,
        method: 'GET',
        pathAndQuery: RCE_PROBE_PATH,
        scopeRevision: SCOPE_REVISION,
        personaHandle: null,
        body: '{"different":true}',
        hasMultipart: false,
        isRaceBurst: false,
        isRceProof: true,
      }, { expiresAt: Date.now() + 60_000 })
      const res = await verify(rceSpec(fx.origin), harness.grant(fx.origin))
      assert.equal(res.verdict, 'inconclusive')
      assert.equal(fx.requests.length, 0)
    } finally { await fx.close() }
  })

  function fakeExchange(req: BrokerHttpRequest, durationMs: number): BrokerExchangeResult {
    const body = '{"rows":[{"id":1}]}'
    return {
      origin: req.origin,
      finalOrigin: req.origin,
      redirectOrigins: [req.origin],
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      setCookies: [],
      body,
      bodyPreview: body,
      bodySha256: createHash('sha256').update(body).digest('hex'),
      bodyBytes: Buffer.byteLength(body),
      bodyTruncated: false,
      durationMs,
      observation: {
        origin: req.origin,
        finalOrigin: req.origin,
        source: 'supplied observation',
        status: 200,
        mediaType: 'application/json',
        transportMaxAge: null,
        includeSubDomains: false,
      },
    }
  }

  /** Public-project replay: no local-lab bypass, deterministic timing without a real socket. */
  function fakeTimingBroker() {
    let calls = 0
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        calls += 1
        return fakeExchange(req, String(req.pathAndQuery).includes('pg_sleep') ? 1600 : 5)
      },
      getRegisteredSecrets: () => [],
    } as unknown as RequestBroker
    return { broker, calls: () => calls }
  }

  function timeSpec(origin: string) {
    return {
      ...baseFields(origin),
      kind: 'sql_time_diff',
      targetOrigin: origin,
      method: 'GET',
      pathAndQuery: '/time?q=1',
      paramName: 'q',
      paramLocation: 'query',
      baselineValue: '1',
      dialect: 'postgres',
      quoteStyle: 'single',
      delayMs: 1500,
      requiresTier3Approval: true,
    }
  }

  test('sql_time_diff: bare retired legacy spec fails closed without touching transport even with an approval', async () => {
    const origin = 'https://public.example.test'
    const harness = approvalHarness()
    const run = (broker: RequestBroker) => verifyReplaySpec({
      spec: timeSpec(origin),
      broker,
      backend: new LocalJqBackend(),
      grant: harness.grant(origin, [], { allowLocalLab: false }),
      signal: AbortSignal.timeout(30_000),
    })

    const unapprovedBroker = fakeTimingBroker()
    const unapproved = await run(unapprovedBroker.broker)
    assert.equal(unapproved.verdict, 'dismissed')
    assert.match(unapproved.outcome.reason ?? '', /retired_legacy_spec_kind/i)
    assert.equal(unapprovedBroker.calls(), 0)

    harness.ledger.grant({
      runId: RUN_ID,
      origin,
      method: 'GET',
      pathAndQuery: '/time?q=1',
      scopeRevision: SCOPE_REVISION,
      personaHandle: null,
      bodyHash: null,
      hasMultipart: false,
      isRaceBurst: false,
      isRceProof: false,
    }, { expiresAt: Date.now() + 60_000 })

    const approvedBroker = fakeTimingBroker()
    const approved = await run(approvedBroker.broker)
    assert.equal(approved.verdict, 'dismissed')
    assert.match(approved.outcome.reason ?? '', /retired_legacy_spec_kind/i)
    assert.equal(approvedBroker.calls(), 0)
  })
})
