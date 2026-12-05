// @fixes R2-09, R2-H-3, R2-H-23, H-2, H-23
/**
 * Group suite: bounded scoped approval leases and persona auth session hardening.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/r2-09-lease-bounds.test.ts
 *   - tests/r2-ws9-auth-sessions.test.ts
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import {
  DEFAULT_APPROVAL_LEASE_TTL_MS,
  DEFAULT_HOST_LEASE_MAX_USES,
  DEFAULT_PREFIX_LEASE_MAX_USES,
  DEFAULT_ROUTE_LEASE_MAX_USES,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  MAX_APPROVAL_LEASE_TTL_MS,
  MAX_APPROVAL_LEASE_USES,
  newRun,
  runCommand,
} from '../src/domain.ts'
import {
  detectSessionExpiry,
  extractSupabaseConfigFromText,
  isSupabaseCredentialHost,
  PersonaAuthError,
  PersonaAuthManager,
  PersonaSessionPool,
  scanJwtCandidatesLinear,
} from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  isSessionExpired,
  type MintedPersonaSession,
  type ResolvedPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  classifyRequestMutation,
  isDurableRouteLeaseEligible,
  RequestAdmissionEngine,
} from '../src/server/boundary/transport/request-admission.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { cloneWorkerPersona } from '../src/server/session-isolation.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store, STORE_SCHEMA_VERSION } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'

/** Await an event-driven promise, failing with `message` (instead of hanging) after `ms`. */
async function raceDeadline<T>(promise: Promise<T>, message: string, ms = 5_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms)
  })
  try {
    return await Promise.race([promise, deadline])
  } finally {
    clearTimeout(timer)
  }
}

describe('R2-09 bounded scoped approval leases (formerly r2-09-lease-bounds)', () => {
  /**
   * Regression & behavioral suite for R2-09 (Bounded Scoped Approval Leases):
   * - v11 migration adding typed `lease_scope`, `max_uses`, `cross_persona` with conservative backfill
   *   (legacy '/x/**' rows stay 'route', never widened into 'prefix'; only host sentinel -> 'host_nondestructive')
   * - Required finite TTL (default 30m, bounded) + expiry denial
   * - Required finite `maxUses` (25 route / 50 prefix & host) + atomic exhaustion denial
   * - Default persona binding + explicit `crossPersona: true` opt-in across store & RequestAdmissionEngine
   * - R2-01 mutation classification rejection (`isStructuralMutation`, `jsonrpc_destructive`,
   *   `jsonrpc_malformed`, `graphql_mutation_or_unverified`) from durable lease eligibility
   * - Honest original `riskLevel` audit attribution on bulk-approved cards (never hardcoded 'low')
   * - Server-side blast-radius preview computed over the run's real `endpoints` inventory
   */

  const ORIGIN = 'https://app.r2-09.example'
  const OTHER_ORIGIN = 'https://other.r2-09.example'

  function makeStore(t: test.TestContext): { store: Store; dir: string; dbPath: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-09-lease-bounds-'))
    const dbPath = join(dir, 'kovo.db')
    const store = new Store(dbPath)
    t.after(() => {
      try { store.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { store, dir, dbPath }
  }

  function setupTier3Run(store: Store, origins: string[] = [ORIGIN, OTHER_ORIGIN]) {
    const project = store.createProject({
      requestId: randomUUID(),
      name: `R2-09 Lease Bounds ${randomUUID().slice(0, 6)}`,
      environment: 'public',
      seeds: origins,
    })
    const created = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify bounded scoped approval leases and blast-radius preview',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }))
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }))
    const discovered = store.run(created.id)
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }))
    store.updateRun(discovered.id, { phase: 'investigation', status: 'running' })
    const approvedRun = store.run(discovered.id)
    const worker = store.makeWorker(
      approvedRun,
      'investigation',
      approvedRun.candidates[0],
      'Lease bounds test worker',
      'Verify lease bounds',
      { sourceOrigins: origins },
    )
    return { projectId: project.id, runId: discovered.id, run: approvedRun, worker }
  }

  test('R2-09 v11 migration: conservatively backfills legacy /x/** rows as route (never prefix) and host sentinels as host_nondestructive', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-09-v11-mig-'))
    const dbPath = join(dir, 'kovo.sqlite')
    t.after(() => { rmSync(dir, { recursive: true, force: true }) })

    // Seed a current DB, then downgrade approval_leases to pre-v11 shape (user_version = 10).
    const initial = new Store(dir)
    const { runId, run } = setupTier3Run(initial)
    const scopeRev = run.scopeRevision
    initial.close()

    const now = Date.now()
    const raw = new DatabaseSync(dbPath)
    try {
      raw.exec(`
      DROP TABLE approval_leases;
      CREATE TABLE approval_leases (
        id TEXT PRIMARY KEY NOT NULL,
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        scope_revision INTEGER NOT NULL,
        origin TEXT NOT NULL,
        method TEXT NOT NULL,
        route_pattern TEXT NOT NULL,
        persona_handle TEXT,
        status TEXT NOT NULL,
        source_approval_id TEXT,
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER,
        uses INTEGER NOT NULL DEFAULT 0,
        last_used_at INTEGER
      );
      CREATE UNIQUE INDEX approval_leases_route
        ON approval_leases (run_id, origin, method, route_pattern, scope_revision);
      CREATE INDEX approval_leases_run ON approval_leases (run_id, status);
      PRAGMA user_version = 10;
    `)
      const ins = raw.prepare(`
      INSERT INTO approval_leases (
        id, run_id, scope_revision, origin, method, route_pattern, persona_handle,
        status, source_approval_id, created_by, created_at, updated_at, expires_at, uses, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL, 'operator', ?, ?, NULL, 0, NULL)
    `)
      // Legacy glob-shaped pattern row from pre-e9e5ffd — MUST NOT widen into 'prefix'.
      ins.run('legacy-glob-row', runId, scopeRev, ORIGIN, 'POST', '/x/**', null, now, now)
      // Legacy exact route row with NULL expires_at.
      ins.run('legacy-route-row', runId, scopeRev, ORIGIN, 'POST', '/api/items/*', null, now, now)
      // Legacy explicit host non-destructive sentinel row.
      ins.run(
        'legacy-host-row', runId, scopeRev, OTHER_ORIGIN,
        HOST_NONDESTRUCTIVE_LEASE_METHOD, HOST_NONDESTRUCTIVE_LEASE_PATTERN, null, now, now,
      )
    } finally {
      raw.close()
    }

    // Reopen with Store to run v11 migration.
    const migrated = new Store(dir)
    t.after(() => { try { migrated.close() } catch { /* already closed */ } })
    const version = Number((migrated.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version)
    assert.equal(version, STORE_SCHEMA_VERSION)
    assert.equal(STORE_SCHEMA_VERSION, 13)

    const leases = migrated.listApprovalLeases(runId, 'active')
    const byId = new Map(leases.map(l => [l.id, l]))

    const legacyGlob = byId.get('legacy-glob-row')!
    assert.equal(legacyGlob.leaseScope, 'route', 'legacy /x/** row MUST backfill conservatively as route, never prefix')
    assert.equal(legacyGlob.maxUses, DEFAULT_ROUTE_LEASE_MAX_USES)
    assert.equal(legacyGlob.crossPersona, false)
    assert.ok(typeof legacyGlob.expiresAt === 'number' && legacyGlob.expiresAt > now, 'active NULL expires_at must backfill finite TTL')

    // Legacy '/x/**' row backfilled as 'route' MUST NOT authorize subtree paths!
    assert.equal(migrated.leaseAuthorizes(runId, ORIGIN, 'POST', '/x/sub/path'), false, 'legacy /x/** row must NOT authorize /x/sub/path')
    assert.equal(migrated.leaseAuthorizes(runId, ORIGIN, 'POST', '/x/nested/deep/delete'), false)

    // Legacy route row still authorizes its exact normalized route.
    const legacyRoute = byId.get('legacy-route-row')!
    assert.equal(legacyRoute.leaseScope, 'route')
    assert.equal(migrated.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/items/42'), true)

    // Legacy host sentinel row backfilled as 'host_nondestructive'.
    const legacyHost = byId.get('legacy-host-row')!
    assert.equal(legacyHost.leaseScope, 'host_nondestructive')
    assert.equal(legacyHost.maxUses, DEFAULT_HOST_LEASE_MAX_USES)
    assert.equal(migrated.leaseAuthorizes(runId, OTHER_ORIGIN, 'PATCH', '/api/profile'), true)
    assert.equal(migrated.leaseAuthorizes(runId, OTHER_ORIGIN, 'DELETE', '/api/profile'), false)

    // CHECK constraint on lease_scope rejects invalid values.
    assert.throws(() => {
      migrated.client.prepare(`
      INSERT INTO approval_leases (
        id, run_id, scope_revision, origin, method, route_pattern, lease_scope,
        persona_handle, cross_persona, status, created_by, created_at, updated_at, expires_at, uses, max_uses
      ) VALUES ('bad-scope', ?, ?, ?, 'POST', '/bad', 'wildcard', NULL, 0, 'active', 'operator', ?, ?, ?, 0, 10)
    `).run(runId, scopeRev, ORIGIN, now, now, now + 60_000)
    }, /CHECK constraint/i)

    // Idempotent reopen preserves v11 state cleanly.
    migrated.close()
    const reopened = new Store(dir)
    t.after(() => { try { reopened.close() } catch { /* already closed */ } })
    assert.equal(reopened.migrationReport.applied.length, 0)
    assert.equal(reopened.leaseAuthorizes(runId, ORIGIN, 'POST', '/x/sub/path'), false)
  })

  test('R2-09 required TTL & expiry denial: durable leases always get finite expiresAt and deny once expired', t => {
    const { store } = makeStore(t)
    const { runId, run } = setupTier3Run(store)

    // Default durable lease gets finite 30-minute TTL and bounded maxUses.
    const before = Date.now()
    const defaultLease = store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/notes/123',
    })
    assert.ok(defaultLease.expiresAt !== null && Number.isFinite(defaultLease.expiresAt), 'durable lease must never have expiresAt=null')
    assert.ok(
      defaultLease.expiresAt! >= before + DEFAULT_APPROVAL_LEASE_TTL_MS - 1_000 &&
      defaultLease.expiresAt! <= Date.now() + DEFAULT_APPROVAL_LEASE_TTL_MS + 1_000,
      'default durable lease TTL should be 30 minutes',
    )
    assert.equal(defaultLease.maxUses, DEFAULT_ROUTE_LEASE_MAX_USES)
    assert.equal(defaultLease.leaseScope, 'route')

    // Null / non-finite / excessive TTL must be rejected.
    assert.throws(() => store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/null-ttl',
      expiresInMs: null as unknown as number,
    }), /finite expiresInMs/i)
    assert.throws(() => store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/huge-ttl',
      expiresInMs: MAX_APPROVAL_LEASE_TTL_MS + 60_000,
    }), /cannot exceed/i)

    // Expired lease is denied and flipped to status='expired'.
    const shortLease = store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/profile',
      expiresInMs: 60_000,
    })
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), true)

    // Force expiry timestamp into the past.
    store.client.prepare('UPDATE approval_leases SET expires_at = ? WHERE id = ?').run(Date.now() - 10, shortLease.id)
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), false, 'expired lease must deny')
    const afterRow = store.listApprovalLeases(runId).find(l => l.id === shortLease.id)!
    assert.equal(afterRow.status, 'expired', 'expired lease should transition to expired status')
  })

  test('R2-09 maxUses exhaustion denial: atomic cap enforced on every use and transitions lease to expired', t => {
    const { store } = makeStore(t)
    const { runId, run } = setupTier3Run(store)

    // Reject invalid maxUses bounds.
    assert.throws(() => store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/capped',
      maxUses: 0,
    }), /maxUses/i)
    assert.throws(() => store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/capped',
      maxUses: MAX_APPROVAL_LEASE_USES + 1,
    }), /maxUses/i)

    const capped = store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orders/1',
      maxUses: 3,
    })
    assert.equal(capped.maxUses, 3)

    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/1'), true, 'use 1/3')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/2'), true, 'use 2/3')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/3'), true, 'use 3/3')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/4'), false, 'use 4/3 MUST be denied')

    const exhausted = store.listApprovalLeases(runId).find(l => l.id === capped.id)!
    assert.equal(exhausted.uses, 3)
    assert.equal(exhausted.status, 'expired', 'exhausted lease must transition to expired')
    assert.equal(store.runDetail(runId).approvalLeases.some(l => l.id === capped.id), false, 'exhausted lease must leave active detail list')
  })

  test('R2-09 persona binding by default + explicit crossPersona opt-in across store, bulk-approval, and RequestAdmissionEngine', t => {
    const { store } = makeStore(t)
    const { runId, run, worker } = setupTier3Run(store)

    const aliceCard = store.createApprovalRequest(run, worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/projects/10',
      personaHandle: 'alice',
      rationale: 'Alice write probe',
      requestPreview: '{"title":"a"}',
      riskLevel: 'medium',
    })
    const bobCard = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/projects/20',
      personaHandle: 'bob',
      rationale: 'Bob write probe on same route',
      requestPreview: '{"title":"b"}',
      riskLevel: 'medium',
    })

    // Approve Alice's card with default route scope (persona-bound, crossPersona=false).
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: aliceCard.id,
      decision: 'approved',
      scope: 'route',
    }))

    // Bob's pending card MUST remain pending because default lease is persona-bound to Alice.
    assert.equal(store.getApprovalRequest(runId, aliceCard.id).status, 'approved')
    assert.equal(store.getApprovalRequest(runId, bobCard.id).status, 'pending', 'persona-bound lease must not bulk-approve other persona')

    // Direct store authorization checks.
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/projects/30', 'alice'), true, 'bound persona allowed')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/projects/30', 'bob'), false, 'cross-persona MUST be denied by default')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/projects/30', null), false, 'missing persona MUST be denied for persona-bound lease')

    // RequestAdmissionEngine enforces persona binding end-to-end.
    const engine = new RequestAdmissionEngine()
    const grant = {
      tier: 3 as const,
      canRead: (o: string) => o === ORIGIN,
      scopePolicy: store.scopePolicy(runId),
      approvalPolicy: 'auto_review' as const,
      approvalLeases: store.approvalLeaseAuthorizer(runId),
      isStateChangeApproved: () => false,
    }
    const aliceDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/projects/40',
      personaHandle: 'alice',
      headers: { 'Content-Type': 'application/json' },
      body: '{"ok":true}',
    }, grant)
    assert.equal(aliceDecision.allowed, true)
    assert.equal(aliceDecision.reasonCode, 'allowed_approval_lease')

    const bobDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/projects/40',
      personaHandle: 'bob',
      headers: { 'Content-Type': 'application/json' },
      body: '{"ok":true}',
    }, grant)
    assert.equal(bobDecision.allowed, false, 'RequestAdmissionEngine must deny cross-persona under persona-bound lease')
    assert.equal(bobDecision.reasonCode, 'approval_required')

    // Now opt into crossPersona: true (e.g. BOLA/IDOR differential run).
    const diffAliceCard = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/docs/1',
      personaHandle: 'alice',
      rationale: 'BOLA differential control write',
      requestPreview: '{"name":"v1"}',
      riskLevel: 'medium',
    })
    const diffBobCard = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/docs/2',
      personaHandle: 'bob',
      rationale: 'BOLA differential variant write',
      requestPreview: '{"name":"v2"}',
      riskLevel: 'medium',
    })
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: diffAliceCard.id,
      decision: 'approved',
      scope: 'route',
      crossPersona: true,
      maxUses: 10,
      expiresInMs: 15 * 60_000,
    }))

    assert.equal(store.getApprovalRequest(runId, diffBobCard.id).status, 'approved', 'crossPersona opt-in bulk-approves matching pending card')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/docs/9', 'alice'), true)
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/docs/9', 'bob'), true, 'crossPersona opt-in allows Bob')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/docs/9', null), true, 'crossPersona opt-in allows null persona')

    const bobCrossDecision = engine.admit({
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/docs/11',
      personaHandle: 'bob',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"v3"}',
    }, grant)
    assert.equal(bobCrossDecision.allowed, true)
    assert.equal(bobCrossDecision.reasonCode, 'allowed_approval_lease')

    // Host non-destructive lease also binds to card persona by default unless crossPersona: true.
    const hostCard = store.createApprovalRequest(store.run(runId), worker, {
      origin: OTHER_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/comments',
      personaHandle: 'alice',
      rationale: 'Host non-destructive write',
      requestPreview: '{"body":"ok"}',
      riskLevel: 'low',
    })
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: hostCard.id,
      decision: 'approved',
      scope: 'host_nondestructive',
    }))
    assert.equal(store.leaseAuthorizes(runId, OTHER_ORIGIN, 'PUT', '/api/profile', 'alice'), true)
    assert.equal(store.leaseAuthorizes(runId, OTHER_ORIGIN, 'PUT', '/api/profile', 'bob'), false, 'host lease must bind to persona by default')
  })

  test('R2-09 RequestAdmissionEngine rejects structural/destructive R2-01 classifications from durable leases', t => {
    const { store } = makeStore(t)
    const { runId, run } = setupTier3Run(store)

    // Grant permissive cross-persona host + route leases so any rejection MUST come from classification eligibility.
    store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: HOST_NONDESTRUCTIVE_LEASE_METHOD,
      pathAndQuery: HOST_NONDESTRUCTIVE_LEASE_PATTERN,
      leaseScope: 'host_nondestructive',
      crossPersona: true,
    })
    store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/items/42',
      leaseScope: 'route',
      crossPersona: true,
    })
    store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      leaseScope: 'route',
      crossPersona: true,
    })
    store.grantApprovalLease(run, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      leaseScope: 'route',
      crossPersona: true,
    })

    const engine = new RequestAdmissionEngine()
    const grant = {
      tier: 3 as const,
      canRead: (o: string) => o === ORIGIN,
      scopePolicy: store.scopePolicy(runId),
      approvalPolicy: 'auto_review' as const,
      approvalLeases: store.approvalLeaseAuthorizer(runId),
      isStateChangeApproved: () => false,
    }

    // Control: benign POST is allowed by durable lease.
    const benign = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"benign"}',
    }, grant)
    assert.equal(benign.allowed, true)
    assert.equal(benign.reasonCode, 'allowed_approval_lease')

    // 1. Structural mutation (DELETE)
    const delCls = classifyRequestMutation({ origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/42' })
    assert.equal(delCls.isStructuralMutation, true)
    assert.equal(isDurableRouteLeaseEligible(delCls), false)
    const delDecision = engine.admit({ origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/42' }, grant)
    assert.equal(delDecision.allowed, false, 'DELETE structural mutation must never satisfy durable lease')

    // 2. jsonrpc_destructive
    const rpcDestrBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'users.deleteAll', params: {} })
    const rpcDestrCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      body: rpcDestrBody,
    })
    assert.equal(rpcDestrCls.kind, 'jsonrpc_destructive')
    assert.equal(isDurableRouteLeaseEligible(rpcDestrCls), false)
    const rpcDestrDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'Content-Type': 'application/json' },
      body: rpcDestrBody,
    }, grant)
    assert.equal(rpcDestrDecision.allowed, false, 'jsonrpc_destructive must never satisfy durable lease')

    // 3. jsonrpc_malformed
    const rpcMalformedBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 123 })
    const rpcMalformedCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      body: rpcMalformedBody,
    })
    assert.equal(rpcMalformedCls.kind, 'jsonrpc_malformed')
    assert.equal(isDurableRouteLeaseEligible(rpcMalformedCls), false)
    const rpcMalformedDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'Content-Type': 'application/json' },
      body: rpcMalformedBody,
    }, grant)
    assert.equal(rpcMalformedDecision.allowed, false, 'jsonrpc_malformed must never satisfy durable lease')

    // 4. graphql_mutation_or_unverified
    const gqlMutBody = JSON.stringify({ query: 'mutation { updateProfile(name: "qa") { id } }' })
    const gqlCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { 'content-type': 'application/json' },
      body: gqlMutBody,
    })
    assert.equal(gqlCls.kind, 'graphql_mutation_or_unverified')
    assert.equal(isDurableRouteLeaseEligible(gqlCls), false)
    const gqlDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { 'Content-Type': 'application/json' },
      body: gqlMutBody,
    }, grant)
    assert.equal(gqlDecision.allowed, false, 'graphql_mutation_or_unverified must never satisfy durable lease')
  })

  test('R2-09 honest riskLevel audit attribution: bulk route/prefix/host approvals preserve original risk tier (never hardcoded low)', t => {
    const { store } = makeStore(t)
    const { runId, run, worker } = setupTier3Run(store)

    // Route bulk approval preserves 'medium' riskLevel on sibling card.
    const routePrimary = store.createApprovalRequest(run, worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/1',
      rationale: 'Primary medium route write',
      requestPreview: '{"x":1}',
      riskLevel: 'medium',
    })
    const routeSibling = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/2',
      rationale: 'Sibling medium route write',
      requestPreview: '{"x":2}',
      riskLevel: 'medium',
    })
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: routePrimary.id,
      decision: 'approved',
      scope: 'route',
    }))
    assert.equal(store.getApprovalRequest(runId, routeSibling.id).status, 'approved')
    assert.equal(store.getApprovalRequest(runId, routeSibling.id).riskLevel, 'medium', 'route bulk-approval must keep original medium riskLevel')

    // Prefix bulk approval preserves 'medium' riskLevel on sibling card under same 2-segment prefix.
    const prefixPrimary = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/_actions/notes/saveDraft',
      rationale: 'Primary prefix write',
      requestPreview: '{}',
      riskLevel: 'low',
    })
    const prefixSibling = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/_actions/notes/publishNote',
      rationale: 'Sibling medium prefix write',
      requestPreview: '{}',
      riskLevel: 'medium',
    })
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: prefixPrimary.id,
      decision: 'approved',
      scope: 'prefix',
    }))
    assert.equal(store.getApprovalRequest(runId, prefixSibling.id).status, 'approved')
    assert.equal(store.getApprovalRequest(runId, prefixSibling.id).riskLevel, 'medium', 'prefix bulk-approval must keep original medium riskLevel')

    // Host non-destructive bulk approval preserves 'medium' riskLevel on sibling card.
    const hostPrimary = store.createApprovalRequest(store.run(runId), worker, {
      origin: OTHER_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/notes',
      rationale: 'Primary host write',
      requestPreview: '{}',
      riskLevel: 'low',
    })
    const hostSibling = store.createApprovalRequest(store.run(runId), worker, {
      origin: OTHER_ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/settings/theme',
      rationale: 'Sibling medium host write',
      requestPreview: '{}',
      riskLevel: 'medium',
    })
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: hostPrimary.id,
      decision: 'approved',
      scope: 'host_nondestructive',
    }))
    assert.equal(store.getApprovalRequest(runId, hostSibling.id).status, 'approved')
    assert.equal(store.getApprovalRequest(runId, hostSibling.id).riskLevel, 'medium', 'host bulk-approval must keep original medium riskLevel')
  })

  test('R2-09 server-side blast-radius preview computes real endpoint inventory counts, samples, and persona-aware pending counts', t => {
    const { store } = makeStore(t)
    const { runId, run, worker } = setupTier3Run(store)
    const now = Date.now()

    // Seed real discovered endpoint inventory across methods, prefixes, high-risk paths, and origins.
    const seedEndpoint = (origin: string, method: string, pathTemplate: string) => {
      store.db.insert(tables.endpoints).values({
        id: randomUUID(),
        runId,
        scopeRevision: run.scopeRevision,
        origin,
        method,
        pathTemplate,
        source: 'spa_crawl',
        riskScore: 50,
        createdAt: now,
        updatedAt: now,
      }).run()
    }
    seedEndpoint(ORIGIN, 'POST', '/api/v1/users/:id')
    seedEndpoint(ORIGIN, 'POST', '/api/v1/orders/:id')
    seedEndpoint(ORIGIN, 'PATCH', '/api/v1/profile')
    seedEndpoint(ORIGIN, 'DELETE', '/api/v1/users/:id')
    seedEndpoint(ORIGIN, 'POST', '/api/billing/charge')
    seedEndpoint(ORIGIN, 'POST', '/other/action')
    seedEndpoint(OTHER_ORIGIN, 'POST', '/api/v1/users/:id')

    // Seed pending approval cards for Alice and Bob.
    const aliceUsers = store.createApprovalRequest(run, worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/users/42',
      personaHandle: 'alice',
      rationale: 'Alice user update',
      requestPreview: '{}',
      riskLevel: 'medium',
    })
    store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/orders/99',
      personaHandle: 'alice',
      rationale: 'Alice order create',
      requestPreview: '{}',
      riskLevel: 'low',
    })
    store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/users/77',
      personaHandle: 'bob',
      rationale: 'Bob user update (different persona)',
      requestPreview: '{}',
      riskLevel: 'medium',
    })
    store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/v1/profile',
      personaHandle: 'alice',
      rationale: 'Alice profile patch',
      requestPreview: '{}',
      riskLevel: 'low',
    })

    // Default preview (persona-bound to alice).
    const bound = store.runsRepo.previewApprovalBlastRadius(runId, aliceUsers.id)
    assert.equal(bound.once.matchingRouteCount, 1)
    assert.equal(bound.once.pendingApprovalCount, 1)
    assert.equal(bound.once.defaultTtlMs, null)
    assert.equal(bound.once.defaultMaxUses, null)

    assert.equal(bound.route.eligible, true)
    assert.equal(bound.route.pattern, '/api/v1/users/*')
    assert.equal(bound.route.matchingRouteCount, 1)
    assert.deepEqual(bound.route.sampleRoutes, ['POST /api/v1/users/:id'])
    assert.equal(bound.route.pendingApprovalCount, 1, 'persona-bound route preview must exclude Bob pending card')
    assert.equal(bound.route.defaultTtlMs, DEFAULT_APPROVAL_LEASE_TTL_MS)
    assert.equal(bound.route.defaultMaxUses, DEFAULT_ROUTE_LEASE_MAX_USES)
    assert.equal(bound.route.personaHandle, 'alice')
    assert.equal(bound.route.personaBoundByDefault, true)

    assert.equal(bound.prefix.eligible, true)
    assert.equal(bound.prefix.pattern, '/api/v1/**')
    assert.equal(bound.prefix.matchingRouteCount, 2, 'POST under /api/v1/** matches users + orders only')
    assert.deepEqual(bound.prefix.sampleRoutes.sort(), ['POST /api/v1/orders/:id', 'POST /api/v1/users/:id'])
    assert.equal(bound.prefix.pendingApprovalCount, 2, 'Alice users + Alice orders under /api/v1/**')
    assert.equal(bound.prefix.defaultMaxUses, DEFAULT_PREFIX_LEASE_MAX_USES)

    assert.equal(bound.host_nondestructive.eligible, true)
    assert.equal(
      bound.host_nondestructive.matchingRouteCount,
      4,
      'host_nondestructive matches POST users, POST orders, PATCH profile, POST /other/action (excludes DELETE, billing, other origin)',
    )
    assert.equal(bound.host_nondestructive.sampleRoutes.some(r => r.includes('DELETE') || r.includes('billing')), false)
    assert.equal(bound.host_nondestructive.pendingApprovalCount, 3, 'Alice users + Alice orders + Alice profile')
    assert.equal(bound.host_nondestructive.defaultMaxUses, DEFAULT_HOST_LEASE_MAX_USES)

    // Cross-persona preview includes Bob's matching pending card.
    const cross = store.runsRepo.previewApprovalBlastRadius(runId, aliceUsers.id, { crossPersona: true })
    assert.equal(cross.route.pendingApprovalCount, 2, 'cross-persona route preview includes Bob pending card')
    assert.equal(cross.prefix.pendingApprovalCount, 3, 'cross-persona prefix preview includes Bob pending card')
    assert.equal(cross.host_nondestructive.pendingApprovalCount, 4, 'cross-persona host preview includes Bob pending card')
  })
})

describe('WS-9 persona auth sessions, kill switch, and single-flight refresh (formerly r2-ws9-auth-sessions)', () => {
  const APP_ORIGIN = 'https://app.northstar.example'

  function makeFakeJwt(payload: Record<string, unknown>, sigSuffix = 'sig_998877665544'): string {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
    return `${header}.${body}.${sigSuffix}`
  }

  function makeTempStore(t: { after(fn: () => void): void }, prefix = 'kovo-r2-ws9-'): Store {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
    })
    return storage
  }

  // ---------------------------------------------------------------------------
  // 1. R2-H-3: Supabase auto-discovery never trusts HTML/JS-injected origins
  // ---------------------------------------------------------------------------

  test('R2-H-3: Supabase credential routing refuses attacker HTML/JS origins and only trusts loginUrl or originAllowlist', async t => {
    const attackerOrigin = 'https://attackerproj99.supabase.co'
    const allowedOrigin = 'https://legitproj1234.supabase.co'
    const operatorOrigin = 'https://operatorproj55.supabase.co'

    // Deprecated 4th argument is ignored: discovered origins are NEVER self-authorizing.
    assert.equal(isSupabaseCredentialHost(attackerOrigin, [APP_ORIGIN], undefined, attackerOrigin), false)
    assert.equal(isSupabaseCredentialHost(attackerOrigin, [APP_ORIGIN]), false)
    assert.equal(isSupabaseCredentialHost('https://evil.example', [APP_ORIGIN], 'https://evil.example'), false)

    // Explicitly allowlisted or operator-configured hosted Supabase origin IS accepted.
    assert.equal(isSupabaseCredentialHost(allowedOrigin, [APP_ORIGIN, allowedOrigin]), true)
    assert.equal(isSupabaseCredentialHost(operatorOrigin, [APP_ORIGIN], `${operatorOrigin}/auth/v1/token`), true)

    // Attacker-injected storage URL + anon JWT in target HTML must NOT produce supabaseOrigin or supabaseAnonKey.
    const attackerJwt = makeFakeJwt({ iss: 'supabase', ref: 'attackerproj99', role: 'anon' }, 'att_sig_123456')
    const legitJwt = makeFakeJwt({ iss: 'supabase', ref: 'legitproj1234', role: 'anon' }, 'legit_sig_123456')
    const poisonedHtml = `
    <img src="${attackerOrigin}/storage/v1/object/public/ugc/avatar.png" />
    <script>window.__UGC={NEXT_PUBLIC_SUPABASE_URL:"${attackerOrigin}",NEXT_PUBLIC_SUPABASE_ANON_KEY:"${attackerJwt}"};</script>
  `
    const extractedPoisoned = extractSupabaseConfigFromText(poisonedHtml, [APP_ORIGIN])
    assert.equal(extractedPoisoned.supabaseOrigin, null)
    assert.equal(extractedPoisoned.supabaseAnonKey, null)

    // When an allowlisted Supabase origin also appears AFTER an attacker URL, the allowlisted one wins cleanly.
    const mixedHtml = `${poisonedHtml}\n<script>window.__APP={NEXT_PUBLIC_SUPABASE_URL:"${allowedOrigin}",NEXT_PUBLIC_SUPABASE_ANON_KEY:"${legitJwt}"};</script>`
    const extractedMixed = extractSupabaseConfigFromText(mixedHtml, [APP_ORIGIN, allowedOrigin])
    assert.equal(extractedMixed.supabaseOrigin, allowedOrigin)
    assert.equal(extractedMixed.supabaseAnonKey, legitJwt)

    // End-to-end: auto adapter MUST NEVER POST credentials to attacker-injected Supabase origin.
    const storage = makeTempStore(t, 'kovo-r2-h3-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'R2-H-3 Supabase Guard',
      seeds: [APP_ORIGIN],
      environment: 'public',
    })

    const autoPersona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'ugc_victim',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'auto', email: 'victim@northstar.example' },
      secret: 'VictimSuperSecret!1',
      canaryMarkers: [],
    })

    const postedUrls: string[] = []
    const ks = new GlobalKillSwitch()
    const mgr = new PersonaAuthManager({
      killSwitch: ks,
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
        if ((init?.method ?? 'GET').toUpperCase() === 'POST') postedUrls.push(url)
        if (url === APP_ORIGIN) {
          return new Response(poisonedHtml, { status: 200, headers: { 'content-type': 'text/html' } })
        }
        return new Response('not found', { status: 404 })
      },
      launchBrowser: async () => {
        throw new Error('form_fallback_reached')
      },
    })
    t.after(() => mgr.stopAll())

    // Because poisoned HTML has no authorized Supabase origin, auto adapter does NOT switch to Supabase
    // and NEVER sends a POST to attackerproj99.supabase.co.
    await assert.rejects(mgr.authenticatePersona(storage, projectId, autoPersona.id), /form_fallback_reached/)
    assert.deepEqual(postedUrls, [], 'Credentials must NEVER be POSTed to attacker-injected Supabase origin')

    // Operator-configured loginUrl for hosted Supabase works end-to-end and picks up matching anon key.
    const opJwt = makeFakeJwt({ iss: 'supabase', ref: 'operatorproj55', role: 'anon' }, 'op_anon_sig_1234')
    const access1 = makeFakeJwt({ sub: 'op_user', exp: Math.floor(Date.now() / 1000) + 600 }, 'op_acc_sig_1234')
    const opPersona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'supa_operator',
      roleLabel: 'Operator Configured',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'auto',
        email: 'op@northstar.example',
        loginUrl: operatorOrigin,
      },
      secret: 'OperatorSecret!2',
      canaryMarkers: [],
    })

    const opPosts: Array<{ url: string; apikey: string | null }> = []
    const opMgr = new PersonaAuthManager({
      killSwitch: ks,
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
        const h = new Headers(init?.headers)
        if (url === APP_ORIGIN) {
          return new Response(
            `<html><script>window.__ENV={SUPABASE_URL:"${operatorOrigin}",SUPABASE_ANON_KEY:"${opJwt}"}</script></html>`,
            { status: 200, headers: { 'content-type': 'text/html' } },
          )
        }
        if (url === `${operatorOrigin}/auth/v1/token?grant_type=password`) {
          opPosts.push({ url, apikey: h.get('apikey') })
          return new Response(JSON.stringify({ access_token: access1, expires_in: 600 }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          })
        }
        return new Response('unexpected', { status: 404 })
      },
    })
    t.after(() => opMgr.stopAll())

    const opRes = await opMgr.authenticatePersona(storage, projectId, opPersona.id)
    assert.equal(opRes.adapterUsed, 'supabase')
    assert.equal(opPosts.length, 1)
    assert.equal(opPosts[0]!.url, `${operatorOrigin}/auth/v1/token?grant_type=password`)
    assert.equal(opPosts[0]!.apikey, opJwt)
  })

  // ---------------------------------------------------------------------------
  // 2. R2-H-23: Linear JWT scanner defeats quadratic ReDoS on 250KB+ inputs
  // ---------------------------------------------------------------------------

  test('R2-H-23: linear JWT scanner and Supabase extractor stay sub-second on 250KB+ adversarial payloads', () => {
    const hyphenEyjPayload = '-eyJ'.repeat(70_000) // 280 KB: previously caused ~40s quadratic backtracking
    const dottedPayload = 'eyJaaaaaaaaaa.eyJbbbbbbbbbb.'.repeat(10_000) // 280 KB dotted repeats
    const longRunPayload = 'eyJ' + 'a'.repeat(300_000) + '.eyJ' + 'b'.repeat(300_000)

    const t0 = performance.now()
    assert.deepEqual(scanJwtCandidatesLinear(hyphenEyjPayload), [])
    assert.deepEqual(scanJwtCandidatesLinear(dottedPayload), [])
    assert.deepEqual(scanJwtCandidatesLinear(longRunPayload), [])
    const r1 = extractSupabaseConfigFromText(hyphenEyjPayload, [APP_ORIGIN])
    const r2 = extractSupabaseConfigFromText(dottedPayload, [APP_ORIGIN])
    const elapsedMs = performance.now() - t0

    assert.equal(r1.supabaseAnonKey, null)
    assert.equal(r2.supabaseAnonKey, null)
    assert.ok(elapsedMs < 500, `Expected linear scan < 500ms on adversarial 280KB inputs, took ${elapsedMs.toFixed(1)}ms`)

    // Legitimate anon JWT within cap IS found; JWT placed beyond the 256 KiB scan cap is skipped cleanly.
    const allowSupa = 'https://linearref99.supabase.co'
    const validJwt = makeFakeJwt({ iss: 'supabase', ref: 'linearref99', role: 'anon' }, 'linear_sig_123456')
    const withinCap = `const prefix = "${'x'.repeat(20_000)}"; const tok = "${validJwt}";`
    const found = extractSupabaseConfigFromText(withinCap, [APP_ORIGIN, allowSupa])
    assert.equal(found.supabaseAnonKey, validJwt)
    assert.equal(found.supabaseOrigin, allowSupa)

    const beyondCap = `${'x'.repeat(300_000)} "${validJwt}"`
    const skipped = extractSupabaseConfigFromText(beyondCap, [APP_ORIGIN, allowSupa])
    assert.equal(skipped.supabaseAnonKey, null)
  })

  // ---------------------------------------------------------------------------
  // 3. H-2: Kill-switch gate on testPersonaAuth & refresher AbortSignal
  // ---------------------------------------------------------------------------

  test('H-2: testPersonaAuth enforces global & tenant-scoped kill switch and sets tenantId on grant', async t => {
    const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
    })

    let serverHits = 0
    const server = createServer((req, res) => {
      serverHits += 1
      if ((req.headers.cookie ?? '').includes('sid=valid_tok_1234')) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ user: 'alice' }))
        return
      }
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'unauthorized' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(r => server.close(() => r())))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

    const storage = makeTempStore(t, 'kovo-h2-testauth-')
    const projA = storage.createProject({
      requestId: randomUUID(),
      name: 'Tenant A Project',
      seeds: [origin],
      environment: 'local-lab',
    })
    storage.setProjectTenant(projA.id, 'tenant-a')
    const projB = storage.createProject({
      requestId: randomUUID(),
      name: 'Tenant B Project',
      seeds: [origin],
      environment: 'local-lab',
    })
    storage.setProjectTenant(projB.id, 'tenant-b')
    const personaA = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: projA.id,
      handle: 'alice_a',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'sid=valid_tok_1234',
      canaryMarkers: [],
    })
    const personaB = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: projB.id,
      handle: 'bob_b',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'sid=valid_tok_1234',
      canaryMarkers: [],
    })

    const ks = new GlobalKillSwitch()
    const broker = new RequestBroker({
      killSwitch: ks,
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    const authMgr = new PersonaAuthManager({ killSwitch: ks })
    t.after(() => authMgr.stopAll())

    // Trip kill switch for tenant-a only: tenant-a throws with ZERO hits; tenant-b still succeeds.
    ks.trip({ reason: 'Contain tenant A', tenantId: 'tenant-a' })
    await assert.rejects(
      testPersonaAuth(storage, broker, { projectId: projA.id, personaId: personaA.id, origin, path: '/api/me' }, authMgr),
      err => err instanceof KillSwitchTrippedError && err.tenantId === 'tenant-a',
    )
    assert.equal(serverHits, 0, 'Tripped tenant must not send any HTTP request')

    const resB = await testPersonaAuth(storage, broker, { projectId: projB.id, personaId: personaB.id, origin, path: '/api/me' }, authMgr)
    assert.equal(resB.ok, true)
    assert.ok(serverHits >= 1)

    // Global trip blocks tenant-b too with zero additional hits.
    const hitsBeforeGlobal = serverHits
    ks.trip({ reason: 'Global emergency stop' })
    await assert.rejects(
      testPersonaAuth(storage, broker, { projectId: projB.id, personaId: personaB.id, origin, path: '/api/me' }, authMgr),
      err => err instanceof KillSwitchTrippedError && err.tenantId === null,
    )
    assert.equal(serverHits, hitsBeforeGlobal, 'Global kill switch must block testPersonaAuth before any HTTP hit')
  })

  test('H-2: background refreshers abort in-flight requests and make ZERO fetches after kill-switch trip', async t => {
    const storage = makeTempStore(t, 'kovo-h2-refresher-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Refresher KillSwitch App',
      seeds: [APP_ORIGIN],
      environment: 'public',
    })
    storage.setProjectTenant(projectId, 'tenant-refresh')

    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'refresh_user',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'supabase',
        email: 'refresh@northstar.example',
        loginUrl: `${APP_ORIGIN}/auth/v1/token`,
        refreshIntervalSec: 0.05 as unknown as number, // 50ms tick for fast deterministic verification
      },
      secret: 'RefreshPass!9',
      canaryMarkers: [],
    })

    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify refresher stops on kill switch',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: [persona.id],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })

    const ks = new GlobalKillSwitch()
    let refreshFetchCalls = 0
    let inFlightAborted = false
    let releaseInFlight: (() => void) | null = null
    let blockNextRefresh = false
    const inFlightStarted = Promise.withResolvers<void>()
    const inFlightAbortSeen = Promise.withResolvers<void>()

    const mgr = new PersonaAuthManager({
      killSwitch: ks,
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString()
        if (url.includes('grant_type=password')) {
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 60 }, 'init_sig_1111'),
            refresh_token: 'rot_refresh_1',
            expires_in: 60,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (url.includes('grant_type=refresh_token')) {
          refreshFetchCalls += 1
          if (blockNextRefresh) {
            await new Promise<void>((resolve, reject) => {
              releaseInFlight = resolve
              init?.signal?.addEventListener('abort', () => {
                inFlightAborted = true
                inFlightAbortSeen.resolve()
                reject(init.signal?.reason ?? new Error('aborted'))
              }, { once: true })
              inFlightStarted.resolve()
            })
          }
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 60 }, `rot_${refreshFetchCalls}`),
            refresh_token: `rot_refresh_${refreshFetchCalls + 1}`,
            expires_in: 60,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        return new Response('not found', { status: 404 })
      },
    })
    t.after(() => {
      releaseInFlight?.()
      mgr.stopAll()
    })

    await mgr.startRunRefreshers(storage, runId, projectId, [persona.id])
    blockNextRefresh = true

    // Wait (event-driven) until one refresh fetch is in-flight, then trip the tenant kill switch!
    await raceDeadline(inFlightStarted.promise, 'scheduled refresher tick never started a refresh fetch')
    assert.equal(refreshFetchCalls, 1, 'Expected scheduled refresher tick to start')

    ks.trip({ reason: 'Tenant emergency stop', tenantId: 'tenant-refresh' })
    await raceDeadline(inFlightAbortSeen.promise, 'in-flight refresh fetch was never aborted')

    assert.equal(inFlightAborted, true, 'In-flight refresher fetch must abort immediately on kill-switch trip')
    const countAfterTrip = refreshFetchCalls
    // Negative check: several 50ms refresher intervals pass with no further refresh fetch.
    await new Promise(r => setTimeout(r, 180))
    assert.equal(refreshFetchCalls, countAfterTrip, 'Refresher fetch count MUST remain zero after kill-switch trip')
    assert.equal(await mgr.requestReauth('refresh_user', undefined, runId), false)
    assert.equal(refreshFetchCalls, countAfterTrip)
  })

  // ---------------------------------------------------------------------------
  // 4. H-23: Single-flight owner, generation dedup, pacing/circuit, expiry,
  //    clone servedGeneration, and ephemeral retest session bootstrap
  // ---------------------------------------------------------------------------

  test('H-23: 3 sequential 401s produce 1 refresh; failure backoff & circuit breaker prevent login storms', async () => {
    let fakeNow = 1_000_000
    let upstreamCalls = 0
    let shouldFail = false

    const pool = new PersonaSessionPool({
      minRefreshIntervalMs: 5_000,
      failureBackoffBaseMs: 1_000,
      failureBackoffMaxMs: 10_000,
      circuitBreakerThreshold: 2,
      circuitBreakerOpenMs: 30_000,
      now: () => fakeNow,
    })

    const makeSess = (tok: string): MintedPersonaSession => ({
      headerType: 'bearer',
      value: tok,
      adapterUsed: 'json',
    })

    pool.register('alice', {
      session: makeSess('tok_v1'),
      allowlist: [APP_ORIGIN],
      refresh: async () => {
        upstreamCalls += 1
        if (shouldFail) throw new Error('upstream 503')
        return makeSess(`tok_v${upstreamCalls + 1}`)
      },
    }, 'run-seq')

    // 1. Three sequential 401s observing gen 1 -> 1 refresh, next 2 already-fresh.
    assert.equal(await pool.refresh('alice', 1, 'run-seq'), 'refreshed')
    assert.equal(await pool.refresh('alice', 1, 'run-seq'), 'already-fresh')
    assert.equal(await pool.refresh('alice', 1, 'run-seq'), 'already-fresh')
    assert.equal(upstreamCalls, 1)

    // 2. Sequential 401s omitting observedGeneration or observing current gen (2) inside pacing window -> STILL 1 upstream call.
    assert.equal(await pool.refresh('alice', undefined, 'run-seq'), 'already-fresh')
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'paced')
    assert.equal(upstreamCalls, 1)

    // 3. Advance clock past pacing window & inject failures -> exponential backoff -> circuit breaker opens!
    fakeNow += 6_000
    shouldFail = true
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'failed') // failure #1 -> backoff 1000ms
    assert.equal(upstreamCalls, 2)
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'paced') // within 1000ms backoff
    assert.equal(upstreamCalls, 2)

    fakeNow += 1_500
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'failed') // failure #2 -> opens circuit (30_000ms)
    assert.equal(upstreamCalls, 3)
    fakeNow += 5_000
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'circuit-open')
    assert.equal(upstreamCalls, 3)

    // 4. After circuitOpenMs elapses, half-open probe succeeds and resets circuit cleanly!
    fakeNow += 30_000
    shouldFail = false
    assert.equal(await pool.refresh('alice', 2, 'run-seq'), 'refreshed')
    assert.equal(upstreamCalls, 4)
    assert.equal(pool.session('alice', 'run-seq')?.value, 'tok_v5')
  })

  test('H-23: periodic timer + concurrent 401 share ONE single-flight upstream POST (no rotating-token race)', async t => {
    const storage = makeTempStore(t, 'kovo-h23-singleflight-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Single Flight App',
      seeds: [APP_ORIGIN],
      environment: 'public',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'rot_user',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'supabase',
        email: 'rot@northstar.example',
        loginUrl: `${APP_ORIGIN}/auth/v1/token`,
        refreshIntervalSec: 0.06 as unknown as number, // 60ms tick
      },
      secret: 'RotSecret!7',
      canaryMarkers: [],
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify timer + 401 single-flight',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: [persona.id],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })

    const seenRefreshTokens: string[] = []
    let activeRefreshPosts = 0
    let maxConcurrentRefreshPosts = 0
    let currentExpectedRefreshTok = 'rt_1'
    let tokenVersion = 1
    const firstRefreshPost = Promise.withResolvers<void>()
    // Holds every refresh POST in flight until the concurrent 401 reauths have been issued.
    const refreshPostGate = Promise.withResolvers<void>()

    const mgr = new PersonaAuthManager({
      killSwitch: new GlobalKillSwitch(),
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString()
        if (url.includes('grant_type=password')) {
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'rot', exp: Math.floor(Date.now() / 1000) + 120 }, 'acc_v1'),
            refresh_token: 'rt_1',
            expires_in: 120,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (url.includes('grant_type=refresh_token')) {
          activeRefreshPosts += 1
          maxConcurrentRefreshPosts = Math.max(maxConcurrentRefreshPosts, activeRefreshPosts)
          const parsed = JSON.parse(String(init?.body ?? '{}')) as { refresh_token?: string }
          seenRefreshTokens.push(parsed.refresh_token ?? '')
          firstRefreshPost.resolve()
          await refreshPostGate.promise
          activeRefreshPosts -= 1
          // Simulate strict single-use rotating refresh token family!
          if (parsed.refresh_token !== currentExpectedRefreshTok) {
            return new Response(JSON.stringify({ error: 'refresh_token_reused' }), { status: 400 })
          }
          tokenVersion += 1
          currentExpectedRefreshTok = `rt_${tokenVersion}`
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'rot', exp: Math.floor(Date.now() / 1000) + 120 }, `acc_v${tokenVersion}`),
            refresh_token: currentExpectedRefreshTok,
            expires_in: 120,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        return new Response('not found', { status: 404 })
      },
    })
    t.after(() => mgr.stopAll())

    await mgr.startRunRefreshers(storage, runId, projectId, [persona.id])

    // Wait until the first timer tick's refresh POST is in flight (held open by the gate), then
    // fire concurrent 401 reauths. They join or bypass the single-flight synchronously on call.
    await raceDeadline(firstRefreshPost.promise, 'scheduled refresher tick never posted a refresh')
    assert.equal(seenRefreshTokens.length, 1)
    const reauths = Promise.all([
      mgr.requestReauth('rot_user', 1, runId),
      mgr.requestReauth('rot_user', 1, runId),
    ])
    refreshPostGate.resolve()
    const [r1, r2] = await reauths
    assert.equal(r1, true)
    assert.equal(r2, true)
    assert.equal(maxConcurrentRefreshPosts, 1, 'Timer and 401 reauth MUST share one single-flight upstream POST')
    assert.equal(seenRefreshTokens.length, 1, 'Concurrent 401s must join the in-flight timer refresh without replaying rt_1')
    mgr.stopRunRefreshers(runId)
  })

  test('H-23: cloneWorkerPersona tracks servedGeneration accurately across live rotation and multi-run ambiguity fails closed', () => {
    const pool = new PersonaSessionPool()
    const v1: MintedPersonaSession = { headerType: 'bearer', value: 'tok_gen1', adapterUsed: 'json' }
    const v2: MintedPersonaSession = { headerType: 'bearer', value: 'tok_gen2', adapterUsed: 'json' }
    pool.register('shared_handle', { session: v1, allowlist: [APP_ORIGIN] }, 'run-a')
    pool.register('shared_handle', { session: { headerType: 'bearer', value: 'tok_run_b', adapterUsed: 'json' }, allowlist: [APP_ORIGIN] }, 'run-b')

    // Unscoped lookup fails closed when two concurrent runs share the same handle!
    assert.equal(pool.has('shared_handle'), false)
    assert.equal(pool.clone('shared_handle'), null)

    const base: ResolvedPersona = {
      id: 'p1',
      handle: 'shared_handle',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      headerName: null,
      secret: 'pw',
      canaryMarkers: [],
      session: v1,
    }
    const workerA = cloneWorkerPersona(
      base,
      'w-a',
      (h, wid) => pool.clone(h, wid, 'run-a'),
      h => pool.session(h, 'run-a'),
    )!
    assert.ok(workerA)
    assert.deepEqual(buildPersonaHeader(workerA.persona, APP_ORIGIN), { Authorization: 'Bearer tok_gen1' })
    assert.equal(workerA.persona.session?.generation, 1)

    // Pool rotates to gen 2 while workerA's gen-1 request is in flight:
    // workerA.persona.session.generation STILL reports 1 (the generation it actually sent)!
    pool.rotate('shared_handle', v2, 'run-a')
    assert.equal(workerA.persona.session?.generation, 1)

    // Once workerA reads headers for its retry, it receives gen 2 and servedGeneration advances to 2.
    assert.deepEqual(buildPersonaHeader(workerA.persona, APP_ORIGIN), { Authorization: 'Bearer tok_gen2' })
    assert.equal(workerA.persona.session?.generation, 2)
  })

  test('H-23: detectSessionExpiry cleanly identifies 401, Clerk signed-out, login-redirect, and 403 expiry without RBAC false positives', async t => {
    assert.deepEqual(detectSessionExpiry({ status: 401 }), { expired: true, reason: 'http_401' })
    assert.deepEqual(
      detectSessionExpiry({ status: 200, headers: { 'X-Clerk-Auth-Status': 'signed-out' } }),
      { expired: true, reason: 'clerk_signed_out' },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 302,
        headers: { Location: '/login?next=/dashboard' },
        requestOrigin: APP_ORIGIN,
      }),
      { expired: true, reason: 'login_redirect', redirectTarget: '/login?next=/dashboard' },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 302,
        headers: { Location: '/dashboard' },
        requestOrigin: APP_ORIGIN,
      }),
      { expired: false, reason: null },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        body: JSON.stringify({ error: 'session_expired', message: 'Your session has expired' }),
      }),
      { expired: true, reason: 'http_403_session_expired' },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' },
      }),
      { expired: true, reason: 'http_403_session_expired' },
    )
    // Normal RBAC 403 must NOT be mistaken for session expiry!
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        body: JSON.stringify({ error: 'Forbidden: admin role required' }),
      }),
      { expired: false, reason: null },
    )

    // isSessionExpired helper
    assert.equal(isSessionExpired(null), true)
    assert.equal(isSessionExpired({ headerType: 'bearer', value: 'x', adapterUsed: 'json', expiresAt: Date.now() - 1000 }), true)
    assert.equal(isSessionExpired({ headerType: 'bearer', value: 'x', adapterUsed: 'json', expiresAt: Date.now() + 60_000 }), false)

    // testPersonaAuth refuses to follow a same-origin 302 -> /login into a false-green 200 login page!
    const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
    })

    const server = createServer((req, res) => {
      if (req.url === '/protected') {
        res.writeHead(302, { location: '/login?next=/protected' })
        res.end()
        return
      }
      if (req.url?.startsWith('/login')) {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(`<html><body>Sign in ${randomUUID()}</body></html>`)
        return
      }
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'token_expired' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(r => server.close(() => r())))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

    const storage = makeTempStore(t, 'kovo-h23-expiry-')
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'Expiry Test App',
      seeds: [origin],
      environment: 'local-lab',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'expired_user',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'sid=stale_1234',
      canaryMarkers: [],
    })
    const broker = new RequestBroker({
      killSwitch: new GlobalKillSwitch(),
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })

    const redirRes = await testPersonaAuth(storage, broker, { projectId: project.id, personaId: persona.id, origin, path: '/protected' })
    assert.equal(redirRes.ok, false)
    assert.equal(redirRes.status, 302)
    assert.match(redirRes.authHint, /Session expired \(redirected to login\)/)

    const forbiddenRes = await testPersonaAuth(storage, broker, { projectId: project.id, personaId: persona.id, origin, path: '/api/data' })
    assert.equal(forbiddenRes.ok, false)
    assert.equal(forbiddenRes.status, 403)
    assert.match(forbiddenRes.authHint, /Session expired \(HTTP 403\)/)
  })

  test('H-23: bootstrapEphemeralRunSessions refreshes post-completion retests and reports inconclusive cleanly on auth failure', async t => {
    const storage = makeTempStore(t, 'kovo-h23-retest-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Retest Ephemeral Auth',
      seeds: [APP_ORIGIN],
      environment: 'public',
    })
    storage.setProjectTenant(projectId, 'tenant-retest')
    const secretPw = 'RetestSuperSecret!99'
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'retest_user',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: 'retest@northstar.example',
        loginUrl: `${APP_ORIGIN}/api/auth/login`,
      },
      secret: secretPw,
      canaryMarkers: [],
    })

    let failLogin = false
    let loginSeq = 0
    const ks = new GlobalKillSwitch()
    const mgr = new PersonaAuthManager({
      killSwitch: ks,
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async () => {
        loginSeq += 1
        if (failLogin) {
          return new Response(JSON.stringify({ error: `invalid credentials for ${secretPw}` }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          })
        }
        return new Response(JSON.stringify({ access_token: `fresh_retest_tok_${loginSeq}` }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      },
    })
    t.after(() => mgr.stopAll())

    // 1. Successful ephemeral retest bootstrap registers isolated scopeId and disposes cleanly after callback.
    const scopeId = 'retest:worker-123'
    let observedToken: string | null = null
    await mgr.withEphemeralRunSessions(storage, {
      scopeId,
      projectId,
      approvedPersonaIds: [persona.id],
    }, async handle => {
      assert.equal(handle.ready, true)
      assert.equal(handle.inconclusive, false)
      assert.deepEqual(handle.authenticatedHandles, ['retest_user'])
      assert.equal(mgr.sessions.has('retest_user', scopeId), true)
      observedToken = mgr.sessions.session('retest_user', scopeId)?.value ?? null
    })
    assert.equal(observedToken, 'fresh_retest_tok_1')
    assert.equal(mgr.sessions.has('retest_user', scopeId), false, 'Ephemeral scope must be cleaned up on dispose')

    // 2. When credentials cannot be refreshed, bootstrap reports unavailable/inconclusive cleanly (and scrubs secrets!).
    failLogin = true
    const failed = await mgr.bootstrapEphemeralRunSessions(storage, {
      scopeId: 'retest:worker-456',
      projectId,
      approvedPersonaIds: [persona.id],
    })
    t.after(() => failed.dispose())
    assert.equal(failed.ready, false)
    assert.equal(failed.inconclusive, true)
    assert.equal(failed.unavailable.length, 1)
    assert.equal(failed.unavailable[0]!.handle, 'retest_user')
    assert.equal(failed.unavailable[0]!.code, 'INVALID_CREDENTIALS')
    assert.ok(failed.reason && /Inconclusive/i.test(failed.reason))
    assert.ok(!failed.reason!.includes(secretPw), 'Unavailable reason must redact persona password')
    assert.ok(!failed.unavailable[0]!.reason.includes(secretPw), 'Per-persona reason must redact persona password')

    // 3. Tripped kill switch still rejects ephemeral bootstrap immediately.
    ks.trip({ reason: 'Halt retests', tenantId: 'tenant-retest' })
    await assert.rejects(
      mgr.bootstrapEphemeralRunSessions(storage, {
        scopeId: 'retest:worker-789',
        projectId,
        approvedPersonaIds: [persona.id],
      }),
      err => err instanceof KillSwitchTrippedError,
    )
  })
})
