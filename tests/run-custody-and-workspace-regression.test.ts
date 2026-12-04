/**
 * Run lifecycle, secret custody, and repo workspace regression suite.
 *
 * Consolidates the former per-fix files for run-id threading through the broker, capability vault,
 * and batched store flushes; exchange secret-field capture and World Graph header fidelity; and
 * immutable per-run repo snapshot staging. Each former file lives in its own `describe` block with its
 * original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { eq } from 'drizzle-orm'
import { newProject, newRun, runCommand } from '../src/domain.ts'
import { resyncProjectRepoInStore, unlinkProjectRepoInStore } from '../src/server/app/rpc/sources.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { collectExchangeSecretMatches } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { buildWorldGraphSnapshot, serializeWorldGraph } from '../src/server/discovery/graph/world-graph.ts'
import type { GreyBoxBehavioralDossier } from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import { Execution } from '../src/server/execution.ts'
import { sha256Prefix } from '../src/server/redact.ts'
import {
  isRepoOperationLocked,
  listMountedRepos,
  projectReposDir,
  RepoWorkspaceBusyError,
  RepoWorkspaceManager,
  unlinkProjectMountedRepo,
  withRepoOperationLock,
} from '../src/server/remediation/github-repo-sync.ts'
import {
  buildWarmPoolPolicy,
  DEFAULT_MAX_STAGE_BYTES,
  LinuxWorkerBackend,
  prepareReposMount,
  RepoStagingQuotaExceededError,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import * as tables from '../src/server/storage/schema.ts'
import { cleanupRunFilesOnDisk, isDeadRunFkError } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/fix-m16-runid-vault.test.ts.
describe('run-id vault threading and batched flush', () => {
  function enableLocalLab(t: { after(fn: () => void): void }) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
  }

  function makeTempStore(t: { after(fn: () => void): void }): { dir: string; store: Store } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-m16-runid-vault-'))
    const store = new Store(dir)
    t.after(() => {
      try { store.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { dir, store }
  }

  async function startMockServer(
    t: { after(fn: () => void | Promise<void>): void },
    handler: RequestListener,
  ): Promise<{ origin: string; close: () => Promise<void> }> {
    const server = createServer(handler)
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
    const port = (server.address() as AddressInfo).port
    const origin = `http://127.0.0.1:${port}`
    let closed = false
    const close = async () => {
      if (closed) return
      closed = true
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
    t.after(close)
    return { origin, close }
  }

  function createLocalLabRun(
    store: Store,
    projectId: string,
    opts: {
      goal?: string
      tier?: 0 | 1 | 2 | 3
      approvedPersonaIds?: string[]
    } = {},
  ) {
    const { id: runId } = store.createRun({
      requestId: randomUUID(),
      projectId,
      goal: opts.goal ?? 'Verify run-scoped lifecycle invariants',
      sourceMode: 'public',
      capabilityTier: opts.tier ?? 2,
    } as Parameters<Store['createRun']>[0])

    store.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
    const discovered = store.run(runId)
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      ...(opts.approvedPersonaIds ? { approvedPersonaIds: opts.approvedPersonaIds } : {}),
    }))
    store.updateRun(runId, { phase: 'investigation', status: 'running' })
    return store.run(runId)
  }

  function buildWorkerGrant(
    execution: Execution,
    store: Store,
    runId: string,
    origin: string,
    label = 'worker',
  ): {
    grant: Grant
    assignmentId: string
  } {
    const run = store.run(runId)
    const asset = run.candidates.find(c => c.origin === origin) ?? run.candidates[0]!
    const created = store.makeWorker(run, 'investigation', asset, label, 'Verify runId isolation', {
      sourceOrigins: [origin],
    })
    const assignment = store.updateWorker(created.id, { status: 'running', lease: randomUUID() })!
    const job = { assignment, origins: new Set([origin]), controller: new AbortController() }
    const priv = execution as unknown as {
      buildGrant: (
        job: { assignment: typeof assignment; origins: Set<string>; controller: AbortController },
        run: ReturnType<Store['run']>,
        allowed: ReadonlySet<string>,
      ) => { grant: Grant }
    }
    const built = priv.buildGrant(job, run, new Set([origin]))
    return { grant: built.grant, assignmentId: assignment.id }
  }

  // ---------------------------------------------------------------------------
  // 1. H-22: Live Execution passes run.id through cloneSession, sessions.session,
  //    and Broker 401 reauth so identical `user-a` handles never collide across runs.
  // ---------------------------------------------------------------------------

  test('H-22: live Execution passes run.id through cloneSession, sessions.session, and Broker 401 reauth for identical handles', async t => {
    enableLocalLab(t)
    const { store } = makeTempStore(t)

    const TOKEN_A_EXPIRED = 'tok_runA_expired_111111111111'
    const TOKEN_A_FRESH = 'tok_runA_fresh_222222222222'
    const TOKEN_B_INITIAL = 'tok_runB_initial_333333333333'
    const TOKEN_B_FRESH = 'tok_runB_fresh_444444444444'

    const observedAuth: Array<{ path: string; auth: string }> = []
    let expireRunB = false

    const { origin } = await startMockServer(t, (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const auth = String(req.headers.authorization ?? '')
      observedAuth.push({ path: url.pathname, auth })

      if (url.pathname === '/runA') {
        if (auth === `Bearer ${TOKEN_A_EXPIRED}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ error: 'expired_runA' }))
          return
        }
        if (auth === `Bearer ${TOKEN_A_FRESH}`) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ ok: true, owner: 'runA' }))
          return
        }
        res.writeHead(403, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'wrong_run_credential', got: auth }))
        return
      }

      if (url.pathname === '/runB') {
        if (auth === `Bearer ${TOKEN_B_INITIAL}` && !expireRunB) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ ok: true, owner: 'runB', phase: 'initial' }))
          return
        }
        if (auth === `Bearer ${TOKEN_B_INITIAL}` && expireRunB) {
          res.writeHead(401, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ error: 'expired_runB' }))
          return
        }
        if (auth === `Bearer ${TOKEN_B_FRESH}`) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ ok: true, owner: 'runB', phase: 'fresh' }))
          return
        }
        res.writeHead(403, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'wrong_run_credential', got: auth }))
        return
      }

      res.writeHead(401, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'unauthorized' }))
    })

    // Two separate projects (and a third unauthenticated run) all using the exact same handle `user-a`
    const projectA = store.createProject({
      requestId: randomUUID(),
      name: 'H22 Project A',
      seeds: [origin],
      environment: 'local-lab',
    })
    const projectB = store.createProject({
      requestId: randomUUID(),
      name: 'H22 Project B',
      seeds: [origin],
      environment: 'local-lab',
    })
    const projectC = store.createProject({
      requestId: randomUUID(),
      name: 'H22 Project C',
      seeds: [origin],
      environment: 'local-lab',
    })

    const personaA = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: projectA.id,
      handle: 'user-a',
      roleLabel: 'Run A User',
      originAllowlist: [origin],
      authKind: 'login',
      secret: 'unused',
      loginConfig: { adapter: 'json', loginUrl: `${origin}/login`, email: 'a@example.test' },
      canaryMarkers: [],
    })
    const personaB = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: projectB.id,
      handle: 'user-a',
      roleLabel: 'Run B User',
      originAllowlist: [origin],
      authKind: 'login',
      secret: 'unused',
      loginConfig: { adapter: 'json', loginUrl: `${origin}/login`, email: 'b@example.test' },
      canaryMarkers: [],
    })
    const personaC = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: projectC.id,
      handle: 'user-a',
      roleLabel: 'Run C Unregistered User',
      originAllowlist: [origin],
      authKind: 'login',
      secret: 'unused',
      loginConfig: { adapter: 'json', loginUrl: `${origin}/login`, email: 'c@example.test' },
      canaryMarkers: [],
    })

    const runA = createLocalLabRun(store, projectA.id, { approvedPersonaIds: [personaA.id] })
    const runB = createLocalLabRun(store, projectB.id, { approvedPersonaIds: [personaB.id] })
    const runC = createLocalLabRun(store, projectC.id, { approvedPersonaIds: [personaC.id] })

    const resolvedA = resolveRunPersonas(store, projectA.id, [personaA.id]).get('user-a')!
    const resolvedB = resolveRunPersonas(store, projectB.id, [personaB.id]).get('user-a')!
    const resolvedC = resolveRunPersonas(store, projectC.id, [personaC.id]).get('user-a')!

    const sessionAExpired: MintedPersonaSession = { headerType: 'bearer', value: TOKEN_A_EXPIRED, adapterUsed: 'json_login' }
    const sessionAFresh: MintedPersonaSession = { headerType: 'bearer', value: TOKEN_A_FRESH, adapterUsed: 'json_login' }
    const sessionBInitial: MintedPersonaSession = { headerType: 'bearer', value: TOKEN_B_INITIAL, adapterUsed: 'json_login' }
    const sessionBFresh: MintedPersonaSession = { headerType: 'bearer', value: TOKEN_B_FRESH, adapterUsed: 'json_login' }

    writePersonaSessionFile(resolvedA.sessionPath!, sessionAExpired)
    writePersonaSessionFile(resolvedB.sessionPath!, sessionBInitial)
    writePersonaSessionFile(resolvedC.sessionPath!, { headerType: 'bearer', value: 'tok_runC_file_only_5555555555', adapterUsed: 'json_login' })

    const execution = new Execution(store)
    t.after(() => execution.stop())

    let refreshCallsA = 0
    let refreshCallsB = 0

    // Register both runs under the EXACT SAME handle `user-a`, keyed by runId!
    execution.personaAuth.registerSession('user-a', {
      session: sessionAExpired,
      allowlist: [origin],
      runId: runA.id,
      refresh: async () => {
        refreshCallsA += 1
        writePersonaSessionFile(resolvedA.sessionPath!, sessionAFresh)
        return sessionAFresh
      },
    }, runA.id)

    execution.personaAuth.registerSession('user-a', {
      session: sessionBInitial,
      allowlist: [origin],
      runId: runB.id,
      refresh: async () => {
        refreshCallsB += 1
        writePersonaSessionFile(resolvedB.sessionPath!, sessionBFresh)
        return sessionBFresh
      },
    }, runB.id)

    // Build grants for runA, runB, and runC (which has NO pool entry for `user-a`)
    const workerA = buildWorkerGrant(execution, store, runA.id, origin, 'worker-a')
    const workerB = buildWorkerGrant(execution, store, runB.id, origin, 'worker-b')
    const workerC = buildWorkerGrant(execution, store, runC.id, origin, 'worker-c')

    // Verify cloneSession + sessions.session resolved each run's OWN pool entry (not the latest-registered entry)
    assert.equal(workerA.grant.personas?.get('user-a')?.session?.value, TOKEN_A_EXPIRED)
    assert.equal(workerB.grant.personas?.get('user-a')?.session?.value, TOKEN_B_INITIAL)
    // Run C must NOT inherit Run A or Run B's pool entry!
    assert.equal(workerC.grant.personas?.get('user-a')?.session?.value, 'tok_runC_file_only_5555555555')

    // Execute concurrent requests: runA hits 401 -> refreshes ONLY runA -> retries to 200; runB succeeds with its own token
    const [resA, resB] = await Promise.all([
      execution.broker.executeHttp({
        origin,
        method: 'GET',
        pathAndQuery: '/runA',
        runId: runA.id,
        assignmentId: workerA.assignmentId,
        persona: 'user-a',
      }, workerA.grant, AbortSignal.timeout(5_000)),
      execution.broker.executeHttp({
        origin,
        method: 'GET',
        pathAndQuery: '/runB',
        runId: runB.id,
        assignmentId: workerB.assignmentId,
        persona: 'user-a',
      }, workerB.grant, AbortSignal.timeout(5_000)),
    ])

    assert.equal(resA.status, 200, 'runA must refresh its own user-a entry on 401 and retry to 200')
    assert.equal(resB.status, 200, 'runB must authenticate cleanly with its own user-a entry')
    assert.equal(refreshCallsA, 1, 'runA refresh must run once')
    assert.equal(refreshCallsB, 0, 'runB refresh must NOT be triggered by runA 401')

    // Live sessions.session getter on workerA now reflects TOKEN_A_FRESH while workerB still sees TOKEN_B_INITIAL
    assert.equal(workerA.grant.personas?.get('user-a')?.session?.value, TOKEN_A_FRESH)
    assert.equal(workerB.grant.personas?.get('user-a')?.session?.value, TOKEN_B_INITIAL)

    // Now expire runB and verify broker 401 refreshes ONLY runB (even when req.runId is omitted and derived from grant.scopePolicy.runId)
    expireRunB = true
    const resB2 = await execution.broker.executeHttp({
      origin,
      method: 'GET',
      pathAndQuery: '/runB',
      assignmentId: workerB.assignmentId,
      persona: 'user-a',
    }, workerB.grant, AbortSignal.timeout(5_000))
    assert.equal(resB2.status, 200, 'runB must refresh its own user-a entry on 401 via grant.scopePolicy.runId')
    assert.equal(refreshCallsB, 1, 'runB refresh must run once')
    assert.equal(refreshCallsA, 1, 'runA refresh must NOT be re-invoked by runB 401')
    assert.equal(workerB.grant.personas?.get('user-a')?.session?.value, TOKEN_B_FRESH)

    // Run C getting a 401 must NOT trigger runA or runB's refresh handler!
    const resC = await execution.broker.executeHttp({
      origin,
      method: 'GET',
      pathAndQuery: '/runC',
      runId: runC.id,
      assignmentId: workerC.assignmentId,
      persona: 'user-a',
    }, workerC.grant, AbortSignal.timeout(5_000))
    assert.equal(resC.status, 401)
    assert.equal(refreshCallsA, 1, 'runC 401 must never trigger runA refresh')
    assert.equal(refreshCallsB, 1, 'runC 401 must never trigger runB refresh')

    // Verify wire traffic never crossed credentials between runs
    assert.ok(observedAuth.some(e => e.path === '/runA' && e.auth === `Bearer ${TOKEN_A_EXPIRED}`))
    assert.ok(observedAuth.some(e => e.path === '/runA' && e.auth === `Bearer ${TOKEN_A_FRESH}`))
    assert.ok(observedAuth.some(e => e.path === '/runB' && e.auth === `Bearer ${TOKEN_B_INITIAL}`))
    assert.ok(observedAuth.some(e => e.path === '/runB' && e.auth === `Bearer ${TOKEN_B_FRESH}`))
    assert.equal(observedAuth.some(e => e.path === '/runA' && e.auth.includes('runB')), false)
    assert.equal(observedAuth.some(e => e.path === '/runB' && e.auth.includes('runA')), false)
  })

  // ---------------------------------------------------------------------------
  // 2. M-16: Deleting runA while a queued batch contains writes for both runA
  //    and runB drops runA's dead-run FK rows cleanly while committing runB's
  //    writes with ZERO SQLite queue poisoning.
  // ---------------------------------------------------------------------------

  test('M-16: multi-run batch flush drops deleted runA FK writes while committing live runB writes without poisoning SQLite', t => {
    enableLocalLab(t)
    const { store } = makeTempStore(t)

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'M16 Queue Isolation',
      seeds: ['http://127.0.0.1:9999'],
      environment: 'local-lab',
    })
    const runA = createLocalLabRun(store, project.id, { goal: 'Run A (will be deleted mid-batch)' })
    const runB = createLocalLabRun(store, project.id, { goal: 'Run B (stays alive)' })

    const workerA = store.makeWorker(runA, 'investigation', runA.candidates[0]!, 'worker-a', 'Run A work')
    const workerB = store.makeWorker(runB, 'investigation', runB.candidates[0]!, 'worker-b', 'Run B work')

    const makeExchangeInput = (runId: string, assignmentId: string, scopeRevision: number, pathAndQuery: string) => ({
      runId,
      assignmentId,
      scopeRevision,
      origin: 'http://127.0.0.1:9999',
      finalOrigin: 'http://127.0.0.1:9999',
      redirectOrigins: [] as string[],
      method: 'GET',
      pathAndQuery,
      personaHandle: null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      body: `{"path":"${pathAndQuery}"}`,
      durationMs: 4,
    })

    // Delete runA via Store.deleteRun while late exchanges for runA arrive alongside live runB writes
    store.deleteRun(runA.id)

    // Queue interleaved exchanges for deleted runA and live runB into the SAME pending batch (synchronously, before microtask flush)
    const exA1 = store.recordExchange(makeExchangeInput(runA.id, workerA.id, runA.scopeRevision, '/runA/first'))
    const exB1 = store.recordExchange(makeExchangeInput(runB.id, workerB.id, runB.scopeRevision, '/runB/first'))
    const exA2 = store.recordExchange(makeExchangeInput(runA.id, workerA.id, runA.scopeRevision, '/runA/second'))
    const exB2 = store.recordExchange(makeExchangeInput(runB.id, workerB.id, runB.scopeRevision, '/runB/second'))

    const sessionPriv = (store as unknown as {
      session: {
        pendingExchanges: unknown[]
        client: { prepare: (sql: string) => { get: (...args: unknown[]) => { c?: number } } }
      }
    }).session
    assert.equal(sessionPriv.pendingExchanges.length, 4, 'all 4 mixed runA+runB exchanges must be in one batch before flushNow()')

    // Flushing MUST NOT throw and MUST NOT poison SQLite!
    assert.doesNotThrow(() => store.flushNow())
    assert.equal(sessionPriv.pendingExchanges.length, 0, 'queue must be completely drained after per-item FK isolation')

    // Both live runB exchanges committed cleanly with accurate counters and FTS indexing
    const loadedB1 = store.getExchange(runB.id, exB1.id)
    const loadedB2 = store.getExchange(runB.id, exB2.id)
    assert.equal(loadedB1?.pathAndQuery, '/runB/first')
    assert.equal(loadedB2?.pathAndQuery, '/runB/second')
    assert.equal(store.run(runB.id).spentRequests, 2, 'runB spent_requests must reflect both committed writes')

    // Dead runA rows were cleanly dropped
    const runARows = sessionPriv.client.prepare('SELECT count(*) AS c FROM broker_exchanges WHERE run_id = ?').get(runA.id)
    assert.equal(Number(runARows?.c ?? 0), 0, 'deleted runA must have zero rows persisted')
    assert.ok(exA1.id && exA2.id)

    // Single-item dead-run FK write also drops cleanly without poisoning
    store.recordExchange(makeExchangeInput(runA.id, workerA.id, runA.scopeRevision, '/runA/solo-stale'))
    assert.doesNotThrow(() => store.flushNow())

    // Subsequent writes & reads on runB stay 100% healthy (zero lingering flushError or stuck queue)
    const exB3 = store.recordExchange(makeExchangeInput(runB.id, workerB.id, runB.scopeRevision, '/runB/after-recovery'))
    assert.doesNotThrow(() => store.flushNow())
    assert.equal(store.getExchange(runB.id, exB3.id)?.pathAndQuery, '/runB/after-recovery')
    assert.equal(store.run(runB.id).spentRequests, 3)

    // Verify helper classification: FK / Run not found are dead-run errors, generic I/O errors are NOT
    assert.equal(isDeadRunFkError(new Error('FOREIGN KEY constraint failed')), true)
    assert.equal(isDeadRunFkError(Object.assign(new Error('constraint'), { code: 'SQLITE_CONSTRAINT_FOREIGNKEY' })), true)
    assert.equal(isDeadRunFkError(Object.assign(new Error('constraint'), { errcode: 787 })), true)
    assert.equal(isDeadRunFkError(new Error('Run not found.')), true)
    assert.equal(isDeadRunFkError(new Error('SQLITE_IOERR: disk I/O error')), false)
    assert.equal(isDeadRunFkError(new Error('database or disk is full')), false)
  })

  test('M-16: flushNow still rethrows genuine non-FK storage errors instead of swallowing them', t => {
    enableLocalLab(t)
    const { store } = makeTempStore(t)

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'M16 Non-FK Error',
      seeds: ['http://127.0.0.1:9999'],
      environment: 'local-lab',
    })
    const run = createLocalLabRun(store, project.id)
    const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'worker-io', 'Work')

    // Install a trigger that raises a genuine non-FK ABORT error on insert into broker_exchanges
    const rawClient = (store as unknown as { session: { client: { exec: (sql: string) => void } } }).session.client
    rawClient.exec(`
    CREATE TRIGGER test_fail_non_fk BEFORE INSERT ON broker_exchanges
    BEGIN
      SELECT RAISE(ABORT, 'simulated disk I/O fault');
    END;
  `)

    store.recordExchange({
      runId: run.id,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin: 'http://127.0.0.1:9999',
      finalOrigin: 'http://127.0.0.1:9999',
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: '/io-fail',
      personaHandle: null,
      status: 200,
      mediaType: 'text/plain',
      reqHeaders: {},
      respHeaders: {},
      body: 'ok',
      durationMs: 1,
    })

    assert.throws(() => store.flushNow(), (err: unknown) => {
      const e = err as { message?: string; cause?: { message?: string } }
      return /simulated disk I\/O fault/.test(e?.message ?? '') || /simulated disk I\/O fault/.test(e?.cause?.message ?? '')
    })

    // Non-FK failing batch must remain queued (not silently dropped)
    const pending = (store as unknown as { session: { pendingExchanges: unknown[] } }).session.pendingExchanges
    assert.equal(pending.length, 1, 'genuine non-FK failure must retain the queued item rather than dropping it')
  })

  // ---------------------------------------------------------------------------
  // 3. M-28: cleanupRunFilesOnDisk removes capability-vaults/<runId>.json AND
  //    Execution evicts capabilityVaults on run finalization and Execution.stop().
  // ---------------------------------------------------------------------------

  test('M-28: cleanupRunFilesOnDisk removes capability-vaults/<runId>.json and Execution evicts capabilityVaults on finalization and stop()', async t => {
    enableLocalLab(t)
    const { dir, store } = makeTempStore(t)

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'M28 Vault Cleanup',
      seeds: ['http://127.0.0.1:9999'],
      environment: 'local-lab',
    })
    const runA = createLocalLabRun(store, project.id, { goal: 'Vault run A' })
    const runB = createLocalLabRun(store, project.id, { goal: 'Vault run B' })

    const execution = new Execution(store)
    const vaultsMap = (execution as unknown as { capabilityVaults: Map<string, unknown> }).capabilityVaults

    // Create & persist capability vault files for both runs
    const vaultA = execution.capabilityVaultFor(runA.id)
    const vaultB = execution.capabilityVaultFor(runB.id)
    vaultA.seal({
      hopReceiptId: 'hop_a1',
      slot: 'token',
      rawValue: 'secret-derived-token-runA-1234567890',
    })
    vaultB.seal({
      hopReceiptId: 'hop_b1',
      slot: 'token',
      rawValue: 'secret-derived-token-runB-1234567890',
    })

    const vaultFileA = join(dir, 'capability-vaults', `${runA.id}.json`)
    const vaultFileB = join(dir, 'capability-vaults', `${runB.id}.json`)
    assert.equal(existsSync(vaultFileA), true, 'runA capability vault file must exist on disk')
    assert.equal(existsSync(vaultFileB), true, 'runB capability vault file must exist on disk')
    assert.equal(vaultsMap.has(runA.id), true)
    assert.equal(vaultsMap.has(runB.id), true)

    // Direct unit check on cleanupRunFilesOnDisk: removes runA's vault file without touching runB's
    cleanupRunFilesOnDisk(dir, runA.id, [], [])
    assert.equal(existsSync(vaultFileA), false, 'cleanupRunFilesOnDisk must remove capability-vaults/<runA>.json')
    assert.equal(existsSync(vaultFileB), true, 'cleanupRunFilesOnDisk must not touch sibling runB vault file')

    // Also check end-to-end Store.deleteRun removes a run's vault file on disk
    mkdirSync(join(dir, 'capability-vaults'), { recursive: true })
    writeFileSync(vaultFileA, '{"runId":"a"}', { mode: 0o600 })
    assert.equal(existsSync(vaultFileA), true)
    store.deleteRun(runA.id)
    assert.equal(existsSync(vaultFileA), false, 'Store.deleteRun must remove capability-vaults/<runA>.json')

    // Finalizing runB via scheduleFinalReport evicts runB from RAM capabilityVaults
    store.updateRun(runB.id, { phase: 'verification', status: 'running' })
    const runBVerifying = store.run(runB.id)
    ;(execution as unknown as { scheduleFinalReport: (r: typeof runBVerifying) => void }).scheduleFinalReport(runBVerifying)
    assert.equal(store.run(runB.id).status, 'complete')
    assert.equal(vaultsMap.has(runB.id), false, 'scheduleFinalReport must evict completed runB capability vault from RAM')

    // Re-cache a run vault and verify Execution.stop() clears capabilityVaults completely
    const runC = createLocalLabRun(store, project.id, { goal: 'Vault run C' })
    execution.capabilityVaultFor(runC.id)
    assert.equal(vaultsMap.has(runC.id), true)
    await execution.stop()
    assert.equal(vaultsMap.size, 0, 'Execution.stop() must clear all cached capabilityVaults')
  })
})

// Consolidated from tests/fix-gb-secret-field-and-header-fidelity.test.ts.
describe('exchange secret-field and header fidelity', () => {
  const ORIGIN_A = 'https://app-a.example.invalid'

  test('Fix 1a: collectExchangeSecretMatches preserves exact sanitized JSON/text/header key names with zero raw secret leakage', () => {
    const rawSalt = 'synthetic_salt_value_9f2a4c8e1100'
    const rawWebhookSecret = 'synthetic_whsec_val_7b3e5d9a2200'
    const rawApiToken = 'synthetic_api_tok_6a1c8f0e3300'
    const rawDelegationKey = 'synthetic_del_key_4e8b2c7d4400'
    const rawNamedSecret = 'synthetic_named_secret_5500'

    const jsonBody = JSON.stringify({
      jobId: 'job-42',
      webhookSigningSalt: rawSalt,
      nested: {
        webhookSigningSecret: rawWebhookSecret,
        apiToken: rawApiToken,
      },
      webhookUrl: 'https://hooks.example.invalid/events',
    })
    const headers = {
      'content-type': 'application/json',
      'x-delegation-key': rawDelegationKey,
    }

    const matches = collectExchangeSecretMatches(jsonBody, headers, [
      { value: rawNamedSecret, placeholder: '<named>' },
    ])

    const saltMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawSalt))
    const webhookMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawWebhookSecret))
    const tokenMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawApiToken))
    const delegationMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawDelegationKey))

    assert.ok(saltMatch, 'webhookSigningSalt must be fingerprinted')
    assert.equal(saltMatch.kind, 'key_value')
    assert.equal(saltMatch.fieldPath, 'body.webhookSigningSalt')

    assert.ok(webhookMatch, 'nested webhookSigningSecret must be fingerprinted')
    assert.equal(webhookMatch.fieldPath, 'body.nested.webhookSigningSecret')

    assert.ok(tokenMatch, 'nested apiToken must retain key path instead of collapsing to generic body')
    assert.equal(tokenMatch.fieldPath, 'body.nested.apiToken')

    assert.ok(delegationMatch, 'x-delegation-key response header must be fingerprinted')
    assert.equal(delegationMatch.kind, 'key_value')
    assert.equal(delegationMatch.fieldPath, 'header.x-delegation-key')

    // Benign non-secret URL fields must not be fingerprinted.
    assert.equal(matches.some(m => (m.fieldPath ?? '').includes('webhookUrl')), false)

    // Safety invariant: zero raw secret bytes anywhere in SecretMatch metadata.
    const serialized = JSON.stringify(matches)
    for (const secret of [rawSalt, rawWebhookSecret, rawApiToken, rawDelegationKey, rawNamedSecret]) {
      assert.equal(serialized.includes(secret), false, 'raw secret value must never appear in secretMatches')
      assert.equal(serialized.includes(secret.slice(0, 10)), false, 'raw secret prefix must never appear in secretMatches')
    }

    // Plain-text key_value + header-style lines preserve exact sanitized keys.
    const textSecret = 'synthetic_text_sig_8811223344'
    const textMatches = collectExchangeSecretMatches(
      `signing_secret=${textSecret}\nx-delegation-key: ${rawDelegationKey}\n`,
      {},
    )
    assert.equal(
      textMatches.find(m => m.sha256Prefix === sha256Prefix(textSecret))?.fieldPath,
      'body.signing_secret',
    )
    assert.equal(
      textMatches.find(m => m.sha256Prefix === sha256Prefix(rawDelegationKey))?.fieldPath,
      'body.x-delegation-key',
    )

    // Oversized or invalid keys safely fall back to generic `body` and never leak.
    const oversizedKey = `${'k'.repeat(70)}_secret`
    const badKeySecret = 'synthetic_fallback_val_99887766'
    const badMatches = collectExchangeSecretMatches(
      JSON.stringify({
        [oversizedKey]: badKeySecret,
        'invalid key/with spaces': badKeySecret,
        [rawNamedSecret]: badKeySecret,
      }),
      {},
      [{ value: rawNamedSecret, placeholder: '<named>' }],
    )
    const badJson = JSON.stringify(badMatches)
    assert.equal(badJson.includes(oversizedKey), false)
    assert.equal(badJson.includes('invalid key/with spaces'), false)
    assert.equal(badJson.includes(rawNamedSecret), false)
    assert.equal(badJson.includes(badKeySecret), false)
  })

  test('Fix 2: world-graph projects observedHeaders and keeps them under tight serialization budgets', () => {
    const runId = 'run-fidelity-1'

      // Behavioral dossier custom headers are surfaced verbatim in observedHeaders and survive dossier pruning.
      const dossier: GreyBoxBehavioralDossier = {
        version: 1,
        probesExecuted: 4,
        budgetLimit: 20,
        timedOut: false,
        personaTiers: { elevatedExcluded: [] },
        routes: [
          {
            origin: ORIGIN_A,
            method: 'GET',
            path: '/public/profile/sample.css',
            statuses: { anonymous: 200 },
            headers: { 'cache-control': 'public, max-age=60', 'x-delegation-key': '[redacted]' },
          },
        ],
        anomalies: [
          {
            kind: 'public_cache_with_custom_header',
            origin: ORIGIN_A,
            method: 'GET',
            path: '/public/profile/sample.css',
            persona: 'anonymous',
            status: 200,
            detail: 'Cache-Control=public, max-age=60 with x-delegation-key',
          },
        ],
        producerConsumerLinks: [],
        graphql: [],
      }

      const snapWithDossier = buildWorldGraphSnapshot({
        runId: runId,
        approvedOrigins: [ORIGIN_A],
        endpoints: [],
        exchanges: [],
        // Host-promoted secret capabilities (signing_material field + scoped_token header) as the planner sees them.
        capabilities: [
          { capId: 'cap:secret:signing', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'unknown', endpoint: '/v1/jobs/:id/trace', producerRoute: 'GET /v1/jobs/:id/trace', field: 'webhookSigningSalt' },
          { capId: 'cap:secret:token', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'unknown', endpoint: '/public/profile/sample.css', producerRoute: 'GET /public/profile/sample.css', header: 'x-delegation-key' },
          { capId: 'cap:hop_1:opaque_ref_1', kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_a', endpoint: '/v1/items/:id' },
        ],
        behavioralDossier: dossier,
      })
      assert.deepEqual(snapWithDossier.observedHeaders, [
        { origin: ORIGIN_A, route: 'GET /public/profile/sample.css', header: 'x-delegation-key' },
      ])

      // Even under a tight byte budget where behavioralDossier is pruned, observedHeaders survives.
      const fullBytes = Buffer.byteLength(JSON.stringify(snapWithDossier), 'utf8')
      const tightBudget = Math.max(1200, fullBytes - 200)
      const tightJson = serializeWorldGraph(snapWithDossier, tightBudget)
      const parsedTight = JSON.parse(tightJson) as typeof snapWithDossier
      assert.equal(parsedTight.behavioralDossier, undefined, 'tight budget should prune full behavioralDossier first')
      assert.ok(parsedTight.observedHeaders?.some(h => h.header === 'x-delegation-key' && h.route === 'GET /public/profile/sample.css'))
  })
})

// Consolidated from tests/fix-repo-snapshots.test.ts.
describe('immutable repo snapshots', () => {
  function makeTempDir(t: test.TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function runGitSync(cwd: string, args: string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  }

  function createBareOriginRepo(
    workDir: string,
    owner: string,
    repo: string,
    files: Record<string, string>,
  ): { originRoot: string; barePath: string; sourcePath: string } {
    const originRoot = join(workDir, 'git-origin')
    const sourcePath = join(workDir, `src-${owner}-${repo}-${randomUUID().slice(0, 6)}`)
    const barePath = join(originRoot, owner, `${repo}.git`)
    mkdirSync(sourcePath, { recursive: true })
    mkdirSync(join(originRoot, owner), { recursive: true })

    execFileSync('git', ['init', '-b', 'main', sourcePath], { stdio: 'ignore' })
    runGitSync(sourcePath, ['config', 'user.email', 'qa@example.test'])
    runGitSync(sourcePath, ['config', 'user.name', 'QA Bot'])

    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(sourcePath, relPath)
      mkdirSync(join(fullPath, '..'), { recursive: true })
      writeFileSync(fullPath, content)
    }
    runGitSync(sourcePath, ['add', '-A'])
    runGitSync(sourcePath, ['commit', '-m', 'init'])

    rmSync(barePath, { recursive: true, force: true })
    execFileSync('git', ['clone', '--bare', sourcePath, barePath], { stdio: 'ignore' })
    return { originRoot, barePath, sourcePath }
  }

  function addCommitToBareOrigin(
    sourcePath: string,
    barePath: string,
    files: Record<string, string>,
    message: string,
  ): void {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(sourcePath, relPath)
      mkdirSync(join(fullPath, '..'), { recursive: true })
      writeFileSync(fullPath, content)
    }
    runGitSync(sourcePath, ['add', '-A'])
    runGitSync(sourcePath, ['commit', '-m', message])
    runGitSync(sourcePath, ['push', barePath, 'main:main'])
  }

  function writeTestPat(dir: string): string {
    const patPath = join(dir, 'test-github.pat')
    writeFileSync(patPath, 'github_pat_11TEST_SNAPSHOT_PAT_0123456789\n', { mode: 0o600 })
    chmodSync(patPath, 0o600)
    return patPath
  }

  function makeFakeSessionSpawner(onStop?: Map<string, () => void>) {
    const started: string[] = []
    const spawner = (name: string): ChildProcess => {
      started.push(name)
      const emitter = new EventEmitter() as EventEmitter & {
        stdin: PassThrough
        stdout: PassThrough
        stderr: PassThrough
        kill: () => boolean
      }
      emitter.stdin = new PassThrough()
      emitter.stdout = new PassThrough()
      emitter.stderr = new PassThrough()
      let closed = false
      const finish = () => {
        if (closed) return
        closed = true
        emitter.emit('close', 0)
      }
      emitter.kill = () => { finish(); return true }
      onStop?.set(name, finish)
      return emitter as unknown as ChildProcess
    }
    return { spawner, started }
  }

  function makeDockerStub(onStop?: Map<string, () => void>) {
    const states = new Map<string, { status: string; instance: string }>()
    const createMounts: string[] = []
    const calls: string[][] = []
    const runner: DockerRunner = async args => {
      calls.push([...args])
      const verb = args[0] === 'container' ? args[1] : args[0]
      if (verb === 'create') {
        const name = args[args.indexOf('--name') + 1]!
        const instArg = args.find(a => a.startsWith('dev.kovo.pool_instance=')) ?? ''
        const instance = instArg.slice('dev.kovo.pool_instance='.length)
        states.set(name, { status: 'created', instance })
        const mountArg = args.find(a => a.includes('target=/repos,readonly')) ?? ''
        const match = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)
        if (match?.[1]) createMounts.push(match[1])
        return 'created'
      }
      if (verb === 'inspect') {
        const name = args[args.length - 1]!
        const entry = states.get(name)
        if (!entry) throw new Error(`No such container: ${name}`)
        const fmtIdx = args.indexOf('-f')
        const fmt = fmtIdx >= 0 ? args[fmtIdx + 1] ?? '' : ''
        if (fmt.includes('\\t')) return `${entry.status}\t${entry.instance}\n`
        return `${entry.status}\n`
      }
      if (verb === 'stop') {
        const name = args[args.length - 1]!
        const entry = states.get(name)
        if (entry) entry.status = 'exited'
        onStop?.get(name)?.()
        return ''
      }
      if (verb === 'start') {
        return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
      }
      if (verb === 'rm') {
        for (const arg of args.slice(args.indexOf('--force') + 1)) states.delete(arg)
        return ''
      }
      return ''
    }
    return { runner, createMounts, calls }
  }

  async function waitFor(predicate: () => boolean, label: string, timeoutMs = 3_000): Promise<void> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (predicate()) return
      await new Promise(resolve => setTimeout(resolve, 10))
    }
    assert.fail(`Timed out waiting for: ${label}`)
  }

  test('prepareReposMount ALWAYS stages an isolated snapshot even on clean 0o755/0o644 repos and strips .git, .env, node_modules, and symlinks', t => {
    assert.equal(DEFAULT_MAX_STAGE_BYTES, 1024 * 1024 * 1024)

    const work = makeTempDir(t, 'kovo-snap-always-')

    // 1. Completely clean, world-readable 0o755/0o644 repo with ZERO sensitive files must STILL stage.
    const cleanRepo = join(work, 'clean-world-readable')
    mkdirSync(join(cleanRepo, 'src'), { recursive: true, mode: 0o755 })
    const srcFile = join(cleanRepo, 'src', 'app.ts')
    writeFileSync(srcFile, 'export const clean = true\n', { mode: 0o644 })
    chmodSync(cleanRepo, 0o755)
    chmodSync(join(cleanRepo, 'src'), 0o755)
    chmodSync(srcFile, 0o644)

    const preparedClean = prepareReposMount(cleanRepo, { env: { KOVO_DATA_DIR: join(work, 'data') } })
    assert.ok(preparedClean)
    const cleanMountDir = preparedClean.mountDir
    try {
      assert.equal(preparedClean.staged, true, 'clean 0o755/0o644 repo must ALWAYS return staged: true')
      assert.notEqual(preparedClean.mountDir, realpathSync(cleanRepo))
      assert.equal(preparedClean.excludedCount, 0)
      assert.equal(readFileSync(join(preparedClean.mountDir, 'src', 'app.ts'), 'utf8'), 'export const clean = true\n')
      assert.equal(statSync(preparedClean.mountDir).mode & 0o005, 0o005)
      assert.equal(statSync(join(preparedClean.mountDir, 'src', 'app.ts')).mode & 0o004, 0o004)
    } finally {
      preparedClean.cleanup()
    }
    assert.equal(existsSync(cleanMountDir), false, 'cleanup must remove staged snapshot')
    assert.equal(existsSync(srcFile), true, 'cleanup must never modify or remove host repo')

    // 2. World-readable repo with .git, .env, node_modules, and symlinks strips all of them while preserving source + .env.example.
    const mixedRepo = join(work, 'mixed-world-readable')
    mkdirSync(join(mixedRepo, 'acme', 'app', '.git', 'hooks'), { recursive: true, mode: 0o755 })
    mkdirSync(join(mixedRepo, 'acme', 'app', 'node_modules', 'dep'), { recursive: true, mode: 0o755 })
    writeFileSync(join(mixedRepo, 'acme', 'app', 'index.ts'), 'export const v = 1\n', { mode: 0o644 })
    writeFileSync(join(mixedRepo, 'acme', 'app', '.env'), 'SECRET_KEY=do_not_mount\n', { mode: 0o644 })
    writeFileSync(join(mixedRepo, 'acme', 'app', '.env.example'), 'SECRET_KEY=placeholder\n', { mode: 0o644 })
    writeFileSync(join(mixedRepo, 'acme', 'app', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n', { mode: 0o644 })
    writeFileSync(join(mixedRepo, 'acme', 'app', 'node_modules', 'dep', 'index.js'), 'module.exports = {}\n', { mode: 0o644 })
    symlinkSync('/etc/hosts', join(mixedRepo, 'acme', 'app', 'sym-escape'))

    const preparedMixed = prepareReposMount(mixedRepo, { env: { KOVO_DATA_DIR: join(work, 'data') } })
    assert.ok(preparedMixed)
    try {
      assert.equal(preparedMixed.staged, true)
      assert.equal(readFileSync(join(preparedMixed.mountDir, 'acme', 'app', 'index.ts'), 'utf8'), 'export const v = 1\n')
      assert.equal(readFileSync(join(preparedMixed.mountDir, 'acme', 'app', '.env.example'), 'utf8'), 'SECRET_KEY=placeholder\n')
      assert.equal(existsSync(join(preparedMixed.mountDir, 'acme', 'app', '.git')), false)
      assert.equal(existsSync(join(preparedMixed.mountDir, 'acme', 'app', '.env')), false)
      assert.equal(existsSync(join(preparedMixed.mountDir, 'acme', 'app', 'node_modules')), false)
      assert.equal(existsSync(join(preparedMixed.mountDir, 'acme', 'app', 'sym-escape')), false)
    } finally {
      preparedMixed.cleanup()
    }

    // 3. KOVO_MAX_STAGE_REPO_BYTES env override is enforced cleanly.
    const quotaRepo = join(work, 'quota-repo')
    mkdirSync(quotaRepo, { recursive: true })
    writeFileSync(join(quotaRepo, 'blob.bin'), Buffer.alloc(4096, 'X'))
    assert.throws(
      () => prepareReposMount(quotaRepo, { env: { KOVO_DATA_DIR: join(work, 'data'), KOVO_MAX_STAGE_REPO_BYTES: '1024' } }),
      err => err instanceof RepoStagingQuotaExceededError && err.code === 'REPO_STAGING_BYTES_EXCEEDED' && err.limit === 1024,
    )
  })

  test('mutating or deleting live host repo checkout AFTER prepareReposMount leaves staged snapshot 100% intact', t => {
    const work = makeTempDir(t, 'kovo-snap-immutable-')
    const hostReposDir = join(work, 'host-repos')
    const appDir = join(hostReposDir, 'acme', 'service')
    mkdirSync(join(appDir, 'src'), { recursive: true })
    writeFileSync(join(appDir, 'src', 'handler.ts'), 'export const version = "v1"\n')
    writeFileSync(join(appDir, 'README.md'), '# Original Snapshot\n')

    const prepared = prepareReposMount(hostReposDir, { env: { KOVO_DATA_DIR: join(work, 'data') } })
    assert.ok(prepared && prepared.staged)
    t.after(() => prepared.cleanup())

    // Simulate mid-run re-sync mutating existing files and adding/removing files on the host checkout.
    writeFileSync(join(appDir, 'src', 'handler.ts'), 'export const version = "v2-mutated-mid-run"\n')
    rmSync(join(appDir, 'README.md'))
    writeFileSync(join(appDir, 'src', 'new-file.ts'), 'export const added = true\n')

    assert.equal(
      readFileSync(join(prepared.mountDir, 'acme', 'service', 'src', 'handler.ts'), 'utf8'),
      'export const version = "v1"\n',
      'staged snapshot must preserve original file contents after host mutation',
    )
    assert.equal(
      readFileSync(join(prepared.mountDir, 'acme', 'service', 'README.md'), 'utf8'),
      '# Original Snapshot\n',
      'staged snapshot must retain files deleted from host checkout',
    )
    assert.equal(
      existsSync(join(prepared.mountDir, 'acme', 'service', 'src', 'new-file.ts')),
      false,
      'staged snapshot must not reflect newly written host files',
    )

    // Simulate mid-run repo unlink deleting the ENTIRE host checkout directory.
    rmSync(hostReposDir, { recursive: true, force: true })
    assert.equal(existsSync(hostReposDir), false)
    assert.equal(
      readFileSync(join(prepared.mountDir, 'acme', 'service', 'src', 'handler.ts'), 'utf8'),
      'export const version = "v1"\n',
      'staged snapshot must remain 100% readable after entire host checkout is unlinked/deleted',
    )
  })

  test('two workers sharing the same runId reuse a single immutable per-run snapshot and evictRunWarmPool / close cleans it up once all leases release', async t => {
    const work = makeTempDir(t, 'kovo-snap-run-reuse-')
    const reposDir = join(work, 'repos')
    mkdirSync(join(reposDir, 'acme', 'api'), { recursive: true, mode: 0o755 })
    writeFileSync(join(reposDir, 'acme', 'api', 'server.ts'), 'export const rev = 1\n', { mode: 0o644 })
    const rpcDir = join(work, 'rpc')
    mkdirSync(rpcDir, { recursive: true, mode: 0o755 })

    // Part A: Warm pool enabled — warm worker + concurrent cold worker + Layer-1 rpcMountDir worker all share ONE snapshot.
    const stopHooks = new Map<string, () => void>()
    const docker = makeDockerStub(stopHooks)
    const { spawner } = makeFakeSessionSpawner(stopHooks)

    const backend = new LinuxWorkerBackend({
      workspace: { id: 'ws-snap-reuse', directory: work },
      cell: 'cell-snap-reuse',
      dockerRunner: docker.runner,
      sessionSpawner: spawner,
    })
    t.after(() => backend.close())

    const runId = `run-${randomUUID().slice(0, 8)}`
    const policy = buildWarmPoolPolicy({ runId, reposDir, mountedRepos: ['/repos/acme/api'], image: 'kovo-worker:v4' })
    backend.setWarmPoolPolicy(policy, { reposDir })
    await waitFor(() => backend.getWarmPoolStats(policy)?.idle === 1, 'warm pool container prewarmed')

    assert.equal(docker.createMounts.length, 1)
    const sharedSnapshotDir = docker.createMounts[0]!
    assert.notEqual(sharedSnapshotDir, realpathSync(reposDir))
    assert.equal(existsSync(sharedSnapshotDir), true)

    // Worker 1 takes warm container; Worker 2 opens concurrently (cold create) + Worker 3 opens with rpcMountDir (cold bypass).
    const s1 = await backend.openSession('asgn-w1', AbortSignal.timeout(5_000), { warmPoolPolicy: policy, reposDir })
    const s2 = await backend.openSession('asgn-w2', AbortSignal.timeout(5_000), { warmPoolPolicy: policy, reposDir })
    const s3 = await backend.openSession('asgn-w3-rpc', AbortSignal.timeout(5_000), { warmPoolPolicy: policy, reposDir, rpcMountDir: rpcDir })

    assert.equal(docker.createMounts.length, 3, 'warm prewarm + cold concurrent + cold rpc sessions created')
    assert.equal(docker.createMounts[1], sharedSnapshotDir, 'concurrent cold worker in same run must reuse single per-run snapshot')
    assert.equal(docker.createMounts[2], sharedSnapshotDir, 'rpcMountDir worker in same run must reuse single per-run snapshot')

    // Delete live host repo while all 3 workers are active -> shared snapshot stays 100% intact.
    rmSync(reposDir, { recursive: true, force: true })
    assert.equal(readFileSync(join(sharedSnapshotDir, 'acme', 'api', 'server.ts'), 'utf8'), 'export const rev = 1\n')

    // Evict run while workers are still active -> cleanup MUST defer until the last active lease releases!
    await backend.evictRunWarmPool(runId)
    assert.equal(existsSync(sharedSnapshotDir), true, 'evictRunWarmPool must defer snapshot removal while sessions are active')

    await s1.close()
    assert.equal(existsSync(sharedSnapshotDir), true, 'snapshot stays alive while s2 & s3 hold leases')
    await s2.close()
    assert.equal(existsSync(sharedSnapshotDir), true, 'snapshot stays alive while s3 holds lease')
    await s3.close()
    assert.equal(existsSync(sharedSnapshotDir), false, 'snapshot is deleted immediately once final active lease releases')

    // Part B: Warm pool disabled (KOVO_WARM_WORKERS=0) — two runs remain isolated; same runId shares one snapshot across openSession & run().
    const warmEnv = withEnv({ KOVO_WARM_WORKERS: '0' })
    t.after(() => warmEnv[Symbol.dispose]())

    const reposDir2 = join(work, 'repos-cold')
    mkdirSync(join(reposDir2, 'acme', 'web'), { recursive: true, mode: 0o755 })
    writeFileSync(join(reposDir2, 'acme', 'web', 'main.ts'), 'export const cold = true\n', { mode: 0o644 })

    const dockerCold = makeDockerStub()
    const spawnerCold = makeFakeSessionSpawner()
    const coldBackend = new LinuxWorkerBackend({
      dockerRunner: dockerCold.runner,
      sessionSpawner: spawnerCold.spawner,
    })
    t.after(() => coldBackend.close())

    const runA = `run-a-${randomUUID().slice(0, 6)}`
    const runB = `run-b-${randomUUID().slice(0, 6)}`

    const a1 = await coldBackend.openSession('asgn-a1', AbortSignal.timeout(5_000), { runId: runA, reposDir: reposDir2 })
    const a2 = await coldBackend.openSession('asgn-a2', AbortSignal.timeout(5_000), { runId: runA, reposDir: reposDir2 })
    await coldBackend.run({ assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }, AbortSignal.timeout(5_000), { runId: runA, reposDir: reposDir2 })
    const b1 = await coldBackend.openSession('asgn-b1', AbortSignal.timeout(5_000), { runId: runB, reposDir: reposDir2 })

    assert.equal(dockerCold.createMounts.length, 4)
    const snapA = dockerCold.createMounts[0]!
    const snapB = dockerCold.createMounts[3]!
    assert.equal(dockerCold.createMounts[1], snapA, 'second cold worker in runA shares runA snapshot')
    assert.equal(dockerCold.createMounts[2], snapA, 'run() call in runA shares runA snapshot')
    assert.notEqual(snapB, snapA, 'distinct runB gets its own isolated immutable snapshot')

    await a1.close()
    await a2.close()
    assert.equal(existsSync(snapA), true, 'runA snapshot stays cached for subsequent runA workers until eviction')

    await coldBackend.evictRunWarmPool(runA)
    assert.equal(existsSync(snapA), false, 'evictRunWarmPool(runA) removes runA snapshot')
    assert.equal(existsSync(snapB), true, 'evictRunWarmPool(runA) does not touch runB snapshot')

    await b1.close()
    await coldBackend.close()
    assert.equal(existsSync(snapB), false, 'backend.close() cleans up remaining runB snapshot')
  })

  test('re-sync and unlink succeed while project has running, paused, and complete runs while per-repo lock still serializes concurrent mutations', async t => {
    const work = makeTempDir(t, 'kovo-snap-actions-')
    const store = new Store(work, { ftsMode: 'preview' })
    t.after(() => store.close())

    const project = store.createProject(newProject.parse({
      requestId: randomUUID(),
      name: 'Live Multi-Run Repo Project',
      seeds: ['https://app.example.test'],
    }))

    const patPath = writeTestPat(work)
    const { originRoot, barePath, sourcePath } = createBareOriginRepo(work, 'acme', 'shop', {
      'package.json': JSON.stringify({ name: 'shop', dependencies: { hono: '^4.0.0' } }),
      'src/routes.ts': 'export const rev = "v1"\n',
    })

    // Initial sync
    const initial = await resyncProjectRepoInStore(store, project.id, 'acme/shop', {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(initial.fullName, 'acme/shop')

    // Stage an active worker snapshot before creating runs & mutating host repo
    const reposRoot = projectReposDir(work, project.id)
    const workerSnapshot = prepareReposMount(reposRoot, { env: { KOVO_DATA_DIR: work } })
    assert.ok(workerSnapshot && workerSnapshot.staged)
    t.after(() => workerSnapshot.cleanup())
    assert.equal(readFileSync(join(workerSnapshot.mountDir, 'acme', 'shop', 'src', 'routes.ts'), 'utf8'), 'export const rev = "v1"\n')

    // Create runs in all three states simultaneously: running, paused, AND complete
    const runningRun = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Running run' }))
    const pausedRun = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Paused run' }))
    const completeRun = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Complete run' }))

    store.db.update(tables.runs).set({ status: 'running' }).where(eq(tables.runs.id, runningRun.id)).run()
    store.db.update(tables.runs).set({ status: 'paused' }).where(eq(tables.runs.id, pausedRun.id)).run()
    store.db.update(tables.runs).set({ status: 'complete' }).where(eq(tables.runs.id, completeRun.id)).run()

    assert.equal(store.run(runningRun.id).status, 'running')
    assert.equal(store.run(pausedRun.id).status, 'paused')
    assert.equal(store.run(completeRun.id).status, 'complete')
    assert.equal(store.isRunActive(runningRun.id), true)
    assert.equal(store.isRunActive(completeRun.id), false)

    // Push commit v2 and re-sync while running + paused + complete runs exist
    addCommitToBareOrigin(sourcePath, barePath, { 'src/routes.ts': 'export const rev = "v2"\n' }, 'bump to v2')
    const resynced = await resyncProjectRepoInStore(store, project.id, 'acme/shop', {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(resynced.fullName, 'acme/shop')
    assert.equal(readFileSync(join(reposRoot, 'acme', 'shop', 'src', 'routes.ts'), 'utf8'), 'export const rev = "v2"\n')
    // Live worker snapshot STILL sees immutable v1!
    assert.equal(readFileSync(join(workerSnapshot.mountDir, 'acme', 'shop', 'src', 'routes.ts'), 'utf8'), 'export const rev = "v1"\n')

    // Per-repo lock still serializes concurrent mutations on the same (projectId, repoSlug)!
    let releaseGate!: () => void
    const gate = new Promise<void>(resolve => { releaseGate = resolve })
    let entered!: () => void
    const enteredPromise = new Promise<void>(resolve => { entered = resolve })

    const lockHolder = withRepoOperationLock(reposRoot, 'acme/shop', async () => {
      entered()
      await gate
    })
    await enteredPromise
    assert.equal(isRepoOperationLocked(reposRoot, 'acme/shop'), true)
    assert.throws(
      () => unlinkProjectMountedRepo(work, project.id, 'acme/shop'),
      err => err instanceof RepoWorkspaceBusyError && err.code === 'REPO_SYNC_IN_PROGRESS',
    )

    const mgr = new RepoWorkspaceManager({
      activeRunChecker: () => [runningRun.id, pausedRun.id],
    })
    const queuedResync = mgr.syncRepos(work, project.id, ['acme/shop'], undefined, {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    releaseGate()
    await lockHolder
    const [queuedSynced] = await queuedResync
    assert.equal(queuedSynced?.fullName, 'acme/shop')

    // Unlink succeeds cleanly while running + paused + complete runs are still present!
    const unlinked = unlinkProjectRepoInStore(store, project.id, 'acme/shop')
    assert.deepEqual(unlinked, { unlinked: true, fullName: 'acme/shop' })
    assert.deepEqual(listMountedRepos(reposRoot), [])
    // Live worker snapshot STILL sees immutable v1 even after host repo was unlinked!
    assert.equal(readFileSync(join(workerSnapshot.mountDir, 'acme', 'shop', 'src', 'routes.ts'), 'utf8'), 'export const rev = "v1"\n')
  })
})
