// @isolated: slow credentials-dir workspace + benchmark subprocess cases (former fix-bench-cred-dir seed 2.8s)
/**
 * Benchmark credentials isolation, multi-tenant persona pairing, and synthetic invalid-auth probe fixes suite.
 *
 * Consolidates former per-fix files (M-15 anti-symlink + KOVO_CREDENTIALS_DIR host override,
 * multi-tenant persona classification / control-variant pairing / per-tenant JSON login, and
 * host-minted synthetic invalid auth probes without a persona).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { eq } from 'drizzle-orm'
import { acquireCredentialsDirEnv, openCellStore, prepareIsolatedDataDir } from '../scripts/benchmark-realistic.ts'
import { personaLoginConfigSchema } from '../src/domain.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  RequestAdmissionEngine,
  SYNTHETIC_INVALID_API_KEY_PREFIX,
  SYNTHETIC_INVALID_BEARER_PREFIX,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission.ts'
import type { BrokerAuthMutation } from '../src/server/boundary/transport/request-admission.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { classifyPersonaMetadata, classifyPersonaPrivilege } from '../src/server/persona-privilege.ts'
import { buildProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { scenarioInstructions } from '../src/server/runtime/agent/agent-prompts.ts'
import {
  CREDENTIALS_DIR_ENV,
  inspectModelProfileLoad,
  privateModelProfiles,
  resolveCredentialsDir,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { modelProfiles } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/fix-bench-cred-dir.test.ts.
describe('benchmark credentials dir isolation (M-15 anti-symlink + KOVO_CREDENTIALS_DIR)', () => {
  /**
   * Focused regression tests for M-15 + isolated benchmark credentials resolution:
   * - M-15 anti-symlink hardening stays 100% strict on default workspace credentials/ and files.
   * - KOVO_CREDENTIALS_DIR allows read-only host credentials without copying or symlinking keys.
   * - KOVO_CREDENTIALS_DIR rejects symlinked dirs (even with trailing slash), bad modes, and symlinked files.
   * - prepareIsolatedDataDir + acquireCredentialsDirEnv cleanly isolates concurrent cells (--concurrency 3)
   *   without creating any symlinks or copying key material, and without mutating read-only host credentials.
   * - benchmark-multihop fails fast with exit code 2 instead of silently falling back to deterministic-no-llm
   *   when --no-llm is NOT set and 0 usable profiles load.
   */

  const TEST_KEY_CANARY = 'sk-or-v1-test-canary-never-copy-9f8e7d6c5b4a'

  function createSourceWorkspace(opts: { legacyUnpinned?: boolean } = {}) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cred-src-'))
    const storage = new Store(dir)
    const workspaceId = storage.workspace.id
    const credDir = join(dir, 'credentials')
    mkdirSync(credDir, { recursive: true, mode: 0o700 })
    chmodSync(credDir, 0o700)
    const credentialId = `model-${randomUUID()}`
    const credPath = join(credDir, credentialId)
    writeFileSync(credPath, TEST_KEY_CANARY, { mode: 0o600 })
    chmodSync(credPath, 0o600)

    storage.db.$client.prepare(
      'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, '
      + 'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, '
      + 'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) '
      + 'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
    ).run(
      randomUUID(),
      workspaceId,
      'OpenRouter Test Profile',
      'https://openrouter.ai/api/v1',
      'deepseek/deepseek-v4.1-flash-1017',
      'responses',
      credentialId,
      100,
      128_000,
      4_096,
      'off',
      'any',
      0,
      0,
      0,
      'closed',
      Date.now(),
    )
    storage.close()

    if (!opts.legacyUnpinned) {
      // Trigger normal save/pin creation via Store if pinned mode requested
      const s2 = new Store(dir)
      const profiles = privateModelProfiles(s2)
      assert.equal(profiles.length, 1)
      s2.close()
    }

    return {
      dir,
      credDir,
      credentialId,
      credPath,
      workspaceId,
      cleanup: () => {
        try { chmodSync(credDir, 0o700) } catch { /* ignore */ }
        rmSync(dir, { recursive: true, force: true })
      },
    }
  }

  function walkRegularFiles(dir: string): string[] {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) out.push(...walkRegularFiles(full))
      else if (entry.isFile()) out.push(full)
    }
    return out
  }

  describe('M-15 anti-symlink protection + KOVO_CREDENTIALS_DIR host override', () => {
    test('M-15 still strictly rejects symlinked credentials/ dir and symlinked credential files', async t => {
      const prevEnv = process.env[CREDENTIALS_DIR_ENV]
      delete process.env[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevEnv
      })

      const realSource = createSourceWorkspace({ legacyUnpinned: true })
      t.after(() => realSource.cleanup())

      // 1) Symlinked workspace credentials/ directory -> rejected
      const wsDir = mkdtempSync(join(tmpdir(), 'kovo-m15-symlink-dir-'))
      t.after(() => rmSync(wsDir, { recursive: true, force: true }))
      const storage = new Store(wsDir)
      t.after(() => storage.close())
      storage.db.$client.prepare(
        'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, '
        + 'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, '
        + 'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) '
        + 'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
      ).run(
        randomUUID(), storage.workspace.id, 'Symlinked Dir Profile', 'https://openrouter.ai/api/v1',
        'deepseek/deepseek-v4.1-flash-1017', 'responses', realSource.credentialId, 100,
        128_000, 4_096, 'off', 'any', 0, 0, 0, 'closed', Date.now(),
      )
      rmSync(join(wsDir, 'credentials'), { recursive: true, force: true })
      symlinkSync(realSource.credDir, join(wsDir, 'credentials'), 'dir')

      assert.throws(() => resolveCredentialsDir(wsDir), /symbolic link/i)
      const load1 = inspectModelProfileLoad(storage)
      assert.equal(load1.profiles.length, 0, 'symlinked credentials/ directory must fail closed')
      assert.match(load1.errors.join(' '), /symbolic link/i)
      assert.equal(privateModelProfiles(storage).length, 0)

      // 2) Symlinked credential file inside real credentials/ directory -> rejected
      unlinkSync(join(wsDir, 'credentials'))
      mkdirSync(join(wsDir, 'credentials'), { mode: 0o700 })
      chmodSync(join(wsDir, 'credentials'), 0o700)
      symlinkSync(realSource.credPath, join(wsDir, 'credentials', realSource.credentialId))

      const load2 = inspectModelProfileLoad(storage)
      assert.equal(load2.profiles.length, 0, 'symlinked credential file must fail closed')
      assert.match(load2.errors.join(' '), /symbolic link/i)
      assert.equal(privateModelProfiles(storage).length, 0)
    })

    test('KOVO_CREDENTIALS_DIR loads real non-symlink 0700 and read-only 0500 host credentials without writing to host dir', t => {
      const prevEnv = process.env[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevEnv
      })

      const host = createSourceWorkspace({ legacyUnpinned: true })
      t.after(() => host.cleanup())

      const outDir = mkdtempSync(join(tmpdir(), 'kovo-cred-override-out-'))
      t.after(() => rmSync(outDir, { recursive: true, force: true }))

      const cellDir = join(outDir, 'cell-ro')
      const iso = prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: cellDir })
      assert.equal(iso.credentialsDir, host.credDir)

      // Make host credentials dir strictly read-only (mode 0500) to prove zero writes happen there!
      chmodSync(host.credDir, 0o500)
      const hostEntriesBefore = readdirSync(host.credDir).sort()

      process.env[CREDENTIALS_DIR_ENV] = host.credDir
      const cellStore = openCellStore(iso.directory)
      t.after(() => cellStore.close())

      const loaded = privateModelProfiles(cellStore)
      assert.equal(loaded.length, 1, 'real non-symlink read-only KOVO_CREDENTIALS_DIR must load cleanly')
      assert.equal(loaded[0]!.name, 'OpenRouter Test Profile')
      assert.equal(loaded[0]!.key, TEST_KEY_CANARY)

      // Host credentials dir was NEVER mutated (no .pin-ledger.json or .pin-hmac.key created there)
      assert.deepEqual(readdirSync(host.credDir).sort(), hostEntriesBefore)
      assert.equal(existsSync(join(host.credDir, '.pin-ledger.json')), false)

      // Meanwhile, per-workspace SQLite tampering in the isolated cell STILL fails closed via local ledger!
      cellStore.db.update(modelProfiles)
        .set({ endpoint: 'https://attacker.example/v1' })
        .where(eq(modelProfiles.workspaceId, cellStore.workspace.id))
        .run()
      assert.equal(
        privateModelProfiles(cellStore).length,
        0,
        'tampering endpoint in isolated workspace SQLite must fail closed against local pin ledger',
      )
    })

    test('KOVO_CREDENTIALS_DIR rejects symlinked dir (with or without trailing slash), bad permissions, and symlinked credential files', async t => {
      const prevEnv = process.env[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevEnv
      })

      const host = createSourceWorkspace({ legacyUnpinned: true })
      t.after(() => host.cleanup())

      const tmpRoot = mkdtempSync(join(tmpdir(), 'kovo-cred-reject-'))
      t.after(() => {
        try { chmodSync(host.credDir, 0o700) } catch { /* ignore */ }
        rmSync(tmpRoot, { recursive: true, force: true })
      })

      const cellDir = join(tmpRoot, 'cell')
      const iso = prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: cellDir })
      const cellStore = openCellStore(iso.directory)
      t.after(() => cellStore.close())

      // 1) KOVO_CREDENTIALS_DIR pointing at a symlink (without trailing slash) -> REJECTED
      const symlinkDir = join(tmpRoot, 'cred-link')
      symlinkSync(host.credDir, symlinkDir, 'dir')
      process.env[CREDENTIALS_DIR_ENV] = symlinkDir
      assert.throws(() => resolveCredentialsDir(iso.directory), /symbolic link/i)
      assert.equal(privateModelProfiles(cellStore).length, 0)

      // 2) KOVO_CREDENTIALS_DIR pointing at a symlink WITH trailing slash -> STILL REJECTED
      process.env[CREDENTIALS_DIR_ENV] = `${symlinkDir}/`
      assert.throws(() => resolveCredentialsDir(iso.directory), /symbolic link/i)
      assert.equal(privateModelProfiles(cellStore).length, 0)

      // 3) KOVO_CREDENTIALS_DIR with loose permissions (mode 0755) -> REJECTED
      chmodSync(host.credDir, 0o755)
      process.env[CREDENTIALS_DIR_ENV] = host.credDir
      assert.throws(() => resolveCredentialsDir(iso.directory), /0700/)
      assert.equal(privateModelProfiles(cellStore).length, 0)
      chmodSync(host.credDir, 0o700)

      // 4) Real 0700 KOVO_CREDENTIALS_DIR containing a symlinked credential file -> REJECTED
      const badHostCreds = join(tmpRoot, 'bad-host-creds')
      mkdirSync(badHostCreds, { mode: 0o700 })
      chmodSync(badHostCreds, 0o700)
      symlinkSync(host.credPath, join(badHostCreds, host.credentialId))
      process.env[CREDENTIALS_DIR_ENV] = badHostCreds
      const loadSymFile = inspectModelProfileLoad(cellStore)
      assert.equal(loadSymFile.profiles.length, 0)
      assert.match(loadSymFile.errors.join(' '), /symbolic link/i)

      // 5) Real 0700 KOVO_CREDENTIALS_DIR with a pinned credential mismatched against SQLite -> REJECTED
      const pinnedDir = mkdtempSync(join(tmpdir(), 'kovo-cred-pinned-'))
      t.after(() => rmSync(pinnedDir, { recursive: true, force: true }))
      delete process.env[CREDENTIALS_DIR_ENV]
      const pinnedStore = new Store(pinnedDir)
      t.after(() => pinnedStore.close())
      const saved = await saveModelProfile({
        name: 'Pinned Host',
        endpoint: 'https://api.openai.com/v1',
        model: 'gpt-5',
        protocol: 'responses',
        key: 'sk-pinned-host-secret-123456',
      }, pinnedStore, { skipConnectionCheck: true })
      const pinnedRow = pinnedStore.db.select().from(modelProfiles).where(eq(modelProfiles.id, saved.id)).get()!
      // Point cellStore row at pinnedRow.credentialId (which is pinned to openai.com, NOT openrouter.ai)
      cellStore.db.update(modelProfiles)
        .set({ credentialId: pinnedRow.credentialId })
        .where(eq(modelProfiles.workspaceId, cellStore.workspace.id))
        .run()
      process.env[CREDENTIALS_DIR_ENV] = join(pinnedDir, 'credentials')
      assert.equal(privateModelProfiles(cellStore).length, 0, 'host .pin mismatch must fail closed via KOVO_CREDENTIALS_DIR')
    })

    test('concurrency=3 isolated cells share read-only KOVO_CREDENTIALS_DIR without symlinks, key copies, or lock contention', async t => {
      const prevEnv = process.env[CREDENTIALS_DIR_ENV]
      delete process.env[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevEnv
      })

      const host = createSourceWorkspace({ legacyUnpinned: true })
      t.after(() => host.cleanup())

      const outDir = mkdtempSync(join(tmpdir(), 'kovo-cred-c3-'))
      t.after(() => rmSync(outDir, { recursive: true, force: true }))

      const cellTargets = ['paygrid', 'shipforge', 'nexusiam'].map(app => join(outDir, 'data', `${app}-seed1`))
      const prepared = await Promise.all(
        cellTargets.map(targetDir => Promise.resolve().then(() => prepareIsolatedDataDir({
          sourceDataDir: host.dir,
          targetDir,
        }))),
      )

      // Lock host credentials dir read-only (0500) before concurrent cells open and read
      chmodSync(host.credDir, 0o500)

      const releases: Array<() => void> = []
      const stores: Store[] = []
      try {
        for (const iso of prepared) {
          assert.equal(iso.credentialsDir, host.credDir)
          const targetCreds = join(iso.directory, 'credentials')
          assert.equal(lstatSync(targetCreds).isSymbolicLink(), false, 'isolated cell credentials/ must NOT be a symlink')
          assert.equal(lstatSync(targetCreds).isDirectory(), true, 'isolated cell credentials/ must be a real directory')
          releases.push(acquireCredentialsDirEnv(iso.credentialsDir))
          stores.push(openCellStore(iso.directory))
        }

        assert.equal(process.env[CREDENTIALS_DIR_ENV], host.credDir)

        // All 3 concurrent cell Stores read the enabled model profile cleanly
        for (const s of stores) {
          const profiles = privateModelProfiles(s)
          assert.equal(profiles.length, 1)
          assert.equal(profiles[0]!.name, 'OpenRouter Test Profile')
          assert.equal(profiles[0]!.key, TEST_KEY_CANARY)
        }

        // Releasing cell 1 & cell 2 keeps KOVO_CREDENTIALS_DIR active for cell 3!
        releases[0]!()
        releases[1]!()
        assert.equal(process.env[CREDENTIALS_DIR_ENV], host.credDir)
        assert.equal(privateModelProfiles(stores[2]!).length, 1)

        // Releasing last cell restores KOVO_CREDENTIALS_DIR to unset
        releases[2]!()
        assert.equal(process.env[CREDENTIALS_DIR_ENV], undefined)
      } finally {
        for (const r of releases) r()
        for (const s of stores) { try { s.close() } catch { /* ignore */ } }
      }

      // Verify ZERO copies of the API key exist anywhere in the isolated outDir
      const leaked = walkRegularFiles(outDir).filter(file => readFileSync(file, 'utf8').includes(TEST_KEY_CANARY))
      assert.deepEqual(leaked, [], 'API key must NEVER be copied into isolated cell directories')
    })

    test('prepareIsolatedDataDir refuses symlinked source credentials dir and symlinked source credential file', t => {
      const host = createSourceWorkspace({ legacyUnpinned: true })
      t.after(() => host.cleanup())

      const tmpRoot = mkdtempSync(join(tmpdir(), 'kovo-prep-reject-'))
      t.after(() => rmSync(tmpRoot, { recursive: true, force: true }))

      // Replace source credentials/ with a symlink
      const realMoved = join(tmpRoot, 'moved-creds')
      mkdirSync(realMoved, { mode: 0o700 })
      chmodSync(realMoved, 0o700)
      writeFileSync(join(realMoved, host.credentialId), TEST_KEY_CANARY, { mode: 0o600 })
      rmSync(host.credDir, { recursive: true, force: true })
      symlinkSync(realMoved, host.credDir, 'dir')

      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: join(tmpRoot, 'out-1') }),
        /symbolic link/i,
      )

      // Restore real credentials/ dir but symlink the credential file inside it
      unlinkSync(host.credDir)
      mkdirSync(host.credDir, { mode: 0o700 })
      chmodSync(host.credDir, 0o700)
      symlinkSync(join(realMoved, host.credentialId), host.credPath)

      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: join(tmpRoot, 'out-2') }),
        /symbolic link/i,
      )
    })
  })
})

// Consolidated from tests/fix-persona-and-gb.test.ts.
describe('multi-tenant persona classification, privilege-ordered pairing, and per-tenant login', () => {
  /**
   * Fast hermetic guards for the multi-tenant persona & grey-box OpenAPI fidelity fixes:
   *   F1 `classifyPersonaMetadata`: multi-tenant memberships win over a single-tenant `privilege` field;
   *      non-tenant `[slug=...]` / `id=` annotations never become tenants or memberships.
   *   F3 `assignmentBriefForStep`: variant actor follows explicit step tag / last-hop actor, then low-priv rank
   *      order (no forced different-tenant pick).
   *   F4 JSON login `extraBodyFields` for multi-membership personas.
   *   (The multihop-runner F4 tenant-selection and F5 `briefingToOpenApi*` guards were retired with
   *   `scripts/benchmark-multihop.ts` in Benchmarks v2 P2.)
   */

  const API_ORIGIN = 'https://api.persona-gb.example'

  describe('F1: multi-tenant persona classification over single-tenant privilege', () => {
    test('memberships with a non-elevated tenant stay multi_tenant even with privilege=admin', () => {
      const structured = classifyPersonaMetadata({
        handle: 'dual_member',
        privilege: 'admin',
        memberships: [{ tenant: 'org_a', role: 'admin' }, { tenant: 'org_b', role: 'viewer' }],
      })
      assert.equal(structured.tier, 'multi_tenant')
      assert.equal(structured.elevated, false)
      assert.equal(structured.multiTenant, true)
      assert.equal(structured.rank, 2)
      assert.deepEqual(structured.tenants, ['org_a', 'org_b'])

      const labelled = classifyPersonaMetadata({
        handle: 'dual_member',
        privilege: 'admin',
        tenantRef: 'org_a',
        roleLabel: 'admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)',
      })
      assert.equal(labelled.tier, 'multi_tenant')
      assert.equal(labelled.elevated, false)
      assert.equal(labelled.rank, 2)
      assert.deepEqual(labelled.tenants, ['org_a', 'org_b'], 'secondary membership tenant parsed; slug never a tenant')
    })

    test('all-elevated memberships stay elevated; revoked privilege still wins first', () => {
      const allAdmin = classifyPersonaMetadata({
        handle: 'global_ops',
        privilege: 'member',
        memberships: { org_a: 'owner', org_b: 'admin' },
      })
      assert.equal(allAdmin.tier, 'elevated')
      assert.equal(allAdmin.elevated, true)
      assert.equal(allAdmin.rank, 5)

      const revoked = classifyPersonaMetadata({
        handle: 'former',
        privilege: 'revoked',
        memberships: [{ tenant: 'org_a', role: 'admin' }, { tenant: 'org_b', role: 'viewer' }],
      })
      assert.equal(revoked.tier, 'revoked_stale')
      assert.equal(revoked.revokedStale, true)
    })

    test('bare tenants list: non-elevated privilege => multi_tenant; elevated privilege without membership proof stays elevated', () => {
      const member = classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenants: ['t_one', 't_two'] })
      assert.equal(member.tier, 'multi_tenant')
      assert.equal(member.elevated, false)
      assert.equal(member.rank, 2)
      const roleOnly = classifyPersonaMetadata({ handle: 'x', roleLabel: 'viewer', tenants: ['t_one', 't_two'] })
      assert.equal(roleOnly.tier, 'multi_tenant')
      const admin = classifyPersonaMetadata({ handle: 'x', privilege: 'admin', tenants: ['t_one', 't_two'] })
      assert.equal(admin.tier, 'elevated')
      // Single-tenant explicit privilege remains authoritative.
      assert.equal(classifyPersonaMetadata({ handle: 'qa_user_1', privilege: 'admin', tenant: 'corp' }).tier, 'elevated')
    })

    test('[slug=...] / id= annotations never add tenants or phantom memberships', () => {
      const slugOnly = classifyPersonaPrivilege('member_a', 'member [slug=acme] (org_a)')
      assert.deepEqual(slugOnly.tenants, ['org_a'])
      // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
      assert.equal(slugOnly.tier, 'standard')
      const slugAndId = classifyPersonaPrivilege('member_a', 'member [slug=acme; id=usr_123]')
      assert.deepEqual(slugAndId.tenants, [])
      assert.equal(slugAndId.multiTenant, false)
      // A trailing slug annotation after memberships must not become a non-elevated third membership.
      const allAdminWithSlug = classifyPersonaPrivilege('ops', 'admin [memberships=admin:org_a,owner:org_b; slug=acme] (org_a)')
      assert.equal(allAdminWithSlug.tier, 'elevated')
      assert.deepEqual(allAdminWithSlug.tenants, ['org_a', 'org_b'])
    })
  })

  function stubBackend(): WorkerBackend {
    const ast = (req: { engine: string; repo: string; file: string; startLine: number; endLine: number }) => ({
      verified: false, engine: req.engine, repo: req.repo, file: req.file,
      startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
    })
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async verifyStaticAst(_aid, req) { return ast(req) as never },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ast(req) as never,
          close: async () => undefined,
        }
      },
    }
  }

  describe('F3: privilege-ordered control/variant pairing', () => {
    test('variant follows explicit step tag, then last-hop actor, then low-priv order (no forced tenant swap)', async t => {
      const { storage } = makeStore(t, 'kovo-fix-persona-gb-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [API_ORIGIN], tier: 2 })
      const asset = run.candidates.find(c => run.approved.includes(c.id))!
      storage.updateRun(runId, { status: 'running', phase: 'investigation' })
      const engine = new Execution(storage, { backend: stubBackend() })
      t.after(() => engine.stop())
      const { reconPlanner } = engine as unknown as { reconPlanner: ExecReconPlanner }
      const worker = storage.makeWorker(run, 'investigation', asset, 'Seed', 'Seed', { sourceOrigins: [API_ORIGIN] })
      const personas = [
        { handle: 'member_a', roleLabel: 'member (org_a)' },
        { handle: 'viewer_a2', roleLabel: 'viewer (org_a)' },
        { handle: 'member_b', roleLabel: 'member (org_b)' },
        { handle: 'admin_a', roleLabel: 'admin (org_a)' },
      ]
      const brief = (step: ReturnType<typeof storage.addChainStep>, parentFacts: Parameters<ExecReconPlanner['assignmentBriefForStep']>[0]['parentFacts']) => {
        const json = reconPlanner.assignmentBriefForStep({
          run, step, targetOrigins: [API_ORIGIN], personas, parentFacts, confirmed: [], detLeads: [], maxTurns: 12,
        })
        assert.ok(json)
        return (JSON.parse(json!) as { proofObligation?: { controlPersona?: string; variantPersona?: string } }).proofObligation
      }
      const addHopFact = (hopId: string, persona?: string) => {
        const hop = {
          hopId, roundNo: 1, hopIndex: 1, artifactKind: 'leaked_id', artifactRef: 'order_9',
          origin: API_ORIGIN, endpoint: '/api/orders/9', method: 'GET', ...(persona ? { persona } : {}),
          verified: true, evidenceIds: [], factIds: [], summary: 'Observed order_9 at GET /api/orders/9',
        }
        return storage.addFact(run, worker, {
          kind: 'note', origin: API_ORIGIN,
          summary: `ChainHop r1 (leaked_id): order_9 at GET /api/orders/9`,
          data: { kind: 'chain_hop', subkind: 'chain_hop', roundNo: 1, hopId, artifactKind: hop.artifactKind, artifactRef: hop.artifactRef, verified: true, endpoint: hop.endpoint, method: hop.method, ...(persona ? { persona } : {}), hop },
          sourceOrigins: [API_ORIGIN],
        })
      }
      const anonHopFact = addHopFact('hop-f3-anon')
      const hopFact = addHopFact('hop-f3-1', 'admin_a')
      const base = { category: 'broken-access-control', skills: ['bola-bfla'], targetAssetIds: [asset.id], sourceOrigins: [API_ORIGIN] }

      const plain = brief(storage.addChainStep(run, { ...base, title: 'BOLA read', hypothesis: 'Verify GET /api/orders/9 enforces ownership', dependsOnFactIds: [anonHopFact.id] }), [anonHopFact])
      assert.ok(plain)
      const control = plain!.controlPersona
      // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
      assert.equal(control, 'viewer_a2')
      assert.equal(plain!.variantPersona, 'member_a', 'rank order picks the next low-priv persona (same tenant allowed, never forced to org_b)')

      const lastHop = brief(storage.addChainStep(run, { ...base, title: 'BOLA follow-up', hypothesis: 'Reuse order_9 from hop 1', dependsOnFactIds: [hopFact.id] }), [hopFact])
      assert.equal(lastHop?.controlPersona, control)
      assert.equal(lastHop?.variantPersona, 'admin_a', 'last-hop actor hint selects the variant')

      const tagged = brief(storage.addChainStep(run, { ...base, title: 'BOLA tagged', hypothesis: '[acting_persona=member_b] Reuse order_9', dependsOnFactIds: [hopFact.id] }), [hopFact])
      assert.equal(tagged?.variantPersona, 'member_b', 'explicit step tag beats the last-hop hint')
    })
  })

  describe('F4: per-tenant JSON login for multi-membership personas (product login adapter)', () => {
    test('personaLoginConfigSchema accepts bounded extraBodyFields', () => {
      const parsed = personaLoginConfigSchema.parse({ adapter: 'json', email: 'a@x.example', extraBodyFields: { tenant: 'helix' } })
      assert.deepEqual(parsed.extraBodyFields, { tenant: 'helix' })
      assert.throws(() => personaLoginConfigSchema.parse({ adapter: 'json', email: 'a@x.example', extraBodyFields: { '': 'v' } }))
    })

    test('authenticateJson merges extraBodyFields while email/password stay authoritative', async t => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-persona-gb-auth-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const storage = new Store(dir)
      t.after(() => storage.close())
      const { id: projectId } = storage.createProject({ requestId: randomUUID(), name: 'F4 login', seeds: [API_ORIGIN], environment: 'public' })
      const { id: personaId } = createProjectPersona(storage, {
        requestId: randomUUID(), projectId, handle: 'dual_member', roleLabel: 'viewer (org_b)',
        originAllowlist: [API_ORIGIN], authKind: 'login',
        loginConfig: { adapter: 'json', email: 'dual@persona-gb.example', loginUrl: `${API_ORIGIN}/v1/auth/login`, extraBodyFields: { tenant: 'helix', email: 'spoof@evil.example' } },
        secret: 'BenignPass!1', canaryMarkers: [],
      })
      const bodies: Array<Record<string, string>> = []
      const manager = new PersonaAuthManager({
        fetchImpl: async (_url, init) => {
          bodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, string>)
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { 'content-type': 'application/json', 'set-cookie': 'session=f4-benign-session-0123456789; Path=/; HttpOnly; Secure' },
          })
        },
      })
      const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
      assert.equal(res.adapterUsed, 'json')
      assert.equal(bodies.length, 1)
      assert.equal(bodies[0]!.tenant, 'helix')
      assert.equal(bodies[0]!.email, 'dual@persona-gb.example', 'extra fields can never override the email field')
      assert.equal(bodies[0]!.password, 'BenignPass!1')
    })
  })
})

// Consolidated from tests/fix-synth-auth-probe.test.ts.
describe('host-minted synthetic invalid auth probes without a persona', () => {
  /**
   * P0 #1 Regression Suite — Host-Minted Synthetic Invalid Auth Probes Without a Persona.
   *
   * Verifies:
   *  1. Unauthenticated runs (0 personas) can send host-minted `synthetic_invalid_bearer` and
   *     `synthetic_invalid_api_key` probes via `RequestBroker.executeHttp` without `personaHandle`,
   *     injecting deterministic non-secret tokens onto the wire and stamping
   *     `wireCredentialProvenance` with `source: 'caller_self_minted'` (never `persona_vault`).
   *  2. Custom allowlisted API-key header names (`X-Auth-Token`, `X-Access-Token`, `X-Session-Token`)
   *     are accepted while disallowed / sensitive headers (`Cookie`, `Authorization`, `Host`, arbitrary
   *     headers) fail closed (`invalid_header`).
   *  3. Even when `personaHandle` is supplied alongside a synthetic invalid auth mutation, ZERO
   *     persona vault credentials leak onto the wire and provenance stays `caller_self_minted`.
   *  4. H-8 / H-14 / R2-H-8 invariants remain 100% strict:
   *     - Arbitrary caller-supplied `Authorization` / `Cookie` headers are rejected with `forbidden_header`.
   *     - Persona-based `authMutation` kinds (`alg_none`, `strip_signature`, `tamper_sig`, etc.)
   *       without `personaHandle` still fail closed with `persona_required`.
   *     - Tier 1 (passive) still rejects synthetic `authMutation` with `tier_insufficient`.
   *  5. Broker `wireCredentialProvenance` from a synthetic invalid auth probe satisfies H-14
   *     `proof-receipt.ts` `auth_bypass` verification against an unauthenticated 401 control.
   *  6. Prompt guidance exposes both synthetic probe kinds cleanly.
   */

  const APP_ORIGIN = 'https://app.synth-auth-probe.example'
  const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }

  function makeGrant(overrides: Partial<Grant> = {}): Grant {
    return {
      origin: APP_ORIGIN,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 50,
      canRead: origin => origin === APP_ORIGIN,
      audit: () => {},
      ...overrides,
    }
  }

  function makePersona(
    handle: string,
    secret: string,
    authKind: 'bearer' | 'cookie' = 'bearer',
  ): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      roleLabel: 'member:tenant-a',
      originAllowlist: [APP_ORIGIN],
      authKind,
      headerName: authKind === 'bearer' ? 'Authorization' : null,
      secret,
      canaryMarkers: [],
    }
  }

  function makeImpactStep(input: {
    id: string
    arm: 'control' | 'probe'
    method: string
    route: string
    status: number
    body: string
    requestHeaders?: Record<string, string>
    auth?: 'unknown' | 'bearer' | 'cookie' | 'header'
  }): ImpactStep {
    return {
      id: input.id,
      arm: input.arm,
      actor: { handle: null, role: null, tenant: null, auth: input.auth ?? 'unknown', sameSite: null },
      method: input.method,
      route: input.route,
      status: input.status,
      body: input.body,
      requestHeaders: input.requestHeaders ?? {},
    }
  }

  test('synthetic_invalid_bearer on unauthenticated run (0 personas) injects deterministic probe and stamps caller_self_minted', async t => {
    const seenWireHeaders: Array<Record<string, string>> = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async (_url, _addr, _signal, req) => {
        seenWireHeaders.push({ ...(req?.headers ?? {}) })
        const auth = req?.headers?.Authorization ?? req?.headers?.authorization ?? ''
        const hasBearer = auth.startsWith('Bearer ')
        return {
          status: hasBearer ? 200 : 401,
          headers: { 'content-type': 'application/json' },
          body: hasBearer ? '{"accountId":"acct-42","plan":"pro"}' : '{"error":"missing bearer"}',
        }
      },
    })
    t.after(() => broker.closeTransport())

    const grant = makeGrant({ personas: new Map() })
    const first = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        runId: 'run-synth-bearer-001',
        authMutation: { kind: 'synthetic_invalid_bearer' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    const second = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        runId: 'run-synth-bearer-001',
        authMutation: { kind: 'synthetic_invalid_bearer' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )

    assert.equal(first.status, 200)
    assert.equal(first.personaHandle, null)
    const auth1 = seenWireHeaders[0]?.Authorization
    const auth2 = seenWireHeaders[1]?.Authorization
    assert.ok(auth1, 'Authorization header must be sent on the wire')
    assert.match(auth1, new RegExp(`^Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}[a-f0-9]{16}$`))
    assert.equal(auth1, auth2, 'synthetic invalid bearer must be deterministic within the same run')

    const prov = first.wireCredentialProvenance!
    assert.equal(prov.authenticated, true)
    assert.equal(prov.source, 'caller_self_minted')
    assert.deepEqual(prov.sources, ['caller_self_minted'])
    assert.equal(prov.personaHandle, null)
    assert.deepEqual(prov.vaultHeaderNames, [])
    assert.deepEqual(prov.vaultCookieNames, [])
    assert.deepEqual(prov.callerAuthHeaderNames, ['authorization'])
    assert.deepEqual(prov.headerNames, ['authorization'])
    assert.equal(prov.authMutated, true)

    // Verify H-14 proof-receipt treats broker provenance from synthetic_invalid_bearer as genuine auth_bypass.
    const controlRes = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        runId: 'run-synth-bearer-001',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(controlRes.status, 401)
    assert.equal(controlRes.wireCredentialProvenance?.source, 'none')

    const receipt = buildProofReceipt({
      vulnClass: 'auth_bypass',
      target: { origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/api/protected' },
      exchangeIds: ['ctl-1', 'prb-1'],
      claimedDelta: 'Presence-only Bearer middleware accepted host-minted invalid Bearer probe token.',
    })
    const verdict = verifyReceipt(receipt, {
      entries: [
        {
          exchangeId: 'ctl-1',
          origin: APP_ORIGIN,
          wireCredentialProvenance: controlRes.wireCredentialProvenance,
          step: makeImpactStep({
            id: 'ctl-1',
            arm: 'control',
            method: 'GET',
            route: '/api/protected',
            status: controlRes.status,
            body: controlRes.body,
          }),
        },
        {
          exchangeId: 'prb-1',
          origin: APP_ORIGIN,
          wireCredentialProvenance: first.wireCredentialProvenance,
          step: makeImpactStep({
            id: 'prb-1',
            arm: 'probe',
            method: 'GET',
            route: '/api/protected',
            status: first.status,
            body: first.body,
            auth: 'bearer',
            requestHeaders: { authorization: auth1 },
          }),
        },
      ],
    })
    assert.equal(verdict.confirmed, true, `synthetic_invalid_bearer auth_bypass must confirm under H-14: ${verdict.reason}`)
  })

  test('synthetic_invalid_api_key injects deterministic X-API-Key (or allowlisted headerName) and rejects unsafe headerName', async t => {
    const seenWireHeaders: Array<Record<string, string>> = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async (_url, _addr, _signal, req) => {
        seenWireHeaders.push({ ...(req?.headers ?? {}) })
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: '{"ok":true}',
        }
      },
    })
    t.after(() => broker.closeTransport())

    const grant = makeGrant({ personas: new Map() })
    const resDefault = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/keys',
        runId: 'run-synth-apikey-001',
        authMutation: { kind: 'synthetic_invalid_api_key' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )

    const apiKey = seenWireHeaders[0]?.['X-API-Key']
    assert.ok(apiKey, 'X-API-Key header must be sent on the wire')
    assert.match(apiKey, new RegExp(`^${SYNTHETIC_INVALID_API_KEY_PREFIX}[a-f0-9]{16}$`))
    assert.equal(resDefault.wireCredentialProvenance?.authenticated, true)
    assert.equal(resDefault.wireCredentialProvenance?.source, 'caller_self_minted')
    assert.deepEqual(resDefault.wireCredentialProvenance?.sources, ['caller_self_minted'])
    assert.deepEqual(resDefault.wireCredentialProvenance?.callerAuthHeaderNames, ['x-api-key'])
    assert.deepEqual(resDefault.wireCredentialProvenance?.vaultHeaderNames, [])
    assert.equal(resDefault.wireCredentialProvenance?.personaHandle, null)
    assert.equal(resDefault.wireCredentialProvenance?.authMutated, true)

    // Allowlisted alternate API-key header name succeeds.
    const resAlt = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/keys',
        runId: 'run-synth-apikey-001',
        authMutation: { kind: 'synthetic_invalid_api_key', headerName: 'X-Auth-Token' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(seenWireHeaders[1]?.['X-Auth-Token'], apiKey)
    assert.equal(resAlt.wireCredentialProvenance?.source, 'caller_self_minted')
    assert.deepEqual(resAlt.wireCredentialProvenance?.callerAuthHeaderNames, ['x-auth-token'])

    // Disallowed / dangerous header names must fail closed.
    for (const badHeader of ['Cookie', 'Authorization', 'Host', 'X-Forwarded-For', 'X-Custom-Arbitrary']) {
      await assert.rejects(
        () =>
          broker.executeHttp(
            {
              origin: APP_ORIGIN,
              method: 'GET',
              pathAndQuery: '/api/keys',
              runId: 'run-synth-apikey-001',
              authMutation: { kind: 'synthetic_invalid_api_key', headerName: badHeader },
            },
            grant,
            AbortSignal.timeout(5_000),
          ),
        err => err instanceof BrokerDenied && /allowlisted API-key header/i.test(err.message),
        `disallowed headerName "${badHeader}" must fail closed`,
      )
    }
  })

  test('synthetic invalid auth mutations never leak persona vault credentials even if personaHandle is supplied', async t => {
    const realBearerSecret = 'real-vault-secret-token-should-never-appear-on-wire'
    const realCookieSecret = 'sid=real-vault-cookie-secret-should-never-leak'
    const seenWireHeaders: Array<Record<string, string>> = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async (_url, _addr, _signal, req) => {
        seenWireHeaders.push({ ...(req?.headers ?? {}) })
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: '{"ok":true}',
        }
      },
    })
    t.after(() => broker.closeTransport())

    const personas = new Map<string, ResolvedPersona>([
      ['alice', makePersona('alice', realBearerSecret, 'bearer')],
      ['bob', makePersona('bob', realCookieSecret, 'cookie')],
    ])
    const grant = makeGrant({ personas })

    const bearerRes = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        runId: 'run-synth-no-leak',
        persona: 'alice',
        authMutation: { kind: 'synthetic_invalid_bearer' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )

    const wire1 = seenWireHeaders[0]!
    assert.ok(!JSON.stringify(wire1).includes(realBearerSecret), 'real persona bearer secret must never leak onto wire')
    assert.match(wire1.Authorization ?? '', new RegExp(`^Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}[a-f0-9]{16}$`))
    assert.equal(bearerRes.personaHandle, null)
    assert.equal(bearerRes.wireCredentialProvenance?.source, 'caller_self_minted')
    assert.equal(bearerRes.wireCredentialProvenance?.personaHandle, null)
    assert.deepEqual(bearerRes.wireCredentialProvenance?.vaultHeaderNames, [])
    assert.deepEqual(bearerRes.wireCredentialProvenance?.vaultCookieNames, [])

    const cookieRes = await broker.executeHttp(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        runId: 'run-synth-no-leak',
        persona: 'bob',
        authMutation: { kind: 'synthetic_invalid_api_key' },
      },
      grant,
      AbortSignal.timeout(5_000),
    )

    const wire2 = seenWireHeaders[1]!
    assert.ok(!JSON.stringify(wire2).includes(realCookieSecret), 'real persona cookie secret must never leak onto wire')
    assert.equal(wire2.Cookie, undefined, 'real persona cookie header must never be sent')
    assert.equal(wire2.cookie, undefined, 'real persona cookie header must never be sent')
    assert.match(wire2['X-API-Key'] ?? '', new RegExp(`^${SYNTHETIC_INVALID_API_KEY_PREFIX}[a-f0-9]{16}$`))
    assert.equal(cookieRes.personaHandle, null)
    assert.equal(cookieRes.wireCredentialProvenance?.source, 'caller_self_minted')
    assert.equal(cookieRes.wireCredentialProvenance?.personaHandle, null)
    assert.deepEqual(cookieRes.wireCredentialProvenance?.vaultHeaderNames, [])
    assert.deepEqual(cookieRes.wireCredentialProvenance?.vaultCookieNames, [])
  })

  test('H-8/H-14 preservation: arbitrary Authorization/Cookie remain forbidden_header; persona authMutation without personaHandle still fails closed', async t => {
    const engine = new RequestAdmissionEngine({ env: {} })
    const grant = makeGrant()

    // 1. Arbitrary caller-supplied Authorization: Bearer real-secret-token without personaHandle -> forbidden_header
    const rawBearer = engine.admit(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        headers: { Authorization: 'Bearer real-secret-token' },
      },
      grant,
    )
    assert.equal(rawBearer.outcome, 'deny')
    assert.equal(rawBearer.reasonCode, 'forbidden_header')

    // 2. Arbitrary caller-supplied Cookie -> forbidden_header
    const rawCookie = engine.admit(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        headers: { Cookie: 'sid=real-session-cookie' },
      },
      grant,
    )
    assert.equal(rawCookie.outcome, 'deny')
    assert.equal(rawCookie.reasonCode, 'forbidden_header')

    // 3. Well-formed clearly tagged synthetic probe header passes validateCallerHeaders; malformed ones fail.
    const validProbeHdr = validateCallerHeaders({
      Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}0123456789abcdef`,
    })
    assert.equal(validProbeHdr.ok, true)

    for (const badVal of [
      `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}short`,
      `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}not-hex-zzzzzzzzzzzz`,
      `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}0123456789abcdef extra`,
      'Bearer real-secret-token',
    ]) {
      const check = validateCallerHeaders({ Authorization: badVal })
      assert.equal(check.ok, false, `must reject "${badVal}"`)
      if (!check.ok) assert.equal(check.reasonCode, 'forbidden_header')
    }

    // 4. Persona-based authMutation kinds without personaHandle MUST still fail closed with persona_required.
    const personaMutations: BrokerAuthMutation[] = [
      { kind: 'alg_none' },
      { kind: 'strip_signature' },
      { kind: 'expired_replay' },
      { kind: 'tamper_sig' } as unknown as BrokerAuthMutation,
    ]
    for (const mutation of personaMutations) {
      const decision = engine.admit(
        {
          origin: APP_ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/protected',
          authMutation: mutation,
        },
        grant,
      )
      assert.equal(decision.outcome, 'deny', `${mutation.kind} without personaHandle must deny`)
      assert.equal(decision.reasonCode, 'persona_required', `${mutation.kind} without personaHandle must return persona_required`)
    }

    // 5. Tier 1 (passive) still denies synthetic auth mutations.
    const tier1Decision = engine.admit(
      {
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/protected',
        authMutation: { kind: 'synthetic_invalid_bearer' },
      },
      makeGrant({ tier: 1 }),
    )
    assert.equal(tier1Decision.outcome, 'deny')
    assert.equal(tier1Decision.reasonCode, 'tier_insufficient')

    // 6. Broker rejects arbitrary caller-supplied Authorization end-to-end.
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async () => {
        throw new Error('transport must not be reached for forbidden_header')
      },
    })
    t.after(() => broker.closeTransport())
    await assert.rejects(
      () =>
        broker.executeHttp(
          {
            origin: APP_ORIGIN,
            method: 'GET',
            pathAndQuery: '/api/protected',
            headers: { Authorization: 'Bearer real-secret-token' },
          },
          grant,
          AbortSignal.timeout(5_000),
        ),
      err => err instanceof BrokerDenied && /cannot be set directly/i.test(err.message),
    )
  })

  test('agent-prompts exposes synthetic invalid auth probe unauthenticated prompt guidance', () => {
    assert.match(
      scenarioInstructions['worker-investigation'],
      /synthetic_invalid_bearer.*synthetic_invalid_api_key/,
    )
  })
})
