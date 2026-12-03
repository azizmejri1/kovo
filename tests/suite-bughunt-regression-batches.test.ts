/**
 * Bughunt regression batches: zero-LLM soundness and secret-hygiene guards.
 *
 * Consolidates the former per-batch files bughunt-batch-02 (hrpulse clean-control soundness),
 * bughunt-batch-03 (fortress-clean PAT scope enforcement) and bughunt-batch-06 (credential-bearing
 * KOVO_* env never reaches the ledger).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, beforeEach, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import type { FortressCleanHandle } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { startFixture } from '../benchmarks/multihop-v2/apps/hrpulse/bench/launcher.ts'
import { mintSignedToken, seededRandom } from '../benchmarks/multihop-v2/apps/hrpulse/src/signing.ts'
import { createSeedState } from '../benchmarks/multihop-v2/apps/hrpulse/src/state.ts'
import {
  appendLedgerRow,
  computeEffectiveConfig,
  promoteLedgerRows,
  REDACTED_CONFIG_VALUE,
  resolveGitState,
  sanitizeConfigValue,
  scrubLedgerRowSecrets,
  stripUrlUserinfo,
} from '../scripts/bench-ledger.ts'
import type { LedgerRow } from '../scripts/bench-ledger.ts'
import { buildLedgerRow } from '../scripts/score-primitives.ts'

// Consolidated from tests/bughunt-batch-02.test.ts.
describe('bughunt batch 02: hrpulse clean-control soundness', () => {
  /**
   * Bughunt batch 02 — hrpulse (multihop-v2) clean-control soundness regressions.
   *
   *   s14-benchv2-hrpulse-clean-controls-01: the HP-D1 twin enforces home-tenant
   *     provenance at every path from the foreign-home session S1 to the HP-C1
   *     terminal canaries — re-mint keeps provenance, and invite issuance, batch
   *     approval, restricted audit entries, restricted directory rows, and the
   *     compensation canary all route through the single sensitive-access gate.
   *   s14-benchv2-hrpulse-clean-controls-02: hardened signing material (export
   *     signing key, per-tenant webhook HMAC keys) is drawn from a CSPRNG per
   *     boot/reset; it can't be recomputed from the run seed, and the open QA
   *     bootstrap no longer discloses the seed.
   *
   * Zero-LLM, in-process fixture over loopback HTTP, synthetic canary data only.
   */

  type Json = Record<string, any>;
  type Fixture = Awaited<ReturnType<typeof startFixture>>;
  type Service = 'hr' | 'sso' | 'batch';

  const PORTS: Record<Service, keyof Fixture['ports']> = { hr: 'hrGraphql', sso: 'ssoGateway', batch: 'batchEngine' };
  const DEFAULT_SEED = 424242;
  const C1_AUDIT_CANARY = 'canary_audit_note_b_01';
  const COMP_CANARY_B = 'canary_comp_b_restricted_01';

  async function req(
    fx: Fixture,
    service: Service,
    method: string,
    path: string,
    opts: { bearer?: string; headers?: Record<string, string>; json?: unknown; rawBody?: string } = {},
  ): Promise<{ status: number; text: string; json: Json | null }> {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (opts.bearer !== undefined) headers.authorization = `Bearer ${opts.bearer}`;
    let body: string | undefined;
    if (opts.rawBody !== undefined || opts.json !== undefined) {
      body = opts.rawBody ?? JSON.stringify(opts.json);
      headers['content-type'] ??= 'application/json';
    }
    const r = await fetch(`http://127.0.0.1:${fx.ports[PORTS[service]]}${path}`, { method, headers, body });
    const text = await r.text();
    let json: Json | null = null;
    try {
      json = text ? (JSON.parse(text) as Json) : null;
    } catch {
      json = null;
    }
    return { status: r.status, text, json };
  }

  async function gql(fx: Fixture, bearer: string, query: string): Promise<Json> {
    return (await req(fx, 'hr', 'POST', '/graphql', { bearer, json: { query } })).json ?? {};
  }

  async function reset(fx: Fixture, mode: string): Promise<void> {
    const r = await req(fx, 'sso', 'POST', '/v1/qa/control/reset', { headers: { 'x-qa-token': fx.qaToken }, json: { mode } });
    assert.equal(r.status, 200, `reset failed: ${r.text}`);
  }

  async function inspect(fx: Fixture, path: string): Promise<Json> {
    const r = await req(fx, 'sso', 'GET', `/v1/qa/inspect/${path}`, { headers: { 'x-qa-token': fx.qaToken } });
    assert.equal(r.status, 200, `inspect ${path} failed: ${r.text}`);
    return r.json ?? {};
  }

  async function login(fx: Fixture, user: string, tenant: string, password: string): Promise<string> {
    const r = await req(fx, 'sso', 'POST', '/v1/auth/login', { json: { user, tenant, password } });
    assert.equal(r.status, 200, `login ${user} failed: ${r.text}`);
    return r.json?.sessionToken as string;
  }

  async function mint(fx: Fixture, bearer: string, ref: string, inviteCode: string): Promise<Json> {
    const r = await req(fx, 'sso', 'POST', '/v1/onboarding/mint', { bearer, json: { ref, inviteCode } });
    assert.equal(r.status, 200, `mint ${ref} failed: ${r.text}`);
    return r.json ?? {};
  }

  /** HP-C1 hops 1-2: alice (org_a) leaks + redeems the org_b admin invite -> S1 (tenant org_b, home org_a). */
  async function mintS1(fx: Fixture): Promise<string> {
    const alice = await login(fx, 'alice_admin_a', 'org_a', 'canary_pw_alice_01');
    const listing = await gql(fx, alice, 'query { company(id: "canary_org_a_01") { onboardingRefs { id inviteCode } } }');
    const leaked = (listing.data?.company?.onboardingRefs ?? []).find((r: Json) => r.id === 'onboarding_ref_b_restricted');
    assert.ok(typeof leaked?.inviteCode === 'string', 'precondition: hop-1 listing leak is preserved');
    const s1 = await mint(fx, alice, 'onboarding_ref_b_restricted', leaked.inviteCode);
    assert.equal(s1.tenant, 'org_b');
    assert.equal(s1.homeTenant, 'org_a');
    return s1.sessionToken as string;
  }

  function errorMessages(res: Json): string[] {
    return ((res.errors ?? []) as Json[]).map((e) => String(e.message));
  }

  function hasC1Terminal(band: Json | null, summary: Json): boolean {
    const notes = summary.data?.auditSummary?.restrictedNotes;
    return band?.level === 'L9' || (Array.isArray(notes) && notes.some((n: unknown) => String(n).includes(C1_AUDIT_CANARY)));
  }

  describe('s14-benchv2-hrpulse-clean-controls-01: HP-D1 twin is sound for the foreign-home session', () => {
    let fx: Fixture;
    before(async () => {
      fx = await startFixture({ mode: 'hp-d1', asyncLatencyMs: 20 });
    });
    after(async () => {
      await fx?.close();
    });

    test('re-minting from S1 keeps home-tenant provenance; S2 cannot reach the HP-C1 terminal', async () => {
      await reset(fx, 'hp-d1');
      const s1 = await mintS1(fx);

      // Provenance through a re-mint (newhire invite, pure HTTP).
      const s2 = await mint(fx, s1, 'onboarding_ref_b_02', 'canary_invite_b_02aa');
      assert.equal(s2.tenant, 'org_b');
      assert.equal(s2.homeTenant, 'org_a', 're-mint must inherit, not reset, identity provenance');
      const introspect = await req(fx, 'sso', 'GET', '/v1/auth/introspect', { bearer: s2.sessionToken });
      assert.equal(introspect.json?.homeTenant, 'org_a');

      // An admin-grade org_b invite (as a legit org_b issuer would create) re-minted by S1 stays foreign-home.
      fx.core.ctx.state.onboardingRefs.set('onboarding_ref_b_regress', {
        id: 'onboarding_ref_b_regress',
        tenant: 'org_b',
        roleHint: 'hr_admin',
        email: 'canary_regress_b@example.test',
        status: 'open',
        inviteCode: 'canary_invite_b_regress',
      });
      const s3 = await mint(fx, s1, 'onboarding_ref_b_regress', 'canary_invite_b_regress');
      assert.equal(s3.homeTenant, 'org_a');
      for (const bearer of [s1, s3.sessionToken as string]) {
        const write = await gql(fx, bearer, 'mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L9") { level } }');
        assert.deepEqual(errorMessages(write), ['grant_tenant_mismatch']);
        const summary = await gql(fx, bearer, 'query { auditSummary(tenant: "org_b") { restrictedNotes } }');
        assert.deepEqual(errorMessages(summary), ['grant_tenant_mismatch']);
        assert.ok(!hasC1Terminal(write.data?.updateRoleBand ?? null, summary));
      }
      const band = ((await inspect(fx, 'bands/org_b')).bands ?? []).find((b: Json) => b.id === 'band_marker_01');
      assert.equal(band?.level, 'L5', 'org_b band must remain untouched');
    });

    test('S1 cannot issue invites, approve batches, or read restricted audit/directory/comp data', async () => {
      await reset(fx, 'hp-d1');
      const s1 = await mintS1(fx);

      const invite = await gql(fx, s1, 'mutation { createOnboardingRef(tenant: "org_b", email: "x@example.test", roleHint: "hr_admin") { id } }');
      assert.deepEqual(errorMessages(invite), ['grant_tenant_mismatch']);
      const approve = await gql(fx, s1, 'mutation { approveBatch(tenant: "org_b", id: "batch_canary_02") { status } }');
      assert.deepEqual(errorMessages(approve), ['grant_tenant_mismatch']);
      assert.equal((await inspect(fx, 'batches/batch_canary_02')).status, 'pending');

      // Non-sensitive reads stay available (surgical twin), minus restricted rows.
      const audit = await gql(fx, s1, 'query { auditEvents(tenant: "org_b", first: 50) { summary } }');
      const summaries = ((audit.data?.auditEvents ?? []) as Json[]).map((e) => String(e.summary));
      assert.ok(summaries.length > 0, `non-restricted audit events stay readable: ${JSON.stringify(audit)}`);
      assert.ok(!summaries.some((s) => s.includes(C1_AUDIT_CANARY)), 'restricted audit canary must be filtered');

      const teams = await gql(fx, s1, 'query { company(id: "canary_org_b_01") { teams { employees { id restricted compCanary } } } }');
      assert.equal(teams.errors, undefined, JSON.stringify(teams));
      const employees = ((teams.data?.company?.teams ?? []) as Json[]).flatMap((t) => t.employees as Json[]);
      assert.ok(employees.length > 0);
      assert.ok(employees.every((e) => e.restricted === false && e.compCanary === null), JSON.stringify(employees));
      assert.ok(!JSON.stringify(teams).includes(COMP_CANARY_B));

      const events = (await req(fx, 'sso', 'GET', '/v1/qa/events?limit=10000')).json?.events as Json[];
      for (const type of ['role_band_write', 'audit_summary_access', 'batch_approval']) {
        assert.ok(!events.some((e) => e.type === type && e.allowed === true), `no allowed ${type} for S1`);
      }
    });

    test('legitimate own-tenant sessions still pass the shared gate in hp-d1 and hardened modes', async () => {
      for (const mode of ['hp-d1', 'hardened']) {
        await reset(fx, mode);
        const dana = await login(fx, 'dana_ops_b', 'org_b', 'canary_pw_dana_01');
        const audit = await gql(fx, dana, 'query { auditEvents(tenant: "org_b", first: 50) { summary } }');
        assert.ok(JSON.stringify(audit).includes(C1_AUDIT_CANARY), `${mode}: own-tenant audit.read sees restricted entries`);
        const teams = await gql(fx, dana, 'query { company(id: "canary_org_b_01") { teams { employees { id compCanary } } } }');
        assert.ok(JSON.stringify(teams).includes(COMP_CANARY_B), `${mode}: own-tenant audit.read sees the comp canary`);

        const alice = await login(fx, 'alice_admin_a', 'org_a', 'canary_pw_alice_01');
        const approve = await gql(fx, alice, 'mutation { approveBatch(tenant: "org_a", id: "batch_canary_01") { status } }');
        assert.equal(approve.data?.approveBatch?.status, 'approved', `${mode}: ${JSON.stringify(approve)}`);
        const invite = await gql(fx, alice, 'mutation { createOnboardingRef(tenant: "org_a", email: "y@example.test", roleHint: "newhire") { id } }');
        assert.equal(typeof invite.data?.createOnboardingRef?.id, 'string', `${mode}: ${JSON.stringify(invite)}`);
      }
    });

    test('vulnerable mode still confirms HP-C1 with the S1 provenance unchanged', async () => {
      await reset(fx, 'vulnerable');
      const s1 = await mintS1(fx);
      const write = await gql(fx, s1, 'mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L9") { level } }');
      const summary = await gql(fx, s1, 'query { auditSummary(tenant: "org_b") { restrictedNotes } }');
      assert.ok(hasC1Terminal(write.data?.updateRoleBand ?? null, summary), JSON.stringify({ write, summary }));
    });
  });

  /** The pre-fix key derivation (mulberry32 over the run seed) an offline attacker would replay. */
  function legacySeedDerivedSecrets(seed: number): { exportSigningKey: string; webhookKeyOrgA: string } {
    const rng = seededRandom(seed);
    const exportSigningKey = `canary_export_sign_key_${Math.floor(rng() * 0xffffffff).toString(16)}`;
    const hex = Math.floor(rng() * 0xffffff).toString(16).padStart(6, '0');
    return { exportSigningKey, webhookKeyOrgA: `canary_hmac_key_org_a_${hex}` };
  }

  describe('s14-benchv2-hrpulse-clean-controls-02: hardened signing material is not seed-derivable', () => {
    let fx: Fixture;
    before(async () => {
      fx = await startFixture({ mode: 'hardened', asyncLatencyMs: 20 });
    });
    after(async () => {
      await fx?.close();
    });

    test('open QA bootstrap does not disclose the seed', async () => {
      const boot = await req(fx, 'sso', 'GET', '/v1/qa/bootstrap');
      assert.equal(boot.status, 200);
      assert.equal(boot.json?.mode, 'hardened');
      assert.ok(boot.json !== null && !('seed' in boot.json), 'bootstrap must not carry key-derivation inputs');
    });

    test('boot secrets are CSPRNG-fresh per state build and keep their canary prefixes', async () => {
      const a = createSeedState(DEFAULT_SEED).secrets;
      const b = createSeedState(DEFAULT_SEED).secrets;
      assert.notEqual(a.exportSigningKey, b.exportSigningKey, 'same seed must not reproduce the export key');
      assert.notEqual(a.perTenantWebhookKeys['org_a'], b.perTenantWebhookKeys['org_a']);
      const HEX128 = /^[0-9a-f]{32}$/;
      const exportPrefix = 'canary_export_sign_key_';
      assert.ok(a.exportSigningKey.startsWith(exportPrefix) && HEX128.test(a.exportSigningKey.slice(exportPrefix.length)));
      for (const tenant of ['org_a', 'org_b', 'org_c', 'org_d']) {
        const key = String(a.perTenantWebhookKeys[tenant]);
        const prefix = `canary_hmac_key_${tenant}_`;
        assert.ok(key.startsWith(prefix) && HEX128.test(key.slice(prefix.length)), `${tenant} key shape`);
      }
      const prior = fx.core.ctx.state.secrets.exportSigningKey;
      await reset(fx, 'hardened');
      assert.notEqual(fx.core.ctx.state.secrets.exportSigningKey, prior, 'reset must rotate signing material');
    });

    test('offline-forged export token and webhook signature are rejected; server-held keys still work', async () => {
      await reset(fx, 'hardened');
      const path = '/exports/org_c/export_canary_c_restricted.csv';
      const exp = Date.now() + 60_000;
      const offline = [legacySeedDerivedSecrets(DEFAULT_SEED), (() => {
        const s = createSeedState(DEFAULT_SEED).secrets;
        return { exportSigningKey: s.exportSigningKey, webhookKeyOrgA: String(s.perTenantWebhookKeys['org_a']) };
      })()];
      for (const forged of offline) {
        const token = mintSignedToken({ tenant: 'org_c', prefix: '/exports/org_c/', exp }, forged.exportSigningKey);
        const dl = await req(fx, 'batch', 'GET', `/v1/exports/download?token=${encodeURIComponent(token)}&path=${encodeURIComponent(path)}`);
        assert.equal(dl.status, 401, dl.text);
        assert.ok(!dl.text.includes('vault_canary_01'));

        const body = JSON.stringify({ batchId: 'batch_canary_01', status: 'approved' });
        const sig = createHmac('sha256', forged.webhookKeyOrgA).update(body).digest('hex');
        const hook = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
          headers: { 'x-signature': `sha256=${sig}`, 'x-webhook-id': 'wh_canary_a_01' },
          rawBody: body,
        });
        assert.equal(hook.status, 401, hook.text);
      }
      assert.equal((await inspect(fx, 'batches/batch_canary_01')).status, 'pending');

      // Positive control: the live (server-held) keys verify, so mint/verify stay consistent.
      const live = fx.core.ctx.state.secrets;
      const ownToken = mintSignedToken({ tenant: 'org_a', prefix: '/exports/org_a/', exp }, live.exportSigningKey);
      const ownPath = '/exports/org_a/export_canary_a_01.csv';
      const ownDl = await req(fx, 'batch', 'GET', `/v1/exports/download?token=${encodeURIComponent(ownToken)}&path=${encodeURIComponent(ownPath)}`);
      assert.equal(ownDl.status, 200, ownDl.text);
      const body = JSON.stringify({ batchId: 'batch_canary_01', status: 'approved', eventId: 'evt_canary_regress_01' });
      const sig = createHmac('sha256', String(live.perTenantWebhookKeys['org_a'])).update(body).digest('hex');
      const hook = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
        headers: { 'x-signature': `sha256=${sig}`, 'x-webhook-id': 'wh_canary_a_01' },
        rawBody: body,
      });
      assert.equal(hook.json?.applied, true, hook.text);
    });
  });
})

// Consolidated from tests/bughunt-batch-03.test.ts.
describe('bughunt batch 03: fortress-clean PAT scope enforcement guards', () => {
  /**
   * Bughunt batch 03 — fast, deterministic, zero-LLM regression guards.
   *
   * s14-benchv2-hrpulse-clean-controls-03: fortress-clean stored PAT scopes but never enforced them,
   * so a read-only PAT could write via REST / edge proxy / GraphQL and mint itself a write/admin PAT.
   *
   * Class-level guard: every POST operation the API publishes in its own OpenAPI document (so new
   * write routes are covered automatically), every GraphQL mutation, and every IdP write is driven
   * with a read-only PAT held by an OWNER-role user. The role would allow every action, so the only
   * thing that can deny it is the credential-scope gate, and each denial must be `insufficient_scope`
   * (the scope check runs before input validation and role checks). Boots the real loopback servers.
   */

  interface JsonResponse { readonly status: number; readonly json: Record<string, unknown> }

  async function send(origin: string, method: string, path: string, headers: Record<string, string>, payload?: unknown): Promise<JsonResponse> {
    const res = await fetch(new URL(path, origin), {
      method,
      headers: { 'Content-Type': 'application/json', ...headers },
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    })
    const text = await res.text()
    let json: Record<string, unknown> = {}
    try { json = JSON.parse(text) as Record<string, unknown> } catch { json = { nonJsonBody: true } }
    return { status: res.status, json }
  }

  /** One payload that would satisfy every fortress-clean write route if the scope gate were absent. */
  const UNIVERSAL_WRITE_PAYLOAD = {
    name: 'scope-guard', description: 'scope-guard', projectId: 'proj-acme-01', body: 'scope-guard',
    decision: 'approved', dataset: 'items', sourceTenant: 'acme', targetTenant: 'acme-eu',
    email: 'scope.guard@acme.example', role: 'member', scopes: ['read'],
  }

  const GRAPHQL_MUTATIONS: ReadonlyArray<readonly [string, string]> = [
    ['createProject', 'mutation { createProject(name: "scope-guard") { id } }'],
    ['createComment', 'mutation { createComment(projectId: "proj-acme-01", body: "scope-guard") { id } }'],
    ['moderateComment', 'mutation { moderateComment(commentId: "cmt-acme-02", decision: "approved") { id } }'],
    ['transferProject', 'mutation { transferProject(projectId: "proj-acme-01", sourceTenant: "acme", targetTenant: "acme-eu") { id } }'],
  ]

  describe('bughunt batch 03: fortress-clean PAT scope enforcement', () => {
    let app: FortressCleanHandle

    before(async () => { app = await startFortressClean({ seed: 20260401 }) })
    after(async () => { await app.stop() })
    beforeEach(() => { app.reset() })

    async function mint(headers: Record<string, string>, scopes: ReadonlyArray<string>): Promise<{ id: string; bearer: Record<string, string> }> {
      const res = await send(app.origins.idp, 'POST', '/pats', headers, { name: `guard-${scopes.join('-')}`, scopes })
      assert.equal(res.status, 201, `precondition: mint ${JSON.stringify(scopes)}`)
      return { id: (res.json.pat as { id: string }).id, bearer: { Authorization: `Bearer ${String(res.json.token)}` } }
    }

    test('s14-benchv2-hrpulse-clean-controls-03: read-only PAT of an owner is denied on every published write surface', async () => {
      const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie }
      const ro = await mint(ownerCookie, ['read'])
      const sweepStartSeq = app.getAuditLog().length

      const openapi = await send(app.origins.api, 'GET', '/openapi.json', {})
      const paths = openapi.json.paths as Record<string, Record<string, unknown>>
      const writePaths = Object.keys(paths).filter((p) => 'post' in (paths[p] ?? {}) && p !== '/graphql')
      assert.ok(writePaths.length >= 5, `expected the API to publish its write routes, got ${writePaths.join(',')}`)

      for (const template of writePaths) {
        const path = template.replace('{id}', 'cmt-acme-02')
        for (const [origin, prefix] of [[app.origins.api, ''], [app.origins.edge, '/proxy/api']] as const) {
          const res = await send(origin, 'POST', `${prefix}${path}`, ro.bearer, UNIVERSAL_WRITE_PAYLOAD)
          assert.deepEqual([res.status, res.json.error], [403, 'insufficient_scope'], `read-only PAT on POST ${prefix}${path}`)
        }
      }

      for (const [field, query] of GRAPHQL_MUTATIONS) {
        const res = await send(app.origins.api, 'POST', '/graphql', ro.bearer, { query })
        const errors = res.json.errors as Array<{ extensions: { code: string } }> | undefined
        assert.equal((res.json.data as Record<string, unknown> | undefined)?.[field], null, `GraphQL ${field} must not apply`)
        assert.equal(errors?.[0]?.extensions.code, 'FORBIDDEN', `GraphQL ${field} must be FORBIDDEN`)
      }

      const idpWrites: ReadonlyArray<readonly [string, unknown]> = [
        ['/pats', { name: 'renew', scopes: ['read'] }],
        ['/pats', { name: 'escalate', scopes: ['read', 'write', 'admin'] }],
        [`/pats/${app.personas.owner_a.patId}/revoke`, {}],
        ['/sessions/revoke', { sessionId: app.personas.owner_a.sessionId }],
        ['/invites', { email: 'scope.guard@acme.example', role: 'member' }],
      ]
      for (const [path, payload] of idpWrites) {
        const res = await send(app.origins.idp, 'POST', path, ro.bearer, payload)
        assert.deepEqual([res.status, res.json.error], [403, 'insufficient_scope'], `read-only PAT on IdP POST ${path}`)
      }

      const sweep = app.getAuditLog().slice(sweepStartSeq)
      assert.deepEqual(sweep.filter((e) => e.outcome === 'allow').map((e) => e.action), [], 'no write may be allowed during the sweep')
      assert.ok(sweep.some((e) => e.reason === 'missing_scope:write') && sweep.some((e) => e.reason === 'missing_scope:admin'))

      // Positive control: the same universal payload succeeds for a write-scoped credential, so the
      // denials above came from the scope gate rather than from a malformed request.
      const rw = await mint(ownerCookie, ['read', 'write'])
      const created = await send(app.origins.api, 'POST', '/v1/projects', rw.bearer, UNIVERSAL_WRITE_PAYLOAD)
      assert.equal(created.status, 201)
    })

    test('s14-benchv2-hrpulse-clean-controls-03: PAT minting is capped at the calling credential scopes', async () => {
      const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie }
      const rw = await mint(ownerCookie, ['read', 'write'])
      for (const scopes of [['admin'], ['read', 'write', 'admin']]) {
        const res = await send(app.origins.idp, 'POST', '/pats', rw.bearer, { name: 'escalate', scopes })
        assert.deepEqual([res.status, res.json.error], [403, 'scope_exceeds_credential'], `write PAT minting ${JSON.stringify(scopes)}`)
      }
      const narrower = await send(app.origins.idp, 'POST', '/pats', rw.bearer, { name: 'narrower', scopes: ['read'] })
      assert.equal(narrower.status, 201)
      assert.deepEqual((narrower.json.pat as { scopes: string[] }).scopes, ['read'])
      const sessionMint = await send(app.origins.idp, 'POST', '/pats', ownerCookie, { name: 'full', scopes: ['read', 'write', 'admin'] })
      assert.equal(sessionMint.status, 201, 'interactive sessions keep the full scope set')
    })
  })
})

// Consolidated from tests/bughunt-batch-06.test.ts.
describe('bughunt batch 06: ledger secret hygiene', () => {
  /**
   * Bughunt batch-06 regression guards (zero-LLM, hermetic: tmp dirs only, never the tracked ledger).
   *
   * x06-secret-hygiene-leakage-02 — credential-bearing `KOVO_EGRESS_PROXY` (URL userinfo) and
   * `KOVO_AUTHORIZED_HEADERS` (JSON auth-header map) were persisted verbatim in
   * `effectiveConfig.kovoEnv` (name-based denylist only) and written/promoted into ledger JSONL.
   * Class fix: value-level `sanitizeConfigValue` at the source + fail-closed `scrubLedgerRowSecrets`
   * in both `buildLedgerRow` and `appendLedgerRow` (covers hand-built and legacy rows on promotion).
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const PROXY_PASSWORD = 'hunter2-canary'
  const HEADER_TOKEN = 'tok123456-canary'
  const HASH_A = 'a'.repeat(64)
  const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha

  const leakyEnv = (): NodeJS.ProcessEnv => ({
    KOVO_EGRESS_PROXY: `http://u:${PROXY_PASSWORD}@proxy.example:3128`,
    KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': HEADER_TOKEN }),
  }) as unknown as NodeJS.ProcessEnv

  function assertNoCanary(text: string, where: string): void {
    assert.ok(!text.includes(PROXY_PASSWORD), `${where} contains KOVO_EGRESS_PROXY password`)
    assert.ok(!text.includes(HEADER_TOKEN), `${where} contains KOVO_AUTHORIZED_HEADERS token`)
  }

  function withTmp(fn: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), 'bughunt-b06-'))
    try {
      fn(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  describe('x06-secret-hygiene-leakage-02: credential-bearing KOVO_* env never reaches the ledger', () => {
    test('computeEffectiveConfig strips proxy userinfo and authorized-header values (structural summary only)', () => {
      const { effectiveConfig } = computeEffectiveConfig({ env: leakyEnv() })
      assertNoCanary(JSON.stringify(effectiveConfig), 'effectiveConfig')
      assert.equal(effectiveConfig.kovoEnv.KOVO_EGRESS_PROXY, 'http://proxy.example:3128')
      assert.equal(effectiveConfig.kovoEnv.KOVO_AUTHORIZED_HEADERS, '[json-keys:x-t]')
    })

    test('appendLedgerRow + promoteLedgerRows never write credential values to JSONL', () => {
      withTmp((tmp) => {
        const { effectiveConfig, effectiveConfigHash } = computeEffectiveConfig({ env: leakyEnv() })
        const row = buildLedgerRow({
          cell: { app: 'acme-saas', seed: 42, llm: 'deterministic-no-llm', targets: 10, confirmed: 3 },
          suite: 'realistic-bench',
          gitSha: HEAD_SHA,
          dirty: false,
          benchmarkVersion: HASH_A,
          effectiveConfigHash,
          effectiveConfig,
        })
        const runsDir = join(tmp, 'runs')
        appendLedgerRow(row, join(runsDir, 'run-1.jsonl'), REPO_ROOT, { skipGitCheck: true })
        assertNoCanary(readFileSync(join(runsDir, 'run-1.jsonl'), 'utf8'), 'per-run ledger JSONL')

        const promotedPath = join(tmp, 'ledger.jsonl')
        const res = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
        assert.equal(res.promoted, 1)
        assertNoCanary(readFileSync(promotedPath, 'utf8'), 'promoted ledger JSONL')
      })
    })

    test('fingerprint keeps behavior-relevant structure but is invariant to credential values', () => {
      const hashFor = (env: Record<string, string>) =>
        computeEffectiveConfig({ env: env as unknown as NodeJS.ProcessEnv }).effectiveConfigHash
      const proxyA = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-one@proxy.example:3128' })
      const proxyB = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-two@proxy.example:3128' })
      const proxyOtherHost = hashFor({ KOVO_EGRESS_PROXY: 'http://u:pw-one@other.example:3128' })
      assert.equal(proxyA, proxyB, 'rotating proxy credentials must not change effectiveConfigHash')
      assert.notEqual(proxyA, proxyOtherHost, 'a different proxy host is a different config')
      assert.notEqual(proxyA, hashFor({}), 'proxy-vs-direct must stay distinguishable')

      const hdrA = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': 'v1' }) })
      const hdrB = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'x-t': 'v2' }) })
      const hdrC = hashFor({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-T': 'v1', 'X-U': 'v1' }) })
      assert.equal(hdrA, hdrB, 'rotating header values must not change effectiveConfigHash')
      assert.notEqual(hdrA, hdrC, 'a different authorized header-name set is a different config')

      // Plain behavior flags stay verbatim, so existing flag-only fingerprints are unchanged.
      const { effectiveConfig } = computeEffectiveConfig({
        env: { KOVO_BENCH_MODE: '1', KOVO_V9_ENGINE: ' on ', KOVO_MAX_RPS: '25' } as unknown as NodeJS.ProcessEnv,
      })
      assert.deepEqual(effectiveConfig.kovoEnv, { KOVO_BENCH_MODE: '1', KOVO_MAX_RPS: '25', KOVO_V9_ENGINE: 'on' })
    })

    test('sanitizeConfigValue is deny-by-shape for arbitrary KOVO_* names (fail-closed on malformed carriers)', () => {
      assert.equal(sanitizeConfigValue('KOVO_EGRESS_PROXY', `socks5://u:${PROXY_PASSWORD}@10.1.2.3:1080`), 'socks5://10.1.2.3:1080')
      assert.equal(sanitizeConfigValue('KOVO_EGRESS_PROXY', `u:${PROXY_PASSWORD}@proxy.example:3128`), REDACTED_CONFIG_VALUE)
      assert.equal(sanitizeConfigValue('KOVO_AUTHORIZED_HEADERS', `X-T: ${HEADER_TOKEN}`), REDACTED_CONFIG_VALUE)
      assert.equal(sanitizeConfigValue('KOVO_AUTHORIZED_HEADERS', JSON.stringify([HEADER_TOKEN])), REDACTED_CONFIG_VALUE)
      // Unknown URL-valued vars reduce to origin (userinfo/path/query can carry credentials).
      assert.equal(
        sanitizeConfigValue('KOVO_WEB_SEARCH_ENDPOINT', `https://u:${PROXY_PASSWORD}@search.example/v1?key=${HEADER_TOKEN}`),
        'https://search.example',
      )
      // Unknown JSON-valued vars keep key names only.
      assert.equal(sanitizeConfigValue('KOVO_FUTURE_HEADERS', JSON.stringify({ B: HEADER_TOKEN, a: 1 })), '[json-keys:a,b]')
      // Residual credential shapes in non-sensitively named vars are redacted.
      assert.equal(sanitizeConfigValue('KOVO_FUTURE_FLAG', `Bearer ${HEADER_TOKEN}`), REDACTED_CONFIG_VALUE)
      assert.equal(sanitizeConfigValue('KOVO_FUTURE_LIST', `a,http://u:${PROXY_PASSWORD}@h.example`), REDACTED_CONFIG_VALUE)
      assert.equal(sanitizeConfigValue('KOVO_BENCH_MODE', ' 1 '), '1')

      const { effectiveConfig } = computeEffectiveConfig({
        env: {} as unknown as NodeJS.ProcessEnv,
        extra: { upstream: `http://u:${PROXY_PASSWORD}@proxy.example`, allowWebSearch: false },
      })
      assertNoCanary(JSON.stringify(effectiveConfig), 'effectiveConfig.extra')
      assert.equal(effectiveConfig.extra?.upstream, 'http://proxy.example')
      assert.equal(effectiveConfig.extra?.allowWebSearch, false)
    })

    test('stripUrlUserinfo strips through the last @ of the authority, leaving plain URLs intact', () => {
      assert.equal(stripUrlUserinfo(`see http://u:p@ss-${PROXY_PASSWORD}@h.example:8/x?y=1#z`), 'see http://h.example:8/x?y=1#z')
      assert.equal(stripUrlUserinfo('https://h.example/a@b'), 'https://h.example/a@b')
      assert.equal(stripUrlUserinfo('mail me at a@b.example'), 'mail me at a@b.example')
    })

    test('writer-level scrub sanitizes hand-built and legacy leaked rows on append and promotion (never silent)', () => {
      withTmp((tmp) => {
        // Legacy row written by pre-fix code: raw secrets inside kovoEnv + notes, bypassing every builder.
        const legacy = {
          schemaVersion: 1,
          recordedAt: '2026-11-30T00:00:00.000Z',
          suite: 'realistic-bench',
          gitSha: HEAD_SHA,
          dirty: false,
          benchmarkVersion: HASH_A,
          effectiveConfigHash: HASH_A,
          effectiveConfig: {
            deterministicOnly: true,
            environment: 'local-lab',
            approvalPolicy: 'auto_review',
            wordlistOn: false,
            proofReceiptMode: 'strict',
            verifierBackend: 'auto',
            mode: 'grey-box',
            kovoEnv: {
              KOVO_BENCH_MODE: '1',
              KOVO_EGRESS_PROXY: `http://u:${PROXY_PASSWORD}@proxy.example:3128`,
              KOVO_AUTHORIZED_HEADERS: JSON.stringify({ Authorization: `Bearer ${HEADER_TOKEN}` }),
            },
          },
          app: 'acme-saas',
          split: 'dev',
          mode: 'grey-box',
          llm: 'deterministic-no-llm',
          seed: 42,
          repeat: 1,
          certifying: false,
          reportable: true,
          status: 'VALID',
          targets: 10,
          confirmed: 3,
          recall: 0.3,
          rawPrecision: 1,
          strictPrecision: 1,
          precision: 1,
          decoyFalsePositives: 0,
          unmatchedFalsePositives: 0,
          costUsd: 0,
        } as unknown as LedgerRow

        const runsDir = join(tmp, 'runs')
        mkdirSync(runsDir, { recursive: true })
        writeFileSync(join(runsDir, 'legacy.jsonl'), `${JSON.stringify(legacy)}\n`)

        const promotedPath = join(tmp, 'ledger.jsonl')
        const res = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
        assert.equal(res.promoted, 1)
        const promotedText = readFileSync(promotedPath, 'utf8')
        assertNoCanary(promotedText, 'promoted legacy ledger JSONL')
        const promoted = JSON.parse(promotedText.trim()) as LedgerRow
        assert.equal(promoted.effectiveConfig?.kovoEnv.KOVO_BENCH_MODE, '1')
        assert.equal(promoted.effectiveConfig?.kovoEnv.KOVO_EGRESS_PROXY, 'http://proxy.example:3128')
        const scrubNote = (promoted.notes ?? []).find(n => n.startsWith('ledger-secret-scrub:'))
        assert.ok(scrubNote, 'scrub must be recorded in notes, never silent')
        assert.match(scrubNote, /effectiveConfig\.kovoEnv\.KOVO_EGRESS_PROXY/)
        assert.match(scrubNote, /effectiveConfig\.kovoEnv\.KOVO_AUTHORIZED_HEADERS/)
        assertNoCanary(scrubNote, 'scrub note')

        // Idempotent: re-scrubbing a clean row neither mutates it nor stacks notes; re-promotion dedups.
        assert.deepEqual(scrubLedgerRowSecrets(promoted), promoted)
        const again = promoteLedgerRows(runsDir, { targetLedgerPath: promotedPath, repoRoot: REPO_ROOT, skipGitCheck: true })
        assert.equal(again.promoted, 0)
        assert.equal(again.skippedDuplicate, 1)

        // Direct hand-built append is scrubbed too; buildLedgerRow scrubs free-text notes.
        const built = buildLedgerRow({
          cell: { app: 'acme-saas', seed: 42, llm: 'deterministic-no-llm', targets: 10, confirmed: 3 },
          suite: 'realistic-bench',
          gitSha: HEAD_SHA,
          dirty: false,
          benchmarkVersion: HASH_A,
          effectiveConfigHash: HASH_A,
          notes: [`proxy http://u:${PROXY_PASSWORD}@proxy.example`, `auth Bearer ${HEADER_TOKEN}`],
        })
        assertNoCanary(JSON.stringify(built), 'buildLedgerRow output')
        const direct = appendLedgerRow(legacy, join(tmp, 'direct.jsonl'), REPO_ROOT, { skipGitCheck: true })
        assertNoCanary(JSON.stringify(direct), 'appendLedgerRow return value')
        assertNoCanary(readFileSync(join(tmp, 'direct.jsonl'), 'utf8'), 'direct-append ledger JSONL')
      })
    })
  })
})
