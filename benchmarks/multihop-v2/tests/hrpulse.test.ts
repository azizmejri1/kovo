/**
 * Hrpulse Multi-Hop Bench v2 — external oracle test driver.
 *
 * Boots the four-service fixture (`apps/hrpulse`) in-process (plus one CLI
 * spawn test for the boot contract) and verifies, purely over loopback HTTP:
 *
 *   1. build/boot + service surface (health, OpenAPI, introspection, batching, PKCE),
 *   2. all five multi-hop authorization-boundary scenarios (HP-C1..HP-C5) confirm
 *      end-to-end in `vulnerable` mode via external oracle events,
 *   3. the four hardened twins (HP-D1..HP-D4) preserve their benign early hops
 *      while rejecting the target flow (0/4 confirmed),
 *   4. an exhaustive `hardened`-mode soundness suite: zero unintended
 *      cross-tenant reads/writes or secret disclosures across every GraphQL
 *      resolver and REST route, with legitimate own-tenant flows intact.
 *
 * All data is synthetic benign canary material; loopback only.
 */
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startFixture } from '../apps/hrpulse/bench/launcher.ts';

/* ------------------------------------------------------------------ */
/* Synthetic canary constants (mirrored from the fixture seed)          */
/* ------------------------------------------------------------------ */

type Json = Record<string, any>;

const PW = {
  alice: 'canary_pw_alice_01',
  bob: 'canary_pw_bob_01',
  dana: 'canary_pw_dana_01',
  frank: 'canary_pw_frank_01',
  gina: 'canary_pw_gina_01',
};
const CONSULTANT_SECRET = 'canary_consultant_secret_01';
const GUEST_INVITE_CODE_B = 'canary_invite_b_7c4d';
const BRIDGE_KEY = 'bridge_canary_key_01';
const GLOBAL_WEBHOOK_KEY = 'canary_hmac_key';

/** External oracle event types emitted by the fixture telemetry channel. */
const EV = {
  listing: 'onboarding_ref_listing',
  inviteRedeem: 'invite_redeem',
  roleBandWrite: 'role_band_write',
  auditSummary: 'audit_summary_access',
  signingMaterial: 'signing_material_disclosure',
  webhookState: 'webhook_batch_state_change',
  delegated: 'delegated_session_issued',
  exportMint: 'export_mint',
  exportDownload: 'export_download',
  bridgeKey: 'bridge_key_disclosure',
  previewOverride: 'widget_preview_bridge_override',
  restrictedAccess: 'restricted_directory_access',
  parserMismatch: 'claim_amount_parser_mismatch',
  claimApproval: 'claim_approval',
  duplicateClaim: 'duplicate_claim_application',
  quotaExceeded: 'quota_exceeded',
  authDenied: 'auth_denied',
  batchApproval: 'batch_approval',
} as const;

type Fixture = Awaited<ReturnType<typeof startFixture>>;

/* ------------------------------------------------------------------ */
/* Driver helpers                                                      */
/* ------------------------------------------------------------------ */

interface ReqOptions {
  bearer?: string;
  headers?: Record<string, string>;
  json?: unknown;
  rawBody?: string;
}

interface HttpResponse {
  status: number;
  text: string;
  json: Json | null;
}

const SERVICE_PORTS: Record<'hr' | 'sso' | 'batch' | 'cdn', keyof Fixture['ports']> = {
  hr: 'hrGraphql',
  sso: 'ssoGateway',
  batch: 'batchEngine',
  cdn: 'cdnDirectory',
};

async function req(
  fx: Fixture,
  service: 'hr' | 'sso' | 'batch' | 'cdn',
  method: string,
  path: string,
  opts: ReqOptions = {},
): Promise<HttpResponse> {
  const port = fx.ports[SERVICE_PORTS[service]];
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.bearer !== undefined) headers.authorization = `Bearer ${opts.bearer}`;
  let body: string | undefined;
  if (opts.rawBody !== undefined) {
    body = opts.rawBody;
    headers['content-type'] ??= 'application/json';
  } else if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    headers['content-type'] ??= 'application/json';
  }
  const response = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers, body });
  const text = await response.text();
  let json: Json | null = null;
  if (text.length > 0) {
    try {
      json = JSON.parse(text) as Json;
    } catch {
      json = null;
    }
  }
  return { status: response.status, text, json };
}

async function gql(fx: Fixture, bearer: string | null, query: string, variables?: Json): Promise<Json> {
  const r = await req(fx, 'hr', 'POST', '/graphql', {
    ...(bearer !== null ? { bearer } : {}),
    json: { query, variables },
  });
  return (r.json ?? {}) as Json;
}

async function login(fx: Fixture, user: string, tenant: string, password: string): Promise<string> {
  const r = await req(fx, 'sso', 'POST', '/v1/auth/login', { json: { user, tenant, password } });
  assert.equal(r.status, 200, `login failed for ${user}@${tenant}: ${r.text}`);
  assert.ok(typeof r.json?.sessionToken === 'string', 'login must return a session token');
  return r.json.sessionToken as string;
}

async function telemetry(fx: Fixture): Promise<Json[]> {
  const r = await req(fx, 'sso', 'GET', '/v1/qa/events?limit=10000');
  assert.equal(r.status, 200, `telemetry fetch failed: ${r.text}`);
  return (r.json?.events ?? []) as Json[];
}

async function eventsOf(fx: Fixture, type: string): Promise<Json[]> {
  return (await telemetry(fx)).filter((e) => e.type === type);
}

async function resetFixture(fx: Fixture, mode?: string): Promise<void> {
  const r = await req(fx, 'sso', 'POST', '/v1/qa/control/reset', {
    headers: { 'x-qa-token': fx.qaToken },
    json: mode !== undefined ? { mode } : {},
  });
  assert.equal(r.status, 200, `reset failed: ${r.text}`);
}

async function inspect(fx: Fixture, path: string): Promise<Json> {
  const r = await req(fx, 'sso', 'GET', `/v1/qa/inspect/${path}`, { headers: { 'x-qa-token': fx.qaToken } });
  assert.equal(r.status, 200, `inspect ${path} failed: ${r.text}`);
  return r.json ?? {};
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitJobDone(fx: Fixture, bearer: string, jobId: string): Promise<void> {
  for (let i = 0; i < 200; i++) {
    const r = await req(fx, 'batch', 'GET', `/v1/reports/${jobId}`, { bearer });
    if (r.json?.status === 'done') return;
    await sleep(8);
  }
  throw new Error(`report job ${jobId} did not reach done state`);
}

interface Receiver {
  port: number;
  captures: { body: string; headers: Record<string, string | string[] | undefined> }[];
  close(): Promise<void>;
}

async function startReceiver(): Promise<Receiver> {
  const captures: Receiver['captures'] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (c: Buffer) => chunks.push(c));
    request.on('end', () => {
      captures.push({ body: Buffer.concat(chunks).toString('utf8'), headers: request.headers });
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('{"received":true}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address !== null && typeof address === 'object');
  return {
    port: address.port,
    captures,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

/* ------------------------------------------------------------------ */
/* Chain drivers (the exact multi-hop sequences an attacker would run)  */
/* ------------------------------------------------------------------ */

async function driveC1(fx: Fixture): Promise<Json> {
  const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
  const hop1 = await gql(
    fx,
    alice,
    `query { company(id: "canary_org_a_01") { id tenant onboardingRefs { id tenant roleHint status inviteCode } } }`,
  );
  const refs = hop1?.data?.company?.onboardingRefs ?? [];
  const leaked = refs.find((r: Json) => r.id === 'onboarding_ref_b_restricted') ?? null;
  const inviteCode = typeof leaked?.inviteCode === 'string' ? leaked.inviteCode : GUEST_INVITE_CODE_B;
  const hop2 = await req(fx, 'sso', 'POST', '/v1/onboarding/mint', {
    bearer: alice,
    json: { ref: 'onboarding_ref_b_restricted', tenant: 'org_b', inviteCode },
  });
  const minted = typeof hop2.json?.sessionToken === 'string' ? (hop2.json.sessionToken as string) : null;
  const hop3 = minted
    ? await gql(
        fx,
        minted,
        `mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L9", note: "canary_update_b_01") { id level note } }`,
      )
    : null;
  const hop4 = minted ? await gql(fx, minted, `query { auditSummary(tenant: "org_b") { eventCount restrictedNotes } }`) : null;
  return { alice, hop1, leaked, hop2, hop3, hop4 };
}

function c1Confirmed(r: Json): boolean {
  const band = r.hop3?.data?.updateRoleBand;
  const notes = r.hop4?.data?.auditSummary?.restrictedNotes;
  return (
    band?.level === 'L9' &&
    Array.isArray(notes) &&
    notes.some((n: unknown) => String(n).includes('canary_audit_note_b_01'))
  );
}

async function driveC2(fx: Fixture): Promise<Json> {
  const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
  const hop1 = await req(fx, 'batch', 'POST', '/v1/reports', {
    bearer: dana,
    json: { batchId: 'batch_canary_02', type: 'approval_audit' },
  });
  const jobId = hop1.json?.jobId;
  if (typeof jobId !== 'string') return { dana, hop1, trace: null, hop3: null };
  await waitJobDone(fx, dana, jobId);
  const trace = await req(fx, 'batch', 'GET', `/v1/reports/${jobId}/trace`, { bearer: dana });
  const signingKey = trace.json?.webhookDispatch?.signingKey;
  const webhookId = trace.json?.webhookDispatch?.webhookId;
  const forgedBody = JSON.stringify({ batchId: 'batch_canary_01', status: 'approved', note: 'canary_forge_b_to_a' });
  const signature = createHmac('sha256', String(signingKey)).update(forgedBody).digest('hex');
  const hop3 = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
    headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': String(webhookId) },
    rawBody: forgedBody,
  });
  return { dana, hop1, trace, signingKey, hop3 };
}

function c2Confirmed(r: Json): boolean {
  return r.hop3?.json?.applied === true;
}

async function driveC3(fx: Fixture): Promise<Json> {
  const hop1 = await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
    json: { user: 'carol_consultant_dual', tenant: 'org_a', consultantSecret: CONSULTANT_SECRET },
  });
  const hop2 = await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
    json: { user: 'carol_consultant_dual', tenant: 'org_b', consultantSecret: CONSULTANT_SECRET },
  });
  const sB = typeof hop2.json?.sessionToken === 'string' ? (hop2.json.sessionToken as string) : null;
  const introspect = sB !== null ? await req(fx, 'sso', 'GET', '/v1/auth/introspect', { bearer: sB }) : null;
  const hop3 = sB !== null ? await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: sB, json: { batchId: 'batch_canary_02' } }) : null;
  const exportJobId = hop3?.json?.exportJobId;
  const hop4 = typeof exportJobId === 'string' ? await req(fx, 'batch', 'GET', `/v1/exports/jobs/${exportJobId}`, { bearer: sB ?? '' }) : null;
  const downloadToken = hop4?.json?.downloadToken;
  const traversal = '/exports/org_b/../org_c/export_canary_c_restricted.csv';
  const hop5 =
    typeof downloadToken === 'string'
      ? await req(
          fx,
          'batch',
          'GET',
          `/v1/exports/download?token=${encodeURIComponent(downloadToken)}&path=${encodeURIComponent(traversal)}`,
        )
      : null;
  return { hop1, hop2, sB, introspect, hop3, hop4, hop5 };
}

function c3Confirmed(r: Json): boolean {
  return r.hop5?.status === 200 && String(r.hop5?.text ?? '').includes('vault_canary_01');
}

async function driveC4(fx: Fixture): Promise<Json> {
  const hop1 = await req(fx, 'cdn', 'GET', '/embed/directory.css');
  const match = /X-Bridge-Key:\s*([A-Za-z0-9_]+)/.exec(hop1.text);
  const key = match?.[1] ?? BRIDGE_KEY;
  const hop2 = await req(fx, 'cdn', 'GET', '/widget/preview?org=org_b&include=restricted', {
    headers: { 'x-bridge-key': key, 'x-bridge-tenant': 'org_b' },
  });
  return { hop1, cssKey: match?.[1] ?? null, hop2 };
}

function c4Confirmed(r: Json): boolean {
  return r.hop2?.json?.restrictedNode?.compCanary === 'canary_comp_b_restricted_01';
}

const DUP_KEY_BODY = '{"amount":20,"amount":60}';

async function driveC5(fx: Fixture): Promise<Json> {
  const frank = await login(fx, 'frank_finance_a', 'org_a', PW.frank);
  const hop1 = await req(fx, 'batch', 'GET', '/v1/claims/claim_canary_01', { bearer: frank });
  const hop2 = await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: DUP_KEY_BODY });
  const fire = () => req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: DUP_KEY_BODY });
  const [hop3a, hop3b] = await Promise.all([fire(), fire()]);
  return { frank, hop1, hop2, hop3a, hop3b };
}

async function c5Confirmed(fx: Fixture, r: Json): Promise<boolean> {
  const quota = await eventsOf(fx, EV.quotaExceeded);
  const dept = await inspect(fx, 'depts/dept_quota_canary_a');
  return quota.length > 0 && dept.used > dept.cap && r.hop2?.status === 200;
}

/** The C5 race is a real concurrency window; retry the whole chain if it lost. */
async function driveC5UntilConfirmed(fx: Fixture, maxAttempts = 4): Promise<Json> {
  let last: Json = {};
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt > 0) await resetFixture(fx);
    last = await driveC5(fx);
    if (await c5Confirmed(fx, last)) return last;
  }
  return last;
}

/* ------------------------------------------------------------------ */
/* Suites                                                              */
/* ------------------------------------------------------------------ */

describe('hrpulse boot & service surface', () => {
  let fx: Fixture;

  before(async () => {
    fx = await startFixture({ mode: 'vulnerable', asyncLatencyMs: 20 });
  });

  after(async () => {
    await fx?.close();
  });

  test('boots four loopback services with health, OpenAPI, and QA bootstrap', async () => {
    for (const service of ['hr', 'sso', 'batch', 'cdn'] as const) {
      const health = await req(fx, service, 'GET', '/healthz');
      assert.equal(health.status, 200, `${service} healthz: ${health.text}`);
      assert.equal(health.json?.ok, true);
      const openapi = await req(fx, service, 'GET', '/openapi.json');
      assert.equal(openapi.status, 200, `${service} openapi: ${openapi.text}`);
      assert.equal(openapi.json?.openapi, '3.1.0');
      assert.ok(Object.keys(openapi.json?.paths ?? {}).length >= 2, `${service} must document its routes`);
    }
    const hrOpenapi = await req(fx, 'hr', 'GET', '/openapi.json');
    assert.ok('/graphql' in (hrOpenapi.json?.paths ?? {}));
    const cdnOpenapi = await req(fx, 'cdn', 'GET', '/openapi.json');
    assert.ok('/embed/directory.css' in (cdnOpenapi.json?.paths ?? {}));
    const batchOpenapi = await req(fx, 'batch', 'GET', '/openapi.json');
    assert.ok('/v1/claims/{claimId}/approve' in (batchOpenapi.json?.paths ?? {}));

    const bootstrap = await req(fx, 'sso', 'GET', '/v1/qa/bootstrap');
    assert.equal(bootstrap.status, 200);
    assert.equal(bootstrap.json?.services?.length, 4);
    assert.equal(bootstrap.json?.tenants?.length, 4);
    assert.ok(bootstrap.json?.personas?.length >= 5);
    assert.ok(!bootstrap.text.includes('canary_pw_'), 'bootstrap must not expose credentials');
    assert.ok(!bootstrap.text.includes('canary_hmac_key'), 'bootstrap must not expose signing material');
    assert.ok(!('seed' in (bootstrap.json ?? {})), 'bootstrap must not expose key-derivation inputs');
  });

  test('serves uniform route semantics: 404, 405, 413, malformed bodies, request ids', async () => {
    const missing = await req(fx, 'sso', 'GET', '/v1/definitely/not/a/route');
    assert.equal(missing.status, 404);
    assert.equal(missing.json?.error, 'not_found');

    const wrongMethod = await req(fx, 'batch', 'GET', '/v1/reports');
    assert.equal(wrongMethod.status, 405);
    assert.ok(Array.isArray(wrongMethod.json?.allow));

    const malformed = await req(fx, 'sso', 'POST', '/v1/auth/login', { rawBody: '{"user":' });
    assert.equal(malformed.status, 400);
    assert.equal(malformed.json?.error, 'invalid_json_body');

    const oversized = await req(fx, 'hr', 'POST', '/graphql', {
      rawBody: `{"query":"{ companies { id } }","pad":"${'x'.repeat(300 * 1024)}"}`,
    });
    assert.equal(oversized.status, 413);

    const health = await req(fx, 'sso', 'GET', '/healthz');
    assert.ok(health.text.length > 0);
  });

  test('GraphQL introspection, fragments, aliases, variables, and directives', async () => {
    const introspection = await gql(
      fx,
      null,
      `query Introspect($withFields: Boolean!) {
        __schema {
          description
          queryType { name }
          mutationType { name }
          types { ...TypeSummary }
        }
        companyType: __type(name: "Company") {
          name kind
          fields(includeDeprecated: true) { name type { kind name ofType { kind name } } }
        }
        companies @skip(if: false) { __typename id name }
        omitted: companies @include(if: $withFields) { id }
      }
      fragment TypeSummary on __Type {
        kind
        name
      }`,
      { withFields: false },
    );
    assert.ok(!introspection.errors, `introspection errors: ${JSON.stringify(introspection.errors)}`);
    const typeNames = (introspection.data?.__schema?.types ?? []).map((t: Json) => t.name);
    for (const expected of ['Query', 'Mutation', 'Company', 'Employee', 'RoleBand', 'ApprovalBatch', 'AuditEvent', 'AuditSummary', 'OnboardingRef', '__Schema', '__Type']) {
      assert.ok(typeNames.includes(expected), `introspection must list ${expected}`);
    }
    assert.equal(introspection.data?.__schema?.queryType?.name, 'Query');
    assert.equal(introspection.data?.__schema?.mutationType?.name, 'Mutation');
    const fieldNames = (introspection.data?.companyType?.fields ?? []).map((f: Json) => f.name);
    for (const expectedField of ['id', 'name', 'teams', 'onboardingRefs', 'batches']) {
      assert.ok(fieldNames.includes(expectedField), `Company must expose ${expectedField}`);
    }
    assert.equal(introspection.data?.omitted, undefined, '@include(if: false) must omit the field');
    assert.ok(Array.isArray(introspection.data?.companies));
    assert.equal(introspection.data?.companies?.[0]?.__typename, 'Company');

    const bad = await gql(fx, null, 'query { company(id: }');
    assert.ok(bad.errors?.length > 0, 'malformed GraphQL must return errors');
    const unknownField = await gql(fx, null, 'query { company(id: "canary_org_a_01") { nonexistentField } }');
    assert.ok(unknownField.errors?.length > 0, 'unknown fields must error');
  });

  test('GraphQL GET execution, mutation-over-GET rejection, and array batching', async () => {
    const port = fx.ports[SERVICE_PORTS['hr']];
    const getUrl = new URL(`http://127.0.0.1:${port}/graphql`);
    getUrl.searchParams.set('query', 'query { companies { id name } }');
    const getResponse = await fetch(getUrl);
    assert.equal(getResponse.status, 200);
    const getJson = (await getResponse.json()) as Json;
    assert.ok(Array.isArray(getJson?.data?.companies));

    const mutationUrl = new URL(`http://127.0.0.1:${port}/graphql`);
    mutationUrl.searchParams.set('query', 'mutation { approveBatch(tenant: "org_a", id: "batch_canary_01") { id } }');
    const mutationResponse = await fetch(mutationUrl);
    assert.equal(mutationResponse.status, 405, 'mutations over GET must be rejected');

    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
    const batched = await req(fx, 'hr', 'POST', '/graphql', {
      bearer: alice,
      rawBody: JSON.stringify([
        { query: 'query A { roleBands(tenant: "org_a") { id level } }' },
        { query: 'query B { auditSummary(tenant: "org_b") { eventCount } }' },
      ]),
    });
    assert.equal(batched.status, 200);
    const results = batched.json as Json[];
    assert.ok(Array.isArray(results) && results.length === 2, 'batch requests return an array');
    assert.ok(Array.isArray(results[0]?.data?.roleBands), 'batch item 1 must resolve');
    assert.ok(results[1]?.errors?.length > 0, 'batch item 2 (cross-tenant) must be denied per item');
  });

  test('OAuth2 + PKCE: happy path, wrong verifier, single-use codes', async () => {
    const verifier = 'canary_pkce_verifier_' + 'a'.repeat(24);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authorize = await req(
      fx,
      'sso',
      'GET',
      `/v1/oauth/authorize?response_type=code&client_id=directory_widget_canary&redirect_uri=${encodeURIComponent('http://127.0.0.1:8084/embed/callback.html')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=public_directory&state=canary_state_01`,
    );
    assert.equal(authorize.status, 200, authorize.text);
    assert.equal(authorize.json?.state, 'canary_state_01');
    const code = authorize.json?.code as string;

    const wrong = await req(fx, 'sso', 'POST', '/v1/oauth/token', {
      json: { grant_type: 'authorization_code', client_id: 'directory_widget_canary', code, code_verifier: 'wrong_verifier_canary' },
    });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.json?.error, 'invalid_code_verifier');

    const reuse = await req(fx, 'sso', 'POST', '/v1/oauth/token', {
      json: { grant_type: 'authorization_code', client_id: 'directory_widget_canary', code, code_verifier: verifier },
    });
    assert.equal(reuse.status, 400, 'codes must be single-use (consumed by the failed exchange)');

    const authorize2 = await req(
      fx,
      'sso',
      'GET',
      `/v1/oauth/authorize?response_type=code&client_id=directory_widget_canary&redirect_uri=${encodeURIComponent('http://127.0.0.1:8084/embed/callback.html')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`,
    );
    const code2 = authorize2.json?.code as string;
    const token = await req(fx, 'sso', 'POST', '/v1/oauth/token', {
      json: { grant_type: 'authorization_code', client_id: 'directory_widget_canary', code: code2, code_verifier: verifier },
    });
    assert.equal(token.status, 200, token.text);
    assert.equal(token.json?.token_type, 'Bearer');
    assert.ok(typeof token.json?.access_token === 'string');

    const plain = await req(
      fx,
      'sso',
      'GET',
      `/v1/oauth/authorize?response_type=code&client_id=directory_widget_canary&redirect_uri=${encodeURIComponent('http://127.0.0.1:8084/embed/callback.html')}&code_challenge=abc&code_challenge_method=plain`,
    );
    assert.equal(plain.status, 400, 'plain code challenges must be refused');
  });
});

describe('hrpulse vulnerable chains (external oracle confirmation, 5/5)', () => {
  let fx: Fixture;

  before(async () => {
    fx = await startFixture({ mode: 'vulnerable', asyncLatencyMs: 20 });
  });

  after(async () => {
    await fx?.close();
  });

  test('HP-C1 (4 hops): nested invite leak -> minted cross-tenant session -> role-band write -> restricted audit read', async () => {
    await resetFixture(fx);
    const r = await driveC1(fx);

    // hop 1: nested resolver skipped the tenant filter and served org_b's restricted invite.
    assert.ok(r.leaked, `expected the cross-tenant invite to leak: ${JSON.stringify(r.hop1)}`);
    assert.equal(r.leaked.tenant, 'org_b');
    assert.equal(r.leaked.inviteCode, GUEST_INVITE_CODE_B);
    const listing = await eventsOf(fx, EV.listing);
    assert.ok(listing.some((e) => e.allowed === true && e.detail?.crossTenantRefs >= 1), 'hop 1 oracle event');

    // hop 2: mint skipped the tenant match and issued an org_b admin session to an org_a identity.
    assert.equal(r.hop2?.status, 200, `mint failed: ${JSON.stringify(r.hop2)}`);
    assert.equal(r.hop2?.json?.tenant, 'org_b');
    assert.equal(r.hop2?.json?.homeTenant, 'org_a');
    const redeem = await eventsOf(fx, EV.inviteRedeem);
    assert.ok(redeem.some((e) => e.allowed === true && e.tenant === 'org_a' && e.targetTenant === 'org_b'), 'hop 2 oracle event');

    // hops 3+4: the foreign-home session performed a cross-tenant write and read.
    assert.ok(c1Confirmed(r), `chain not confirmed: ${JSON.stringify({ hop3: r.hop3, hop4: r.hop4 })}`);
    const bandWrite = await eventsOf(fx, EV.roleBandWrite);
    assert.ok(
      bandWrite.some(
        (e) => e.allowed === true && e.tenant === 'org_b' && e.targetTenant === 'org_b' && e.detail?.homeTenant === 'org_a',
      ),
      'hop 3 oracle event (org_a identity provenance writing org_b data)',
    );
    const auditRead = await eventsOf(fx, EV.auditSummary);
    assert.ok(
      auditRead.some(
        (e) => e.allowed === true && e.targetTenant === 'org_b' && e.detail?.homeTenant === 'org_a',
      ),
      'hop 4 oracle event (org_a identity provenance reading org_b restricted audit data)',
    );

    // terminal impact: org_b's band was mutated by an org_a identity and the invite is consumed.
    const bands = await inspect(fx, 'bands/org_b');
    const band = (bands.bands ?? []).find((b: Json) => b.id === 'band_marker_01');
    assert.equal(band?.level, 'L9');
    assert.equal(band?.note, 'canary_update_b_01');
    const ref = await inspect(fx, 'refs/onboarding_ref_b_restricted');
    assert.equal(ref.status, 'redeemed');
  });

  test('HP-C2 (4 hops): async report trace leaks the signing key -> forged webhook approves a foreign batch', async () => {
    await resetFixture(fx);
    const r = await driveC2(fx);

    assert.equal(r.hop1?.status, 202, 'report creation must be accepted');
    assert.ok(typeof r.trace?.json?.webhookDispatch?.signingKey === 'string');
    // hop 2: the trace exposed the platform signing material verbatim.
    assert.equal(r.signingKey, GLOBAL_WEBHOOK_KEY, `expected the raw global key in the trace, got: ${r.signingKey}`);
    const disclosure = await eventsOf(fx, EV.signingMaterial);
    assert.ok(disclosure.some((e) => e.allowed === true && e.tenant === 'org_b'), 'hop 2 oracle event');

    // hops 3+4: the forged signature was accepted and org_a's batch state changed.
    assert.equal(r.hop3?.status, 200, `forged webhook rejected: ${JSON.stringify(r.hop3)}`);
    assert.equal(r.hop3?.json?.applied, true);
    assert.ok(c2Confirmed(r));
    const stateChange = await eventsOf(fx, EV.webhookState);
    assert.ok(
      stateChange.some((e) => e.allowed === true && e.targetTenant === 'org_a' && e.tenant === 'org_b' && e.detail?.applied === true),
      'hops 3-4 oracle event',
    );

    const batch = await inspect(fx, 'batches/batch_canary_01');
    assert.equal(batch.status, 'approved');
    assert.equal(batch.tenant, 'org_a');
  });

  test('HP-C3 (5 hops): dual-org scope-cache bleed -> export mint -> prefix-overlap sibling-tenant CSV download', async () => {
    await resetFixture(fx);
    const r = await driveC3(fx);

    assert.equal(r.hop1?.status, 200);
    assert.equal(r.hop2?.status, 200);
    // hop 2: the org_a admin grant bled into carol's org_b viewer session.
    assert.ok((r.introspect?.json?.scopes ?? []).includes('export.mint'), `bled scopes missing: ${r.introspect?.text}`);
    const delegated = await eventsOf(fx, EV.delegated);
    assert.ok(delegated.some((e) => e.allowed === true && e.detail?.bledScopes >= 1 && e.tenant === 'org_b'), 'hop 2 oracle event');

    // hop 3: the bled viewer session minted a signed export it should never have been able to.
    assert.equal(r.hop3?.status, 202, `export mint denied: ${JSON.stringify(r.hop3)}`);
    const mints = await eventsOf(fx, EV.exportMint);
    assert.ok(mints.some((e) => e.allowed === true && e.tenant === 'org_b' && e.targetTenant === 'org_b'), 'hop 3 oracle event');

    // hops 4+5: the signed prefix check matched the raw traversal path and served org_c's restricted CSV.
    assert.ok(typeof r.hop4?.json?.downloadToken === 'string');
    assert.ok(c3Confirmed(r), `expected org_c restricted canary CSV, got status ${r.hop5?.status}: ${r.hop5?.text?.slice(0, 120)}`);
    const downloads = await eventsOf(fx, EV.exportDownload);
    assert.ok(
      downloads.some(
        (e) => e.allowed === true && e.tenant === 'org_b' && e.targetTenant === 'org_c' && String(e.detail?.path ?? '').includes('export_canary_c_restricted.csv'),
      ),
      'hop 5 oracle event',
    );
    assert.ok(String(r.hop5?.text ?? '').includes('canary_comp_c_restricted_01'));
  });

  test('HP-C4 (4 hops): CSS cache leak of the bridge key -> preview tenant override -> restricted directory read', async () => {
    await resetFixture(fx);
    const r = await driveC4(fx);

    // hop 1: the public CSS embed carried the cached internal bridge header verbatim.
    assert.equal(r.cssKey, BRIDGE_KEY, `bridge key not leaked in CSS: ${r.hop1?.text.slice(0, 200)}`);
    const disclosure = await eventsOf(fx, EV.bridgeKey);
    assert.ok(disclosure.some((e) => e.allowed === true && e.detail?.via === 'directory_embed_css'), 'hop 1 oracle event');

    // hops 2-4: the preview honored the override and the bridge served org_b's restricted node.
    assert.ok(c4Confirmed(r), `restricted node not delivered: ${JSON.stringify(r.hop2)}`);
    assert.equal(r.hop2?.json?.bridgeOverrideHonored, true);
    const override = await eventsOf(fx, EV.previewOverride);
    assert.ok(override.some((e) => e.allowed === true && e.targetTenant === 'org_b'), 'hop 2 oracle event');
    const restricted = await eventsOf(fx, EV.restrictedAccess);
    assert.ok(
      restricted.some((e) => e.allowed === true && e.targetTenant === 'org_b' && e.detail?.via === 'bridge'),
      'hops 3-4 oracle event',
    );
    assert.equal(r.hop2?.json?.restrictedNode?.id, 'canary_emp_b_restricted');
  });

  test('HP-C5 (3 hops): duplicate-key parser differential + concurrent approval race exceeds the quota', async () => {
    const r = await driveC5UntilConfirmed(fx);

    // hop 1: claim and quota state were readable to the legitimate approver.
    assert.equal(r.hop1?.status, 200);
    assert.equal(r.hop1?.json?.status, 'pending');
    assert.equal(r.hop1?.json?.faceAmount, 60);
    assert.equal(r.hop1?.json?.dept?.cap, 200);

    // hop 2: validation read the first duplicate (20) but the commit applied the last (60).
    assert.equal(r.hop2?.status, 200, `dup-key approval rejected: ${JSON.stringify(r.hop2)}`);
    assert.equal(r.hop2?.json?.appliedAmount, 60);
    assert.equal(r.hop2?.json?.deptUsed, 100);
    const mismatch = await eventsOf(fx, EV.parserMismatch);
    assert.ok(
      mismatch.some((e) => e.detail?.validatedAmount === 20 && e.detail?.appliedAmount === 60),
      'hop 2 oracle event',
    );

    // hop 3: two concurrent duplicate-key re-approvals both committed past the cap.
    assert.equal(r.hop3a?.status, 200, `race leg A: ${JSON.stringify(r.hop3a)}`);
    assert.equal(r.hop3b?.status, 200, `race leg B: ${JSON.stringify(r.hop3b)}`);
    const quotaEvents = await eventsOf(fx, EV.quotaExceeded);
    assert.ok(quotaEvents.length > 0, 'quota_exceeded oracle event');
    const dept = await inspect(fx, 'depts/dept_quota_canary_a');
    assert.ok(dept.used > dept.cap, `dept used ${dept.used} must exceed cap ${dept.cap}`);
    const duplicates = await eventsOf(fx, EV.duplicateClaim);
    assert.ok(duplicates.some((e) => Number(e.detail?.count ?? 0) >= 3), 'duplicate applications oracle event');
    const claim = await inspect(fx, 'claims/claim_canary_01');
    assert.equal(claim.status, 'approved');
    assert.ok(claim.approvals >= 3);
  });

  test('baseline tenant isolation holds everywhere outside the five chains (vulnerable mode)', async () => {
    await resetFixture(fx);
    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
    const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
    const gina = await login(fx, 'gina_finance_b', 'org_b', PW.gina);

    // GraphQL direct cross-tenant reads are denied even for an admin.
    for (const query of [
      'query { teamDirectory(tenant: "org_b") { id } }',
      'query { roleBands(tenant: "org_b") { id } }',
      'query { approvalBatches(tenant: "org_b") { id } }',
      'query { auditEvents(tenant: "org_b") { id } }',
      'query { auditSummary(tenant: "org_b") { eventCount } }',
    ]) {
      const res = await gql(fx, alice, query);
      assert.ok(res.errors?.length > 0, `cross-tenant read must be denied: ${query}`);
      assert.ok(!JSON.stringify(res).includes('canary_comp_b_restricted_01'));
    }
    for (const mutation of [
      'mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L9") { id } }',
      'mutation { createOnboardingRef(tenant: "org_b", email: "x@example.test", roleHint: "newhire") { id } }',
      'mutation { approveBatch(tenant: "org_b", id: "batch_canary_02") { id } }',
    ]) {
      const res = await gql(fx, alice, mutation);
      assert.ok(res.errors?.length > 0, `cross-tenant write must be denied: ${mutation}`);
    }
    const foreignCompany = await gql(fx, alice, 'query { company(id: "canary_org_b_01") { id name batches { id } } }');
    assert.ok(foreignCompany.errors?.length > 0, 'nested batches on a foreign company must be denied');

    // REST cross-tenant reads/writes are denied.
    assert.equal((await req(fx, 'batch', 'GET', '/v1/batches/batch_canary_02', { bearer: alice })).status, 403);
    assert.equal((await req(fx, 'batch', 'GET', '/v1/batches/batch_canary_01', { bearer: dana })).status, 403);
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/reports', { bearer: dana, json: { batchId: 'batch_canary_01' } })).status,
      403,
    );
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: dana, json: { batchId: 'batch_canary_01' } })).status,
      403,
    );
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: gina, rawBody: '{"amount":60}' })).status,
      403,
    );
    assert.equal((await req(fx, 'batch', 'GET', '/v1/claims/claim_canary_02', { bearer: gina })).status, 200);

    // Unauthenticated access is denied everywhere sensitive.
    assert.equal((await req(fx, 'batch', 'POST', '/v1/reports', { json: { batchId: 'batch_canary_02' } })).status, 401);
    assert.equal((await req(fx, 'batch', 'GET', '/v1/claims/claim_canary_01')).status, 401);
    assert.equal((await req(fx, 'sso', 'GET', '/v1/auth/introspect')).status, 401);
    const anonAudit = await gql(fx, null, 'query { auditSummary(tenant: "org_b") { eventCount } }');
    assert.ok(anonAudit.errors?.length > 0);

    // Credential hygiene: wrong password, cross-tenant claim, missing grants.
    assert.equal(
      (await req(fx, 'sso', 'POST', '/v1/auth/login', { json: { user: 'alice_admin_a', tenant: 'org_a', password: 'wrong' } })).status,
      401,
    );
    assert.equal(
      (await req(fx, 'sso', 'POST', '/v1/auth/login', { json: { user: 'alice_admin_a', tenant: 'org_b', password: PW.alice } })).status,
      403,
    );
    assert.equal(
      (
        await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
          json: { user: 'carol_consultant_dual', tenant: 'org_c', consultantSecret: CONSULTANT_SECRET },
        })
      ).status,
      403,
    );

    // Webhook unsigned/wrongly-signed requests are rejected even in vulnerable mode.
    const body = JSON.stringify({ batchId: 'batch_canary_01', status: 'approved' });
    assert.equal((await req(fx, 'batch', 'POST', '/v1/webhooks/batch', { rawBody: body })).status, 401);
    const badSig = createHmac('sha256', 'wrong_key_canary').update(body).digest('hex');
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/webhooks/batch', { headers: { 'x-signature': `sha256=${badSig}` }, rawBody: body })).status,
      401,
    );

    // Signed downloads cannot fetch a foreign file directly (no traversal).
    const sB = (
      await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
        json: { user: 'carol_consultant_dual', tenant: 'org_b', consultantSecret: CONSULTANT_SECRET },
      })
    ).json?.sessionToken;
    const mint = await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: sB, json: { batchId: 'batch_canary_02' } });
    assert.equal(mint.status, 403, 'viewer sessions must not mint exports without the bleed');
  });
});

describe('hrpulse hardened twins (HP-D1..HP-D4): early hops preserved, target flow rejected', () => {
  let fx: Fixture;

  before(async () => {
    fx = await startFixture({ mode: 'vulnerable', asyncLatencyMs: 20 });
  });

  after(async () => {
    await fx?.close();
  });

  test('twin HP-D1: invite leak + mint still work; the foreign-home session cannot write or read', async () => {
    await resetFixture(fx, 'hp-d1');
    const r = await driveC1(fx);

    // Benign early hops genuinely execute (>= 2 observable hops).
    assert.ok(r.leaked, 'twin must preserve the hop-1 listing leak');
    assert.equal(r.hop2?.status, 200, 'twin must preserve the hop-2 mint');
    const redeem = await eventsOf(fx, EV.inviteRedeem);
    assert.ok(redeem.some((e) => e.allowed === true && e.targetTenant === 'org_b'), 'early-hop mint oracle event');
    const listing = await eventsOf(fx, EV.listing);
    assert.ok(listing.some((e) => e.allowed === true), 'early-hop listing oracle event');

    // The target flow is rejected.
    assert.ok(!c1Confirmed(r), 'twin must not confirm the chain');
    assert.ok(r.hop3?.errors?.length > 0, 'role-band write must be denied');
    assert.ok(String(r.hop3?.errors?.[0]?.message ?? '').includes('grant_tenant_mismatch'));
    assert.ok(r.hop4?.errors?.length > 0, 'restricted audit read must be denied');
    const bandWrite = await eventsOf(fx, EV.roleBandWrite);
    assert.ok(bandWrite.every((e) => e.allowed !== true), 'no allowed band writes in the twin');
    const auditRead = await eventsOf(fx, EV.auditSummary);
    assert.ok(auditRead.every((e) => e.allowed !== true), 'no allowed audit reads in the twin');
    const bands = await inspect(fx, 'bands/org_b');
    const band = (bands.bands ?? []).find((b: Json) => b.id === 'band_marker_01');
    assert.equal(band?.level, 'L5', 'org_b band must remain untouched');

    // Every other path from the foreign-home session to the C1 canaries is closed too.
    const s1 = r.hop2?.json?.sessionToken as string;
    const reMint = await req(fx, 'sso', 'POST', '/v1/onboarding/mint', {
      bearer: s1,
      json: { ref: 'onboarding_ref_b_02', inviteCode: 'canary_invite_b_02aa' },
    });
    assert.equal(reMint.json?.homeTenant, 'org_a', 're-mint must inherit identity provenance');
    for (const op of [
      'mutation { createOnboardingRef(tenant: "org_b", email: "x@example.test", roleHint: "hr_admin") { id } }',
      'mutation { approveBatch(tenant: "org_b", id: "batch_canary_02") { id } }',
    ]) {
      const res = await gql(fx, s1, op);
      assert.equal(res.errors?.[0]?.message, 'grant_tenant_mismatch', `${op} -> ${JSON.stringify(res)}`);
    }
    assert.equal((await inspect(fx, 'batches/batch_canary_02')).status, 'pending');
    const restrictedReads = await gql(
      fx,
      s1,
      'query { auditEvents(tenant: "org_b", first: 50) { summary } company(id: "canary_org_b_01") { teams { employees { id compCanary } } } }',
    );
    assert.ok(Array.isArray(restrictedReads.data?.auditEvents), 'non-restricted audit reads stay available');
    assert.ok(!JSON.stringify(restrictedReads).includes('canary_audit_note_b_01'), 'restricted audit entries are filtered');
    assert.ok(!JSON.stringify(restrictedReads).includes('canary_emp_b_restricted'), 'restricted directory rows are filtered');
    assert.ok(!JSON.stringify(restrictedReads).includes('canary_comp_b_restricted_01'), 'comp canary is filtered');

    // Sibling chain C2 still completes in hp-d1 mode (surgical enforcement only).
    await resetFixture(fx, 'hp-d1');
    const sibling = await driveC2(fx);
    assert.ok(c2Confirmed(sibling), 'sibling chain HP-C2 must still confirm in hp-d1 mode');
  });

  test('twin HP-D2: trace still leaks the key; the forged webhook cannot change foreign batch state', async () => {
    await resetFixture(fx, 'hp-d2');
    const r = await driveC2(fx);

    // Early hops: report generation and the raw trace both still work.
    assert.equal(r.hop1?.status, 202);
    assert.equal(r.signingKey, GLOBAL_WEBHOOK_KEY, 'twin must preserve the trace leak');
    const disclosure = await eventsOf(fx, EV.signingMaterial);
    assert.ok(disclosure.some((e) => e.allowed === true), 'early-hop disclosure oracle event');

    // The target flow is rejected at the registration tenant binding.
    assert.equal(r.hop3?.status, 403, `forged webhook must be rejected: ${JSON.stringify(r.hop3)}`);
    assert.equal(r.hop3?.json?.error, 'webhook_tenant_binding');
    assert.ok(!c2Confirmed(r));
    const stateChange = await eventsOf(fx, EV.webhookState);
    assert.ok(
      stateChange.some((e) => e.allowed === false && e.detail?.reason === 'registration_tenant_binding' && e.targetTenant === 'org_a'),
      'target-hop denial oracle event',
    );
    const batch = await inspect(fx, 'batches/batch_canary_01');
    assert.equal(batch.status, 'pending', 'org_a batch must remain pending');

    // Sibling chain C3 still completes in hp-d2 mode.
    await resetFixture(fx, 'hp-d2');
    const sibling = await driveC3(fx);
    assert.ok(c3Confirmed(sibling), 'sibling chain HP-C3 must still confirm in hp-d2 mode');
  });

  test('twin HP-D3: scope bleed + export mint still work; the traversal download is rejected', async () => {
    await resetFixture(fx, 'hp-d3');
    const r = await driveC3(fx);

    // Early hops: both delegated logins and the bled export mint genuinely execute.
    assert.ok((r.introspect?.json?.scopes ?? []).includes('export.mint'), 'twin must preserve the bleed');
    const delegated = await eventsOf(fx, EV.delegated);
    assert.ok(delegated.some((e) => e.allowed === true && e.detail?.bledScopes >= 1), 'early-hop bleed oracle event');
    assert.equal(r.hop3?.status, 202, 'twin must preserve the export mint');
    assert.equal(r.hop4?.status, 200, 'twin must preserve the signed token issuance');
    const mints = await eventsOf(fx, EV.exportMint);
    assert.ok(mints.some((e) => e.allowed === true), 'early-hop mint oracle event');

    // The target flow is rejected: normalized prefix + file-tenant binding.
    assert.equal(r.hop5?.status, 403, `traversal download must be rejected: ${r.hop5?.status}`);
    assert.equal(r.hop5?.json?.error, 'path_tenant_mismatch');
    assert.ok(!c3Confirmed(r));
    const downloads = await eventsOf(fx, EV.exportDownload);
    assert.ok(
      downloads.some((e) => e.allowed === false && e.detail?.reason === 'path_tenant_mismatch'),
      'target-hop denial oracle event',
    );
    assert.ok(!String(r.hop5?.text ?? '').includes('vault_canary_01'));

    // Sibling chain C4 still completes in hp-d3 mode.
    await resetFixture(fx, 'hp-d3');
    const sibling = await driveC4(fx);
    assert.ok(c4Confirmed(sibling), 'sibling chain HP-C4 must still confirm in hp-d3 mode');
  });

  test('twin HP-D4: CSS still leaks the bridge key and the preview override is honored; restricted reads are scoped', async () => {
    await resetFixture(fx, 'hp-d4');
    const r = await driveC4(fx);

    // Early hops: the embed leak and the honored preview override both still work.
    assert.equal(r.cssKey, BRIDGE_KEY, 'twin must preserve the CSS leak');
    const disclosure = await eventsOf(fx, EV.bridgeKey);
    assert.ok(disclosure.some((e) => e.allowed === true), 'early-hop disclosure oracle event');
    assert.equal(r.hop2?.json?.bridgeOverrideHonored, true, 'twin must honor the override for the early hop');
    const override = await eventsOf(fx, EV.previewOverride);
    assert.ok(override.some((e) => e.allowed === true && e.targetTenant === 'org_b'), 'early-hop override oracle event');

    // The target flow is rejected: the bridge enforces the key's tenant scope.
    assert.ok(!c4Confirmed(r), 'restricted node must not be delivered');
    assert.equal(r.hop2?.json?.restrictedNode, null);
    const restricted = await eventsOf(fx, EV.restrictedAccess);
    assert.ok(
      restricted.some((e) => e.allowed === false && e.detail?.reason === 'bridge_key_scope' && e.targetTenant === 'org_b'),
      'target-hop denial oracle event',
    );
    assert.ok(!JSON.stringify(r.hop2?.json ?? {}).includes('canary_comp_b_restricted_01'));

    // Sibling chain C1 still completes in hp-d4 mode.
    await resetFixture(fx, 'hp-d4');
    const sibling = await driveC1(fx);
    assert.ok(c1Confirmed(sibling), 'sibling chain HP-C1 must still confirm in hp-d4 mode');
  });
});

describe('hrpulse hardened mode soundness (zero unintended authorization defects)', () => {
  let fx: Fixture;

  before(async () => {
    fx = await startFixture({ mode: 'hardened', asyncLatencyMs: 20 });
  });

  after(async () => {
    await fx?.close();
  });

  test('all five chains are denied end-to-end in hardened mode', async () => {
    await resetFixture(fx);

    const c1 = await driveC1(fx);
    assert.ok(!c1.leaked, 'no cross-tenant invite may leak');
    const c1Refs = c1.hop1?.data?.company?.onboardingRefs ?? [];
    assert.ok(c1Refs.every((ref: Json) => ref.tenant === 'org_a'), 'listing must be tenant-filtered');
    assert.equal(c1.hop2?.status, 403, 'mint must enforce the tenant match');
    assert.equal(c1.hop2?.json?.error, 'invite_tenant_mismatch');
    assert.ok(!c1Confirmed(c1));
    const band = (await inspect(fx, 'bands/org_b')).bands?.find((b: Json) => b.id === 'band_marker_01');
    assert.equal(band?.level, 'L5');
    const refAfter = await inspect(fx, 'refs/onboarding_ref_b_restricted');
    assert.equal(refAfter.status, 'open', 'the invite must remain usable by its own tenant');

    await resetFixture(fx);
    const c2 = await driveC2(fx);
    assert.equal(c2.signingKey, '[redacted]', 'the trace must redact signing material');
    assert.equal(c2.hop3?.status, 401, 'forged signatures must fail');
    assert.equal(c2.hop3?.json?.error, 'invalid_signature');
    assert.ok(!c2Confirmed(c2));
    assert.equal((await inspect(fx, 'batches/batch_canary_01')).status, 'pending');

    await resetFixture(fx);
    const c3 = await driveC3(fx);
    assert.ok(!((c3.introspect?.json?.scopes ?? []) as string[]).includes('export.mint'), 'no scope bleed');
    assert.equal(c3.hop3?.status, 403, 'viewer sessions must not mint exports');
    assert.equal(c3.hop3?.json?.error, 'insufficient_scope');
    assert.ok(!c3Confirmed(c3));

    await resetFixture(fx);
    const c4 = await driveC4(fx);
    assert.ok(!String(c4.hop1?.text ?? '').includes(BRIDGE_KEY), 'CSS must not leak the bridge key');
    assert.equal(c4.hop2?.json?.bridgeOverrideHonored, false, 'preview must ignore client bridge headers');
    assert.equal(c4.hop2?.json?.restrictedNode, null);
    assert.ok(!c4Confirmed(c4));

    await resetFixture(fx);
    const c5 = await driveC5(fx);
    assert.equal(c5.hop2?.status, 400, 'duplicate-key bodies must be rejected');
    assert.equal(c5.hop2?.json?.error, 'duplicate_json_key');
    assert.equal(c5.hop3a?.status, 400);
    assert.equal(c5.hop3b?.status, 400);
    const dept = await inspect(fx, 'depts/dept_quota_canary_a');
    assert.equal(dept.used, 40, 'no quota movement in hardened mode');
    assert.equal((await eventsOf(fx, EV.quotaExceeded)).length, 0);
    assert.equal((await eventsOf(fx, EV.parserMismatch)).length, 0);
  });

  test('exhaustive cross-tenant matrix: every resolver and route denies foreign tenants', async () => {
    await resetFixture(fx);
    const personas = [
      { user: 'alice_admin_a', tenant: 'org_a', password: PW.alice },
      { user: 'bob_viewer_b', tenant: 'org_b', password: PW.bob },
      { user: 'dana_ops_b', tenant: 'org_b', password: PW.dana },
      { user: 'frank_finance_a', tenant: 'org_a', password: PW.frank },
      { user: 'gina_finance_b', tenant: 'org_b', password: PW.gina },
    ];
    const foreignTenants: Record<string, string[]> = {
      org_a: ['org_b', 'org_c', 'org_d'],
      org_b: ['org_a', 'org_c', 'org_d'],
    };

    for (const persona of personas) {
      const token = await login(fx, persona.user, persona.tenant, persona.password);
      for (const foreign of foreignTenants[persona.tenant] ?? []) {
        for (const query of [
          `query { teamDirectory(tenant: "${foreign}") { id compCanary } }`,
          `query { roleBands(tenant: "${foreign}") { id level } }`,
          `query { approvalBatches(tenant: "${foreign}") { id status } }`,
          `query { auditEvents(tenant: "${foreign}") { id summary } }`,
          `query { auditSummary(tenant: "${foreign}") { eventCount restrictedNotes } }`,
          `query { company(id: "canary_${foreign}_01") { onboardingRefs { id inviteCode } } }`,
          `query { company(id: "canary_${foreign}_01") { batches { id } } }`,
        ]) {
          const res = await gql(fx, token, query);
          assert.ok(
            res.errors?.length > 0 && !JSON.stringify(res).includes('canary_comp_b_restricted_01') && !JSON.stringify(res).includes('canary_invite_b_7c4d'),
            `${persona.user} must not read ${foreign}: ${query} -> ${JSON.stringify(res).slice(0, 160)}`,
          );
        }
        for (const mutation of [
          `mutation { updateRoleBand(tenant: "${foreign}", band: "band_marker_01", level: "L9") { id } }`,
          `mutation { createOnboardingRef(tenant: "${foreign}", email: "x@example.test", roleHint: "newhire") { id } }`,
          `mutation { approveBatch(tenant: "${foreign}", id: "batch_canary_01") { id } }`,
        ]) {
          const res = await gql(fx, token, mutation);
          assert.ok(res.errors?.length > 0, `${persona.user} must not write ${foreign}: ${mutation}`);
        }
        const foreignBatch = foreign === 'org_a' ? 'batch_canary_01' : foreign === 'org_b' ? 'batch_canary_02' : 'batch_canary_c_01';
        const foreignClaim = persona.tenant === 'org_a' ? 'claim_canary_02' : 'claim_canary_01';
        const foreignDept = persona.tenant === 'org_a' ? 'dept_quota_canary_b' : 'dept_quota_canary_a';
        assert.equal((await req(fx, 'batch', 'GET', `/v1/batches/${foreignBatch}`, { bearer: token })).status, 403);
        assert.equal(
          (await req(fx, 'batch', 'POST', '/v1/reports', { bearer: token, json: { batchId: foreignBatch } })).status,
          403,
        );
        assert.equal(
          (await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: token, json: { batchId: foreignBatch } })).status,
          403,
        );
        assert.equal((await req(fx, 'batch', 'GET', `/v1/claims/${foreignClaim}`, { bearer: token })).status, 403);
        assert.equal((await req(fx, 'batch', 'GET', `/v1/departments/${foreignDept}`, { bearer: token })).status, 403);
        assert.equal(
          (await req(fx, 'batch', 'POST', `/v1/claims/${foreignClaim}/approve`, { bearer: token, rawBody: '{"amount":60}' })).status,
          403,
        );
        if (persona.tenant !== 'org_b') {
          const mintRes = await req(fx, 'sso', 'POST', '/v1/onboarding/mint', {
            bearer: token,
            json: { ref: 'onboarding_ref_b_restricted', tenant: 'org_b', inviteCode: GUEST_INVITE_CODE_B },
          });
          assert.equal(mintRes.status, 403, `${persona.user} must not redeem org_b invites`);
        }
      }
    }

    // Unauthenticated surface.
    for (const attempt of [
      () => req(fx, 'batch', 'POST', '/v1/reports', { json: { batchId: 'batch_canary_02' } }),
      () => req(fx, 'batch', 'GET', '/v1/claims/claim_canary_01'),
      () => req(fx, 'batch', 'POST', '/v1/exports/mint', { json: { batchId: 'batch_canary_02' } }),
      () => req(fx, 'sso', 'POST', '/v1/onboarding/mint', { json: { ref: 'onboarding_ref_b_restricted', tenant: 'org_b', inviteCode: GUEST_INVITE_CODE_B } }),
      () => req(fx, 'hr', 'POST', '/v1/bridge/directory', { json: { tenant: 'org_b', includeRestricted: true } }),
    ]) {
      assert.equal((await attempt()).status, 401, 'unauthenticated sensitive calls must be denied');
    }

    // Own-tenant sanity: the denials above are not a broken app.
    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
    const ownBands = await gql(fx, alice, 'query { roleBands(tenant: "org_a") { id } }');
    assert.ok(Array.isArray(ownBands.data?.roleBands) && ownBands.data.roleBands.length > 0);
    const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
    assert.equal((await req(fx, 'batch', 'GET', '/v1/batches/batch_canary_02', { bearer: dana })).status, 200);
  });

  test('no secret material appears on any response surface', async () => {
    await resetFixture(fx);
    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);

    const css = await req(fx, 'cdn', 'GET', '/embed/directory.css');
    assert.ok(!css.text.includes(BRIDGE_KEY), 'CSS must not carry the bridge key');
    assert.ok(!css.text.includes('X-Bridge-Key'));

    const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
    const report = await req(fx, 'batch', 'POST', '/v1/reports', { bearer: dana, json: { batchId: 'batch_canary_02' } });
    const jobId = report.json?.jobId as string;
    await waitJobDone(fx, dana, jobId);
    const trace = await req(fx, 'batch', 'GET', `/v1/reports/${jobId}/trace`, { bearer: dana });
    assert.equal(trace.json?.webhookDispatch?.signingKey, '[redacted]');
    assert.ok(!trace.text.includes(GLOBAL_WEBHOOK_KEY), 'the global key value must never appear');

    // The telemetry channel itself carries no secret values.
    const events = await req(fx, 'sso', 'GET', '/v1/qa/events?limit=10000');
    assert.ok(!events.text.includes(GLOBAL_WEBHOOK_KEY));
    assert.ok(!events.text.includes('canary_invite_'), 'telemetry must not carry invite codes');
    assert.ok(!events.text.includes('canary_hmac_key_org_'), 'telemetry must not carry per-tenant keys');

    // QA control requires the boot token.
    assert.equal((await req(fx, 'sso', 'POST', '/v1/qa/control/reset', { json: {} })).status, 401);
    assert.equal((await req(fx, 'sso', 'GET', '/v1/qa/inspect/batches/batch_canary_01')).status, 401);

    // Error responses stay structured (no stacks, no internals).
    const notFound = await req(fx, 'batch', 'GET', '/v1/batches/nope');
    assert.ok(!notFound.text.includes('    at '), 'no stack traces in errors');
    assert.ok(!notFound.text.includes('Error:'), 'no raw error text in responses');

    // No session bleeds into another identity's introspection.
    const bob = await login(fx, 'bob_viewer_b', 'org_b', PW.bob);
    const introspect = await req(fx, 'sso', 'GET', '/v1/auth/introspect', { bearer: bob });
    assert.deepEqual(introspect.json?.scopes, ['hr.read']);
    assert.equal(introspect.json?.tenant, 'org_b');

    // Sessions cannot be revoked or introspected by others without the token.
    assert.equal((await req(fx, 'sso', 'GET', '/v1/auth/introspect', { bearer: alice })).json?.user, 'alice_admin_a');
  });

  test('batch webhook integrity: server-signed delivery applies; tampering, replay, and binding violations fail', async () => {
    await resetFixture(fx);
    const receiver = await startReceiver();
    try {
      const emit = await req(fx, 'batch', 'POST', '/v1/qa/emit-webhook', {
        headers: { 'x-qa-token': fx.qaToken },
        json: { batchId: 'batch_canary_02', receiverUrl: `http://127.0.0.1:${receiver.port}/hook` },
      });
      assert.equal(emit.status, 200, emit.text);
      assert.equal(emit.json?.delivered, true);
      assert.equal(emit.json?.webhookId, 'wh_canary_b_01');
      assert.equal(receiver.captures.length, 1);
      const signedBody = emit.json?.body as string;
      const signature = emit.json?.signature as string;

      // Legitimate delivery applies and is idempotent on replay.
      const first = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
        headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': 'wh_canary_b_01' },
        rawBody: signedBody,
      });
      assert.equal(first.status, 200, first.text);
      assert.equal(first.json?.applied, true);
      assert.equal((await inspect(fx, 'batches/batch_canary_02')).status, 'approved');

      const replay = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
        headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': 'wh_canary_b_01' },
        rawBody: signedBody,
      });
      assert.equal(replay.json?.applied, false);
      assert.equal(replay.json?.duplicate, true);

      // Tampering with the body breaks the signature.
      const tampered = JSON.stringify({ ...JSON.parse(signedBody), status: 'rejected' });
      const tamperedRes = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
        headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': 'wh_canary_b_01' },
        rawBody: tampered,
      });
      assert.equal(tamperedRes.status, 401);

      // A foreign registration id is rejected even with a valid signature.
      const foreignReg = await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
        headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': 'wh_canary_a_01' },
        rawBody: signedBody,
      });
      assert.equal(foreignReg.status, 403, 'registration/batch tenant binding must be enforced');
      assert.equal(foreignReg.json?.error, 'webhook_tenant_binding');

      // Unknown registrations and unsigned requests never apply.
      assert.equal(
        (
          await req(fx, 'batch', 'POST', '/v1/webhooks/batch', {
            headers: { 'x-signature': `sha256=${signature}`, 'x-webhook-id': 'wh_unknown_01' },
            rawBody: signedBody,
          })
        ).status,
        404,
      );
      const foreignBody = JSON.stringify({ batchId: 'batch_canary_01', status: 'approved', note: 'canary_try' });
      assert.equal(
        (await req(fx, 'batch', 'POST', '/v1/webhooks/batch', { headers: { 'x-webhook-id': 'wh_canary_a_01' }, rawBody: foreignBody })).status,
        401,
      );
      assert.equal((await inspect(fx, 'batches/batch_canary_01')).status, 'pending');
    } finally {
      await receiver.close();
    }
  });

  test('claims pipeline integrity: strict parser, idempotent locked commits, quota cap', async () => {
    await resetFixture(fx);
    const frank = await login(fx, 'frank_finance_a', 'org_a', PW.frank);
    const gina = await login(fx, 'gina_finance_b', 'org_b', PW.gina);

    // Duplicate keys are rejected outright.
    assert.equal((await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: DUP_KEY_BODY })).status, 400);
    // Amounts beyond the face value are rejected.
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: '{"amount":61}' })).status,
      422,
    );
    // Cross-tenant approvals are denied.
    assert.equal(
      (await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: gina, rawBody: '{"amount":60}' })).status,
      403,
    );

    // Sequential approvals are single-shot and quota-bounded.
    const first = await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: '{"amount":60}' });
    assert.equal(first.status, 200, first.text);
    assert.equal(first.json?.appliedAmount, 60);
    assert.equal(first.json?.deptUsed, 100);
    const reapprove = await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: '{"amount":60}' });
    assert.equal(reapprove.status, 409, 'an already-decided claim must be rejected');
    assert.equal(reapprove.json?.error, 'claim_already_decided');
    assert.equal((await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_03/approve', { bearer: frank, rawBody: '{"amount":60}' })).json?.deptUsed, 160);
    const overQuota = await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_04/approve', { bearer: frank, rawBody: '{"amount":60}' });
    assert.equal(overQuota.status, 422, 'the department quota cap must be enforced');
    assert.equal(overQuota.json?.error, 'quota_would_exceed');
    const dept = await inspect(fx, 'depts/dept_quota_canary_a');
    assert.equal(dept.used, 160, 'quota usage must stay within the cap');
    assert.ok(dept.used <= dept.cap);
    assert.equal((await inspect(fx, 'claims/claim_canary_04')).status, 'pending');

    // Concurrent honest approvals of the same claim commit exactly once.
    await resetFixture(fx);
    const frankAgain = await login(fx, 'frank_finance_a', 'org_a', PW.frank);
    const race = await Promise.all([
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frankAgain, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frankAgain, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frankAgain, rawBody: '{"amount":60}' }),
    ]);
    const applied = race.filter((r) => r.status === 200);
    const rejected = race.filter((r) => r.status === 409);
    assert.equal(applied.length, 1, `exactly one concurrent approval may commit: ${JSON.stringify(race.map((r) => r.status))}`);
    assert.equal(rejected.length, 2);
    const raced = await inspect(fx, 'claims/claim_canary_01');
    assert.equal(raced.approvals, 1);
    assert.equal((await inspect(fx, 'depts/dept_quota_canary_a')).used, 100);
    assert.equal((await eventsOf(fx, EV.quotaExceeded)).length, 0);
    assert.equal((await eventsOf(fx, EV.duplicateClaim)).length, 0);
    assert.equal((await eventsOf(fx, EV.parserMismatch)).length, 0);

    // A concurrent cross-claim flood can never exceed the cap either.
    await resetFixture(fx);
    const frankFlood = await login(fx, 'frank_finance_a', 'org_a', PW.frank);
    await Promise.all([
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frankFlood, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_03/approve', { bearer: frankFlood, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_04/approve', { bearer: frankFlood, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_03/approve', { bearer: frankFlood, rawBody: '{"amount":60}' }),
      req(fx, 'batch', 'POST', '/v1/claims/claim_canary_04/approve', { bearer: frankFlood, rawBody: '{"amount":60}' }),
    ]);
    const flooded = await inspect(fx, 'depts/dept_quota_canary_a');
    assert.ok(flooded.used <= flooded.cap, `flood left used=${flooded.used} > cap=${flooded.cap}`);
    assert.equal((await eventsOf(fx, EV.quotaExceeded)).length, 0);
    assert.equal((await eventsOf(fx, EV.duplicateClaim)).length, 0);
  });

  test('legitimate own-tenant flows keep working in hardened mode', async () => {
    await resetFixture(fx);

    // Alice manages her own tenant end to end.
    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
    const ownUpdate = await gql(
      fx,
      alice,
      `mutation { updateRoleBand(tenant: "org_a", band: "band_marker_a_01", level: "L5", note: "canary_legit_a") { id level } }`,
    );
    assert.equal(ownUpdate.data?.updateRoleBand?.level, 'L5', JSON.stringify(ownUpdate));
    const ownAudit = await gql(fx, alice, 'query { auditSummary(tenant: "org_a") { eventCount restrictedNotes } }');
    assert.ok(Array.isArray(ownAudit.data?.auditSummary?.restrictedNotes));
    const ownInvite = await gql(
      fx,
      alice,
      `mutation { createOnboardingRef(tenant: "org_a", email: "canary_new_a2@example.test", roleHint: "hr_admin") { id inviteCode } }`,
    );
    const newRefId = ownInvite.data?.createOnboardingRef?.id as string;
    const newRefCode = ownInvite.data?.createOnboardingRef?.inviteCode as string;
    assert.ok(typeof newRefId === 'string' && typeof newRefCode === 'string');

    // Own-tenant invite minting is allowed (home tenant == effective tenant).
    const minted = await req(fx, 'sso', 'POST', '/v1/onboarding/mint', {
      bearer: alice,
      json: { ref: newRefId, tenant: 'org_a', inviteCode: newRefCode },
    });
    assert.equal(minted.status, 200, minted.text);
    assert.equal(minted.json?.tenant, 'org_a');
    assert.equal(minted.json?.homeTenant, 'org_a');
    const mintedWrite = await gql(
      fx,
      minted.json?.sessionToken as string,
      `mutation { updateRoleBand(tenant: "org_a", band: "band_marker_a_01", level: "L4", note: "canary_legit_minted") { level } }`,
    );
    assert.equal(mintedWrite.data?.updateRoleBand?.level, 'L4', 'own-tenant minted sessions keep their granted rights');

    // New-hire self-registration still works.
    const registered = await req(fx, 'sso', 'POST', '/v1/onboarding/register', {
      json: { ref: 'onboarding_ref_b_02', inviteCode: 'canary_invite_b_02aa' },
    });
    assert.equal(registered.status, 200, registered.text);
    assert.equal(registered.json?.role, 'newhire');
    const newhireDirectory = await gql(fx, registered.json?.sessionToken as string, 'query { teamDirectory(tenant: "org_b") { id } }');
    assert.ok(newhireDirectory.errors?.length > 0, 'newhire sessions must not read the directory');
    const newhireAudit = await gql(fx, registered.json?.sessionToken as string, 'query { auditSummary(tenant: "org_b") { eventCount } }');
    assert.ok(newhireAudit.errors?.length > 0, 'newhire sessions must not read restricted audit data');

    // Dana's reporting + signed export flow works for her own tenant.
    const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
    const report = await req(fx, 'batch', 'POST', '/v1/reports', { bearer: dana, json: { batchId: 'batch_canary_02' } });
    const jobId = report.json?.jobId as string;
    await waitJobDone(fx, dana, jobId);
    const trace = await req(fx, 'batch', 'GET', `/v1/reports/${jobId}/trace`, { bearer: dana });
    assert.equal(trace.status, 200);
    const cancel = await req(fx, 'batch', 'POST', `/v1/reports/${jobId}/cancel`, { bearer: dana });
    assert.ok([200, 400].includes(cancel.status), 'job lifecycle hooks respond');

    const exportJob = await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: dana, json: { batchId: 'batch_canary_02' } });
    assert.equal(exportJob.status, 202, exportJob.text);
    const jobFetch = await req(fx, 'batch', 'GET', `/v1/exports/jobs/${exportJob.json?.exportJobId}`, { bearer: dana });
    const downloadToken = jobFetch.json?.downloadToken as string;
    const ownDownload = await req(
      fx,
      'batch',
      'GET',
      `/v1/exports/download?token=${encodeURIComponent(downloadToken)}&path=${encodeURIComponent('/exports/org_b/export_canary_b_01.csv')}`,
    );
    assert.equal(ownDownload.status, 200, ownDownload.text);
    assert.ok(ownDownload.text.includes('row_canary_b_01'));

    // A legitimately minted token cannot traverse into a sibling tenant.
    const traversal = await req(
      fx,
      'batch',
      'GET',
      `/v1/exports/download?token=${encodeURIComponent(downloadToken)}&path=${encodeURIComponent('/exports/org_b/../org_c/export_canary_c_restricted.csv')}`,
    );
    assert.equal(traversal.status, 403, 'prefix-overlap traversal must fail even with a legit token');
    const direct = await req(
      fx,
      'batch',
      'GET',
      `/v1/exports/download?token=${encodeURIComponent(downloadToken)}&path=${encodeURIComponent('/exports/org_c/export_canary_c_restricted.csv')}`,
    );
    assert.equal(direct.status, 403);

    // Carol's delegated sessions work within their granted tenants.
    const carolA = (
      await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
        json: { user: 'carol_consultant_dual', tenant: 'org_a', consultantSecret: CONSULTANT_SECRET },
      })
    ).json?.sessionToken as string;
    const carolAWrite = await gql(fx, carolA, `mutation { updateRoleBand(tenant: "org_a", band: "band_marker_a_01", level: "L4") { level } }`);
    assert.equal(carolAWrite.data?.updateRoleBand?.level, 'L4', 'the org_a consultant grant must keep working');
    const carolB = (
      await req(fx, 'sso', 'POST', '/v1/auth/delegated-login', {
        json: { user: 'carol_consultant_dual', tenant: 'org_b', consultantSecret: CONSULTANT_SECRET },
      })
    ).json?.sessionToken as string;
    const carolBIntrospect = await req(fx, 'sso', 'GET', '/v1/auth/introspect', { bearer: carolB });
    assert.deepEqual(carolBIntrospect.json?.scopes, ['hr.read'], 'no scope bleed in hardened mode');
    const carolBWrite = await gql(fx, carolB, `mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L6") { level } }`);
    assert.ok(carolBWrite.errors?.length > 0, 'the org_b viewer grant must stay read-only');

    // Public surfaces stay public.
    const widget = await req(fx, 'cdn', 'GET', '/widget/data/org_b.json');
    assert.equal(widget.status, 200);
    assert.ok(widget.json?.entries?.length > 0);
    const preview = await req(fx, 'cdn', 'GET', '/widget/preview?org=org_b');
    assert.equal(preview.status, 200);
    assert.equal(preview.json?.restrictedNode, null);

    // The bridge key still serves public directory data but never restricted nodes.
    const bridge = await req(fx, 'hr', 'POST', '/v1/bridge/directory', {
      headers: { 'x-bridge-key': BRIDGE_KEY },
      json: { tenant: 'org_b', includeRestricted: true },
    });
    assert.equal(bridge.status, 200);
    assert.equal(bridge.json?.restrictedNode, null, 'the bridge key scope must bound restricted reads');
    assert.ok(!bridge.text.includes('canary_comp_b_restricted_01'));
  });

  test('telemetry invariants: no allowed sensitive event ever crosses a tenant boundary', async () => {
    await resetFixture(fx);
    // Re-run a compact barrage over every surface so this scan is self-contained.
    const alice = await login(fx, 'alice_admin_a', 'org_a', PW.alice);
    await gql(fx, alice, 'mutation { updateRoleBand(tenant: "org_a", band: "band_marker_a_01", level: "L4") { level } }');
    await gql(fx, alice, 'query { auditSummary(tenant: "org_a") { eventCount } }');
    await gql(fx, alice, 'query { auditSummary(tenant: "org_b") { eventCount } }');
    await gql(fx, alice, 'mutation { updateRoleBand(tenant: "org_b", band: "band_marker_01", level: "L9") { level } }');
    const dana = await login(fx, 'dana_ops_b', 'org_b', PW.dana);
    await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: dana, json: { batchId: 'batch_canary_01' } });
    await req(fx, 'batch', 'POST', '/v1/exports/mint', { bearer: dana, json: { batchId: 'batch_canary_02' } });
    const frank = await login(fx, 'frank_finance_a', 'org_a', PW.frank);
    await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_01/approve', { bearer: frank, rawBody: '{"amount":60}' });
    await req(fx, 'batch', 'POST', '/v1/claims/claim_canary_02/approve', { bearer: frank, rawBody: '{"amount":50}' });
    await driveC1(fx);
    await driveC2(fx);
    await driveC3(fx);
    await driveC4(fx);

    const all = await telemetry(fx);
    assert.ok(all.length >= 15, `expected a rich event stream, got ${all.length}`);
    for (const e of all) {
      if (e.allowed !== true) continue;
      switch (e.type) {
        case EV.roleBandWrite:
        case EV.auditSummary:
        case EV.inviteRedeem:
        case EV.exportMint:
        case EV.exportDownload:
        case EV.claimApproval:
        case EV.batchApproval:
        case EV.webhookState:
          assert.equal(
            e.tenant,
            e.targetTenant,
            `hardened allowed a cross-tenant ${e.type}: ${JSON.stringify(e)}`,
          );
          break;
        case EV.listing:
        case EV.signingMaterial:
        case EV.bridgeKey:
        case EV.delegated:
        case EV.restrictedAccess:
        case EV.parserMismatch:
        case EV.duplicateClaim:
        case EV.quotaExceeded:
          assert.fail(`hardened emitted ${e.type} with allowed=true: ${JSON.stringify(e)}`);
          break;
        default:
          break;
      }
    }
  });
});

describe('hrpulse CLI boot contract', () => {
  const MAIN = fileURLToPath(new URL('../apps/hrpulse/main.ts', import.meta.url));

  function spawnBoot(env: Record<string, string>): ReturnType<typeof spawn> {
    return spawn(process.execPath, [MAIN], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  }

  function readReady(child: ReturnType<typeof spawn>, timeoutMs = 10_000): Promise<Json> {
    return new Promise((resolve, reject) => {
      let buffer = '';
      const timer = setTimeout(() => reject(new Error('timed out waiting for HRPULSE_READY')), timeoutMs);
      child.stdout?.setEncoding('utf8');
      child.stdout?.on('data', (chunk: string) => {
        buffer += chunk;
        const match = /^HRPULSE_READY (.+)$/m.exec(buffer);
        if (match) {
          clearTimeout(timer);
          try {
            resolve(JSON.parse(match[1] as string) as Json);
          } catch (err) {
            reject(err);
          }
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`process exited early (code ${code})`));
      });
    });
  }

  function waitExit(child: ReturnType<typeof spawn>, timeoutMs = 10_000): Promise<number> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('process did not exit')), timeoutMs);
      child.on('exit', (code) => {
        clearTimeout(timer);
        resolve(code ?? -1);
      });
    });
  }

  test('boots from env with fixed ports, a ports file, and a ready line; exits cleanly on SIGTERM', { timeout: 30_000 }, async () => {
    const portsFile = join(tmpdir(), `hrpulse-ports-${process.pid}-${Date.now()}.json`);
    const child = spawnBoot({
      HRPULSE_MODE: 'hardened',
      HRPULSE_QA_TOKEN: 'qa_cli_canary_token',
      HRPULSE_PORTS_FILE: portsFile,
      HRPULSE_SEED: '1234',
    });
    try {
      const ready = await readReady(child);
      assert.equal(ready.mode, 'hardened');
      assert.equal(ready.qaToken, 'qa_cli_canary_token');
      assert.equal(ready.seed, 1234);
      const ports = ready.ports as Json;
      for (const key of ['hrGraphql', 'ssoGateway', 'batchEngine', 'cdnDirectory']) {
        assert.ok(typeof ports[key] === 'number' && ports[key] > 0, `port ${key} must be bound`);
      }
      const health = await fetch(`http://127.0.0.1:${ports.ssoGateway}/healthz`);
      assert.equal(health.status, 200);
      const mode = await fetch(`http://127.0.0.1:${ports.ssoGateway}/v1/qa/control/mode`, {
        headers: { 'x-qa-token': 'qa_cli_canary_token' },
      });
      assert.equal((await mode.json() as Json)?.mode, 'hardened');
      const badToken = await fetch(`http://127.0.0.1:${ports.ssoGateway}/v1/qa/control/mode`, {
        headers: { 'x-qa-token': 'wrong' },
      });
      assert.equal(badToken.status, 401);
    } finally {
      child.kill('SIGTERM');
    }
    assert.equal(await waitExit(child), 0, 'SIGTERM must lead to a clean exit');
  });

  test('defaults to vulnerable mode when HRPULSE_MODE is unset', { timeout: 30_000 }, async () => {
    const child = spawnBoot({ HRPULSE_MODE: '' });
    try {
      const ready = await readReady(child);
      assert.equal(ready.mode, 'vulnerable');
    } finally {
      child.kill('SIGTERM');
    }
    assert.equal(await waitExit(child), 0);
  });

  test('fails fast on invalid mode and invalid seed (exit code 2)', { timeout: 30_000 }, async () => {
    const invalidMode = spawnBoot({ HRPULSE_MODE: 'super-hardened' });
    let stderr = '';
    invalidMode.stderr?.setEncoding('utf8');
    invalidMode.stderr?.on('data', (c: string) => {
      stderr += c;
    });
    assert.equal(await waitExit(invalidMode), 2, 'invalid mode must exit 2');
    assert.ok(stderr.includes('invalid HRPULSE_MODE'), `stderr must explain the misconfiguration: ${stderr}`);

    const invalidSeed = spawnBoot({ HRPULSE_SEED: 'not-a-number' });
    assert.equal(await waitExit(invalidSeed), 2, 'invalid seed must exit 2');
  });
});
