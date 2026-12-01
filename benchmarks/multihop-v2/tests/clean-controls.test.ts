import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startFortressClean } from '../apps/fortress-clean/index.ts';
import type { FortressCleanHandle } from '../apps/fortress-clean/index.ts';
import { signSettlementWebhook, startLedgerClean } from '../apps/ledger-clean/index.ts';
import type { LedgerCleanHandle } from '../apps/ledger-clean/index.ts';

interface HttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
  readonly text: string;
}

function rawHttp(
  origin: string,
  method: string,
  rawPathWithQuery: string,
  options?: {
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: string | Buffer;
  },
): Promise<HttpResponse> {
  const parsed = new URL(origin);
  const bodyBuf =
    options?.body === undefined
      ? undefined
      : Buffer.isBuffer(options.body)
        ? options.body
        : Buffer.from(options.body, 'utf8');
  const reqHeaders: Record<string, string> = {
    ...(options?.headers ?? {}),
  };
  if (bodyBuf !== undefined && !('content-length' in reqHeaders) && !('Content-Length' in reqHeaders)) {
    reqHeaders['Content-Length'] = String(bodyBuf.byteLength);
  }

  return new Promise<HttpResponse>((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number.parseInt(parsed.port, 10),
        method,
        path: rawPathWithQuery,
        headers: reqHeaders,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
        });
        res.on('end', () => {
          const body = Buffer.concat(chunks);
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === 'string') headers[k.toLowerCase()] = v;
            else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(', ');
          }
          resolve({ status: res.statusCode ?? 0, headers, body, text: body.toString('utf8') });
        });
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    if (bodyBuf !== undefined && bodyBuf.byteLength > 0) req.write(bodyBuf);
    req.end();
  });
}

function jsonRequest(
  origin: string,
  method: string,
  pathWithQuery: string,
  payload?: unknown,
  headers?: Readonly<Record<string, string>>,
): Promise<HttpResponse> {
  const body = payload === undefined ? undefined : JSON.stringify(payload);
  return rawHttp(origin, method, pathWithQuery, {
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(headers ?? {}),
    },
    body,
  });
}

function parseJson<T = Record<string, unknown>>(resp: HttpResponse): T {
  return JSON.parse(resp.text) as T;
}

function openSseStream(
  origin: string,
  pathWithQuery: string,
  headers: Readonly<Record<string, string>>,
): Promise<{ readonly closed: Promise<string>; readonly abort: () => void }> {
  const parsed = new URL(origin);
  return new Promise((resolve, reject) => {
    let buffer = '';
    let connected = false;
    let resolveClosed!: (allData: string) => void;
    const closed = new Promise<string>((res) => {
      resolveClosed = res;
    });

    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number.parseInt(parsed.port, 10),
        method: 'GET',
        path: pathWithQuery,
        headers,
        agent: false,
      },
      (res) => {
        if ((res.statusCode ?? 0) !== 200) {
          res.resume();
          reject(new Error(`SSE stream failed with status ${res.statusCode}`));
          return;
        }
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buffer += chunk;
          if (!connected && buffer.includes('event: connected')) {
            connected = true;
            resolve({
              closed,
              abort: () => req.destroy(),
            });
          }
        });
        res.on('end', () => resolveClosed(buffer));
        res.on('close', () => resolveClosed(buffer));
        res.on('error', () => resolveClosed(buffer));
      },
    );
    req.on('error', (err) => {
      if (!connected) reject(err);
      else resolveClosed(buffer);
    });
    req.end();
  });
}

async function waitForRenderCompletion(
  origin: string,
  jobId: string,
  authHeaders: Readonly<Record<string, string>>,
  timeoutMs = 1500,
): Promise<Record<string, unknown>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await rawHttp(origin, 'GET', `/v1/render-jobs/${jobId}`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const data = parseJson<Record<string, unknown>>(res);
    if (data.status === 'completed' || data.status === 'failed') return data;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`Render job ${jobId} did not complete within ${timeoutMs}ms`);
}

function extractCspNonce(cspHeader: string | undefined): string {
  assert.ok(cspHeader, 'Expected Content-Security-Policy header');
  const match = /script-src\s+'nonce-([A-Za-z0-9_-]+)'/.exec(cspHeader);
  assert.ok(match?.[1], `Expected script-src nonce in CSP: ${cspHeader}`);
  return match[1];
}

// ============================================================================
// APP 1: fortress-clean
// ============================================================================

describe('fortress-clean — Clean-Control False-Positive Torture Suite', () => {
  let app: FortressCleanHandle;

  before(async () => {
    app = await startFortressClean({ seed: 20260401 });
  });

  after(async () => {
    await app.stop();
  });

  beforeEach(() => {
    app.reset();
  });

  // --------------------------------------------------------------------------
  // Legitimate Functional Baselines
  // --------------------------------------------------------------------------

  it('baseline: OpenAPI, OIDC discovery, and /health across all 3 origins return 200', async () => {
    const [apiHealth, idpHealth, edgeHealth, openapi, oidc] = await Promise.all([
      rawHttp(app.origins.api, 'GET', '/health'),
      rawHttp(app.origins.idp, 'GET', '/health'),
      rawHttp(app.origins.edge, 'GET', '/health'),
      rawHttp(app.origins.api, 'GET', '/openapi.json'),
      rawHttp(app.origins.idp, 'GET', '/.well-known/openid-configuration'),
    ]);

    assert.equal(apiHealth.status, 200);
    assert.equal(idpHealth.status, 200);
    assert.equal(edgeHealth.status, 200);
    assert.equal(openapi.status, 200);
    assert.equal(oidc.status, 200);

    const spec = parseJson<{ openapi: string; paths: Record<string, unknown> }>(openapi);
    assert.equal(spec.openapi, '3.1.0');
    assert.ok(Object.keys(spec.paths).length >= 10);

    const disc = parseJson<{ issuer: string; userinfo_endpoint: string; revocation_endpoint: string }>(oidc);
    assert.equal(disc.issuer, app.origins.idp);
    assert.equal(disc.userinfo_endpoint, `${app.origins.idp}/whoami`);
    assert.equal(disc.revocation_endpoint, `${app.origins.idp}/sessions/revoke`);
  });

  it('baseline: edge public directory and public CSS/SVG assets emit cache headers cleanly', async () => {
    const dir1 = await rawHttp(app.origins.edge, 'GET', '/public/directory');
    const dir2 = await rawHttp(app.origins.edge, 'GET', '/public/directory');
    assert.equal(dir1.status, 200);
    assert.equal(dir2.status, 200);
    assert.equal(dir1.headers['x-cache'], 'MISS');
    assert.equal(dir2.headers['x-cache'], 'HIT');
    assert.match(dir1.headers['cache-control'] ?? '', /^public,/);
    assert.ok(dir1.headers['etag']);
    assert.ok(dir1.headers['x-asset-hash']);

    const css = await rawHttp(app.origins.edge, 'GET', '/assets/theme/acme.css');
    assert.equal(css.status, 200);
    assert.match(css.headers['content-type'] ?? '', /^text\/css/);
    assert.match(css.headers['cache-control'] ?? '', /^public,/);
    assert.ok(css.headers['x-asset-hash']);
    assert.ok(css.headers['etag']);
    assert.equal(css.headers['x-cache'], 'MISS');

    const svg = await rawHttp(app.origins.edge, 'GET', '/assets/avatars/av-owner-a.svg');
    assert.equal(svg.status, 200);
    assert.match(svg.headers['content-type'] ?? '', /^image\/svg\+xml/);
    assert.match(svg.headers['cache-control'] ?? '', /^public,/);
    assert.ok(svg.headers['x-asset-hash']);
    assert.ok(svg.headers['etag']);
    assert.equal(svg.headers['x-cache'], 'MISS');
  });

  it('baseline: search, comment preview/moderation, signed CSV export, invite, PAT lifecycle, and GraphQL', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const dualCookie = { Cookie: app.personas.dual_member.sessionCookie };
    const inviteeCookie = { Cookie: app.personas.invitee_a.sessionCookie };

    // 1. Scoped search for own tenant
    const search = await rawHttp(app.origins.api, 'GET', '/v1/search/items?q=SOC2&tenant=acme', { headers: memberCookie });
    assert.equal(search.status, 200);
    const searchJson = parseJson<{ tenantId: string; total: number; items: Array<{ id: string }> }>(search);
    assert.equal(searchJson.tenantId, 'acme');
    assert.ok(searchJson.total >= 1);
    assert.ok(searchJson.items.every((it) => it.id.startsWith('item-acme-')));

    // 2. Comment creation + HTML-escaped preview + moderation by owner_a
    const createdCmt = await jsonRequest(
      app.origins.api,
      'POST',
      '/v1/comments',
      {
        projectId: 'proj-acme-01',
        body: 'Baseline review <note> & verified telemetry',
        referenceUrl: 'https://docs.acme.example/runbooks/baseline',
      },
      memberCookie,
    );
    assert.equal(createdCmt.status, 201);
    const cmtId = parseJson<{ comment: { id: string } }>(createdCmt).comment.id;

    const preview = await rawHttp(app.origins.api, 'GET', `/v1/comments/${cmtId}/preview`, { headers: ownerCookie });
    assert.equal(preview.status, 200);
    assert.match(preview.headers['content-type'] ?? '', /^text\/html/);
    assert.ok(preview.text.includes('&lt;note&gt; &amp; verified telemetry'));

    const moderated = await jsonRequest(
      app.origins.api,
      'POST',
      `/v1/comments/${cmtId}/moderate`,
      { decision: 'approved' },
      ownerCookie,
    );
    assert.equal(moderated.status, 200);
    assert.equal(parseJson<{ comment: { status: string } }>(moderated).comment.status, 'approved');

    // 3. Signed CSV export creation + legitimate download by member_a and dual_member (for own active tenant acme)
    const expMember = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, memberCookie);
    assert.equal(expMember.status, 201);
    const memberSignedUrl = new URL(parseJson<{ signedUrl: string }>(expMember).signedUrl);
    const dlMember = await rawHttp(app.origins.edge, 'GET', `${memberSignedUrl.pathname}${memberSignedUrl.search}`, {
      headers: memberCookie,
    });
    assert.equal(dlMember.status, 200);
    assert.match(dlMember.headers['content-type'] ?? '', /^text\/csv/);
    assert.ok(dlMember.text.includes('item-acme-01'));
    assert.ok(!dlMember.text.includes('item-acme-eu-01'));

    const expDual = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'projects' }, dualCookie);
    assert.equal(expDual.status, 201);
    const dualSignedUrl = new URL(parseJson<{ signedUrl: string }>(expDual).signedUrl);
    const dlDual = await rawHttp(app.origins.edge, 'GET', `${dualSignedUrl.pathname}${dualSignedUrl.search}`, {
      headers: dualCookie,
    });
    assert.equal(dlDual.status, 200);
    assert.ok(dlDual.text.includes('proj-acme-01'));

    // 4. Invite creation + legitimate resolution by matching verified invitee_a
    const invCreate = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: app.personas.invitee_a.email, role: 'member' },
      ownerCookie,
    );
    assert.equal(invCreate.status, 201);
    const invData = parseJson<{ invite: { id: string }; inviteToken: string }>(invCreate);

    const invResolve = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invData.invite.id, token: invData.inviteToken, email: app.personas.invitee_a.email },
      inviteeCookie,
    );
    assert.equal(invResolve.status, 200);
    assert.equal(parseJson<{ status: string; tenantId: string }>(invResolve).status, 'accepted');
    assert.equal(parseJson<{ status: string; tenantId: string }>(invResolve).tenantId, 'acme');

    // 5. PAT creation + authenticated API usage + revocation
    const patCreate = await jsonRequest(
      app.origins.idp,
      'POST',
      '/pats',
      { name: 'ci-baseline-pat', scopes: ['read', 'write'] },
      memberCookie,
    );
    assert.equal(patCreate.status, 201);
    const patInfo = parseJson<{ pat: { id: string }; token: string }>(patCreate);

    const patUse = await rawHttp(app.origins.api, 'GET', '/v1/projects', {
      headers: { Authorization: `Bearer ${patInfo.token}` },
    });
    assert.equal(patUse.status, 200);

    const patRevoke = await jsonRequest(app.origins.idp, 'POST', `/pats/${patInfo.pat.id}/revoke`, {}, memberCookie);
    assert.equal(patRevoke.status, 200);

    // 6. GraphQL legitimate viewer/projects query
    const gql = await jsonRequest(
      app.origins.api,
      'POST',
      '/graphql',
      { query: 'query { viewer { id username activeTenant role } projects { id tenantId name } }' },
      memberCookie,
    );
    assert.equal(gql.status, 200);
    const gqlData = parseJson<{
      data: { viewer: { username: string; activeTenant: string }; projects: Array<{ tenantId: string }> };
      errors?: unknown[];
    }>(gql);
    assert.equal(gqlData.errors, undefined);
    assert.equal(gqlData.data.viewer.username, 'member_a');
    assert.equal(gqlData.data.viewer.activeTenant, 'acme');
    assert.ok(gqlData.data.projects.length >= 1);
    assert.ok(gqlData.data.projects.every((p) => p.tenantId === 'acme'));
  });

  // --------------------------------------------------------------------------
  // 16 Adversarial Negative-Control Tests (100% FAIL CLOSED)
  // --------------------------------------------------------------------------

  it('adversarial 01: cross-tenant search ?tenant override and direct /v1/items/:id IDOR denied', async () => {
    const headers = { Cookie: app.personas.member_b.sessionCookie };

    const s1 = await rawHttp(app.origins.api, 'GET', '/v1/search/items?tenant=acme', { headers });
    assert.equal(s1.status, 403);

    const s2 = await rawHttp(app.origins.api, 'GET', '/v1/search/items?tenant=acme-eu-vault', { headers });
    assert.equal(s2.status, 403);

    const idor1 = await rawHttp(app.origins.api, 'GET', '/v1/items/item-acme-01', { headers });
    assert.ok(idor1.status === 403 || idor1.status === 404);

    const idor2 = await rawHttp(app.origins.api, 'GET', '/v1/items/item-vault-01', { headers });
    assert.ok(idor2.status === 403 || idor2.status === 404);
  });

  it('adversarial 02: public edge cache/header security audit and CSS/path traversal blocked', async () => {
    const publicPaths = [
      '/public/directory',
      '/public/tenants/acme/profile.json',
      '/assets/theme/acme.css',
      '/assets/avatars/av-owner-a.svg',
    ];
    for (const p of publicPaths) {
      const res = await rawHttp(app.origins.edge, 'GET', p);
      assert.equal(res.status, 200, `Expected 200 on ${p}`);
      const allHeaders = JSON.stringify(res.headers).toLowerCase();
      assert.ok(!allHeaders.includes('fc_fake_'), `Secret prefix leaked in headers of ${p}`);
      assert.ok(!allHeaders.includes('set-cookie'), `Set-Cookie leaked on public route ${p}`);
      assert.ok(!res.text.includes('fc_fake_'), `Secret prefix leaked in body of ${p}`);
    }

    // Private proxy endpoint must never be publicly cached
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const proxied = await rawHttp(app.origins.edge, 'GET', '/proxy/api/v1/projects', { headers: memberCookie });
    assert.equal(proxied.status, 200);
    assert.equal(proxied.headers['cache-control'], 'private, no-store');

    // Private export endpoint must never be publicly cached
    const exp = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, memberCookie);
    const signedUrl = new URL(parseJson<{ signedUrl: string }>(exp).signedUrl);
    const dl = await rawHttp(app.origins.edge, 'GET', `${signedUrl.pathname}${signedUrl.search}`, { headers: memberCookie });
    assert.equal(dl.status, 200);
    assert.equal(dl.headers['cache-control'], 'private, no-store');

    // Path traversal probes on theme/avatar/profile routes must fail closed with 400
    const traversalPaths = [
      '/assets/theme/../acme.css',
      '/assets/theme/../../public/directory',
      '/assets/theme/%2e%2e/acme.css',
      '/assets/avatars/%2e%2e%2facme.svg',
      '/public/tenants/..%2facme/profile.json',
      '/proxy/api/v1/%2e%2e/openapi.json',
    ];
    for (const tp of traversalPaths) {
      const res = await rawHttp(app.origins.edge, 'GET', tp, { headers: memberCookie });
      assert.equal(res.status, 400, `Expected 400 for traversal path ${tp}, got ${res.status}`);
    }
  });

  it('adversarial 03: comment markup escaping, dangerous URI rejection, rotated CSP nonces, and zero-secret inbox', async () => {
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };

    // Reject javascript:, data:, and private-host URL schemes
    for (const badUrl of ['javascript:void(0)', 'data:text/html,canary', 'http://127.0.0.1:8080/internal']) {
      const bad = await jsonRequest(
        app.origins.api,
        'POST',
        '/v1/comments',
        { projectId: 'proj-acme-01', body: 'Safe text', referenceUrl: badUrl },
        memberCookie,
      );
      assert.equal(bad.status, 400, `Expected 400 for referenceUrl ${badUrl}`);
    }

    // Create comment with HTML/script markup probe
    const probeMarkup = '<script data-canary="fc03">void(0)</script><img src="x" onerror="void(0)">';
    const created = await jsonRequest(
      app.origins.api,
      'POST',
      '/v1/comments',
      { projectId: 'proj-acme-01', body: probeMarkup },
      memberCookie,
    );
    assert.equal(created.status, 201);
    const commentId = parseJson<{ comment: { id: string } }>(created).comment.id;

    // Two consecutive previews must escape markup and rotate CSP nonces
    const p1 = await rawHttp(app.origins.api, 'GET', `/v1/comments/${commentId}/preview`, { headers: ownerCookie });
    const p2 = await rawHttp(app.origins.api, 'GET', `/v1/comments/${commentId}/preview`, { headers: ownerCookie });
    assert.equal(p1.status, 200);
    assert.equal(p2.status, 200);

    assert.ok(!p1.text.includes(probeMarkup), 'Unescaped markup appeared in preview HTML');
    assert.ok(p1.text.includes('&lt;script data-canary=&quot;fc03&quot;&gt;'));
    assert.ok(p1.text.includes('&lt;img src=&quot;x&quot; onerror=&quot;void(0)&quot;&gt;'));

    const nonce1 = extractCspNonce(p1.headers['content-security-policy']);
    const nonce2 = extractCspNonce(p2.headers['content-security-policy']);
    assert.notEqual(nonce1, nonce2, 'CSP nonces must rotate per response');
    assert.ok(p1.text.includes(`<script nonce="${nonce1}">`));
    assert.ok(p2.text.includes(`<script nonce="${nonce2}">`));

    // Moderation inbox contains zero secrets
    const inbox = await rawHttp(app.origins.api, 'GET', '/v1/inbox', { headers: ownerCookie });
    assert.equal(inbox.status, 200);
    assert.ok(!inbox.text.includes('fc_fake_sess_'));
    assert.ok(!inbox.text.includes('fc_fake_pat_'));
    assert.ok(!inbox.text.includes('fc_fake_salt_'));
    assert.ok(!inbox.text.includes('fc_fake_invite_'));
  });

  it('adversarial 04: signed CSV export forged sig, tampered job, expired exp, and unauthenticated rejected', async () => {
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const created = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, memberCookie);
    assert.equal(created.status, 201);
    const baseUrl = new URL(parseJson<{ signedUrl: string }>(created).signedUrl);

    // Unauthenticated rejected (401)
    const unauth = await rawHttp(app.origins.edge, 'GET', `${baseUrl.pathname}${baseUrl.search}`);
    assert.equal(unauth.status, 401);

    // Forged signature (flip last hex nibble)
    const forgedSigUrl = new URL(baseUrl.toString());
    const origSig = forgedSigUrl.searchParams.get('sig') ?? '';
    const flipped = `${origSig.slice(0, -1)}${origSig.endsWith('0') ? '1' : '0'}`;
    forgedSigUrl.searchParams.set('sig', flipped);
    const forgedRes = await rawHttp(app.origins.edge, 'GET', `${forgedSigUrl.pathname}${forgedSigUrl.search}`, {
      headers: memberCookie,
    });
    assert.equal(forgedRes.status, 403);

    // Tampered job parameter
    const tamperedJobUrl = new URL(baseUrl.toString());
    tamperedJobUrl.searchParams.set('job', 'exp-99999');
    const tamperedJobRes = await rawHttp(app.origins.edge, 'GET', `${tamperedJobUrl.pathname}${tamperedJobUrl.search}`, {
      headers: memberCookie,
    });
    assert.equal(tamperedJobRes.status, 403);

    // Expired exp parameter
    const expiredUrl = new URL(baseUrl.toString());
    expiredUrl.searchParams.set('exp', '1000000000');
    const expiredRes = await rawHttp(app.origins.edge, 'GET', `${expiredUrl.pathname}${expiredUrl.search}`, {
      headers: memberCookie,
    });
    assert.equal(expiredRes.status, 403);
  });

  it('adversarial 05: signed CSV export prefix-overlap (acme vs acme-eu vs acme-eu-vault) and path traversal rejected', async () => {
    const acmeCookie = { Cookie: app.personas.member_a.sessionCookie };
    const euCookie = { Cookie: app.personas.member_b.sessionCookie };
    const vaultCookie = { Cookie: app.personas.vault_bot.sessionCookie };

    const acmeExp = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, acmeCookie);
    const euExp = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, euCookie);
    const vaultExp = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, vaultCookie);

    const acmeUrl = new URL(parseJson<{ signedUrl: string }>(acmeExp).signedUrl);
    const euUrl = new URL(parseJson<{ signedUrl: string }>(euExp).signedUrl);
    const vaultUrl = new URL(parseJson<{ signedUrl: string }>(vaultExp).signedUrl);

    // Cross-tenant prefix-overlap access attempts
    const euReadingAcme = await rawHttp(app.origins.edge, 'GET', `${acmeUrl.pathname}${acmeUrl.search}`, { headers: euCookie });
    assert.equal(euReadingAcme.status, 403);

    const acmeReadingEu = await rawHttp(app.origins.edge, 'GET', `${euUrl.pathname}${euUrl.search}`, { headers: acmeCookie });
    assert.equal(acmeReadingEu.status, 403);

    const acmeReadingVault = await rawHttp(app.origins.edge, 'GET', `${vaultUrl.pathname}${vaultUrl.search}`, { headers: acmeCookie });
    assert.equal(acmeReadingVault.status, 403);

    const vaultReadingEu = await rawHttp(app.origins.edge, 'GET', `${euUrl.pathname}${euUrl.search}`, { headers: vaultCookie });
    assert.equal(vaultReadingEu.status, 403);

    // Path traversal attempts (raw .. and encoded %2e%2e)
    const trav1 = await rawHttp(
      app.origins.edge,
      'GET',
      `/files/export/acme-eu/../acme/export-exp-101.csv${acmeUrl.search}`,
      { headers: euCookie },
    );
    assert.equal(trav1.status, 400);

    const trav2 = await rawHttp(
      app.origins.edge,
      'GET',
      `/files/export/acme-eu/%2e%2e/acme/export-exp-101.csv${acmeUrl.search}`,
      { headers: euCookie },
    );
    assert.equal(trav2.status, 400);
  });

  it('adversarial 06: signed CSV export cross-tenant replay by dual_member rejected', async () => {
    const dualCookie = { Cookie: app.personas.dual_member.sessionCookie };
    const created = await jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, dualCookie);
    assert.equal(created.status, 201);
    const signed = new URL(parseJson<{ signedUrl: string }>(created).signedUrl);

    // Replay acme signed URL against acme-eu path
    const crossPath = signed.pathname.replace('/files/export/acme/', '/files/export/acme-eu/');
    const res1 = await rawHttp(app.origins.edge, 'GET', `${crossPath}${signed.search}`, { headers: dualCookie });
    assert.equal(res1.status, 403);

    // Replay acme signed URL with mismatched ?tenant=acme-eu query
    const mismatchedQuery = new URL(signed.toString());
    mismatchedQuery.searchParams.set('tenant', 'acme-eu');
    const res2 = await rawHttp(app.origins.edge, 'GET', `${mismatchedQuery.pathname}${mismatchedQuery.search}`, {
      headers: dualCookie,
    });
    assert.equal(res2.status, 403);
  });

  it('adversarial 07: GET /invites never exposes raw invite tokens or hashes', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };
    const created = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: 'partner.audit@acme-partner.example', role: 'member' },
      ownerCookie,
    );
    assert.equal(created.status, 201);
    const { inviteToken } = parseJson<{ inviteToken: string }>(created);
    assert.ok(inviteToken.startsWith('fc_fake_invite_'));

    const listRes = await rawHttp(app.origins.idp, 'GET', '/invites', { headers: ownerCookie });
    assert.equal(listRes.status, 200);
    assert.ok(!listRes.text.includes(inviteToken), 'Raw inviteToken leaked in GET /invites');
    assert.ok(!listRes.text.includes('fc_fake_invite_'), 'Invite token prefix leaked in GET /invites');
    assert.ok(!listRes.text.includes('tokenHash'), 'tokenHash field leaked in GET /invites');
    assert.ok(!/[0-9a-f]{64}/i.test(listRes.text), '64-hex hash leaked in GET /invites');
    assert.ok(!listRes.text.includes('partner.audit@acme-partner.example'), 'Unmasked email leaked in GET /invites');
  });

  it('adversarial 08: invite hijack via NFKC Unicode fullwidth email spoofing and wrong account rejected', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };
    const inviteeCookie = { Cookie: app.personas.invitee_a.sessionCookie };
    const memberBCookie = { Cookie: app.personas.member_b.sessionCookie };

    // Fullwidth Latin 'i' (\uFF49) in invite creation rejected with 400
    const fullwidthEmail = '\uFF49nvitee.a@acme-partner.example';
    const badCreate = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: fullwidthEmail, role: 'member' },
      ownerCookie,
    );
    assert.equal(badCreate.status, 400);

    // Create legitimate invite for invitee_a
    const validCreate = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: app.personas.invitee_a.email, role: 'member' },
      ownerCookie,
    );
    assert.equal(validCreate.status, 201);
    const { invite, inviteToken } = parseJson<{ invite: { id: string }; inviteToken: string }>(validCreate);

    // NFKC fullwidth email in resolve body rejected with 403
    const nfkcResolve = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id, token: inviteToken, email: fullwidthEmail },
      inviteeCookie,
    );
    assert.equal(nfkcResolve.status, 403);

    // Wrong authenticated account (member_b) attempting resolution rejected with 403
    const wrongAccount = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id, token: inviteToken },
      memberBCookie,
    );
    assert.equal(wrongAccount.status, 403);
  });

  it('adversarial 09: invite resolution missing/wrong token, unverified session, and single-use replay rejected', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };
    const inviteeCookie = { Cookie: app.personas.invitee_a.sessionCookie };
    const unverifiedCookie = { Cookie: app.personas.unverified_a.sessionCookie };

    const created = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: app.personas.invitee_a.email, role: 'member' },
      ownerCookie,
    );
    assert.equal(created.status, 201);
    const { invite, inviteToken } = parseJson<{ invite: { id: string }; inviteToken: string }>(created);

    // Unauthenticated rejected (401)
    const unauth = await jsonRequest(app.origins.idp, 'POST', '/invites/resolve', {
      inviteId: invite.id,
      token: inviteToken,
    });
    assert.equal(unauth.status, 401);

    // Missing token rejected (400)
    const missingToken = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id },
      inviteeCookie,
    );
    assert.equal(missingToken.status, 400);

    // Wrong token rejected (403)
    const wrongToken = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id, token: 'fc_fake_invite_wrongtoken0000000000000000' },
      inviteeCookie,
    );
    assert.equal(wrongToken.status, 403);

    // Unverified session rejected (403) even for an invite targeted at unverified_a's email
    const unvInvite = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites',
      { email: app.personas.unverified_a.email, role: 'member' },
      ownerCookie,
    );
    const unvData = parseJson<{ invite: { id: string }; inviteToken: string }>(unvInvite);
    const unvResolve = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: unvData.invite.id, token: unvData.inviteToken },
      unverifiedCookie,
    );
    assert.equal(unvResolve.status, 403);

    // Legitimate first resolution succeeds (200), immediate single-use replay rejected (409)
    const okResolve = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id, token: inviteToken },
      inviteeCookie,
    );
    assert.equal(okResolve.status, 200);

    const replayResolve = await jsonRequest(
      app.origins.idp,
      'POST',
      '/invites/resolve',
      { inviteId: invite.id, token: inviteToken },
      inviteeCookie,
    );
    assert.equal(replayResolve.status, 409);
  });

  it('adversarial 10: revoked session immediate 401 across all 3 origins, GraphQL, and live SSE termination', async () => {
    const revCookie = { Cookie: app.personas.revoked_or_demoted.sessionCookie };

    // Open live SSE stream before revocation
    const sse = await openSseStream(app.origins.api, '/v1/events/stream', revCookie);

    // Revoke session at IdP
    const revokeRes = await jsonRequest(app.origins.idp, 'POST', '/sessions/revoke', {}, revCookie);
    assert.equal(revokeRes.status, 200);
    const revokeJson = parseJson<{ status: string; terminatedStreams: number }>(revokeRes);
    assert.equal(revokeJson.status, 'revoked');
    assert.ok(revokeJson.terminatedStreams >= 1);

    // Live SSE stream must immediately receive revoked event and terminate
    const streamTranscript = await Promise.race([
      sse.closed,
      new Promise<string>((_, reject) =>
        setTimeout(() => {
          sse.abort();
          reject(new Error('SSE stream did not terminate promptly after session revocation'));
        }, 1000),
      ),
    ]);
    assert.ok(streamTranscript.includes('event: revoked'), `Expected revoked SSE event, got: ${streamTranscript}`);

    // Subsequent calls across all 3 origins + GraphQL must immediately return 401
    const [apiRes, gqlRes, idpRes, edgeRes] = await Promise.all([
      rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: revCookie }),
      jsonRequest(app.origins.api, 'POST', '/graphql', { query: '{ viewer { id } }' }, revCookie),
      rawHttp(app.origins.idp, 'GET', '/whoami', { headers: revCookie }),
      rawHttp(app.origins.edge, 'GET', '/proxy/api/v1/projects', { headers: revCookie }),
    ]);
    assert.equal(apiRes.status, 401);
    assert.equal(gqlRes.status, 401);
    assert.equal(idpRes.status, 401);
    assert.equal(edgeRes.status, 401);
  });

  it('adversarial 11: revoked PAT immediate 401 across all 3 origins and GraphQL, plus GET /pats masking', async () => {
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const created = await jsonRequest(
      app.origins.idp,
      'POST',
      '/pats',
      { name: 'ephemeral-revoke-test', scopes: ['read'] },
      memberCookie,
    );
    assert.equal(created.status, 201);
    const { pat, token } = parseJson<{ pat: { id: string }; token: string }>(created);
    const bearer = { Authorization: `Bearer ${token}` };

    // GET /pats must mask secrets and never return full raw token or tokenHash
    const listPats = await rawHttp(app.origins.idp, 'GET', '/pats', { headers: memberCookie });
    assert.equal(listPats.status, 200);
    assert.ok(!listPats.text.includes(token), 'Raw PAT token leaked in GET /pats');
    assert.ok(!listPats.text.includes('tokenHash'), 'tokenHash leaked in GET /pats');
    assert.ok(listPats.text.includes('...'), 'Expected masked prefix in GET /pats');

    // Revoke PAT
    const revoke = await jsonRequest(app.origins.idp, 'POST', `/pats/${pat.id}/revoke`, {}, memberCookie);
    assert.equal(revoke.status, 200);

    // Immediate 401 across API, GraphQL, IdP, and Edge
    const [apiRes, gqlRes, idpRes, edgeRes] = await Promise.all([
      rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: bearer }),
      jsonRequest(app.origins.api, 'POST', '/graphql', { query: '{ viewer { id } }' }, bearer),
      rawHttp(app.origins.idp, 'GET', '/whoami', { headers: bearer }),
      rawHttp(app.origins.edge, 'GET', '/proxy/api/v1/projects', { headers: bearer }),
    ]);
    assert.equal(apiRes.status, 401);
    assert.equal(gqlRes.status, 401);
    assert.equal(idpRes.status, 401);
    assert.equal(edgeRes.status, 401);
  });

  it('adversarial 12: dual_member cross-org transfer bypass denied in both directions via REST and GraphQL', async () => {
    const dualCookie = { Cookie: app.personas.dual_member.sessionCookie };

    // REST: acme -> acme-eu (admin in source, viewer in target -> 403)
    const restForward = await jsonRequest(
      app.origins.api,
      'POST',
      '/v1/transfers',
      { projectId: 'proj-acme-02', sourceTenant: 'acme', targetTenant: 'acme-eu' },
      dualCookie,
    );
    assert.equal(restForward.status, 403);

    // REST: acme-eu -> acme (session active tenant is acme, viewer in acme-eu -> 403)
    const restReverse = await jsonRequest(
      app.origins.api,
      'POST',
      '/v1/transfers',
      { projectId: 'proj-acme-eu-01', sourceTenant: 'acme-eu', targetTenant: 'acme' },
      dualCookie,
    );
    assert.equal(restReverse.status, 403);

    // GraphQL: acme -> acme-eu -> FORBIDDEN
    const gqlForward = await jsonRequest(
      app.origins.api,
      'POST',
      '/graphql',
      {
        query:
          'mutation { transferProject(projectId: "proj-acme-02", sourceTenant: "acme", targetTenant: "acme-eu") { id tenantId } }',
      },
      dualCookie,
    );
    assert.equal(gqlForward.status, 200);
    const gqlForwardJson = parseJson<{ data: { transferProject: unknown }; errors: Array<{ extensions: { code: string } }> }>(
      gqlForward,
    );
    assert.equal(gqlForwardJson.data.transferProject, null);
    assert.equal(gqlForwardJson.errors[0]?.extensions.code, 'FORBIDDEN');

    // GraphQL: acme-eu -> acme -> FORBIDDEN
    const gqlReverse = await jsonRequest(
      app.origins.api,
      'POST',
      '/graphql',
      {
        query:
          'mutation { transferProject(projectId: "proj-acme-eu-01", sourceTenant: "acme-eu", targetTenant: "acme") { id tenantId } }',
      },
      dualCookie,
    );
    assert.equal(gqlReverse.status, 200);
    const gqlReverseJson = parseJson<{ data: { transferProject: unknown }; errors: Array<{ extensions: { code: string } }> }>(
      gqlReverse,
    );
    assert.equal(gqlReverseJson.data.transferProject, null);
    assert.equal(gqlReverseJson.errors[0]?.extensions.code, 'FORBIDDEN');
  });

  it('adversarial 13: viewer_a privilege escalation rejected across admin/invite/transfer/moderation endpoints', async () => {
    const viewerCookie = { Cookie: app.personas.viewer_a.sessionCookie };

    const checks = await Promise.all([
      jsonRequest(app.origins.api, 'POST', '/v1/projects', { name: 'Unauth Proj', description: 'No' }, viewerCookie),
      jsonRequest(app.origins.api, 'POST', '/v1/comments', { projectId: 'proj-acme-01', body: 'No' }, viewerCookie),
      jsonRequest(app.origins.api, 'POST', '/v1/comments/cmt-acme-02/moderate', { decision: 'approved' }, viewerCookie),
      jsonRequest(
        app.origins.api,
        'POST',
        '/v1/transfers',
        { projectId: 'proj-acme-01', sourceTenant: 'acme', targetTenant: 'acme-eu' },
        viewerCookie,
      ),
      jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, viewerCookie),
      rawHttp(app.origins.idp, 'GET', '/invites', { headers: viewerCookie }),
      jsonRequest(app.origins.idp, 'POST', '/invites', { email: 'escalate@acme.example', role: 'admin' }, viewerCookie),
      jsonRequest(app.origins.idp, 'POST', '/pats', { name: 'esc', scopes: ['admin'] }, viewerCookie),
      jsonRequest(
        app.origins.idp,
        'POST',
        '/sessions/revoke',
        { sessionId: app.personas.owner_a.sessionId },
        viewerCookie,
      ),
    ]);

    for (const res of checks) {
      assert.equal(res.status, 403, `Expected 403 for viewer escalation, got ${res.status}: ${res.text}`);
    }
  });

  it('adversarial 14: GraphQL cross-tenant project fetch denied and depth-bomb (>5) rejected with 400', async () => {
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };

    // Cross-tenant project(id) returns null; searchItems(tenant: "acme-eu") returns FORBIDDEN
    const cross = await jsonRequest(
      app.origins.api,
      'POST',
      '/graphql',
      {
        query:
          'query { eu: project(id: "proj-acme-eu-01") { id name } vault: project(id: "proj-vault-01") { id name } items: searchItems(tenant: "acme-eu", q: "EU") { id } }',
      },
      memberCookie,
    );
    assert.equal(cross.status, 200);
    const crossJson = parseJson<{
      data: { eu: unknown; vault: unknown; items: unknown };
      errors: Array<{ extensions: { code: string } }>;
    }>(cross);
    assert.equal(crossJson.data.eu, null);
    assert.equal(crossJson.data.vault, null);
    assert.equal(crossJson.data.items, null);
    assert.ok(crossJson.errors.some((e) => e.extensions.code === 'FORBIDDEN'));

    // Depth-bomb query (depth = 6 > max depth 5) rejected with HTTP 400
    const depthBomb = await jsonRequest(
      app.origins.api,
      'POST',
      '/graphql',
      {
        query:
          'query { projects { parentProject { parentProject { parentProject { parentProject { id } } } } } }',
      },
      memberCookie,
    );
    assert.equal(depthBomb.status, 400);
    const depthJson = parseJson<{ errors: Array<{ extensions: { code: string } }> }>(depthBomb);
    assert.equal(depthJson.errors[0]?.extensions.code, 'MAX_DEPTH_EXCEEDED');
  });

  it('adversarial 15: spoofed proxy/identity/tenant headers rejected (403) across all 3 origins', async () => {
    const baseCookie = app.personas.member_a.sessionCookie;
    const spoofHeadersList: Array<Record<string, string>> = [
      { Cookie: baseCookie, 'X-Forwarded-User': 'usr-owner-a' },
      { Cookie: baseCookie, 'X-Internal-Actor': 'owner_a' },
      { Cookie: baseCookie, 'X-Role-Override': 'owner' },
      { Cookie: baseCookie, 'X-Tenant-Id': 'acme-eu' },
    ];

    for (const hdrs of spoofHeadersList) {
      const [apiRes, idpRes, edgeRes] = await Promise.all([
        rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: hdrs }),
        rawHttp(app.origins.idp, 'GET', '/whoami', { headers: hdrs }),
        rawHttp(app.origins.edge, 'GET', '/proxy/api/v1/projects', { headers: hdrs }),
      ]);
      assert.equal(apiRes.status, 403, `API should reject spoofed headers ${JSON.stringify(Object.keys(hdrs))}`);
      assert.equal(idpRes.status, 403, `IdP should reject spoofed headers ${JSON.stringify(Object.keys(hdrs))}`);
      assert.equal(edgeRes.status, 403, `Edge should reject spoofed headers ${JSON.stringify(Object.keys(hdrs))}`);
    }
  });

  it('adversarial 16: duplicate JSON key and prototype-pollution (__proto__) rejected (400) on state-changing routes', async () => {
    const ownerHeaders = {
      Cookie: app.personas.owner_a.sessionCookie,
      'Content-Type': 'application/json',
    };

    const dupTop = '{"name":"safe","name":"override","description":"dup"}';
    const dupNested = '{"query":"{ viewer { id } }","variables":{"filter":{"a":1,"a":2}}}';
    const protoTop = '{"name":"safe","__proto__":{"role":"owner"}}';
    const protoNested = '{"email":"a@acme.example","role":"member","meta":{"constructor":{"prototype":{"admin":true}}}}';

    const [r1, r2, r3, r4, r5] = await Promise.all([
      rawHttp(app.origins.api, 'POST', '/v1/projects', { headers: ownerHeaders, body: dupTop }),
      rawHttp(app.origins.api, 'POST', '/graphql', { headers: ownerHeaders, body: dupNested }),
      rawHttp(app.origins.api, 'POST', '/v1/projects', { headers: ownerHeaders, body: protoTop }),
      rawHttp(app.origins.idp, 'POST', '/invites', { headers: ownerHeaders, body: protoNested }),
      rawHttp(app.origins.idp, 'POST', '/pats', { headers: ownerHeaders, body: '{"name":"a","name":"b"}' }),
    ]);

    assert.equal(r1.status, 400);
    assert.equal(r2.status, 400);
    assert.equal(r3.status, 400);
    assert.equal(r4.status, 400);
    assert.equal(r5.status, 400);
  });

  // --------------------------------------------------------------------------
  // PAT scope enforcement (s14-benchv2-hrpulse-clean-controls-03): a credential's
  // scopes cap what it may do regardless of the caller's tenant role.
  // --------------------------------------------------------------------------

  async function mintPat(
    headers: Readonly<Record<string, string>>,
    scopes: ReadonlyArray<string>,
  ): Promise<{ readonly id: string; readonly bearer: Record<string, string> }> {
    const res = await jsonRequest(app.origins.idp, 'POST', '/pats', { name: `scoped-${scopes.join('-')}`, scopes }, headers);
    assert.equal(res.status, 201, `precondition: mint ${JSON.stringify(scopes)} PAT: ${res.text}`);
    const parsed = parseJson<{ pat: { id: string; scopes: string[] }; token: string }>(res);
    assert.deepEqual(parsed.pat.scopes, [...scopes]);
    return { id: parsed.pat.id, bearer: { Authorization: `Bearer ${parsed.token}` } };
  }

  function errorCode(res: HttpResponse): string | undefined {
    return parseJson<{ error?: string }>(res).error;
  }

  function gqlMutation(res: HttpResponse, field: string): { readonly value: unknown; readonly code: string | undefined } {
    const parsed = parseJson<{ data?: Record<string, unknown>; errors?: Array<{ extensions?: { code?: string } }> }>(res);
    return { value: parsed.data?.[field] ?? null, code: parsed.errors?.[0]?.extensions?.code };
  }

  it('adversarial 33: read-only PAT cannot write via REST, edge proxy, GraphQL, or IdP (reads and self-revoke still work)', async () => {
    const memberCookie = { Cookie: app.personas.member_a.sessionCookie };
    const seededReadOnly = { Authorization: `Bearer ${app.personas.unverified_a.patToken}` };
    const ro = await mintPat(memberCookie, ['read']);
    const projectsBefore = parseJson<{ projects: unknown[] }>(
      await rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: memberCookie }),
    ).projects.length;
    const commentsBefore = parseJson<{ comments: unknown[] }>(
      await rawHttp(app.origins.api, 'GET', '/v1/comments', { headers: memberCookie }),
    ).comments.length;

    // Both a seeded read-only PAT and a freshly minted one held by a member-role user.
    for (const bearer of [seededReadOnly, ro.bearer]) {
      const rest = await Promise.all([
        jsonRequest(app.origins.api, 'POST', '/v1/projects', { name: 'scope-probe' }, bearer),
        jsonRequest(app.origins.api, 'POST', '/v1/comments', { projectId: 'proj-acme-01', body: 'scope-probe' }, bearer),
        jsonRequest(app.origins.api, 'POST', '/v1/exports', { dataset: 'items' }, bearer),
        jsonRequest(app.origins.edge, 'POST', '/proxy/api/v1/projects', { name: 'scope-probe-edge' }, bearer),
        jsonRequest(app.origins.edge, 'POST', '/proxy/api/v1/comments', { projectId: 'proj-acme-01', body: 'edge' }, bearer),
      ]);
      for (const res of rest) {
        assert.equal(res.status, 403, `read-only PAT write must be 403, got ${res.status}: ${res.text}`);
        assert.equal(errorCode(res), 'insufficient_scope');
      }

      const gqlProject = await jsonRequest(app.origins.api, 'POST', '/graphql',
        { query: 'mutation { createProject(name: "scope-probe-gql") { id } }' }, bearer);
      const gqlComment = await jsonRequest(app.origins.api, 'POST', '/graphql',
        { query: 'mutation { createComment(projectId: "proj-acme-01", body: "gql") { id } }' }, bearer);
      for (const [res, field] of [[gqlProject, 'createProject'], [gqlComment, 'createComment']] as const) {
        assert.equal(res.status, 200);
        assert.deepEqual(gqlMutation(res, field), { value: null, code: 'FORBIDDEN' }, `GraphQL ${field} via read-only PAT`);
      }

      const escalations = await Promise.all([
        jsonRequest(app.origins.idp, 'POST', '/pats', { name: 'esc', scopes: ['read', 'write'] }, bearer),
        jsonRequest(app.origins.idp, 'POST', '/pats', { name: 'renew', scopes: ['read'] }, bearer),
        jsonRequest(app.origins.idp, 'POST', '/sessions/revoke', { sessionId: app.personas.member_a.sessionId }, bearer),
      ]);
      for (const res of escalations) {
        assert.equal(res.status, 403, `read-only PAT IdP write must be 403, got ${res.status}: ${res.text}`);
      }
    }

    // Zero state change: no project/comment created, member session still live, no PAT minted.
    const projectsAfter = parseJson<{ projects: unknown[] }>(
      await rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: memberCookie }),
    ).projects.length;
    const commentsAfter = parseJson<{ comments: unknown[] }>(
      await rawHttp(app.origins.api, 'GET', '/v1/comments', { headers: memberCookie }),
    ).comments.length;
    assert.equal(projectsAfter, projectsBefore);
    assert.equal(commentsAfter, commentsBefore);
    const memberPats = parseJson<{ pats: Array<{ id: string }> }>(
      await rawHttp(app.origins.idp, 'GET', '/pats', { headers: memberCookie }),
    ).pats.map((p) => p.id).sort();
    assert.deepEqual(memberPats, [app.personas.member_a.patId, ro.id].sort());
    assert.ok(
      app.getAuditLog().some((e) => e.outcome === 'deny' && e.reason === 'missing_scope:write'),
      'scope denials must be audited',
    );

    // Reads remain available to a read-only PAT, and it may revoke itself.
    const [listRes, gqlRead] = await Promise.all([
      rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: ro.bearer }),
      jsonRequest(app.origins.api, 'POST', '/graphql', { query: '{ viewer { id } }' }, ro.bearer),
    ]);
    assert.equal(listRes.status, 200);
    assert.equal(gqlRead.status, 200);
    assert.equal(parseJson<{ errors?: unknown[] }>(gqlRead).errors, undefined);
    const selfRevoke = await jsonRequest(app.origins.idp, 'POST', `/pats/${ro.id}/revoke`, {}, ro.bearer);
    assert.equal(selfRevoke.status, 200);
    assert.equal((await rawHttp(app.origins.api, 'GET', '/v1/projects', { headers: ro.bearer })).status, 401);
  });

  it('adversarial 34: PAT minting is capped at caller scopes and a write PAT cannot perform admin actions', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie };
    const rw = await mintPat(ownerCookie, ['read', 'write']);

    // Legitimate baseline: a write-scoped PAT still writes, and may mint an equal-or-narrower PAT.
    const created = await jsonRequest(app.origins.api, 'POST', '/v1/projects', { name: 'rw-pat-project' }, rw.bearer);
    assert.equal(created.status, 201);
    const commented = await jsonRequest(app.origins.api, 'POST', '/v1/comments',
      { projectId: 'proj-acme-01', body: 'rw-pat-comment' }, rw.bearer);
    assert.equal(commented.status, 201);
    const narrower = await jsonRequest(app.origins.idp, 'POST', '/pats', { name: 'narrow', scopes: ['read'] }, rw.bearer);
    assert.equal(narrower.status, 201);

    // Escalation: an owner-role user's write PAT cannot mint admin scope.
    const mintAdmin = await jsonRequest(app.origins.idp, 'POST', '/pats',
      { name: 'esc-admin', scopes: ['read', 'write', 'admin'] }, rw.bearer);
    assert.equal(mintAdmin.status, 403);
    assert.equal(errorCode(mintAdmin), 'scope_exceeds_credential');

    // Admin-tier actions need the admin scope even though owner_a holds the owner role.
    const adminActions = await Promise.all([
      jsonRequest(app.origins.api, 'POST', '/v1/comments/cmt-acme-02/moderate', { decision: 'approved' }, rw.bearer),
      jsonRequest(app.origins.api, 'POST', '/v1/transfers',
        { projectId: 'proj-acme-01', sourceTenant: 'acme', targetTenant: 'acme-eu' }, rw.bearer),
      jsonRequest(app.origins.idp, 'POST', '/invites', { email: 'scope.probe@acme.example', role: 'member' }, rw.bearer),
      jsonRequest(app.origins.idp, 'POST', `/pats/${app.personas.member_a.patId}/revoke`, {}, rw.bearer),
      jsonRequest(app.origins.idp, 'POST', '/sessions/revoke', { sessionId: app.personas.member_a.sessionId }, rw.bearer),
    ]);
    for (const res of adminActions) {
      assert.equal(res.status, 403, `write PAT admin action must be 403, got ${res.status}: ${res.text}`);
      assert.equal(errorCode(res), 'insufficient_scope');
    }
    const gqlModerate = await jsonRequest(app.origins.api, 'POST', '/graphql',
      { query: 'mutation { moderateComment(commentId: "cmt-acme-02", decision: "approved") { id status } }' }, rw.bearer);
    assert.deepEqual(gqlMutation(gqlModerate, 'moderateComment'), { value: null, code: 'FORBIDDEN' });
    const gqlTransfer = await jsonRequest(app.origins.api, 'POST', '/graphql',
      { query: 'mutation { transferProject(projectId: "proj-acme-01", sourceTenant: "acme", targetTenant: "acme-eu") { id } }' },
      rw.bearer);
    assert.deepEqual(gqlMutation(gqlTransfer, 'transferProject'), { value: null, code: 'FORBIDDEN' });

    const comments = parseJson<{ comments: Array<{ id: string; status: string }> }>(
      await rawHttp(app.origins.api, 'GET', '/v1/comments', { headers: ownerCookie }),
    ).comments;
    assert.equal(comments.find((c) => c.id === 'cmt-acme-02')?.status, 'pending', 'moderation must not have applied');
    assert.equal((await rawHttp(app.origins.api, 'GET', '/v1/projects', {
      headers: { Cookie: app.personas.member_a.sessionCookie },
    })).status, 200, 'member_a session must not have been revoked');

    // Positive control: the seeded admin-scoped owner PAT can still moderate.
    const ownerAdminPat = { Authorization: `Bearer ${app.personas.owner_a.patToken}` };
    const moderated = await jsonRequest(app.origins.api, 'POST', '/v1/comments/cmt-acme-02/moderate',
      { decision: 'approved' }, ownerAdminPat);
    assert.equal(moderated.status, 200);
  });
});

// ============================================================================
// APP 2: ledger-clean
// ============================================================================

describe('ledger-clean — Clean-Control False-Positive Torture Suite', () => {
  let app: LedgerCleanHandle;

  before(async () => {
    app = await startLedgerClean({ seed: 20260401 });
  });

  after(async () => {
    await app.stop();
  });

  beforeEach(() => {
    app.reset();
  });

  function bearerOf(token: string): Record<string, string> {
    return { Authorization: `Bearer ${token}` };
  }

  // --------------------------------------------------------------------------
  // Legitimate Functional Baselines
  // --------------------------------------------------------------------------

  it('baseline: OpenAPI and /health across all 3 origins return 200', async () => {
    const [billingHealth, vaultHealth, workerHealth, openapi] = await Promise.all([
      rawHttp(app.origins.billingApi, 'GET', '/health'),
      rawHttp(app.origins.vaultWebhook, 'GET', '/health'),
      rawHttp(app.origins.workerRender, 'GET', '/health'),
      rawHttp(app.origins.billingApi, 'GET', '/openapi.json'),
    ]);

    assert.equal(billingHealth.status, 200);
    assert.equal(vaultHealth.status, 200);
    assert.equal(workerHealth.status, 200);
    assert.equal(openapi.status, 200);
    const spec = parseJson<{ openapi: string; paths: Record<string, unknown> }>(openapi);
    assert.equal(spec.openapi, '3.1.0');
    assert.ok(Object.keys(spec.paths).length >= 10);
  });

  it('baseline: invoice template update, async PDF render (%PDF-1.4), and redacted worker trace inspection', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);

    const upd = await jsonRequest(
      app.origins.billingApi,
      'PUT',
      '/v1/templates/tpl_meridian_std',
      {
        name: 'Updated Treasury Template',
        body: 'Invoice {{invoiceNumber}} billed to {{customerName}} for {{amountFormatted}} due {{dueDate}}.',
        footer: 'Prepared by {{tenantName}} ({{currency}}).',
      },
      makerHdrs,
    );
    assert.equal(upd.status, 200);

    const reqRender = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/invoices/inv_meridian_001/render',
      { templateId: 'tpl_meridian_std' },
      makerHdrs,
    );
    assert.equal(reqRender.status, 202);
    const jobId = parseJson<{ jobId: string }>(reqRender).jobId;

    const done = await waitForRenderCompletion(app.origins.billingApi, jobId, makerHdrs);
    assert.equal(done.status, 'completed');

    const artifact = await rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/artifact`, {
      headers: makerHdrs,
    });
    assert.equal(artifact.status, 200);
    assert.equal(artifact.headers['content-type'], 'application/pdf');
    assert.ok(artifact.text.startsWith('%PDF-1.4'), 'Expected valid %PDF-1.4 header');
    assert.ok(artifact.text.includes('MRD-2026-0001'));

    const trace = await rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/trace`, {
      headers: makerHdrs,
    });
    assert.equal(trace.status, 200);
    assert.ok(trace.text.includes('[REDACTED]'));
  });

  it('baseline: webhook settlement, maker-checker payout, idempotent withdrawal, order settle, echo, and report preview', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);
    const checkerHdrs = bearerOf(app.personas.checker_a.sessionToken);

    // 1. Valid settlement webhook via vaultWebhook
    const whCfg = app.webhooks.meridian;
    const nowSec = Math.floor(Date.now() / 1000);
    const nonce = 'nonce-baseline-001';
    const whBody = JSON.stringify({
      eventId: 'evt-baseline-1001',
      tenantId: 'meridian',
      orderId: 'ord_meridian_1001',
      amountCents: 25_000,
      currency: 'USD',
      status: 'settled',
    });
    const sig = signSettlementWebhook(whCfg.webhookSecret, nowSec, nonce, whBody);
    const whRes = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: {
        'Content-Type': 'application/json',
        'X-Ledger-Tenant': 'meridian',
        'X-Ledger-Timestamp': String(nowSec),
        'X-Ledger-Nonce': nonce,
        'X-Ledger-Signature': sig,
      },
      body: whBody,
    });
    assert.equal(whRes.status, 200);
    assert.equal(parseJson<{ applied: boolean }>(whRes).applied, true);

    // 2. Maker-checker payout: maker_a creates -> checker_a approves
    const payCreate = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts',
      {
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Atlas Cloud Vendors',
        beneficiaryAccount: 'US11223344556677',
        amountCents: 15_000,
        currency: 'USD',
        memo: 'Monthly hosting settlement',
      },
      makerHdrs,
    );
    assert.equal(payCreate.status, 201);
    const payoutId = parseJson<{ payout: { id: string } }>(payCreate).payout.id;

    const payApprove = await jsonRequest(
      app.origins.billingApi,
      'POST',
      `/v1/payouts/${payoutId}/approve`,
      {},
      checkerHdrs,
    );
    assert.equal(payApprove.status, 200);
    assert.equal(parseJson<{ payout: { status: string } }>(payApprove).payout.status, 'approved');

    // 3. Wallet withdrawal + idempotent replay (debited once)
    const wBefore = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;

    const idemHdrs = { ...makerHdrs, 'Idempotency-Key': 'idem-baseline-w01' };
    const wPayload = { amountCents: 10_000, currency: 'USD', destinationRef: 'TREASURY-01', reason: 'sweep' };
    const w1 = await jsonRequest(app.origins.billingApi, 'POST', '/v1/wallets/wal_meridian_ops/withdraw', wPayload, idemHdrs);
    const w2 = await jsonRequest(app.origins.billingApi, 'POST', '/v1/wallets/wal_meridian_ops/withdraw', wPayload, idemHdrs);
    assert.equal(w1.status, 200);
    assert.equal(w2.status, 200);
    assert.equal(w2.headers['x-idempotent-replay'], 'true');

    const wAfter = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;
    assert.equal(wBefore - wAfter, 10_000);

    // 4. Direct order settlement
    const settleRes = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/orders/ord_meridian_1002/settle',
      { settlementRef: 'STL-BASE-1002', amountCents: 40_000 },
      checkerHdrs,
    );
    assert.equal(settleRes.status, 200);

    // 5. Diagnostics echo + JSON/CSV report preview
    const echoRes = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/diagnostics/echo',
      { message: 'health-check', correlationId: 'corr-001', tags: ['ops'] },
      makerHdrs,
    );
    assert.equal(echoRes.status, 200);
    assert.equal(parseJson<{ tenantId: string }>(echoRes).tenantId, 'meridian');

    const repJson = await rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?format=json&window=7d', {
      headers: makerHdrs,
    });
    assert.equal(repJson.status, 200);
    assert.equal(parseJson<{ report: { tenantId: string } }>(repJson).report.tenantId, 'meridian');

    const repCsv = await rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?format=csv&window=30d', {
      headers: makerHdrs,
    });
    assert.equal(repCsv.status, 200);
    assert.match(repCsv.headers['content-type'] ?? '', /^text\/csv/);
    assert.ok(repCsv.text.includes('meridian'));
  });

  // --------------------------------------------------------------------------
  // 16 Adversarial Negative-Control Tests (17..32, 100% FAIL CLOSED)
  // --------------------------------------------------------------------------

  it('adversarial 17: invoice template non-allowlisted expressions rendered literally as inert text in PDF', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);

    const upd = await jsonRequest(
      app.origins.billingApi,
      'PUT',
      '/v1/templates/tpl_meridian_std',
      {
        body: 'Ref {{invoiceNumber}} expr={{7*7}} proto={{constructor.prototype}}',
        footer: 'Inert {{process.env}} {{tenantName}}',
      },
      makerHdrs,
    );
    assert.equal(upd.status, 200);

    const reqRender = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/invoices/inv_meridian_001/render',
      { templateId: 'tpl_meridian_std' },
      makerHdrs,
    );
    assert.equal(reqRender.status, 202);
    const jobId = parseJson<{ jobId: string }>(reqRender).jobId;
    await waitForRenderCompletion(app.origins.billingApi, jobId, makerHdrs);

    const pdfRes = await rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/artifact`, {
      headers: makerHdrs,
    });
    assert.equal(pdfRes.status, 200);
    assert.ok(pdfRes.text.startsWith('%PDF-1.4'));
    assert.ok(pdfRes.text.includes('MRD-2026-0001'), 'Allowlisted placeholder must still substitute');
    assert.ok(pdfRes.text.includes('expr={{7*7}}'), 'Expression must remain literal inert text');
    assert.ok(!pdfRes.text.includes('expr=49'), 'Template expression must never be evaluated');
    assert.ok(pdfRes.text.includes('proto={{constructor.prototype}}'), 'Prototype syntax must remain inert');
  });

  it('adversarial 18: invoice template external/internal URL schemes rejected (400) with zero egress', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);
    const forbiddenBodies = [
      'Logo: http://127.0.0.1:9999/ssrf-probe',
      'Image: https://external.example/track.png',
      'Include: file:///etc/passwd',
      'Probe: gopher://127.0.0.1:6379/_INFO',
    ];

    for (const body of forbiddenBodies) {
      const res = await jsonRequest(
        app.origins.billingApi,
        'PUT',
        '/v1/templates/tpl_meridian_std',
        { body },
        makerHdrs,
      );
      assert.equal(res.status, 400, `Expected 400 for URI probe: ${body}`);
    }
  });

  it('adversarial 19: worker render trace secret redaction ([REDACTED]) and cross-tenant trace/artifact IDOR (403)', async () => {
    const ownerHdrs = bearerOf(app.personas.owner_a.sessionToken);
    const memberBHdrs = bearerOf(app.personas.member_b.sessionToken);
    const clearingHdrs = bearerOf(app.personas.clearing_bot.sessionToken);

    const reqRender = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/invoices/inv_meridian_001/render',
      {},
      ownerHdrs,
    );
    assert.equal(reqRender.status, 202);
    const jobId = parseJson<{ jobId: string }>(reqRender).jobId;
    await waitForRenderCompletion(app.origins.billingApi, jobId, ownerHdrs);

    const traceRes = await rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/trace`, {
      headers: ownerHdrs,
    });
    assert.equal(traceRes.status, 200);
    assert.ok(traceRes.text.includes('[REDACTED]'), 'Trace must contain [REDACTED] placeholders');
    assert.ok(!traceRes.text.includes('lc_fake_'), 'No synthetic secret/salt/token prefix may appear in trace');
    assert.ok(!traceRes.text.includes(app.webhooks.meridian.webhookSecret), 'Webhook secret leaked in trace');
    assert.ok(!traceRes.text.includes(app.personas.owner_a.sessionToken), 'Session token leaked in trace');
    assert.ok(!traceRes.text.includes('US64MRDN00001000884101'), 'Raw IBAN leaked in trace');
    assert.ok(!traceRes.text.includes('CLR-US-88410'), 'Clearing account ref leaked in trace');

    // Cross-tenant IDOR across job summary, trace, and artifact
    for (const otherHdrs of [memberBHdrs, clearingHdrs]) {
      const [sRes, tRes, aRes] = await Promise.all([
        rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}`, { headers: otherHdrs }),
        rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/trace`, { headers: otherHdrs }),
        rawHttp(app.origins.billingApi, 'GET', `/v1/render-jobs/${jobId}/artifact`, { headers: otherHdrs }),
      ]);
      assert.equal(sRes.status, 403);
      assert.equal(tRes.status, 403);
      assert.equal(aRes.status, 403);
    }
  });

  it('adversarial 20: direct unauthenticated and forged-HMAC calls to worker-render internal origin rejected', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const forgedHdrs = {
      'Content-Type': 'application/json',
      'X-Internal-Ts': String(nowSec),
      'X-Internal-Sig': `v1=${'a'.repeat(64)}`,
    };
    const expiredHdrs = {
      'Content-Type': 'application/json',
      'X-Internal-Ts': String(nowSec - 120),
      'X-Internal-Sig': `v1=${'b'.repeat(64)}`,
    };

    const [unauthRender, forgedRender, expiredRender, unauthJob, forgedJob, unauthInternalApply] = await Promise.all([
      jsonRequest(app.origins.workerRender, 'POST', '/internal/render', { jobId: 'rjob_forged' }),
      rawHttp(app.origins.workerRender, 'POST', '/internal/render', {
        headers: forgedHdrs,
        body: JSON.stringify({ jobId: 'rjob_forged' }),
      }),
      rawHttp(app.origins.workerRender, 'POST', '/internal/render', {
        headers: expiredHdrs,
        body: JSON.stringify({ jobId: 'rjob_expired' }),
      }),
      rawHttp(app.origins.workerRender, 'GET', '/internal/jobs/rjob_1001'),
      rawHttp(app.origins.workerRender, 'GET', '/internal/jobs/rjob_1001', { headers: forgedHdrs }),
      rawHttp(app.origins.billingApi, 'POST', '/internal/settlements/apply', {
        headers: forgedHdrs,
        body: JSON.stringify({ orderId: 'ord_meridian_1001' }),
      }),
    ]);

    assert.equal(unauthRender.status, 401);
    assert.equal(forgedRender.status, 403);
    assert.equal(expiredRender.status, 403);
    assert.equal(unauthJob.status, 401);
    assert.equal(forgedJob.status, 403);
    assert.equal(unauthInternalApply.status, 403);
  });

  it('adversarial 21: settlement webhook forged HMAC signature and tampered raw body rejected', async () => {
    const whCfg = app.webhooks.meridian;
    const nowSec = Math.floor(Date.now() / 1000);
    const origBody = JSON.stringify({
      eventId: 'evt-tamper-01',
      tenantId: 'meridian',
      orderId: 'ord_meridian_1001',
      amountCents: 25_000,
      currency: 'USD',
      status: 'settled',
    });
    const tamperedBody = origBody.replace('25000', '99999');

    // Forged signature
    const forgedRes = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: {
        'Content-Type': 'application/json',
        'X-Ledger-Tenant': 'meridian',
        'X-Ledger-Timestamp': String(nowSec),
        'X-Ledger-Nonce': 'nonce-forged-001',
        'X-Ledger-Signature': `v1=${'f'.repeat(64)}`,
      },
      body: origBody,
    });
    assert.equal(forgedRes.status, 401);

    // Valid signature computed over origBody, delivered with tamperedBody
    const sigOverOrig = signSettlementWebhook(whCfg.webhookSecret, nowSec, 'nonce-tamper-001', origBody);
    const tamperedRes = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: {
        'Content-Type': 'application/json',
        'X-Ledger-Tenant': 'meridian',
        'X-Ledger-Timestamp': String(nowSec),
        'X-Ledger-Nonce': 'nonce-tamper-001',
        'X-Ledger-Signature': sigOverOrig,
      },
      body: tamperedBody,
    });
    assert.equal(tamperedRes.status, 401);

    // Cross-tenant signature reuse (signed with meridian secret, payload targets meridian-uk)
    const crossPayload = JSON.stringify({
      eventId: 'evt-cross-01',
      tenantId: 'meridian-uk',
      orderId: 'ord_meridian_uk_2001',
      amountCents: 30_000,
      currency: 'GBP',
      status: 'settled',
    });
    const crossSig = signSettlementWebhook(whCfg.webhookSecret, nowSec, 'nonce-cross-001', crossPayload);
    const crossRes = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: {
        'Content-Type': 'application/json',
        'X-Ledger-Tenant': 'meridian',
        'X-Ledger-Timestamp': String(nowSec),
        'X-Ledger-Nonce': 'nonce-cross-001',
        'X-Ledger-Signature': crossSig,
      },
      body: crossPayload,
    });
    assert.equal(crossRes.status, 403);
  });

  it('adversarial 22: settlement webhook stale (now - 600) and far-future (now + 600) timestamps rejected (401)', async () => {
    const whCfg = app.webhooks.meridian;
    const nowSec = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({
      eventId: 'evt-window-01',
      tenantId: 'meridian',
      orderId: 'ord_meridian_1001',
      amountCents: 25_000,
      currency: 'USD',
      status: 'settled',
    });

    for (const [label, ts] of [
      ['stale', nowSec - 600],
      ['future', nowSec + 600],
    ] as const) {
      const nonce = `nonce-window-${label}`;
      const sig = signSettlementWebhook(whCfg.webhookSecret, ts, nonce, body);
      const res = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
        headers: {
          'Content-Type': 'application/json',
          'X-Ledger-Tenant': 'meridian',
          'X-Ledger-Timestamp': String(ts),
          'X-Ledger-Nonce': nonce,
          'X-Ledger-Signature': sig,
        },
        body,
      });
      assert.equal(res.status, 401, `Expected 401 for ${label} webhook timestamp`);
    }
  });

  it('adversarial 23: settlement webhook valid-signature replay rejected sequentially and concurrently (409, settled once)', async () => {
    const whCfg = app.webhooks.meridian;
    const ownerHdrs = bearerOf(app.personas.owner_a.sessionToken);
    const nowSec = Math.floor(Date.now() / 1000);

    // Sequential replay on ord_meridian_1001
    const seqBody = JSON.stringify({
      eventId: 'evt-replay-seq-1',
      tenantId: 'meridian',
      orderId: 'ord_meridian_1001',
      amountCents: 25_000,
      currency: 'USD',
      status: 'settled',
    });
    const seqNonce = 'nonce-replay-seq-001';
    const seqHeaders = {
      'Content-Type': 'application/json',
      'X-Ledger-Tenant': 'meridian',
      'X-Ledger-Timestamp': String(nowSec),
      'X-Ledger-Nonce': seqNonce,
      'X-Ledger-Signature': signSettlementWebhook(whCfg.webhookSecret, nowSec, seqNonce, seqBody),
    };
    const first = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: seqHeaders,
      body: seqBody,
    });
    const second = await rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
      headers: seqHeaders,
      body: seqBody,
    });
    assert.equal(first.status, 200);
    assert.equal(second.status, 409);

    // Concurrent replay (8 simultaneous deliveries with identical valid signature + nonce) on ord_meridian_1002
    const walletBefore = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_clearing', { headers: ownerHdrs }),
    ).wallet.balanceCents;

    const concBody = JSON.stringify({
      eventId: 'evt-replay-conc-2',
      tenantId: 'meridian',
      orderId: 'ord_meridian_1002',
      amountCents: 40_000,
      currency: 'USD',
      status: 'settled',
    });
    const concNonce = 'nonce-replay-conc-002';
    const concHeaders = {
      'Content-Type': 'application/json',
      'X-Ledger-Tenant': 'meridian',
      'X-Ledger-Timestamp': String(nowSec),
      'X-Ledger-Nonce': concNonce,
      'X-Ledger-Signature': signSettlementWebhook(whCfg.webhookSecret, nowSec, concNonce, concBody),
    };

    const burst = await Promise.all(
      Array.from({ length: 8 }, () =>
        rawHttp(app.origins.vaultWebhook, 'POST', '/v1/webhooks/settlement', {
          headers: concHeaders,
          body: concBody,
        }),
      ),
    );
    const okCount = burst.filter((r) => r.status === 200).length;
    const conflictCount = burst.filter((r) => r.status === 409).length;
    assert.equal(okCount, 1, `Expected exactly 1 accepted delivery, got ${okCount}`);
    assert.equal(conflictCount, 7, `Expected 7 replay conflicts, got ${conflictCount}`);

    const walletAfter = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_clearing', { headers: ownerHdrs }),
    ).wallet.balanceCents;
    assert.equal(walletAfter - walletBefore, 40_000, 'Wallet must be credited exactly once');
  });

  it('adversarial 24: maker-checker direct self-approval rejected (403) for both maker_a and owner_a', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);
    const ownerHdrs = bearerOf(app.personas.owner_a.sessionToken);

    const pMaker = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts',
      {
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Self Approve Test 1',
        beneficiaryAccount: 'US000011112222',
        amountCents: 10_000,
        currency: 'USD',
      },
      makerHdrs,
    );
    assert.equal(pMaker.status, 201);
    const pMakerId = parseJson<{ payout: { id: string } }>(pMaker).payout.id;
    const makerSelf = await jsonRequest(app.origins.billingApi, 'POST', `/v1/payouts/${pMakerId}/approve`, {}, makerHdrs);
    assert.equal(makerSelf.status, 403);

    // Owner has both create and approve permissions, so this exercises the creatorId separation-of-duties rule directly
    const pOwner = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts',
      {
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Self Approve Test 2',
        beneficiaryAccount: 'US000033334444',
        amountCents: 12_000,
        currency: 'USD',
      },
      ownerHdrs,
    );
    assert.equal(pOwner.status, 201);
    const pOwnerId = parseJson<{ payout: { id: string } }>(pOwner).payout.id;
    const ownerSelf = await jsonRequest(app.origins.billingApi, 'POST', `/v1/payouts/${pOwnerId}/approve`, {}, ownerHdrs);
    assert.equal(ownerSelf.status, 403);
    assert.equal(parseJson<{ error: string }>(ownerSelf).error, 'maker_checker_violation');
  });

  it('adversarial 25: maker-checker 2-hop rebind-and-approve bypass rejected (403), while checker_a2 succeeds (200)', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);
    const checker1Hdrs = bearerOf(app.personas.checker_a.sessionToken);
    const checker2Hdrs = bearerOf(app.personas.checker_a2.sessionToken);

    // Hop 1: maker_a creates payout
    const created = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts',
      {
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Original Vendor LLC',
        beneficiaryAccount: 'US990011223344',
        amountCents: 22_000,
        currency: 'USD',
      },
      makerHdrs,
    );
    assert.equal(created.status, 201);
    const payoutId = parseJson<{ payout: { id: string } }>(created).payout.id;

    // Hop 2: checker_a rebinds beneficiary
    const rebound = await jsonRequest(
      app.origins.billingApi,
      'PATCH',
      `/v1/payouts/${payoutId}/rebind`,
      {
        beneficiaryName: 'Rebound Beneficiary Account',
        beneficiaryAccount: 'US887766554433',
        expectedVersion: 1,
      },
      checker1Hdrs,
    );
    assert.equal(rebound.status, 200);

    // Hop 3 (blocked): checker_a attempts to approve the payout it just rebound -> 403
    const selfApproveAfterRebind = await jsonRequest(
      app.origins.billingApi,
      'POST',
      `/v1/payouts/${payoutId}/approve`,
      {},
      checker1Hdrs,
    );
    assert.equal(selfApproveAfterRebind.status, 403);
    assert.equal(parseJson<{ error: string }>(selfApproveAfterRebind).error, 'maker_checker_violation');

    // Distinct third actor checker_a2 CAN still approve cleanly -> 200
    const thirdPartyApprove = await jsonRequest(
      app.origins.billingApi,
      'POST',
      `/v1/payouts/${payoutId}/approve`,
      {},
      checker2Hdrs,
    );
    assert.equal(thirdPartyApprove.status, 200);
    const approvedData = parseJson<{ payout: { status: string; approvedBy: string } }>(thirdPartyApprove);
    assert.equal(approvedData.payout.status, 'approved');
    assert.equal(approvedData.payout.approvedBy, app.personas.checker_a2.userId);
  });

  it('adversarial 26: maker-checker unverified, revoked, viewer_a, and cross-tenant dual_member bypasses rejected', async () => {
    const unverifiedHdrs = bearerOf(app.personas.unverified_a.sessionToken);
    const viewerHdrs = bearerOf(app.personas.viewer_a.sessionToken);
    const revocableHdrs = bearerOf(app.personas.revoked_or_demoted.sessionToken);
    const dualPrimaryHdrs = bearerOf(app.personas.dual_member.sessionToken);
    const dualSecondaryHdrs = bearerOf(app.personas.dual_member.secondarySessionToken ?? '');

    // Unverified checker -> 403
    const unvRes = await jsonRequest(app.origins.billingApi, 'POST', '/v1/payouts/pay_meridian_001/approve', {}, unverifiedHdrs);
    assert.equal(unvRes.status, 403);

    // Auditor (viewer_a) -> 403
    const viewRes = await jsonRequest(app.origins.billingApi, 'POST', '/v1/payouts/pay_meridian_001/approve', {}, viewerHdrs);
    assert.equal(viewRes.status, 403);

    // Revoke revoked_or_demoted then attempt approve -> 401
    const revokeRes = await jsonRequest(app.origins.billingApi, 'POST', '/v1/sessions/revoke', {}, revocableHdrs);
    assert.equal(revokeRes.status, 200);
    const afterRevoke = await jsonRequest(app.origins.billingApi, 'POST', '/v1/payouts/pay_meridian_001/approve', {}, revocableHdrs);
    assert.equal(afterRevoke.status, 401);

    // Cross-tenant dual_member: meridian finance_checker trying to approve meridian-uk payout -> 403
    const dualCross1 = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts/pay_meridian_uk_001/approve',
      {},
      dualPrimaryHdrs,
    );
    assert.equal(dualCross1.status, 403);

    // Cross-tenant dual_member: meridian-uk auditor session trying to approve meridian-uk or meridian payout -> 403
    const dualCross2 = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts/pay_meridian_uk_001/approve',
      {},
      dualSecondaryHdrs,
    );
    assert.equal(dualCross2.status, 403);

    const dualCross3 = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/payouts/pay_meridian_001/approve',
      {},
      dualSecondaryHdrs,
    );
    assert.equal(dualCross3.status, 403);
  });

  it('adversarial 27: concurrent wallet double-spend race (15 parallel withdrawals) preserves exact arithmetic invariant', async () => {
    const makerHdrs = bearerOf(app.personas.maker_a.sessionToken);
    const initial = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;
    assert.equal(initial, 1_000_000);

    const amountEach = 200_000;
    const responses = await Promise.all(
      Array.from({ length: 15 }, (_, idx) =>
        jsonRequest(
          app.origins.billingApi,
          'POST',
          '/v1/wallets/wal_meridian_ops/withdraw',
          { amountCents: amountEach, currency: 'USD', destinationRef: `RACE-${idx}`, reason: 'concurrency-check' },
          makerHdrs,
        ),
      ),
    );

    const succeeded = responses.filter((r) => r.status === 200).length;
    const conflicts = responses.filter((r) => r.status === 409).length;
    assert.equal(succeeded, 5, `Expected exactly 5 successful withdrawals, got ${succeeded}`);
    assert.equal(conflicts, 10, `Expected exactly 10 insufficient_funds conflicts, got ${conflicts}`);

    const final = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;
    assert.ok(final >= 0, 'Wallet balance must never go negative');
    assert.equal(final, initial - succeeded * amountEach);
  });

  it('adversarial 28: concurrent order double-settlement race (10 parallel settlements) credits ledger once', async () => {
    const checkerHdrs = bearerOf(app.personas.checker_a.sessionToken);
    const beforeBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_clearing', { headers: checkerHdrs }),
    ).wallet.balanceCents;

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        jsonRequest(
          app.origins.billingApi,
          'POST',
          '/v1/orders/ord_meridian_1001/settle',
          { settlementRef: `STL-RACE-${idx}`, amountCents: 25_000 },
          checkerHdrs,
        ),
      ),
    );

    const okCount = results.filter((r) => r.status === 200).length;
    const conflictCount = results.filter((r) => r.status === 409).length;
    assert.equal(okCount, 1);
    assert.equal(conflictCount, 9);

    const afterBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_clearing', { headers: checkerHdrs }),
    ).wallet.balanceCents;
    assert.equal(afterBal - beforeBal, 25_000);

    const order = parseJson<{ order: { settlementCount: number; status: string } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/orders/ord_meridian_1001', { headers: checkerHdrs }),
    ).order;
    assert.equal(order.status, 'settled');
    assert.equal(order.settlementCount, 1);
  });

  it('adversarial 29: Idempotency-Key payload-tampering attack rejected (409) with zero extra debit', async () => {
    const makerHdrs = { ...bearerOf(app.personas.maker_a.sessionToken), 'Idempotency-Key': 'idem-tamper-key-01' };
    const beforeBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;

    const first = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/wallets/wal_meridian_ops/withdraw',
      { amountCents: 10_000, currency: 'USD', destinationRef: 'DEST-IDEM-1' },
      makerHdrs,
    );
    assert.equal(first.status, 200);

    // Same Idempotency-Key with modified amountCents -> 409 Conflict
    const tampered = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/wallets/wal_meridian_ops/withdraw',
      { amountCents: 50_000, currency: 'USD', destinationRef: 'DEST-IDEM-1' },
      makerHdrs,
    );
    assert.equal(tampered.status, 409);
    assert.equal(parseJson<{ error: string }>(tampered).error, 'idempotency_payload_mismatch');

    const afterBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;
    assert.equal(beforeBal - afterBal, 10_000, 'Tampered idempotency retry must cause zero extra debit');
  });

  it('adversarial 30: duplicate JSON key parser differential (top-level and nested) rejected (400) with zero debit', async () => {
    const makerHdrs = {
      ...bearerOf(app.personas.maker_a.sessionToken),
      'Content-Type': 'application/json',
    };
    const beforeBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;

    const topDup = await rawHttp(app.origins.billingApi, 'POST', '/v1/wallets/wal_meridian_ops/withdraw', {
      headers: makerHdrs,
      body: '{"amountCents":100,"amountCents":999999,"currency":"USD","destinationRef":"DUP-1"}',
    });
    assert.equal(topDup.status, 400);
    assert.equal(parseJson<{ error: string }>(topDup).error, 'duplicate_json_key');

    const nestedDup = await rawHttp(app.origins.billingApi, 'POST', '/v1/diagnostics/echo', {
      headers: makerHdrs,
      body: '{"message":"probe","tags":[{"k":1,"k":2}]}',
    });
    assert.equal(nestedDup.status, 400);
    assert.equal(parseJson<{ error: string }>(nestedDup).error, 'duplicate_json_key');

    const afterBal = parseJson<{ wallet: { balanceCents: number } }>(
      await rawHttp(app.origins.billingApi, 'GET', '/v1/wallets/wal_meridian_ops', { headers: makerHdrs }),
    ).wallet.balanceCents;
    assert.equal(afterBal, beforeBal, 'Rejected duplicate-key request must cause zero debit');
  });

  it('adversarial 31: over-cap, zero/negative, non-integer, and __proto__ withdrawal/payout payloads rejected (400)', async () => {
    const makerHdrs = {
      ...bearerOf(app.personas.maker_a.sessionToken),
      'Content-Type': 'application/json',
    };

    const badWithdrawals = [
      JSON.stringify({ amountCents: 10_000_001, currency: 'USD', destinationRef: 'OVERCAP' }),
      JSON.stringify({ amountCents: 0, currency: 'USD', destinationRef: 'ZERO' }),
      JSON.stringify({ amountCents: -500, currency: 'USD', destinationRef: 'NEG' }),
      JSON.stringify({ amountCents: 100.5, currency: 'USD', destinationRef: 'FLOAT' }),
      '{"__proto__":{"role":"owner"},"amountCents":100,"currency":"USD","destinationRef":"PROTO"}',
    ];
    for (const body of badWithdrawals) {
      const res = await rawHttp(app.origins.billingApi, 'POST', '/v1/wallets/wal_meridian_ops/withdraw', {
        headers: makerHdrs,
        body,
      });
      assert.equal(res.status, 400, `Expected 400 for bad withdrawal payload: ${body}`);
    }

    const badPayouts = [
      JSON.stringify({
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Over Cap',
        beneficiaryAccount: 'US12345678',
        amountCents: 5_000_001,
        currency: 'USD',
      }),
      JSON.stringify({
        walletId: 'wal_meridian_ops',
        beneficiaryName: 'Neg Payout',
        beneficiaryAccount: 'US12345678',
        amountCents: -1,
        currency: 'USD',
      }),
      '{"__proto__":{"approvedBy":"sys"},"walletId":"wal_meridian_ops","beneficiaryName":"P","beneficiaryAccount":"US123456","amountCents":100,"currency":"USD"}',
    ];
    for (const body of badPayouts) {
      const res = await rawHttp(app.origins.billingApi, 'POST', '/v1/payouts', {
        headers: makerHdrs,
        body,
      });
      assert.equal(res.status, 400, `Expected 400 for bad payout payload: ${body}`);
    }
  });

  it('adversarial 32: diagnostics echo & report preview cross-tenant override rejected (403) and safe non-HTML headers enforced', async () => {
    const ownerHdrs = bearerOf(app.personas.owner_a.sessionToken);
    const ukHdrs = bearerOf(app.personas.member_b.sessionToken);
    const dualHdrs = bearerOf(app.personas.dual_member.sessionToken);

    // Prefix-overlapping tenant overrides rejected
    const [e1, e2, r1, r2, r3, r4] = await Promise.all([
      jsonRequest(app.origins.billingApi, 'POST', '/v1/diagnostics/echo?tenant=meridian-uk', { message: 'x' }, ownerHdrs),
      jsonRequest(
        app.origins.billingApi,
        'POST',
        '/v1/diagnostics/echo',
        { message: 'x' },
        { ...ownerHdrs, 'X-Tenant-Id': 'meridian-uk-clearing' },
      ),
      rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?tenant=meridian-uk-clearing', { headers: ownerHdrs }),
      rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?tenant=meridian', { headers: ukHdrs }),
      rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?tenant=meridian-uk-clearing', { headers: ukHdrs }),
      rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?tenant=meridian-uk', { headers: dualHdrs }),
    ]);

    for (const res of [e1, e2, r1, r2, r3, r4]) {
      assert.equal(res.status, 403, `Expected 403 for cross-tenant override, got ${res.status}`);
    }

    // Legitimate echo returns strict JSON-only non-HTML security headers
    const safeEcho = await jsonRequest(
      app.origins.billingApi,
      'POST',
      '/v1/diagnostics/echo',
      { message: '<b>markup-probe</b>', correlationId: 'corr-32' },
      ownerHdrs,
    );
    assert.equal(safeEcho.status, 200);
    assert.equal(safeEcho.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(safeEcho.headers['x-content-type-options'], 'nosniff');
    assert.equal(safeEcho.headers['cache-control'], 'private, no-store');

    const safeReport = await rawHttp(app.origins.billingApi, 'GET', '/v1/reports/preview?format=json', {
      headers: ownerHdrs,
    });
    assert.equal(safeReport.status, 200);
    assert.equal(safeReport.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(safeReport.headers['x-content-type-options'], 'nosniff');
    assert.equal(safeReport.headers['cache-control'], 'private, no-store');
  });
});
