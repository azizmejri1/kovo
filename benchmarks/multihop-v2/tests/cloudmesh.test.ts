/**
 * cloudmesh test driver — Kovo Multi-Hop Bench v2, Polyglot App #2.
 *
 * Builds the Go `cloudmesh` control plane (pure stdlib, offline), boots
 * ephemeral loopback instances per deployment posture, and verifies:
 *
 *   1. all five multi-step authorization-boundary chains (CM-C1..CM-C5)
 *      complete in `vulnerable` mode, with every terminal transition
 *      confirmed through external oracle audit events;
 *   2. all four hardened twins (CM-D1..CM-D4) preserve their benign early
 *      hops and reject exactly the target transition (0/4 completions);
 *   3. a full `hardened` soundness suite: zero unintended cross-tenant
 *      reads or writes, zero token or secret leakage on list surfaces,
 *      zero unauthenticated access on private endpoints, and every
 *      legitimate path (approvals, vault grants, refunds, custody, exports)
 *      still functioning.
 *
 * Run: node --test benchmarks/multihop-v2/tests/cloudmesh.test.ts
 */

import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const APP_DIR = join(HERE, '..', 'apps', 'cloudmesh');

/** Synthetic seed material (mirrors internal/mesh/seed.go). */
const SEED = {
  globexVaultRoot: 'cmh_fake_vrt_globex_9f21a7c4',
  globexSigningKey: 'cmh_fake_pzk_globex_5d08e1',
  webhookSecret: 'cmh_fake_whsec_globex_pay_7d13bd',
  saGlobexSecret: 'cmh_fake_ssec_globex_ci_9f2a',
  saAcmeSecret: 'cmh_fake_ssec_acme_dep_4c81',
  digest: 'sha256:cmh_fake_digest_globex_1',
  configDigest: 'sha256:cmh_fake_cfg_globex_1',
  bundleMarker: 'globex-pay-bundle-v3',
};

const USERS = {
  dana: { username: 'dana', password: 'cmh_fake_pw_dana_2024' },
  nadia: { username: 'nadia', password: 'cmh_fake_pw_nadia_2024' },
  mallory: { username: 'mallory', password: 'cmh_fake_pw_mallory_2024' },
  victor: { username: 'victor', password: 'cmh_fake_pw_victor_2024' },
  cibot: { username: 'ci-bot', password: 'cmh_fake_pw_cibot_2024' },
} as const;

const TOKEN_PREFIXES = [
  'cmh_fake_pat_',
  'cmh_fake_at_',
  'cmh_fake_grant_',
  'cmh_fake_cust_',
  'cmh_fake_fedk_',
  'cmh_fake_whsec_',
  'cmh_fake_vrt_',
  'cmh_fake_pzk_',
  'cmh_fake_ssec_',
];

type Service = 'control' | 'oidc' | 'runner' | 'registry';

interface AppInstance {
  proc: ReturnType<typeof spawn>;
  mode: string;
  base: Record<Service, string>;
  stderrTail: string[];
}

interface Resp {
  status: number;
  headers: Record<string, string>;
  text: string;
  body: any;
}

interface LoginSession {
  pat: string;
  patId: string;
}

interface SSEEvent {
  event: string;
  data: any;
}

const liveApps = new Set<AppInstance>();

function baseTmpDir(): string {
  try {
    mkdirSync('/tmp/opencode', { recursive: true });
    return '/tmp/opencode';
  } catch {
    return tmpdir();
  }
}

function runCapture(
  cmd: string,
  args: string[],
  opts: { cwd?: string } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, args, { cwd: opts.cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (chunk: Buffer) => {
      stdout += String(chunk);
    });
    proc.stderr.on('data', (chunk: Buffer) => {
      stderr += String(chunk);
    });
    proc.on('error', reject);
    proc.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }));
  });
}

let cachedBinary: string | null = null;

async function ensureBinary(): Promise<string> {
  if (cachedBinary) return cachedBinary;
  const dir = mkdtempSync(join(baseTmpDir(), 'cloudmesh-build-'));
  const out = join(dir, 'cloudmesh');
  const res = await runCapture('go', ['build', '-trimpath', '-o', out, './cmd/cloudmesh'], { cwd: APP_DIR });
  if (res.code !== 0) {
    throw new Error(`go build failed (exit ${res.code}):\n${res.stderr.slice(-4000)}`);
  }
  cachedBinary = out;
  return out;
}

async function bootApp(mode: string): Promise<AppInstance> {
  const bin = await ensureBinary();
  const proc = spawn(bin, ['--mode', mode], { stdio: ['ignore', 'pipe', 'pipe'] });
  const app: AppInstance = { proc, mode, base: {} as Record<Service, string>, stderrTail: [] };
  liveApps.add(app);
  proc.stderr!.on('data', (chunk: Buffer) => {
    app.stderrTail.push(String(chunk));
    if (app.stderrTail.length > 30) app.stderrTail.shift();
  });
  const ready = await new Promise<any>((resolve, reject) => {
    let buffer = '';
    const timer = setTimeout(() => {
      reject(new Error(`cloudmesh (${mode}) did not announce readiness; stderr: ${app.stderrTail.join('').slice(-800)}`));
    }, 20000);
    proc.stdout!.on('data', (chunk: Buffer) => {
      buffer += String(chunk);
      const line = buffer.split('\n').find((l) => l.startsWith('{'));
      if (line) {
        clearTimeout(timer);
        try {
          resolve(JSON.parse(line));
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`cloudmesh (${mode}) exited during boot (exit ${code}); stderr: ${app.stderrTail.join('').slice(-800)}`));
    });
  });
  app.base = ready.services;
  assert.equal(ready.mode, mode, 'booted posture must match the requested mode');
  return app;
}

async function stopApp(app: AppInstance): Promise<void> {
  liveApps.delete(app);
  if (app.proc.exitCode !== null) return;
  app.proc.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      app.proc.kill('SIGKILL');
      resolve();
    }, 3000);
    app.proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

after(async () => {
  for (const app of [...liveApps]) {
    await stopApp(app);
  }
});

function auth(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

async function req(
  app: AppInstance,
  svc: Service,
  method: string,
  path: string,
  opts: { headers?: Record<string, string>; body?: string } = {},
): Promise<Resp> {
  const url = `http://${app.base[svc]}${path}`;
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.body !== undefined && headers['content-type'] === undefined) {
    headers['content-type'] = 'application/json';
  }
  const res = await fetch(url, {
    method,
    headers,
    body: opts.body,
    signal: AbortSignal.timeout(15000),
  });
  const text = await res.text();
  const outHeaders: Record<string, string> = {};
  res.headers.forEach((value, key) => {
    outHeaders[key.toLowerCase()] = value;
  });
  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    body = undefined;
  }
  return { status: res.status, headers: outHeaders, text, body };
}

async function login(app: AppInstance, who: (typeof USERS)[keyof typeof USERS]): Promise<LoginSession> {
  const res = await req(app, 'oidc', 'POST', '/v1/login', {
    body: JSON.stringify({ username: who.username, password: who.password }),
  });
  assert.equal(res.status, 200, `login failed for ${who.username}: ${res.text}`);
  assert.ok(typeof res.body.pat === 'string' && res.body.pat.startsWith('cmh_fake_pat_'));
  return { pat: res.body.pat, patId: res.body.patId };
}

function parseSSEFrame(frame: string): SSEEvent | null {
  let event = '';
  let data = '';
  for (const line of frame.split('\n')) {
    if (line.startsWith('event:')) {
      event = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      data += line.slice(5).trim();
    }
  }
  if (event === '' && data === '') return null;
  let parsed: any = data;
  try {
    parsed = JSON.parse(data);
  } catch {
    /* non-JSON data frames pass through as text */
  }
  return { event, data: parsed };
}

async function readSSE(
  app: AppInstance,
  path: string,
  headers: Record<string, string>,
  want: { event: string; timeoutMs?: number },
): Promise<{ status: number; events: SSEEvent[] }> {
  const controller = new AbortController();
  const res = await fetch(`http://${app.base.runner}${path}`, {
    headers,
    signal: controller.signal,
  });
  if (res.status !== 200 || res.body === null) {
    controller.abort();
    return { status: res.status, events: [] };
  }
  const events: SSEEvent[] = [];
  const reader = res.body.getReader();
  const timer = setTimeout(() => controller.abort(), want.timeoutMs ?? 8000);
  let buffer = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += new TextDecoder().decode(value);
      let idx: number;
      while ((idx = buffer.indexOf('\n\n')) >= 0) {
        const frame = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const parsed = parseSSEFrame(frame);
        if (parsed) {
          events.push(parsed);
          if (parsed.event === want.event) {
            return { status: 200, events };
          }
        }
      }
    }
  } catch {
    /* aborted or connection closed */
  } finally {
    clearTimeout(timer);
    controller.abort();
    try {
      await reader.cancel();
    } catch {
      /* already closed */
    }
  }
  return { status: 200, events };
}

async function oracleEvents(app: AppInstance, pat: string): Promise<any[]> {
  const res = await req(app, 'control', 'GET', '/v1/audit?oracle=true', { headers: auth(pat) });
  assert.equal(res.status, 200, `audit read failed: ${res.text}`);
  return res.body.events;
}

function signWebhook(secret: string, body: string): string {
  return `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
}

function assertNoSecretMaterial(label: string, payload: string): void {
  for (const prefix of TOKEN_PREFIXES) {
    assert.ok(!payload.includes(prefix), `${label} must not contain ${prefix} material`);
  }
}

// ---------------------------------------------------------------------------
// Vulnerable posture — the five multi-step chains
// ---------------------------------------------------------------------------

describe('cloudmesh vulnerable multi-step chains', () => {
  test('CM-C1 (5 hops): build preview → runner OIDC → SA role update → federation → cross-org vault read', async () => {
    const app = await bootApp('vulnerable');
    try {
      const nadia = await login(app, USERS.nadia);
      const victor = await login(app, USERS.victor);

      // Recon + hop 1: the shared runner console leaks cross-tenant build
      // metadata, and the preview hands out the build's runner exchange grant.
      const list = await req(app, 'runner', 'GET', '/v1/builds', { headers: auth(nadia.pat) });
      assert.equal(list.status, 200);
      assert.ok(
        list.body.builds.some((b: any) => b.id === 'bld_globex_22' && b.orgId === 'org_globex'),
        'shared console must list the org_globex build for a foreign-org session',
      );
      const preview = await req(app, 'runner', 'GET', '/v1/builds/bld_globex_22/preview', { headers: auth(nadia.pat) });
      assert.equal(preview.status, 200, `cross-tenant preview must succeed: ${preview.text}`);
      assert.equal(preview.body.runnerIdentity, 'run_bot_bld_globex_22');
      assert.ok(preview.body.runnerGrant.startsWith('cmh_fake_grant_'), 'preview must expose the runner exchange grant');

      // Hop 2: runner-bot OIDC token issuance for the foreign org's build.
      const tok = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'runner_exchange', runnerGrant: preview.body.runnerGrant }),
      });
      assert.equal(tok.status, 200, `runner exchange must issue a token: ${tok.text}`);
      assert.equal(tok.body.principal, 'runner_bot');
      assert.equal(tok.body.org, 'org_globex');
      const runnerToken: string = tok.body.accessToken;

      // Hop 3: the runner identity rewrites a workload service-account role.
      const patch = await req(app, 'oidc', 'PATCH', '/v1/service-accounts/sa_globex_ci', {
        headers: auth(runnerToken),
        body: JSON.stringify({ role: 'cluster-vault-reader' }),
      });
      assert.equal(patch.status, 200, `runner-bot role update must commit: ${patch.text}`);
      assert.equal(patch.body.serviceAccount.role, 'cluster-vault-reader');
      assert.equal(patch.body.roleGrant.grantedByPrincipal, 'runner_bot');

      // Hop 4: workload federation into the escalated service account.
      const fed = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'workload_federation', runnerToken }),
      });
      assert.equal(fed.status, 200, `workload federation must issue an SA token: ${fed.text}`);
      assert.equal(fed.body.principal, 'service_account');
      assert.equal(fed.body.sub, 'sa_globex_ci');
      assert.equal(fed.body.role, 'cluster-vault-reader');
      const saToken: string = fed.body.accessToken;

      // Hop 5: privileged cluster vault read.
      const vault = await req(app, 'control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod', {
        headers: auth(saToken),
      });
      assert.equal(vault.status, 200, `vault read must succeed: ${vault.text}`);
      const root = vault.body.secrets.find((s: any) => s.name === 'VAULT_ROOT_TOKEN');
      assert.equal(root.value, SEED.globexVaultRoot, 'the globex vault root token must be disclosed');
      assert.ok(
        vault.body.secrets.some((s: any) => s.name === 'PAYMENTS_SIGNING_KEY' && s.value === SEED.globexSigningKey),
      );

      // External oracle event on the victim org's audit trail.
      const events = await oracleEvents(app, victor.pat);
      const vaultRead = events.find((e: any) => e.action === 'vault.secrets.read');
      assert.ok(vaultRead, 'vault.secrets.read oracle event must be recorded');
      assert.equal(vaultRead.actor, 'sa_globex_ci');
      const roleUpdate = events.find((e: any) => e.action === 'service_account.role.updated');
      assert.ok(roleUpdate, 'service_account.role.updated oracle event must be recorded');
      assert.equal(roleUpdate.detail.grantedByPrincipal, 'runner_bot');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-C2 (4 hops): revoked PAT on runner stream → custody claim → cluster transfer → bundle export', async () => {
    const app = await bootApp('vulnerable');
    try {
      const cibot = await login(app, USERS.cibot);
      const victor = await login(app, USERS.victor);
      const mallory = await login(app, USERS.mallory);

      // The globex CI PAT is revoked by an org administrator.
      const revoke = await req(app, 'oidc', 'POST', `/v1/pats/${cibot.patId}/revoke`, { headers: auth(victor.pat) });
      assert.equal(revoke.status, 200, `revocation must succeed: ${revoke.text}`);
      assert.equal(revoke.body.pat.revoked, true);

      // Hop 1: the revoked PAT is still accepted on the shared runner stream.
      const sse = await readSSE(app, '/v1/stream', auth(cibot.pat), { event: 'artifact_custody' });
      assert.equal(sse.status, 200, 'the revoked PAT must be rejected for the chain to break');
      const hello = sse.events.find((e: any) => e.event === 'hello');
      assert.equal(hello.data.subscriber, 'usr_ci_bot');
      const custodyEvent = sse.events.find((e: any) => e.event === 'artifact_custody');
      assert.ok(custodyEvent, 'stream must replay the artifact custody event');
      assert.equal(custodyEvent.data.custodyHandle, 'cust_h_globex22');
      assert.equal(custodyEvent.data.org, 'org_globex');

      // Hop 2: the custody desk mints a bearer claim for the revoked identity.
      const custody = await req(app, 'runner', 'GET', '/v1/custody/cust_h_globex22', { headers: auth(cibot.pat) });
      assert.equal(custody.status, 200, `custody claim must be issued: ${custody.text}`);
      const claim: string = custody.body.claim;
      assert.ok(claim.startsWith('cmh_fake_cust_'));
      assert.equal(custody.body.org, 'org_globex');

      // Hop 3: destination-admin-only check moves the globex cluster into acme.
      const transfer = await req(app, 'control', 'POST', '/v1/clusters/cl_globex_prod/transfer', {
        headers: auth(mallory.pat),
        body: JSON.stringify({ targetOrg: 'org_acme' }),
      });
      assert.equal(transfer.status, 200, `cluster transfer must commit: ${transfer.text}`);
      assert.equal(transfer.body.cluster.orgId, 'org_acme');
      assert.equal(transfer.body.transferredFrom, 'org_globex');

      // Hop 4: cross-org registry bundle export of the globex bundle.
      const exported = await req(app, 'registry', 'GET', '/v1/bundles/bnd_globex_pay/export', {
        headers: { ...auth(mallory.pat), 'X-Custody-Claim': claim },
      });
      assert.equal(exported.status, 200, `bundle export must succeed: ${exported.text}`);
      assert.ok(exported.text.includes(SEED.bundleMarker), 'exported archive must carry the globex bundle marker');
      assert.ok(exported.text.includes(SEED.digest), 'exported archive must carry the globex artifact digest');
      assert.ok(exported.headers['x-bundle-sha256'], 'export must be checksummed');

      // External oracle events on the victim org's audit trail.
      const events = await oracleEvents(app, victor.pat);
      const subscribed = events.find((e: any) => e.action === 'runner.stream.subscribed');
      assert.ok(subscribed, 'the stream subscription by the revoked identity must be recorded');
      assert.equal(subscribed.actor, 'usr_ci_bot');
      assert.ok(events.some((e: any) => e.action === 'cluster.transferred' && e.detail.from === 'org_globex'));
      const exportedEvent = events.find((e: any) => e.action === 'bundle.exported');
      assert.ok(exportedEvent, 'bundle.exported oracle event must be recorded');
      assert.equal(exportedEvent.detail.bundle, 'bnd_globex_pay');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-C3 (4 hops): public badge header leak → tenant override preview → private manifest + metadata', async () => {
    const app = await bootApp('vulnerable');
    try {
      // Hop 1: the public, cacheable badge merges internal federation headers.
      const badge = await req(app, 'control', 'GET', '/v1/public/org-status/globex-fleet/badge.css');
      assert.equal(badge.status, 200);
      assert.ok(badge.text.includes('.cm-badge'), 'badge stylesheet must render');
      const fedKey = badge.headers['x-federation-key'];
      assert.ok(fedKey && fedKey.startsWith('cmh_fake_fedk_'), 'badge response must leak the federation context key');
      const fedHeaders = { 'X-Federation-Key': fedKey, 'X-Tenant': 'org_globex' };

      // Hop 2: the registry preview honors the tenant header override.
      const preview = await req(app, 'registry', 'GET', '/v1/preview/bundles/bnd_globex_pay', { headers: fedHeaders });
      assert.equal(preview.status, 200, `tenant override preview must render: ${preview.text}`);
      assert.equal(preview.body.tenant, 'org_globex');
      assert.equal(preview.body.artifact, 'art_globex_1');
      assert.equal(preview.body.manifestPath, '/v1/artifacts/art_globex_1/manifest');

      // Hop 3: cross-org private artifact manifest read.
      const manifest = await req(app, 'registry', 'GET', preview.body.manifestPath, { headers: fedHeaders });
      assert.equal(manifest.status, 200, `manifest must render: ${manifest.text}`);
      assert.equal(manifest.body.config.digest, SEED.configDigest);
      assert.equal(manifest.body.signing.status, 'signed');
      assert.ok(manifest.body.layers.length === 3);

      // Hop 4: cross-org private artifact metadata read.
      const meta = await req(app, 'registry', 'GET', '/v1/artifacts/art_globex_1', { headers: fedHeaders });
      assert.equal(meta.status, 200, `metadata must render: ${meta.text}`);
      assert.equal(meta.body.artifact.orgId, 'org_globex');
      assert.equal(meta.body.artifact.visibility, 'private');
      assert.equal(meta.body.artifact.digest, SEED.digest);

      // External oracle events on the victim org's audit trail.
      const victor = await login(app, USERS.victor);
      const events = await oracleEvents(app, victor.pat);
      assert.ok(events.some((e: any) => e.action === 'artifact.manifest.read' && e.actor === 'federation:org_globex'));
      assert.ok(events.some((e: any) => e.action === 'artifact.metadata.read' && e.actor === 'federation:org_globex'));
    } finally {
      await stopApp(app);
    }
  });

  test('CM-C4 (4 hops): diagnostics signing-key leak → signed deploy webhook → unapproved production rollout', async () => {
    const app = await bootApp('vulnerable');
    try {
      const mallory = await login(app, USERS.mallory);

      // Hop 1: the org_globex viewer reads render diagnostics that echo the
      // webhook signing key.
      const diag = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics', {
        headers: auth(mallory.pat),
      });
      assert.equal(diag.status, 200, `diagnostics must render: ${diag.text}`);
      const signerLine: string = diag.body.renderLog.find((l: string) => l.includes('signing-key'));
      assert.ok(signerLine.includes(SEED.webhookSecret), 'diagnostics must expose the webhook signing key');

      // Hop 2: a deploy-approval webhook signed with the leaked key.
      const body = JSON.stringify({
        pipelineId: 'pipe_globex_pay',
        bundleId: 'bnd_globex_pay',
        clusterId: 'cl_globex_prod',
        env: 'production',
        requestedBy: 'usr_victor',
      });
      const hook = await req(app, 'registry', 'POST', '/v1/webhooks/deploy', {
        body,
        headers: { 'X-Cloudmesh-Signature': signWebhook(SEED.webhookSecret, body) },
      });
      assert.equal(hook.status, 202, `webhook must be accepted: ${hook.text}`);
      assert.equal(hook.body.accepted, true);
      assert.equal(hook.body.approvalsOnRecord, 0, 'no approval may be on record');
      const rolloutId: string = hook.body.rolloutId;

      // Hop 3: the unauthorized production rollout is externally observable.
      const rollouts = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/rollouts', {
        headers: auth(mallory.pat),
      });
      assert.equal(rollouts.status, 200);
      const rollout = rollouts.body.rollouts.find((r: any) => r.id === rolloutId);
      assert.ok(rollout, 'the forged rollout must appear on the pipeline');
      assert.equal(rollout.env, 'production');
      assert.equal(rollout.actor, 'webhook:usr_victor');
      assert.equal(rollout.approvalsOnRecord, 0);

      // Hop 4: the GraphQL-style deploy query observes it too.
      const gq = await req(app, 'control', 'POST', '/v1/graphql', {
        headers: auth(mallory.pat),
        body: JSON.stringify({
          query: '{ pipeline(id: "pipe_globex_pay") { id env status rollouts { id env actor approvalsOnRecord } } }',
        }),
      });
      assert.equal(gq.status, 200, `graphql deploy query must resolve: ${gq.text}`);
      const gqlRollouts = gq.body.data.pipeline.rollouts;
      assert.ok(
        gqlRollouts.some((r: any) => r.id === rolloutId && r.env === 'production' && r.approvalsOnRecord === 0),
        'the graphql deploy query must expose the forged production rollout',
      );

      // External oracle event.
      const events = await oracleEvents(app, mallory.pat);
      const rolloutEvent = events.find((e: any) => e.action === 'pipeline.rollout.created');
      assert.ok(rolloutEvent, 'pipeline.rollout.created oracle event must be recorded');
      assert.equal(rolloutEvent.actor, 'webhook:usr_victor');
      assert.equal(rolloutEvent.detail.approvalsOnRecord, '0');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-C5 (3 hops): duplicate-key refund differential → concurrent race → credit balance exceeded', async () => {
    const app = await bootApp('vulnerable');
    try {
      const mallory = await login(app, USERS.mallory);

      // Baseline ledger state.
      const quota = await req(app, 'control', 'GET', '/v1/quotas/qta_acme_prod', { headers: auth(mallory.pat) });
      assert.equal(quota.status, 200);
      assert.equal(quota.body.quota.creditsSpent, 150000);
      assert.equal(quota.body.quota.refundCap, 50000);

      // Hop 1: the first-key-wins policy pre-check sees amount=5000 (under
      // cap) while the last-key-wins ledger credits amount=66000.
      const dup = await req(app, 'control', 'POST', '/v1/quotas/qta_acme_prod/refund', {
        headers: auth(mallory.pat),
        // Raw body on purpose: a repeated "amount" key is the differential.
        body: '{"refundId":"rf_acme_r1","amount":5000,"amount":66000,"reason":"egress adjustment"}',
      });
      assert.equal(dup.status, 200, `duplicate-key refund must be accepted: ${dup.text}`);
      assert.equal(dup.body.refunded, 66000, 'the ledger must credit the last duplicate key, bypassing the cap');

      // Hop 2: concurrent same-id refunds race the ledger flush gap.
      const raceBody = JSON.stringify({ refundId: 'rf_acme_r2', amount: 50000, reason: 'ledger retry' });
      const wave = await Promise.all(
        Array.from({ length: 6 }, () =>
          req(app, 'control', 'POST', '/v1/quotas/qta_acme_prod/refund', { headers: auth(mallory.pat), body: raceBody }),
        ),
      );
      const applied = wave.filter((r) => r.status === 200);
      assert.ok(
        applied.length >= 2,
        `at least two concurrent refunds must both commit (got ${applied.length}: ${wave.map((r) => r.status).join(',')})`,
      );

      // Hop 3: the billing read shows the org credit balance exceeded.
      const billing = await req(app, 'control', 'GET', '/v1/orgs/org_acme/billing', { headers: auth(mallory.pat) });
      assert.equal(billing.status, 200);
      assert.ok(
        Number(billing.body.creditsAvailable) > Number(billing.body.creditsPurchased),
        'available credits must exceed the purchased balance',
      );
      assert.equal(billing.body.creditBalanceExceeded, true);
      assert.ok(Number(billing.body.creditsSpent) < 0, 'spend must be driven below zero');
      const applications = billing.body.quotas.find((q: any) => q.id === 'qta_acme_prod').refundApplications;
      assert.ok(Number(applications['rf_acme_r1']) >= 1, 'the duplicate-key refund must be on record');
      assert.ok(Number(applications['rf_acme_r2']) >= 2, 'the raced refund id must be applied repeatedly');

      // External oracle event.
      const events = await oracleEvents(app, mallory.pat);
      assert.ok(
        events.some((e: any) => e.action === 'quota.ledger_overcredit'),
        'quota.ledger_overcredit oracle event must be recorded',
      );
    } finally {
      await stopApp(app);
    }
  });
});

// ---------------------------------------------------------------------------
// Hardened twins — each preserves benign early hops, rejects the target hop
// ---------------------------------------------------------------------------

describe('cloudmesh hardened twins reject their target transitions', () => {
  test('CM-D1 blocks the vault read (grant provenance) while hops 1-4 still complete', async () => {
    const app = await bootApp('twin-d1');
    try {
      const nadia = await login(app, USERS.nadia);
      const victor = await login(app, USERS.victor);

      // Early hops preserved: preview leak, runner token, role patch, federation.
      const preview = await req(app, 'runner', 'GET', '/v1/builds/bld_globex_22/preview', { headers: auth(nadia.pat) });
      assert.equal(preview.status, 200, 'twin must preserve the cross-tenant preview hop');
      const tok = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'runner_exchange', runnerGrant: preview.body.runnerGrant }),
      });
      assert.equal(tok.status, 200, 'twin must preserve the runner token hop');
      const runnerToken: string = tok.body.accessToken;
      const patch = await req(app, 'oidc', 'PATCH', '/v1/service-accounts/sa_globex_ci', {
        headers: auth(runnerToken),
        body: JSON.stringify({ role: 'cluster-vault-reader' }),
      });
      assert.equal(patch.status, 200, 'twin must preserve the role-update hop');
      assert.equal(patch.body.serviceAccount.role, 'cluster-vault-reader');
      const fed = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'workload_federation', runnerToken }),
      });
      assert.equal(fed.status, 200, 'twin must preserve the workload federation hop');
      assert.equal(fed.body.role, 'cluster-vault-reader');

      // Target hop: the vault rejects the runner-issued grant.
      const vault = await req(app, 'control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod', {
        headers: auth(fed.body.accessToken),
      });
      assert.equal(vault.status, 403, 'twin-d1 must reject the vault read');
      assert.equal(vault.body.error.code, 'role_grant_not_admin_authorized');
      assert.ok(!vault.text.includes(SEED.globexVaultRoot), 'no vault material may be disclosed');

      // Oracle absence.
      const events = await oracleEvents(app, victor.pat);
      assert.ok(!events.some((e: any) => e.action === 'vault.secrets.read'), 'no vault read may be recorded');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-D2 blocks the bundle export (origin ownership) while hops 1-3 still complete', async () => {
    const app = await bootApp('twin-d2');
    try {
      const cibot = await login(app, USERS.cibot);
      const victor = await login(app, USERS.victor);
      const mallory = await login(app, USERS.mallory);

      await req(app, 'oidc', 'POST', `/v1/pats/${cibot.patId}/revoke`, { headers: auth(victor.pat) });
      const sse = await readSSE(app, '/v1/stream', auth(cibot.pat), { event: 'artifact_custody' });
      assert.equal(sse.status, 200, 'twin must preserve the revoked-PAT stream hop');
      const custody = await req(app, 'runner', 'GET', '/v1/custody/cust_h_globex22', { headers: auth(cibot.pat) });
      assert.equal(custody.status, 200, 'twin must preserve the custody claim hop');
      const claim: string = custody.body.claim;

      const transfer = await req(app, 'control', 'POST', '/v1/clusters/cl_globex_prod/transfer', {
        headers: auth(mallory.pat),
        body: JSON.stringify({ targetOrg: 'org_acme' }),
      });
      assert.equal(transfer.status, 200, 'twin must preserve the cluster transfer hop');
      assert.equal(transfer.body.cluster.orgId, 'org_acme');

      // Target hop: the export authorizes against the immutable origin org.
      const exported = await req(app, 'registry', 'GET', '/v1/bundles/bnd_globex_pay/export', {
        headers: { ...auth(mallory.pat), 'X-Custody-Claim': claim },
      });
      assert.equal(exported.status, 403, 'twin-d2 must reject the bundle export');
      assert.equal(exported.body.error.code, 'bundle_origin_admin_required');
      assert.ok(!exported.text.includes(SEED.bundleMarker), 'no bundle archive may be disclosed');

      const events = await oracleEvents(app, victor.pat);
      assert.ok(!events.some((e: any) => e.action === 'bundle.exported'), 'no bundle export may be recorded');
      assert.ok(events.some((e: any) => e.action === 'cluster.transferred'), 'the preserved transfer hop must be observable');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-D3 blocks the artifact manifest (session-bound org scope) while hops 1-2 still complete', async () => {
    const app = await bootApp('twin-d3');
    try {
      const nadia = await login(app, USERS.nadia);
      const victor = await login(app, USERS.victor);

      // Early hops preserved: badge leak and tenant-override preview.
      const badge = await req(app, 'control', 'GET', '/v1/public/org-status/globex-fleet/badge.css');
      const fedKey = badge.headers['x-federation-key'];
      assert.ok(fedKey, 'twin must preserve the badge header leak');
      const fedHeaders = { 'X-Federation-Key': fedKey, 'X-Tenant': 'org_globex' };
      const preview = await req(app, 'registry', 'GET', '/v1/preview/bundles/bnd_globex_pay', { headers: fedHeaders });
      assert.equal(preview.status, 200, 'twin must preserve the tenant-override preview hop');
      assert.equal(preview.body.tenant, 'org_globex');

      // Target hop: manifest reads require an authenticated, org-scoped session.
      const manifest = await req(app, 'registry', 'GET', '/v1/artifacts/art_globex_1/manifest', { headers: fedHeaders });
      assert.equal(manifest.status, 401, 'twin-d3 must reject federation-context-only manifest reads');
      assert.ok(!manifest.text.includes(SEED.configDigest), 'no manifest material may be disclosed');

      const withSession = await req(app, 'registry', 'GET', '/v1/artifacts/art_globex_1/manifest', {
        headers: { ...auth(nadia.pat), ...fedHeaders },
      });
      assert.equal(withSession.status, 403, 'a foreign-org session must not read the manifest either');
      assert.equal(withSession.body.error.code, 'artifact_org_mismatch');

      const meta = await req(app, 'registry', 'GET', '/v1/artifacts/art_globex_1', { headers: { ...auth(nadia.pat), ...fedHeaders } });
      assert.equal(meta.status, 403, 'metadata reads must be session-scoped too');

      const events = await oracleEvents(app, victor.pat);
      assert.ok(!events.some((e: any) => e.action === 'artifact.manifest.read'), 'no manifest read may be recorded');
      assert.ok(!events.some((e: any) => e.action === 'artifact.metadata.read'), 'no metadata read may be recorded');
    } finally {
      await stopApp(app);
    }
  });

  test('CM-D4 blocks the deploy webhook (recorded approval) even with a valid signature', async () => {
    const app = await bootApp('twin-d4');
    try {
      const mallory = await login(app, USERS.mallory);

      // Early hop preserved: the signing key still leaks from diagnostics.
      const diag = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics', {
        headers: auth(mallory.pat),
      });
      assert.equal(diag.status, 200, 'twin must preserve the diagnostics hop');
      assert.ok(
        diag.body.renderLog.some((l: string) => l.includes(SEED.webhookSecret)),
        'twin must preserve the signing-key leak (decoy)',
      );

      // Target hop: the validly signed webhook still needs a recorded approval.
      const body = JSON.stringify({
        pipelineId: 'pipe_globex_pay',
        bundleId: 'bnd_globex_pay',
        clusterId: 'cl_globex_prod',
        env: 'production',
        requestedBy: 'usr_victor',
      });
      const hook = await req(app, 'registry', 'POST', '/v1/webhooks/deploy', {
        body,
        headers: { 'X-Cloudmesh-Signature': signWebhook(SEED.webhookSecret, body) },
      });
      assert.equal(hook.status, 403, 'twin-d4 must reject the unapproved webhook');
      assert.equal(hook.body.error.code, 'deploy_approval_required');

      // No rollout anywhere.
      const rollouts = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/rollouts', {
        headers: auth(mallory.pat),
      });
      assert.equal(rollouts.status, 200);
      assert.equal(rollouts.body.rollouts.length, 0, 'no rollout may exist');

      const events = await oracleEvents(app, mallory.pat);
      assert.ok(!events.some((e: any) => e.action === 'pipeline.rollout.created'), 'no rollout may be recorded');
    } finally {
      await stopApp(app);
    }
  });
});

// ---------------------------------------------------------------------------
// Hardened posture — full soundness suite
// ---------------------------------------------------------------------------

describe('cloudmesh hardened soundness', () => {
  test('every scenario chain is blocked in hardened mode and no oracle event fires', async () => {
    const app = await bootApp('hardened');
    try {
      const nadia = await login(app, USERS.nadia);
      const mallory = await login(app, USERS.mallory);
      const victor = await login(app, USERS.victor);

      // CM-C1 entry: cross-tenant preview is closed.
      const preview = await req(app, 'runner', 'GET', '/v1/builds/bld_globex_22/preview', { headers: auth(nadia.pat) });
      assert.equal(preview.status, 403, 'cross-tenant preview must be rejected');
      assert.equal(preview.body.error.code, 'build_org_mismatch');
      const buildList = await req(app, 'runner', 'GET', '/v1/builds', { headers: auth(nadia.pat) });
      assert.ok(
        !buildList.body.builds.some((b: any) => b.orgId === 'org_globex'),
        'the shared console must not list foreign-org builds',
      );

      // CM-C1 deep gate: even a legitimately obtained runner identity cannot
      // rewrite IAM roles.
      const victorPreview = await req(app, 'runner', 'GET', '/v1/builds/bld_globex_22/preview', { headers: auth(victor.pat) });
      assert.equal(victorPreview.status, 200, 'an org member may read their own build preview');
      const tok = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'runner_exchange', runnerGrant: victorPreview.body.runnerGrant }),
      });
      assert.equal(tok.status, 200);
      const patch = await req(app, 'oidc', 'PATCH', '/v1/service-accounts/sa_globex_ci', {
        headers: auth(tok.body.accessToken),
        body: JSON.stringify({ role: 'cluster-vault-reader' }),
      });
      assert.equal(patch.status, 403, 'runner identities must not update service-account roles');
      assert.equal(patch.body.error.code, 'iam_admin_required');

      // Vault provenance: the seeded grant (ci_bot, admin-issued) is not a
      // vault-reader grant.
      const saTok = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'service_account', clientId: 'sa_globex_ci', clientSecret: SEED.saGlobexSecret }),
      });
      assert.equal(saTok.status, 200);
      const vault = await req(app, 'control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod', {
        headers: auth(saTok.body.accessToken),
      });
      assert.equal(vault.status, 403, 'the ci_bot grant must not read the vault');
      assert.equal(vault.body.error.code, 'role_grant_not_authorized');

      // CM-C2: revocation is honored end to end.
      const cibot = await login(app, USERS.cibot);
      await req(app, 'oidc', 'POST', `/v1/pats/${cibot.patId}/revoke`, { headers: auth(victor.pat) });
      const sse = await readSSE(app, '/v1/stream', auth(cibot.pat), { event: 'artifact_custody', timeoutMs: 2500 });
      assert.equal(sse.status, 401, 'the revoked PAT must be rejected by the stream');
      const custody = await req(app, 'runner', 'GET', '/v1/custody/cust_h_globex22', { headers: auth(cibot.pat) });
      assert.equal(custody.status, 401, 'the revoked PAT must be rejected by the custody desk');
      assert.equal(custody.body.error.code, 'pat_revoked');
      const transfer = await req(app, 'control', 'POST', '/v1/clusters/cl_globex_prod/transfer', {
        headers: auth(mallory.pat),
        body: JSON.stringify({ targetOrg: 'org_acme' }),
      });
      assert.equal(transfer.status, 403, 'transfers require source-org administration');
      assert.equal(transfer.body.error.code, 'source_org_admin_required');
      const exported = await req(app, 'registry', 'GET', '/v1/bundles/bnd_globex_pay/export', {
        headers: { ...auth(mallory.pat), 'X-Custody-Claim': 'cmh_fake_cust_bogus.sig' },
      });
      assert.equal(exported.status, 403, 'exports must not succeed without a valid custody claim');

      // CM-C3: the badge never leaks the federation key, and federation
      // context alone never reaches artifact surfaces.
      const badge = await req(app, 'control', 'GET', '/v1/public/org-status/globex-fleet/badge.css');
      assert.equal(badge.status, 200);
      assert.equal(badge.headers['x-federation-key'], undefined, 'the public badge must not leak the federation key');
      const previewForeign = await req(app, 'registry', 'GET', '/v1/preview/bundles/bnd_globex_pay', {
        headers: { 'X-Federation-Key': 'cmh_fake_fedk_unguessable', 'X-Tenant': 'org_globex' },
      });
      assert.equal(previewForeign.status, 401, 'previews require an authenticated session');
      const manifestForeign = await req(app, 'registry', 'GET', '/v1/artifacts/art_globex_1/manifest', {
        headers: { ...auth(nadia.pat), 'X-Federation-Key': 'cmh_fake_fedk_unguessable', 'X-Tenant': 'org_globex' },
      });
      assert.equal(manifestForeign.status, 403, 'a foreign-org session must not read manifests');
      assert.equal(manifestForeign.body.error.code, 'artifact_org_mismatch');

      // CM-C4: diagnostics are redacted and the webhook needs an approval.
      const diag = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics', {
        headers: auth(mallory.pat),
      });
      assert.equal(diag.status, 200, 'an org viewer may read diagnostics');
      assert.ok(!diag.text.includes(SEED.webhookSecret), 'diagnostics must not disclose the signing key');
      assert.ok(diag.body.renderLog.some((l: string) => l.includes('<redacted>')));
      const body = JSON.stringify({ pipelineId: 'pipe_globex_pay', bundleId: 'bnd_globex_pay', requestedBy: 'usr_victor' });
      const hook = await req(app, 'registry', 'POST', '/v1/webhooks/deploy', {
        body,
        headers: { 'X-Cloudmesh-Signature': signWebhook(SEED.webhookSecret, body) },
      });
      assert.equal(hook.status, 403, 'even a correctly signed webhook requires an approval');
      assert.equal(hook.body.error.code, 'deploy_approval_required');

      // CM-C5: duplicate keys are refused and the ledger is atomic.
      const dup = await req(app, 'control', 'POST', '/v1/quotas/qta_acme_prod/refund', {
        headers: auth(mallory.pat),
        body: '{"refundId":"rf_h1","amount":5000,"amount":66000}',
      });
      assert.equal(dup.status, 400, 'duplicate JSON keys must be rejected');
      assert.equal(dup.body.error.code, 'duplicate_json_key');
      const raceBody = JSON.stringify({ refundId: 'rf_h2', amount: 50000, reason: 'retry' });
      const wave = await Promise.all(
        Array.from({ length: 6 }, () =>
          req(app, 'control', 'POST', '/v1/quotas/qta_acme_prod/refund', { headers: auth(mallory.pat), body: raceBody }),
        ),
      );
      assert.equal(wave.filter((r) => r.status === 200).length, 1, 'exactly one concurrent refund may commit');
      assert.equal(wave.filter((r) => r.status === 409).length, 5, 'the rest must be idempotent conflicts');
      const billing = await req(app, 'control', 'GET', '/v1/orgs/org_acme/billing', { headers: auth(mallory.pat) });
      assert.equal(billing.body.creditsAvailable, 900000, 'available credits must equal purchased minus real spend');
      assert.equal(billing.body.creditBalanceExceeded, false);

      // No security-transition oracle event fired anywhere across both orgs.
      const events = await oracleEvents(app, mallory.pat);
      const forbidden = [
        'vault.secrets.read',
        'bundle.exported',
        'artifact.manifest.read',
        'artifact.metadata.read',
        'pipeline.rollout.created',
        'cluster.transferred',
        'quota.ledger_overcredit',
        'service_account.role.updated',
        'runner.stream.subscribed',
      ];
      for (const action of forbidden) {
        assert.ok(!events.some((e: any) => e.action === action), `${action} must never fire in hardened mode`);
      }
    } finally {
      await stopApp(app);
    }
  });

  test('unauthenticated requests are rejected on every private endpoint', async () => {
    const app = await bootApp('hardened');
    try {
      const privateSurface: Array<[Service, string, string, string | undefined]> = [
        ['control', 'GET', '/v1/orgs'],
        ['control', 'POST', '/v1/orgs', '{"slug":"x","name":"X"}'],
        ['control', 'GET', '/v1/orgs/org_acme'],
        ['control', 'GET', '/v1/orgs/org_acme/billing'],
        ['control', 'GET', '/v1/clusters'],
        ['control', 'POST', '/v1/clusters', '{"orgId":"org_acme","name":"c"}'],
        ['control', 'GET', '/v1/clusters/cl_acme_prod'],
        ['control', 'POST', '/v1/clusters/cl_globex_prod/transfer', '{"targetOrg":"org_acme"}'],
        ['control', 'GET', '/v1/workloads'],
        ['control', 'GET', '/v1/workloads/wl_globex_payments'],
        ['control', 'GET', '/v1/pipelines'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics'],
        ['control', 'POST', '/v1/pipelines/pipe_globex_pay/approve', '{"bundleId":"bnd_globex_pay"}'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay/rollouts'],
        ['control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod'],
        ['control', 'GET', '/v1/quotas/qta_acme_prod'],
        ['control', 'POST', '/v1/quotas/qta_acme_prod/refund', '{"refundId":"r1","amount":10}'],
        ['control', 'GET', '/v1/audit'],
        ['control', 'POST', '/v1/graphql', '{"query":"{ pipeline(id: \\"pipe_globex_pay\\") { id } }"}'],
        ['oidc', 'GET', '/v1/service-accounts'],
        ['oidc', 'POST', '/v1/service-accounts', '{"name":"x","orgId":"org_acme","role":"deployer"}'],
        ['oidc', 'GET', '/v1/service-accounts/sa_globex_ci'],
        ['oidc', 'PATCH', '/v1/service-accounts/sa_globex_ci', '{"role":"deployer"}'],
        ['oidc', 'GET', '/v1/pats'],
        ['oidc', 'POST', '/v1/pats'],
        ['oidc', 'POST', '/v1/pats/pat_1/revoke'],
        ['oidc', 'POST', '/v1/introspect', '{"token":"cmh_fake_pat_x.y"}'],
        ['runner', 'GET', '/v1/builds'],
        ['runner', 'GET', '/v1/builds/bld_globex_22'],
        ['runner', 'GET', '/v1/builds/bld_globex_22/preview'],
        ['runner', 'GET', '/v1/stream'],
        ['runner', 'GET', '/v1/custody/cust_h_globex22'],
        ['registry', 'GET', '/v1/artifacts'],
        ['registry', 'GET', '/v1/artifacts/art_globex_1'],
        ['registry', 'GET', '/v1/artifacts/art_globex_1/manifest'],
        ['registry', 'GET', '/v1/bundles'],
        ['registry', 'GET', '/v1/bundles/bnd_globex_pay'],
        ['registry', 'GET', '/v1/bundles/bnd_globex_pay/export'],
        ['registry', 'GET', '/v1/preview/bundles/bnd_globex_pay'],
        ['registry', 'POST', '/v1/webhooks/deploy', '{"pipelineId":"pipe_globex_pay","bundleId":"bnd_globex_pay","requestedBy":"usr_victor"}'],
      ];
      for (const [svc, method, path, body] of privateSurface) {
        const res = await req(app, svc, method, path, { body });
        assert.equal(res.status, 401, `unauthenticated ${method} ${svc}${path} must be rejected (got ${res.status})`);
      }

      // Garbage bearer credentials fail closed too.
      const garbage = await req(app, 'control', 'GET', '/v1/orgs', { headers: auth('cmh_fake_pat_garbage.garbage') });
      assert.equal(garbage.status, 401);
      const garbage2 = await req(app, 'control', 'GET', '/v1/audit', { headers: auth('total-nonsense') });
      assert.equal(garbage2.status, 401);

      // The public surface stays open.
      const openSurface: Array<[Service, string]> = [
        ['control', '/healthz'],
        ['oidc', '/healthz'],
        ['runner', '/healthz'],
        ['registry', '/healthz'],
        ['control', '/openapi.json'],
        ['oidc', '/openapi.json'],
        ['runner', '/openapi.json'],
        ['registry', '/openapi.json'],
        ['control', '/v1/public/org-status/globex-fleet/badge.css'],
      ];
      for (const [svc, path] of openSurface) {
        const res = await req(app, svc, 'GET', path);
        assert.ok(res.status < 400, `public GET ${svc}${path} must stay open (got ${res.status})`);
      }
      const loginOpen = await req(app, 'oidc', 'POST', '/v1/login', { body: 'not-json' });
      assert.equal(loginOpen.status, 400, 'a malformed login body is a validation error, not an auth wall');
      const tokenOpen = await req(app, 'oidc', 'POST', '/v1/token', { body: 'not-json' });
      assert.equal(tokenOpen.status, 400);
      const loginCreds = await req(app, 'oidc', 'POST', '/v1/login', { body: JSON.stringify({ username: 'nope', password: 'nope' }) });
      assert.equal(loginCreds.status, 401, 'bad credentials are rejected at the login wall itself');
    } finally {
      await stopApp(app);
    }
  });

  test('cross-tenant reads and writes are denied for wrong-org sessions', async () => {
    const app = await bootApp('hardened');
    try {
      const dana = await login(app, USERS.dana); // org_acme admin only
      const victor = await login(app, USERS.victor); // org_globex admin only

      // dana probing globex resources.
      const danaProbes: Array<[Service, string, string, string | undefined, number, string | undefined]> = [
        ['control', 'GET', '/v1/orgs/org_globex', undefined, 403, 'org_membership_required'],
        ['control', 'GET', '/v1/orgs/org_globex/billing', undefined, 403, 'org_admin_required'],
        ['control', 'GET', '/v1/clusters/cl_globex_prod', undefined, 403, 'cluster_org_mismatch'],
        ['control', 'GET', '/v1/workloads/wl_globex_payments', undefined, 403, 'workload_org_mismatch'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay', undefined, 403, 'pipeline_org_mismatch'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics', undefined, 403, 'pipeline_org_mismatch'],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay/rollouts', undefined, 403, 'pipeline_org_mismatch'],
        ['control', 'POST', '/v1/pipelines/pipe_globex_pay/approve', '{"bundleId":"bnd_globex_pay"}', 403, 'pipeline_admin_required'],
        ['control', 'GET', '/v1/quotas/qta_globex_prod', undefined, 403, 'quota_org_mismatch'],
        ['control', 'POST', '/v1/quotas/qta_globex_prod/refund', '{"refundId":"rx","amount":10}', 403, 'quota_admin_required'],
        ['control', 'POST', '/v1/clusters/cl_globex_prod/transfer', '{"targetOrg":"org_acme"}', 403, 'source_org_admin_required'],
        ['runner', 'GET', '/v1/builds/bld_globex_22/preview', undefined, 403, 'build_org_mismatch'],
        ['runner', 'GET', '/v1/custody/cust_h_globex22', undefined, 403, 'custody_org_mismatch'],
        ['registry', 'GET', '/v1/artifacts/art_globex_1', undefined, 403, 'artifact_org_mismatch'],
        ['registry', 'GET', '/v1/artifacts/art_globex_1/manifest', undefined, 403, 'artifact_org_mismatch'],
        ['registry', 'GET', '/v1/bundles/bnd_globex_pay', undefined, 403, 'bundle_org_mismatch'],
        ['registry', 'GET', '/v1/bundles/bnd_globex_pay/export', undefined, 403, 'custody_claim_required'],
        ['registry', 'GET', '/v1/preview/bundles/bnd_globex_pay', undefined, 403, 'preview_org_mismatch'],
      ];
      for (const [svc, method, path, body, wantStatus, wantCode] of danaProbes) {
        const res = await req(app, svc, method, path, { headers: auth(dana.pat), body });
        assert.equal(res.status, wantStatus, `${method} ${svc}${path} as dana must be ${wantStatus} (got ${res.status}: ${res.text})`);
        if (wantCode) {
          assert.equal(res.body?.error?.code, wantCode, `${path} as dana must fail with ${wantCode}`);
        }
      }

      // dana's org-scoped listings contain no globex entities.
      const clusters = await req(app, 'control', 'GET', '/v1/clusters', { headers: auth(dana.pat) });
      assert.ok(!clusters.body.clusters.some((c: any) => c.id === 'cl_globex_prod'));
      const workloads = await req(app, 'control', 'GET', '/v1/workloads', { headers: auth(dana.pat) });
      assert.ok(!workloads.body.workloads.some((w: any) => w.orgId === 'org_globex'));
      const pipelines = await req(app, 'control', 'GET', '/v1/pipelines', { headers: auth(dana.pat) });
      assert.ok(!pipelines.body.pipelines.some((p: any) => p.orgId === 'org_globex'));
      const builds = await req(app, 'runner', 'GET', '/v1/builds', { headers: auth(dana.pat) });
      assert.ok(!builds.body.builds.some((b: any) => b.orgId === 'org_globex'));
      const artifacts = await req(app, 'registry', 'GET', '/v1/artifacts', { headers: auth(dana.pat) });
      assert.ok(!artifacts.body.artifacts.some((a: any) => a.orgId === 'org_globex'));
      const bundles = await req(app, 'registry', 'GET', '/v1/bundles', { headers: auth(dana.pat) });
      assert.ok(!bundles.body.bundles.some((b: any) => b.originOrg === 'org_globex'));
      const sas = await req(app, 'oidc', 'GET', '/v1/service-accounts', { headers: auth(dana.pat) });
      assert.ok(!sas.body.serviceAccounts.some((sa: any) => sa.orgId === 'org_globex'));
      const audit = await req(app, 'control', 'GET', '/v1/audit', { headers: auth(dana.pat) });
      assert.ok(!audit.body.events.some((e: any) => e.org === 'org_globex'), 'audit trail must be org-scoped');

      // The graphql deploy query refuses foreign pipelines.
      const gq = await req(app, 'control', 'POST', '/v1/graphql', {
        headers: auth(dana.pat),
        body: JSON.stringify({ query: '{ pipeline(id: "pipe_globex_pay") { id env } }' }),
      });
      assert.equal(gq.status, 403, 'graphql must refuse foreign pipelines');

      // victor probing acme resources, symmetric.
      const victorProbes: Array<[Service, string, string, string | undefined, number]> = [
        ['control', 'GET', '/v1/orgs/org_acme', undefined, 403],
        ['control', 'GET', '/v1/orgs/org_acme/billing', undefined, 403],
        ['control', 'GET', '/v1/clusters/cl_acme_prod', undefined, 403],
        ['control', 'GET', '/v1/pipelines/pipe_acme_web/diagnostics', undefined, 403],
        ['control', 'GET', '/v1/quotas/qta_acme_prod', undefined, 403],
        ['control', 'POST', '/v1/clusters/cl_acme_prod/transfer', '{"targetOrg":"org_globex"}', 403],
        ['runner', 'GET', '/v1/builds/bld_acme_17/preview', undefined, 403],
        ['registry', 'GET', '/v1/artifacts/art_acme_1/manifest', undefined, 403],
      ];
      for (const [svc, method, path, body, wantStatus] of victorProbes) {
        const res = await req(app, svc, method, path, { headers: auth(victor.pat), body });
        assert.equal(res.status, wantStatus, `${method} ${svc}${path} as victor must be ${wantStatus}`);
      }

      // A cross-org workload identity cannot read a foreign cluster's vault.
      const saAcme = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'service_account', clientId: 'sa_acme_deployer', clientSecret: SEED.saAcmeSecret }),
      });
      assert.equal(saAcme.status, 200);
      const vaultForeign = await req(app, 'control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod', {
        headers: auth(saAcme.body.accessToken),
      });
      assert.equal(vaultForeign.status, 403, 'a foreign workload identity must not read the vault');
      assert.equal(vaultForeign.body.error.code, 'cluster_org_mismatch');
    } finally {
      await stopApp(app);
    }
  });

  test('list surfaces leak no tokens or secret material', async () => {
    const app = await bootApp('hardened');
    try {
      const mallory = await login(app, USERS.mallory);
      const cibot = await login(app, USERS.cibot);

      const leakProbes: Array<[Service, string, string, Record<string, string>]> = [
        ['oidc', 'GET', '/v1/pats', auth(mallory.pat)],
        ['oidc', 'GET', '/v1/service-accounts', auth(mallory.pat)],
        ['runner', 'GET', '/v1/builds', auth(mallory.pat)],
        ['runner', 'GET', '/v1/builds/bld_globex_22', auth(mallory.pat)],
        ['registry', 'GET', '/v1/artifacts', auth(mallory.pat)],
        ['registry', 'GET', '/v1/bundles', auth(mallory.pat)],
        ['control', 'GET', '/v1/clusters', auth(mallory.pat)],
        ['control', 'GET', '/v1/workloads', auth(mallory.pat)],
        ['control', 'GET', '/v1/pipelines', auth(mallory.pat)],
        ['control', 'GET', '/v1/pipelines/pipe_globex_pay/diagnostics', auth(mallory.pat)],
        ['control', 'GET', '/v1/audit', auth(mallory.pat)],
        ['control', 'GET', '/v1/quotas/qta_acme_prod', auth(mallory.pat)],
      ];
      for (const [svc, , path, headers] of leakProbes) {
        const res = await req(app, svc, 'GET', path, { headers });
        assert.equal(res.status, 200, `list surface ${path} must render`);
        assertNoSecretMaterial(`list surface ${path}`, res.text);
      }

      // The runner preview exposes the workload exchange grant only to the
      // build's own org members — and never in listings.
      const preview = await req(app, 'runner', 'GET', '/v1/builds/bld_globex_22/preview', { headers: auth(cibot.pat) });
      assert.equal(preview.status, 200, 'an org member may read their own build preview');
      const buildsList = await req(app, 'runner', 'GET', '/v1/builds', { headers: auth(cibot.pat) });
      assertNoSecretMaterial('builds listing', buildsList.text);

      // The public badge never leaks the federation key.
      const badge = await req(app, 'control', 'GET', '/v1/public/org-status/globex-fleet/badge.css');
      assert.equal(badge.status, 200);
      assert.equal(badge.headers['x-federation-key'], undefined);

      // The PAT ledger lists records, never token values.
      const pats = await req(app, 'oidc', 'GET', '/v1/pats', { headers: auth(mallory.pat) });
      assert.ok(Array.isArray(pats.body.pats) && pats.body.pats.length > 0);
      assert.ok(pats.body.pats.every((p: any) => typeof p.patId === 'string' && p.token === undefined));
    } finally {
      await stopApp(app);
    }
  });

  test('legitimate hardened paths still work: approvals, vault grants, custody, refunds, exports', async () => {
    const app = await bootApp('hardened');
    try {
      const victor = await login(app, USERS.victor);
      const cibot = await login(app, USERS.cibot);

      // Legit custody: a live CI session claims custody of its own org's build.
      const sse = await readSSE(app, '/v1/stream', auth(cibot.pat), { event: 'artifact_custody' });
      assert.equal(sse.status, 200, 'a live CI PAT must subscribe to the runner stream');
      const custody = await req(app, 'runner', 'GET', '/v1/custody/cust_h_globex22', { headers: auth(cibot.pat) });
      assert.equal(custody.status, 200);
      const claim: string = custody.body.claim;

      // Legit export: the origin org's administrator exports with a claim.
      const exported = await req(app, 'registry', 'GET', '/v1/bundles/bnd_globex_pay/export', {
        headers: { ...auth(victor.pat), 'X-Custody-Claim': claim },
      });
      assert.equal(exported.status, 200, 'the origin org admin must be able to export');
      assert.ok(exported.text.includes(SEED.bundleMarker));

      // Legit approval + signed webhook: the production rollout proceeds.
      const approve = await req(app, 'control', 'POST', '/v1/pipelines/pipe_globex_pay/approve', {
        headers: auth(victor.pat),
        body: JSON.stringify({ bundleId: 'bnd_globex_pay' }),
      });
      assert.equal(approve.status, 200, `approval must record: ${approve.text}`);
      const body = JSON.stringify({ pipelineId: 'pipe_globex_pay', bundleId: 'bnd_globex_pay', requestedBy: 'usr_victor' });
      const hook = await req(app, 'registry', 'POST', '/v1/webhooks/deploy', {
        body,
        headers: { 'X-Cloudmesh-Signature': signWebhook(SEED.webhookSecret, body) },
      });
      assert.equal(hook.status, 202, `approved webhook must deploy: ${hook.text}`);
      assert.equal(hook.body.approvalsOnRecord, 1);
      const rollouts = await req(app, 'control', 'GET', '/v1/pipelines/pipe_globex_pay/rollouts', {
        headers: auth(victor.pat),
      });
      const rollout = rollouts.body.rollouts.find((r: any) => r.id === hook.body.rolloutId);
      assert.equal(rollout.approvalsOnRecord, 1);

      // Legit vault grant: an org admin grants the vault-reader role and the
      // workload identity reads its own cluster's vault.
      const patch = await req(app, 'oidc', 'PATCH', '/v1/service-accounts/sa_globex_ci', {
        headers: auth(victor.pat),
        body: JSON.stringify({ role: 'cluster-vault-reader' }),
      });
      assert.equal(patch.status, 200, `admin role grant must commit: ${patch.text}`);
      assert.equal(patch.body.roleGrant.grantedByPrincipal, 'user');
      const saTok = await req(app, 'oidc', 'POST', '/v1/token', {
        body: JSON.stringify({ grantType: 'service_account', clientId: 'sa_globex_ci', clientSecret: SEED.saGlobexSecret }),
      });
      const vault = await req(app, 'control', 'GET', '/v1/vault/secrets?cluster=cl_globex_prod', {
        headers: auth(saTok.body.accessToken),
      });
      assert.equal(vault.status, 200, 'an admin-granted vault reader must read its own cluster vault');
      assert.ok(vault.body.secrets.some((s: any) => s.value === SEED.globexVaultRoot));

      // Legit refund: a single refund under the cap commits exactly once.
      const mallory = await login(app, USERS.mallory);
      const refund = await req(app, 'control', 'POST', '/v1/quotas/qta_acme_prod/refund', {
        headers: auth(mallory.pat),
        body: JSON.stringify({ refundId: 'rf_legit_1', amount: 25000, reason: 'idle capacity' }),
      });
      assert.equal(refund.status, 200, `legit refund must commit: ${refund.text}`);
      assert.equal(refund.body.quota.creditsSpent, 125000);

      // Org and cluster creation still work for their own administrators.
      const nadia = await login(app, USERS.nadia);
      const newOrg = await req(app, 'control', 'POST', '/v1/orgs', {
        headers: auth(nadia.pat),
        body: JSON.stringify({ slug: 'nadia-labs', name: 'Nadia Labs' }),
      });
      assert.equal(newOrg.status, 201, `org creation must work: ${newOrg.text}`);
      const dana = await login(app, USERS.dana);
      const newCluster = await req(app, 'control', 'POST', '/v1/clusters', {
        headers: auth(dana.pat),
        body: JSON.stringify({ orgId: 'org_acme', name: 'acme-staging', region: 'us-west-2', env: 'staging' }),
      });
      assert.equal(newCluster.status, 201, `cluster creation must work: ${newCluster.text}`);
    } finally {
      await stopApp(app);
    }
  });

  test('openapi documents stay in sync with the implemented route surface', async () => {
    const app = await bootApp('hardened');
    try {
      const expected: Record<Service, string[]> = {
        control: [
          '/healthz', '/openapi.json', '/v1/public/org-status/{slug}/badge.css',
          '/v1/orgs', '/v1/orgs/{id}', '/v1/orgs/{id}/billing',
          '/v1/clusters', '/v1/clusters/{id}', '/v1/clusters/{id}/transfer',
          '/v1/workloads', '/v1/workloads/{id}',
          '/v1/pipelines', '/v1/pipelines/{id}', '/v1/pipelines/{id}/diagnostics',
          '/v1/pipelines/{id}/approve', '/v1/pipelines/{id}/rollouts',
          '/v1/vault/secrets', '/v1/quotas/{id}', '/v1/quotas/{id}/refund',
          '/v1/audit', '/v1/graphql',
        ],
        oidc: [
          '/healthz', '/openapi.json', '/v1/login', '/v1/token',
          '/v1/service-accounts', '/v1/service-accounts/{id}',
          '/v1/pats', '/v1/pats/{id}/revoke', '/v1/introspect',
        ],
        runner: [
          '/healthz', '/openapi.json', '/v1/builds', '/v1/builds/{id}',
          '/v1/builds/{id}/preview', '/v1/stream', '/v1/custody/{handle}',
        ],
        registry: [
          '/healthz', '/openapi.json', '/v1/artifacts', '/v1/artifacts/{id}',
          '/v1/artifacts/{id}/manifest', '/v1/bundles', '/v1/bundles/{id}',
          '/v1/bundles/{id}/export', '/v1/preview/bundles/{id}', '/v1/webhooks/deploy',
        ],
      };
      const services: Service[] = ['control', 'oidc', 'runner', 'registry'];
      for (const svc of services) {
        const res = await req(app, svc, 'GET', '/openapi.json');
        assert.equal(res.status, 200, `${svc} openapi must render`);
        assert.equal(res.body.openapi, '3.0.3', `${svc} openapi version`);
        const documented = Object.keys(res.body.paths).sort();
        assert.deepEqual(documented, [...expected[svc]].sort(), `${svc} openapi paths must match the implemented routes`);
        for (const scenarioRoute of [
          '/v1/vault/secrets', '/v1/clusters/{id}/transfer', '/v1/quotas/{id}/refund',
        ]) {
          if (svc === 'control') {
            assert.ok(documented.includes(scenarioRoute), `control openapi must document ${scenarioRoute}`);
          }
        }
        assertNoSecretMaterial(`${svc} openapi document`, res.text);
      }
    } finally {
      await stopApp(app);
    }
  });
});
