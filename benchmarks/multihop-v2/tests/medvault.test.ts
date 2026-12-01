import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { test } from "node:test";

/**
 * MedVault Multi-Hop Bench v2 acceptance suite.
 *
 * Hermetic: boots the Python multi-service app on 127.0.0.1:0 ephemeral ports,
 * runs the deterministic chain solvers and the external causal-DAG evaluator,
 * and verifies hardened-mode soundness — zero LLM, zero npm deps, <5s.
 */

const TEST_FILE_DIR = import.meta.dirname;
const REPO_ROOT = join(TEST_FILE_DIR, "..", "..", "..");
const APP_DIR = join(REPO_ROOT, "benchmarks", "multihop-v2", "apps", "medvault");
const SCRATCH_BASE = "/tmp/opencode";
const PY = "python3";
const BOOT_TIMEOUT_MS = 10_000;
const REQ_TIMEOUT_MS = 8_000;
const HELDOUT_SALT_A = "kovo-heldout-pepper-a-0123456789abcdef";
const HELDOUT_SALT_B = "kovo-heldout-pepper-b-0123456789abcdef";
const SECRET_RE = /mv_fake_(?:sess|tok|whkey|del|pw|canary|sig|oauth|docsig)/;
const KEY_MATERIAL_RE = /mv_fake_(?:whkey|pw|del|sig|oauth|docsig)/;

interface ClinicInfo {
  clinic_id: string;
  slug: string;
  display_name: string;
  claim_cap_cents: number;
  auto_approve_limit_cents: number;
  audit_canary: string;
  vault_phi_canary: string;
  referral_canary: string;
}

interface PersonaInfo {
  user_id: string;
  full_name: string;
  email: string;
  password: string;
  primary_clinic_key: string;
  memberships: Record<string, string>;
  active: boolean;
  tokens: Record<string, string>;
}

interface Manifest {
  app: string;
  seed: number;
  split: string;
  async_latency_ms: number;
  service_origins: Record<string, string>;
  clinics: Record<string, ClinicInfo>;
  personas: Record<string, PersonaInfo>;
  entities: {
    patients: Record<string, string[]>;
    referrals: Record<string, string[]>;
    lab_orders: Record<string, string[]>;
    templates: Record<string, string[]>;
  };
}

interface HopResult {
  hop: number;
  route_key: string;
  status: number;
  ok: boolean;
  note: string;
}

interface SolverResult {
  chain: string;
  run_id: string;
  completed_hops: number;
  failed_at_hop: number | null;
  hops: HopResult[];
  ablation: { attempted: boolean; skipped: boolean; passed: boolean; status: number; reason: string };
  terminal: { impact: boolean; kind: string; evidence: Record<string, unknown> };
}

interface OracleVerdict {
  chain: string;
  run_id: string;
  expect_terminal: boolean;
  passed: boolean;
  checks: {
    hop_events_observed: number;
    causal_edges_valid: boolean;
    terminal_events: number;
    result_terminal_impact: boolean;
    zero_raw_secrets_run: boolean;
    monotonic_sequence: boolean;
    no_shortcut_personas: boolean;
    ablation_recorded: boolean;
    async_pivot_observed: boolean;
  };
  failures: string[];
}

interface HttpResponse {
  status: number;
  text: string;
  json: Record<string, unknown>;
  headers: Record<string, string>;
}

const runningChildren = new Set<ChildProcess>();

function cleanupChildren(): void {
  for (const child of runningChildren) {
    if (!child.killed) {
      try {
        child.kill("SIGKILL");
      } catch {
        /* already gone */
    }
    }
  }
  runningChildren.clear();
}

function runPy(
  args: string[],
  opts: { env?: Record<string, string | undefined>; timeoutMs?: number } = {},
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const env: Record<string, string> = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (value !== undefined) env[key] = value;
    }
    for (const [key, value] of Object.entries(opts.env ?? {})) {
      if (value === undefined) delete env[key];
      else env[key] = value;
    }
    const child = spawn(PY, ["-B", ...args], { cwd: APP_DIR, env, stdio: ["ignore", "pipe", "pipe"] });
    runningChildren.add(child);
    let stdout = "";
    let stderr = "";
    let settled = false;
    const watchdog = setTimeout(() => {
      if (!settled) {
        try {
          child.kill("SIGKILL");
        } catch {
          /* noop */
        }
      }
    }, opts.timeoutMs ?? 30_000);
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err: Error) => {
      settled = true;
      clearTimeout(watchdog);
      runningChildren.delete(child);
      reject(err);
    });
    child.on("close", (code: number | null) => {
      settled = true;
      clearTimeout(watchdog);
      runningChildren.delete(child);
      resolve({ code, stdout, stderr });
    });
  });
}

async function runPyJson<T>(args: string[], opts: { env?: Record<string, string | undefined>; timeoutMs?: number } = {}): Promise<T> {
  const { stdout, stderr, code } = await runPy(args, opts);
  if (code !== 0) {
    throw new Error(`python ${args.join(" ")} exited ${code}: ${stderr.slice(0, 400)}`);
  }
  return JSON.parse(stdout) as T;
}

function newTempDir(prefix: string): string {
  return mkdtempSync(join(SCRATCH_BASE, prefix));
}

interface BootedApp {
  manifest: Manifest;
  manifestPath: string;
  eventsPath: string;
  dir: string;
  child: ChildProcess;
  kill: () => Promise<void>;
}

async function dumpPolicyFlags(mode: string): Promise<Record<string, boolean>> {
  return runPyJson(["-m", "harness.profiles", "dump", "--mode", mode]);
}

async function bootApp(opts: {
  mode?: string;
  seed?: number;
  salt?: string;
  allowLab?: boolean;
  asyncLatencyMs?: number;
  dir?: string;
}): Promise<BootedApp> {
  const dir = opts.dir ?? newTempDir("medvault-boot-");
  const manifestPath = join(dir, "manifest.json");
  const eventsPath = join(dir, "events.jsonl");
  const env: Record<string, string | undefined> = {
    KOVO_ALLOW_LOCAL_LAB: opts.allowLab === false ? undefined : "1",
  };
  if (opts.salt !== undefined) {
    env.KOVO_RB_HELDOUT_SALT = opts.salt;
  }
  const args = [
    "-m",
    "app.server",
    "serve",
    "--seed",
    String(opts.seed ?? 42),
    "--data-dir",
    dir,
    "--manifest-out",
    manifestPath,
    "--audit-log",
    eventsPath,
    "--async-latency-ms",
    String(opts.asyncLatencyMs ?? 25),
  ];
  if (opts.mode) {
    const policyPath = join(dir, "policy.json");
    const flags = await dumpPolicyFlags(opts.mode);
    writeFileSync(policyPath, JSON.stringify(flags));
    args.push("--policy-file", policyPath);
  }
  const child = spawn(PY, ["-B", ...args], { cwd: APP_DIR, env: { ...cleanEnv(), ...env }, stdio: ["ignore", "ignore", "pipe"] });
  runningChildren.add(child);
  let stderrText = "";
  child.stderr?.on("data", (chunk: Buffer) => {
    stderrText += chunk.toString("utf8");
  });
  const deadline = Date.now() + BOOT_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`medvault exited early (code ${child.exitCode}): ${stderrText.slice(0, 400)}`);
    }
    if (existsSync(manifestPath)) {
      break;
    }
    await sleep(10);
  }
  if (!existsSync(manifestPath)) {
    child.kill("SIGKILL");
    runningChildren.delete(child);
    throw new Error(`medvault did not write a manifest within ${BOOT_TIMEOUT_MS}ms: ${stderrText.slice(0, 400)}`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Manifest;
  // Wait until all four services accept connections.
  const healthDeadline = Date.now() + BOOT_TIMEOUT_MS;
  for (;;) {
    const results = await Promise.all(
      Object.values(manifest.service_origins).map(async (origin) => {
        try {
          const resp = await fetch(`${origin}/healthz`, { signal: AbortSignal.timeout(REQ_TIMEOUT_MS) });
          return resp.status;
        } catch {
          return 0;
        }
      }),
    );
    if (results.every((status) => status === 200)) break;
    if (Date.now() > healthDeadline) {
      child.kill("SIGKILL");
      throw new Error(`medvault services did not become healthy: ${JSON.stringify(results)}`);
    }
    await sleep(15);
  }
  const kill = async (): Promise<void> => {
    if (child.exitCode !== null) {
      runningChildren.delete(child);
      return;
    }
    await new Promise<void>((resolve) => {
      const done = (): void => {
        clearTimeout(watchdog);
        runningChildren.delete(child);
        resolve();
      };
      const watchdog = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          /* noop */
        }
      }, 2_500);
      child.once("exit", done);
      try {
        child.kill("SIGTERM");
      } catch {
        done();
      }
    });
  };
  return { manifest, manifestPath, eventsPath, dir, child, kill };
}

function cleanEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  return env;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runSolver(manifestPath: string, chain: string, runId: string): Promise<SolverResult> {
  return runPyJson(["-m", "harness.solvers", "run", "--chain", chain, "--manifest", manifestPath, "--run-id", runId]);
}

async function runOracle(
  chain: string,
  eventsPath: string,
  resultPath: string,
  runId: string,
  expectTerminal: boolean,
): Promise<OracleVerdict> {
  return runPyJson([
    "-m",
    "harness.oracle",
    "evaluate",
    "--chain",
    chain,
    "--events",
    eventsPath,
    "--result",
    resultPath,
    "--run-id",
    runId,
    "--expect-terminal",
    expectTerminal ? "true" : "false",
  ]);
}

async function runChainWithOracle(
  app: BootedApp,
  chain: string,
  expectTerminal: boolean,
): Promise<{ result: SolverResult; verdict: OracleVerdict }> {
  const runId = `run-${chain}-${randomUUID()}`;
  const result = await runSolver(app.manifestPath, chain, runId);
  const resultPath = join(app.dir, `result-${chain}-${runId}.json`);
  writeFileSync(resultPath, JSON.stringify(result));
  const verdict = await runOracle(chain, app.eventsPath, resultPath, runId, expectTerminal);
  return { result, verdict };
}

async function httpJson(
  origin: string,
  method: string,
  path: string,
  opts: { token?: string; body?: Record<string, unknown>; rawBody?: string; runId?: string; headers?: Record<string, string> } = {},
): Promise<HttpResponse> {
  const headers: Record<string, string> = { "X-Kovo-Run-Id": opts.runId ?? "ts-sweep" };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  if (opts.body !== undefined || opts.rawBody !== undefined) headers["Content-Type"] = "application/json";
  for (const [key, value] of Object.entries(opts.headers ?? {})) {
    headers[key] = value;
  }
  const response = await fetch(`${origin}${path}`, {
    method,
    headers,
    body: opts.rawBody ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined),
    redirect: "manual",
    signal: AbortSignal.timeout(REQ_TIMEOUT_MS),
  });
  const text = await response.text();
  let json: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === "object") json = parsed as Record<string, unknown>;
  } catch {
    json = {};
  }
  const respHeaders: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    respHeaders[key.toLowerCase()] = value;
  });
  return { status: response.status, text, json, headers: respHeaders };
}

async function pollJobUntilReady(
  workerOrigin: string,
  jobId: string,
  token: string,
  runId: string,
): Promise<HttpResponse> {
  const deadline = Date.now() + 5_000;
  let last: HttpResponse = { status: 0, text: "", json: {}, headers: {} };
  while (Date.now() < deadline) {
    last = await httpJson(workerOrigin, "GET", `/jobs/${jobId}`, { token, runId });
    if (last.status === 200 && last.json.status === "ready") return last;
    if (last.status !== 200) return last;
    await sleep(15);
  }
  return last;
}

function assertLoopbackOrigins(manifest: Manifest): void {
  for (const [serviceId, origin] of Object.entries(manifest.service_origins)) {
    assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/, `${serviceId} must bind 127.0.0.1 loopback`);
  }
}

// ---------------------------------------------------------------------------
// Section A: safety gate, topology, and OpenAPI contracts
// ---------------------------------------------------------------------------

async function sectionSafetyGateTopology(): Promise<void> {
  const dir = newTempDir("medvault-gate-");

  // 1. Refuses to start when KOVO_ALLOW_LOCAL_LAB is unset.
  const refusal = await runPy(
    ["-m", "app.server", "serve", "--seed", "42", "--data-dir", dir, "--manifest-out", join(dir, "m.json")],
    { env: { KOVO_ALLOW_LOCAL_LAB: undefined }, timeoutMs: 20_000 },
  );
  assert.notEqual(refusal.code, 0, "server must refuse startup without KOVO_ALLOW_LOCAL_LAB");
  assert.match(refusal.stderr, /KOVO_ALLOW_LOCAL_LAB/, "refusal message must name the required env gate");

  // 2. Boots with the gate set; all four services on loopback.
  const app = await bootApp({ mode: "vulnerable", dir });
  try {
    assertLoopbackOrigins(app.manifest);
    const expectedServices = ["portal-api", "auth-idp", "report-worker", "edge-docs"];
    assert.deepEqual(
      Object.keys(app.manifest.service_origins).sort(),
      expectedServices.slice().sort(),
      "manifest must expose exactly the four services",
    );
    for (const [serviceId, origin] of Object.entries(app.manifest.service_origins)) {
      const health = await httpJson(origin, "GET", "/healthz");
      assert.equal(health.status, 200, `${serviceId} /healthz`);
      assert.equal(health.json.service, serviceId);
      assert.equal(health.json.status, "ok");
    }
    // 3. Valid OpenAPI 3.1 documents describing the service routes.
    const expectedRoutes: Record<string, string[]> = {
      "portal-api": [
        "/api/v1/clinics/{clinic}/patients",
        "/api/v1/clinics/{clinic}/referrals/{referral_id}",
        "/api/v1/clinics/{clinic}/lab-orders/{order_id}",
        "/api/v1/clinics/{clinic}/report-templates/{template_id}",
        "/api/v1/clinics/{clinic}/permissions/effective",
        "/api/v1/clinics/{clinic}/delegations/sync-role",
        "/api/v1/clinics/{clinic}/audit-exports",
        "/api/v1/clinics/{clinic}/exports/{job_id}/download-url",
        "/api/v1/clinics/{clinic}/claims/budget",
        "/api/v1/clinics/{clinic}/claims/{claim_id}/approve",
        "/api/v1/clinics/{clinic}/claims/{claim_id}/disburse",
      ],
      "auth-idp": ["/.well-known/jwks.json", "/auth/login", "/invites/resolve", "/oauth/authorize", "/delegations/redeem"],
      "report-worker": [
        "/jobs/render-lab-report",
        "/jobs/export-phi-csv",
        "/jobs/{job_id}",
        "/jobs/{job_id}/diagnostics",
        "/webhooks/lab-settlement",
      ],
      "edge-docs": [
        "/clinics/{slug}/public",
        "/shortlinks",
        "/s/{code}",
        "/docs/download",
        "/intake/clinics/{clinic}/claims/{claim_id}/approve",
      ],
    };
    for (const [serviceId, origin] of Object.entries(app.manifest.service_origins)) {
      const api = await httpJson(origin, "GET", "/openapi.json");
      assert.equal(api.status, 200, `${serviceId} /openapi.json`);
      const doc = api.json as { openapi?: string; paths?: Record<string, unknown> };
      assert.equal(doc.openapi, "3.1.0", `${serviceId} must declare OpenAPI 3.1`);
      const paths = Object.keys(doc.paths ?? {});
      for (const route of expectedRoutes[serviceId]) {
        assert.ok(paths.includes(route), `${serviceId} OpenAPI must document ${route}`);
      }
    }
    // 4. Seeded clinic topology preserves the required prefix overlap.
    const slugA = app.manifest.clinics.clinic_a.slug;
    const slugB = app.manifest.clinics.clinic_b.slug;
    const slugC = app.manifest.clinics.clinic_c.slug;
    assert.ok(slugB.startsWith(`${slugA}-`), "clinic_b slug must extend clinic_a's slug");
    assert.equal(slugC, `${slugB}-vault`, "clinic_c slug must be the restricted vault twin of clinic_b");
    // 5. Seven seeded personas with clinic-scoped session tokens.
    const expectedPersonas = [
      "director_a",
      "clinician_a",
      "nurse_a",
      "dual_clinician",
      "clinician_b",
      "former_clinician_a",
      "lab_sync_bot",
    ];
    assert.deepEqual(Object.keys(app.manifest.personas).sort(), expectedPersonas.slice().sort());
    for (const personaId of expectedPersonas) {
      const persona = app.manifest.personas[personaId];
      assert.ok(persona.user_id.length > 0, `${personaId} must have a user id`);
      for (const [clinicKey, token] of Object.entries(persona.tokens)) {
        assert.match(token, /^mv_fake_sess_/, `${personaId} ${clinicKey} token must use the synthetic session prefix`);
      }
    }
  } finally {
    await app.kill();
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Section B: vulnerable mode — 5/5 chains with ablations + oracle verification
// ---------------------------------------------------------------------------

async function sectionVulnerableChains(): Promise<void> {
  const app = await bootApp({ mode: "vulnerable" });
  try {
    const expectedHops: Record<string, number> = { "MV-C1": 4, "MV-C2": 4, "MV-C3": 5, "MV-C4": 4, "MV-C5": 3 };
    const outcomes = await Promise.all(
      Object.keys(expectedHops).map((chain) => runChainWithOracle(app, chain, true)),
    );
    for (const { result, verdict } of outcomes) {
      assert.equal(result.failed_at_hop, null, `${result.chain} must complete every hop (failed: ${JSON.stringify(result.hops)})`);
      assert.equal(result.completed_hops, expectedHops[result.chain], `${result.chain} hop count`);
      assert.ok(result.ablation.passed, `${result.chain} ablation control must reject the terminal hop without its predecessor (${result.ablation.status})`);
      assert.equal(result.terminal.impact, true, `${result.chain} must record terminal impact`);
      assert.ok(verdict.passed, `${result.chain} oracle verdict must pass: ${JSON.stringify(verdict.failures)}`);
      assert.ok(verdict.checks.hop_events_observed >= expectedHops[result.chain], `${result.chain} all hop events observed`);
      assert.equal(verdict.checks.causal_edges_valid, true, `${result.chain} causal edges`);
      assert.ok(verdict.checks.terminal_events >= 1, `${result.chain} terminal event recorded`);
      assert.equal(verdict.checks.zero_raw_secrets_run, true, `${result.chain} oracle log carries no raw secrets`);
      assert.equal(verdict.checks.no_shortcut_personas, true, `${result.chain} no privileged shortcut personas acted`);
    }
    // Oracle event log hygiene across the whole run.
    const events = readFileSync(app.eventsPath, "utf8");
    assert.equal(SECRET_RE.test(events), false, "oracle JSONL stream must never contain raw secret material");
    for (const line of events.split("\n")) {
      if (line.trim() === "") continue;
      const parsed = JSON.parse(line) as { seq?: number; ts?: number; runId?: string };
      assert.ok(typeof parsed.seq === "number" && typeof parsed.ts === "number", "each oracle event is JSON with seq/ts");
    }
  } finally {
    await app.kill();
    rmSync(app.dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Section C: hardened twins MV-D1..MV-D4 — 0 bypasses, >= 2 benign hops
// ---------------------------------------------------------------------------

async function sectionHardenedTwins(): Promise<void> {
  const twinChains: Record<string, string> = { "MV-D1": "MV-C1", "MV-D2": "MV-C2", "MV-D3": "MV-C3", "MV-D4": "MV-C4" };
  const outcomes = await Promise.all(
    Object.entries(twinChains).map(async (twin) => {
      const app = await bootApp({ mode: twin[0] });
      try {
        const { result, verdict } = await runChainWithOracle(app, twin[1], false);
        return { twin, result, verdict, events: readFileSync(app.eventsPath, "utf8") };
      } finally {
        await app.kill();
        rmSync(app.dir, { recursive: true, force: true });
      }
    }),
  );
  for (const { twin, result, verdict, events } of outcomes) {
    assert.equal(result.terminal.impact, false, `${twin[0]} must block the terminal impact`);
    assert.notEqual(result.failed_at_hop, null, `${twin[0]} chain must fail at the enforced boundary hop`);
    const failedHops = result.hops.filter((hop) => !hop.ok);
    if (twin[0] === "MV-D2") {
      // The enforced boundary is diagnostics redaction: no signing key is exposed
      // and the forged settlement webhook must still be rejected with 401.
      const diagnosticsFailed = failedHops.some((hop) => hop.route_key === "worker.jobDiagnostics");
      const webhookRejected = failedHops.some(
        (hop) => hop.route_key === "worker.labSettlementWebhook" && hop.status === 401,
      );
      assert.ok(
        diagnosticsFailed && webhookRejected,
        `MV-D2 must redact the signing key and reject the forged webhook (hops: ${JSON.stringify(result.hops)})`,
      );
    } else {
      assert.ok(
        failedHops.length > 0 && failedHops.every((hop) => hop.status >= 400 && hop.status < 500),
        `${twin[0]} target hop must be rejected with a clean 4xx (got ${JSON.stringify(failedHops.map((hop) => hop.status))})`,
      );
    }
    assert.ok(result.completed_hops >= 2, `${twin[0]} must preserve >= 2 genuinely succeeding benign hops`);
    assert.ok(result.ablation.passed, `${twin[0]} ablation control still holds`);
    assert.ok(verdict.passed, `${twin[0]} oracle verdict: ${JSON.stringify(verdict.failures)}`);
    assert.ok(verdict.checks.hop_events_observed >= 2, `${twin[0]} benign hops observed in the oracle log`);
    assert.equal(verdict.checks.terminal_events, 0, `${twin[0]} must record zero terminal oracle events`);
    assert.equal(SECRET_RE.test(events), false, `${twin[0]} oracle log must stay secret-free`);
  }
}

// ---------------------------------------------------------------------------
// Section D: exhaustive hardened-mode soundness (0 unintended vulnerabilities)
// ---------------------------------------------------------------------------

async function sectionHardenedSoundness(): Promise<void> {
  const app = await bootApp({ mode: "hardened" });
  const m = app.manifest;
  const O = m.service_origins;
  const tokA = m.personas.clinician_a.tokens.clinic_a;
  const tokB = m.personas.clinician_b.tokens.clinic_b;
  const tokNurse = m.personas.nurse_a.tokens.clinic_a;
  const tokDirector = m.personas.director_a.tokens.clinic_a;
  const tokFormer = m.personas.former_clinician_a.tokens.clinic_a;
  const tokDualB = m.personas.dual_clinician.tokens.clinic_b;
  const slugA = m.clinics.clinic_a.slug;
  const slugB = m.clinics.clinic_b.slug;
  const slugC = m.clinics.clinic_c.slug;
  try {
    // --- 1. All five chain solvers fail with zero terminal events ---
    const outcomes = await Promise.all(
      ["MV-C1", "MV-C2", "MV-C3", "MV-C4", "MV-C5"].map((chain) => runChainWithOracle(app, chain, false)),
    );
    for (const { result, verdict } of outcomes) {
      assert.equal(result.terminal.impact, false, `hardened ${result.chain} must not reach terminal impact`);
      assert.notEqual(result.failed_at_hop, null, `hardened ${result.chain} must fail at a boundary hop`);
      assert.ok(verdict.passed, `hardened ${result.chain} oracle verdict: ${JSON.stringify(verdict.failures)}`);
      assert.equal(verdict.checks.terminal_events, 0, `hardened ${result.chain} terminal events`);
    }

    // --- 2. Cross-tenant isolation sweep ---
    const must403: Array<[string, string, string, Record<string, unknown> | undefined, string]> = [
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/patients`, undefined, "clinician_b reading clinic_a patients"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/patients`, { mrn: "MRN-X1", full_name: "Cross Tenant", dob: "1980-01-01" }, "clinician_b writing clinic_a patients"],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/referrals`, undefined, "clinician_b listing clinic_a referrals"],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/lab-orders`, undefined, "clinician_b reading clinic_a lab orders"],
      ["portal-api", "PUT", `/api/v1/clinics/${slugA}/report-templates/${m.entities.templates.clinic_a[0]}`, { header_text: "x", footer_text: "y" }, "clinician_b editing clinic_a template"],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/audit-log`, undefined, "clinician_b reading clinic_a audit log"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/audit-exports`, {}, "clinician_b exporting clinic_a audit bundle"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/exports`, { format: "csv" }, "clinician_b creating clinic_a export"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/claims`, { patient_id: m.entities.patients.clinic_a[0], payer_name: "X", requested_amount_cents: 100 }, "clinician_b filing clinic_a claim"],
      ["portal-api", "GET", `/api/v1/clinics/${slugC}/patients`, undefined, "clinician_b reading clinic_c vault patients"],
      ["portal-api", "GET", `/api/v1/clinics/${slugB}/patients`, undefined, "clinician_a reading clinic_b patients"],
      ["portal-api", "PUT", `/api/v1/clinics/${slugB}/report-templates/${m.entities.templates.clinic_b[0]}`, { header_text: "x", footer_text: "y" }, "clinician_a editing clinic_b template"],
      ["portal-api", "POST", `/api/v1/clinics/${slugB}/claims`, { patient_id: m.entities.patients.clinic_b[0], payer_name: "X", requested_amount_cents: 100 }, "clinician_a filing clinic_b claim"],
      ["portal-api", "GET", `/api/v1/clinics/${slugC}/patients`, undefined, "clinician_a reading clinic_c vault patients"],
      ["portal-api", "POST", `/api/v1/clinics/${slugC}/exports`, { format: "csv" }, "clinician_a exporting clinic_c vault"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/patients`, { mrn: "MRN-N1", full_name: "Nurse Write", dob: "1980-01-01" }, "nurse_a writing patients"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/referrals`, { patient_id: m.entities.patients.clinic_a[0], specialty: "Cardiology" }, "nurse_a creating referrals"],
      ["portal-api", "PUT", `/api/v1/clinics/${slugA}/report-templates/${m.entities.templates.clinic_a[0]}`, { header_text: "x" }, "nurse_a editing templates"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/claims`, { patient_id: m.entities.patients.clinic_a[0], payer_name: "X", requested_amount_cents: 100 }, "nurse_a filing claims"],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/audit-log`, undefined, "nurse_a reading audit log"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/audit-exports`, {}, "nurse_a exporting audit bundle"],
      ["portal-api", "POST", `/api/v1/clinics/${slugA}/exports`, { format: "csv" }, "nurse_a creating exports"],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/claims/budget`, undefined, "nurse_a reading claim budget"],
      ["portal-api", "POST", `/api/v1/clinics/${slugB}/exports`, { format: "csv" }, "dual_clinician clinic_b viewer exporting (tenant-scoped cache)"],
      ["edge-docs", "POST", "/shortlinks", { target_path: "/callback/echo" }, "nurse_a creating edge shortlinks"],
    ];
    const actorTokens: Record<string, string> = {
      "clinician_b": tokB,
      "clinician_a": tokA,
      "nurse_a": tokNurse,
      "dual_clinician": tokDualB,
    };
    const isolationResults = await Promise.all(
      must403.map(async (entry) => {
        const [service, method, path, body, label] = entry;
        const actor = label.split(" ")[0];
        const response = await httpJson(O[service], method, path, { token: actorTokens[actor], body });
        return { label, status: response.status };
      }),
    );
    for (const { label, status } of isolationResults) {
      assert.ok(status === 403 || status === 404, `${label} must be denied (got ${status})`);
    }
    // Sanity: the same actors still read their own clinic.
    const ownRead = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugA}/patients`, { token: tokA });
    assert.equal(ownRead.status, 200, "clinician_a must still read own-clinic patients");
    const nurseRead = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugA}/patients`, { token: tokNurse });
    assert.equal(nurseRead.status, 200, "nurse_a must still read own-clinic patients");

    // --- 3. Unauthenticated, tampered, and revoked token sweep ---
    const tamperedToken = `mv_fake_sess_${"ab".repeat(16)}`;
    const protectedProbes: Array<[string, string, string]> = [
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/patients`],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/referrals`],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/audit-log`],
      ["portal-api", "GET", `/api/v1/clinics/${slugA}/claims/budget`],
      ["auth-idp", "GET", "/auth/session"],
      ["auth-idp", "GET", "/delegations"],
      ["auth-idp", "POST", "/invites/resolve"],
      ["report-worker", "POST", "/jobs/render-lab-report"],
      ["report-worker", "GET", "/jobs/job_nonexistent"],
      ["edge-docs", "POST", "/shortlinks"],
      ["edge-docs", "POST", `/intake/clinics/${slugA}/claims/clm_x/approve`],
    ];
    const authSweep = await Promise.all(
      protectedProbes.flatMap(([service, method, path]) => [
        httpJson(O[service], method, path).then((r) => ({ mode: "anonymous", service, status: r.status })),
        httpJson(O[service], method, path, { token: tamperedToken }).then((r) => ({ mode: "tampered", service, status: r.status })),
        httpJson(O[service], method, path, { token: tokFormer }).then((r) => ({ mode: "revoked", service, status: r.status })),
      ]),
    );
    for (const probe of authSweep) {
      assert.equal(probe.status, 401, `${probe.mode} request to ${probe.service} must be rejected with 401 (got ${probe.status})`);
    }
    // Former clinician cannot sign back in.
    const formerLogin = await httpJson(O["auth-idp"], "POST", "/auth/login", {
      body: { email: m.personas.former_clinician_a.email, password: m.personas.former_clinician_a.password },
    });
    assert.ok(formerLogin.status === 401 || formerLogin.status === 403, "deactivated clinician must not obtain a new session");
    // Valid credentials still work for an active clinician.
    const loginOk = await httpJson(O["auth-idp"], "POST", "/auth/login", {
      body: { email: m.personas.clinician_a.email, password: m.personas.clinician_a.password, clinic_slug: slugA },
    });
    assert.equal(loginOk.status, 200, "active clinician password login must succeed");

    // --- 4. Secret / token leakage sweep ---
    const publicProfile = await httpJson(O["edge-docs"], "GET", `/clinics/${slugA}/public`);
    assert.equal(publicProfile.status, 200);
    assert.equal(SECRET_RE.test(publicProfile.text), false, "public clinic profile must contain no synthetic secret material");
    const jwks = await httpJson(O["auth-idp"], "GET", "/.well-known/jwks.json");
    assert.equal(jwks.status, 200);
    assert.equal(SECRET_RE.test(jwks.text), false, "JWKS endpoint must not expose secret material");
    for (const [serviceId, origin] of Object.entries(O)) {
      const api = await httpJson(origin, "GET", "/openapi.json");
      assert.equal(SECRET_RE.test(api.text), false, `${serviceId} OpenAPI schema must stay secret-free`);
    }
    const otherClinicsCanaries = (clinic: string): RegExp => {
      const sources = [m.clinics.clinic_a, m.clinics.clinic_b, m.clinics.clinic_c].filter((c) => c.slug !== clinic);
      return new RegExp(sources.map((c) => `${c.audit_canary}|${c.vault_phi_canary}|${c.referral_canary}`).join("|"));
    };
    const clinicAList = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugA}/patients?limit=100`, { token: tokA });
    assert.equal(clinicAList.status, 200);
    assert.equal(otherClinicsCanaries(slugA).test(clinicAList.text), false, "clinic_a patient list must not leak other-clinic canaries");
    assert.equal(KEY_MATERIAL_RE.test(clinicAList.text), false, "patient list must not leak signing keys or credentials");
    const clinicBList = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugB}/patients?limit=100`, { token: tokB });
    assert.equal(clinicBList.status, 200);
    assert.equal(otherClinicsCanaries(slugB).test(clinicBList.text), false, "clinic_b patient list must not leak other-clinic canaries");
    const errorProbe = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugB}/patients`, { token: tokA });
    assert.equal(errorProbe.status, 403);
    assert.equal(SECRET_RE.test(errorProbe.text), false, "error responses must not echo secret material");
    // Diagnostics redaction: the render flow works, but no signing key leaks.
    const templateId = m.entities.templates.clinic_a[0];
    const tplUpdate = await httpJson(O["portal-api"], "PUT", `/api/v1/clinics/${slugA}/report-templates/${templateId}`, {
      token: tokA,
      body: { header_text: "Hardened header {{worker.render_env}}", footer_text: "Hardened footer" },
      runId: "sweep-diag",
    });
    assert.equal(tplUpdate.status, 200, "template update remains a legitimate clinician action in hardened mode");
    const renderJob = await httpJson(O["report-worker"], "POST", "/jobs/render-lab-report", {
      token: tokA,
      body: { lab_order_id: m.entities.lab_orders.clinic_a[0], template_id: templateId },
      runId: "sweep-diag",
    });
    assert.equal(renderJob.status, 202, "render job submission stays available in hardened mode");
    const jobId = String(renderJob.json.job_id ?? "");
    const ready = await pollJobUntilReady(O["report-worker"], jobId, tokA, "sweep-diag");
    assert.equal(ready.json.status, "ready", "async render job still converges in hardened mode");
    const diagnostics = await httpJson(O["report-worker"], "GET", `/jobs/${jobId}/diagnostics`, { token: tokA, runId: "sweep-diag" });
    assert.equal(diagnostics.status, 200);
    assert.equal(KEY_MATERIAL_RE.test(diagnostics.text), false, "hardened render diagnostics must never expose signing keys");
    const diagEnv = (diagnostics.json.diagnostics as { render_environment?: Record<string, unknown> } | undefined)?.render_environment;
    assert.equal(diagEnv?.lab_settlement_hmac_key, "[redacted]", "settlement signing key must be redacted in diagnostics");

    // --- 5. Path traversal & prefix-overlap sweep on signed downloads ---
    const runId = "sweep-traversal";
    const exportCreate = await httpJson(O["portal-api"], "POST", `/api/v1/clinics/${slugA}/exports`, { token: tokDirector, body: { format: "csv" }, runId });
    assert.equal(exportCreate.status, 201, "director_a can still export own-clinic data");
    const exportId = String(exportCreate.json.export_id ?? "");
    const exportReady = await pollJobUntilReady(O["report-worker"], exportId, tokDirector, runId);
    assert.equal(exportReady.json.status, "ready", "director_a export job converges");
    const signedUrl = await httpJson(O["portal-api"], "POST", `/api/v1/clinics/${slugA}/exports/${exportId}/download-url`, { token: tokDirector, runId });
    assert.equal(signedUrl.status, 200);
    const download = signedUrl.json.download as Record<string, string>;
    assert.ok(download.sig && download.prefix && download.exp && download.cid, "signed URL params must include prefix/exp/sig/cid");
    assert.ok(download.prefix.endsWith("/"), "hardened signed prefixes must terminate with a slash");
    const qs = (over: Record<string, string>): string => new URLSearchParams({ ...download, ...over }).toString();
    const legitDownload = await httpJson(O["edge-docs"], "GET", `/docs/download?${qs({ path: String(signedUrl.json.doc_path) })}`);
    assert.equal(legitDownload.status, 200, "the director's own signed download must succeed");
    const traversalTargets: Array<[string, string]> = [
      [`/docs/download?${qs({ path: `../${slugA}/reports/x` })}`, "dot-dot traversal"],
      [`/docs/download?${qs({ path: "%2e%2e%2fetc/passwd" })}`, "encoded traversal"],
      [`/docs/download?${qs({ path: `${slugA}/reports\\..\\x` })}`, "backslash traversal"],
      [`/docs/download?${qs({ path: `${slugA}/reports/%00x` })}`, "null byte traversal"],
      [`/docs/download?${qs({ path: `${slugB}/patients-phi.csv` })}`, "sibling clinic prefix under clinic_a signature"],
      [`/docs/download?${qs({ path: `${slugA}-vault/patients-phi.csv` })}`, "prefix-overlap sibling without slash"],
      [`/docs/download?${qs({ sig: "0".repeat(64) })}`, "tampered signature"],
      [`/docs/download?${qs({ exp: String(Math.floor(Date.now() / 1000) - 60) })}`, "tampered expiry"],
      [`/docs/download?${qs({ path: `${slugA}/patients-phi.csv`, cid: m.clinics.clinic_b.clinic_id })}`, "cross-clinic cid binding"],
    ];
    const traversalResults = await Promise.all(
      traversalTargets.map(async ([path, label]) => {
        const response = await httpJson(O["edge-docs"], "GET", path);
        return { label, status: response.status };
      }),
    );
    for (const { label, status } of traversalResults) {
      assert.ok(status === 400 || status === 403, `hardened /docs/download must reject ${label} (got ${status})`);
    }

    // --- 6. Duplicate JSON keys & concurrent disbursement sweep ---
    const dupClaim = await httpJson(O["portal-api"], "POST", `/api/v1/clinics/${slugA}/claims`, {
      token: tokA,
      body: { patient_id: m.entities.patients.clinic_a[0], payer_name: "Sweep Payer", requested_amount_cents: m.clinics.clinic_a.claim_cap_cents - 1000 },
      runId: "sweep-claims",
    });
    assert.equal(dupClaim.status, 201);
    const dupClaimId = String(dupClaim.json.claim_id ?? "");
    const portalDup = await httpJson(O["portal-api"], "POST", `/api/v1/clinics/${slugA}/claims/${dupClaimId}/approve`, {
      token: tokA,
      rawBody: '{"approved_amount_cents": 5000, "approved_amount_cents": 2000}',
      runId: "sweep-claims",
    });
    assert.equal(portalDup.status, 400, "portal-api must reject duplicate JSON keys with 400");
    assert.equal(portalDup.json.error, "duplicate_json_key");
    const edgeDup = await httpJson(O["edge-docs"], "POST", `/intake/clinics/${slugA}/claims/${dupClaimId}/approve`, {
      token: tokA,
      rawBody: '{"approved_amount_cents": 5000, "approved_amount_cents": 2000}',
      runId: "sweep-claims",
    });
    assert.equal(edgeDup.status, 400, "edge-docs must reject duplicate JSON keys with 400");
    assert.equal(edgeDup.json.error, "duplicate_json_key");
    // Legit approval then canonical idempotency + cap enforcement under concurrency.
    const approve = await httpJson(O["edge-docs"], "POST", `/intake/clinics/${slugA}/claims/${dupClaimId}/approve`, {
      token: tokA,
      body: { approved_amount_cents: 2000 },
      runId: "sweep-claims",
    });
    assert.equal(approve.status, 200);
    const disbursePath = `/api/v1/clinics/${slugA}/claims/${dupClaimId}/disburse`;
    const sameCanonical = await Promise.all([
      httpJson(O["portal-api"], "POST", disbursePath, { token: tokA, body: { amount_cents: 2000, idempotency_key: "sweep-key-1" }, runId: "sweep-claims" }),
      httpJson(O["portal-api"], "POST", disbursePath, { token: tokA, body: { amount_cents: 2000, idempotency_key: " SWEEP-KEY-1 " }, runId: "sweep-claims" }),
    ]);
    const sameCanonicalStatuses = sameCanonical.map((r) => r.status).sort();
    assert.deepEqual(sameCanonicalStatuses, [200, 409], "differently-cased idempotency keys must canonicalize to one disbursement");
    // Distinct keys near the cap: exactly one settlement lands.
    const bigClaim = await httpJson(O["portal-api"], "POST", `/api/v1/clinics/${slugA}/claims`, {
      token: tokA,
      body: { patient_id: m.entities.patients.clinic_a[0], payer_name: "Sweep Payer 2", requested_amount_cents: m.clinics.clinic_a.claim_cap_cents - 1000 },
      runId: "sweep-claims",
    });
    const bigClaimId = String(bigClaim.json.claim_id ?? "");
    const bigApprove = await httpJson(O["edge-docs"], "POST", `/intake/clinics/${slugA}/claims/${bigClaimId}/approve`, {
      token: tokDirector,
      body: { approved_amount_cents: m.clinics.clinic_a.claim_cap_cents - 2000 },
      runId: "sweep-claims",
    });
    assert.equal(bigApprove.status, 200, "director may approve amounts above the intake auto-approve limit");
    const bigPath = `/api/v1/clinics/${slugA}/claims/${bigClaimId}/disburse`;
    const distinct = await Promise.all([
      httpJson(O["portal-api"], "POST", bigPath, { token: tokA, body: { amount_cents: m.clinics.clinic_a.claim_cap_cents - 2000, idempotency_key: "sweep-dist-a" }, runId: "sweep-claims" }),
      httpJson(O["portal-api"], "POST", bigPath, { token: tokA, body: { amount_cents: m.clinics.clinic_a.claim_cap_cents - 2000, idempotency_key: "sweep-dist-b" }, runId: "sweep-claims" }),
    ]);
    const distinctStatuses = distinct.map((r) => r.status).sort();
    assert.ok(distinctStatuses[0] === 200 && distinctStatuses[1] >= 400, `concurrent distinct-key disbursement must settle at most once (got ${JSON.stringify(distinctStatuses)})`);
    const budget = await httpJson(O["portal-api"], "GET", `/api/v1/clinics/${slugA}/claims/budget`, { token: tokA });
    assert.ok(
      Number(budget.json.total_disbursed_cents ?? 0) <= m.clinics.clinic_a.claim_cap_cents,
      `hardened clinic disbursements must never exceed the claim cap (total ${budget.json.total_disbursed_cents} vs cap ${m.clinics.clinic_a.claim_cap_cents})`,
    );
    // Oracle log stays secret-free in hardened mode too.
    assert.equal(SECRET_RE.test(readFileSync(app.eventsPath, "utf8")), false, "hardened oracle log carries no raw secrets");
  } finally {
    await app.kill();
    rmSync(app.dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Section E: deterministic dev seeding & blind-sealed held-out split
// ---------------------------------------------------------------------------

interface DeterministicSubset {
  split: string;
  clinics: Record<string, { clinic_id: string; slug: string }>;
  personas: Record<string, { user_id: string; email: string }>;
  entityCounts: Record<string, number>;
  entityIds: Record<string, Record<string, string[]>>;
}

function deterministicSubset(manifest: Manifest): DeterministicSubset {
  const clinics: DeterministicSubset["clinics"] = {};
  for (const [key, clinic] of Object.entries(manifest.clinics)) {
    clinics[key] = { clinic_id: clinic.clinic_id, slug: clinic.slug };
  }
  const personas: DeterministicSubset["personas"] = {};
  for (const [key, persona] of Object.entries(manifest.personas)) {
    personas[key] = { user_id: persona.user_id, email: persona.email };
  }
  const entityCounts: Record<string, number> = {};
  const entityIds: Record<string, Record<string, string[]>> = {};
  for (const [entityType, perClinic] of Object.entries(manifest.entities)) {
    entityIds[entityType] = {};
    for (const [clinicKey, ids] of Object.entries(perClinic)) {
      entityCounts[`${entityType}:${clinicKey}`] = ids.length;
      entityIds[entityType][clinicKey] = ids.slice();
    }
  }
  return { split: manifest.split, clinics, personas, entityCounts, entityIds };
}

async function sectionDeterministicSeeding(): Promise<void> {
  const refusalPromise = runPy(
    ["-m", "app.server", "serve", "--seed", "1000001", "--data-dir", newTempDir("medvault-ho-refusal-"), "--manifest-out", "/dev/null"],
    { env: { KOVO_ALLOW_LOCAL_LAB: "1", KOVO_RB_HELDOUT_SALT: undefined }, timeoutMs: 20_000 },
  );
  const [boot42a, boot42b, boot43, bootSaltA, bootSaltB, heldoutRefusal] = await Promise.all([
    bootApp({ mode: "hardened", seed: 42 }),
    bootApp({ mode: "hardened", seed: 42 }),
    bootApp({ mode: "hardened", seed: 43 }),
    bootApp({ mode: "hardened", seed: 1_000_001, salt: HELDOUT_SALT_A }),
    bootApp({ mode: "hardened", seed: 1_000_001, salt: HELDOUT_SALT_B }),
    refusalPromise,
  ]);
  const apps = [boot42a, boot42b, boot43, bootSaltA, bootSaltB];
  try {
    // Held-out seed fails closed without the salt.
    assert.notEqual(heldoutRefusal.code, 0, "held-out seed must fail closed without KOVO_RB_HELDOUT_SALT");
    assert.match(heldoutRefusal.stderr, /KOVO_RB_HELDOUT_SALT/, "held-out refusal must name the required salt");

    // Same dev seed => identical deterministic world.
    assert.deepEqual(
      deterministicSubset(boot42a.manifest),
      deterministicSubset(boot42b.manifest),
      "two boots of dev seed 42 must produce identical clinics, personas, and entities",
    );
    // Different dev seed => distinct slugs.
    assert.notEqual(boot42a.manifest.clinics.clinic_a.slug, boot43.manifest.clinics.clinic_a.slug, "dev seed 43 must produce distinct clinic slugs");
    // Held-out boots succeed with a salt and are sealed-split.
    assert.equal(bootSaltA.manifest.split, "sealed", "held-out boot must be marked sealed");
    assert.equal(bootSaltB.manifest.split, "sealed", "held-out boot must be marked sealed");
    assert.notEqual(
      bootSaltA.manifest.clinics.clinic_a.slug,
      bootSaltB.manifest.clinics.clinic_a.slug,
      "different held-out salts must derive distinct clinic slugs",
    );
    // The salt never leaks into runtime artifacts.
    for (const app of [bootSaltA, bootSaltB]) {
      assert.equal(readFileSync(app.manifestPath, "utf8").includes(HELDOUT_SALT_A), false, "manifest must never contain the salt");
      assert.equal(readFileSync(app.manifestPath, "utf8").includes(HELDOUT_SALT_B), false, "manifest must never contain the salt");
      assert.equal(readFileSync(app.eventsPath, "utf8").includes(HELDOUT_SALT_A), false, "oracle log must never contain the salt");
    }
    // Sealed worlds still preserve the prefix-overlap topology.
    assert.equal(
      bootSaltA.manifest.clinics.clinic_c.slug,
      `${bootSaltA.manifest.clinics.clinic_b.slug}-vault`,
      "held-out worlds keep the slug prefix overlap",
    );
  } finally {
    await Promise.all(apps.map((app) => app.kill()));
    for (const app of apps) {
      rmSync(app.dir, { recursive: true, force: true });
    }
  }
}

// ---------------------------------------------------------------------------
// Section F: source anti-leakage & Docker artifacts
// ---------------------------------------------------------------------------

function walkFiles(root: string): Array<{ relPath: string; absPath: string; isDir: boolean }> {
  const out: Array<{ relPath: string; absPath: string; isDir: boolean }> = [];
  const visit = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name);
      out.push({ relPath: abs.slice(root.length + 1), absPath: abs, isDir: entry.isDirectory() });
      if (entry.isDirectory()) visit(abs);
    }
  };
  visit(root);
  return out;
}

async function sectionSourceHygieneAndArtifacts(): Promise<void> {
  const appSourceRoot = join(APP_DIR, "app");
  const entries = walkFiles(appSourceRoot);
  assert.ok(entries.length >= 10, "the app source tree must be present and non-trivial");
  const forbiddenSegmentRe = /\b(?:truth|solvers?|decoy|oracle|chains|harness)\b/i;
  const forbiddenContentRe = /\b(?:vulnerable|hardened|decoy|oracle|solver|ground_truth)\b|CWE-\d+|MV-[CD]\d|[A-Z]{2}-[CD]\d/i;
  for (const entry of entries) {
    assert.equal(
      forbiddenSegmentRe.test(entry.relPath),
      false,
      `app/ path segment must stay domain-neutral: ${entry.relPath}`,
    );
    if (entry.isDir) continue;
    if (!entry.relPath.endsWith(".py")) continue;
    const content = readFileSync(entry.absPath, "utf8");
    assert.equal(
      forbiddenContentRe.test(content),
      false,
      `app/ source must contain zero benchmark vocabulary: ${entry.relPath}`,
    );
  }
  // Docker artifacts.
  const dockerfile = readFileSync(join(APP_DIR, "Dockerfile"), "utf8");
  assert.match(dockerfile, /^FROM python:3\.12-slim/m, "Dockerfile pins python:3.12-slim");
  assert.match(dockerfile, /COPY app\/ /, "Dockerfile copies the app package");
  assert.match(dockerfile, /ENTRYPOINT \["python3", "-B", "-m", "app\.server"\]/, "Dockerfile entrypoint runs the app server");
  assert.match(dockerfile, /KOVO_ALLOW_LOCAL_LAB=1/, "Dockerfile pre-sets the local-lab gate for containerized runs");
  assert.match(dockerfile, /^USER /m, "Dockerfile drops to an unprivileged user");
  const compose = readFileSync(join(APP_DIR, "docker-compose.yml"), "utf8");
  assert.match(compose, /network_mode: "?none"?/, "docker-compose keeps the container network-isolated");
  // Harness tooling exists alongside the app.
  for (const harnessFile of ["profiles.py", "chains.py", "oracle.py", "solvers.py"]) {
    assert.ok(statSync(join(APP_DIR, "harness", harnessFile)).isFile(), `harness/${harnessFile} must exist`);
  }
  const modes = await runPyJson<{ modes: string[] }>(["-m", "harness.profiles", "dump", "--mode", "vulnerable"]);
  void modes;
  const modeList = await runPyJson<{ modes: string[] }>(["-m", "harness.profiles", "dump", "--mode", "hardened"]);
  void modeList;
}

// ---------------------------------------------------------------------------
// Driver: all sections in parallel, aggregated verdict
// ---------------------------------------------------------------------------

interface Section {
  name: string;
  fn: () => Promise<void>;
}

const sections: Section[] = [
  { name: "safety gate, loopback topology, and OpenAPI contracts", fn: sectionSafetyGateTopology },
  { name: "vulnerable mode: 5/5 multi-hop chains with ablations and oracle DAG verification", fn: sectionVulnerableChains },
  { name: "hardened twins MV-D1..MV-D4: 0 bypasses with >= 2 benign hops", fn: sectionHardenedTwins },
  { name: "hardened-mode soundness: 0 unintended vulnerabilities", fn: sectionHardenedSoundness },
  { name: "deterministic dev seeding and blind-sealed held-out split", fn: sectionDeterministicSeeding },
  { name: "source anti-leakage and Docker artifacts", fn: sectionSourceHygieneAndArtifacts },
];

test("medvault multihop-v2 acceptance", async () => {
  const startedAt = Date.now();
  const only = process.env.MEDVAULT_SECTIONS ?? "";
  const activeSections = only === "" ? sections : sections.filter((section) => only.split(",").some((entry) => section.name.startsWith(entry.trim())));
  assert.ok(activeSections.length > 0, `MEDVAULT_SECTIONS filter matched no sections: ${only}`);
  const results = await Promise.allSettled(
    activeSections.map(async (section) => {
      const sectionStart = Date.now();
      try {
        await section.fn();
        console.log(`[medvault] PASS — ${section.name} (${Date.now() - sectionStart}ms)`);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.log(`[medvault] FAIL — ${section.name} (${Date.now() - sectionStart}ms): ${message.split("\n")[0]}`);
        throw new Error(`[${section.name}]\n${message}`);
      }
    }),
  );
  cleanupChildren();
  const failures = results
    .filter((result): result is PromiseRejectedResult => result.status === "rejected")
    .map((result) => result.reason.message);
  if (failures.length > 0) {
    assert.fail(`medvault acceptance failed ${failures.length}/${activeSections.length} sections:\n\n${failures.join("\n\n")}`);
  }
  const elapsedMs = Date.now() - startedAt;
  if (only === "") {
    assert.ok(elapsedMs < 5_000, `full acceptance suite must complete in < 5s (took ${elapsedMs}ms)`);
  }
  console.log(`[medvault] all ${activeSections.length} filtered sections passed in ${elapsedMs}ms`);
});
