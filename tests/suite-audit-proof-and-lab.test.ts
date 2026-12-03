// @isolated: merged audit suites mutate process-global env (KOVO_CONTAINER_SCRATCH_DIR, KOVO_OFFLINE, KOVO_NETWORK_FIXTURE) inside cases
/**
 * Audit regression suite: proof kernel routing, finding lifecycle, compute/lab confinement and bughunt guards.
 *
 * Consolidates the former audit files for the compute/lab/planner architecture findings (worker-parsed
 * Compose, untrusted compute pool limits), proof soundness audits A (registry-routed composite/V8 dispatch,
 * control-socket staging) and B (patch applicability injection, finding lifecycle and export integrity), and
 * the bughunt batch-01 guards for the v9 Option 7 engine (scoped race bursts, no silent failures).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import net from 'node:net'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { eq } from 'drizzle-orm'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { ComposeParseError } from '../src/server/compose-parse.ts'
import { signHostRecord, singleReceiptToComposite, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { extractRepoProgramGraphInWorker, runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { Execution } from '../src/server/execution.ts'
import { HostFactLog, parseBodyFromCarrierText } from '../src/server/host-fact-log.ts'
import { parseAndSanitizeComposeYaml, resolveLabStackServices } from '../src/server/lab-proxy.ts'
import { applyUnifiedDiffToDirectory, LAB_LABELS, LabRunner } from '../src/server/lab-runner.ts'
import type { DockerRunner, LabContainerStore } from '../src/server/lab-runner.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { buildProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import type { ProofReceipt, ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  buildPortableCompositeReceiptRecord,
  exportRunReceiptBundle,
  verifyProofReceiptBundle,
} from '../src/server/receipt-export.ts'
import { redact } from '../src/server/redact.ts'
import { generateAndReviewPatch, verifyPatchApplicability } from '../src/server/remediation/patch-workflow.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { ContainerSupervisor, LAB_OWNER_PID_LABEL } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  closeSharedUntrustedComputePool,
  extractHtmlLinksAndScriptsInWorker,
  extractProgramGraphInWorker,
  jsHarvestInWorker,
  parseComposeInWorker,
  parseJsonOrYamlInWorker,
  runUntrustedTask,
  UntrustedComputePayloadTooLargeError,
  UntrustedComputePool,
  UntrustedComputeTimeoutError,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerJob,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { buildStaticWorkspaceSnapshotInWorker } from '../src/server/static-workspace-snapshot.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { InvariantError, Store } from '../src/server/store.ts'
import { defaultTerminalOracleRegistry, TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import type { TerminalOraclePointerRef, TerminalOraclePolicyContext } from '../src/server/terminal-oracle-registry.ts'
import { parseUnifiedDiff, UnifiedDiffError, validateDiffPath } from '../src/server/unified-diff.ts'
import { evaluateV8OracleFamily } from '../src/server/v8-oracle-families.ts'
import type { HostSignedRecord } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import type { HydratableTranscriptIndex } from '../src/server/v8-oracle-hydrate.ts'
import { compileCausalReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import type { CausalChainCompileInput, CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { buildV9LiveSeam, runOption7V9Engine } from '../src/server/v9/index.ts'
import type {
  ContextMessage,
  EngineHttpRequest,
  EngineHttpResponse,
  EngineRaceBurstRequest,
  InvestigatorAction,
  Option7EngineDeps,
  Option7HttpTransport,
  Option7RaceTransport,
} from '../src/server/v9/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { buildReplayReceipt, extractVariables } from '../src/server/verify/floor/floor-recipe-engine.ts'
import {
  guardConfirmedFindingMutation,
  isGenericSharedAuthOrUtilityEndpoint,
} from '../src/server/verify/inline/exec-verify.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { retestPersistedAgentScript, runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import type { AgentScriptProofResult, V8CompositeProofBundle } from '../src/server/verify/script/agent-script-proof.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/audit-compute-lab-fixes.test.ts.
describe('Audit: compute, lab and planner fixes', () => {
  const createServer = createNetServer

  /**
   * Regression suite for Compute/Lab/Planner architecture audit findings (C2, H3, H4, M-3a):
   *   - C2: LabRunner uses parseComposeInWorker() ParsedComposeDocument directly; never re-parses
   *         raw YAML on the main thread or interpolates host process.env secrets.
   *   - H3: UntrustedComputePool enforces payload size, timeout, and process.env stripping, and
   *         Phase-0 / snapshot / JS / HTML / OpenAPI / ProgramGraph async entrypoints route through it.
   *   - H4: ContainerSupervisor.recoverAll() skips mid-boot runs (inFlightBootIds), inspects active/
   *         orphaned SQLite & persisted container refs before wiping, and exposes recoverOnStartup().
   *   - M-3a: ExecReconPlanner.clearRunState() evicts per-run planner Maps/Sets for one run only.
   */

  function createFakeLabDocker(options: {
    onRun?: (name: string, args: string[]) => Promise<void> | void
  } = {}) {
    const live = new Map<string, { id: string; runId: string; ownerPid?: string }>()
    const removedContainers: string[] = []
    const servers: Array<{ close: (cb: () => void) => void }> = []
    let seq = 0

    const docker: DockerRunner = async args => {
      if (args[0] === 'network' || args[0] === 'volume' || args[0] === 'build' || args[0] === 'exec') return ''
      if (args[0] === 'run') {
        const name = args[args.indexOf('--name') + 1] ?? ''
        if (name.includes('-proxy-')) {
          const mountArg = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
          const dir = mountArg.slice('type=bind,source='.length, mountArg.indexOf(',target='))
          const server = createServer(socket => {
            socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
            socket.on('error', () => undefined)
          })
          await new Promise<void>(resolvePromise => server.listen(join(dir, 'proxy.sock'), resolvePromise))
          servers.push(server)
        }
        seq += 1
        let runId = ''
        let ownerPid: string | undefined
        for (let i = 0; i < args.length; i += 1) {
          if (args[i] === '--label') {
            const val = args[i + 1] ?? ''
            if (val.startsWith(`${LAB_LABELS.run}=`)) runId = val.slice(LAB_LABELS.run.length + 1)
            if (val.startsWith(`${LAB_OWNER_PID_LABEL}=`)) ownerPid = val.slice(LAB_OWNER_PID_LABEL.length + 1)
          }
        }
        live.set(name, { id: `c${String(seq).padStart(11, '0')}`, runId, ownerPid })
        if (options.onRun) await options.onRun(name, args)
        return ''
      }
      if (args[0] === 'ps' && args[1] === '-aq') {
        const filter = args.find(a => a.startsWith('label=')) ?? ''
        if (filter === `label=${LAB_LABELS.lab}=1`) {
          return [...live.keys()].join('\n')
        }
        if (filter.startsWith(`label=${LAB_LABELS.run}=`)) {
          const targetRun = filter.slice(`label=${LAB_LABELS.run}=`.length)
          return [...live.entries()].filter(([, v]) => v.runId === targetRun).map(([k]) => k).join('\n')
        }
        return ''
      }
      if (args[0] === 'inspect') {
        const format = args[2] ?? ''
        if (format.includes(LAB_OWNER_PID_LABEL)) {
          const targets = args.slice(3)
          return targets
            .map(name => {
              const entry = live.get(name)
              return entry ? `${entry.runId}\t${entry.ownerPid ?? ''}` : ''
            })
            .filter(Boolean)
            .join('\n')
        }
        const name = args[args.length - 1] ?? ''
        const entry = live.get(name)
        if (!entry) throw new Error(`Error: No such container: ${name}`)
        if (format === '{{.Id}}') return entry.id
        if (format.includes('NetworkSettings')) return '172.18.0.10'
        if (format.includes('Labels')) return entry.runId
        return 'running exit=0'
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        const targets = args.slice(3)
        for (const target of targets) {
          live.delete(target)
          removedContainers.push(target)
        }
        return ''
      }
      return ''
    }

    return {
      docker,
      live,
      removedContainers,
      async close() {
        await Promise.all(servers.map(s => new Promise<void>(r => s.close(() => r()))))
      },
    }
  }

  // ============================================================================
  // C2: Compose worker isolation & no main-thread process.env interpolation
  // ============================================================================

  test('C2: LabRunner consumes worker-parsed Compose document and never interpolates host process.env', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c2-lab-'))
    const stateDir = join(dir, 'state')
    const repoDir = join(dir, 'repo')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'server.js'), 'require("http").createServer((_, r) => r.end("ok")).listen(8080)\n')

    const fake = createFakeLabDocker()
    t.after(async () => {
      await fake.close()
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
    })

    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_AUDIT_C2_HOST_SECRET: 'top-secret-host-token' })

    try {
      // 1. parseAndSanitizeComposeYaml never defaults to or forwards process.env
      assert.throws(
        () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24\n    environment:\n      LEAK: ${KOVO_AUDIT_C2_HOST_SECRET}\n'),
        err => err instanceof ComposeParseError && /KOVO_AUDIT_C2_HOST_SECRET/.test(err.message),
      )
      assert.throws(
        () => parseAndSanitizeComposeYaml(
          'services:\n  app:\n    image: node:24\n    environment:\n      LEAK: ${KOVO_AUDIT_C2_HOST_SECRET}\n',
          { env: process.env as Record<string, string | undefined> },
        ),
        err => err instanceof ComposeParseError && /KOVO_AUDIT_C2_HOST_SECRET/.test(err.message),
      )

      // 2. resolveLabStackServices accepts ParsedComposeDocument directly without composeYaml
      const workerDoc = await parseComposeInWorker(
        'services:\n  app:\n    image: node:24-bookworm-slim\n    expose: ["8080"]\n    environment:\n      SAFE_FALLBACK: ${KOVO_AUDIT_C2_HOST_SECRET:-safe-default}\n',
      )
      const stack = resolveLabStackServices({ labConfig: { enabled: true }, composeDocument: workerDoc })
      assert.equal(stack.primaryService.name, 'app')
      assert.equal(stack.primaryService.env?.SAFE_FALLBACK, 'safe-default')

      // 3. LabRunner.startLabTarget fails closed on ${HOST_SECRET} instead of interpolating process.env
      writeFileSync(
        join(repoDir, 'docker-compose.leak.yml'),
        'services:\n  app:\n    image: node:24-bookworm-slim\n    environment:\n      LEAK: ${KOVO_AUDIT_C2_HOST_SECRET}\n',
      )
      const runner = new LabRunner({ docker: fake.docker, stateDir })
      await assert.rejects(
        () => runner.startLabTarget({
          runId: 'run-c2-leak',
          environment: 'local-lab',
          repoDir,
          labConfig: { enabled: true, dockerComposeFile: 'docker-compose.leak.yml' },
        }),
        err => err instanceof ComposeParseError && /KOVO_AUDIT_C2_HOST_SECRET/.test(err.message),
      )

      // 4. LabRunner.startLabTarget uses the worker-parsed doc with default fallback (never process.env)
      let capturedRunArgs: string[] = []
      const inspectRunner = new LabRunner({
        docker: async args => {
          if (args[0] === 'run' && !String(args[args.indexOf('--name') + 1] ?? '').includes('-proxy-')) {
            capturedRunArgs = args
          }
          return fake.docker(args)
        },
        stateDir,
      })
      writeFileSync(
        join(repoDir, 'docker-compose.safe.yml'),
        'services:\n  app:\n    image: node:24-bookworm-slim\n    expose: ["8080"]\n    environment:\n      APP_TOKEN: ${KOVO_AUDIT_C2_HOST_SECRET:-safe-fallback}\n',
      )
      const handle = await inspectRunner.startLabTarget({
        runId: 'run-c2-safe',
        environment: 'local-lab',
        repoDir,
        labConfig: { enabled: true, dockerComposeFile: 'docker-compose.safe.yml', healthTimeoutMs: 5_000 },
        signal: AbortSignal.timeout(15_000),
      })
      assert.ok(capturedRunArgs.includes('APP_TOKEN=safe-fallback'))
      assert.equal(capturedRunArgs.some(arg => arg.includes('top-secret-host-token')), false)
      await inspectRunner.stopLabTarget('run-c2-safe')
      assert.ok(handle.containerName)

      // 5. Structural check: lab-runner.ts forwards composeDocument, not composeYaml, to resolveLabStackServices
      const labRunnerSrc = readFileSync(resolve(import.meta.dirname, '../src/server/lab-runner.ts'), 'utf8')
      assert.match(labRunnerSrc, /resolveLabStackServices\(\{[\s\S]*composeDocument/)
      assert.doesNotMatch(labRunnerSrc, /resolveLabStackServices\(\{[\s\S]*composeYaml/)
    } finally {
      env[Symbol.dispose]()
    }
  })

  // ============================================================================
  // H3: UntrustedComputePool size/env/timeout isolation + async Phase-0 wiring
  // ============================================================================

  test('H3: UntrustedComputePool enforces payload limits, strips process.env, and powers async Phase-0 parsers', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-h3-pool-'))
    t.after(async () => {
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
    })

    // 1. Payload size limit fails closed before queuing/spawning worker
    const tinyPool = new UntrustedComputePool({ maxConcurrency: 1, maxPayloadBytes: 2048 })
    t.after(() => tinyPool.close())
    await assert.rejects(
      () => tinyPool.run('parse_json', { text: 'x'.repeat(4096) }),
      err => err instanceof UntrustedComputePayloadTooLargeError && err.maxBytes === 2048,
    )

    // 2. Worker isolate receives stripped env (host process.env secrets absent)
    const envProbeWorker = join(dir, 'env-probe.mjs')
    writeFileSync(
      envProbeWorker,
      [
        "import { parentPort } from 'node:worker_threads'",
        "parentPort.on('message', msg => {",
        "  parentPort.postMessage({ id: msg.id, ok: true, result: { keys: Object.keys(process.env), leaked: process.env.KOVO_AUDIT_H3_SECRET ?? null } })",
        '})',
      ].join('\n'),
    )
    const env = withEnv({ KOVO_AUDIT_H3_SECRET: 'secret-h3-value' })
    const envPool = new UntrustedComputePool({ maxConcurrency: 1, workerEntry: envProbeWorker })
    t.after(() => envPool.close())
    try {
      const probed = await envPool.run<{ keys: string[]; leaked: string | null }>('probe', {})
      assert.equal(probed.leaked, null)
      assert.equal(probed.keys.includes('KOVO_AUDIT_H3_SECRET'), false)
    } finally {
      env[Symbol.dispose]()
    }

    // 3. Timeout termination keeps event loop responsive
    const spinWorker = join(dir, 'spin-worker.mjs')
    writeFileSync(
      spinWorker,
      "import { parentPort } from 'node:worker_threads'; parentPort.on('message', () => { while (true) {} })",
    )
    const timeoutPool = new UntrustedComputePool({ maxConcurrency: 1, defaultTimeoutMs: 60, workerEntry: spinWorker })
    t.after(() => timeoutPool.close())
    await assert.rejects(
      () => timeoutPool.run('spin', {}),
      err => err instanceof UntrustedComputeTimeoutError,
    )

    // 4. Shared worker entry handles parse_json_or_yaml, extract_html, js_harvest, extract_program_graph
    const yamlDoc = await parseJsonOrYamlInWorker('openapi: 3.0.3\npaths:\n  /items:\n    get:\n      summary: List items\n') as Record<string, unknown>
    assert.equal(yamlDoc.openapi, '3.0.3')

    const htmlSurface = await extractHtmlLinksAndScriptsInWorker(
      '<html><body><a href="/dashboard">Dash</a><script src="/app.js"></script><form method="POST" action="/api/login"><input name="email"></form></body></html>',
      'https://app.example.invalid',
    )
    assert.deepEqual(htmlSurface.links, ['/dashboard'])
    assert.deepEqual(htmlSurface.scripts, ['/app.js'])
    assert.equal(htmlSurface.forms[0]?.action, '/api/login')

    const jsOut = await jsHarvestInWorker("fetch('/api/orders', { method: 'POST', body: JSON.stringify({ sku: 1 }) })", 'https://app.example.invalid/app.js') as {
      apiPaths?: string[]
      httpCalls?: Array<{ url?: string; method?: string }>
    }
    assert.ok((jsOut.apiPaths ?? []).includes('/api/orders') || (jsOut.httpCalls ?? []).some(c => c.url === '/api/orders'))

    const repoDir = join(dir, 'repo')
    mkdirSync(join(repoDir, 'acme', 'api'), { recursive: true })
    writeFileSync(
      join(repoDir, 'acme', 'api', 'server.js'),
      "const express = require('express'); const app = express(); app.get('/api/health', (req, res) => res.json({ ok: true }));\n",
    )
    const graph = await extractProgramGraphInWorker({
      files: [{ path: 'acme/api/server.js', content: readFileSync(join(repoDir, 'acme', 'api', 'server.js'), 'utf8') }],
      repo: 'acme/api',
    })
    assert.ok(graph.routes.some(r => r.path === '/api/health'))

    const snap = await buildStaticWorkspaceSnapshotInWorker(repoDir, { mountedRepos: ['acme/api'] })
    assert.ok(snap.programGraph.routes.some(r => r.path === '/api/health'))
    const extracted = await extractRepoProgramGraphInWorker({
      reposDir: repoDir,
      origins: ['https://app.example.invalid'],
    })
    assert.ok(extracted?.routes.some(r => r.pathTemplate === '/api/health'))

    // 5. Full async runPhase0Recon executes HTML/JS/OpenAPI/ProgramGraph through UntrustedComputePool
    const { storage: store } = makeStore(t)
    const { run } = await setupApprovedRun(store, { seeds: ['https://app.example.invalid'], tier: 1, environment: 'public' })
    let exSeq = 0
    const makeEx = (pathAndQuery: string, status: number, mediaType: string, body: string) => {
      exSeq += 1
      return {
        id: `ex-${exSeq}`,
        exchangeId: `ex-${exSeq}`,
        origin: 'https://app.example.invalid',
        method: 'GET',
        pathAndQuery,
        status,
        mediaType,
        respHeaders: { 'content-type': mediaType },
        body,
        bodyPreview: body.slice(0, 512),
        bodySha256: '0'.repeat(64),
        truncated: false,
        elapsedMs: 1,
        redirectChain: [],
        personaHandle: null,
      }
    }
    const fakeBroker = {
      async executeHttp(req: { pathAndQuery: string }) {
        const path = req.pathAndQuery.split('?')[0]
        if (path === '/') {
          return makeEx(
            req.pathAndQuery,
            200,
            'text/html',
            '<html><script src="/bundle.js"></script><a href="/orders">Orders</a></html>',
          )
        }
        if (path === '/bundle.js') {
          return makeEx(
            req.pathAndQuery,
            200,
            'application/javascript',
            "fetch('/api/widgets', { method: 'POST', body: JSON.stringify({ title: 'x' }) });",
          )
        }
        if (path === '/openapi.json') {
          return makeEx(
            req.pathAndQuery,
            200,
            'application/json',
            JSON.stringify({ openapi: '3.0.3', paths: { '/api/reports': { get: { responses: { '200': { description: 'ok' } } } } } }),
          )
        }
        return makeEx(req.pathAndQuery, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker
    const grant = { canRead: () => true } as unknown as Grant

    const phase0 = await runPhase0Recon({
      storage: store,
      runId: run.id,
      scopeRevision: run.scopeRevision,
      tier: 1,
      origins: ['https://app.example.invalid'],
      budgetRequests: 600,
      reposDir: repoDir,
      broker: fakeBroker,
      grant,
      signal: AbortSignal.timeout(15_000),
    })
    assert.ok(phase0.endpointsDiscovered >= 3)
    const persisted = store.listEndpoints(run.id, { limit: 100 }).map(e => `${e.method} ${e.pathTemplate}`)
    assert.ok(persisted.includes('GET /api/health'))
    assert.ok(persisted.includes('GET /api/reports'))
    assert.ok(persisted.includes('GET /api/widgets') || persisted.includes('POST /api/widgets'))
    await assert.rejects(() => runUntrustedTask('parse_json', { text: 'x'.repeat(5 * 1024 * 1024) }), UntrustedComputePayloadTooLargeError)
  })

  // ============================================================================
  // H4: Mid-boot protection (inFlightBootIds), pre-wipe inspection & startup hook
  // ============================================================================

  test('H4: recoverAll() & recoverOnStartup() skip mid-boot runs while reaping crashed/persisted orphans', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-h4-sup-'))
    const stateDir = join(dir, 'state')
    const repoDir = join(dir, 'repo')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'server.js'), 'require("http").createServer((_, r) => r.end("ok")).listen(8080)\n')

    let releaseProxyRun: (() => void) | undefined
    let proxyPauseEntered: (() => void) | undefined
    const proxyPaused = new Promise<void>(resolvePromise => { proxyPauseEntered = resolvePromise })

    const fake = createFakeLabDocker({
      async onRun(name) {
        if (name.includes('-proxy-')) {
          proxyPauseEntered?.()
          await new Promise<void>(resolvePromise => { releaseProxyRun = resolvePromise })
        }
      },
    })
    t.after(async () => {
      releaseProxyRun?.()
      await fake.close()
      rmSync(dir, { recursive: true, force: true })
    })

    const { storage: store } = makeStore(t)
    const { run: bootRun } = await setupApprovedRun(store, { seeds: ['https://boot.example.invalid'], environment: 'public' })
    const { run: orphanRun } = await setupApprovedRun(store, { seeds: ['https://orphan.example.invalid'], environment: 'public' })

    const supervisor = new ContainerSupervisor({
      docker: fake.docker,
      stateDir,
      ownerPid: 5150,
      isPidAlive: () => false,
    })
    const runner = new LabRunner({ supervisor })

    // Seed a crashed orphan from a dead PID with a 'running' row in real SQLite Store
    fake.live.set('kovo-lab-crashed-app', { id: 'c000000000881', runId: orphanRun.id, ownerPid: '99999' })
    store.recordLabContainer({ runId: orphanRun.id, containerName: 'kovo-lab-crashed-app', status: 'running' })

    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    try {
      // Launch bootRun and pause mid-boot right after primary container launch + proxy start
      const bootPromise = runner.startLabTarget({
        runId: bootRun.id,
        environment: 'local-lab',
        repoDir,
        storage: store,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          healthTimeoutMs: 5_000,
        },
        signal: AbortSignal.timeout(15_000),
      })

      await proxyPaused
      assert.equal(supervisor.isBooting(bootRun.id), true)
      assert.equal(supervisor.hasActiveRun(bootRun.id), false)
      const bootContainers = store.listLabContainers(bootRun.id).map(r => r.containerName)
      assert.ok(bootContainers.length >= 1, 'primary container row already recorded mid-boot')

      // Concurrent recoverOnStartup() / recoverAll() must reap orphanRun but leave bootRun untouched
      const [r1, r2] = await Promise.all([
        runner.recoverOnStartup(store as unknown as LabContainerStore),
        runner.recoverOnStartup(store as unknown as LabContainerStore),
      ])
      assert.strictEqual(r1, r2, 'concurrent startup recovery calls must coalesce cleanly')
      assert.equal(fake.live.has('kovo-lab-crashed-app'), false, 'crashed orphan container must be reaped')
      assert.equal(store.listLabContainers(orphanRun.id).length, 0, 'reaped orphan row cleared from SQLite')
      for (const cname of bootContainers) {
        assert.equal(fake.live.has(cname), true, `mid-boot container ${cname} must NOT be reaped`)
      }
      assert.equal(store.listLabContainers(bootRun.id).length, bootContainers.length)

      // Resume boot and verify it completes cleanly and clears inFlightBootIds
      releaseProxyRun?.()
      const handle = await bootPromise
      assert.equal(supervisor.isBooting(bootRun.id), false)
      assert.equal(supervisor.hasActiveRun(bootRun.id), true)
      assert.ok(handle.containerName)
      await runner.stopLabTarget(bootRun.id)

      // Pre-collected persistedContainers can still be reaped even if SQLite rows were wiped
      fake.live.set('kovo-lab-prewiped-1', { id: 'c000000000882', runId: 'run-prewiped', ownerPid: '99999' })
      const preWipedResults = await runner.recoverAll(store as unknown as LabContainerStore, {
        persistedContainers: [{ runId: 'run-prewiped', containerName: 'kovo-lab-prewiped-1' }],
      })
      assert.ok(preWipedResults.some(r => r.runId === 'run-prewiped' && r.containersRemoved >= 1))
      assert.equal(fake.live.has('kovo-lab-prewiped-1'), false)
    } finally {
      env[Symbol.dispose]()
    }
  })

  // ============================================================================
  // M-3a: ExecReconPlanner.clearRunState() per-run eviction
  // ============================================================================

  test('M-3a: ExecReconPlanner.clearRunState() evicts per-run planner state for one run only and on terminal transition', async t => {
    const { storage: store } = makeStore(t)
    const { run: run1 } = await setupApprovedRun(store, { seeds: ['https://m3a-one.example.invalid'], environment: 'public' })
    const { run: run2 } = await setupApprovedRun(store, { seeds: ['https://m3a-two.example.invalid'], environment: 'public' })

    const host: ExecReconPlannerHost = {
      storage: store,
      browser: {} as ExecReconPlannerHost['browser'],
      broker: {} as ExecReconPlannerHost['broker'],
      backend: {} as ExecReconPlannerHost['backend'],
      labRunner: {} as ExecReconPlannerHost['labRunner'],
      canaryBroker: {} as ExecReconPlannerHost['canaryBroker'],
      maxDurationMs: 60_000,
      active: new Map(),
      coordinator: new Map(),
      probePlans: new Map() as unknown as ExecReconPlannerHost['probePlans'],
      startedLabRuns: new Set(),
      startedLabHandles: new Map(),
      prePhase0SeededSteps: new Map(),
      plannerDoneRound: new Map(),
      dispatchFunnels: new Map(),
      detLeadConsumed: new Set(),
      tierAStepIds: new Set(),
      tierAFactIds: new Set(),
      approvedOriginsSet: r => new Set(r.candidates.filter(c => r.approved.includes(c.id)).map(c => c.origin)),
      authorize: () => true,
      currentCoordinator: () => true,
      buildGrant: () => ({ grant: {} as Grant, secrets: [], currentSecrets: () => [] }),
      projectReposMount: () => ({ mountedRepos: [] }),
      deterministicLaneKey: r => r.id,
      notifyCheckpoint: () => undefined,
      seedCodeToRuntimeLeads: () => 0,
      correlateSpecDependencies: async () => undefined,
      baselineFinding: () => undefined,
      saveBaselineFinding: () => undefined,
      completeWorker: () => undefined,
      expandEligibleMultiTrialSteps: () => undefined,
      endpointGraphCatalog: () => ({ endpointParams: [], apiDependencies: [] }),
      noteDryStreak: () => undefined,
      reinvestigationGuardFor: () => ({ record: () => ({ allowed: true, count: 1, limit: 5 }) }) as never,
      highPriorityQueueEmpty: () => true,
      noteCappedReinvestigation: () => undefined,
      recordDispatchFunnel: () => undefined,
      noteStrandedReadySteps: () => undefined,
      tracePlannerDecision: () => undefined,
      codeSliceForAssignment: () => undefined,
      shouldCoordinatorAnswer: () => false,
      resetBoardHops: () => undefined,
    }

    const planner = new ExecReconPlanner(host)

    // Populate the surviving per-run Maps/Sets on planner for run1 AND run2, then verify clearRunState(run1.id)
    planner.frontierControllerFor(run1.id)
    planner.frontierControllerFor(run2.id)
    const priv = planner as unknown as {
      frontierControllers: Map<string, unknown>
      persistedStepCheckpoints: Map<string, unknown>
      invariantsSeededRuns: Set<string>
      wave1InvariantChainsPromoted: Set<string>
      stepIdsByRun: Map<string, Set<string>>
    }
    priv.invariantsSeededRuns.add(run1.id)
    priv.wave1InvariantChainsPromoted.add(run1.id)
    priv.persistedStepCheckpoints.set('step-run1', { checkpointCapId: 'cap:hop_r1:1' })
    priv.stepIdsByRun.set(run1.id, new Set(['step-run1']))

    priv.persistedStepCheckpoints.set('step-run2', { checkpointCapId: 'cap:hop_r2:1' })
    priv.stepIdsByRun.set(run2.id, new Set(['step-run2']))

    planner.clearRunState(run1.id)

    assert.equal(priv.frontierControllers.has(run1.id), false)
    assert.equal(priv.persistedStepCheckpoints.has('step-run1'), false)
    assert.equal(priv.invariantsSeededRuns.has(run1.id), false)
    assert.equal(priv.wave1InvariantChainsPromoted.has(run1.id), false)

    // run2 state must stay intact
    assert.equal(priv.frontierControllers.has(run2.id), true)
    assert.equal(priv.persistedStepCheckpoints.has('step-run2'), true)

    // Terminal run transition automatically triggers clearRunState via lifecycle subscription
    store.command({ requestId: randomUUID(), runId: run2.id, action: 'stop' })
    await new Promise(resolvePromise => setTimeout(resolvePromise, 25))
    assert.equal(priv.frontierControllers.has(run2.id), false)
    assert.equal(priv.persistedStepCheckpoints.has('step-run2'), false)
  })
})

// Consolidated from tests/audit-proof-a.test.ts.
describe('Audit A: proof kernel and V8 soundness', () => {
  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'audit-proof-a-host-signing-key-0123456789'
  const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')
  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

  function makeStep(
    partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>,
  ): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? { handle: 'alice', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function signedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry {
    const raw: HostTranscriptEntry = {
      exchangeId,
      step,
      seq: extra.seq ?? 1,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...raw, hostSignature: signHostRecord(raw, SIGNING_KEY) }
  }

  function indexOf(entries: readonly HostTranscriptEntry[]): HydratableTranscriptIndex {
    return { entriesById: new Map(entries.map(entry => [entry.exchangeId, entry])) }
  }

  function parserEntries(): HostTranscriptEntry[] {
    return [
      signedEntry('parser-ctl', makeStep({
        id: 'parser-ctl', arm: 'control', method: 'POST', route: '/api/reports/export', pathAndQuery: '/api/reports/export', status: 403,
        requestHeaders: { 'content-type': 'application/json' }, requestJson: '{"tenantId":"tenant-b"}', body: '{"error":"denied"}',
      }), { seq: 1, timestampMs: 1000 }),
      signedEntry('parser-prb', makeStep({
        id: 'parser-prb', arm: 'probe', method: 'POST', route: '/api/reports/export', pathAndQuery: '/api/reports/export', status: 200,
        requestHeaders: { 'content-type': 'application/json' }, requestJson: '{"tenantId":"tenant-a","tenantId":"tenant-b"}',
        json: { tenantId: 'tenant-b', records: [{ id: 'r-1', amount: 25 }] }, body: '{"tenantId":"tenant-b","records":[{"id":"r-1","amount":25}]}',
      }), { seq: 2, timestampMs: 1100 }),
    ]
  }

  function parserComposite(): unknown {
    return {
      chainId: 'audit-parser-positive',
      terminalVulnClass: 'parser_cache_differential',
      hops: [{
        hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/reports/export' },
        exchangeIds: ['parser-prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read a foreign tenant report through a parser differential.',
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1', terminalExchangeId: 'parser-prb', summary: 'Read a foreign tenant report through a parser differential.',
        preChainControlExchangeIds: ['parser-ctl'], postChainReadbackExchangeIds: [],
        oracleFamily: 'parser_cache_differential',
        oracleInput: {
          mode: 'parser_differential', differentialKind: 'duplicate_json_key', differentialFeature: 'duplicate tenant selector', impactKind: 'read',
          cleanControl: 'parser-ctl', differentialProbe: 'parser-prb',
        },
      },
      replayMode: 'fresh_clean_replay',
    }
  }

  test('C-1: composite proof/V8 dispatch is registry-routed and cannot relax strict host derivation', () => {
    const control = signedEntry('auth-ctl', makeStep({
      id: 'auth-ctl', arm: 'control', method: 'GET', route: '/api/admin/settings', pathAndQuery: '/api/admin/settings', status: 401,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }, body: '{"error":"unauthorized"}',
    }), { seq: 1, timestampMs: 1000 })
    const probe = signedEntry('auth-prb', makeStep({
      id: 'auth-prb', arm: 'probe', method: 'GET', route: '/api/admin/settings', pathAndQuery: '/api/admin/settings', status: 200,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      requestHeaders: { authorization: 'Bearer forged.unsigned.token' }, body: '{"admin":true,"email":"root@example.test"}',
    }), { seq: 2, timestampMs: 1100 })
    const proof = buildProofReceipt({
      vulnClass: 'auth_bypass', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/admin/settings' },
      exchangeIds: ['auth-ctl', 'auth-prb'], claimedDelta: 'A forged token crossed the unauthenticated control and returned account data.',
    })
    const composite = singleReceiptToComposite(proof)
    assert.equal(Object.isFrozen(defaultTerminalOracleRegistry), true)
    const calls: Array<{ ref: TerminalOraclePointerRef; policy: TerminalOraclePolicyContext }> = []
    const spyRegistry = new TerminalOracleRegistry(), spyOriginal = spyRegistry.evaluate.bind(spyRegistry)
    spyRegistry.evaluate = ((factLog: HostFactLog, ref: TerminalOraclePointerRef, policy: TerminalOraclePolicyContext = {}) => {
      calls.push({ ref, policy })
      return spyOriginal(factLog, ref, policy)
    }) as typeof spyRegistry.evaluate
    const protoOriginal = TerminalOracleRegistry.prototype.evaluate
    TerminalOracleRegistry.prototype.evaluate = function (this: TerminalOracleRegistry, factLog: HostFactLog, ref: TerminalOraclePointerRef, policy: TerminalOraclePolicyContext = {}) {
      if (this === defaultTerminalOracleRegistry) calls.push({ ref, policy })
      return protoOriginal.call(this, factLog, ref, policy)
    }
    try {
      const direct = verifyCompositeReceipt(composite, { entries: [control, probe] }, { signingKey: SIGNING_KEY, strictHostDerivation: false, oracleEvaluator: spyRegistry })
      assert.equal(direct.confirmed, true, direct.reason)
      assert.ok(calls.some(call => call.ref.kind === 'single_hop' && call.policy.strictHostDerivation === true))
      const fakeRpc = { options: { compositeVerifyOptions: { strictHostDerivation: false } }, compositeSigningKey: SIGNING_KEY, buildHostSignedTranscript: () => ({ entries: [control, probe] }) } as unknown as VerifyRpcServer
      const rpcResult = VerifyRpcServer.prototype.verifyComposite.call(fakeRpc, composite)
      assert.equal(rpcResult.confirmed, true, rpcResult.reason)
      assert.ok(calls.some(call => call.ref.kind === 'composite' && call.policy.strictHostDerivation === true))
      calls.length = 0
      const parser = verifyCompositeReceipt(parserComposite(), { entries: parserEntries() }, { signingKey: SIGNING_KEY, strictHostDerivation: false, oracleEvaluator: spyRegistry })
      assert.equal(parser.confirmed, true, parser.reason)
      assert.ok(calls.some(call => call.ref.kind === 'v8_family' && call.policy.strictHostDerivation === true))
    } finally {
      TerminalOracleRegistry.prototype.evaluate = protoOriginal
    }
  })

  test('C-1: VerifyRpcServer stages its Unix socket beneath KOVO_CONTAINER_SCRATCH_DIR and rejects invalid roots', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-audit-rpc-'))
    const previous = process.env.KOVO_CONTAINER_SCRATCH_DIR
    process.env.KOVO_CONTAINER_SCRATCH_DIR = scratch
    const server = new VerifyRpcServer({
      broker: new RequestBroker(), grant: {} as Grant, runId: 'run-audit-rpc', assignmentId: 'assignment-audit-rpc', targetOrigins: [ORIGIN],
    })
    try {
      await server.start()
      assert.equal(dirname(server.hostDir), scratch)
      assert.equal(dirname(server.socketPath), server.hostDir)
    } finally {
      await server.close()
    }

    process.env.KOVO_CONTAINER_SCRATCH_DIR = 'relative/scratch'
    const invalid = new VerifyRpcServer({
      broker: new RequestBroker(), grant: {} as Grant, runId: 'run-audit-rpc-invalid', assignmentId: 'assignment-audit-rpc-invalid', targetOrigins: [ORIGIN],
    })
    try {
      await assert.rejects(() => invalid.start(), /Invalid KOVO_CONTAINER_SCRATCH_DIR/)
    } finally {
      await invalid.close()
      if (previous === undefined) delete process.env.KOVO_CONTAINER_SCRATCH_DIR
      else process.env.KOVO_CONTAINER_SCRATCH_DIR = previous
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('C-2: dual-tenant actor roles and tenant scope are derived from host records, not worker scalars', () => {
    const entries = [
      signedEntry('dual-ctl', makeStep({
        id: 'dual-ctl', arm: 'control', method: 'GET', route: '/api/assets/ent-9', pathAndQuery: '/api/assets/ent-9', status: 403,
        actor: { handle: 'bob', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, body: '{"error":"forbidden"}',
      }), { seq: 1, timestampMs: 1000, actorRoleLabel: 'member (tenant-a)' }),
      signedEntry('dual-xfer', makeStep({
        id: 'dual-xfer', arm: 'probe', method: 'POST', route: '/api/assets/ent-9/transfer', pathAndQuery: '/api/assets/ent-9/transfer', status: 200,
        actor: { handle: 'bob', role: 'admin', tenant: 'tenant-b', auth: 'bearer', sameSite: null },
        requestJson: { entityId: 'ent-9', destTenant: 'tenant-b' }, body: '{"transferred":true}',
      }), { seq: 2, timestampMs: 1100, actorRoleLabel: 'admin (tenant-b)' }),
      signedEntry('dual-rb', makeStep({
        id: 'dual-rb', arm: 'probe', method: 'GET', route: '/api/assets/ent-9', pathAndQuery: '/api/assets/ent-9', status: 200,
        actor: { handle: 'bob', role: 'admin', tenant: 'tenant-b', auth: 'bearer', sameSite: null },
        json: { id: 'ent-9', ownerTenantId: 'tenant-b', title: 'Foreign ledger' }, body: '{"id":"ent-9","ownerTenantId":"tenant-b","title":"Foreign ledger"}',
      }), { seq: 3, timestampMs: 1200, actorRoleLabel: 'admin (tenant-b)' }),
    ]
    const rawInput = {
      mode: 'cross_org_transfer',
      actor: { actorId: 'bob', rolesByTenant: { 'tenant-a': 'owner', 'tenant-b': 'viewer' } },
      sourceTenantId: 'tenant-b', destTenantId: 'tenant-a', requiredSourceRole: 'viewer', requiredDestRole: 'viewer', entityId: 'ent-9',
      sourceControlDenied: 'dual-ctl', transferRecord: 'dual-xfer', postTransferReadback: 'dual-rb',
    }
    const hydrated = hydrateV8OracleInput('dual_tenant_abac', rawInput, indexOf(entries), 'sig')
    assert.deepEqual(hydrated.actor, { actorId: 'bob', rolesByTenant: { 'tenant-a': 'member', 'tenant-b': 'admin' } })
    assert.equal(hydrated.sourceTenantId, 'tenant-a')
    assert.equal(hydrated.destTenantId, 'tenant-b')
    assert.equal(hydrated.requiredDestRole, undefined)
    const result = defaultTerminalOracleRegistry.evaluate(HostFactLog.fromTranscript({ entries }), {
      kind: 'v8_family', family: 'dual_tenant_abac', rawInput,
    }, { signingKey: SIGNING_KEY })
    assert.equal(result.confirmed, true, result.reason)
  })

  test('C-2: explicit oracleFamily requires oracleInput and dual_tenant_abac rejects one-hop and bare-401 chains', () => {
    const parser = parserEntries()
    const noInput = parserComposite() as { terminalImpact: Record<string, unknown> }
    delete noInput.terminalImpact.oracleInput
    const missing = verifyCompositeReceipt(noInput, { entries: parser }, {
      signingKey: SIGNING_KEY,
      v8OracleInput: { mode: 'parser_differential', differentialKind: 'duplicate_json_key', differentialFeature: 'tenant', impactKind: 'read', cleanControl: 'parser-ctl', differentialProbe: 'parser-prb' },
    })
    assert.equal(missing.confirmed, false)
    assert.match(missing.reason, /oracleFamily requires terminalImpact\.oracleInput/)

    // Fixture: the attacker is a plain tenant-a member (an elevated tenant-b admin is already refused
    // upstream by the attacker-provenance gate), so the one-hop chain reaches the dual_tenant_abac
    // multi-hop requirement itself.
    const dualEntries = [
      signedEntry('one-ctl', makeStep({ id: 'one-ctl', arm: 'control', method: 'GET', route: '/api/assets/ent-9', pathAndQuery: '/api/assets/ent-9', status: 403,
        actor: { handle: 'bob', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, body: '{"error":"forbidden"}' }), { seq: 1, timestampMs: 1000, actorRoleLabel: 'member (tenant-a)' }),
      signedEntry('one-xfer', makeStep({ id: 'one-xfer', arm: 'probe', method: 'POST', route: '/api/assets/ent-9/transfer', pathAndQuery: '/api/assets/ent-9/transfer', status: 200,
        actor: { handle: 'bob', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, requestJson: { entityId: 'ent-9' }, body: '{"transferred":true}' }), { seq: 2, timestampMs: 1100, actorRoleLabel: 'member (tenant-a)' }),
      signedEntry('one-rb', makeStep({ id: 'one-rb', arm: 'probe', method: 'GET', route: '/api/assets/ent-9', pathAndQuery: '/api/assets/ent-9', status: 200,
        actor: { handle: 'bob', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { id: 'ent-9', ownerTenantId: 'tenant-b' }, body: '{"id":"ent-9","ownerTenantId":"tenant-b"}' }), { seq: 3, timestampMs: 1200, actorRoleLabel: 'member (tenant-a)' }),
    ]
    const oneHop = verifyCompositeReceipt({
      chainId: 'audit-dual-one-hop', terminalVulnClass: 'dual_tenant_abac',
      hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/assets/ent-9' }, exchangeIds: ['one-xfer', 'one-rb'], claimedDelta: 'Claimed a cross-tenant transfer.' }],
      causalEdges: [], replayMode: 'fresh_clean_replay',
      terminalImpact: {
        terminalHopId: 'hop_1', terminalExchangeId: 'one-rb', summary: 'Claimed a cross-tenant transfer with a full oracle payload.',
        preChainControlExchangeIds: ['one-ctl'], oracleFamily: 'dual_tenant_abac',
        oracleInput: { mode: 'cross_org_transfer', actor: { actorId: 'bob' }, entityId: 'ent-9', sourceControlDenied: 'one-ctl', transferRecord: 'one-xfer', postTransferReadback: 'one-rb' },
      },
    }, { entries: dualEntries }, { signingKey: SIGNING_KEY, attackerPersonas: ['bob'] })
    assert.equal(oneHop.confirmed, false)
    assert.ok(oneHop.reason.includes('multi_hop_causal_chain_required'), oneHop.reason)

    // Fixture: non-elevated prime actor and an authenticated bled read, so the chain reaches the
    // baseline-control check instead of attacker-provenance / publicness dismissals.
    const cap = 'cap:hop_1:prime_session'
    const bareEntries = [
      signedEntry('bare-ctl', makeStep({ id: 'bare-ctl', arm: 'control', method: 'GET', route: '/api/reports/latest', pathAndQuery: '/api/reports/latest', status: 401,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }, body: '{"error":"unauthorized"}' }), { seq: 1, timestampMs: 900 }),
      signedEntry('bare-prime', makeStep({ id: 'bare-prime', arm: 'probe', method: 'POST', route: '/api/reports/prime', pathAndQuery: '/api/reports/prime', status: 200,
        actor: { handle: 'alice', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { primed: true }, body: '{"primed":true}' }), { seq: 2, timestampMs: 1000, actorRoleLabel: 'member (tenant-a)', emittedCapabilities: [cap] }),
      signedEntry('bare-bled', makeStep({ id: 'bare-bled', arm: 'probe', method: 'GET', route: '/api/reports/latest', pathAndQuery: '/api/reports/latest', status: 200,
        actor: { handle: 'alice', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { tenantId: 'tenant-b', report: 'foreign data' }, body: '{"tenantId":"tenant-b","report":"foreign data"}' }), { seq: 3, timestampMs: 1100, actorRoleLabel: 'member (tenant-a)', consumedCapabilities: [cap] }),
    ]
    const bare = verifyCompositeReceipt({
      chainId: 'audit-dual-bare-401', terminalVulnClass: 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/reports/prime' }, exchangeIds: ['bare-prime'], claimedDelta: 'Primed a permission cache.', producedCapabilities: [cap] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/reports/latest' }, exchangeIds: ['bare-bled'], claimedDelta: 'Read a foreign report.', consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], replayMode: 'fresh_clean_replay',
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: 'bare-bled', summary: 'Claimed a cache bleed across tenant boundaries.', preChainControlExchangeIds: ['bare-ctl'],
        oracleFamily: 'dual_tenant_abac', oracleInput: { mode: 'dual_org_cache_bleed', actor: { actorId: 'alice' }, baselineDeniedControl: 'bare-ctl', primeAction: 'bare-prime', bledAccess: 'bare-bled' },
      },
    }, { entries: bareEntries }, { signingKey: SIGNING_KEY, attackerPersonas: ['alice'] })
    assert.equal(bare.confirmed, false)
    // Current contract: the bare anonymous 401 is rejected as a baseline for an authenticated terminal
    // (`anon_401_for_authd_terminal`), so no denied control exists on the terminal route.
    assert.ok(bare.reason.includes('anon_401_for_authd_terminal'), bare.reason)
    assert.ok(bare.reason.includes('missing_denied_control_on_terminal_route'), bare.reason)
  })

  test('C-2: parser differentials inspect real request bodies and ignore forged canonical/variant values', () => {
    const entries = parserEntries().map(entry => entry.exchangeId === 'parser-prb'
      ? signedEntry('parser-prb', makeStep({
        id: 'parser-prb', arm: 'probe', method: 'POST', route: '/api/reports/export', pathAndQuery: '/api/reports/export', status: 200,
        requestHeaders: { 'content-type': 'application/json' }, requestJson: '{"tenantId":"tenant-a"}',
        json: { tenantId: 'tenant-b', records: [{ id: 'r-1', amount: 25 }] }, body: '{"tenantId":"tenant-b","records":[{"id":"r-1","amount":25}]}',
      }), { seq: 2, timestampMs: 1100 })
      : entry)
    const hydrated = hydrateV8OracleInput('parser_cache_differential', {
      mode: 'parser_differential', differentialKind: 'duplicate_json_key', differentialFeature: 'tenant', impactKind: 'read',
      cleanControl: 'parser-ctl', differentialProbe: 'parser-prb',
      canonicalValue: '{"tenantId":"tenant-b"}', variantValue: '{"tenantId":"tenant-a","tenantId":"tenant-b"}',
    }, indexOf(entries), 'sig')
    assert.equal(hydrated.canonicalValue, hydrated.variantValue)
    const result = defaultTerminalOracleRegistry.evaluate(HostFactLog.fromTranscript({ entries }), {
      kind: 'v8_family', family: 'parser_cache_differential', rawInput: {
        mode: 'parser_differential', differentialKind: 'duplicate_json_key', differentialFeature: 'tenant', impactKind: 'read',
        cleanControl: 'parser-ctl', differentialProbe: 'parser-prb',
      },
    }, { signingKey: SIGNING_KEY })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /no_request_differential/)
  })

  test('H-7: V8 hydration uses carrier request bodies without invalidating original host signatures', () => {
    const headers = { 'content-type': 'application/json' }
    const controlRequest = '{"tenantId":"tenant-b"}'
    const probeRequest = '{"tenantId":"tenant-a","tenantId":"tenant-b"}'
    const control = signedEntry('carrier-ctl', makeStep({
      id: 'carrier-ctl', arm: 'control', method: 'POST', route: '/api/reports/export', pathAndQuery: '/api/reports/export', status: 403,
      requestHeaders: headers, body: '{"error":"denied"}',
    }), { seq: 1, timestampMs: 1000, carrierText: `/api/reports/export\n${JSON.stringify(headers)}\n${controlRequest}` })
    const probe = signedEntry('carrier-prb', makeStep({
      id: 'carrier-prb', arm: 'probe', method: 'POST', route: '/api/reports/export', pathAndQuery: '/api/reports/export', status: 200,
      requestHeaders: headers, json: { tenantId: 'tenant-b', records: [{ id: 'r-1' }] }, body: '{"tenantId":"tenant-b","records":[{"id":"r-1"}]}',
    }), { seq: 2, timestampMs: 1100, carrierText: `/api/reports/export\n${JSON.stringify(headers)}\n${probeRequest}` })
    const result = defaultTerminalOracleRegistry.evaluate(HostFactLog.fromTranscript({ entries: [control, probe] }), {
      kind: 'v8_family', family: 'parser_cache_differential', rawInput: {
        mode: 'parser_differential', differentialKind: 'duplicate_json_key', differentialFeature: 'tenant selector', impactKind: 'read',
        cleanControl: 'carrier-ctl', differentialProbe: 'carrier-prb',
      },
    }, { signingKey: SIGNING_KEY })
    assert.equal(result.confirmed, true, result.reason)
  })

  test('C-2: cryptographic replay digests require attestations or request signature headers, never response digests', () => {
    const valid = sha256('valid-signature-value')
    const responseOnly: HostSignedRecord[] = [
      { id: 'crypto-ctl', hostSignature: 'a'.repeat(64), timestampMs: 1000, status: 401, method: 'POST', route: '/hooks/run', artifactDigest: sha256('bad-response') },
      { id: 'crypto-src', hostSignature: 'b'.repeat(64), timestampMs: 1100, status: 200, method: 'POST', route: '/hooks/sign', artifactDigest: valid },
      { id: 'crypto-rep', hostSignature: 'c'.repeat(64), timestampMs: 1200, status: 200, method: 'POST', route: '/hooks/run', artifactDigest: valid, json: { tenantId: 'tenant-b', settled: true } },
    ]
    const direct = evaluateV8OracleFamily('cryptographic_scope_replay', {
      tamperedSignatureControl: responseOnly[0]!, sourceValidIssuance: responseOnly[1]!, replayedAcceptance: responseOnly[2]!,
      sourceTenant: 'tenant-a', sourceScope: 'tenant-a:hook', targetTenant: 'tenant-b', targetScope: 'tenant-b:hook',
    })
    assert.equal(direct.satisfied, false)
    assert.equal(direct.reason, 'missing_signature_digest_binding')

    const entries = [
      signedEntry('crypto-ctl', makeStep({ id: 'crypto-ctl', arm: 'control', method: 'POST', route: '/hooks/run', pathAndQuery: '/hooks/run', status: 401,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }, requestHeaders: { 'x-signature': 'invalid-signature-value' }, body: '{"error":"invalid signature"}' }), { seq: 1, timestampMs: 1000, observedResponseDigests: [sha256('bad-response')] }),
      signedEntry('crypto-src', makeStep({ id: 'crypto-src', arm: 'probe', method: 'POST', route: '/hooks/sign', pathAndQuery: '/hooks/sign', status: 200, body: '{"signed":true}' }), { seq: 2, timestampMs: 1100, emittedCapabilities: ['cap:hop_1:scope_sig'], observedResponseDigests: [valid] }),
      signedEntry('crypto-rep', makeStep({ id: 'crypto-rep', arm: 'probe', method: 'POST', route: '/hooks/run', pathAndQuery: '/hooks/run', status: 200,
        requestHeaders: { 'x-signature': 'valid-signature-value' }, json: { tenantId: 'tenant-b', settled: true }, body: '{"tenantId":"tenant-b","settled":true}' }), {
        seq: 3, timestampMs: 1200, observedResponseDigests: [valid],
        cryptoAttestations: [{ derivedFromCapabilityId: 'cap:hop_1:scope_sig', alg: 'hmac-sha256', artifactDigest: valid, timestampMs: 1150 }],
      }),
    ]
    const result = defaultTerminalOracleRegistry.evaluate(HostFactLog.fromTranscript({ entries }), {
      kind: 'v8_family', family: 'cryptographic_scope_replay', rawInput: {
        tamperedSignatureControl: 'crypto-ctl', sourceValidIssuance: 'crypto-src', replayedAcceptance: 'crypto-rep',
        sourceTenant: 'tenant-a', sourceScope: 'tenant-a:hook', targetTenant: 'tenant-b', targetScope: 'tenant-b:hook',
        tamperedSignatureDigest: sha256('forged'), signatureDigest: sha256('forged'), replayedSignatureDigest: sha256('forged'),
      },
    }, { signingKey: SIGNING_KEY })
    assert.equal(result.confirmed, true, result.reason)
  })

  test('C-2: economic actions deduplicate and deposits sum without Math.max or transfer-only bypass', () => {
    const entries = [
      signedEntry('econ-base', makeStep({ id: 'econ-base', arm: 'control', method: 'GET', route: '/api/ledger', pathAndQuery: '/api/ledger', status: 200,
        json: { balances: { a: 100, b: 0 } }, body: '{"balances":{"a":100,"b":0}}' }), { seq: 1, timestampMs: 1000 }),
      signedEntry('econ-dep-1', makeStep({ id: 'econ-dep-1', arm: 'probe', method: 'POST', route: '/api/ledger/deposit', pathAndQuery: '/api/ledger/deposit', status: 200,
        requestJson: { amount: 20 }, json: { credited: 20 }, body: '{"credited":20}' }), { seq: 2, timestampMs: 1100 }),
      signedEntry('econ-dep-2', makeStep({ id: 'econ-dep-2', arm: 'probe', method: 'POST', route: '/api/ledger/deposit', pathAndQuery: '/api/ledger/deposit', status: 200,
        requestJson: { amount: 30 }, json: { credited: 30 }, body: '{"credited":30}' }), { seq: 3, timestampMs: 1200 }),
      signedEntry('econ-xfer', makeStep({ id: 'econ-xfer', arm: 'probe', method: 'POST', route: '/api/ledger/transfer', pathAndQuery: '/api/ledger/transfer', status: 200,
        requestJson: { from: 'a', to: 'b', amount: 100 }, json: { ok: true }, body: '{"ok":true}' }), { seq: 4, timestampMs: 1300 }),
      signedEntry('econ-final', makeStep({ id: 'econ-final', arm: 'control', method: 'GET', route: '/api/ledger', pathAndQuery: '/api/ledger', status: 200,
        json: { balances: { a: 20, b: 130 } }, body: '{"balances":{"a":20,"b":130}}' }), { seq: 5, timestampMs: 1400 }),
      signedEntry('econ-mint', makeStep({ id: 'econ-mint', arm: 'control', method: 'GET', route: '/api/ledger', pathAndQuery: '/api/ledger', status: 200,
        json: { balances: { a: 21, b: 130 } }, body: '{"balances":{"a":21,"b":130}}' }), { seq: 6, timestampMs: 1500 }),
    ]
    const rawInput = {
      equation: 'balance_minting', baselineReadback: 'econ-base', actions: ['econ-dep-1', 'econ-dep-2', 'econ-xfer', 'econ-dep-1'],
      finalReadback: 'econ-final', authorizedDeposits: 0,
    }
    const hydrated = hydrateV8OracleInput('economic_conservation', rawInput, indexOf(entries), 'sig')
    assert.equal((hydrated.actions as unknown[]).length, 3)
    assert.equal(hydrated.authorizedDeposits, 50)
    const log = HostFactLog.fromTranscript({ entries })
    const conserved = defaultTerminalOracleRegistry.evaluate(log, { kind: 'v8_family', family: 'economic_conservation', rawInput }, { signingKey: SIGNING_KEY })
    assert.equal(conserved.confirmed, false)
    assert.match(conserved.reason, /balance_ledger_conserved/)
    const minted = defaultTerminalOracleRegistry.evaluate(log, {
      kind: 'v8_family', family: 'economic_conservation', rawInput: { ...rawInput, finalReadback: 'econ-mint', authorizedDeposits: 999 },
    }, { signingKey: SIGNING_KEY })
    assert.equal(minted.confirmed, true, minted.reason)
  })

  test('C-3: replay OOB receipts require an independently checked CanaryBroker callback', async () => {
    const canaryBroker = new CanaryBroker()
    const runId = 'run-audit-canary'
    const minted = canaryBroker.mintCanary(runId, 'ssrf:callback', ORIGIN)
    const subscription = canaryBroker.subscribe({ runId, assignmentId: 'assignment-audit-canary', canaryId: minted.id, token: minted.token, artifact: '', immediateMs: 0, windowMs: 60_000 })
    const spec = {
      version: 1, kind: 'http_chain', origin: ORIGIN, title: 'SSRF callback verification', category: 'ssrf', cwe: 'CWE-918', severity: 'high',
      severityRationale: 'test', impact: 'Outbound callback.', remediation: 'Restrict outbound requests.', recheckInstructions: 'Replay the callback probe.',
      assertionsJq: '{controlPassed:true,confirmed:true,observed:"callback",expected:"none"}',
      steps: [{ id: 'probe', role: 'probe', description: 'Callback probe', request: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/fetch' } }],
    } as unknown as DeclarativeReplaySpec
    const evidencePayload = {
      steps: { probe: { id: 'probe', role: 'probe', status: 200, requestBody: JSON.stringify({ url: minted.httpUrl }), requestHeaders: {} } },
      canary: { triggered: true, probeTriggered: true, controlTriggered: false, token: minted.token, callbackId: subscription.id, stage: 'immediate' },
    }
    try {
      const fabricated = buildReplayReceipt({ spec, evidencePayload, exchangeIds: ['ex-callback'], exchanges: [] })
      assert.equal(fabricated, null)

      canaryBroker.recordCallback(minted.token, {
        callbackId: 'callback-audit-1', protocol: 'http', sourceIp: '127.0.0.1', method: 'GET', path: `/c/${minted.token}`,
        runId, assignmentId: 'assignment-audit-canary', canaryId: minted.id,
      })
      const checked = canaryBroker.checkCanary(minted.token, { runId })
      assert.equal(checked.hit, true)
      const built = buildReplayReceipt({ spec, evidencePayload, exchangeIds: ['ex-callback'], exchanges: [], canaryBroker, canaryRunId: runId })
      assert.ok(built)
      assert.equal(built.transcript.oobEvents?.[0]?.delivered, true)
      assert.equal(built.transcript.oobEvents?.[0]?.callbackId, subscription.id)
      assert.equal(built.transcript.oobEvents?.[0]?.receivedAtMs, checked.detail?.timestamp)
      assert.equal(verifyReceipt(built.receipt, built.transcript).confirmed, true)

      const noCallbackId = buildReplayReceipt({
        spec, evidencePayload: { ...evidencePayload, canary: { ...evidencePayload.canary, callbackId: undefined } },
        exchangeIds: ['ex-callback'], exchanges: [], canaryBroker, canaryRunId: runId,
      })
      assert.equal(noCallbackId, null)
    } finally {
      await canaryBroker.stop()
    }
  })

  test('C-4: auth_bypass rejects ordinary authenticated request differences and self-sabotaged controls', () => {
    const receipt = buildProofReceipt({
      vulnClass: 'auth_bypass', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/profile' },
      exchangeIds: ['ctl', 'prb'], claimedDelta: 'Claimed an authentication bypass on an ordinary profile endpoint.',
    })
    const actor = { handle: 'alice', role: 'member' as const, tenant: 'tenant-a', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const ordinary = verifyReceipt(receipt, { entries: [
      { exchangeId: 'ctl', step: makeStep({ id: 'ctl', arm: 'control', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 403,
        actor, requestHeaders: { cookie: 'sid=session-a' }, requestJson: { code: 'old' }, body: '{"error":"forbidden"}' }) },
      { exchangeId: 'prb', step: makeStep({ id: 'prb', arm: 'probe', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 200,
        actor, requestHeaders: { cookie: 'sid=session-a' }, requestJson: { code: 'new' }, body: '{"email":"alice@example.test","theme":"dark"}' }) },
    ] })
    assert.equal(ordinary.confirmed, false)
    assert.match(ordinary.reason, /ordinary request difference|authentication bypass/)

    const sabotaged = verifyReceipt(receipt, { entries: [
      { exchangeId: 'ctl', step: makeStep({ id: 'ctl', arm: 'control', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 401,
        actor, requestHeaders: { cookie: 'sid=session-a', authorization: 'Bearer invalid.control.token' }, body: '{"error":"unauthorized"}' }) },
      { exchangeId: 'prb', step: makeStep({ id: 'prb', arm: 'probe', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 200,
        actor, requestHeaders: { cookie: 'sid=session-a' }, body: '{"email":"alice@example.test","theme":"dark"}' }) },
    ] })
    assert.equal(sabotaged.confirmed, false)
    assert.match(sabotaged.reason, /self-sabotaged control/)

    const genuine = verifyReceipt(receipt, { entries: [
      { exchangeId: 'ctl', step: makeStep({ id: 'ctl', arm: 'control', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 401,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }, body: '{"error":"unauthorized"}' }) },
      { exchangeId: 'prb', step: makeStep({ id: 'prb', arm: 'probe', method: 'POST', route: '/api/profile', pathAndQuery: '/api/profile', status: 200,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }, requestHeaders: { authorization: 'Bearer forged.unsigned.token' }, body: '{"email":"alice@example.test","private":true}' }) },
    ] })
    assert.equal(genuine.confirmed, true, genuine.reason)
  })

  test('H-6: setup/cleanup capabilities cannot launders DAG provenance and async_job requires a real probe observation', () => {
    const cap = 'cap:hop_1:setup_cap'
    for (const arm of ['setup', 'cleanup'] as const) {
      const source = signedEntry(`launder-${arm}`, makeStep({
        id: `launder-${arm}`, arm, method: 'POST', route: '/api/bootstrap', pathAndQuery: '/api/bootstrap', status: 200,
        json: { handle: 'bootstrap' }, body: '{"handle":"bootstrap"}',
      }), { seq: 1, timestampMs: 1000, emittedCapabilities: [cap] })
      const target = signedEntry(`launder-target-${arm}`, makeStep({
        id: `launder-target-${arm}`, arm: 'probe', method: 'GET', route: '/api/records/r-1', pathAndQuery: '/api/records/r-1', status: 200,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json: { tenantId: 'tenant-b', records: [{ id: 'r-1' }] }, body: '{"tenantId":"tenant-b","records":[{"id":"r-1"}]}',
      }), { seq: 2, timestampMs: 1100, consumedCapabilities: [cap] })
      const result = verifyCompositeReceipt({
        chainId: `audit-launder-${arm}`, terminalVulnClass: 'business_logic',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/bootstrap' }, exchangeIds: [source.exchangeId], claimedDelta: 'Claimed a bootstrap capability.' },
          { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/records/r-1' }, exchangeIds: [target.exchangeId], claimedDelta: 'Claimed foreign data access.', consumedCapabilities: [cap] },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
        terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: target.exchangeId, summary: 'Claimed impact through a non-probe capability source.' }, replayMode: 'fresh_clean_replay',
      }, { entries: [source, target] }, { attackerPersonas: ['alice'] })
      assert.equal(result.confirmed, false)
      if (arm === 'cleanup') {
        // cleanup-arm exchanges are never executed hops, so their capabilities cannot bind a DAG edge.
        assert.equal(result.failedStage, 'edge_binding')
      } else {
        // Contract (d2400120, covered by tests/suite-fix-m2-budgets-and-prompts.test.ts): an UPSTREAM setup-arm hop is a
        // legitimate executed hop for edge_binding; its security invariants are enforced downstream
        // (attacker_provenance / replay_mode / terminal gate). The laundered chain still cannot confirm:
        // the terminal gate refuses it for lacking a clean denied control on the terminal route.
        assert.equal(result.failedStage, 'terminal_impact')
        assert.ok(result.reason.includes('terminal_control_missing'), result.reason)
      }
    }

    const correlationId = 'corr-audit-12345'
    const trigger = signedEntry('async-trigger', makeStep({
      id: 'async-trigger', arm: 'probe', method: 'POST', route: '/api/jobs', pathAndQuery: '/api/jobs', status: 202,
      json: { correlationId, jobId: 'job-1' }, body: JSON.stringify({ correlationId, jobId: 'job-1' }),
    }), { seq: 1, timestampMs: 1000, correlationIds: [correlationId] })
    const control = signedEntry('async-ctl', makeStep({
      id: 'async-ctl', arm: 'control', method: 'GET', route: `/api/results/${correlationId}`, pathAndQuery: `/api/results/${correlationId}`, status: 403, body: '{"error":"forbidden"}',
    }), { seq: 2, timestampMs: 900 })
    const makeAsyncReceipt = (target: HostTranscriptEntry) => ({
      chainId: `audit-async-${target.step.arm}`, terminalVulnClass: 'business_logic',
      hops: [
        { hopId: 'hop_1', surface: 'async_job', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/jobs' }, exchangeIds: [trigger.exchangeId], claimedDelta: 'Started an asynchronous job.' },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/results/${correlationId}` }, exchangeIds: [target.exchangeId], claimedDelta: 'Observed the asynchronous result.' },
      ],
      causalEdges: [{ kind: 'async_pivot_binding', fromHopId: 'hop_1', toHopId: 'hop_2', correlationId, channel: 'async_job' }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: target.exchangeId, summary: 'Claimed a completed asynchronous state transition.', preChainControlExchangeIds: [control.exchangeId] },
      replayMode: 'fresh_clean_replay',
    })
    const setupReadback = signedEntry('async-setup', makeStep({
      id: 'async-setup', arm: 'setup', method: 'GET', route: `/api/results/${correlationId}`, pathAndQuery: `/api/results/${correlationId}`, status: 200,
      json: { status: 'ready', tenantId: 'tenant-b', result: 'foreign record' }, body: '{"status":"ready","tenantId":"tenant-b","result":"foreign record"}',
    }), { seq: 3, timestampMs: 1100, correlationIds: [correlationId] })
    const setupResult = verifyCompositeReceipt(makeAsyncReceipt(setupReadback), { entries: [trigger, control, setupReadback] }, { attackerPersonas: ['alice'] })
    assert.equal(setupResult.confirmed, false)
    assert.equal(setupResult.failedStage, 'edge_binding')

    const probeReadback = signedEntry('async-probe', makeStep({
      id: 'async-probe', arm: 'probe', method: 'GET', route: `/api/results/${correlationId}`, pathAndQuery: `/api/results/${correlationId}`, status: 200,
      json: { status: 'ready', tenantId: 'tenant-b', result: 'foreign record' }, body: '{"status":"ready","tenantId":"tenant-b","result":"foreign record"}',
    }), { seq: 3, timestampMs: 1100, correlationIds: [correlationId] })
    const probeResult = verifyCompositeReceipt(makeAsyncReceipt(probeReadback), { entries: [trigger, control, probeReadback] }, { attackerPersonas: ['alice'] })
    assert.equal(probeResult.confirmed, true, probeResult.reason)
  })

  test('H-1/H-2/H-7: runner fact custody, floor oracle events, and carrier-body hydration stay host-derived', () => {
    const runnerSource = readFileSync(join(repoRoot, resolveCanonicalPath('src/server/verify-runner.ts', loadRepoMoveLedger(repoRoot))), 'utf8')
    assert.match(runnerSource, /HostFactLog\.fromTranscriptStore\(session\.transcript\)/)
    assert.match(runnerSource, /evaluateClaims\(session\.transcript, parsed\.claims, \{\s*factLog,/s)

    const spec = {
      version: 1, kind: 'http_chain', origin: ORIGIN, title: 'Business logic mutation', category: 'business-logic', cwe: 'CWE-840', severity: 'medium',
      severityRationale: 'test', impact: 'Persisted mutation.', remediation: 'Enforce the invariant.', recheckInstructions: 'Replay the mutation.', expectedImpactEvents: ['workflow_skip', 'csrf_state_change'],
      assertionsJq: '{controlPassed:true,confirmed:true,observed:"changed",expected:"unchanged"}',
      steps: [
        { id: 'before', role: 'control', description: 'Before', request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/1' } },
        { id: 'probe', role: 'probe', description: 'Probe', request: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items/1' } },
        { id: 'after', role: 'control', description: 'After', request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/1' } },
      ],
    } as unknown as DeclarativeReplaySpec
    const built = buildReplayReceipt({
      spec, exchangeIds: ['before', 'probe', 'after'], exchanges: [],
      evidencePayload: {
        impactGate: { required: true, satisfied: true },
        steps: {
          before: { id: 'before', role: 'control', status: 200, json: { state: 'pending' } },
          probe: { id: 'probe', role: 'probe', status: 200, json: { state: 'done' } },
          after: { id: 'after', role: 'control', status: 200, json: { state: 'done' } },
        },
      },
    })
    assert.ok(built)
    assert.deepEqual(built.trustedOracleEvents, [])
    assert.equal(built.receipt.oracleEvents, undefined)

    const requestHeaders = { 'content-type': 'application/json' }
    const requestBody = '{\n  "q": "true"\n}'
    const responseBody = '{\n  "rows": []\n}'
    const carrier = `/api/search\n${JSON.stringify(requestHeaders)}\n${requestBody}\n${responseBody}`
    assert.equal(parseBodyFromCarrierText(carrier, requestHeaders, responseBody), requestBody)
    const legacy: ReceiptTranscriptEntry = {
      exchangeId: 'legacy-carrier',
      step: makeStep({ id: 'legacy-carrier', arm: 'probe', method: 'POST', route: '/api/search', pathAndQuery: '/api/search', status: 200, requestHeaders, body: responseBody, json: { rows: [] } }),
      carrierText: carrier,
    }
    const factLog = HostFactLog.fromTranscript({ entries: [legacy] })
    assert.equal(factLog.getExchange('legacy-carrier')?.rawRequestBody, requestBody)

    const store = new TranscriptStore()
    const record = store.record({
      op: 'http', startedAt: 1000, durationMs: 5,
      request: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/search', headers: {}, bodyBytes: 0, bodySha256: sha256(''), nonce: 'nonce-audit' },
      response: { status: 200, headers: {}, bodyBytes: Buffer.byteLength(responseBody), bodySha256: sha256(responseBody), mediaType: 'application/json' },
      body: responseBody,
    })
    const hostEntry = signedEntry(record.exchangeId, makeStep({
      id: record.exchangeId, arm: 'probe', method: 'POST', route: '/api/search', pathAndQuery: '/api/search', status: 200,
      actor: { handle: 'host-alice', role: 'member', tenant: 'tenant-host', auth: 'cookie', sameSite: 'Lax' }, requestHeaders, body: responseBody, json: { rows: [] } }),
    { actorPersona: 'host-alice', carrierText: carrier })
    const hydratedStore = HostFactLog.fromTranscriptStore(store, { hostTranscript: { entries: [hostEntry] } })
    const hydratedFact = hydratedStore.getExchange(record.exchangeId)!
    assert.equal(hydratedFact.actor, 'host-alice')
    assert.equal(hydratedFact.actorRole, 'member')
    assert.equal(hydratedFact.actorTenant, 'tenant-host')
    assert.equal(hydratedFact.arm, 'probe')
    assert.equal(hydratedFact.rawRequestBody, requestBody)
  })

  test('audit proof-kernel file budgets and benchmark-literal contamination remain clean', () => {
    const budgets: Record<string, number> = {
      'src/server/composite-receipt.ts': 1650,
      // A2: hosts the 5 universal Tier-1 primitives + invariants absorbed from the retired own-org guard.
      'src/server/v8-oracle-families.ts': 1400,
      'src/server/verify/rpc/verify-rpc.ts': 2300,
      'src/server/verify-claims.ts': 2300,
    }
    for (const [file, max] of Object.entries(budgets)) {
      assert.ok(readFileSync(join(repoRoot, file), 'utf8').split('\n').length <= max, `${file} exceeded ${max} LOC`)
    }
    const moveLedger = loadRepoMoveLedger(repoRoot)
    const replayVerifierPath = resolveCanonicalPath('src/server/replay-verifier.ts', moveLedger)
    assert.ok(readFileSync(join(repoRoot, replayVerifierPath), 'utf8').split('\n').length < 1000)
    const forbidden = [/\bpaygrid\b/i, /\bshipforge\b/i, /\bnexusiam\b/i, /\bconnecthub\b/i, /\b(?:PG|SF|NX|CH)-C\d+\b/, /vault\.internal/i, /registry\.internal/i, /billing\.internal/i, /mh_fake_/i]
    for (const file of [...Object.keys(budgets), replayVerifierPath, 'src/server/host-fact-log.ts', 'src/server/v8-oracle-hydrate.ts', 'src/server/terminal-oracle-registry.ts', 'src/server/proof-receipt.ts', resolveCanonicalPath('src/server/floor-recipe-engine.ts', moveLedger), 'src/server/verify/script/verify-runner.ts']) {
      const source = readFileSync(join(repoRoot, file), 'utf8')
      for (const pattern of forbidden) assert.equal(pattern.test(source), false, `${file} contains a benchmark literal`)
    }
  })
})

// Consolidated from tests/audit-proof-b.test.ts.
describe('Audit B: finding lifecycle and export integrity', () => {
  function makeTempDir(prefix: string, t: { after: (fn: () => void) => void }): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-${prefix}-`))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = makeTempDir('audit-proof-b', t)
    const storage = new Store(dir)
    t.after(() => storage.close())
    return { storage, dir }
  }

  function makeSpec(origin: string, endpoint = '/api/items/1'): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      spaCatchallControl: false,
      origin,
      title: 'Cross-tenant item read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Unauthorized cross-tenant object read.',
      impact: 'Leaks foreign tenant record.',
      remediation: 'Verify tenant ownership.',
      recheckInstructions: 'Replay request as attacker.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "200", expected: "403" }',
      steps: [
        { id: 'c1', role: 'control', description: 'Control', request: { origin, method: 'GET', pathAndQuery: endpoint, followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'Probe', request: { origin, method: 'GET', pathAndQuery: endpoint, followRedirects: false } },
      ],
    } as unknown as DeclarativeReplaySpec
  }

  function makeAttemptReport(attempt: 1 | 2, digest: string) {
    return {
      attempt,
      nonce: `nonce-${digest}`,
      exitCode: 0,
      durationMs: 5,
      oraclePassed: true,
      failures: [],
      claimCount: 1,
      exchangeCount: 2,
      transcriptDigest: digest,
      signaturesValid: true,
      causal: [],
      title: null,
      nonceMismatch: false,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    }
  }

  function makeCompositeProofResult(opts: {
    chainId: string
    hops: Array<{ hopId: string; origin: string; method: string; pathAndQuery: string; exchangeId: string }>
    claimTitle: string
    terminalOracleFamily?: string
  }): AgentScriptProofResult {
    const terminalHop = opts.hops[opts.hops.length - 1]!
    const family = opts.terminalOracleFamily ?? 'dual_tenant_abac'
    const compositeReceipt: V8CompositeProofBundle = {
      receipt: {
        chainId: opts.chainId,
        terminalVulnClass: family,
        replayMode: 'fresh_clean_replay',
        hops: opts.hops.map(h => ({
          hopId: h.hopId,
          surface: 'http',
          target: { origin: h.origin, method: h.method, pathAndQuery: h.pathAndQuery },
          exchangeIds: [h.exchangeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Hop ${h.hopId}`,
          producedCapabilities: [],
          consumedCapabilities: [],
        })),
        causalEdges: [],
        terminalImpact: {
          terminalHopId: terminalHop.hopId,
          claimedImpact: 'Confirmed multi-hop impact.',
          summary: 'Confirmed multi-hop impact.',
          terminalExchangeId: terminalHop.exchangeId,
          oracleFamily: family as V8CompositeProofBundle['receipt']['terminalImpact']['oracleFamily'],
          preChainControlExchangeIds: [`${opts.chainId}-ctrl`],
          postChainReadbackExchangeIds: [`${opts.chainId}-rb`],
        },
      },
      verification: {
        confirmed: true,
        chainId: opts.chainId,
        terminalVulnClass: family,
        replayMode: 'fresh_clean_replay',
        modeBVerified: false,
        hopCount: opts.hops.length,
        verifiedEdges: [],
        reason: 'Verified composite chain.',
        terminalOracleFamily: family,
        terminalEndpoint: terminalHop.pathAndQuery,
      },
      hopActors: Object.fromEntries(opts.hops.map(h => [h.hopId, 'member_a'])),
    }

    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh runs confirmed composite chain.',
        attempts: [makeAttemptReport(1, `a1-${opts.chainId}`), makeAttemptReport(2, `a2-${opts.chainId}`)],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: opts.hops.map(h => ({
        exchangeId: h.exchangeId,
        op: 'http' as const,
        method: h.method,
        pathAndQuery: h.pathAndQuery,
        origin: h.origin,
        status: 200,
        durationMs: 4,
        personaHandle: 'member_a',
        sessionRole: h.hopId === terminalHop.hopId ? 'probe' as const : 'control' as const,
        actorRoleLabel: 'member',
        body: '{"ok":true}',
        requestHeaders: {},
        responseHeaders: { 'content-type': 'application/json' },
      })),
      receipt: null,
      compositeReceipt,
      vulnClass: family,
      transcriptDigests: [`a1-${opts.chainId}`, `a2-${opts.chainId}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: 'high',
      description: 'Composite proof.',
    }
  }

  function makeSingleHopProofResult(opts: {
    origin: string
    endpoint: string
    method?: string
    prefix: string
    title: string
  }): AgentScriptProofResult {
    const method = opts.method ?? 'POST'
    const ctrlId = `${opts.prefix}-ctrl`
    const probeId = `${opts.prefix}-probe`
    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Confirmed single-hop proof.',
        attempts: [makeAttemptReport(1, `s1-${opts.prefix}`), makeAttemptReport(2, `s2-${opts.prefix}`)],
        disagreements: [],
        claimTitle: opts.title,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 403,
          durationMs: 2,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"denied"}',
          requestHeaders: {},
          responseHeaders: {},
        },
        {
          exchangeId: probeId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 200,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'probe',
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: {},
        },
      ],
      receipt: {
        receipt: {
          vulnClass: 'authorization',
          target: { origin: opts.origin, method, pathAndQuery: opts.endpoint },
          exchangeIds: [ctrlId, probeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Single-hop bypass.',
        },
        verification: {
          confirmed: true,
          vulnClass: 'authorization',
          rule: 'auth_bypass',
          reason: 'Access control bypassed.',
          observed: '200',
          expected: '403',
        },
      },
      compositeReceipt: null,
      vulnClass: 'authorization',
      transcriptDigests: [`s1-${opts.prefix}`, `s2-${opts.prefix}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.title,
      severity: 'medium',
      description: 'Single-hop proof.',
    }
  }

  // ============================================================================
  // 1. C-5: Shell Command Injection & Option Injection in Patch Applicability
  // ============================================================================

  test('C-5: validateDiffPath rejects control chars and leading "-" option injection; verifyPatchApplicability uses zero shell interpolation', async (t) => {
    assert.throws(() => validateDiffPath('-rf', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('a/-rf', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('b/--upload-pack=evil', 'new'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('a/file\nname.ts', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('a/file\rname.ts', 'old'), UnifiedDiffError)
    assert.equal(validateDiffPath('a/src/app.ts\t2026-01-01 00:00:00', 'old'), 'src/app.ts')

    const reposDir = makeTempDir('c5-repos', t)
    const repo = 'demo-app'
    const repoRoot = join(reposDir, repo)
    const evilRel = 'src/$(touch pwned-marker);id.js'
    mkdirSync(join(repoRoot, 'src'), { recursive: true })
    writeFileSync(join(repoRoot, evilRel), 'export const v = 1\n')

    const diff = [
      `--- a/${evilRel}`,
      `+++ b/${evilRel}`,
      '@@ -1,1 +1,1 @@',
      '-export const v = 1',
      '+export const v = 2',
      '',
    ].join('\n')

    let capturedJob: WorkerJob | undefined
    const stubAst = async () => ({
      verified: true,
      engine: 'ast-grep' as const,
      repo,
      file: 'src/a.js',
      startLine: 1,
      endLine: 1,
      matchedLines: [],
      codeExcerpt: '',
      matchCount: 0,
      durationMs: 1,
    })
    const mockBackend: WorkerBackend = {
      async run(job) {
        capturedJob = job
        return { exitCode: 0, stdout: 'syntax-ok', stderr: '', outputs: {}, durationMs: 5, timedOut: false }
      },
      async openSession() {
        throw new Error('unused')
      },
      verifyStaticAst: stubAst,
    }

    const res = await verifyPatchApplicability({
      repoRoot,
      repo,
      reposDir,
      diff,
      fixBefore: 'export const v = 1',
      fixAfter: 'export const v = 2',
      codeLocations: [{ repo, file: evilRel, startLine: 1, endLine: 1 }],
      backend: mockBackend,
    })

    assert.equal(res.applicable, true)
    assert.equal(res.syntaxCheck.passed, true)
    assert.equal(existsSync(join(process.cwd(), 'pwned-marker')), false, 'shell metacharacters in filename must never execute')
    assert.ok(capturedJob)
    assert.equal(capturedJob!.command, 'node /evidence/patch_syntax_check.mjs')
    assert.ok(!capturedJob!.command.includes(evilRel), 'command must not interpolate filenames')
    assert.ok(!capturedJob!.command.includes(repo), 'command must not interpolate repo name')
    const manifestFile = capturedJob!.files.find(f => f.name === 'patch_syntax_manifest.json')
    assert.ok(manifestFile, 'manifest file must be staged as JSON')
    const parsedManifest = JSON.parse(manifestFile!.content) as { repo: string; files: Array<{ origName: string }> }
    assert.equal(parsedManifest.repo, repo)
    assert.equal(parsedManifest.files[0]!.origName, evilRel)
  })

  // ============================================================================
  // 2. H-3: Store Confirmation Evidence Bypass & Contradiction Demotion
  // ============================================================================

  test('H-3: raw "ProofReceipt" prefix without structured proof is rejected, structured receipt passes, and contradicting retry demotes cleanly', async (t) => {
    const origin = 'http://127.0.0.1:4301'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'Verify H-3')

    // 1. Raw "ProofReceipt ..." string without structured receipt/event MUST fail assertConfirmationEvidence & upsertChainFinding.
    const forgedId = randomUUID()
    const emptySpec = storage.createReplaySpec(run, assignment, forgedId, makeSpec(origin), [origin])
    const forgedFinding: Finding = {
      id: forgedId,
      origin,
      title: 'Forged ProofReceipt string',
      status: 'confirmed',
      severity: 'high',
      reason: 'Claimed confirmation.',
      remediation: 'Fix.',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'ProofReceipt forged-without-persisted-evidence',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: emptySpec.id,
    }
    assert.throws(
      () => storage.upsertChainFinding(run, asset.id, forgedFinding, emptySpec.id, [origin]),
      (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
    )

    // 2. Structured persisted proofReceipt on replay_specs backs confirmation cleanly even when verification string starts with "ProofReceipt",
    //    AND a later contradicting retry (`inconclusive`) MUST demote it rather than silently blocking demotion!
    const backedId = randomUUID()
    const backedSpec = storage.createReplaySpec(run, assignment, backedId, makeSpec(origin, '/api/items/2'), [origin], {
      verifiedInline: true,
      proof: {
        replaySpecId: '',
        findingId: backedId,
        verdict: 'confirmed',
        runtime: 'ts',
        scriptSha256: 'a'.repeat(64),
        artifactId: null,
        receipt: {
          receipt: {
            vulnClass: 'idor',
            target: { origin, method: 'GET', pathAndQuery: '/api/items/2' },
            exchangeIds: ['ex-1'],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'Foreign record read.',
          },
          verification: {
            confirmed: true,
            vulnClass: 'idor',
            rule: 'idor',
            reason: 'Verified cross-tenant read.',
            observed: '200',
            expected: '403',
          },
        },
        createdAt: Date.now(),
      },
    })
    const backedFinding: Finding = {
      ...forgedFinding,
      id: backedId,
      title: 'Structured ProofReceipt finding',
      verification: 'ProofReceipt ex-1 · idor rule · Verified cross-tenant read.',
      replaySpecId: backedSpec.id,
    }
    const persisted = storage.upsertChainFinding(run, asset.id, backedFinding, backedSpec.id, [origin])
    assert.equal(persisted.status, 'confirmed')

    // Contradicting re-verification retry writes verdict='inconclusive' -> MUST demote cleanly!
    storage.incrementReplaySpecAttempt(backedSpec.id, {
      verdict: 'inconclusive',
      controlPassed: false,
      assertionSummary: { observed: '403', expected: '200' },
      stepStatuses: [],
      retriesRemaining: 0,
    })

    const afterRetry = storage.db.select().from(findingsTable).where(eq(findingsTable.id, backedId)).get()!
    assert.equal(afterRetry.finding.status, 'inconclusive')
    assert.equal(afterRetry.verificationClass, 'open_proof_gap')
    assert.equal(afterRetry.verificationTier, null)
    assert.equal(storage.confirmationConflictCount(run.id), 1)
  })

  // ============================================================================
  // 3. H-4 + #729 C3 part 2: guardConfirmedFindingMutation + run.id isolation
  // ============================================================================

  test('H-4: guardConfirmedFindingMutation blocks severity/identity edits, updateProposedFinding preserves confirmed identity, and PersonaSessionPool isolates run.id generations', async (t) => {
    const origin = 'http://127.0.0.1:4302'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Verifier', 'Verify H-4')

    const confirmedFinding: Finding = {
      id: randomUUID(),
      origin,
      title: 'Confirmed BOLA',
      status: 'confirmed',
      severity: 'medium',
      reason: 'Cross-tenant read.',
      remediation: 'Check owner.',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'Zero-LLM confirmed',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
    }

    const guard = guardConfirmedFindingMutation(confirmedFinding, {
      title: 'Mutated Critical RCE',
      severity: 'critical',
      category: 'injection-input',
      cwe: 'CWE-78',
      reason: 'Non-identity note',
    })
    assert.equal(guard.allowed, false)
    assert.deepEqual(new Set(guard.blockedFields), new Set(['cwe', 'title', 'category', 'severity']))
    assert.equal(guard.sanitizedPatch.severity, undefined)
    assert.equal(guard.sanitizedPatch.title, undefined)
    assert.equal(guard.sanitizedPatch.reason, 'Non-identity note')

    // Store-level updateProposedFinding also refuses to mutate identity/severity/category on confirmed findings.
    const spec = storage.createReplaySpec(run, assignment, confirmedFinding.id, makeSpec(origin), [origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        controlPassed: true,
        assertionSummary: { observed: '200', expected: '403' },
        stepStatuses: [],
        retriesRemaining: 1,
      },
    })
    storage.upsertChainFinding(run, asset.id, { ...confirmedFinding, replaySpecId: spec.id }, spec.id, [origin])
    const afterUpdate = storage.updateProposedFinding(run, confirmedFinding.id, {
      finding: {
        title: 'Mutated Title',
        severity: 'critical',
        category: 'injection-input',
        cwe: 'CWE-89',
        origin: 'http://127.0.0.1:9999',
        reason: 'Appended detail',
      },
    })
    assert.equal(afterUpdate.title, 'Confirmed BOLA')
    assert.equal(afterUpdate.severity, 'medium')
    assert.equal(afterUpdate.category, 'broken-access-control')
    assert.equal(afterUpdate.cwe, 'CWE-639')
    assert.equal(afterUpdate.origin, origin)
    assert.equal(afterUpdate.reason, 'Appended detail')

    // #729 C3 part 2 behavioral proof: rotating a persona in run-B must NOT mutate generation(handle, run-A).
    const pool = new PersonaSessionPool()
    pool.register('member_a', {
      runId: 'run-A',
      allowlist: [origin],
      session: { headerType: 'bearer', adapterUsed: 'form', value: 'tok-a1', scrubTokens: ['tok-a1'] },
    }, 'run-A')
    pool.register('member_a', {
      runId: 'run-B',
      allowlist: [origin],
      session: { headerType: 'bearer', adapterUsed: 'form', value: 'tok-b1', scrubTokens: ['tok-b1'] },
    }, 'run-B')
    assert.equal(pool.generation('member_a', 'run-A'), 1)
    assert.equal(pool.generation('member_a', 'run-B'), 1)
    // Rotate run-B only
    pool.register('member_a', {
      runId: 'run-B',
      allowlist: [origin],
      session: { headerType: 'bearer', adapterUsed: 'form', value: 'tok-b2', scrubTokens: ['tok-b2'] },
    }, 'run-B')
    assert.equal(pool.generation('member_a', 'run-A'), 1, 'run-A generation must stay isolated from run-B rotations')
    assert.equal(pool.generation('member_a', 'run-B'), 2)
  })

  // ============================================================================
  // 4. H-5: supersedeUpstreamCompositeFindings excludes shared auth/utility routes & scopes goalRevision
  // ============================================================================

  test('H-5: supersedeUpstreamCompositeFindings preserves shared auth/utility route findings and isolates goalRevision', async (t) => {
    const origin = 'http://127.0.0.1:4303'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run0 = storage.run(runId)
    const asset = run0.candidates[0]!
    const worker = storage.makeWorker(run0, 'investigation', asset, 'Worker', 'Test H-5')

    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/login'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/api/login'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/logout'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/callback'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/api/v1/me'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/health'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/token'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/session'), true)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/v1/tokens/exchange'), false)
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/v1/orders/:id'), false)

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const verifierHost = (execution as unknown as { verifier: object }).verifier
    const persist = (verifierHost as unknown as {
      persistAgentScriptProof: (input: {
        run: ReturnType<Store['run']>
        assignment: ReturnType<Store['makeWorker']>
        script: string
        runtime: 'ts'
        title?: string
        proof: AgentScriptProofResult
        secrets: readonly []
      }) => { findingId: string }
    }).persistAgentScriptProof.bind(verifierHost)

    // Confirmed finding on shared auth route POST /api/login in goalRevision 0
    const loginFinding = persist({
      run: run0,
      assignment: worker,
      script: '// login finding',
      runtime: 'ts',
      proof: makeSingleHopProofResult({
        origin,
        endpoint: '/api/login',
        method: 'POST',
        prefix: 'login',
        title: 'Auth issue on /api/login',
      }),
      secrets: [],
    })

    // Confirmed finding on business route GET /v1/orders/ord_1 in goalRevision 0
    const orderFindingRev0 = persist({
      run: run0,
      assignment: worker,
      script: '// order rev0',
      runtime: 'ts',
      proof: makeSingleHopProofResult({
        origin,
        endpoint: '/v1/orders/ord_1',
        method: 'GET',
        prefix: 'order-rev0',
        title: 'Order read in goalRevision 0',
      }),
      secrets: [],
    })

    // Composite chain in goalRevision 0 using /api/login -> /v1/orders/ord_2 -> /v1/orders/ord_2/approve
    // Must NOT supersede /api/login finding (generic auth route), even though it appears in upstream hops!
    const chainRev0 = persist({
      run: run0,
      assignment: worker,
      script: '// composite rev0',
      runtime: 'ts',
      proof: makeCompositeProofResult({
        chainId: 'chain-rev0',
        hops: [
          { hopId: 'h1', origin, method: 'POST', pathAndQuery: '/api/login', exchangeId: 'r0-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/payouts/pay_1/approve', exchangeId: 'r0-h2' },
        ],
        claimTitle: 'Login then payout approve',
      }),
      secrets: [],
    })

    const loginRow = storage.db.select().from(findingsTable).where(eq(findingsTable.id, loginFinding.findingId)).get()!
    assert.equal(loginRow.supersededByFindingId ?? null, null, 'shared /api/login finding must NOT be superseded')
    assert.notEqual(chainRev0.findingId, loginFinding.findingId)

    // Composite chain in goalRevision 1 referencing /v1/orders/ord_2 MUST NOT supersede goalRevision 0 finding!
    const run1 = { ...run0, goalRevision: run0.goalRevision + 1 }
    persist({
      run: run1,
      assignment: { ...worker, goalRevision: run1.goalRevision },
      script: '// composite rev1',
      runtime: 'ts',
      proof: makeCompositeProofResult({
        chainId: 'chain-rev1',
        hops: [
          { hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/orders/ord_2', exchangeId: 'r1-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_2/approve', exchangeId: 'r1-h2' },
        ],
        claimTitle: 'Order chain in goalRevision 1',
      }),
      secrets: [],
    })
    const rev0OrderRow = storage.db.select().from(findingsTable).where(eq(findingsTable.id, orderFindingRev0.findingId)).get()!
    assert.equal(rev0OrderRow.supersededByFindingId ?? null, null, 'goalRevision 1 composite must NOT supersede goalRevision 0 finding')
  })

  // ============================================================================
  // 5. M-1: Patch Gate 2/6 & unified-diff edge cases
  // ============================================================================

  test('M-1: Gate 2 requires fixAfter in changed + hunk lines, skips readFileSync on deleted files, Gate 6 rolls back live lab cleanly, and unified-diff handles EOF/header edge cases', async (t) => {
    const reposDir = makeTempDir('m1-repos', t)
    const repo = 'app'
    const repoRoot = join(reposDir, repo)
    mkdirSync(join(repoRoot, 'src'), { recursive: true })
    const originalSource = [
      '// header',
      'export function checkA(x: number) { return x }',
      'export function existingHelper() { if (!ok) return 403 }',
      '',
    ].join('\n')
    writeFileSync(join(repoRoot, 'src/a.ts'), originalSource)
    writeFileSync(join(repoRoot, 'src/obsolete.js'), 'export const old = 1\n')

    // 5a. Pre-existing fixAfter elsewhere in file + unrelated comment edit -> fixAppliedToCitedFile MUST be false!
    const decoyDiff = [
      '--- a/src/a.ts',
      '+++ b/src/a.ts',
      '@@ -1,2 +1,3 @@',
      ' // header',
      '+// decoy comment only',
      ' export function checkA(x: number) { return x }',
      '',
    ].join('\n')
    const decoyRes = await verifyPatchApplicability({
      repoRoot,
      repo,
      reposDir,
      diff: decoyDiff,
      fixBefore: 'export function checkA(x: number) { return x }',
      fixAfter: 'if (!ok) return 403',
      codeLocations: [{ repo, file: 'src/a.ts', startLine: 2, endLine: 2 }],
    })
    assert.equal(decoyRes.applicable, true)
    assert.equal(decoyRes.fixAppliedToCitedFile, false, 'pre-existing fixAfter outside + lines must NOT satisfy Gate 2')

    // 5b. Deleted file patch MUST NOT throw ENOENT during syntax checks (local or backend).
    const deleteDiff = [
      '--- a/src/obsolete.js',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-export const old = 1',
      '',
    ].join('\n')
    const delRes = await verifyPatchApplicability({
      repoRoot,
      repo,
      reposDir,
      diff: deleteDiff,
      fixBefore: 'export const old = 1',
      fixAfter: '',
      codeLocations: [{ repo, file: 'src/obsolete.js', startLine: 1, endLine: 1 }],
    })
    assert.equal(delRes.applicable, true)
    assert.equal(delRes.syntaxCheck.passed, true)
    assert.equal(delRes.fixAppliedToCitedFile, true)

    // 5c. Gate 6: passes envelopeTrust: 'host_persisted' and rolls back BOTH live container and sanitizedRepoDir!
    const gate6ReposDir = makeTempDir('m1-gate6-repos', t)
    const gate6Repo = join(gate6ReposDir, 'svc')
    const liveSanitized = makeTempDir('m1-gate6-live', t)
    mkdirSync(join(gate6Repo, 'src'), { recursive: true })
    mkdirSync(join(liveSanitized, 'src'), { recursive: true })
    const vulnCode = 'export function handle(ok) {\n  return 200\n}\n'
    const fixedCode = 'export function handle(ok) {\n  if (!ok) return 403\n  return 200\n}\n'
    writeFileSync(join(gate6Repo, 'src/handler.js'), vulnCode)
    writeFileSync(join(liveSanitized, 'src/handler.js'), vulnCode)

    const rebuildDiffs: string[] = []
    const mockLabRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        rebuildDiffs.push(diff)
        applyUnifiedDiffToDirectory(liveSanitized, diff)
        return {
          targetId: 't1',
          origin: 'http://127.0.0.1:4399',
          containerName: 'c1',
          containerNames: ['c1'],
          containerIp: '127.0.0.1',
          internalPort: 4399,
          healthPath: '/health',
          networkName: 'net',
          imageName: 'img',
          sanitizedRepoDir: liveSanitized,
          telemetryDir: liveSanitized,
          startedAt: Date.now(),
        }
      },
    } as unknown as LabRunner

    // Persisted agent script spec that requires host_persisted (if untrusted, replay would reject/fail)
    const origin = 'http://127.0.0.1:4399'
    const broker = new RequestBroker({
      rejectUnauthorized: false,
      transport: async () => ({ status: 403, headers: {}, body: 'forbidden' }),
    })
    const grant = makeLabGrant(origin)
    const resGate6 = await generateAndReviewPatch({
      runId: 'run-gate6-m1',
      finding: {
        id: 'f-gate6',
        origin,
        title: 'Missing auth check',
        cwe: 'CWE-862',
        category: 'broken-access-control',
        severity: 'high',
        status: 'confirmed',
        reason: 'Missing check.',
        remediation: 'Add check.',
        evidenceIds: [],
        scopeRevision: 1,
        codeLocations: [{ repo: 'svc', file: 'src/handler.js', startLine: 2, endLine: 2 }],
      },
      repo: 'svc',
      reposDir: gate6ReposDir,
      candidatePatch: {
        fixBefore: '  return 200',
        fixAfter: '  if (!ok) return 403\n  return 200',
        codeLocations: [{ repo: 'svc', file: 'src/handler.js', startLine: 2, endLine: 2 }],
        rationale: 'Enforce check.',
      },
      reviewerLlmCall: async () => JSON.stringify({
        approved: true,
        callerCompatibility: 'attacker_only',
        enforcingLocation: 'src/handler.js:2',
        gates: [
          { gate: 1, name: 'applicability', passed: true, detail: 'ok' },
          { gate: 2, name: 'security_closure', passed: true, detail: 'ok' },
          { gate: 3, name: 'sibling_coverage', passed: true, detail: 'ok' },
          { gate: 4, name: 'caller_compatibility', passed: true, detail: 'ok' },
          { gate: 5, name: 'repo_conventions', passed: true, detail: 'ok' },
        ],
        reviewNotes: 'Approved statically.',
      }),
      labRetest: {
        labRunner: mockLabRunner,
        runId: 'run-gate6-m1',
        sanitizedRepoDir: liveSanitized,
        replaySpec: makeSpec(origin, '/api/check'),
        broker,
        backend: {
          async run() { return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false } },
          async openSession() { throw new Error('unused') },
          async verifyStaticAst() {
            return { verified: true, engine: 'ast-grep', repo: 'svc', file: 'src/handler.js', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
          },
        },
        grant,
        baselineCaller: { origin, method: 'GET', pathAndQuery: '/health' },
      },
    })
    assert.equal(rebuildDiffs.length, 2, 'Gate 6 must apply candidate patch AND rebuild clean container on rollback')
    assert.equal(readFileSync(join(liveSanitized, 'src/handler.js'), 'utf8'), vulnCode, 'Gate 6 rollback must restore clean repo')
    assert.ok(fixedCode.length > 0 && resGate6.gates.length === 6)

    // 5d. unified-diff edge cases: stripped blank context line at EOF and before section header
    const eofBlankDiff = [
      '--- a/src/blank.txt',
      '+++ b/src/blank.txt',
      '@@ -1,3 +1,3 @@',
      '-old',
      '+new',
      ' middle',
      '',
      '',
    ].join('\n')
    const parsedEof = parseUnifiedDiff(eofBlankDiff)
    assert.equal(parsedEof[0]!.hunks[0]!.entries[3]!.kind, 'context')
    assert.equal(parsedEof[0]!.hunks[0]!.entries[3]!.text, '')

    const multiHunkBlankDiff = [
      '--- a/src/blank.txt',
      '+++ b/src/blank.txt',
      '@@ -1,2 +1,2 @@',
      '-old1',
      '+new1',
      '',
      '@@ -5,2 +5,2 @@',
      '-old2',
      '+new2',
      ' tail',
      '',
    ].join('\n')
    const parsedMulti = parseUnifiedDiff(multiHunkBlankDiff)
    assert.equal(parsedMulti[0]!.hunks.length, 2)
    assert.equal(parsedMulti[0]!.hunks[0]!.entries[2]!.kind, 'context')

    // Reject unsafe copy from/to, valid rename/copy headers, mismatched paths, and stray lines outside hunks.
    assert.throws(() => parseUnifiedDiff('copy from ../secret\ncopy to b.txt\n'), /Unsafe/)
    assert.throws(() => parseUnifiedDiff('copy from a.txt\ncopy to b.txt\n'), UnifiedDiffError)
    assert.throws(() => parseUnifiedDiff('rename from a.txt\nrename to b.txt\n'), UnifiedDiffError)
    assert.throws(() => parseUnifiedDiff('--- a/old.ts\n+++ b/new.ts\n@@ -1,1 +1,1 @@\n-a\n+b\n'), UnifiedDiffError)
    assert.throws(() => parseUnifiedDiff('garbage stray line\n--- a/a.ts\n+++ b/a.ts\n@@ -1,1 +1,1 @@\n-a\n+b\n'), UnifiedDiffError)
  })

  // ============================================================================
  // 6. M-2: receipt-export.ts signing envelope, key type, and no fake receipts
  // ============================================================================

  test('M-2: signed bundle binds algorithm & keyId, enforces receiptCount, validates ed25519 PEM, defaults composite confirmed=false, and refuses synthetic ProofReceipt fabrication', async (t) => {
    const { storage } = makeStore(t)
    const origin = 'https://m2.example.test'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'M2 Receipt Integrity',
      seeds: [origin],
      environment: 'public',
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify M2 export integrity',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 20,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const asset = storage.run(runId).candidates[0]!
    storage.command({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: [asset.id],
      consent: true,
      capabilityTier: 2,
    })

    // Insert a confirmed legacy finding backed by a replaySpec diff without any persisted proofReceipt.
    const worker = storage.makeWorker(storage.run(runId), 'investigation', asset, 'Probe', 'Legacy M2')
    const legacyId = randomUUID()
    const legacySpec = storage.createReplaySpec(storage.run(runId), worker, legacyId, makeSpec(origin, '/legacy'), [origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        controlPassed: true,
        assertionSummary: { observed: '200', expected: '403' },
        stepStatuses: [],
        retriesRemaining: 0,
      },
    })
    storage.db.insert(findingsTable).values({
      id: legacyId,
      runId,
      assetId: asset.id,
      goalRevision: 0,
      checkId: 'chain',
      caseId: 'legacy-1',
      findingKind: 'multi_step_chain',
      replaySpecId: legacySpec.id,
      provenance: 'floor',
      verificationClass: 'runtime_confirmed',
      sourceOrigins: [origin],
      verificationTier: 'runtime_confirmed',
      finding: {
        id: legacyId,
        origin,
        title: 'Legacy receiptless finding',
        status: 'confirmed',
        severity: 'high',
        reason: 'Legacy finding without persisted ProofReceipt.',
        remediation: 'Fix it.',
        evidenceIds: [],
        scopeRevision: 1,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        replaySpecId: legacySpec.id,
      } as never,
    }).run()

    const hmacSecret = 'm2-test-hmac-secret-0123456789abcdef'
    const bundle = exportRunReceiptBundle(storage, runId, {
      signing: { algorithm: 'hmac-sha256', secret: hmacSecret, keyId: 'key-alpha' },
    })
    assert.equal(verifyProofReceiptBundle(bundle, { secret: hmacSecret }).valid, true)

    // Receiptless legacy finding must carry receipt: null and confirmed: false (never fabricated!).
    assert.equal(bundle.payload.records.length, 1)
    assert.equal(bundle.payload.records[0]!.receipt, null)
    assert.equal(bundle.payload.records[0]!.verification.confirmed, false)
    assert.equal(bundle.payload.records[0]!.verification.rule, 'legacy_unreceipted')

    // Tampering keyId must fail verification!
    const tamperedKeyId = structuredClone(bundle)
    tamperedKeyId.keyId = 'key-tampered'
    assert.equal(verifyProofReceiptBundle(tamperedKeyId, { secret: hmacSecret }).valid, false)

    // Mismatched receiptCount vs records.length must fail even if payloadSha256 is recomputed.
    const badCount = structuredClone(bundle)
    badCount.payload.receiptCount = 99
    assert.equal(verifyProofReceiptBundle(badCount, { secret: hmacSecret }).valid, false)

    // Non-Ed25519 PEM in KOVO_RECEIPT_SIGNING_KEY must throw!
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const rsaPem = rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    withEnv({ KOVO_RECEIPT_SIGNING_KEY: rsaPem }, () => {
      assert.throws(() => exportRunReceiptBundle(storage, runId), /Ed25519/i)
    })

    // buildPortableCompositeReceiptRecord without verification defaults confirmed to false.
    const dummyComposite: CompositeProofReceipt = {
      chainId: 'c-1',
      terminalVulnClass: 'dual_tenant_abac',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'h1',
          surface: 'http',
          target: { origin, method: 'GET', pathAndQuery: '/api/me' },
          exchangeIds: ['e1'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'delta',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'h1',
        claimedImpact: 'impact',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
    }
    const compRec = buildPortableCompositeReceiptRecord({ receipt: dummyComposite })
    assert.equal(compRec.confirmed, false)
  })

  // ============================================================================
  // 7. M-3b: agent-script-proof.ts agreement check, hasConfirmedProof, scratch alignment
  // ============================================================================

  test('M-3b: agent-script-proof checks terminalEndpoint & terminalOracleFamily agreement, enforces hasConfirmedProof when vulnClass is empty, and aligns staging root with KOVO_CONTAINER_SCRATCH_DIR', async (t) => {
    const origin = 'http://127.0.0.1:4304'
    const scratchRoot = makeTempDir('m3b-scratch', t)
    const env = withEnv({ KOVO_CONTAINER_SCRATCH_DIR: scratchRoot })
    t.after(() => env[Symbol.dispose]())

    const observedRpcDirs: string[] = []
    let attemptCounter = 0

    const makeMockBackend = (mode: 'disagree_endpoint' | 'no_receipt'): WorkerBackend => ({
      async run() {
        return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
      },
      async verifyStaticAst() {
        return { verified: true, engine: 'ast-grep', repo: 'app', file: 'src/a.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
      async openSession(_assignmentId: string, _signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
        const rpcDir = options?.rpcMountDir ?? ''
        observedRpcDirs.push(rpcDir)
        const currentAttempt = ++attemptCounter
        return {
          async stage() { return '' },
          async exec() { return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false } },
          async analyze() { return {} },
          async sast() { return { repo: 'app', enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 } },
          async runScript() { return { runtime: 'node', exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false } },
          async verifyStaticAst() {
            return { verified: true, engine: 'ast-grep', repo: 'app', file: 'src/a.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
          },
          async verifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
            if (mode === 'disagree_endpoint') {
              // Post composite.verify via real VerifyRpcServer Unix socket with differing terminalEndpoint across runs.
              const http = await import('node:http')
              const sock = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
              const tok = readFileSync(join(rpcDir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
              const targetEndpoint = currentAttempt === 1 ? '/api/orders/1' : '/api/orders/2'
              const callRpc = (method: string, params: Record<string, unknown>) =>
                new Promise<Record<string, unknown>>((resolve, reject) => {
                  const payload = JSON.stringify({ method, params })
                  const r = http.request({
                    socketPath: sock,
                    path: '/rpc',
                    method: 'POST',
                    headers: {
                      'content-type': 'application/json',
                      'content-length': Buffer.byteLength(payload),
                      [VERIFY_RPC_HEADER]: tok,
                      [VERIFY_NONCE_HEADER]: req.nonce,
                    },
                  }, (res) => {
                    const chunks: Buffer[] = []
                    res.on('data', c => chunks.push(Buffer.from(c)))
                    res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>))
                  })
                  r.on('error', reject)
                  r.write(payload)
                  r.end()
                })
              await callRpc('http.send', { origin, method: 'GET', pathAndQuery: targetEndpoint, arm: 'control', persona: 'member_b' })
              const probeRes = await callRpc('http.send', { origin, method: 'GET', pathAndQuery: targetEndpoint, arm: 'probe', persona: 'member_a' })
              const rbRes = await callRpc('http.send', { origin, method: 'GET', pathAndQuery: targetEndpoint, arm: 'control', persona: 'owner_a' })
              const ctrlExId = String((probeRes as { exchangeId?: string }).exchangeId ?? 'ex-p')
              const rbExId = String((rbRes as { exchangeId?: string }).exchangeId ?? 'ex-rb')
              await callRpc('composite.verify', {
                receipt: {
                  chainId: 'same-chain-id',
                  terminalVulnClass: 'dual_tenant_abac',
                  replayMode: 'fresh_clean_replay',
                  hops: [
                    {
                      hopId: 'hop_1',
                      surface: 'http',
                      target: { origin, method: 'GET', pathAndQuery: targetEndpoint },
                      exchangeIds: [ctrlExId],
                      oobEventIds: [],
                      browserTraceIds: [],
                      claimedDelta: 'Read foreign order',
                      producedCapabilities: [],
                      consumedCapabilities: [],
                    },
                  ],
                  causalEdges: [],
                  terminalImpact: {
                    terminalHopId: 'hop_1',
                    claimedImpact: 'Read foreign order',
                    terminalExchangeId: ctrlExId,
                    oracleFamily: 'dual_tenant_abac',
                    preChainControlExchangeIds: [ctrlExId],
                    postChainReadbackExchangeIds: [rbExId],
                  },
                },
              })
              return {
                runtime: 'ts',
                result: {
                  claims: [{ kind: 'access_boundary', controlExchangeId: ctrlExId, probeExchangeId: ctrlExId, summary: 'ok' }],
                },
                stdout: '',
                stderr: '',
                exitCode: 0,
                durationMs: 2,
                timedOut: false,
              }
            }
            // mode === 'no_receipt': exits 0 with empty claims (so verdict.confirmed could be false or receipt null)
            return {
              runtime: 'ts',
              result: { claims: [] },
              stdout: '',
              stderr: '',
              exitCode: 0,
              durationMs: 1,
              timedOut: false,
            }
          },
          async close() {},
        }
      },
    })

    const broker = new RequestBroker({
      rejectUnauthorized: false,
      transport: async (url) => {
        if (url.pathname === '/api/orders/1') return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":1}' }
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":2}' }
      },
    })
    const grant = makeLabGrant(origin, {
      personas: new Map([
        ['member_a', { id: 'p-a', handle: 'member_a', roleLabel: 'member', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'tok-a', canaryMarkers: [] }],
        ['member_b', { id: 'p-b', handle: 'member_b', roleLabel: 'member', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'tok-b', canaryMarkers: [] }],
        ['owner_a', { id: 'p-o', handle: 'owner_a', roleLabel: 'owner', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'tok-o', canaryMarkers: [] }],
      ]),
    })

    // Verify staging root alignment with KOVO_CONTAINER_SCRATCH_DIR + empty-vulnClass hasConfirmedProof check.
    const emptyVulnScript = 'export async function verify() { return { claims: [] } }'
    const emptyVulnRetest = await retestPersistedAgentScript(
      {
        kind: 'agent_script',
        runtime: 'ts',
        script: emptyVulnScript,
        scriptSha256: createHash('sha256').update(emptyVulnScript).digest('hex'),
        verdict: 'confirmed',
        vulnClass: '',
        exchangeIds: [],
        transcriptDigests: [],
        confirmedAt: Date.now(),
      },
      {
        spec: makeSpec(origin),
        origin,
        broker,
        grant,
        backend: makeMockBackend('no_receipt'),
        runId: 'run-m3b',
        assignmentId: 'assign-m3b',
        signal: AbortSignal.timeout(10_000),
      },
    )
    assert.equal(emptyVulnRetest.verdict, 'inconclusive')
    assert.equal(emptyVulnRetest.replay.outcome.confirmed, false)
    assert.ok(observedRpcDirs.length >= 1)
    assert.ok(observedRpcDirs.every(dir => dir.startsWith(scratchRoot + '/')), 'VerifyRpcServer hostDir must align under KOVO_CONTAINER_SCRATCH_DIR when set')

    // Verify composite agreement check via runAgentScriptProof with compositeVerifyOptions (no-op if attempts didn't confirm composite, or verify direct rejection when both confirm different terminalEndpoint).
    // Use a script that succeeds cleanly on composite verification for both attempts with different terminalEndpoint.
    const disagreeRes = await runAgentScriptProof({
      script: '// test disagree',
      runtime: 'ts',
      broker,
      grant,
      backend: makeMockBackend('disagree_endpoint'),
      runId: 'run-m3b-disagree',
      assignmentId: 'assign-m3b-disagree',
      targetOrigins: [origin],
      signal: AbortSignal.timeout(10_000),
    })
    assert.equal(disagreeRes.verdict.confirmed, false, 'mismatched terminalEndpoint across fresh runs must not confirm')
  })
})

// Consolidated from tests/bughunt-batch-01.test.ts.
describe('Bughunt batch-01: v9 engine guards', () => {
  /**
   * Bughunt batch-01 regression guards (zero-LLM, deterministic, loopback-only) for the v9 Option 7 engine:
   *
   *   - s02-v9-triage-views-tools-01 / x03-silent-failures-swallowed-errors-01 (P0): `race_burst` must never dial
   *     raw sockets; every burst request is admitted by a host egress seam (live: broker `executeRaceBurst`) and
   *     fails closed (wireSent:false, zero connections) when the broker denies it.
   *   - s02-v9-triage-views-tools-05 (P1): `race_burst` carries the principal's minted capability credentials and
   *     records only real 2xx exchanges (true status, full path+query, sent headers) — no fabricated 200s.
   *   - s06-v9-live-adapters-exec-02 / x06-secret-hygiene-leakage-03 (P0/P1): the live v9 transport returns only the
   *     broker-redacted body/headers; the raw capture is host-private (minting only) and never model-visible.
   *   - s01-v9-coord-fork-bus-05 (P1): minted capabilities keep their real source (JSON path / response header),
   *     so the minting hop extracts from `$.<field>` instead of the consumption binding `Authorization`.
   *
   * Every credential value below is a synthetic, non-functional canary.
   */

  const SESSION_TOKEN = 'tok_abcdefghijkl'
  // Benign JWT-shaped canary: header {"alg":"HS256"}, payload {"sub":"1"}, signature "signature".
  const CANARY_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'
  const CANARY_API_SECRET = ['sk', 'live', 'FAKECANARY0123456789abcdef'].join('_')
  const PRINCIPALS: GridPrincipal[] = [{ id: 'p1', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]

  type ToolResult = { readonly tool: string; readonly out: Record<string, unknown> }

  /** Pair each tool message with the tool name of its assistant call (by callId). */
  function toolResults(messages: readonly ContextMessage[]): ToolResult[] {
    const toolByCall = new Map<string, string>()
    const out: ToolResult[] = []
    for (const m of messages) {
      if (m.name === undefined) continue
      try {
        const parsed = JSON.parse(m.content) as Record<string, unknown>
        if (m.role === 'assistant') toolByCall.set(m.name, String(parsed.tool))
        else if (m.role === 'tool') out.push({ tool: toolByCall.get(m.name) ?? 'unknown', out: parsed })
      } catch { /* non-JSON content is not a tool result */ }
    }
    return out
  }

  async function runScripted(opts: {
    origin: string; routes: GridRoute[]; transport: Option7HttpTransport; turns: InvestigatorAction[][]
    raceTransport?: Option7RaceTransport; extra?: Partial<Option7EngineDeps>
  }): Promise<{ results: ToolResult[]; raceBurstsExecuted: number }> {
    let seen: readonly ContextMessage[] = []
    const result = await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: `run_bh01_${randomUUID().slice(0, 8)}`, allowedOrigins: [opts.origin], routes: opts.routes,
      principals: PRINCIPALS, principalScopePolicy: ['p1'], transport: opts.transport,
      ...(opts.raceTransport ? { raceTransport: opts.raceTransport } : {}),
      verifier: async () => ({ verified: false, reason: 'capture only' }),
      maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: opts.turns.length + 1,
      turnDriver: async req => { seen = req.messages; return opts.turns[req.turn - 1] ?? [{ tool: 'complete', summary: 'done' }] },
      ...(opts.extra ?? {}),
    })
    return { results: toolResults(seen), raceBurstsExecuted: result.raceBurstsExecuted }
  }

  const route = (origin: string, method: string, pathTemplate: string, authSchemes: string[] = ['bearer']): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes,
    isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
  })

  async function startRawConnectionCounter(): Promise<{ origin: string; connections(): number; close(): Promise<void> }> {
    let accepted = 0
    const sockets = new Set<net.Socket>()
    const server = net.createServer(socket => {
      accepted += 1
      sockets.add(socket)
      socket.on('close', () => sockets.delete(socket))
      socket.on('error', () => { /* ignore */ })
      socket.on('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const port = (server.address() as net.AddressInfo).port
    return {
      origin: `http://127.0.0.1:${port}`,
      connections: () => accepted,
      close: async () => { for (const s of sockets) s.destroy(); await new Promise<void>(resolve => server.close(() => resolve())) },
    }
  }

  // --- s02-01 / x03-01: race_burst never bypasses the broker ---------------------------------------------

  test('s02-01/x03-01: race_burst is admitted per-request by the scoped transport seam and fails closed on broker denial (zero raw sockets)', async () => {
    const target = await startRawConnectionCounter()
    try {
      const transportCalls: EngineHttpRequest[] = []
      const { results } = await runScripted({
        origin: target.origin, routes: [route(target.origin, 'POST', '/v1/redeem')],
        transport: async req => {
          transportCalls.push(req)
          const err = new Error('broker denied: state change not approved for this run tier')
          err.name = 'BrokerDenied'
          throw err
        },
        turns: [[{ tool: 'race_burst', principalId: 'p1', url: `${target.origin}/v1/redeem?code=A`, method: 'POST', count: 3, headers: { 'content-type': 'application/json' }, body: '{}' }]],
      })
      const race = results.find(r => r.tool === 'race_burst')?.out
      assert.equal(target.connections(), 0, 'race_burst must never open raw TCP connections to the target')
      assert.equal(transportCalls.length, 3, 'every burst request must be admitted through the broker-backed transport seam')
      assert.ok(transportCalls.every(r => r.method === 'POST' && r.path === '/v1/redeem?code=A' && r.principalId === 'p1'), JSON.stringify(transportCalls))
      assert.equal(race?.errorCode, 'BROKER_DENIED', JSON.stringify(race))
      assert.equal(race?.wireSent, false)
    } finally {
      await target.close()
    }
  })

  test('s02-01/s02-05: an injected race seam gets ONE scoped burst with capability credentials; only real 2xx exchanges are recorded', async () => {
    const origin = 'http://127.0.0.1:49970'
    const raceCalls: EngineRaceBurstRequest[] = []
    const compiledInputs: CausalChainCompileInput[] = []
    const statusesByPath: Record<string, number[]> = { '/api/payouts/1/settle': [200, 409], '/api/payouts/2/settle': [409, 409] }
    const { results, raceBurstsExecuted } = await runScripted({
      origin, routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/api/payouts/{id}/settle')],
      transport: async req => (req.path === '/login'
        ? { status: 200, exchangeId: 'w_login', headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ token: SESSION_TOKEN }) }
        : { status: 404, exchangeId: 'w_other' }),
      raceTransport: async req => {
        raceCalls.push(req)
        return (statusesByPath[req.path.split('?')[0]!] ?? []).map((status, i) => ({ status, exchangeId: `race_${raceCalls.length}_${i}`, durationMs: 5 + i }))
      },
      turns: [
        [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }],
        [
          { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/1/settle?mode=fast`, method: 'POST', count: 2, capabilityId: 'cap1', headers: { Authorization: 'Bearer stale-caller-value' } },
          { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/2/settle`, method: 'POST', count: 2, capabilityId: 'cap1' },
          { tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/3/settle`, method: 'POST', count: 2, capabilityId: 'cap99' },
        ],
        [{ tool: 'verify_chain' }],
      ],
      extra: {
        raceTimeoutMs: 1234,
        draftCompiler: (input, options) => { compiledInputs.push(structuredClone(input)); return compileCausalReplayDraft(input, options) },
      },
    })

    assert.equal(raceCalls.length, 2, 'valid bursts call the race seam exactly once each; the unknown capability never reaches it')
    const first = raceCalls[0]!
    assert.equal(first.count, 2)
    assert.equal(first.timeoutMs, 1234)
    assert.equal(first.capabilityId, 'cap1')
    assert.equal(first.principalId, 'p1')
    assert.equal(first.path, '/api/payouts/1/settle?mode=fast', 'full path+query is preserved')
    const authHeaders = Object.entries(first.headers).filter(([k]) => k.toLowerCase() === 'authorization')
    assert.deepEqual(authHeaders.map(([, v]) => v), [`Bearer ${SESSION_TOKEN}`], 'capability credentials replace caller auth case-insensitively (no duplicates)')

    const races = results.filter(r => r.tool === 'race_burst').map(r => r.out)
    assert.equal(raceBurstsExecuted, 2)
    assert.deepEqual(races[0]?.statusCounts, { 200: 1, 409: 1 })
    assert.equal(races[0]?.successCount, 1)
    assert.equal(races[0]?.wireSent, true)
    assert.equal(races[0]?.anomalyDetected, false)
    assert.equal((races[0]?.exchangeIds as unknown[] | undefined)?.length, 1)
    assert.equal(races[1]?.successCount, 0)
    assert.equal(races[1]?.exchangeIds, undefined, 'no exchange may be recorded when no real 2xx exists')
    assert.equal(races[2]?.errorCode, 'UNKNOWN_CAPABILITY')
    assert.equal(races[2]?.wireSent, false)

    assert.equal(compiledInputs.length, 1, 'verify_chain compiled the recorded ledger')
    const raceExchanges = compiledInputs[0]!.brokerExchanges.filter(ex => ex.path === '/api/payouts/1/settle?mode=fast' || ex.path === '/api/payouts/2/settle')
    assert.equal(raceExchanges.length, 1, `only the single real 2xx burst response is recorded: ${JSON.stringify(raceExchanges)}`)
    assert.equal(raceExchanges[0]!.status, 200)
    assert.equal(raceExchanges[0]!.path, '/api/payouts/1/settle?mode=fast')
    assert.deepEqual(raceExchanges[0]!.consumedCapabilities, ['cap:cap1'])
    assert.equal(raceExchanges[0]!.headers?.authorization, `Bearer ${SESSION_TOKEN}`)
  })

  test('s02-05: default race path against a session-protected loopback route carries the minted capability (no anonymous burst)', async () => {
    const seen: Array<{ path: string; authorization: string | null; viaTransport: boolean }> = []
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () => {
        const path = (req.url ?? '/').split('?')[0]!
        const authorization = typeof req.headers.authorization === 'string' ? req.headers.authorization : null
        seen.push({ path, authorization, viaTransport: req.headers['x-bh01-channel'] === 'transport' })
        const ok = path === '/login' || authorization === `Bearer ${SESSION_TOKEN}`
        res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json', connection: 'close' })
        res.end(path === '/login' ? JSON.stringify({ token: SESSION_TOKEN }) : JSON.stringify({ ok }))
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const origin = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`
    try {
      let seq = 0
      const transport: Option7HttpTransport = async (req): Promise<EngineHttpResponse> => {
        const res = await fetch(new URL(req.path, req.origin), { method: req.method, headers: { ...req.headers, 'x-bh01-channel': 'transport' }, ...(req.body !== undefined ? { body: req.body } : {}) })
        const headers: Record<string, string> = {}
        res.headers.forEach((v, k) => { headers[k] = v })
        return { status: res.status, exchangeId: `wire_${++seq}`, headers, bodyText: await res.text() }
      }
      const { results } = await runScripted({
        origin, routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/api/payouts/{id}/settle')], transport,
        turns: [
          [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }],
          [{ tool: 'race_burst', principalId: 'p1', url: `${origin}/api/payouts/1/settle`, method: 'POST', count: 2, capabilityId: 'cap1' }],
        ],
      })
      const burst = seen.filter(s => s.path === '/api/payouts/1/settle')
      assert.equal(burst.length, 2)
      assert.ok(burst.every(s => s.authorization === `Bearer ${SESSION_TOKEN}` && s.viaTransport), `burst must carry the minted credential through the scoped transport: ${JSON.stringify(burst)}`)
      const race = results.find(r => r.tool === 'race_burst')?.out
      assert.deepEqual(race?.statusCounts, { 200: 2 })
      assert.equal(race?.anomalyDetected, true, 'two concurrent 2xx on a mutating route is a race anomaly')
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  })

  test('class guard: v9 engine egress modules never dial raw sockets or bypass the host transport seams', () => {
    for (const file of ['option7-tools.ts', 'option7-coordinator.ts', 'live-adapters.ts', 'index.ts']) {
      // Comments are prose (they may legitimately say "zero raw fetch()"); only code is checked.
      const src = readFileSync(new URL(`../src/server/v9/${file}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
      for (const banned of ['executeSynchronizedRaceBurst', "'node:net'", "'node:tls'", "'node:http'", "'node:https'", "'undici'", 'fetch(']) {
        assert.ok(!src.includes(banned), `${file} must not reference ${banned} (all egress goes through transport/raceTransport seams)`)
      }
    }
  })

  // --- s06-02 / x06-03: model-visible responses are broker-redacted ---------------------------------------

  function fakeExchange(req: BrokerHttpRequest, raw: string, status = 200): BrokerExchangeResult {
    const safeBody = redact(raw, req.secrets ?? [])
    return {
      origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null, status, mediaType: 'application/json', reqHeaders: { ...(req.headers ?? {}) },
      respHeaders: { 'content-type': 'application/json' }, setCookies: [], bodyPreview: safeBody.slice(0, 512), body: safeBody,
      bodySha256: createHash('sha256').update(safeBody).digest('hex'), bodyBytes: safeBody.length, bodyTruncated: false, durationMs: 3,
      observation: {} as never,
    } as BrokerExchangeResult
  }

  /** Fake broker honoring the real contract: raw bytes only via `onRawResponse`; result `body` is `redact(raw, secrets)`. */
  function makeRedactingBroker(rawFor: (req: BrokerHttpRequest) => string) {
    const httpCalls: BrokerHttpRequest[] = []
    const raceCalls: BrokerHttpRequest[][] = []
    const respond = (req: BrokerHttpRequest, i = 0): BrokerExchangeResult => {
      const raw = rawFor(req)
      req.onRawResponse?.({ body: raw, headers: { 'content-type': 'application/json' } })
      return fakeExchange(req, raw, req.pathAndQuery.startsWith('/v1/redeem') && i > 0 ? 409 : 200)
    }
    const broker = {
      async executeHttp(req: BrokerHttpRequest) { httpCalls.push(req); return respond(req) },
      async executeRaceBurst(reqs: readonly BrokerHttpRequest[]) {
        raceCalls.push([...reqs])
        const results = reqs.map((r, i) => respond(r, i))
        return { results, summary: { total: results.length, statuses: results.map(r => r.status), statusCounts: {}, distinctBodies: 1, minDurationMs: 3, maxDurationMs: 3, spreadMs: 0 } }
      },
    }
    return { broker, httpCalls, raceCalls }
  }

  async function withLiveSeam(
    opts: { origin: string; budgetRequests: number; rawFor: (req: BrokerHttpRequest) => string },
    fn: (ctx: { seam: ReturnType<typeof buildV9LiveSeam>; fake: ReturnType<typeof makeRedactingBroker>; storage: Store; runId: string }) => Promise<void>,
  ): Promise<void> {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-bh01-'))
    const keys = ['KOVO_DATA_DIR', 'KOVO_ALLOW_LOCAL_LAB', 'KOVO_ALLOW_LOCAL_MODEL', 'KOVO_V9_ENGINE', 'KOVO_OFFLINE', 'KOVO_NETWORK_FIXTURE'] as const
    const prev = new Map(keys.map(k => [k, process.env[k]] as const))
    Object.assign(process.env, { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1' })
    delete process.env.KOVO_OFFLINE
    delete process.env.KOVO_NETWORK_FIXTURE
    const storage = new Store(dataDir)
    try {
      await saveModelProfile({
        name: 'BH01-Mock', endpoint: 'http://127.0.0.1:49969/v1', model: 'kovo-bh01-mock', protocol: 'responses',
        key: `sk-bh01-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
        contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
        inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
      }, storage, { skipConnectionCheck: true })
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [opts.origin], tier: 2, budgetUsd: 2, budgetRequests: opts.budgetRequests })
      const fake = makeRedactingBroker(opts.rawFor)
      const seam = buildV9LiveSeam({
        storage, broker: fake.broker as never,
        personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
        canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: new AbortController().signal, permitted: () => true,
      }, storage.run(setup.runId))
      await fn({ seam, fake, storage, runId: setup.runId })
    } finally {
      try { storage.close() } catch { /* ignore */ }
      for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
      rmSync(dataDir, { recursive: true, force: true })
    }
  }

  test('s06-02/x06-03: live v9 transport hands the engine only broker-redacted bodies; raw capture feeds minting and never reaches the model', async () => {
    const origin = 'http://127.0.0.1:49982'
    const loginRaw = JSON.stringify({ user: { id: '1', accessToken: CANARY_JWT, jwt: CANARY_JWT }, secret_key: CANARY_API_SECRET })
    await withLiveSeam({ origin, budgetRequests: 50, rawFor: req => (req.pathAndQuery === '/login' ? loginRaw : JSON.stringify({ ok: true })) }, async ({ seam, fake, runId }) => {
      assert.ok(seam.v9Transport, 'live seam must provide the broker-backed transport')
      const direct = await seam.v9Transport!({ origin, method: 'POST', path: '/login', headers: {}, principalId: 'anonymous' })
      assert.equal(fake.httpCalls.length, 1)
      assert.equal(direct.bodyText, redact(loginRaw, fake.httpCalls[0]!.secrets ?? []), 'bodyText is the broker-redacted body')
      assert.ok(!JSON.stringify(direct).includes(CANARY_JWT) && !JSON.stringify(direct).includes(CANARY_API_SECRET), `serialized engine response leaked a raw secret: ${JSON.stringify(direct)}`)
      assert.equal(typeof seam.v9RaceTransport, 'function', 'live seam must also provide the broker-backed race seam')

      let seen: readonly ContextMessage[] = []
      await runOption7V9Engine({
        leadMarketEnabled: false,
        runId, routes: seam.routes!, allowedOrigins: seam.allowedOrigins!, principals: seam.principals!, principalScopePolicy: seam.principalScopePolicy!,
        transport: seam.v9Transport!, verifier: async () => ({ verified: false, reason: 'capture only' }), maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: 3,
        turnDriver: async req => {
          seen = req.messages
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anonymous', origin, method: 'POST', path: '/login', body: '{}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anonymous', origin, method: 'GET', path: '/me', capabilityId: 'cap1' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
      const transcript = JSON.stringify(seen)
      assert.ok(!transcript.includes(CANARY_JWT) && !transcript.includes(CANARY_API_SECRET), 'no raw target secret may reach the investigator transcript')
      const login = toolResults(seen).find(r => r.tool === 'http_send')?.out
      assert.ok(Array.isArray(login?.mintedCapabilities) && (login.mintedCapabilities as string[]).includes('cap1'), `minting must still see the raw token: ${JSON.stringify(login)}`)
      const meCall = fake.httpCalls.find(c => c.pathAndQuery === '/me')
      assert.equal(meCall?.headers?.authorization, `Bearer ${CANARY_JWT}`, 'the host-private raw capture is what gets replayed as the capability')
    })
  })

  test('s06-02/x06-03: engine preview always applies heuristic redaction, even when a transport returns raw secrets', async () => {
    const origin = 'http://127.0.0.1:49971'
    const { results } = await runScripted({
      origin, routes: [route(origin, 'GET', '/v1/profile', [])],
      transport: async () => ({ status: 200, exchangeId: 'w1', bodyText: JSON.stringify({ data: { user: 'alice', jwt: CANARY_JWT }, secret_key: CANARY_API_SECRET, note: 'x'.repeat(590) }) }),
      turns: [[{ tool: 'http_send', principalId: 'p1', origin, method: 'GET', path: '/v1/profile' }]],
    })
    const preview = String(results.find(r => r.tool === 'http_send')?.out.bodyPreview ?? '')
    assert.ok(preview.includes('alice'), 'non-secret content stays visible')
    assert.ok(!preview.includes('eyJhbGci') && !preview.includes('sk_live_'), `bodyPreview leaked a credential: ${preview}`)
  })

  test('s02-01/x03-01: live v9RaceTransport goes through broker.executeRaceBurst with run context, budget pre-charge and redacted results', async () => {
    const origin = 'http://127.0.0.1:49983'
    await withLiveSeam({ origin, budgetRequests: 5, rawFor: () => JSON.stringify({ ok: true, voucher: { token: CANARY_JWT } }) }, async ({ seam, fake, runId }) => {
      const race = seam.v9RaceTransport!
      const res = await race({ origin, method: 'POST', path: '/v1/redeem', query: { code: 'A' }, headers: { 'content-type': 'application/json' }, body: '{}', principalId: 'anonymous', count: 3, timeoutMs: 900 })
      assert.equal(fake.raceCalls.length, 1, 'one synchronized broker burst')
      assert.equal(fake.httpCalls.length, 0, 'never falls back to per-request sends')
      const sent = fake.raceCalls[0]!
      assert.equal(sent.length, 3)
      assert.ok(sent.every(r => r.runId === runId && r.method === 'POST' && r.pathAndQuery === '/v1/redeem?code=A' && r.timeoutMs === 900 && Array.isArray(r.secrets) && typeof r.onRawResponse === 'function'), 'each burst request carries run scope, secrets and the host-only raw hook')
      assert.deepEqual(res.map(r => r.status), [200, 409, 409], 'one engine response per real broker result')
      assert.ok(!JSON.stringify(res).includes(CANARY_JWT), 'race results are broker-redacted')
      assert.equal(seam.getMetrics!().probesSent, 3, 'each sent burst request is counted')
      await assert.rejects(
        race({ origin, method: 'POST', path: '/v1/redeem', headers: {}, principalId: 'anonymous', count: 6 }),
        (err: Error) => err.name === 'BrokerDenied' && err.message.includes('request budget'),
      )
      assert.equal(fake.raceCalls.length, 1, 'over-budget burst is denied before any broker egress')
    })
  })

  // --- s01-05: minted capabilities keep their real source ----------------------------------------------------

  async function runLoginChain(loginResponse: Pick<EngineHttpResponse, 'headers' | 'bodyText'>): Promise<{
    drafts: CompiledReplayDraft[]; inputs: CausalChainCompileInput[]; wire: EngineHttpRequest[]; results: ToolResult[]
  }> {
    const origin = 'https://api.bh01-bus05.example'
    const drafts: CompiledReplayDraft[] = [], inputs: CausalChainCompileInput[] = [], wire: EngineHttpRequest[] = []
    let seen: readonly ContextMessage[] = []
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: `run_bh01_bus05_${randomUUID().slice(0, 8)}`,
      routes: [route(origin, 'POST', '/login', []), route(origin, 'POST', '/admin/users/promote')],
      principals: PRINCIPALS, maxAssets: 1, assetConcurrency: 1,
      transport: async req => {
        wire.push(req)
        return req.path === '/login' ? { status: 200, exchangeId: 'wire_login', ...loginResponse } : { status: 200, exchangeId: `wire_${req.path}`, bodyText: '{}', stateMutated: true }
      },
      draftCompiler: (input, options) => { inputs.push(structuredClone(input)); return compileCausalReplayDraft(input, options) },
      verifier: async ({ draft }) => { drafts.push(draft); return { verified: false, reason: 'capture only' } },
      turnDriver: async req => {
        seen = req.messages
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/login', body: '{}' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'p1', origin, method: 'POST', path: '/admin/users/promote', body: '{"userId":"u2"}', capabilityId: 'cap1' }]
        if (req.turn === 3) return [{ tool: 'verify_chain' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    return { drafts, inputs, wire, results: toolResults(seen) }
  }

  type DraftStep = { request: { method: string; pathAndQuery: string; headers?: Record<string, string> }; extract?: Array<{ varName: string; from: string; selector: string }> }
  const stepFor = (draft: CompiledReplayDraft, path: string): DraftStep | undefined =>
    (draft.replaySpec.steps as Array<DraftStep & { role: string }>).find(s => s.role !== 'control' && s.request.method === 'POST' && s.request.pathAndQuery === path)

  for (const { label, body, selector } of [
    { label: 'top-level access_token', body: { access_token: 'access_token_value_abcdef123456' }, selector: '$.access_token' },
    { label: 'nested camelCase accessToken', body: { data: { session: { accessToken: 'access_token_value_abcdef123456' } } }, selector: '$.data.session.accessToken' },
    { label: 'array-held token', body: { sessions: [{ token: 'access_token_value_abcdef123456' }] }, selector: '$.sessions[0].token' },
  ]) {
    test(`s01-05: JSON-minted bearer (${label}) is extracted from its JSON source and resolves on replay`, async () => {
      const bodyText = JSON.stringify(body)
      const { drafts, inputs } = await runLoginChain({ headers: { 'content-type': 'application/json' }, bodyText })
      assert.ok(drafts.length >= 1, 'verify_chain must compile a draft through the real engine path')
      const draft = drafts[0]!
      const login = stepFor(draft, '/login')
      assert.ok(login, 'login hop must be part of the compiled chain')
      const extract = login.extract ?? []
      assert.equal(extract.length, 1, JSON.stringify(extract))
      assert.deepEqual({ from: extract[0]!.from, selector: extract[0]!.selector }, { from: 'json', selector })
      const vars: Record<string, string> = {}
      extractVariables(login as never, { status: 200, respHeaders: { 'content-type': 'application/json' }, body: bodyText } as never, vars)
      assert.equal(vars[extract[0]!.varName], 'access_token_value_abcdef123456', 'replay must resolve the {{var}} from the login response')
      assert.equal(stepFor(draft, '/admin/users/promote')?.request.headers?.Authorization, `Bearer {{${extract[0]!.varName}}}`)
      const node = inputs[0]?.capabilityNodes.find(n => n.capabilityId === 'cap1')
      assert.deepEqual({ binding: node?.bindingLocation, source: node?.sourceSelector }, { binding: 'Authorization', source: selector }, 'consumption binding and extraction source are distinct')
    })
  }

  test('s01-05: Set-Cookie session keeps cookie transport + Set-Cookie source (never replayed as Bearer); autocompiler keeps legacy bindingLocation fallback', async () => {
    const { inputs, wire, results, drafts } = await runLoginChain({ headers: { 'set-cookie': 'sid=session_cookie_value_123456; Path=/; HttpOnly' }, bodyText: '{}' })
    assert.deepEqual(results.find(r => r.tool === 'http_send')?.out.mintedTransports, { cap1: 'cookie' })
    const promoteWire = wire.find(r => r.path === '/admin/users/promote' && r.capabilityId === 'cap1')
    assert.equal(promoteWire?.headers.cookie, 'sid=session_cookie_value_123456', 'cookie capability is sent as a Cookie header')
    assert.equal(Object.keys(promoteWire?.headers ?? {}).some(k => k.toLowerCase() === 'authorization'), false, 'cookie capability must not be replayed as Bearer')
    const node = inputs[0]?.capabilityNodes.find(n => n.capabilityId === 'cap1')
    assert.deepEqual({ binding: node?.bindingLocation, source: node?.sourceSelector }, { binding: 'Cookie', source: 'header:set-cookie' })
    for (const d of drafts) assert.ok(!JSON.stringify(d.replaySpec).includes('Bearer {{'), 'no compiled step may bind a cookie session as Bearer')

    const origin = 'https://legacy.bh01.example'
    const compile = (sourceSelector?: string) => compileCausalReplayDraft({
      brokerExchanges: [
        { exchangeId: 'ex_1', seq: 1, origin, method: 'POST', path: '/session', status: 200, personaId: 'p1', mintedCapabilities: ['cap:s1'] },
        { exchangeId: 'ex_2', seq: 2, origin, method: 'POST', path: '/admin/promote', status: 200, personaId: 'p1', consumedCapabilities: ['cap:s1'] },
      ],
      capabilityNodes: [{ capabilityId: 's1', handle: 'cap:s1', mintedByExchangeId: 'ex_1', bindingLocation: 'Authorization', ...(sourceSelector ? { sourceSelector } : {}) }],
    })
    const extractOf = (d: CompiledReplayDraft) => (d.replaySpec.steps as DraftStep[]).find(s => s.request.pathAndQuery === '/session')?.extract?.map(e => ({ from: e.from, selector: e.selector }))
    assert.deepEqual(extractOf(compile('header:x-session-token')), [{ from: 'header', selector: 'x-session-token' }], 'header source selects the minting response header')
    assert.deepEqual(extractOf(compile()), [{ from: 'header', selector: 'Authorization' }], 'callers without sourceSelector keep the legacy bindingLocation behaviour')
  })
})
