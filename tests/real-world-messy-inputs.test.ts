/**
 * Layer 3 — Messy Real-World Inputs Torture Suite (hermetic, $0 LLM, zero external network).
 *
 * Every case is a shape caught while dogfooding live scans, driven through the production entry point:
 *   1. GitHub checkout with escaping symlinks (`.claude -> ../../etc`, nested escape, broken link) via the real
 *      `cloneGithubRepos` (`file://` origin): escaping links stripped with an actionable warning, normal files kept.
 *   2. Cold multi-origin black-box scope (9 origins, 0 specs/repos/personas) through `bootstrapV9Routes` ->
 *      `triageCrownJewelAssets`: never collapsed into one `asset_domain_misc`.
 *   3. HTTP 525 + edge 403 + hanging tarpit next to a healthy origin through the REAL `RequestBroker` and the
 *      live v9 transport: healthy/erroring origins unaffected, tarpit quarantined after 2 hangs, then fail-fast.
 *   4. Huge (>100 KB) + binary/non-UTF-8 + secret-bearing tool output through the v9 durable transcript writer:
 *      bounded, well-formed UTF-8, secrets redacted, readable by `readWorkerSession`.
 *
 * Cases run concurrently so the suite stays under ~3s (case 3 needs 2 x the 1s minimum breaker timeout).
 */
import type { RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, type Server as HttpServer } from 'node:http'
import { createServer as createNetServer, type AddressInfo, type Server as NetServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { cloneGithubRepos } from '../src/server/remediation/github-repo-sync.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { triageCrownJewelAssets } from './helpers/triage-wave.ts'
import { isTimeoutError } from '../src/server/engine/host-timeout-breaker.ts'
import { bootstrapV9Routes } from '../src/server/engine/live-adapters.ts'
import { createV9DurableTranscriptWriter, MAX_TRANSCRIPT_STRING_CHARS } from '../src/server/engine/live-transcript-writer.ts'
import type { Option7RunResult } from '../src/server/engine/option7-coordinator.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ANON = [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }] as const

function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

function events(storage: Store, runId: string, kind: string): Array<{ message: string; detail: Record<string, unknown> }> {
  const rows = storage.client.prepare('SELECT message, detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id ASC').all(runId, kind) as Array<{ message: string; detail: string | null }>
  return rows.map(r => ({ message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {} }))
}

function walkSymlinks(root: string, rel = ''): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const p = rel ? `${rel}/${entry.name}` : entry.name
    if (lstatSync(join(root, p)).isSymbolicLink()) out.push(p)
    else if (entry.isDirectory() && entry.name !== '.git') out.push(...walkSymlinks(root, p))
  }
  return out
}

describe('Layer 3: messy real-world inputs', { concurrency: true }, () => {
  test('1: repo checkout with escaping, nested-escaping and broken symlinks is stripped with a warning; normal files survive', async () => {
    const work = tempDir('kovo-l3-symlinks-')
    try {
      const source = join(work, 'src-repo'), originRoot = join(work, 'git-origin'), reposDir = join(work, 'repos')
      mkdirSync(join(source, 'server'), { recursive: true }); mkdirSync(join(source, 'nested', 'deep'), { recursive: true }); mkdirSync(join(originRoot, 'acme'), { recursive: true })
      const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-C', cwd, ...args], { stdio: ['ignore', 'pipe', 'pipe'] })
      execFileSync('git', ['init', '-q', '-b', 'main', source])
      git(source, 'config', 'user.email', 'qa@example.test'); git(source, 'config', 'user.name', 'QA Bot')
      writeFileSync(join(source, 'README.md'), '# messy repo\n')
      writeFileSync(join(source, 'package.json'), '{"name":"messy","dependencies":{"express":"4.19.2"}}\n')
      writeFileSync(join(source, 'server', 'app.ts'), "export const route = '/api/v1/items'\n")
      symlinkSync('../../etc', join(source, '.claude'))                                // escapes the checkout root
      symlinkSync('../../../../outside/secrets', join(source, 'nested', 'deep', 'link')) // nested escape
      symlinkSync('does-not-exist', join(source, 'broken'))                            // dangling, in-root
      git(source, 'add', '-A'); git(source, 'commit', '-q', '-m', 'init')
      execFileSync('git', ['clone', '-q', '--bare', source, join(originRoot, 'acme', 'messy.git')])
      const patPath = join(work, 'test.pat')
      writeFileSync(patPath, 'github_pat_11TEST_L3_MESSY_0123456789\n', { mode: 0o600 }); chmodSync(patPath, 0o600)

      const [synced] = await cloneGithubRepos(['acme/messy'], reposDir, undefined, { patPath, gitBaseUrl: `file://${originRoot}`, allowLocalFileProtocol: true })
      assert.ok(synced, 'clone must succeed despite hostile symlinks (lenient strip, not an onboarding blocker)')
      const repoDir = join(reposDir, 'acme', 'messy')
      const stripped = synced.warnings.find(w => /symlink\(s\) escaping checkout root/.test(w))
      assert.ok(stripped, `expected an escaping-symlink warning, got: ${JSON.stringify(synced.warnings)}`)
      assert.ok(stripped.includes('.claude') && stripped.includes('nested/deep/link'), stripped)
      assert.ok(!stripped.includes('broken'), 'an in-root dangling link is removed but not reported as escaping')
      assert.deepEqual(walkSymlinks(repoDir), [], 'no OS symlink may survive in the mounted checkout')
      for (const gone of ['.claude', 'nested/deep/link']) assert.equal(existsSync(join(repoDir, gone)), false, `${gone} must be deleted`)
      assert.equal(readFileSync(join(repoDir, 'server', 'app.ts'), 'utf8'), "export const route = '/api/v1/items'\n")
      assert.equal(readFileSync(join(repoDir, 'README.md'), 'utf8'), '# messy repo\n')
      assert.ok(synced.files.some(f => f.path === 'package.json' && f.category === 'manifest'), 'normal manifests are indexed')
      assert.ok(!synced.files.some(f => f.path.startsWith('.claude') || f.path.startsWith('nested/deep/link')), 'stripped paths are never indexed')
    } finally {
      rmSync(work, { recursive: true, force: true })
    }
  })

  test('2: cold 9-origin black-box scope (0 specs/repos/personas) never collapses into one asset_domain_misc', async () => {
    const dataDir = tempDir('kovo-l3-triage-')
    const storage = new Store(dataDir)
    try {
      const origins = Array.from({ length: 9 }, (_, i) => `http://127.0.0.1:${41000 + i}`)
      const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: origins, tier: 2 })
      const run = storage.run(runId)
      assert.equal(run.approvedPersonaIds.length, 0)
      assert.equal(storage.listProjectSpecsFull(run.projectId).length, 0)
      const routes = bootstrapV9Routes(storage, run)
      assert.deepEqual([...new Set(routes.map(r => r.origin))].sort(), [...origins].sort(), 'every approved origin gets a bootstrap route')
      const assets = triageCrownJewelAssets({ routes, principals: [...ANON], maxAssets: 16 })
      assert.ok(!assets.some(a => a.assetId === 'asset_domain_misc'), 'never one collapsed asset_domain_misc bucket')
      assert.deepEqual([...new Set(assets.flatMap(a => a.origins))].sort(), [...origins].sort(), 'all 9 origins covered')
      assert.ok(assets.every(a => a.origins.length === 1), 'each per-origin asset covers exactly one origin')
      assert.equal(new Set(assets.map(a => a.assetId)).size, assets.length, 'asset ids are unique')
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('3: HTTP 525 + edge 403 + hanging tarpit beside a healthy origin through the real broker', async () => {
    const dataDir = tempDir('kovo-l3-hostile-')
    const sockets = new Set<Socket>()
    const tarpit: NetServer = createNetServer(sock => { sockets.add(sock); sock.on('error', () => undefined); sock.resume() })
    const hits = new Map<string, number>()
    const mk = (name: string, status: number, body: string, headers: Record<string, string> = {}): HttpServer => createHttpServer((req, res) => {
      hits.set(name, (hits.get(name) ?? 0) + 1); req.resume()
      res.writeHead(status, { 'content-type': 'text/html', ...headers }); res.end(body)
    })
    const healthy = mk('healthy', 200, '<html>ok</html>')
    const sslDown = mk('ssl', 525, '<html>SSL handshake failed</html>', { server: 'cloudflare' })
    const waf = mk('waf', 403, '<html>Forbidden</html>', { server: 'cloudflare', 'cf-ray': '8d1e0000aaaa0000-SJC' })
    const servers: Array<HttpServer | NetServer> = [tarpit, healthy, sslDown, waf]
    await Promise.all(servers.map(s => new Promise<void>(r => s.listen(0, '127.0.0.1', r))))
    const [TARPIT, HEALTHY, SSL, WAF] = servers.map(s => `http://127.0.0.1:${(s.address() as AddressInfo).port}`) as [string, string, string, string]
    const storage = new Store(dataDir)
    const ac = new AbortController()
    try {
      await saveModelProfile({
        name: 'L3-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-l3-inert', protocol: 'responses',
        key: `sk-l3-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096,
        thinkingLevel: 'medium', roleAffinity: 'tactical', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
      }, storage, { skipConnectionCheck: true })
      const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [HEALTHY, SSL, WAF, TARPIT], tier: 2, budgetRequests: 200 })
      const host: RunComposeDeps = {
        storage, broker: new RequestBroker(), canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage),
        signal: ac.signal, permitted: () => true, hostTimeouts: { requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 2 },
        personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      }
      const seam = buildLiveTestSeam(host, storage.run(runId))
      assert.ok(seam.v9Transport, 'live v9 transport')
      const send = (origin: string, path = '/') => seam.v9Transport!({ origin, method: 'GET', path, headers: {} })

      // Two concurrent tarpit hangs while the healthy/erroring origins keep answering quickly.
      const hangs = [send(TARPIT, '/'), send(TARPIT, '/feed')].map(p => p.then(() => assert.fail('tarpit must not answer'), (err: unknown) => err))
      const t0 = performance.now()
      const [h, s, w] = await Promise.all([send(HEALTHY), send(SSL), send(WAF)])
      assert.ok(performance.now() - t0 < 900, 'healthy/erroring origins are never blocked behind the tarpit')
      assert.equal(h.status, 200)
      assert.equal(s.status, 525)
      assert.equal(w.status, 403)
      for (const err of await Promise.all(hangs)) assert.ok(isTimeoutError(err), `real broker hang must classify as a timeout: ${String((err as Error)?.message ?? err).slice(0, 160)}`)

      const quarantined = events(storage, runId, 'host.quarantined')
      assert.equal(quarantined.length, 1, 'exactly one host.quarantined event')
      assert.equal(quarantined[0]!.detail.origin, TARPIT)
      const t1 = performance.now()
      for (let i = 0; i < 5; i += 1) await assert.rejects(send(TARPIT, `/retry/${i}`), /quarantined/i)
      assert.ok(performance.now() - t1 < 50, 'quarantined probes fail fast with zero network')
      assert.equal((await send(HEALTHY, '/again')).status, 200, 'healthy origin keeps working after the quarantine')
      assert.equal((await send(SSL, '/again')).status, 525, 'a fast-failing 525 origin is answered, never quarantined as a tarpit')

      seam.onComplete?.({ turnsExecuted: 1, confirmedFindings: [], notes: [] } as unknown as Option7RunResult)
      const coverage = new Map(storage.runDetail(runId).facts.filter(f => f.summary.startsWith('v9 origin coverage')).map(f => [f.origin, f.summary]))
      assert.match(coverage.get(TARPIT) ?? '', /Quarantined \(timed out\)/)
      for (const o of [HEALTHY, SSL, WAF]) assert.match(coverage.get(o) ?? '', /Probed/, `${o} coverage`)
    } finally {
      ac.abort()
      for (const s of sockets) s.destroy()
      for (const srv of servers) { if ('closeAllConnections' in srv) srv.closeAllConnections() }
      await Promise.all(servers.map(srv => new Promise<void>(r => srv.close(() => r()))))
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('4: huge + binary + secret-bearing tool output is bounded, well-formed UTF-8, redacted, and readable', async () => {
    const dataDir = tempDir('kovo-l3-transcript-')
    const storage = new Store(dataDir)
    const SECRET = 'persona-session-tok-l3-7c1d9e'
    try {
      const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: ['http://127.0.0.1:41900'], tier: 2 })
      const run = storage.run(runId)
      const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'messy transcript')
      // >100 KB body with an astral-plane character straddling the per-string cap, raw binary decoded both ways, and secrets.
      const pad = 'a'.repeat(MAX_TRANSCRIPT_STRING_CHARS - 1)
      const huge = `${pad}\u{1F600}${'{"row":"x"},'.repeat(9_000)}`
      assert.ok(Buffer.byteLength(huge) > 100 * 1024)
      const binary = Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 37) % 256))
      const writer = createV9DurableTranscriptWriter({ directory: storage.directory, sessionId: worker.sessionId, secrets: [{ value: SECRET, placeholder: '[redacted]' }] })
      writer.recordTurn({
        assetId: 'asset_export', branchId: 'b0', turn: 1, turnsExecuted: 1,
        thinking: `Export endpoint returned a huge payload; session was ${SECRET}.`, text: 'Inspecting the oversized export response.',
        entries: [
          { callId: 'call_huge', tool: 'http_send', arguments: { origin: 'http://127.0.0.1:41900', method: 'GET', path: '/api/v1/export', headers: { Authorization: 'Bearer l3-bearer-secret-value' } }, result: JSON.stringify({ status: 200, bodyPreview: huge }) },
          { callId: 'call_bin_utf8', tool: 'http_send', arguments: { origin: 'http://127.0.0.1:41900', method: 'GET', path: '/logo.png' }, result: `{"status":200,"bodyPreview":${JSON.stringify(binary.toString('utf8'))}}` },
          { callId: 'call_bin_latin1', tool: 'http_send', arguments: { origin: 'http://127.0.0.1:41900', method: 'GET', path: '/blob.bin' }, result: `status 200 ${binary.toString('latin1')} token=${SECRET}` },
        ],
      })
      await writer.close()

      const sessionsDir = join(dataDir, 'agent-sessions')
      const sessionPath = join(sessionsDir, `${worker.sessionId}.sqlite`)
      assert.ok(existsSync(sessionPath))
      const onDisk = readdirSync(sessionsDir).map(f => readFileSync(join(sessionsDir, f)).toString('latin1')).join('\n')
      assert.ok(!onDisk.includes(SECRET), 'named secret never reaches disk')
      assert.ok(!onDisk.includes('l3-bearer-secret-value'), 'bearer credential never reaches disk')

      const db = new DatabaseSync(sessionPath, { readOnly: true })
      try {
        const rows = db.prepare('SELECT CAST(record AS BLOB) AS raw FROM entries').all() as Array<{ raw: Uint8Array }>
        assert.ok(rows.length >= 1)
        for (const { raw } of rows) {
          assert.ok(raw.byteLength < 4 * (MAX_TRANSCRIPT_STRING_CHARS * 4), `entry is bounded (${raw.byteLength} bytes)`)
          const text = new TextDecoder('utf-8', { fatal: true }).decode(raw) // throws on invalid UTF-8
          assert.ok(text.isWellFormed(), 'record text is well-formed (no lone surrogates)')
        }
      } finally {
        db.close()
      }

      const session = readWorkerSession(storage, runId, worker.id)
      assert.equal(session.turns.length, 1)
      const [turn] = session.turns
      assert.match(turn!.thinking ?? '', /huge payload/)
      assert.equal(turn!.tools.length, 3)
      for (const tool of turn!.tools) {
        assert.notEqual(tool.status, 'pending', `${tool.id} result matched`)
        for (const s of [tool.argsPreview, tool.resultPreview ?? '']) {
          assert.ok(s.isWellFormed(), `${tool.id} strings are well-formed UTF-16/UTF-8`)
          assert.ok(!s.includes(SECRET), `${tool.id} is redacted`)
        }
      }
      for (const s of [turn!.thinking ?? '', turn!.text ?? '']) assert.ok(s.isWellFormed() && !s.includes(SECRET))
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
