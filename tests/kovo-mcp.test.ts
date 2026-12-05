/**
 * `kovo mcp` contract suite. Hermetic: spawns `packages/cli/bin/kovo.mjs mcp` over real stdio pipes
 * (newline-delimited JSON-RPC 2.0) against a loopback fake Kovo server speaking the real TanStack
 * Start / seroval Web-RPC wire format. Runs under plain `node --test` (no npm deps).
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import type { ChildProcessWithoutNullStreams } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_DIR = join(ROOT, 'packages', 'cli')
const BIN = join(PKG_DIR, 'bin', 'kovo.mjs')

const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const wire = await load('src/wire.mjs')
const rpc = await load('src/rpc.mjs')
const fixPrompt = await load('src/fix-prompt.mjs')
const mcp = await load('src/mcp.mjs')
const { runCli } = await load('src/cli.mjs')
const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'))

const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const OLD_RUN_ID = '55555555-5555-4555-8555-555555555555'
const ORIGIN = 'https://app.example.test'
// Benign fake credentials that must never appear in any tool output.
const SECRET_BEARER = 'Bearer s3cr3tBearerValue123456'
const SECRET_COOKIE = 'sid=cookieSecretValue987654'
const SECRET_API_KEY = 'apiKeySecretValue55555'
const SECRET_SIG = 'feedfacecafebeef0123'
const SECRET_PASSWORD = 'passwordSecretValue42'
const SECRETS = ['s3cr3tBearerValue123456', 'cookieSecretValue987654', SECRET_API_KEY, SECRET_SIG, SECRET_PASSWORD, 'tokenSecretValue777']

// --- Fixture run projection (shape of `runData` -> RunsRepository.runDetail) --------------------

function fixtureRun() {
  const findings = [
    {
      id: 'f-bola', origin: ORIGIN, title: 'Invoice read across tenants', status: 'confirmed', severity: 'high',
      reason: `Kovo replayed GET /api/invoices/2 as user A and received user B's invoice (Authorization: ${SECRET_BEARER}).`,
      remediation: 'Check invoice ownership against the session tenant. Return 404 for foreign invoices.',
      impact: 'Any tenant can read any invoice.', evidenceIds: ['ev-1'], scopeRevision: 1, category: 'broken-access-control',
      cwe: 'CWE-639', confidence: 'high', verificationTier: 'runtime_confirmed', replaySpecId: 'spec-bola',
      codeLocations: [{ repo: 'acme/app', file: 'src/routes/invoices.ts', startLine: 40, endLine: 52, label: 'missing tenant check', snippet: `const inv = await db.invoice(id) // token=${'tokenSecretValue777'}` }],
      evidence: {
        compositeReceipt: {
          chainId: 'chain-1', terminalVulnClass: 'bola', replayMode: 'host',
          hops: [
            { hopId: 'h1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/login' }, producedCapabilities: ['session'], consumedCapabilities: [] },
            { hopId: 'h2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/invoices/2?token=${SECRET_SIG}` }, producedCapabilities: [], consumedCapabilities: ['session'] },
          ],
          causalEdges: [{ fromHopId: 'h1', toHopId: 'h2', kind: 'capability' }],
        },
        compositeVerification: { confirmed: true, reason: 'terminal oracle confirmed', terminalOracleFamily: 'bola', verifiedEdges: [{}] },
      },
    },
    {
      id: 'f-upload', origin: ORIGIN, title: 'Signed upload policy allows arbitrary key', status: 'confirmed', severity: 'critical',
      reason: 'Upload policy is not scoped.', remediation: 'Scope the policy to a fixed prefix.', evidenceIds: [], scopeRevision: 1,
      category: 'upload-storage', cwe: 'CWE-434', replaySpecId: 'spec-upload',
    },
    {
      id: 'f-xff', origin: ORIGIN, title: 'Rate limit keyed on X-Forwarded-For', status: 'confirmed', severity: 'medium',
      reason: 'Spoofed XFF resets the quota.', remediation: '', evidenceIds: [], scopeRevision: 1, category: 'business-logic-race', cwe: 'CWE-770',
      replaySpecId: 'spec-xff', operatorTriage: { status: 'accepted_risk', severityOverride: 'low', notes: 'tracked in JIRA-1', updatedAt: 1_760_000_000_000 },
    },
    { id: 'f-pending', origin: ORIGIN, title: 'Possible open redirect', status: 'pending', severity: 'low', reason: 'unverified', remediation: '', evidenceIds: [], scopeRevision: 1 },
    { id: 'f-static', origin: ORIGIN, title: 'Missing HSTS', status: 'confirmed', severity: 'low', reason: 'No HSTS header.', remediation: 'Send HSTS.', evidenceIds: [], scopeRevision: 1, category: 'crypto-tls-transport' },
  ]
  const replaySpecs = [
    {
      id: 'spec-bola', findingId: 'f-bola', attemptCount: 2, verifiedInline: true,
      lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [{ id: 'ctl', role: 'control', status: 403, bodyLen: 10 }, { id: 'prb', role: 'probe', status: 200, bodyLen: 99 }], retriesRemaining: 0 },
      spec: {
        kind: 'http_chain',
        steps: [
          { id: 'ctl', role: 'control', description: 'Anonymous request is denied', request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/2' } },
          {
            id: 'prb', role: 'probe', description: 'Tenant A reads tenant B invoice',
            request: {
              origin: ORIGIN, method: 'POST', persona: 'alice',
              pathAndQuery: `/api/invoices/2?page=2&token=${SECRET_SIG}&X-Goog-Signature=${SECRET_SIG}`,
              headers: { Authorization: SECRET_BEARER, Cookie: SECRET_COOKIE, 'X-Api-Key': SECRET_API_KEY, Accept: 'application/json' },
              jsonBody: { name: 'it\'s fine', password: SECRET_PASSWORD },
            },
          },
          { id: 'cln', role: 'cleanup', description: 'cleanup', request: { origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/tmp' } },
        ],
      },
    },
    {
      id: 'spec-upload', findingId: 'f-upload', attemptCount: 1, verifiedInline: true,
      proofReceipt: {
        receipt: { vulnClass: 'signed_url_upload_policy', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/uploads/sign' } },
        // `observed` is persisted as JSON cut at 600 chars: deliberately truncated mid-object here.
        verification: { confirmed: true, rule: 'signed_url_upload_policy', reason: 'policy lacks key prefix', observed: '{"provider":"gcs","bucket":"acme-uploads","signatureParam":"X-Goog-Signature","algorithm":"GOOG4-RSA-SHA256","writeReason":"key_unscoped","expiresInSec":900,"conditions":[{"acl":"pub' },
      },
      spec: { kind: 'upload_probe', kernelCorroboration: { kind: 'kernel', oracleId: 'signed_url_upload_policy', verdict: 'confirmed', confirmedAt: 1 } },
    },
    {
      id: 'spec-xff', findingId: 'f-xff', attemptCount: 1, verifiedInline: true,
      proofReceipt: {
        receipt: { vulnClass: 'xff_ratelimit_bypass', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/login' } },
        verification: { confirmed: true, rule: 'xff_ratelimit_bypass', observed: JSON.stringify({ limitPolicy: 'per-ip', baselineRemaining: 0, spoofedRemaining: 9, spoofedFollowUpRemaining: 8, postSpoofControlRemaining: 0, step: 3 }) },
      },
      spec: { kind: 'http_chain', steps: [] },
    },
  ]
  return {
    run: { id: RUN_ID, projectId: PROJECT_ID, status: 'complete', phase: 'complete', goal: 'scan' },
    project: { id: PROJECT_ID, name: 'Acme' },
    findings, replaySpecs, retestRuns: [] as any[], assignments: [] as any[], exchangesSummary: [], evidence: [],
  }
}

// --- Fake Kovo Web-RPC server -------------------------------------------------------------------

type FakeCall = { name: string; method: string; data: any }
type Handlers = Record<string, (data: any) => unknown>

async function fakeKovo(t: { after: (fn: () => void) => void }, handlers: Handlers) {
  const names = [...Object.keys(wire.SERVER_FN_MODULES), ...Object.keys(rpc.EXTRA_SERVER_FNS)]
  const byId = new Map(names.map((name: string) => [rpc.resolveServerFn(name).id, name]))
  const calls: FakeCall[] = []
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const send = (status: number, body: string) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(body)
      }
      const m = /^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)
      if (!m || !byId.has(m[1]!)) return send(404, '{}')
      if (req.headers.cookie !== `kovo_local=${TOKEN}`) return send(401, '{}')
      const name = byId.get(m[1]!)!
      assert.equal(req.method, rpc.resolveServerFn(name).method, `${name} must use its registered HTTP method`)
      const raw = req.method === 'GET' ? url.searchParams.get('payload') : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      calls.push({ name, method: req.method ?? '', data })
      let payload: unknown
      try {
        const handler = handlers[name]
        if (!handler) throw new Error(`fake server: no handler for ${name}`)
        payload = { result: handler(data) }
      } catch (error) {
        payload = { error: { message: (error as Error).message } }
      }
      send(200, JSON.stringify(wire.encodePayload(payload).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, calls }
}

function workspace(runs = [{ id: RUN_ID, projectId: PROJECT_ID, projectName: 'Acme', findings: 5 }]) {
  return () => ({ workspace: { id: 'w', name: 'W' }, projects: [{ id: PROJECT_ID, name: 'Acme', latestRun: { id: RUN_ID } }], recentRuns: runs })
}

// --- stdio MCP client ---------------------------------------------------------------------------

function mcpClient(t: { after: (fn: () => void) => void }, url: string, { token = TOKEN, extraArgs = [] as string[] } = {}) {
  const child: ChildProcessWithoutNullStreams = spawn(process.execPath, [BIN, 'mcp', '--url', url, '--token', token, ...extraArgs], {
    env: { PATH: process.env.PATH ?? '', KOVO_HOME: join(tmpdir(), 'kovo-mcp-test-nonexistent-home'), KOVO_MCP_POLL_MS: '10' },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL') })
  const stdoutLines: string[] = []
  const messages: any[] = []
  const waiters = new Map<unknown, (msg: any) => void>()
  let buffer = ''
  let stderr = ''
  child.stderr.on('data', d => { stderr += d })
  child.stdout.on('data', d => {
    buffer += d
    let nl
    while ((nl = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nl)
      buffer = buffer.slice(nl + 1)
      stdoutLines.push(line)
      const msg = JSON.parse(line) // every stdout line MUST be a JSON-RPC message
      messages.push(msg)
      const key = msg.id === null ? `null:${messages.filter(x => x.id === null).length}` : msg.id
      const waiter = waiters.get(key)
      if (waiter) {
        waiters.delete(key)
        waiter(msg)
      }
    }
  })
  const exited = new Promise<number>(r => child.on('close', code => r(code ?? -1)))
  let nextId = 1
  const waitFor = (key: unknown) => new Promise<any>((res, rej) => {
    const existing = messages.find(m => m.id === key)
    if (existing) return res(existing)
    const timer = setTimeout(() => rej(new Error(`timeout waiting for ${String(key)}; stderr=${stderr}`)), 5_000)
    waiters.set(key, msg => { clearTimeout(timer); res(msg) })
  })
  return {
    child,
    stdoutLines,
    get stderr() { return stderr },
    sendRaw(line: string) { child.stdin.write(`${line}\n`) },
    notify(method: string, params?: unknown) { child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) })}\n`) },
    request(method: string, params?: unknown) {
      const id = nextId++
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, ...(params !== undefined ? { params } : {}) })}\n`)
      return waitFor(id)
    },
    waitFor,
    nextNullError() { return waitFor(`null:${messages.filter(x => x.id === null).length + 1}`) },
    async call(name: string, args: unknown) {
      const res = await this.request('tools/call', { name, arguments: args })
      assert.ok(res.result, `tools/call ${name} must return a result: ${JSON.stringify(res)}`)
      return res.result
    },
    async close() {
      child.stdin.end()
      return exited
    },
  }
}

function allText(result: any): string {
  return result.content.map((c: any) => c.text).join('\n')
}

function assertNoSecrets(text: string) {
  for (const secret of SECRETS) assert.ok(!text.includes(secret), `output leaked a secret value (${secret.slice(0, 6)}…)`)
}

// --- Tests --------------------------------------------------------------------------------------

test('mcp: initialize, notifications/initialized, ping, tools/list with valid JSON Schemas; stdout is protocol-only', async t => {
  const kovo = await fakeKovo(t, {})
  const client = mcpClient(t, kovo.url)
  const init = await client.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } })
  assert.equal(init.jsonrpc, '2.0')
  assert.equal(init.result.protocolVersion, '2024-11-05')
  assert.deepEqual(init.result.capabilities, { tools: { listChanged: false } })
  assert.deepEqual(init.result.serverInfo, { name: 'kovo', version: pkg.version })
  client.notify('notifications/initialized')
  assert.deepEqual((await client.request('ping')).result, {})

  const negotiated = await client.request('initialize', { protocolVersion: '2099-01-01', capabilities: {} })
  assert.equal(negotiated.result.protocolVersion, '2024-11-05', 'unknown versions fall back to a supported one')

  const list = await client.request('tools/list', {})
  const tools = list.result.tools
  assert.deepEqual(tools.map((tool: any) => tool.name), ['kovo_list_findings', 'kovo_get_finding', 'kovo_verify_fix', 'kovo_triage_finding'])
  for (const tool of tools) {
    assert.equal(typeof tool.description, 'string')
    assert.equal(tool.inputSchema.type, 'object')
    assert.equal(tool.inputSchema.additionalProperties, false)
    for (const req of tool.inputSchema.required ?? []) assert.ok(req in tool.inputSchema.properties, `${tool.name}.${req} must be declared`)
    for (const [prop, schema] of Object.entries<any>(tool.inputSchema.properties)) {
      assert.ok(['string', 'integer', 'boolean'].includes(schema.type), `${tool.name}.${prop} has a JSON Schema type`)
      if (schema.pattern) new RegExp(schema.pattern)
    }
  }
  const triage = tools.find((tool: any) => tool.name === 'kovo_triage_finding')
  assert.deepEqual(triage.inputSchema.properties.status.enum, ['open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed'])

  assert.equal(await client.close(), 0)
  assert.equal(client.stdoutLines.length, 4, 'exactly one stdout line per request; none for the notification')
  assert.ok(client.stdoutLines.every(line => JSON.parse(line).jsonrpc === '2.0'))
  assert.match(client.stderr, /serving MCP on stdio/)
  assert.equal(kovo.calls.length, 0, 'the handshake never touches the Kovo server')
})

test('mcp: kovo_list_findings defaults to confirmed findings of the latest run and filters by runId/severity/status', async t => {
  const kovo = await fakeKovo(t, { workspaceData: workspace(), runData: () => fixtureRun() })
  const client = mcpClient(t, kovo.url)

  const latest = await client.call('kovo_list_findings', {})
  assert.equal(latest.isError, undefined)
  const s = latest.structuredContent
  assert.equal(s.run.id, RUN_ID)
  assert.equal(s.total, 3, 'pending candidates and operator-suppressed (accepted_risk) rows are excluded by default')
  assert.deepEqual(s.findings.map((f: any) => f.id), ['f-upload', 'f-bola', 'f-static'])
  const bola = s.findings.find((f: any) => f.id === 'f-bola')
  assert.deepEqual(
    { severity: bola.severity, category: bola.category, cwe: bola.cwe, endpoint: bola.endpoint, triageStatus: bola.triageStatus, verificationTier: bola.verificationTier, replayable: bola.replayable },
    { severity: 'high', category: 'broken-access-control', cwe: 'CWE-639', endpoint: `POST ${ORIGIN}/api/invoices/2`, triageStatus: 'open', verificationTier: 'runtime_confirmed', replayable: true },
  )
  const everything = await client.call('kovo_list_findings', { runId: RUN_ID, status: 'all' })
  const xff = everything.structuredContent.findings.find((f: any) => f.id === 'f-xff')
  assert.equal(xff.severity, 'low', 'operator severity override applies')
  assert.equal(xff.reportedSeverity, 'medium')
  assert.equal(xff.triageStatus, 'accepted_risk')
  assert.match(allText(latest), /\[CRITICAL\] Signed upload policy/)
  assertNoSecrets(allText(latest))

  const high = await client.call('kovo_list_findings', { runId: RUN_ID, severity: 'high' })
  assert.deepEqual(high.structuredContent.findings.map((f: any) => f.id), ['f-upload', 'f-bola'])
  const all = await client.call('kovo_list_findings', { runId: RUN_ID, status: 'all', limit: 2 })
  assert.equal(all.structuredContent.total, 5)
  assert.equal(all.structuredContent.returned, 2)
  const byProject = await client.call('kovo_list_findings', { projectId: PROJECT_ID, severity: 'critical' })
  assert.deepEqual(byProject.structuredContent.findings.map((f: any) => f.id), ['f-upload'])

  const bad = await client.call('kovo_list_findings', { severity: 'urgent' })
  assert.equal(bad.isError, true)
  assert.match(allText(bad), /severity must be one of/)
  const extra = await client.call('kovo_list_findings', { bogus: 1 })
  assert.equal(extra.isError, true)

  assert.deepEqual(kovo.calls.filter(c => c.name === 'runData').map(c => c.data), Array(5).fill({ runId: RUN_ID }))
  assert.equal(await client.close(), 0)
})

test('mcp: kovo_get_finding returns code locations, structured proof, redacted cURL, and a Markdown fix brief', async t => {
  const kovo = await fakeKovo(t, {
    workspaceData: workspace([{ id: OLD_RUN_ID, projectId: PROJECT_ID, projectName: 'Acme', findings: 0 }, { id: RUN_ID, projectId: PROJECT_ID, projectName: 'Acme', findings: 5 }]),
    runData: ({ runId }) => (runId === RUN_ID ? fixtureRun() : { run: { id: runId }, findings: [] }),
  })
  const client = mcpClient(t, kovo.url)

  const res = await client.call('kovo_get_finding', { findingId: 'f-bola' })
  assert.equal(res.isError, undefined)
  assert.deepEqual(kovo.calls.filter(c => c.name === 'runData').map(c => c.data.runId), [RUN_ID], 'runs with zero findings are skipped during lookup')
  const text = allText(res)
  assertNoSecrets(text)
  assertNoSecrets(JSON.stringify(res.structuredContent))
  const d = res.structuredContent
  assert.equal(d.runId, RUN_ID)
  assert.deepEqual(d.codeLocations.map((l: any) => [l.file, l.startLine, l.endLine]), [['src/routes/invoices.ts', 40, 52]])
  assert.match(d.codeLocations[0].snippet, /token=\[redacted\]/)
  assert.equal(d.proof.replaySpecKind, 'http_chain')
  assert.deepEqual(d.proof.lastReplay.steps, [{ id: 'ctl', role: 'control', status: 403 }, { id: 'prb', role: 'probe', status: 200 }])
  assert.equal(d.proof.composite.hopCount, 2)
  assert.deepEqual(d.proof.composite.hops.map((h: any) => h.target), [`POST ${ORIGIN}/api/login`, `GET ${ORIGIN}/api/invoices/2`])
  assert.equal(d.proof.composite.verification.confirmed, true)

  // Redacted cURL: control + probe (cleanup omitted), sensitive headers/query/body redacted, benign values kept.
  assert.match(d.curl, /# control ctl/)
  assert.match(d.curl, /# probe prb/)
  assert.doesNotMatch(d.curl, /DELETE/)
  assert.match(d.curl, /-X POST/)
  assert.match(d.curl, /'Authorization: \[redacted\]'/)
  assert.match(d.curl, /'Cookie: \[redacted\]'/)
  assert.match(d.curl, /'X-Api-Key: \[redacted\]'/)
  assert.match(d.curl, /'Accept: application\/json'/)
  assert.match(d.curl, /page=2&token=\[redacted\]&X-Goog-Signature=\[redacted\]/)
  assert.equal(d.curl.match(/Cookie:/g)?.length, 1, 'a step that already carries a (redacted) Cookie gets no duplicate session placeholder')
  assert.match(d.curl, /"password":"\[redacted\]"/)
  assert.match(d.curl, /it'\\''s fine/, 'single quotes in bodies are shell-escaped')

  // Markdown fix brief.
  const brief = res.content[0].text
  assert.match(brief, /^# Fix: Invoice read across tenants/)
  assert.match(brief, /\*\*Severity:\*\* HIGH/)
  assert.match(brief, /\*\*CWE:\*\* CWE-639/)
  assert.match(brief, /\*\*Endpoint:\*\* `POST https:\/\/app\.example\.test\/api\/invoices\/2`/)
  assert.match(brief, /## Source locations\n\n- `src\/routes\/invoices\.ts:40-52` \(acme\/app\)/)
  assert.match(brief, /## Proof/)
  assert.match(brief, /Composite chain \(2 hop\(s\)\)/)
  assert.match(brief, /## Reproduce \(secrets redacted\)\n[\s\S]*```bash\n# control ctl[^\n]*\ncurl -sS -i/)
  assert.match(brief, /- \[ \] Check invoice ownership against the session tenant\./)
  assert.match(brief, /- \[ \] Enforce object- and function-level authorization/)
  assert.match(brief, /## Verify the fix[\s\S]*kovo_verify_fix/)
  assert.match(brief, new RegExp(`"findingId":"f-bola","runId":"${RUN_ID}"`))
  assert.match(brief, /Authorization: \[redacted\]\)/, 'reason text has the bearer value redacted')
  assert.equal(d.fixPrompt, brief)

  // Signed-URL upload policy facts are parsed out of the truncated JSON `observed` string.
  const upload = await client.call('kovo_get_finding', { findingId: 'f-upload', runId: RUN_ID })
  const facts = upload.structuredContent.proof.oracle.observedFacts
  assert.deepEqual(facts, { provider: 'gcs', bucket: 'acme-uploads', signatureParam: 'X-Goog-Signature', algorithm: 'GOOG4-RSA-SHA256', writeReason: 'key_unscoped', expiresInSec: 900 })
  assert.equal(upload.structuredContent.proof.corroboration.oracleId, 'signed_url_upload_policy')
  assert.equal(upload.structuredContent.proof.oracle.target, `POST ${ORIGIN}/api/uploads/sign`)
  assert.equal(upload.structuredContent.endpoint, `POST ${ORIGIN}/api/uploads/sign`)
  assert.match(upload.content[0].text, /Observed: provider=gcs, bucket=acme-uploads/)

  // XFF quota progression facts.
  const xff = await client.call('kovo_get_finding', { findingId: 'f-xff', runId: RUN_ID })
  assert.deepEqual(xff.structuredContent.proof.oracle.observedFacts, { limitPolicy: 'per-ip', step: 3, baselineRemaining: 0, spoofedRemaining: 9, spoofedFollowUpRemaining: 8, postSpoofControlRemaining: 0 })
  assert.equal(xff.structuredContent.triage.notes, 'tracked in JIRA-1')

  // No replay spec -> brief points at a re-scan instead of kovo_verify_fix.
  const hsts = await client.call('kovo_get_finding', { findingId: 'f-static', runId: RUN_ID })
  assert.match(hsts.content[0].text, /no declarative replay spec/)
  assert.equal(hsts.structuredContent.curl, null)

  const missing = await client.call('kovo_get_finding', { findingId: 'nope', runId: RUN_ID })
  assert.equal(missing.isError, true)
  assert.match(allText(missing), /not found in run/)
  const noId = await client.call('kovo_get_finding', {})
  assert.equal(noId.isError, true)
  assert.equal(await client.close(), 0)
})

test('mcp: kovo_verify_fix queues a retest_finding command and reports fixed vs still vulnerable', async t => {
  let pendingVerdict: string | null = null
  const state = fixtureRun()
  state.retestRuns = [{ id: 'old-retest', findingId: 'f-bola', verdict: 'reproduced', summary: 'old', createdAt: 1 }]
  let runDataCalls = 0
  const kovo = await fakeKovo(t, {
    workspaceData: workspace(),
    runData: () => {
      runDataCalls += 1
      return state
    },
    commandRun: data => {
      // The retest lands after a couple of polls, like a real worker.
      const verdict = pendingVerdict
      setTimeout(() => {
        state.retestRuns = [{ id: `retest-${verdict}`, findingId: data.findingId, verdict, summary: `Replay ${verdict} (Cookie: ${SECRET_COOKIE})`, createdAt: Date.now() }, ...state.retestRuns]
      }, 40)
      return { id: data.runId }
    },
  })
  const client = mcpClient(t, kovo.url)

  pendingVerdict = 'fixed'
  const fixed = await client.call('kovo_verify_fix', { findingId: 'f-bola', runId: RUN_ID })
  assert.equal(fixed.isError, undefined)
  assert.equal(fixed.structuredContent.fixed, true)
  assert.equal(fixed.structuredContent.status, 'fixed')
  assert.equal(typeof fixed.structuredContent.elapsedMs, 'number')
  assert.match(allText(fixed), /^FIXED:/)
  assertNoSecrets(allText(fixed))
  const commands = kovo.calls.filter(c => c.name === 'commandRun')
  assert.equal(commands.length, 1)
  assert.equal(commands[0]!.method, 'POST')
  assert.equal(commands[0]!.data.action, 'retest_finding')
  assert.equal(commands[0]!.data.findingId, 'f-bola')
  assert.equal(commands[0]!.data.runId, RUN_ID)
  assert.match(commands[0]!.data.requestId, /^[0-9a-f-]{36}$/)
  assert.ok(runDataCalls >= 2, 'polls runData until a new retest verdict appears')

  pendingVerdict = 'reproduced'
  const still = await client.call('kovo_verify_fix', { findingId: 'f-bola', runId: RUN_ID })
  assert.equal(still.structuredContent.fixed, false)
  assert.equal(still.structuredContent.status, 'still_vulnerable')
  assert.match(allText(still), /^STILL VULNERABLE:/)

  const queued = await client.call('kovo_verify_fix', { findingId: 'f-bola', runId: RUN_ID, wait: false })
  assert.equal(queued.structuredContent.status, 'queued')
  assert.equal(queued.structuredContent.fixed, null)

  const noSpec = await client.call('kovo_verify_fix', { findingId: 'f-static', runId: RUN_ID })
  assert.equal(noSpec.isError, true)
  assert.match(allText(noSpec), /no declarative replay spec/)
  assert.equal(kovo.calls.filter(c => c.name === 'commandRun').length, 3, 'no retest is queued for a finding without a replay spec')
  assert.equal(await client.close(), 0)
})

test('mcp: kovo_verify_fix surfaces a failed retest worker and server-side command errors', async t => {
  const state = fixtureRun()
  const kovo = await fakeKovo(t, {
    runData: () => state,
    commandRun: data => {
      if (data.findingId === 'f-xff') throw new Error('Cannot retest because one or more origins in this replay spec are no longer in approved scope.')
      state.assignments = [{ id: 'w1', phase: 'retest', stepId: data.findingId, status: 'failed', outcome: 'Retest lease expired', createdAt: Date.now() }]
      return { id: data.runId }
    },
  })
  const client = mcpClient(t, kovo.url)
  const failed = await client.call('kovo_verify_fix', { findingId: 'f-bola', runId: RUN_ID })
  assert.equal(failed.isError, true)
  assert.equal(failed.structuredContent.status, 'failed')
  assert.match(allText(failed), /Retest lease expired/)
  const scope = await client.call('kovo_verify_fix', { findingId: 'f-xff', runId: RUN_ID })
  assert.equal(scope.isError, true)
  assert.match(allText(scope), /no longer in approved scope/)
  assert.equal(await client.close(), 0)
})

test('mcp: kovo_triage_finding calls triageFindingAction and rejects invalid statuses', async t => {
  const kovo = await fakeKovo(t, {
    workspaceData: workspace(),
    runData: () => fixtureRun(),
    triageFindingAction: data => ({ ...fixtureRun().findings[0], operatorTriage: { status: data.status, severityOverride: null, notes: data.notes ?? '', updatedAt: 1_760_000_000_000 } }),
  })
  const client = mcpClient(t, kovo.url)
  const ok = await client.call('kovo_triage_finding', { findingId: 'f-bola', runId: RUN_ID, status: 'false_positive', note: 'Test tenant shares invoices by design.' })
  assert.equal(ok.isError, undefined)
  assert.deepEqual(ok.structuredContent, {
    findingId: 'f-bola', runId: RUN_ID, triageStatus: 'false_positive', note: 'Test tenant shares invoices by design.', severityOverride: null, updatedAt: new Date(1_760_000_000_000).toISOString(),
  })
  const call = kovo.calls.find(c => c.name === 'triageFindingAction')!
  assert.equal(call.method, 'POST')
  assert.deepEqual(call.data, { runId: RUN_ID, findingId: 'f-bola', status: 'false_positive', notes: 'Test tenant shares invoices by design.' })

  const lookedUp = await client.call('kovo_triage_finding', { findingId: 'f-xff', status: 'fixed' })
  assert.equal(lookedUp.structuredContent.runId, RUN_ID, 'runId is resolved from recent runs when omitted')

  const before = kovo.calls.length
  for (const status of ['resolved', 'in_progress', undefined]) {
    const bad = await client.call('kovo_triage_finding', { findingId: 'f-bola', runId: RUN_ID, ...(status ? { status } : {}) })
    assert.equal(bad.isError, true)
    assert.match(allText(bad), /open, confirmed_by_operator, accepted_risk, false_positive, fixed/)
  }
  assert.equal(kovo.calls.length, before, 'invalid triage input never reaches the server')
  assert.equal(await client.close(), 0)
})

test('mcp: malformed JSON, invalid requests, unknown methods/tools, and HTTP 401 never crash the stdio loop', async t => {
  const kovo = await fakeKovo(t, { workspaceData: workspace(), runData: () => fixtureRun() })
  const client = mcpClient(t, kovo.url, { token: 'b'.repeat(64) })

  client.sendRaw('{not json')
  const parseErr = await client.nextNullError()
  assert.equal(parseErr.error.code, -32700)
  client.sendRaw(JSON.stringify({ id: 'no-version', method: 'ping' }))
  assert.equal((await client.waitFor('no-version')).error.code, -32600, 'missing jsonrpc: "2.0" is an invalid request (id echoed)')
  client.sendRaw('[]')
  assert.equal((await client.nextNullError()).error.code, -32600)

  assert.equal((await client.request('resources/list')).error.code, -32601)
  assert.equal((await client.request('tools/call', { name: 'kovo_nope', arguments: {} })).error.code, -32602)
  assert.equal((await client.request('tools/call', {})).error.code, -32602)
  assert.equal((await client.request('tools/call', 'oops')).error.code, -32602)

  const unauthorized = await client.call('kovo_list_findings', { runId: RUN_ID })
  assert.equal(unauthorized.isError, true)
  assert.match(allText(unauthorized), /HTTP 401/)
  assert.match(allText(unauthorized), /kovo login/)
  assert.ok(!allText(unauthorized).includes('b'.repeat(64)), 'the session token is never echoed')

  // Batches are answered as an array; the session survives everything above.
  client.sendRaw(JSON.stringify([{ jsonrpc: '2.0', id: 'b1', method: 'ping' }, { jsonrpc: '2.0', method: 'notifications/initialized' }]))
  await new Promise(r => setTimeout(r, 50))
  assert.deepEqual((await client.request('ping')).result, {})
  assert.equal(await client.close(), 0)
  const batch = client.stdoutLines.map(l => JSON.parse(l)).find(m => Array.isArray(m))
  assert.deepEqual(batch, [{ jsonrpc: '2.0', id: 'b1', result: {} }])
  assert.ok(client.stdoutLines.every(l => { JSON.parse(l); return true }))
})

test('mcp: a malformed --token fails fast on stderr with exit 1 and no stdout', async () => {
  const child = spawn(process.execPath, [BIN, 'mcp', '--url', 'http://127.0.0.1:9', '--token', 'not-hex'], { env: { PATH: process.env.PATH ?? '' } })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', d => { stdout += d })
  child.stderr.on('data', d => { stderr += d })
  child.stdin.end()
  const code = await new Promise(r => child.on('close', r))
  assert.equal(code, 1)
  assert.equal(stdout, '')
  assert.match(stderr, /malformed/)
})

test('cli: `kovo mcp --help` documents the tools and `kovo --help` lists mcp', async () => {
  const run = async (argv: string[]) => {
    let stdout = ''
    const code = await runCli(argv, { env: {}, stdout: (s: string) => { stdout += s }, stderr: () => {} })
    return { code, stdout }
  }
  const help = await run(['mcp', '--help'])
  assert.equal(help.code, 0)
  for (const tool of ['kovo_list_findings', 'kovo_get_finding', 'kovo_verify_fix', 'kovo_triage_finding']) assert.match(help.stdout, new RegExp(tool))
  assert.match(help.stdout, /stdout carries protocol messages\s+only/)
  const main = await run(['--help'])
  assert.match(main.stdout, /\n {2}mcp {7}Serve Kovo findings/)
})

test('rpc: MCP server functions resolve to the production ids and HTTP methods', () => {
  // Pinned against the production TanStack Start build (build/server/server.js + assets).
  assert.deepEqual(rpc.resolveServerFn('triageFindingAction'), {
    id: 'ca9fa304d9a3cee2574100ffccab4fc2c3d66153e24f97aa01ec21b72d2c11da', method: 'POST', module: 'src/actions-triage.ts',
  })
  assert.equal(rpc.resolveServerFn('commandRun').id, '5cedd5d5906367b942262aa6b396c2adc7efe89d0bd09eec386bba9ebff57d5b')
  assert.equal(rpc.resolveServerFn('workspaceData').id, 'c38bb6f79ceaf525e4be9c10e8c1928f75b5f6df0a7dd669e36ab4e8f28065bd')
  assert.equal(rpc.resolveServerFn('runData').method, 'GET')
  assert.equal(rpc.resolveServerFn('notAServerFn'), null)
  assert.equal(rpc.resolveServerFn('__proto__'), null)
  assert.deepEqual(mcp.TRIAGE_STATUSES, ['open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed'])
})

test('fix-prompt: redaction covers headers, auth schemes, JWTs, signed query params, JSON secrets, and known token shapes', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl'
  const input = [
    `Authorization: ${SECRET_BEARER}`,
    `cookie: ${SECRET_COOKIE}`,
    `Set-Cookie: ${SECRET_COOKIE}; HttpOnly`,
    `X-Auth-Token: tokenSecretValue777`,
    `GET /dl?file=a.pdf&X-Amz-Signature=${SECRET_SIG}&api_key=${SECRET_API_KEY}&sig=${SECRET_SIG}&page=3`,
    `jwt ${jwt}`,
    `{"client_secret":"${SECRET_PASSWORD}","name":"ok"}`,
    'AKIAABCDEFGHIJKLMNOP ghp_abcdefghijklmnopqrstuvwxyz0123',
  ].join('\n')
  const out = fixPrompt.redactText(input)
  assertNoSecrets(out)
  assert.ok(!out.includes(jwt) && !out.includes('AKIAABCDEFGHIJKLMNOP') && !out.includes('ghp_abc'))
  assert.match(out, /file=a\.pdf/)
  assert.match(out, /page=3/)
  assert.match(out, /"name":"ok"/)
  assert.deepEqual(fixPrompt.redactHeaders({ Authorization: 'x', 'X-Goog-Signature': 'y', 'X-Csrf-Token': 'z', Accept: 'text/html' }), {
    Authorization: '[redacted]', 'X-Goog-Signature': '[redacted]', 'X-Csrf-Token': '[redacted]', Accept: 'text/html',
  })
  assert.deepEqual(fixPrompt.redactValue({ user: { password: 'p', name: 'n' }, refresh_token: 't', ok: true }), { user: { password: '[redacted]', name: 'n' }, refresh_token: '[redacted]', ok: true })
  assert.equal(fixPrompt.shellQuote("a'b"), `'a'\\''b'`)
  assert.match(fixPrompt.curlForRequest({ origin: ORIGIN, method: 'GET', pathAndQuery: '/me', persona: 'bob' }), /-H 'Cookie: <session for persona bob>'/)
  assert.doesNotMatch(fixPrompt.curlForRequest({ origin: ORIGIN, method: 'GET', pathAndQuery: '/me', persona: 'anonymous' }), /Cookie/)
})

test('package.json: kovo mcp keeps @kovo-sh/cli zero-dependency with no install scripts', () => {
  assert.deepEqual(pkg.dependencies, {})
  for (const key of ['optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies', 'devDependencies']) assert.equal(pkg[key], undefined)
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepack', 'prepublishOnly']) assert.equal(pkg.scripts?.[hook], undefined)
  // Import hygiene for every packages/cli/src module (incl. mcp.mjs / fix-prompt.mjs) is enforced by
  // tests/kovo-cli.test.ts; stdout purity is enforced behaviorally by the spawned-stdio tests above.
})
