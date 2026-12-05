/**
 * V9 durable transcripts — round-trip proof that Option 7 investigator turns land in the worker's
 * `<dataDir>/agent-sessions/<sessionId>.sqlite` and render through the real `readWorkerSession()`
 * (Workflow UI worker drill-in), instead of "N turns ran, but no durable transcript was recorded."
 *
 *   1. Real `maybeRunV9Option7Engine` + real SQLite `Store` worker assignment + stubbed turn driver
 *      (thinking + prose + `http_send` + `verify_chain` + `complete`) -> `readWorkerSession` returns
 *      every turn intact, with v9 tool summaries, toolResults, and credentials redacted on disk.
 *   2. `onTurn` fires live on every turn with monotonically increasing `turnsExecuted`.
 *   3. `extractActionsFromContent` carries assistant thinking + interleaved prose next to tool calls.
 *   4. Writer resilience: unsafe session ids / unwritable dirs degrade to a no-op, double close is safe.
 *   5. Reader formats v9 tools and classifies `verify_chain` / `kovo_verify` outcomes.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { Store } from '../src/server/store.ts'
import { createV9DurableTranscriptWriter, maybeRunV9Option7Engine, type InvestigatorAction, type Option7TurnRecord, type Option7TurnRequest } from '../src/server/engine/index.ts'
import { extractActionsFromContent } from '../src/server/engine/live-turn-driver.ts'
import { assistantOutputOf, attachAssistantOutput, MAX_TRANSCRIPT_STRING_CHARS } from '../src/server/engine/live-transcript-writer.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:49997'
const BEARER = 'Bearer secret-123'
const NAMED_SECRET = 'persona-session-tok-9f3c2a7b'

function readAllSessionBytes(dir: string): string {
  return readdirSync(dir).map(f => readFileSync(join(dir, f)).toString('latin1')).join('\n')
}

test('1+2: Option 7 turns persist to the worker session sqlite and round-trip through readWorkerSession', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-transcript-'))
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_V9_ENGINE: '1', KOVO_MAX_DURATION_MS: undefined }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetUsd: 2, budgetRequests: 50 })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'v9 durable transcript round-trip')

      const steps = new Map<string, number>()
      const driver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
        const key = `${req.asset.assetId}:${req.branchId}`
        const step = (steps.get(key) ?? 0) + 1
        steps.set(key, step)
        if (step === 1) {
          return attachAssistantOutput([{
            tool: 'http_send', callId: `call_send_${key}`, principalId: 'alice', origin: ORIGIN, method: 'GET', path: '/api/orders',
            headers: { Authorization: BEARER, 'X-Trace': NAMED_SECRET },
          } as InvestigatorAction], {
            thinking: `Baseline the order listing as alice before any cross-tenant variant (header was ${BEARER}).`,
            text: 'Sending the control request for /api/orders.',
          })
        }
        if (step === 2) {
          const verifyAction: InvestigatorAction = {
            tool: 'verify_finding',
            callId: `call_verify_${key}`,
            exchangeIds: ['ex_1'],
            oracle: 'tenancy_canary',
          }
          return attachAssistantOutput([verifyAction], {
            text: `Control response captured; asking the kernel to verify (session ${NAMED_SECRET}).`,
          })
        }
        return attachAssistantOutput([{ tool: 'complete', summary: 'asset sweep settled' } as InvestigatorAction], { text: 'Nothing further on this asset.' })
      }

      const observed: Option7TurnRecord[] = []
      let seq = 0
      const ok = await maybeRunV9Option7Engine({
        hostRolePremises: [],
        storage,
        v9TurnDriver: driver,
        v9Transport: async () => ({ status: 200, exchangeId: `ex_${++seq}`, bodyText: `{"orders":[],"session":"${NAMED_SECRET}"}` }),
        v9Verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
        routes: [{ routeKey: `${ORIGIN} GET /api/orders`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/orders', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
        principals: [{ id: 'alice', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
        assetConcurrency: 1,
        transcript: { directory: storage.directory, sessionId: assignment.sessionId, secrets: [{ value: NAMED_SECRET, placeholder: '[redacted]' }] },
        onTurn: record => { observed.push(record) },
      }, { id: setup.runId })
      assert.equal(ok, true, 'engine run should complete')

      // onTurn fired live on every turn with exact, strictly increasing turnsExecuted (1, 2, ...).
      assert.ok(observed.length >= 3, `expected >= 3 onTurn records, got ${observed.length}`)
      assert.deepEqual(observed.map(r => r.turnsExecuted), observed.map((_, i) => i + 1))
      const first = observed[0]!
      assert.equal(first.turn, 1)
      assert.equal(first.entries[0]?.tool, 'http_send')
      assert.match(first.thinking ?? '', /Baseline the order listing/)

      // Credentials never reach disk (raw bytes of db + WAL).
      const sessionsDir = join(dataDir, 'agent-sessions')
      assert.ok(existsSync(join(sessionsDir, `${assignment.sessionId}.sqlite`)))
      const onDisk = readAllSessionBytes(sessionsDir)
      assert.ok(!onDisk.includes('secret-123'), 'bearer token must be redacted before hitting disk')
      assert.ok(!onDisk.includes(NAMED_SECRET), 'named run secret must be redacted before hitting disk')

      const session = readWorkerSession(storage, setup.runId, assignment.id)
      assert.equal(session.sessionId, assignment.sessionId)
      assert.ok(session.turns.length >= 2, `expected durable turns, got ${session.turns.length}`)
      // Lead-market turns are durable too: host-handled ones carry the `lead_market` placeholder, while full-duplex hunter
      // turns (`hunter_*` branches) record their REAL executed results. Pin the investigator branch.
      const hostTurn = (tc: { id: string; resultPreview?: string }): boolean =>
        tc.id.includes(':hunter_') || (tc.resultPreview ?? '').includes('lead_market')
      // C17: the swarm runs the scout and a hunter concurrently on the shared driver, so durable turns interleave
      // across workers; pin the first worker's own turns (its scripted call ids embed `<assetId>:<branchId>`).
      const branchOf = (t: { tools: readonly { id: string }[] }): string => /^call_send_(.+)$/.exec(t.tools[0]?.id ?? '')?.[1] ?? ''
      const firstBranch = branchOf(session.turns.find(t => branchOf(t) !== '')!)
      const [t1, t2] = session.turns.filter(t => !t.tools.some(hostTurn) && t.tools.some(tc => tc.id.endsWith(firstBranch)))
      assert.match(t1!.thinking ?? '', /Baseline the order listing as alice/)
      assert.equal(t1!.text, 'Sending the control request for /api/orders.')
      const send = t1!.tools[0]!
      assert.equal(send.name, 'http_send')
      assert.equal(send.argsPreview, 'GET /api/orders [alice]')
      assert.notEqual(send.status, 'pending', 'toolResult must be matched by toolCallId')
      assert.ok((send.resultPreview ?? '').length > 0, 'toolResult preview must round-trip')
      assert.ok(!(send.resultPreview ?? '').includes(NAMED_SECRET))
      assert.match(t2!.text ?? '', /asking the kernel to verify/)
      const verify = t2!.tools[0]!
      assert.equal(verify.name, 'verify_finding')
      assert.equal(verify.argsPreview, 'exchanges=ex_1 oracle=tenancy_canary')
      assert.ok(verify.status === 'ok' || verify.status === 'error', `unconfirmed verify must not render as a finding (got ${verify.status})`)
      assert.ok(session.turns.some(t => t.tools.some(tc => tc.name === 'complete' && tc.argsPreview === 'asset sweep settled')))
    } finally {
      try { storage.close() } catch { /* ignore */ }
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

test('3: extractActionsFromContent keeps thinking + interleaved prose beside tool calls', () => {
  const actions = extractActionsFromContent([
    { type: 'thinking', thinking: '  check tenant scoping  ' },
    { type: 'text', text: 'First the control.' },
    { type: 'toolCall', id: 'c1', name: 'http_send', arguments: { method: 'GET', path: '/a', principalId: 'alice', origin: ORIGIN } },
    { type: 'text', text: 'Then the variant.' },
    { type: 'thinking', thinking: 'hidden', redacted: true },
  ])
  assert.equal(actions.length, 1)
  assert.equal(actions[0]!.tool, 'http_send')
  assert.deepEqual(assistantOutputOf(actions), { thinking: 'check tenant scoping', text: 'First the control.\nThen the variant.' })

  const settled = extractActionsFromContent([{ type: 'text', text: 'All done.' }])
  assert.deepEqual(settled, [{ tool: 'complete', summary: 'All done.' }])
  assert.deepEqual(assistantOutputOf(settled), { text: 'All done.' })
  assert.equal(assistantOutputOf(extractActionsFromContent([{ type: 'toolCall', id: 'c2', name: 'complete', arguments: {} }])), undefined)
})

test('4: transcript writer degrades to a no-op on bad input and closes idempotently', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v9-transcript-writer-'))
  try {
    const errors: string[] = []
    const unsafe = createV9DurableTranscriptWriter({ directory: dir, sessionId: '../escape', onError: m => errors.push(m) })
    unsafe.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'x', entries: [] })
    await unsafe.close()
    await unsafe.close()
    assert.equal(errors.length, 1)
    assert.equal(existsSync(join(dir, 'escape.sqlite')), false)

    const blocker = join(dir, 'not-a-dir')
    writeFileSync(blocker, 'file')
    const blocked = createV9DurableTranscriptWriter({ directory: blocker, sessionId: 'sess_1', onError: m => errors.push(m) })
    assert.doesNotThrow(() => blocked.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'x', entries: [] }))
    await blocked.close()
    assert.equal(errors.length, 2)

    const ok = createV9DurableTranscriptWriter({ directory: dir, sessionId: 'sess_2' })
    const huge = 'A'.repeat(MAX_TRANSCRIPT_STRING_CHARS + 24_000)
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, entries: [{ callId: 'c1', tool: 'http_send', arguments: { path: '/x', body: huge }, result: huge }] })
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 2, turnsExecuted: 2, entries: [] })
    await ok.flush()
    assert.equal(ok.turnsWritten(), 1, 'empty turns (no prose, no tools) write nothing')
    await Promise.all([ok.close(), ok.close()])
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 3, turnsExecuted: 3, text: 'after close', entries: [] })
    await ok.flush()
    assert.equal(ok.turnsWritten(), 1)
    const db = new DatabaseSync(join(dir, 'agent-sessions', 'sess_2.sqlite'), { readOnly: true })
    try {
      const rows = db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>
      assert.equal(rows.length, 1)
      assert.ok(rows[0]!.record.length < 2 * MAX_TRANSCRIPT_STRING_CHARS + 2_000, `huge strings are capped (record ${rows[0]!.record.length} chars)`)
      assert.match(rows[0]!.record, /truncated 24000 chars/)
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('5: reader formats v9 tools and marks confirmed verify_finding / verify_chain / kovo_verify as findings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-reader-'))
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2 })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'reader formatting')
      const writer = createV9DurableTranscriptWriter({ directory: storage.directory, sessionId: assignment.sessionId })
      const longConfirmed = JSON.stringify({ confirmed: true, reason: 'confirmed', attempts: Array.from({ length: 40 }, (_, i) => ({ i, oraclePassed: true })) }, null, 2)
      writer.recordTurn({
        assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'tools', entries: [
          { callId: 'c1', tool: 'race_burst', arguments: { principalId: 'bob', url: `${ORIGIN}/api/redeem?x=1`, method: 'post', count: 8 }, result: '{"ok":true}' },
          { callId: 'c2', tool: 'read_source', arguments: { path: 'src/orders.ts', startLine: 10, endLine: 40 }, result: 'lines' },
          { callId: 'c3', tool: 'grep_source', arguments: { query: 'tenantId', pathPrefix: 'src/' }, result: 'hits' },
          { callId: 'c4', tool: 'fork_branch', arguments: { reason: 'probe export path', directive: 'try bob' }, result: '{"forked":true}' },
          { callId: 'c5', tool: 'verify_chain', arguments: { terminalExchangeId: 'ex_9' }, result: '{"compiled":true,"verified":true,"findingId":"f1"}' },
          { callId: 'c6', tool: 'kovo_verify', arguments: { title: 'Cross-tenant order read', script: 'a\nb\nc' }, result: longConfirmed },
          { callId: 'c7', tool: 'verify_chain', arguments: {}, result: '{"ok":false,"errorCode":"NO_DRAFT"}', isError: true },
          { callId: 'c8', tool: 'http_send', arguments: { method: 'post', path: '/api/x', capabilityId: 'cap3', origin: ORIGIN }, result: '{"status":201}' },
          {
            callId: 'c9', tool: 'verify_finding', arguments: { exchangeIds: ['ex_1', 'ex_2'], oracle: 'tenancy_canary' },
            result: '{"verified":true,"findingId":"f2"}',
          },
          {
            callId: 'c10', tool: 'verify_finding', arguments: { scriptRunId: 'sr_4' },
            result: '{"verified":false,"failureCode":"kernel_rejected"}',
          },
        ],
      })
      await writer.close()
      const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
      const by = (id: string) => tools.find(t => t.id === id)!
      assert.equal(by('c1').argsPreview, 'race ×8 POST /api/redeem?x=1 [bob]')
      assert.equal(by('c2').argsPreview, 'src/orders.ts:10-40')
      assert.equal(by('c3').argsPreview, '"tenantId" in src/')
      assert.equal(by('c4').argsPreview, 'probe export path → try bob')
      assert.equal(by('c5').argsPreview, 'terminal=ex_9')
      assert.equal(by('c5').status, 'finding')
      assert.equal(by('c6').argsPreview, 'title="Cross-tenant order read" inline script (3 lines)')
      assert.equal(by('c6').status, 'finding', 'confirmed kovo_verify longer than the preview cap must still classify')
      assert.equal(by('c7').argsPreview, 'terminal=auto')
      assert.equal(by('c7').status, 'error')
      assert.equal(by('c8').argsPreview, 'POST /api/x [cap:cap3]')
      assert.equal(by('c8').status, 'ok')
      assert.equal(by('c9').argsPreview, 'exchanges=ex_1,ex_2 oracle=tenancy_canary')
      assert.equal(by('c9').status, 'finding', 'a kernel-confirmed verify_finding renders as a finding in the Workflow UI')
      assert.equal(by('c10').argsPreview, 'scriptRun=sr_4')
      assert.equal(by('c10').status, 'ok', 'a rejected verify_finding never renders as a finding')
    } finally {
      try { storage.close() } catch { /* ignore */ }
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
