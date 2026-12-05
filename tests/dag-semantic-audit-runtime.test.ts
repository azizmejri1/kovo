/**
 * Semantic-audit runtime ports: the discovery-layer audit drives the worker and the reasoning LLM only
 * through `core/ports/semantic-audit-runtime.ts`, so the runtime types must keep satisfying the ports and
 * the injected reasoning adapter must only ever see redacted prompts.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  LlmJudgeStreamOptions,
  LlmJudgeStreamRequest,
  LlmJudgeTextStream,
} from '../src/server/core/ports/llm-judge.ts'
import type {
  SemanticAuditLlmPort,
  SemanticAuditSastFinding,
  SemanticAuditWorkerBackend,
  SemanticAuditWorkerSession,
} from '../src/server/core/ports/semantic-audit-runtime.ts'
import {
  type ProjectSecuritySpec,
  type SemanticAuditContext,
  createReasoningLlmCall,
  generateVariantSweepQueries,
  scoreAndBuildSuspects,
} from '../src/server/discovery/audit/semantic-audit.ts'
import type {
  CodeAuditSuspectData,
  HostTier,
} from '../src/server/discovery/audit/semantic-audit-types.ts'
import type {
  CodeAuditSuspectData as RuntimeCodeAuditSuspectData,
  HostTier as RuntimeHostTier,
} from '../src/server/runtime/agent/agent-session.ts'
import type {
  SastFinding,
  WorkerBackend,
  WorkerSession,
} from '../src/server/runtime/sandbox/worker-backend.ts'

/** Compile-time parity: runtime implementations satisfy the narrow ports; shared payload types stay identical. */
type Assert<T extends true> = T
type Mutual<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
export type PortParity = [
  Assert<WorkerBackend extends SemanticAuditWorkerBackend ? true : false>,
  Assert<WorkerSession extends SemanticAuditWorkerSession ? true : false>,
  Assert<SastFinding extends SemanticAuditSastFinding ? true : false>,
  Assert<Mutual<HostTier, RuntimeHostTier>>,
  Assert<Mutual<CodeAuditSuspectData, RuntimeCodeAuditSuspectData>>,
]

const SECRET = 'sk-test-semantic-audit-port-0123456789'

function fakePort(
  chunks: string[],
  finalText = '',
): {
  port: SemanticAuditLlmPort
  calls: Array<{ request: LlmJudgeStreamRequest; options: LlmJudgeStreamOptions }>
} {
  const calls: Array<{ request: LlmJudgeStreamRequest; options: LlmJudgeStreamOptions }> = []
  const port: SemanticAuditLlmPort = {
    openReasoningStream(request, options): LlmJudgeTextStream {
      calls.push({ request, options })
      return {
        async *[Symbol.asyncIterator]() {
          for (const delta of chunks) yield { type: 'text_delta', delta }
        },
        result: async () => ({ content: finalText ? [{ type: 'text', text: finalText }] : [] }),
      }
    },
  }
  return { port, calls }
}

test('reasoning call redacts prompts before the injected port and assembles streamed text', async () => {
  const { port, calls } = fakePort(['  {"rules"', ': []}  '])
  const call = createReasoningLlmCall(port, {
    runId: 'run-sa-port',
    secrets: [{ value: SECRET, placeholder: '[REDACTED_API_KEY]' }],
  })
  const out = await call({ systemPrompt: `sys ${SECRET}`, userPrompt: `user ${SECRET}` })
  assert.equal(out, '{"rules": []}')
  assert.equal(calls.length, 1)
  const [{ request, options }] = calls
  assert.ok(
    !JSON.stringify(request).includes(SECRET),
    'raw secret must never reach the runtime adapter',
  )
  assert.equal(request.tools.length, 0)
  assert.equal(request.messages[0]?.role, 'user')
  assert.equal(options.runId, 'run-sa-port')
})

test('reasoning call falls back to final message text when no deltas stream', async () => {
  const { port } = fakePort([], ' final-only ')
  const out = await createReasoningLlmCall(port)({ systemPrompt: 's', userPrompt: 'u' })
  assert.equal(out, 'final-only')
})

function sweepCtx(overrides: Partial<SemanticAuditContext>): SemanticAuditContext {
  return {
    run: {
      id: 'run-sa-port',
      projectId: 'proj',
      goal: 'audit',
      goalRevision: 1,
      scopeRevision: 1,
      capabilityTier: 2,
      budgetUsd: 1,
      spentUsd: 0,
      budgetRequests: 10,
      spentRequests: 0,
    },
    approvedOrigins: ['https://api.example.test'],
    reposDir: '/repos',
    mountedRepos: ['acme/web'],
    backend: {
      openSession: () => Promise.reject(new Error('no worker in this test')),
    },
    signal: new AbortController().signal,
    ...overrides,
  }
}

const FINDING = {
  id: 'finding-sa-port-1',
  origin: 'https://api.example.test',
  title: 'SQL injection in order lookup',
  cwe: 'CWE-89',
  category: 'injection',
  severity: 'high' as const,
  status: 'confirmed' as const,
  codeLocations: [{ repo: 'acme/web', file: 'src/orders.ts', startLine: 12, endLine: 12 }],
}
const LOC = { repo: 'acme/web', file: 'src/orders.ts', startLine: 12, endLine: 12 }
const SNIPPET = 'const rows = await db.query("SELECT * FROM orders WHERE id = " + req.params.id)'

test('variant sweep routes LLM synthesis through the injected reasoning port; explicit llmCall wins', async () => {
  const { port, calls } = fakePort(['{"rules": []}'])
  const viaPort = await generateVariantSweepQueries(
    sweepCtx({ reasoningLlm: port }),
    FINDING,
    LOC,
    SNIPPET,
  )
  assert.equal(calls.length, 1)
  assert.ok(viaPort.queries.length >= 1, 'deterministic sibling query still emitted')

  let explicit = 0
  await generateVariantSweepQueries(
    sweepCtx({
      reasoningLlm: port,
      llmCall: async () => {
        explicit += 1
        return '{"rules": []}'
      },
    }),
    FINDING,
    LOC,
    SNIPPET,
  )
  assert.equal(explicit, 1)
  assert.equal(calls.length, 1, 'port is not opened when an explicit llmCall is injected')

  await generateVariantSweepQueries(sweepCtx({}), FINDING, LOC, SNIPPET)
  assert.equal(calls.length, 1, 'no reasoning port means deterministic-only synthesis')
})

const EMPTY_SPEC: ProjectSecuritySpec = {
  repo: 'acme/web',
  languages: ['typescript'],
  frameworks: [],
  ormLibraries: [],
  authLibraries: [],
  sources: [],
  authTenantGuards: [],
  sanitizers: [],
  sinks: [],
  businessInvariants: [],
  generatedAt: 0,
  usedLlm: false,
}
const DYNAMIC: SemanticAuditSastFinding = {
  engine: 'opengrep',
  ruleId: 'kovo.port.sql',
  severity: 'high',
  file: 'src/orders.ts',
  line: 12,
  message: 'dynamic query sink',
  maskedPreview: 'db.query(...)',
}

test('injected host tiers bias suspect priority; unlisted origins score as standard', () => {
  const score = (hostTiers?: Record<string, HostTier>) =>
    scoreAndBuildSuspects({
      repo: 'acme/web',
      approvedOrigins: ['https://api.example.test'],
      spec: EMPTY_SPEC,
      dynamicFindings: [DYNAMIC],
      backwardPaths: [],
      ...(hostTiers ? { hostTiers } : {}),
    })[0]?.priorityScore ?? -1
  const standard = score()
  assert.ok(standard > 0)
  assert.equal(score({ 'https://api.example.test': 'standard' }), standard)
  assert.equal(score({ 'https://api.example.test': 'crown_jewel' }), Math.min(100, standard + 10))
  assert.equal(
    score({ 'https://api.example.test': 'low_value_static' }),
    Math.max(0, standard - 20),
  )
})
