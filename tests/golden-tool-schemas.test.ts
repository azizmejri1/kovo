/**
 * Golden characterization suite for the worker/agent tool JSON-schema contracts.
 *
 * Calls the behavioral entry point (`buildWorkerTools`) with synthetic no-op handler stubs and
 * locks in, per registration variant:
 *   - the exact sorted list of registered tool names;
 *   - a normalized per-tool projection `{ replay, executionMode, required, properties: { key: type } }`.
 *
 * Complements `tests/agent-contract.test.ts` (registry <-> defineTool name drift) and
 * `tests/sys-contract-canary.test.ts` (record_coverage / kovo_verify deep contracts): this file
 * pins the parameter-schema surface of EVERY tool so any added/removed/renamed parameter,
 * changed `required` list, or property type change is an explicit, reviewed golden update.
 *
 * Hermetic: no network, Docker, LLM, or filesystem access (handlers are never executed).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildWorkerTools } from '../src/server/runtime/agent/agent-session.ts'
import type { SpecSubmissionToolOptions } from '../src/server/runtime/agent/agent-session.ts'
import type { WorkerToolHandlers } from '../src/server/runtime/agent/agent-prompts.ts'
import { AGENT_TOOL_NAMES, PARALLEL_READ_ONLY_TOOLS } from '../src/server/runtime/tools/agent-tool-registry.ts'

type JsonSchemaNode = {
  type?: string | string[]
  enum?: unknown[]
  anyOf?: unknown[]
  oneOf?: unknown[]
  items?: JsonSchemaNode
  properties?: Record<string, JsonSchemaNode>
  required?: string[]
  additionalProperties?: unknown
}

interface ToolProjection {
  replay: string
  executionMode: string
  required: string[]
  properties: Record<string, string>
}

const stub = async (): Promise<unknown> => ({ ok: true })

/** Every handler key that gates a `defineTool` registration in `buildWorkerTools`. */
const HANDLER_KEYS = [
  'spillOutput', 'read_repo_file', 'search_repo', 'read_evidence_slice',
  'request_http', 'request_http_batch', 'request_http_race', 'inspect_dns', 'inspect_tls',
  'browser_visit', 'browser_session', 'crawl_state_graph', 'derive_evidence', 'analyze_artifact',
  'run_sast_scan', 'run_offline_script', 'probe_surface', 'probe_differential', 'run_safe_templates',
  'probe_websocket', 'query_cves', 'load_skill', 'mint_canary', 'check_canary',
  'mint_second_order_canary', 'list_second_order_canaries', 'search_exchanges', 'get_exchange',
  'search_facts', 'read_peer_trace', 'expand_digest', 'query_endpoints', 'query_program_graph',
  'query_facts', 'query_findings', 'dispatch_investigations', 'record_fact', 'record_coverage',
  'propose_chain_finding', 'update_proposed_finding', 'verify_replay_spec', 'kovo_verify',
  'board_post', 'board_read', 'suggest_candidate_host', 'complete_intent',
] as const satisfies readonly (keyof WorkerToolHandlers)[]

function handlers(omit: readonly (typeof HANDLER_KEYS)[number][] = []): WorkerToolHandlers {
  const out: Record<string, unknown> = {}
  for (const key of HANDLER_KEYS) if (!omit.includes(key)) out[key] = stub
  return out as WorkerToolHandlers
}

function build(h: WorkerToolHandlers, spec?: SpecSubmissionToolOptions) {
  return buildWorkerTools(h, v => v, new AbortController().signal, 16_384, () => {}, spec)
}

const VARIANTS = {
  /** Sandbox repo explorer (`derive_evidence`) + `kovo_verify`: host repo tools and legacy verify suppressed. */
  sandboxKovoVerify: () => build(handlers()),
  /** Host repo explorer, no `kovo_verify`: legacy `verify_replay_spec` registered. */
  hostRepoLegacyVerify: () => build(handlers(['derive_evidence', 'kovo_verify'])),
  /** `kovo_verify` with explicit legacy opt-in: both verify paths registered. */
  kovoVerifyLegacyOptIn: () => build(handlers(), { allowLegacyReplaySpec: true }),
  /** No handlers, host dirs only: host-side repo/evidence readers still register. */
  hostDirsOnly: () => build({}, { reposDir: '/nonexistent-kovo-golden/repos', evidenceDir: '/nonexistent-kovo-golden/evidence' }),
  /** No handlers, no options: nothing registers. */
  empty: () => build({}),
} as const

function typeOf(node: JsonSchemaNode | undefined): string {
  if (!node || typeof node !== 'object') return 'invalid'
  if (Array.isArray(node.enum)) return 'enum'
  if (Array.isArray(node.anyOf)) return 'anyOf'
  if (Array.isArray(node.oneOf)) return 'oneOf'
  if (node.type === 'array') return `array<${typeOf(node.items)}>`
  if (typeof node.type === 'string') return node.type
  if (Array.isArray(node.type)) return node.type.join('|')
  return 'unknown'
}

function project(tool: { replay?: unknown; executionMode?: unknown; parameters: unknown }): ToolProjection {
  const schema = tool.parameters as JsonSchemaNode
  const props = schema.properties ?? {}
  return {
    replay: String(tool.replay),
    executionMode: String(tool.executionMode),
    required: [...(schema.required ?? [])].sort(),
    properties: Object.fromEntries(Object.keys(props).sort().map(key => [key, typeOf(props[key])])),
  }
}

const GOLDEN_NAMES: Record<keyof typeof VARIANTS, readonly string[]> = {
  sandboxKovoVerify: [
    'analyze_artifact', 'board_post', 'board_read', 'browser_session', 'browser_visit', 'check_canary',
    'complete_intent', 'crawl_state_graph', 'derive_evidence', 'dispatch_investigations', 'expand_digest',
    'get_exchange', 'inspect_dns', 'inspect_tls', 'kovo_verify', 'list_second_order_canaries', 'load_skill',
    'mint_canary', 'mint_second_order_canary', 'probe_differential', 'probe_surface', 'probe_websocket',
    'propose_chain_finding', 'query_cves', 'query_endpoints', 'query_facts', 'query_findings',
    'query_program_graph', 'read_evidence_slice', 'read_peer_trace', 'record_coverage', 'record_fact',
    'request_http', 'request_http_batch', 'request_http_race', 'run_offline_script', 'run_safe_templates',
    'run_sast_scan', 'search_exchanges', 'search_facts', 'suggest_candidate_host', 'update_proposed_finding',
  ],
  hostRepoLegacyVerify: [
    'analyze_artifact', 'board_post', 'board_read', 'browser_session', 'browser_visit', 'check_canary',
    'complete_intent', 'crawl_state_graph', 'dispatch_investigations', 'expand_digest', 'get_exchange',
    'inspect_dns', 'inspect_tls', 'list_second_order_canaries', 'load_skill', 'mint_canary',
    'mint_second_order_canary', 'probe_differential', 'probe_surface', 'probe_websocket',
    'propose_chain_finding', 'query_cves', 'query_endpoints', 'query_facts', 'query_findings',
    'query_program_graph', 'read_evidence_slice', 'read_peer_trace', 'read_repo_file', 'record_coverage',
    'record_fact', 'request_http', 'request_http_batch', 'request_http_race', 'run_offline_script',
    'run_safe_templates', 'run_sast_scan', 'search_exchanges', 'search_facts', 'search_repo',
    'suggest_candidate_host', 'update_proposed_finding', 'verify_replay_spec',
  ],
  kovoVerifyLegacyOptIn: [
    'analyze_artifact', 'board_post', 'board_read', 'browser_session', 'browser_visit', 'check_canary',
    'complete_intent', 'crawl_state_graph', 'derive_evidence', 'dispatch_investigations', 'expand_digest',
    'get_exchange', 'inspect_dns', 'inspect_tls', 'kovo_verify', 'list_second_order_canaries', 'load_skill',
    'mint_canary', 'mint_second_order_canary', 'probe_differential', 'probe_surface', 'probe_websocket',
    'propose_chain_finding', 'query_cves', 'query_endpoints', 'query_facts', 'query_findings',
    'query_program_graph', 'read_evidence_slice', 'read_peer_trace', 'record_coverage', 'record_fact',
    'request_http', 'request_http_batch', 'request_http_race', 'run_offline_script', 'run_safe_templates',
    'run_sast_scan', 'search_exchanges', 'search_facts', 'suggest_candidate_host', 'update_proposed_finding',
    'verify_replay_spec',
  ],
  hostDirsOnly: [
    'read_evidence_slice', 'read_repo_file', 'search_repo',
  ],
  empty: [],
}

/** Normalized per-tool schema projection across the union of all variants (one entry per tool name). */
const GOLDEN_SCHEMAS: Record<string, ToolProjection> = {
  analyze_artifact: {
    replay: 'safe', executionMode: 'sequential',
    required: ['tool'],
    properties: {
      a: 'array<string>', aaaa: 'array<string>', cnames: 'array<string>', controlFile: 'string',
      file: 'string', headers: 'object', hostname: 'string', nxdomain: 'boolean', packageJson: 'string',
      probeFile: 'string', status: 'integer', text: 'string', tool: 'enum', url: 'string',
    },
  },
  board_post: {
    replay: 'safe', executionMode: 'sequential',
    required: ['body'],
    properties: {
      body: 'string', kind: 'enum', mentions: 'array<string>', refExchangeIds: 'array<string>',
      refFactIds: 'array<string>', refFindingIds: 'array<string>', refStepId: 'string', replyToSeq: 'integer',
    },
  },
  board_read: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: { authorHandle: 'string', kind: 'enum', limit: 'integer', sinceSeq: 'integer' },
  },
  browser_session: {
    replay: 'safe', executionMode: 'sequential',
    required: ['steps'],
    properties: { steps: 'array<object>' },
  },
  browser_visit: {
    replay: 'safe', executionMode: 'sequential',
    required: ['origin', 'pathAndQuery'],
    properties: {
      actions: 'array<object>', domCheck: 'enum', enableSinkHook: 'boolean', origin: 'string',
      pathAndQuery: 'string', persona: 'string', session: 'string', waitAfterLoadMs: 'integer',
      waitForSelector: 'string',
    },
  },
  check_canary: {
    replay: 'safe', executionMode: 'sequential',
    required: ['token'],
    properties: { token: 'string' },
  },
  complete_intent: {
    replay: 'safe', executionMode: 'sequential',
    required: ['status', 'summary'],
    properties: { nextRecommendations: 'array<string>', status: 'enum', summary: 'string' },
  },
  crawl_state_graph: {
    replay: 'safe', executionMode: 'sequential',
    required: ['origin'],
    properties: { maxDepth: 'integer', maxPages: 'integer', origin: 'string', personas: 'array<string>' },
  },
  derive_evidence: {
    replay: 'safe', executionMode: 'parallel',
    required: ['command'],
    properties: { command: 'string', outputs: 'array<string>', timeoutMs: 'integer' },
  },
  dispatch_investigations: {
    replay: 'safe', executionMode: 'sequential',
    required: ['steps'],
    properties: { maxSteps: 'integer', steps: 'array<object>' },
  },
  expand_digest: {
    replay: 'safe', executionMode: 'parallel',
    required: ['digestId'],
    properties: { digestId: 'string' },
  },
  get_exchange: {
    replay: 'safe', executionMode: 'parallel',
    required: ['exchangeId'],
    properties: { exchangeId: 'string', includeBody: 'boolean' },
  },
  inspect_dns: {
    replay: 'safe', executionMode: 'sequential',
    required: ['origin'],
    properties: { origin: 'string' },
  },
  inspect_tls: {
    replay: 'safe', executionMode: 'sequential',
    required: ['origin'],
    properties: { origin: 'string' },
  },
  kovo_verify: {
    replay: 'unsafe', executionMode: 'sequential',
    required: [],
    properties: {
      code: 'string', runtime: 'enum', script: 'string', scriptPath: 'string', source: 'string',
      timeoutMs: 'integer', title: 'string',
    },
  },
  list_second_order_canaries: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: { status: 'enum' },
  },
  load_skill: {
    replay: 'safe', executionMode: 'parallel',
    required: ['name'],
    properties: { name: 'string' },
  },
  mint_canary: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['purpose'],
    properties: { purpose: 'string' },
  },
  mint_second_order_canary: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['injectedEndpoint', 'injectedOrigin', 'injectedParam'],
    properties: {
      injectedEndpoint: 'string', injectedOrigin: 'string', injectedParam: 'string',
      injectedPersona: 'string',
    },
  },
  probe_differential: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['origin', 'pathAndQuery', 'probeClass'],
    properties: {
      baselineValue: 'string', body: 'object', candidateFields: 'array<string>', csrfBind: 'anyOf',
      delayMs: 'integer', dialect: 'enum', graphqlQuery: 'string', headers: 'object', maxRequests: 'integer',
      method: 'enum', origin: 'string', otherPersona: 'string', paramLocation: 'enum', paramName: 'string',
      pathAndQuery: 'string', persona: 'string', probeClass: 'enum', resourceIds: 'array<string>',
      session: 'string', ssrfParams: 'array<string>', xmlTemplate: 'string',
    },
  },
  probe_surface: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['mode', 'origin'],
    properties: {
      basePath: 'string', candidates: 'array<string>', maxRequests: 'integer', methods: 'array<enum>',
      mode: 'enum', origin: 'string', paramLocation: 'enum', persona: 'string', wordlist: 'enum',
      wordlists: 'array<enum>',
    },
  },
  probe_websocket: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['origin', 'pathAndQuery'],
    properties: {
      maxFrames: 'integer', messages: 'array<string>', origin: 'string', pathAndQuery: 'string',
      persona: 'string', spoofOrigin: 'string', subprotocols: 'array<string>', timeoutMs: 'integer',
    },
  },
  propose_chain_finding: {
    replay: 'safe', executionMode: 'sequential',
    required: ['confidenceRationale', 'counterevidence', 'replaySpec'],
    properties: {
      chainFactIds: 'array<string>', codeLocations: 'array<object>', confidenceRationale: 'string',
      counterevidence: 'string', exchangeIds: 'array<string>', replaySpec: 'object',
      severityChangeConditions: 'string', verifyNow: 'boolean',
    },
  },
  query_cves: {
    replay: 'safe', executionMode: 'parallel',
    required: ['ecosystem', 'package'],
    properties: { ecosystem: 'string', package: 'string', version: 'string' },
  },
  query_endpoints: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: {
      cursor: 'string', hasSink: 'boolean', limit: 'integer', missingAuthGuard: 'boolean',
      pathPrefix: 'string', roleExclusive: 'boolean', uncoveredOnly: 'boolean',
      untestedSemanticOnly: 'boolean',
    },
  },
  query_facts: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: {
      cursor: 'string', kind: 'string', limit: 'integer', origin: 'string', persona: 'string',
      search: 'string', sinceRound: 'integer',
    },
  },
  query_findings: {
    replay: 'safe', executionMode: 'parallel',
    required: ['status'],
    properties: { limit: 'integer', status: 'enum' },
  },
  query_program_graph: {
    replay: 'safe', executionMode: 'parallel',
    required: ['kind'],
    properties: { kind: 'enum', limit: 'integer', routeOrFile: 'string' },
  },
  read_evidence_slice: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: { artifactId: 'string', limit: 'integer', offset: 'integer', path: 'string' },
  },
  read_peer_trace: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: { assignmentId: 'string', limit: 'integer' },
  },
  read_repo_file: {
    replay: 'safe', executionMode: 'parallel',
    required: ['path'],
    properties: { endLine: 'integer', path: 'string', startLine: 'integer' },
  },
  record_coverage: {
    replay: 'safe', executionMode: 'sequential',
    required: ['category', 'origin', 'status', 'summary'],
    properties: {
      branchKey: 'string', category: 'enum', enforcingControl: 'string', exchangeIds: 'array<string>',
      hypothesisClass: 'string', linkedFindingId: 'string', origin: 'string',
      preconditionCapIds: 'array<string>', proofGapReason: 'string', route: 'string', status: 'enum',
      summary: 'string',
    },
  },
  record_fact: {
    replay: 'safe', executionMode: 'sequential',
    required: ['kind', 'origin', 'summary'],
    properties: {
      data: 'object', evidenceIds: 'array<string>', exchangeIds: 'array<string>', kind: 'enum',
      origin: 'string', sourceOrigins: 'array<string>', summary: 'string',
    },
  },
  request_http: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['method', 'origin', 'pathAndQuery'],
    properties: {
      authMutation: 'anyOf', body: 'unknown', csrfBind: 'anyOf', followRedirects: 'boolean',
      headers: 'object', jsonBody: 'unknown', method: 'enum', multipartParts: 'array<object>',
      origin: 'string', pathAndQuery: 'string', persona: 'string', rationale: 'string', session: 'string',
      textBody: 'string', traceId: 'string',
    },
  },
  request_http_batch: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['requests'],
    properties: { rationale: 'string', requests: 'array<object>' },
  },
  request_http_race: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['requests'],
    properties: { rationale: 'string', requests: 'array<object>' },
  },
  run_offline_script: {
    replay: 'safe', executionMode: 'sequential',
    required: ['code', 'runtime'],
    properties: { code: 'string', runtime: 'enum', timeoutMs: 'integer' },
  },
  run_safe_templates: {
    replay: 'unsafe', executionMode: 'sequential',
    required: ['origin'],
    properties: {
      maxTemplates: 'integer', origin: 'string', persona: 'string', techTags: 'array<string>',
      templateIds: 'array<string>',
    },
  },
  run_sast_scan: {
    replay: 'safe', executionMode: 'sequential',
    required: ['engines', 'repo'],
    properties: {
      engines: 'array<enum>', paths: 'array<string>', repo: 'string', ruleFilter: 'string',
      timeoutMs: 'integer',
    },
  },
  search_exchanges: {
    replay: 'safe', executionMode: 'parallel',
    required: ['query'],
    properties: { limit: 'integer', origin: 'string', query: 'string', status: 'integer' },
  },
  search_facts: {
    replay: 'safe', executionMode: 'parallel',
    required: [],
    properties: { kind: 'enum', limit: 'integer', origin: 'string', query: 'string' },
  },
  search_repo: {
    replay: 'safe', executionMode: 'parallel',
    required: ['query'],
    properties: {
      caseSensitive: 'boolean', maxMatches: 'integer', pathPrefix: 'string', query: 'string',
      regex: 'boolean',
    },
  },
  suggest_candidate_host: {
    replay: 'safe', executionMode: 'sequential',
    required: ['origin', 'source'],
    properties: { origin: 'string', source: 'string', thirdParty: 'boolean' },
  },
  update_proposed_finding: {
    replay: 'safe', executionMode: 'sequential',
    required: ['findingId'],
    properties: {
      codeLocations: 'array<object>', confidenceRationale: 'string', counterevidence: 'string',
      findingId: 'string', replaySpec: 'object', severity: 'enum', severityChangeConditions: 'string',
      summary: 'string', title: 'string', verifyNow: 'boolean',
    },
  },
  verify_replay_spec: {
    replay: 'safe', executionMode: 'sequential',
    required: [],
    properties: { findingId: 'string', replaySpec: 'object', replaySpecId: 'string', spec: 'object' },
  },
}

function namesOf(tools: ReadonlyArray<{ name: string }>): string[] {
  return tools.map(tool => tool.name).sort()
}

test('golden: registered tool names per registration variant', () => {
  for (const [variant, factory] of Object.entries(VARIANTS) as Array<[keyof typeof VARIANTS, () => ReturnType<typeof build>]>) {
    assert.deepEqual(namesOf(factory()), [...GOLDEN_NAMES[variant]], `tool names drifted for variant ${variant}`)
  }
})

test('golden: per-tool schema projection (replay, executionMode, required, top-level property types)', () => {
  const seen = new Map<string, ToolProjection>()
  for (const [variant, factory] of Object.entries(VARIANTS)) {
    for (const tool of factory()) {
      const projection = project(tool)
      const prior = seen.get(tool.name)
      // A tool's parameter contract must not depend on which sibling handlers are registered.
      if (prior) assert.deepEqual(projection, prior, `${tool.name} schema differs in variant ${variant}`)
      seen.set(tool.name, projection)
    }
  }
  assert.deepEqual(Object.fromEntries([...seen.entries()].sort(([a], [b]) => a.localeCompare(b))), GOLDEN_SCHEMAS)
})

test('invariant: union of variants covers exactly AGENT_TOOL_REGISTRY', () => {
  const union = new Set<string>()
  for (const factory of Object.values(VARIANTS)) for (const tool of factory()) union.add(tool.name)
  assert.deepEqual([...union].sort(), [...AGENT_TOOL_NAMES].sort())
  assert.deepEqual(Object.keys(GOLDEN_SCHEMAS).sort(), [...AGENT_TOOL_NAMES].sort())
})

test('invariant: unique names, well-formed object schemas, required keys exist, closed objects', () => {
  for (const [variant, factory] of Object.entries(VARIANTS)) {
    const tools = factory()
    const names = tools.map(tool => tool.name)
    assert.equal(new Set(names).size, names.length, `duplicate tool names in variant ${variant}`)
    for (const tool of tools) {
      const schema = tool.parameters as JsonSchemaNode
      assert.equal(schema.type, 'object', `${tool.name} parameters must be an object schema`)
      assert.equal(schema.additionalProperties, false, `${tool.name} parameters must reject unknown keys`)
      assert.ok(schema.properties && typeof schema.properties === 'object', `${tool.name} must declare properties`)
      for (const key of schema.required ?? []) {
        assert.ok(Object.hasOwn(schema.properties, key), `${tool.name} requires undeclared property ${key}`)
      }
      assert.equal(typeof tool.description, 'string')
      assert.ok(tool.description.trim().length > 0, `${tool.name} must carry a description`)
      assert.equal(typeof tool.execute, 'function')
    }
  }
})

test('invariant: parameter schemas are JSON-serializable and round-trip unchanged', () => {
  for (const tool of VARIANTS.kovoVerifyLegacyOptIn().concat(VARIANTS.hostRepoLegacyVerify())) {
    const serialized = JSON.stringify(tool.parameters)
    assert.equal(typeof serialized, 'string', `${tool.name} schema must serialize`)
    assert.deepEqual(JSON.parse(serialized), tool.parameters, `${tool.name} schema must round-trip via JSON`)
  }
})

test('invariant: executionMode is parallel exactly for PARALLEL_READ_ONLY_TOOLS', () => {
  for (const tool of VARIANTS.kovoVerifyLegacyOptIn().concat(VARIANTS.hostDirsOnly())) {
    const expected = PARALLEL_READ_ONLY_TOOLS.has(tool.name) ? 'parallel' : 'sequential'
    assert.equal(tool.executionMode, expected, `${tool.name} executionMode must derive from the registry`)
  }
})
