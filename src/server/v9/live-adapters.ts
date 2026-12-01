/**
 * V9-B2 Live Host Adapters — connects the Option 7 v9 engine to Kovo's real production services:
 * `providerPool` (LLM fallback ladder + prompt_cache_key + spend/budget/timeout caps),
 * `RequestBroker` (scoped HTTP egress + live persona credential injection, zero raw `fetch()`),
 * white-box mounted repo resolution (`projectReposDir` + `listMountedRepos`),
 * real confirmation-kernel verification (`compileTraceToKovoVerifyScript` + `runAgentScriptProof`
 * and `runFloorRecipe` + `applyTier1Gate`), and native `Store` persistence + terminal run closure.
 */
import { createHash, randomUUID } from 'node:crypto'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { JsonObject, Message, Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, unknown } from '@earendil-works/pi-schema'
import type { Finding, HttpMethod } from '../../domain.ts'
import type { PersonaAuthManager, PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas, type ResolvedPersona } from '../boundary/custody/vault.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import type { RoleName } from '../oracle-invariants.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../persona-privilege.ts'
import { providerOptionsFor } from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { recordProfileFailure, recordProfileSuccess, resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, providerPool } from '../runtime/llm/provider.ts'
import type { VerifyScriptRequest, VerifyScriptResult, WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../store.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { applyTier1Gate } from '../verify/floor/floor-recipe-engine.ts'
import { brokerFloorRecipeDeps, floorRecipe, runFloorRecipe, type AccessBoundaryArgs, type FloorActor } from '../verify/floor/floor-recipes.ts'
import { agentProofAttribution, serializeCompositeProofReceiptRow } from '../verify/inline/exec-verify.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../verify/rpc/verify-rpc.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof } from '../verify/script/agent-script-proof.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import type { SecurityInvariant } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import type { ContextMessage } from './context-fork.ts'
import type {
  EngineHttpRequest, EngineHttpResponse, InvestigatorAction, Option7HttpTransport,
  Option7RunResult, Option7TurnDriver, Option7TurnRequest, Option7Verifier,
} from './option7-coordinator.ts'
import type { GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { V9Option7ExecutionSeam } from './index.ts'

export type V9TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

export interface V9LiveMetrics {
  probesSent: number; costUsd: number; tokens: number
  confirmedPersisted: number; startedAt: number; terminationReason: V9TerminationReason
}

export interface V9LiveSeamHost {
  readonly storage: Store; readonly broker: RequestBroker; readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker; readonly backend?: WorkerBackend; readonly maxDurationMs: number
  readonly profiles: readonly ResolvedModelProfile[]; readonly signal: AbortSignal
  readonly permitted: (run: Run, origin: string) => boolean
}

const VALID_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const ZERO_USAGE = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }
const SDK_DIR = resolve(fileURLToPath(new URL('../../../worker/kovo_verify', import.meta.url)))

const OPTION7_PI_TOOLS: Tool[] = [
  { name: 'http_send', description: 'Send one scoped HTTP probe as an approved principal or minted capability.', parameters: obj({ principalId: str(), origin: str(), method: str(), path: str(), headers: opt(map(str())), query: opt(map(str())), body: opt(str()), capabilityId: opt(str()) }) },
  { name: 'race_burst', description: 'Send a synchronized concurrent HTTP burst against one target URL.', parameters: obj({ principalId: str(), url: str(), method: opt(str()), headers: opt(map(str())), body: opt(str()), count: opt(num()), duplicateKeyEntries: opt(arr(arr(unknown()))) }) },
  { name: 'fork_branch', description: 'Fork the current context prefix to explore a focused verification branch.', parameters: obj({ reason: str(), directive: opt(str()) }) },
  { name: 'verify_chain', description: 'Compile recorded exchanges and validate the candidate chain through the confirmation kernel.', parameters: obj({ terminalExchangeId: opt(str()) }) },
  { name: 'complete', description: 'Finish the current asset or branch verification sweep.', parameters: obj({ summary: opt(str()) }) },
]

const normalizeMethod = (raw?: string): HttpMethod => { const u = (raw ?? 'GET').trim().toUpperCase(); return (VALID_METHODS.has(u) ? u : 'GET') as HttpMethod }
const mapRoleName = (p: ResolvedPersona): RoleName => (p.privilege === 'owner' || p.privilege === 'admin' || p.privilege === 'viewer' ? p.privilege : 'member')

function tryJson(raw?: string): unknown {
  const t = raw?.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try { return JSON.parse(t) } catch { return undefined }
}

function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const base = path.startsWith('/') ? path : `/${path}`
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local')
  for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v))
  return `${u.pathname}${u.search}`
}

function effectiveDurationMs(run: Run, fallbackMaxMs: number): number {
  const cap = Number((run as { maxDurationMs?: number }).maxDurationMs)
  return Number.isFinite(cap) && cap > 0 ? cap : (Number.isFinite(fallbackMaxMs) && fallbackMaxMs > 0 ? fallbackMaxMs : 30 * 60_000)
}

function stripNamedSecrets(text: string, secrets: readonly NamedSecret[]): string {
  let out = text
  for (const s of secrets) if (s.value.length >= 6 && out.includes(s.value)) out = out.split(s.value).join(s.placeholder)
  return out
}

function checkRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): V9TerminationReason | null {
  if (host.signal.aborted) return (metrics.terminationReason = 'aborted')
  if (Date.now() >= deadlineMs) return (metrics.terminationReason = 'timed_out')
  if (host.storage.checkBudgetExceeded(runId)) return (metrics.terminationReason = 'budget_exhausted')
  return null
}

function assertRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): void {
  const reason = checkRunLimit(host, runId, metrics, deadlineMs)
  if (reason === 'budget_exhausted') throw new BudgetExceededError('Run spend or request budget exceeded.')
  if (reason === 'timed_out') throw new Error('Run duration limit reached.')
  if (reason === 'aborted') throw new Error('Run aborted.')
}

/** Resolve the mounted white-box repository directory for a project, if present. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try { const dir = projectReposDir(storage.directory, projectId); return listMountedRepos(dir).length > 0 ? dir : null } catch { return null }
}

function extractOpenApiSpecRoutes(storage: Store, run: Run, approvedOrigins: readonly string[]): GridRoute[] {
  const out: GridRoute[] = []
  let specs: ReturnType<Store['listProjectSpecsFull']> = []
  try { specs = storage.listProjectSpecsFull(run.projectId) } catch { return out }
  for (const spec of specs) {
    const parsed = tryJson(spec.content)
    const paths = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as { paths?: unknown }).paths : null
    const origin = (spec.origin && approvedOrigins.includes(spec.origin) ? spec.origin : approvedOrigins[0])?.toLowerCase()
    if (!origin || !paths || typeof paths !== 'object' || Array.isArray(paths)) continue
    for (const [pathTemplate, ops] of Object.entries(paths as Record<string, unknown>)) {
      if (!pathTemplate.startsWith('/') || !ops || typeof ops !== 'object' || Array.isArray(ops)) continue
      for (const verb of Object.keys(ops as Record<string, unknown>)) {
        const method = verb.toUpperCase()
        if (VALID_METHODS.has(method)) out.push({ routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true })
      }
    }
  }
  return out
}

/** Seed ProxyGrid routes from discovered storage endpoints, OpenAPI specs, and approved origins. */
export function bootstrapV9Routes(storage: Store, run: Run): GridRoute[] {
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const seen = new Set<string>()
  const routes: GridRoute[] = []
  const add = (r: GridRoute): void => { if (!seen.has(r.routeKey)) { seen.add(r.routeKey); routes.push(r) } }
  for (const ep of storage.listEndpoints(run.id, { limit: 400 })) {
    const origin = ep.origin.toLowerCase(), method = ep.method.toUpperCase()
    add({ routeKey: `${origin} ${method} ${ep.pathTemplate}`, origin, method, pathTemplate: ep.pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true })
  }
  for (const r of extractOpenApiSpecRoutes(storage, run, approvedOrigins)) add(r)
  const covered = new Set(routes.map(r => r.origin))
  for (const rawOrigin of approvedOrigins) {
    const origin = rawOrigin.toLowerCase()
    if (!covered.has(origin)) add({ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true })
  }
  return routes
}

function mapPrivilegeTier(p: ResolvedPersona): GridPrincipal['privilegeTier'] {
  if (p.privilege === 'admin' || p.privilege === 'owner') return 'high'
  return classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef }).elevated ? 'high' : 'low'
}

function bootstrapV9Personas(host: V9LiveSeamHost, run: Run, assignmentId: string): {
  personas: Map<string, ResolvedPersona>; principals: GridPrincipal[]; scopePolicy: PrincipalScopePolicy
  secrets: NamedSecret[]; disposeClones: () => void
} {
  const resolved = resolveRunPersonas(host.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
  custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>(
    [...resolved.entries()].map(([handle, persona]) => {
      let usedUnscoped = false
      const cloned = cloneWorkerPersona(
        persona, assignmentId,
        (h, wid) => {
          const scoped = host.personaAuth.cloneSession(h, wid, run.id)
          if (scoped) return scoped
          const fb = host.personaAuth.cloneSession(h, wid)
          if (fb && !fb.runId) { usedUnscoped = true; return fb }
          fb?.dispose(); return null
        },
        h => host.personaAuth.sessions.session(h, run.id) ?? (usedUnscoped ? host.personaAuth.sessions.session(h) : null),
        run.id,
      )
      if (!cloned) return [handle, persona] as const
      clones.push(cloned.clone)
      return [handle, cloned.persona] as const
    }),
  )
  const principals: GridPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    return { id: p.handle, tenantId: p.tenantRef?.trim() || 'unresolved', role: p.roleLabel?.trim() || p.privilege || 'member', privilegeTier: mapPrivilegeTier(p), authState: cls.revokedStale ? 'revoked' : 'active', multiTenant: cls.multiTenant }
  })
  if (principals.length === 0) principals.push({ id: 'anonymous', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false })
  const attackerIds = principals.filter(p => p.privilegeTier !== 'high' && !p.multiTenant).map(p => p.id)
  const allowedPrincipalIds = attackerIds.length > 0 ? attackerIds : principals.map(p => p.id)
  return {
    personas, principals,
    scopePolicy: { allowedPrincipalIds, policyName: 'v9-live-run-scope', stage: 'option7' },
    secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody),
    disposeClones: () => { for (const c of clones) c.dispose() },
  }
}

function buildV9Grant(host: V9LiveSeamHost, run: Run, assignmentId: string, personas: Map<string, ResolvedPersona>, secrets: NamedSecret[]): Grant {
  const project = host.storage.project(run.projectId)
  const allowLocalLab = project.environment === 'local-lab'
  const permittedAtAdmission = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  const readMaxRps = (): number => { try { return host.storage.run(run.id)?.maxRpsPerOrigin ?? run.maxRpsPerOrigin } catch { return run.maxRpsPerOrigin } }
  return {
    tier: run.capabilityTier, tenantId: project.tenantId,
    get maxRpsPerOrigin() { return readMaxRps() }, getMaxRpsPerOrigin: readMaxRps,
    allowLocalLab, personas, secrets,
    ...(project.sandboxWriteAllowlist?.length ? { sandboxWriteAllowlist: project.sandboxWriteAllowlist } : {}),
    storage: host.storage, canaryBroker: host.canaryBroker, scopeRevision: run.scopeRevision,
    scopePolicy: host.storage.scopePolicy(run), approvalPolicy: run.approvalPolicy,
    approvalLeases: (o, m, p, ph) => allowLocalLab ? false : host.storage.approvalLeaseAuthorizer(run.id)(o, m, p, ph),
    mintCanary: (purpose, origin) => { const m = host.canaryBroker.mintCanary(run.id, purpose, origin, { storage: host.storage, assignmentId }); return { httpUrl: m.httpUrl, url: m.url } },
    canRead: origin => {
      if (host.signal.aborted) return false
      try { const f = host.storage.run(run.id); return f.status === 'running' && permittedAtAdmission.has(origin) && host.permitted(f, origin) } catch { return false }
    },
    isStateChangeApproved: origin => {
      if (host.signal.aborted) return false
      try {
        const f = host.storage.run(run.id)
        return f.status === 'running' && allowLocalLab && process.env.KOVO_ALLOW_LOCAL_LAB === '1'
          && f.capabilityTier >= 3 && (f.approvalPolicy ?? 'auto_review') !== 'strict'
          && permittedAtAdmission.has(origin) && host.permitted(f, origin)
      } catch { return false }
    },
    audit: (action, target, status) => {
      try { host.storage.event(run.id, `broker.${action}`, `v9 broker ${action}: ${target.slice(0, 180)}`, { assignmentId, ...(status !== undefined ? { status } : {}) }) } catch { /* ignore */ }
    },
  }
}

function createV9BrokerTransport(
  host: V9LiveSeamHost, run: Run, assignmentId: string, grant: Grant, secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics, recordedExchanges: RecordedRequestExchange[], deadlineMs: number,
): Option7HttpTransport {
  return async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    assertRunLimit(host, run.id, metrics, deadlineMs)
    const method = normalizeMethod(req.method), pathAndQuery = buildPathAndQuery(req.path, req.query)
    const usePersona = Boolean(req.principalId && !req.capabilityId && grant.personas?.has(req.principalId))
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase()
      if (!usePersona || (lower !== 'authorization' && lower !== 'proxy-authorization' && lower !== 'cookie')) headers[k] = v
    }
    let rawCapture: { body: string; headers: Record<string, string> } | null = null
    const brokerReq: BrokerHttpRequest = {
      origin: req.origin, method, pathAndQuery, headers, ...(req.body !== undefined ? { body: req.body } : {}),
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      runId: run.id, assignmentId, scopeRevision: run.scopeRevision, secrets, onRawResponse: raw => { rawCapture = raw },
    }
    const res: BrokerExchangeResult = await host.broker.executeHttp(brokerReq, grant, host.signal)
    metrics.probesSent += 1
    const saved = host.storage.recordExchange({
      runId: run.id, assignmentId, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin,
      redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery,
      personaHandle: res.personaHandle ?? req.principalId ?? null, status: res.status, mediaType: res.mediaType,
      reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets,
    })
    const cap = rawCapture as { body: string; headers: Record<string, string> } | null
    const traceBody = cap?.body ?? res.body, traceHeaders = cap?.headers ?? res.respHeaders
    const reqJson = tryJson(req.body), respJson = tryJson(traceBody)
    const mergedReqHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(res.reqHeaders)) mergedReqHeaders[k.toLowerCase()] = v
    for (const [k, v] of Object.entries(req.headers)) mergedReqHeaders[k.toLowerCase()] = v
    recordedExchanges.push({
      exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery,
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}), requestHeaders: mergedReqHeaders,
      ...(req.body !== undefined ? { requestBody: req.body } : {}), ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      status: res.status, mediaType: res.mediaType, responseHeaders: traceHeaders, responseBody: traceBody,
      ...(respJson !== undefined ? { responseJson: respJson } : {}), timestampMs: Date.now(),
    })
    return {
      status: res.status, exchangeId: saved.id, headers: traceHeaders, bodyText: stripNamedSecrets(traceBody, secrets), durationMs: res.durationMs,
      stateMutated: MUTATION_METHODS.has(method) && res.status >= 200 && res.status < 300,
    }
  }
}

function toPiMessages(messages: readonly ContextMessage[], model: { api: string; provider: string; id: string }): { systemPrompt: string; piMessages: Message[] } {
  const systemPrompt = messages.find(m => m.role === 'system')?.content ?? ''
  const piMessages: Message[] = []
  const callNames = new Map<string, string>()
  const now = Date.now()
  type ApiT = Extract<Message, { role: 'assistant' }>['api']
  for (const msg of messages) {
    if (msg.role === 'system') continue
    if (msg.role === 'user') { piMessages.push({ role: 'user', content: msg.content, timestamp: now }); continue }
    if (msg.role === 'assistant') {
      const parsed = tryJson(msg.content) as { tool?: unknown; arguments?: unknown } | null
      const callId = msg.name ?? `call_${piMessages.length + 1}`
      if (parsed && typeof parsed.tool === 'string') {
        callNames.set(callId, parsed.tool)
        const args = (parsed.arguments && typeof parsed.arguments === 'object' && !Array.isArray(parsed.arguments) ? parsed.arguments : {}) as JsonObject
        piMessages.push({ role: 'assistant', content: [{ type: 'toolCall', id: callId, name: parsed.tool, arguments: args }], api: model.api as ApiT, provider: model.provider, model: model.id, usage: ZERO_USAGE, stopReason: 'toolUse', timestamp: now })
      } else {
        piMessages.push({ role: 'assistant', content: [{ type: 'text', text: msg.content }], api: model.api as ApiT, provider: model.provider, model: model.id, usage: ZERO_USAGE, stopReason: 'stop', timestamp: now })
      }
      continue
    }
    const callId = msg.name ?? `call_${piMessages.length}`
    piMessages.push({ role: 'toolResult', toolCallId: callId, toolName: callNames.get(callId) ?? 'http_send', content: [{ type: 'text', text: msg.content }], isError: false, timestamp: now })
  }
  return { systemPrompt, piMessages }
}

function createV9TurnDriver(
  host: V9LiveSeamHost, run: Run, pool: readonly ResolvedModelProfile[], secrets: readonly NamedSecret[], metrics: V9LiveMetrics, deadlineMs: number,
): Option7TurnDriver {
  const { models, model } = providerPool(pool, 'v9-option7', providerOptionsFor(run.id, 'tactical', 'worker', {
    profile: pool[0]!, signal: host.signal, secrets, maxCalls: 240,
    beforeCall: () => assertRunLimit(host, run.id, metrics, deadlineMs),
    onUsage: u => {
      const tokens = u.inputTokens + u.outputTokens
      metrics.costUsd += u.costUsd; metrics.tokens += tokens
      try { host.storage.recordLlmSpend(run.id, { usd: u.costUsd, tokens, turns: 1 }) } catch { /* ignore */ }
    },
    onProfileSuccess: id => { try { recordProfileSuccess(id, host.storage) } catch { /* ignore */ } },
    onProfileFailure: (id, err, hard) => { try { recordProfileFailure(id, err, hard, host.storage) } catch { /* ignore */ } },
  }))
  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (checkRunLimit(host, run.id, metrics, deadlineMs) !== null) return []
    const { systemPrompt, piMessages } = toPiMessages(req.messages, model)
    try {
      const stream = models.stream(model, { systemPrompt, messages: piMessages, tools: OPTION7_PI_TOOLS }, { sessionId: `kovo:${run.id}:v9:${req.asset.assetId}` })
      for await (const _ev of stream) { /* drain */ }
      const result = await stream.result()
      if (result.stopReason === 'aborted') { if (metrics.terminationReason === 'completed') metrics.terminationReason = Date.now() >= deadlineMs ? 'timed_out' : 'aborted'; return [] }
      if (result.stopReason === 'error') throw new Error(result.errorMessage ?? 'v9 provider turn failed')
      const actions: InvestigatorAction[] = [], textParts: string[] = []
      for (const part of result.content) {
        if (part.type === 'toolCall') {
          const args = (part.arguments && typeof part.arguments === 'object' && !Array.isArray(part.arguments)) ? part.arguments as Record<string, unknown> : {}
          actions.push({ ...args, tool: part.name, callId: part.id } as InvestigatorAction)
        } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) textParts.push(part.text.trim())
      }
      return actions.length > 0 ? actions : [{ tool: 'complete', summary: textParts.join(' ').slice(0, 200) || 'investigator settled' }]
    } catch (err) {
      if (err instanceof BudgetExceededError) { metrics.terminationReason = 'budget_exhausted'; return [] }
      if (host.signal.aborted || Date.now() >= deadlineMs) { metrics.terminationReason = Date.now() >= deadlineMs ? 'timed_out' : 'aborted'; return [] }
      throw err
    }
  }
}

function makeLocalVerifyBackend(base: WorkerBackend | undefined, allowLocalLab: boolean): WorkerBackend | null {
  if (!allowLocalLab || process.env.KOVO_ALLOW_LOCAL_LAB !== '1') return base ?? null
  const emptyAst = (r: { engine: 'opengrep' | 'ast-grep'; repo: string; file: string; startLine: number; endLine: number }) =>
    ({ verified: false, engine: r.engine, repo: r.repo, file: r.file, startLine: r.startLine, endLine: r.endLine, matchedLines: [] as number[], codeExcerpt: '', matchCount: 0, durationMs: 1 })
  return {
    run: (job, sig, opts) => base ? base.run(job, sig, opts) : Promise.resolve({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
    async openSession(assignmentId, signal, opts) {
      const inner = base ? await base.openSession(assignmentId, signal, opts) : null
      if (inner?.verifyScript) return inner
      const mountDir = opts?.rpcMountDir?.trim()
      return {
        stage: inner ? inner.stage.bind(inner) : (async n => `/evidence/${n}`),
        exec: inner ? inner.exec.bind(inner) : (async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} })),
        analyze: inner ? inner.analyze.bind(inner) : (async () => ({ ok: true })),
        sast: inner ? inner.sast.bind(inner) : (async r => ({ repo: r.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 })),
        runScript: inner ? inner.runScript.bind(inner) : (async r => ({ runtime: r.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false })),
        verifyStaticAst: inner ? inner.verifyStaticAst.bind(inner) : (async r => emptyAst(r)),
        ...(mountDir ? {
          verifyScript: async (req: VerifyScriptRequest, opSignal: AbortSignal): Promise<VerifyScriptResult> => {
            const exec = await runCandidateLocally(
              { name: `${assignmentId}-v9.ts`, runtime: 'ts', code: req.code, ...(req.title ? { title: req.title } : {}) },
              { socketPath: join(mountDir, VERIFY_RPC_SOCKET_NAME), tokenPath: join(mountDir, VERIFY_RPC_TOKEN_NAME), contextPath: join(mountDir, VERIFY_RPC_CONTEXT_NAME), nonce: req.nonce, sdkDir: SDK_DIR, timeoutMs: req.timeoutMs ?? 60_000, signal: opSignal },
            )
            return { runtime: 'ts', exitCode: exec.exitCode, result: exec.result, stdout: exec.stdout, stderr: exec.stderr, durationMs: exec.durationMs, timedOut: exec.timedOut === true }
          },
        } : {}),
        close: inner ? inner.close.bind(inner) : (async () => undefined),
      }
    },
    verifyStaticAst: (id, req, sig) => base ? base.verifyStaticAst(id, req, sig) : Promise.resolve(emptyAst(req)),
  }
}

function vulnClassForInvariant(invariant: SecurityInvariant, draft: CompiledReplayDraft, isMultiTenantActor: boolean): string {
  if (invariant.kind === 'tenant_isolation' && isMultiTenantActor) return 'cross_tenant_data_access'
  if (invariant.kind === 'state_conservation') return 'economic_conservation'
  if (invariant.kind === 'credential_revocation') return 'temporal_revocation'
  if (invariant.kind === 'trust_boundary_forgery') return 'cryptographic_scope_replay'
  return draft.terminal.impactTier === 'privileged_state_mutation' ? 'privilege_escalation' : 'broken_access_control'
}

function matchHostExchangeIds(draft: CompiledReplayDraft, recorded: readonly RecordedRequestExchange[]): {
  exchangeIds: string[]; terminalExchangeId?: string; controlExchangeId?: string
} {
  const used = new Set<string>()
  const pick = (origin: string, method: string, path: string, status?: number): string | undefined => {
    const o = origin.toLowerCase(), m = method.toUpperCase(), p = path.split('?')[0]
    for (let i = recorded.length - 1; i >= 0; i -= 1) {
      const ex = recorded[i]!
      if (!used.has(ex.exchangeId) && ex.origin.toLowerCase() === o && ex.method.toUpperCase() === m && ex.pathAndQuery.split('?')[0] === p && (status === undefined || ex.status === status)) {
        used.add(ex.exchangeId); return ex.exchangeId
      }
    }
    return undefined
  }
  const matchedHops: string[] = []
  for (const hop of draft.hops) { const id = pick(hop.origin, hop.method, hop.path, hop.status); if (id) matchedHops.push(id) }
  const terminalExchangeId = matchedHops[matchedHops.length - 1] ?? pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, draft.terminal.status)
  const controlExchangeId = draft.control.source === 'observed'
    ? pick(draft.control.request.origin, draft.control.request.method, draft.control.request.path, draft.control.observedStatus)
    : (pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 403) ?? pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 401))
  const termIdx = terminalExchangeId ? recorded.findIndex(ex => ex.exchangeId === terminalExchangeId) : recorded.length - 1
  const allOk = [...new Set([...(termIdx >= 0 ? recorded.slice(0, termIdx + 1) : recorded).filter(ex => ex.status >= 200 && ex.status < 300).map(ex => ex.exchangeId), ...matchedHops])]
  return { exchangeIds: matchedHops.length >= 2 ? matchedHops : allOk, ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(controlExchangeId ? { controlExchangeId } : {}) }
}

function persistConfirmedKernelFinding(input: {
  storage: Store; run: Run; assignment: Assignment; draft: CompiledReplayDraft; vulnClass: string
  reason: string; script: string; receiptRow: ReplayProofReceiptRow; exchangeIds: string[]; secrets: readonly NamedSecret[]
}): string {
  const { storage, run, assignment, draft, vulnClass, reason, script, receiptRow, exchangeIds, secrets } = input
  const origin = draft.terminal.origin
  const asset = run.candidates.find(c => c.origin.toLowerCase() === origin.toLowerCase()) ?? run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]!
  const findingId = randomUUID()
  const attribution = agentProofAttribution(vulnClass)
  const artifact = storage.addArtifact(
    run, assignment, 'replay', `v9 kernel-verified · ${draft.terminal.method} ${draft.terminal.path}`,
    JSON.stringify({ vulnClass, terminal: draft.terminal, causalEdges: draft.causalEdges, receipt: receiptRow, exchangeIds }, null, 2),
    `v9-verify:${findingId}`, secrets,
  )
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: createHash('sha256').update(script).digest('hex'), artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now(),
  }
  const origins = [...new Set([origin, ...draft.hops.map(h => h.origin)])]
  const specRow = storage.createReplaySpec(run, assignment, findingId, draft.replaySpec, origins, { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord })
  const finding: Finding = {
    id: findingId, origin, title: `${attribution.label} on ${draft.terminal.method} ${draft.terminal.path}`.slice(0, 200),
    status: 'confirmed', severity: draft.terminal.impactTier === 'privileged_state_mutation' ? 'high' : 'medium',
    reason: redact(reason, secrets), remediation: attribution.remediation, impact: attribution.impact,
    recheck: 'Re-run the persisted verification proof and re-validate its receipt.',
    category: attribution.category, cwe: attribution.cwe, confidence: 'high',
    verification: `ProofReceipt verified by confirmation kernel · ${reason.slice(0, 180)}`,
    verificationTier: 'runtime_confirmed', findingKind: draft.hops.length >= 2 ? 'multi_step_chain' : undefined,
    replaySpecId: specRow.id, exchangeIds: [...new Set(exchangeIds)].slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  storage.upsertChainFinding(run, asset.id, finding, specRow.id, origins)
  return findingId
}

function toSingleReceiptRow(
  r: { vulnClass: string; target: ReplayProofReceiptRow['receipt']['target']; exchangeIds: string[]; oobEventIds: string[]; browserTraceIds: string[]; claimedDelta: string },
  v: { confirmed: boolean; vulnClass: string; rule: string; reason: string; observed: string; expected: string },
): ReplayProofReceiptRow {
  return { receipt: { vulnClass: r.vulnClass, target: r.target, exchangeIds: r.exchangeIds, oobEventIds: r.oobEventIds, browserTraceIds: r.browserTraceIds, claimedDelta: r.claimedDelta }, verification: { confirmed: v.confirmed, vulnClass: v.vulnClass, rule: v.rule, reason: v.reason, observed: v.observed, expected: v.expected } }
}

function createV9KernelVerifier(
  host: V9LiveSeamHost, run: Run, assignment: Assignment, grant: Grant, secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics, recordedExchanges: RecordedRequestExchange[],
): Option7Verifier {
  const project = host.storage.project(run.projectId)
  const verifyBackend = makeLocalVerifyBackend(host.backend, project.environment === 'local-lab')
  const targetOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const personaMetadata: PersonaMetadataInput[] = [...(grant.personas?.values() ?? [])].map(p => ({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef }))
  const compositeOpts = buildCompositeVerifyOptionsFromGrant(grant)
  const allowedPersonas: string[] = [...(compositeOpts?.attackerPersonas ?? [...(grant.personas?.keys() ?? [])])]

  return async ({ draft, invariant }) => {
    const actorHandle = draft.hops[draft.hops.length - 1]?.personaId
    const actorMeta = personaMetadata.find(p => p.handle === actorHandle)
    const isMultiTenant = actorMeta ? classifyPersonaMetadata(actorMeta).multiTenant : false
    const vulnClass = vulnClassForInvariant(invariant, draft, isMultiTenant)
    const matched = matchHostExchangeIds(draft, recordedExchanges)
    let rejectReason = 'no confirmed receipt'

    if (verifyBackend && recordedExchanges.length > 0 && matched.exchangeIds.length > 0) {
      const attackerPersona = draft.hops.find(h => h.personaId)?.personaId
      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: `v9 ${vulnClass} on ${draft.terminal.method} ${draft.terminal.path}`,
          reproNotes: `Verified ${vulnClass} differential boundary on ${draft.terminal.origin} ${draft.terminal.method} ${draft.terminal.path} across ${draft.hops.length} causal hop(s).`,
          vulnClass, exchangeIds: matched.exchangeIds,
          ...(attackerPersona ? { attackerPersona } : {}),
          ...(matched.terminalExchangeId ? { terminalExchangeId: matched.terminalExchangeId } : {}),
          ...(matched.controlExchangeId ? { controlExchangeId: matched.controlExchangeId } : {}),
        },
        exchanges: recordedExchanges, allowedPersonas, personaMetadata, runOrigin: draft.terminal.origin,
      })
      if (!compiled.ok) rejectReason = `compile: ${compiled.uncompilableReasons.join('; ') || 'failed'}`
      if (compiled.ok && compiled.script) {
        const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
        const orderedOrigins = [draft.terminal.origin, ...targetOrigins.filter(o => o.toLowerCase() !== draft.terminal.origin.toLowerCase())]
        const proof = await runAgentScriptProof({
          script: compiled.script, runtime: 'ts', title: `v9 ${vulnClass}`,
          broker: host.broker, grant, backend: verifyBackend, runId: run.id, assignmentId: assignment.id,
          targetOrigins: orderedOrigins, signal: host.signal, canaryBroker: host.canaryBroker,
          capabilityVault: custody.vault, ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
        })
        const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        if (proof.verdict.confirmed && (comp || single)) {
          const receiptRow = comp ? serializeCompositeProofReceiptRow(comp, single) : toSingleReceiptRow(single!.receipt, single!.verification)
          const reason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? 'Kernel confirmed.'
          const findingId = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, draft, vulnClass: comp?.receipt.terminalVulnClass ?? vulnClass, reason, script: compiled.script, receiptRow, exchangeIds: matched.exchangeIds, secrets })
          metrics.confirmedPersisted += 1
          return { verified: true, reason, evidence: { findingId, kernelConfirmed: true, composite: Boolean(comp) } }
        }
        rejectReason = proof.compositeReceipt?.verification.reason ?? proof.receipt?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason
      }
    }

    const personas = [...(grant.personas?.values() ?? [])]
    const probeHandle = draft.hops[draft.hops.length - 1]?.personaId
    const probePersona = personas.find(p => p.handle === probeHandle) ?? personas[0]
    const ownerPersona = personas.find(p => p.handle !== probePersona?.handle && p.privilege === 'admin') ?? personas.find(p => p.handle !== probePersona?.handle)
    if (probePersona && ownerPersona) {
      const toActor = (p: ResolvedPersona): FloorActor => ({ handle: p.handle, role: mapRoleName(p), tenant: p.tenantRef })
      const args: AccessBoundaryArgs = {
        origin: draft.terminal.origin, method: normalizeMethod(draft.terminal.method), pathAndQuery: draft.terminal.path, vulnClass,
        owner: toActor(ownerPersona), probe: toActor(probePersona), denied: { handle: 'anonymous', role: null }, expectControlDenied: true,
      }
      const deps = brokerFloorRecipeDeps({ origin: draft.terminal.origin, broker: host.broker, grant, signal: host.signal, runId: run.id, assignmentId: assignment.id })
      const gated = applyTier1Gate('access_boundary', args, await runFloorRecipe(floorRecipe('access_boundary', args), deps))
      if (gated.result.confirmed && gated.result.verification.confirmed) {
        const receiptRow = toSingleReceiptRow(gated.receipt, gated.result.verification)
        const findingId = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, draft, vulnClass, reason: gated.result.verification.reason, script: draft.kovoVerifySnippet, receiptRow, exchangeIds: gated.result.exchangeIds, secrets })
        metrics.confirmedPersisted += 1
        return { verified: true, reason: gated.result.verification.reason, evidence: { findingId, kernelConfirmed: true, composite: false } }
      }
    }
    return { verified: false, reason: `Confirmation kernel rejected candidate draft (${redact(rejectReason, secrets).slice(0, 240)}).` }
  }
}

/** Build the complete live Option 7 v9 execution seam for an authorized `Execution` run. */
export function buildV9LiveSeam(host: V9LiveSeamHost, run: Run): V9Option7ExecutionSeam {
  const startedAt = Date.now(), deadlineMs = startedAt + effectiveDurationMs(run, host.maxDurationMs)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt, terminationReason: 'completed' }
  const pool = resolveProfilePoolForRole('tactical', host.profiles)
  if (pool.length === 0) return { storage: host.storage }

  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]
  const assignment = host.storage.makeWorker(run, 'investigation', primaryAsset, 'Option 7 v9 Engine', 'Execute the v9 Option 7 dynamic asset triage, proxy grid, and confirmation-kernel verification sweep.')
  const { personas, principals, scopePolicy, secrets, disposeClones } = bootstrapV9Personas(host, run, assignment.id)
  const routes = bootstrapV9Routes(host.storage, run)
  const grant = buildV9Grant(host, run, assignment.id, personas, secrets)
  const recordedExchanges: RecordedRequestExchange[] = []
  const v9Transport = createV9BrokerTransport(host, run, assignment.id, grant, secrets, metrics, recordedExchanges, deadlineMs)
  const v9TurnDriver = createV9TurnDriver(host, run, pool, secrets, metrics, deadlineMs)
  const v9Verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges)
  const v9RepoDir = resolveV9RepoDir(host.storage, run.projectId)

  const finalizeRun = (_result: Option7RunResult | null, failedError?: string): void => {
    try { disposeClones() } catch { /* ignore */ }
    try { host.personaAuth.stopRunRefreshers(run.id) } catch { /* ignore */ }
    try { host.storage.updateWorker(assignment.id, { status: failedError ? 'failed' : 'complete', lease: null, leaseExpiresAt: null, outcome: failedError ?? `Option 7 v9 completed (${metrics.confirmedPersisted} confirmed finding(s)).` }) } catch { /* ignore */ }
    try {
      host.storage.transaction(() => {
        const fresh = host.storage.run(run.id)
        if (fresh.status !== 'running') return
        if (failedError) { host.storage.setStatus(fresh, 'failed'); host.storage.writeReport(host.storage.run(run.id), true); return }
        if (metrics.terminationReason === 'budget_exhausted') { host.storage.setStatus(fresh, 'budget_paused'); host.storage.writeReport(host.storage.run(run.id), true); return }
        host.storage.updateRun(run.id, { phase: 'complete' }); host.storage.setStatus(host.storage.run(run.id), 'complete'); host.storage.writeReport(host.storage.run(run.id), metrics.terminationReason !== 'completed')
      })
    } catch { /* ignore if closed */ }
  }
  return {
    storage: host.storage, v9TurnDriver, v9Transport, v9Verifier, v9RepoDir,
    routes, principals, principalScopePolicy: scopePolicy, signal: host.signal,
    shouldStop: () => checkRunLimit(host, run.id, metrics, deadlineMs),
    getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - startedAt }),
    onComplete: result => finalizeRun(result),
    onError: err => finalizeRun(null, err instanceof Error ? err.message : String(err)),
  }
}
