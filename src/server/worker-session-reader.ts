import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { isLocalLabEnvEnabled } from '../domain.ts'
import type { RequestBroker } from './boundary/transport/broker.ts'
import { parseSessionId } from './core/ids/custody-ids.ts'
import { mountedRepoReaderPort } from './core/ports/storage-boundary-ports.ts'
import { globalKillSwitch, KillSwitchTrippedError } from './kill-switch.ts'
import type { GlobalKillSwitch } from './kill-switch.ts'
import { detectSessionExpiry, PersonaAuthManager } from './boundary/auth/persona-auth.ts'
import { personaSecrets, refreshPersonaSession, resolveRunPersonas } from './boundary/custody/vault.ts'
import { loadKeyring, requireRedactionKeyring } from './core/result/stage-result.ts'
import { redact } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import type { Store } from './store.ts'

export interface WorkerSessionToolCall {
  id: string
  name: string
  argsPreview: string
  status: 'ok' | 'error' | 'finding' | 'pending'
  durationMs?: number
  resultPreview?: string
}

export interface WorkerSessionTurn {
  turn: number
  timestamp?: number
  durationMs?: number
  thinking?: string
  text?: string
  tools: WorkerSessionToolCall[]
}

export interface WorkerShellArtifact {
  id: string
  kind: string
  title: string
  createdAt: number
  command?: string
  exitStatus?: number
  stdout?: string
  stderr?: string
  preview?: string
}

export interface WorkerSessionData {
  workerId: string
  sessionId: string
  turns: WorkerSessionTurn[]
  artifacts: WorkerShellArtifact[]
}

/** Tools whose calls represent a finding proposal / kernel verification (rendered as `finding` when confirmed). */
const FINDING_TOOLS: ReadonlySet<string> = new Set(['propose_chain_finding', 'verify_finding', 'verify_chain', 'kovo_verify'])
/** Verification tools whose `finding` status depends on the tool result (proposals are findings on call). */
const VERIFY_TOOLS: ReadonlySet<string> = new Set(['verify_finding', 'verify_chain', 'kovo_verify'])

const strArg = (rec: Record<string, unknown>, key: string): string | undefined => {
  const v = rec[key]
  return typeof v === 'string' && v.trim() ? v.trim() : undefined
}
const numArg = (rec: Record<string, unknown>, key: string): number | undefined => {
  const v = rec[key]
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined
}
const clip = (value: string, max: number): string => (value.length > max ? `${value.slice(0, max - 1)}…` : value)

function pathOfUrl(raw: string): string {
  try { const u = new URL(raw); return `${u.pathname}${u.search}` } catch { return raw }
}

/** Readable one-line summaries for v9 Option 7 investigator tools; `undefined` falls back to the generic shapes. */
function summarizeV9ToolArgs(name: string, rec: Record<string, unknown>): string | undefined {
  const actor = (): string => {
    const principal = strArg(rec, 'principalId')
    const cap = strArg(rec, 'capabilityId')
    return principal ? ` [${principal}]` : cap ? ` [cap:${cap}]` : ''
  }
  switch (name) {
    case 'http_send': {
      const method = (strArg(rec, 'method') ?? 'GET').toUpperCase()
      const path = strArg(rec, 'path') ?? strArg(rec, 'pathAndQuery') ?? '/'
      return `${method} ${path}${actor()}`
    }
    case 'race_burst': {
      const method = (strArg(rec, 'method') ?? 'POST').toUpperCase()
      const count = numArg(rec, 'count')
      return `race${count !== undefined ? ` ×${count}` : ''} ${method} ${pathOfUrl(strArg(rec, 'url') ?? '/')}${actor()}`
    }
    case 'verify_finding': {
      // C17 unified verdict tool: exactly one trace mode (exchangeIds | scriptRunId | reproducer | script).
      const ids = Array.isArray(rec.exchangeIds) ? rec.exchangeIds.filter((v): v is string => typeof v === 'string') : []
      const steps = Array.isArray(rec.reproducer) ? rec.reproducer.length : 0
      const script = strArg(rec, 'script')
      const trace = ids.length > 0
        ? `exchanges=${clip(ids.join(','), 120)}`
        : strArg(rec, 'scriptRunId') ? `scriptRun=${clip(strArg(rec, 'scriptRunId')!, 80)}`
          : steps > 0 ? `reproducer ×${steps}` : script ? `inline script (${script.split('\n').length} lines)` : 'trace=none'
      const oracle = strArg(rec, 'oracle')
      const title = strArg(rec, 'title')
      return [trace, oracle ? `oracle=${clip(oracle, 40)}` : '', title ? `title="${clip(title, 120)}"` : ''].filter(Boolean).join(' ')
    }
    case 'verify_chain': {
      const parts = [
        `terminal=${strArg(rec, 'terminalExchangeId') ?? 'auto'}`,
        strArg(rec, 'invariant') ? `invariant=${clip(strArg(rec, 'invariant')!, 80)}` : '',
        strArg(rec, 'hypothesis') ? `hypothesis="${clip(strArg(rec, 'hypothesis')!, 160)}"` : '',
      ]
      return parts.filter(Boolean).join(' ')
    }
    case 'kovo_verify': {
      const title = strArg(rec, 'title')
      const scriptPath = strArg(rec, 'scriptPath')
      const script = strArg(rec, 'script')
      const source = scriptPath ? `script=${scriptPath}` : script ? `inline script (${script.split('\n').length} lines)` : ''
      return [title ? `title="${clip(title, 160)}"` : '', source].filter(Boolean).join(' ') || undefined
    }
    case 'read_source': {
      const path = strArg(rec, 'path') ?? '?'
      const start = numArg(rec, 'startLine')
      const end = numArg(rec, 'endLine')
      return start !== undefined ? `${path}:${start}${end !== undefined ? `-${end}` : ''}` : path
    }
    case 'grep_source': {
      const prefix = strArg(rec, 'pathPrefix')
      return `"${clip(strArg(rec, 'query') ?? '', 120)}"${prefix ? ` in ${prefix}` : ''}`
    }
    case 'fork_branch': {
      const directive = strArg(rec, 'directive')
      return `${clip(strArg(rec, 'reason') ?? 'fork', 160)}${directive ? ` → ${clip(directive, 120)}` : ''}`
    }
    case 'hmac_sign': {
      const alg = strArg(rec, 'algorithm')
      return `capability=${strArg(rec, 'capabilityId') ?? '?'}${alg ? ` ${alg}` : ''}`
    }
    case 'complete':
      return clip(strArg(rec, 'summary') ?? 'complete', 240)
    default:
      return undefined
  }
}

/** True when a verification tool result reports a confirmed / verified outcome. */
function verificationConfirmed(resultText: string): boolean {
  const trimmed = resultText.trim()
  if (!trimmed.startsWith('{')) return false
  try {
    const out = JSON.parse(trimmed) as Record<string, unknown>
    if (out.ok === false) return false
    return out.verified === true || out.confirmed === true || out.status === 'confirmed'
  } catch {
    return false
  }
}

function summarizeArgs(args: unknown, secrets: readonly NamedSecret[], toolName = ''): string {
  if (args == null) return ''
  if (typeof args === 'string') return redact(args, secrets).slice(0, 320)
  if (typeof args === 'object' && !Array.isArray(args)) {
    const rec = args as Record<string, unknown>
    const v9 = summarizeV9ToolArgs(toolName, rec)
    if (v9 !== undefined) return redact(v9, secrets).slice(0, 320)
    if (typeof rec.command === 'string') return redact(rec.command, secrets).slice(0, 320)
    if (typeof rec.method === 'string' && typeof rec.origin === 'string') {
      const path = typeof rec.pathAndQuery === 'string' ? rec.pathAndQuery : '/'
      const persona = typeof rec.persona === 'string' ? ` [persona:${rec.persona}]` : ''
      return redact(`${rec.method} ${rec.origin}${path}${persona}`, secrets).slice(0, 320)
    }
    if (typeof rec.title === 'string') {
      const sev = typeof rec.severity === 'string' ? ` severity=${rec.severity}` : ''
      return redact(`title="${rec.title}"${sev}`, secrets).slice(0, 320)
    }
    if (typeof rec.kind === 'string' && typeof rec.origin === 'string') {
      return redact(`kind=${rec.kind} origin=${rec.origin}`, secrets).slice(0, 320)
    }
    if (typeof rec.name === 'string') {
      return redact(`name=${rec.name}`, secrets).slice(0, 320)
    }
    try {
      return redact(JSON.stringify(rec), secrets).slice(0, 320)
    } catch {
      return ''
    }
  }
  return redact(String(args), secrets).slice(0, 320)
}

function joinResultContent(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .map(part => {
      if (typeof part === 'string') return part
      if (part && typeof part === 'object' && typeof (part as { text?: unknown }).text === 'string') {
        return (part as { text: string }).text
      }
      return ''
    })
    .filter(Boolean)
    .join('\n')
}

function extractResultText(content: unknown, secrets: readonly NamedSecret[]): string {
  const joined = joinResultContent(content)
  return joined ? redact(joined, secrets).slice(0, 1200) : ''
}

export function readWorkerSession(storage: Store, runId: string, workerId: string): WorkerSessionData {
  const run = storage.run(runId)
  const assignment = storage.runTelemetryRows.assignment(workerId)
  if (!assignment || assignment.runId !== run.id) {
    throw new Error('Worker assignment not found.')
  }

  // Fail closed: an empty keyring (no approved personas) is legitimate, but a keyring that failed to
  // load throws `RedactionUnavailableError` — never render transcripts with `secrets = []`.
  const secrets: NamedSecret[] = requireRedactionKeyring([
    loadKeyring('persona_secrets', () => personaSecrets(resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds))),
  ], 'worker session transcript')

  const turns: WorkerSessionTurn[] = []
  const sessionId = parseSessionId(assignment.sessionId)
  if (sessionId === null) throw new Error('Worker assignment session id is not a custody token.')
  const sessionPath = join(storage.directory, 'agent-sessions', `${sessionId}.sqlite`)
  if (existsSync(sessionPath)) {
    let sessionDb: DatabaseSync | undefined
    try {
      sessionDb = new DatabaseSync(sessionPath, { readOnly: true })
      const rows = sessionDb
        .prepare('SELECT id, commit_seq, record FROM entries ORDER BY commit_seq ASC')
        .all() as Array<{ id: number; commit_seq: number; record: string }>

      const toolByCallId = new Map<string, WorkerSessionToolCall>()
      let turnNo = 0

      for (const row of rows) {
        let parsed: { model?: Array<Record<string, unknown>> } | null = null
        try {
          parsed = JSON.parse(row.record) as { model?: Array<Record<string, unknown>> }
        } catch {
          continue
        }
        const models = Array.isArray(parsed?.model) ? parsed.model : []
        for (const msg of models) {
          if (msg.role === 'assistant') {
            turnNo += 1
            const content = Array.isArray(msg.content) ? (msg.content as Array<Record<string, unknown>>) : []
            const thinkingParts: string[] = []
            const textParts: string[] = []
            const tools: WorkerSessionToolCall[] = []

            for (const block of content) {
              if (block.type === 'thinking' && typeof block.thinking === 'string' && block.thinking.trim()) {
                thinkingParts.push(redact(block.thinking.trim(), secrets))
              } else if (block.type === 'text' && typeof block.text === 'string' && block.text.trim()) {
                textParts.push(redact(block.text.trim(), secrets))
              } else if (block.type === 'toolCall' && typeof block.name === 'string') {
                const callId = typeof block.id === 'string' ? block.id : `tc-${turnNo}-${tools.length}`
                const tc: WorkerSessionToolCall = {
                  id: callId,
                  name: block.name,
                  argsPreview: summarizeArgs(block.arguments, secrets, block.name),
                  status: FINDING_TOOLS.has(block.name) && !VERIFY_TOOLS.has(block.name) ? 'finding' : 'pending',
                }
                tools.push(tc)
                toolByCallId.set(callId, tc)
              }
            }

            if (thinkingParts.length || textParts.length || tools.length) {
              turns.push({
                turn: turnNo,
                timestamp: typeof msg.timestamp === 'number' ? msg.timestamp : undefined,
                durationMs: typeof msg.durationMs === 'number' ? msg.durationMs : undefined,
                thinking: thinkingParts.length ? thinkingParts.join('\n').slice(0, 1400) : undefined,
                text: textParts.length ? textParts.join('\n').slice(0, 1400) : undefined,
                tools,
              })
            }
          } else if (msg.role === 'toolResult') {
            const callId = typeof msg.toolCallId === 'string' ? msg.toolCallId : ''
            const target = toolByCallId.get(callId)
            if (target) {
              const isErr = Boolean(msg.isError)
              const preview = extractResultText(msg.content, secrets)
              if (isErr) target.status = 'error'
              else if (VERIFY_TOOLS.has(target.name)) target.status = verificationConfirmed(joinResultContent(msg.content)) ? 'finding' : 'ok'
              else if (!FINDING_TOOLS.has(target.name)) target.status = 'ok'
              if (typeof msg.durationMs === 'number') target.durationMs = msg.durationMs
              if (preview) target.resultPreview = preview.slice(0, 600)
            }
          }
        }
      }
    } catch {
      // Fall back gracefully if session sqlite is locked or mid-write.
    } finally {
      try { sessionDb?.close() } catch { /* ignore */ }
    }
  }

  const evidenceRows = storage.runTelemetryRows.assignmentEvidence(assignment.id)

  const artifacts: WorkerShellArtifact[] = []
  for (const ev of evidenceRows) {
    if (ev.operationId === 'assignment') continue
    let raw = ''
    try {
      raw = storage.artifact(run.id, ev.id).content
    } catch {
      raw = ''
    }
    const clean = redact(raw, secrets)
    let command: string | undefined
    let exitStatus: number | undefined
    let stdout: string | undefined
    let stderr: string | undefined
    if (clean.trim().startsWith('{')) {
      try {
        const obj = JSON.parse(clean) as Record<string, unknown>
        if (typeof obj.command === 'string') command = redact(obj.command, secrets)
        if (typeof obj.exitStatus === 'number') exitStatus = obj.exitStatus
        else if (typeof obj.exitCode === 'number') exitStatus = obj.exitCode
        if (typeof obj.stdout === 'string') stdout = redact(obj.stdout, secrets).slice(0, 4000)
        if (typeof obj.stderr === 'string' && obj.stderr.trim()) stderr = redact(obj.stderr, secrets).slice(0, 1500)
      } catch {
        // Non-JSON artifact; use preview fallback below.
      }
    }
    artifacts.push({
      id: ev.id,
      kind: ev.kind,
      title: ev.title,
      createdAt: ev.createdAt,
      command,
      exitStatus,
      stdout,
      stderr,
      preview: command ? undefined : clean.slice(0, 2400),
    })
  }

  return {
    workerId: assignment.id,
    sessionId: assignment.sessionId,
    turns,
    artifacts,
  }
}

/**
 * Resolve the primary synced repository directory (`<dataDir>/repos/<projectId>/<owner>/<repo>`)
 * for local-lab execution, honoring an optional `labConfig.repo` selector and falling back to
 * `<dataDir>/repos/<projectId>` when no synced `<owner>/<repo>` directory exists.
 */
export function resolvePrimaryLabRepoDir(dataDir: string, projectId: string, preferredRepo?: string): string {
  const repos = mountedRepoReaderPort()
  const baseDir = repos.projectReposDir(dataDir, projectId)
  const mountedRepos = repos.listMountedRepos(baseDir)
  if (!mountedRepos.length) return baseDir

  const normalizedWanted = preferredRepo?.trim().replace(/^\/?repos\//, '').replace(/^\/+|\/+$/g, '')
  if (normalizedWanted) {
    const wantedLower = normalizedWanted.toLowerCase()
    const exact = mountedRepos.find(m => m.replace(/^\/repos\//, '').toLowerCase() === wantedLower)
    if (exact) return join(baseDir, exact.replace(/^\/repos\//, ''))
    const byRepoName = mountedRepos.find(m => m.replace(/^\/repos\//, '').toLowerCase().endsWith(`/${wantedLower}`))
    if (byRepoName) return join(baseDir, byRepoName.replace(/^\/repos\//, ''))
  }

  const primaryRel = mountedRepos[0]!.replace(/^\/repos\//, '')
  return primaryRel ? join(baseDir, primaryRel) : baseDir
}

function lowercaseHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v
  }
  return out
}

function normalizeBodyForAuthDiff(body: string): string {
  return body
    .replace(/\bnonce=["'][^"']{4,128}["']/gi, 'nonce="[norm]"')
    .replace(/\bcsrf[-_]?token["']?\s*[:=]\s*["'][^"']{4,128}["']/gi, 'csrf="[norm]"')
    .replace(/\s+/g, ' ')
    .trim()
}

function resolveSameOriginRedirectPath(origin: string, location: string): string | null {
  try {
    const resolved = new URL(location, origin)
    if (resolved.origin !== origin) return null
    return `${resolved.pathname}${resolved.search}`
  } catch {
    return null
  }
}

export async function testPersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: { projectId: string; personaId: string; origin?: string; path?: string },
  personaAuth?: PersonaAuthManager,
): Promise<{
  ok: boolean
  inconclusive?: boolean
  origin: string
  path: string
  status: number
  durationMs: number
  authHint: string
}> {
  const project = storage.project(input.projectId)
  const tenantId = project.tenantId ?? null
  const brokerKs = (broker as unknown as { options?: { killSwitch?: GlobalKillSwitch } })?.options?.killSwitch
  const ks = brokerKs ?? personaAuth?.getKillSwitch() ?? globalKillSwitch
  ks.assertAllowed(tenantId)

  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')

  const origin = input.origin && persona.originAllowlist.includes(input.origin)
    ? input.origin
    : persona.originAllowlist[0]
  if (!origin) throw new Error('Persona has no allowlisted origin configured.')

  const initialPath = input.path && input.path.startsWith('/') && !input.path.startsWith('//')
    ? input.path.slice(0, 256)
    : '/'

  // Playwright / browser-form logins need more than 20 s for launch, hydration, and redirect.
  const timeoutMs = persona.authKind === 'login' ? 60_000 : 20_000
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)
  const ksBound = ks.bindSignal(controller.signal, tenantId)
  try {
    let loginAdapterHint: string | null = null
    if (persona.authKind === 'login') {
      const authManager = personaAuth ?? new PersonaAuthManager({ killSwitch: ks })
      try {
        ks.assertAllowed(tenantId)
        const authRes = await authManager.authenticatePersona(storage, project.id, persona.id, ksBound.signal)
        refreshPersonaSession(persona)
        if (authRes.adapterUsed === 'clerk') {
          loginAdapterHint = `Clerk (auto-refresh ${authRes.refreshIntervalSec ?? 35}s)`
        } else if (authRes.adapterUsed === 'supabase') {
          loginAdapterHint = 'Supabase Auth'
        } else if (authRes.adapterUsed === 'json') {
          loginAdapterHint = 'JSON API'
        } else if (authRes.adapterUsed === 'browser_session') {
          loginAdapterHint = 'Browser Session'
        } else {
          loginAdapterHint = 'Browser Form'
        }
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
        const safeSecrets = personaSecrets(resolved)
        const safeMsg = redact(err instanceof Error ? err.message : String(err), safeSecrets)
        throw new Error(safeMsg)
      }
    }

    ks.assertAllowed(tenantId)
    const secrets = personaSecrets(resolved)
    const grant = {
      origin,
      tenantId: project.tenantId,
      tier: 2 as const,
      maxRpsPerOrigin: 6,
      allowLocalLab: project.environment === 'local-lab' && isLocalLabEnvEnabled(),
      personas: resolved,
      secrets,
      canRead: (target: string) => persona.originAllowlist.includes(target),
      audit: () => { /* health check only */ },
    }

    const firstAuthRes = await broker.executeHttp(
      {
        origin,
        method: 'GET',
        pathAndQuery: initialPath,
        persona: persona.handle,
        followRedirects: false,
      },
      grant,
      ksBound.signal,
    )

    let res = firstAuthRes
    let effectivePath = initialPath
    let authRedirectPath: string | null = null
    let totalDurationMs = firstAuthRes.durationMs
    let headersLower = lowercaseHeaders(res.respHeaders)
    const firstExpiry = detectSessionExpiry({
      status: firstAuthRes.status,
      headers: firstAuthRes.respHeaders,
      body: firstAuthRes.body,
      requestOrigin: origin,
      loginUrl: persona.loginConfig?.loginUrl,
    })

    // Follow at most 1 same-origin non-login redirect (e.g. GET / -> 302 /dashboard).
    // Never follow a 3xx login redirect into a 200 sign-in page and misreport it as authenticated.
    if (!firstExpiry.expired && res.status >= 300 && res.status < 400 && headersLower['location']) {
      const sameOriginNext = resolveSameOriginRedirectPath(origin, headersLower['location'])
      if (sameOriginNext && sameOriginNext !== initialPath) {
        authRedirectPath = sameOriginNext
        effectivePath = sameOriginNext
        const hopped = await broker.executeHttp(
          {
            origin,
            method: 'GET',
            pathAndQuery: sameOriginNext,
            persona: persona.handle,
            followRedirects: false,
          },
          grant,
          ksBound.signal,
        )
        res = hopped
        totalDurationMs += hopped.durationMs
        headersLower = lowercaseHeaders(res.respHeaders)
      }
    }

    const finalExpiry = detectSessionExpiry({
      status: res.status,
      headers: res.respHeaders,
      body: res.body,
      requestOrigin: origin,
      loginUrl: persona.loginConfig?.loginUrl,
    })

    const hints: string[] = []
    if (authRedirectPath) {
      hints.push(`redirect -> ${redact(authRedirectPath, secrets).slice(0, 80)}`)
    }
    if (headersLower['x-clerk-auth-status']) {
      hints.push(redact(headersLower['x-clerk-auth-status'], secrets))
    }
    if (headersLower['x-clerk-auth-reason']) {
      hints.push(`reason: ${redact(headersLower['x-clerk-auth-reason'], secrets)}`)
    }
    if (headersLower['www-authenticate']) {
      hints.push(`www-authenticate: ${redact(headersLower['www-authenticate'], secrets).slice(0, 60)}`)
    }
    if (res.status >= 300 && res.status < 400 && headersLower['location']) {
      hints.push(`redirect -> ${redact(headersLower['location'], secrets).slice(0, 80)}`)
    }
    if (finalExpiry.reason === 'login_redirect') {
      hints.push('Session expired (redirected to login)')
    } else if (finalExpiry.reason === 'http_403_session_expired') {
      hints.push('Session expired (HTTP 403)')
    }

    const explicitClerkSignedIn = headersLower['x-clerk-auth-status'] === 'signed-in'
    const explicitClerkSignedOut = headersLower['x-clerk-auth-status'] === 'signed-out'
    let ok = res.status >= 200 && res.status < 300 && !explicitClerkSignedOut && !finalExpiry.expired
    let inconclusive = false

    // Diff authenticated vs anonymous GET so identical public 200 SPA shells are flagged
    // inconclusive instead of returning a false-green sign-in verification.
    if (ok && !explicitClerkSignedIn) {
      try {
        const firstAnonRes = await broker.executeHttp(
          {
            origin,
            method: 'GET',
            pathAndQuery: initialPath,
            followRedirects: false,
          },
          grant,
          ksBound.signal,
        )
        let anonRes = firstAnonRes
        let anonHeadersLower = lowercaseHeaders(anonRes.respHeaders)
        let anonRedirectPath: string | null = null

        if (anonRes.status >= 300 && anonRes.status < 400 && anonHeadersLower['location']) {
          const anonSameOriginNext = resolveSameOriginRedirectPath(origin, anonHeadersLower['location'])
          if (anonSameOriginNext) {
            anonRedirectPath = anonSameOriginNext
            if (anonSameOriginNext === authRedirectPath) {
              anonRes = await broker.executeHttp(
                {
                  origin,
                  method: 'GET',
                  pathAndQuery: anonSameOriginNext,
                  followRedirects: false,
                },
                grant,
                ksBound.signal,
              )
              anonHeadersLower = lowercaseHeaders(anonRes.respHeaders)
            }
          }
        }

        const redirectDiverged = authRedirectPath !== anonRedirectPath
        const statusDiverged = res.status !== anonRes.status
        const bodyIdentical =
          !redirectDiverged &&
          !statusDiverged &&
          (res.bodySha256 === anonRes.bodySha256 ||
            normalizeBodyForAuthDiff(res.body) === normalizeBodyForAuthDiff(anonRes.body))

        if (bodyIdentical) {
          ok = false
          inconclusive = true
          hints.push(
            `Inconclusive: authenticated and anonymous GET ${effectivePath} returned identical HTTP ${res.status} (${res.mediaType || 'response'}) — test against a protected path such as /api/me or /dashboard`,
          )
        } else if (statusDiverged) {
          hints.push(`diff vs anonymous (HTTP ${anonRes.status})`)
        } else if (redirectDiverged) {
          hints.push(
            anonRedirectPath
              ? `diff vs anonymous (redirect -> ${redact(anonRedirectPath, secrets).slice(0, 60)})`
              : `diff vs anonymous (HTTP ${anonRes.status} on ${initialPath})`,
          )
        } else {
          hints.push(loginAdapterHint ? 'signed-in (differs from anonymous)' : `Authenticated GET differs from anonymous (${res.mediaType || 'ok'})`)
        }
      } catch (err) {
        if (err instanceof KillSwitchTrippedError || ks.isActive(tenantId)) {
          ks.assertAllowed(tenantId)
          throw err
        }
        // Anonymous comparison failed (e.g. transient error); fall back to authenticated response alone.
      }
    }

    if (!hints.length) {
      if (res.status >= 200 && res.status < 300) {
        hints.push(loginAdapterHint ? 'signed-in' : `Authenticated GET accepted (${res.mediaType || 'ok'})`)
      } else if (res.status === 401 || res.status === 403) {
        hints.push('Rejected with auth error — verify credentials or session freshness')
      } else {
        hints.push(`HTTP ${res.status} (${res.mediaType || 'response'})`)
      }
    }
    if (loginAdapterHint) {
      hints.push(loginAdapterHint)
    }

    return {
      ok,
      ...(inconclusive ? { inconclusive: true } : {}),
      origin,
      path: effectivePath,
      status: res.status,
      durationMs: totalDurationMs,
      authHint: redact(hints.join(' · '), secrets),
    }
  } finally {
    ksBound.release()
    clearTimeout(timeout)
  }
}
