/**
 * Telemetry privacy invariant (AGENTS.md → "Telemetry privacy invariant"): strictly opt-in, kill-switches
 * win, no key in git, allowlist-only properties, and adversarial values never reach the HTTP body.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  bucketDurationSec,
  bucketRepoCount,
  bucketRunCount,
  captureTelemetryEvent,
  classifyModelProvider,
  getTelemetryState,
  isTelemetryActive,
  readTelemetryConsent,
  readTelemetryInstallId,
  resetTelemetryInstallId,
  sanitizeTelemetryProperties,
  setTelemetryConsent,
  TELEMETRY_TIMEOUT_MS,
  telemetryEnvDisabled,
  trackOnboardingMilestone,
} from '../src/server/orchestration/telemetry/telemetry.ts'
import type { TelemetryEnv } from '../src/server/orchestration/telemetry/telemetry.ts'
import {
  recordModelConfiguredTelemetry,
  recordRunCompletedTelemetry,
} from '../src/server/orchestration/telemetry/telemetry-hooks.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const TEST_KEY = 'test-project-key-not-a-real-key'
const ENV: TelemetryEnv = { KOVO_POSTHOG_KEY: TEST_KEY, KOVO_POSTHOG_HOST: 'https://telemetry.invalid' }

interface Captured { url: string; body: string; json: Record<string, any> }

function recorder() {
  const calls: Captured[] = []
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const body = String(init?.body ?? '')
    calls.push({ url: String(url), body, json: JSON.parse(body) })
    return new Response('{"status":1}', { status: 200 })
  }) as typeof fetch
  return { calls, fetchImpl }
}

/** Bare in-memory DB with only the columns the telemetry module/hook read (fast, hermetic, zero-leak). */
function memStore(t: TestContext) {
  const client = new DatabaseSync(':memory:')
  client.exec(`
    CREATE TABLE store_settings (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE runs (id TEXT PRIMARY KEY, project_id TEXT, status TEXT, phase TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, status TEXT, severity TEXT,
      superseded_by_finding_id TEXT, triage_status TEXT DEFAULT 'open', title TEXT, cwe TEXT, origin TEXT);
  `)
  const directory = mkdtempSync(join(tmpdir(), 'kovo-telemetry-'))
  t.after(() => {
    client.close()
    rmSync(directory, { recursive: true, force: true })
  })
  return { client, directory }
}

async function settle() {
  for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve))
}

test('default consent is unset and nothing is sent', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  assert.equal(readTelemetryConsent(store), 'unset')
  assert.equal(isTelemetryActive(store, { env: ENV, fetchImpl }), false)
  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env: ENV, fetchImpl }), false)
  assert.equal(await trackOnboardingMilestone(store, 'model_configured', {}, { env: ENV, fetchImpl }), false)
  assert.equal(readTelemetryInstallId(store), null, 'install ID is generated lazily only once enabled')
  assert.equal(calls.length, 0)
})

test('empty KOVO_POSTHOG_KEY → configured:false and zero requests even with consent enabled', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  for (const key of [undefined, '', '   ']) {
    const env = { KOVO_POSTHOG_KEY: key }
    await setTelemetryConsent(store, 'enabled', { env, fetchImpl })
    assert.equal(getTelemetryState(store, { env }).configured, false)
    assert.equal(isTelemetryActive(store, { env, fetchImpl }), false)
    assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'repos_connected' }, { env, fetchImpl }), false)
  }
  assert.equal(calls.length, 0)
  assert.equal(getTelemetryState(store, { env: { KOVO_TELEMETRY_PREVIEW: '1' } }).configured, true, 'UI preview flag only shows the banner')
})

test('KOVO_TELEMETRY=0|false|off|no, DO_NOT_TRACK=1|true|yes|on, and NODE_ENV=test are hard kill-switches', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: { ...ENV, DO_NOT_TRACK: '1' }, fetchImpl })
  assert.equal(readTelemetryConsent(store), 'enabled')
  const killSwitches = [
    ...['0', 'false', 'FALSE', 'off', ' Off ', 'no'].map(KOVO_TELEMETRY => ({ KOVO_TELEMETRY })),
    ...['1', 'true', 'TRUE', 'yes', 'on', ' 1 '].map(DO_NOT_TRACK => ({ DO_NOT_TRACK })),
  ]
  for (const extra of killSwitches) {
    const env = { ...ENV, ...extra }
    assert.equal(isTelemetryActive(store, { env, fetchImpl }), false, JSON.stringify(extra))
    assert.equal(getTelemetryState(store, { env }).envDisabled, true)
    assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env, fetchImpl }), false)
  }
  // NODE_ENV=test without an injected transport never touches the real network.
  assert.equal(isTelemetryActive(store, { env: { ...ENV, NODE_ENV: 'test' } }), false)
  assert.equal(calls.length, 0)
})

test('opt-in + key → exact allowlisted /capture/ payload with $ip:null, geoip disabled, random UUID distinct_id', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  const env = { ...ENV, KOVO_VERSION: 'v0.9.1' }
  await setTelemetryConsent(store, 'enabled', { env, fetchImpl })
  assert.equal(calls.length, 1)
  const optIn = calls[0]!
  assert.equal(optIn.url, 'https://telemetry.invalid/capture/')
  assert.equal(optIn.json.event, 'kovo_telemetry_opted_in')
  assert.equal(optIn.json.api_key, TEST_KEY)
  assert.match(optIn.json.distinct_id, UUID_RE)
  assert.deepEqual(Object.keys(optIn.json).sort(), ['api_key', 'distinct_id', 'event', 'properties'])
  assert.deepEqual(Object.keys(optIn.json.properties).sort(),
    ['$geoip_disable', '$ip', '$process_person_profile', 'deployment_mode', 'kovo_version', 'os_platform'])
  assert.equal(optIn.json.properties.$ip, null)
  assert.equal(optIn.json.properties.$geoip_disable, true)
  assert.equal(optIn.json.properties.kovo_version, 'v0.9.1')
  assert.ok(['docker', 'local'].includes(optIn.json.properties.deployment_mode))

  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone',
    { milestone: 'repos_connected', repos_count_bucket: bucketRepoCount(3) }, { env, fetchImpl }), true)
  assert.deepEqual(calls[1]!.json.properties, {
    milestone: 'repos_connected', repos_count_bucket: '2-5', kovo_version: 'v0.9.1',
    $ip: null, $geoip_disable: true, $process_person_profile: false,
  })
  assert.equal(calls[1]!.json.distinct_id, optIn.json.distinct_id, 'stable install ID across events')

  // Milestones are emitted at most once per install ID.
  assert.equal(await trackOnboardingMilestone(store, 'github_connected', {}, { env, fetchImpl }), true)
  assert.equal(await trackOnboardingMilestone(store, 'github_connected', {}, { env, fetchImpl }), false)
  assert.equal(calls.length, 3)

  // Unknown events never leave the process.
  assert.equal(await captureTelemetryEvent(store, 'kovo_custom_event' as never, { a: 1 }, { env, fetchImpl }), false)
  assert.equal(calls.length, 3)
})

test('adversarial leak attempts are stripped or normalized and never appear in the HTTP body', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
  const leaks = [
    'https://internal.acme.com', 'http://10.0.0.5:8080/v1', 'acme-corp/secret-payments-repo',
    'SQL injection in /api/admin/users', 'CWE-89', 'alice@acme.com', 'sk-or-v1-0123456789abcdef0123456789abcdef',
    'ghp_0123456789abcdefABCDEF0123456789abcd', '/home/alice/src/app.ts', '192.168.1.20',
    'Traceback (most recent call last)', 'Error: boom\n    at fn (/app/src/x.ts:1:1)',
  ]
  const props: Record<string, unknown> = {
    milestone: 'model_configured',
    model_provider_class: 'custom',
    model_id: 'acme-internal-llm',
    repo: leaks[2], url: leaks[0], title: leaks[3], cwe: leaks[4], email: leaks[5], token: leaks[6],
    endpoint: leaks[1], path: leaks[8], ip: leaks[9], stack: leaks[11], $ip: leaks[9], distinct_id: leaks[5],
  }
  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', props, { env: ENV, fetchImpl }), true)
  // Allowlisted keys holding hostile values are dropped too.
  await captureTelemetryEvent(store, 'kovo_onboarding_milestone',
    { milestone: leaks[0], repos_count_bucket: leaks[2] }, { env: ENV, fetchImpl })
  await captureTelemetryEvent(store, 'kovo_run_completed', {
    outcome: leaks[3], run_mode: leaks[0], duration_sec_bucket: leaks[8], total_runs_count: leaks[6],
    findings_critical: -1, findings_high: 1.5, findings_medium: '3', findings_low: Number.NaN, findings_confirmed_total: 2,
    finding_titles: [leaks[3]], target: leaks[0],
  }, { env: ENV, fetchImpl })
  const sent = calls.slice(1)
  assert.equal(sent.length, 2, 'a milestone event without a valid milestone is never sent')
  assert.deepEqual(sent[0]!.json.properties, {
    milestone: 'model_configured', model_provider_class: 'custom', model_id: 'custom',
    kovo_version: 'dev', $ip: null, $geoip_disable: true, $process_person_profile: false,
  })
  assert.deepEqual(sent[1]!.json.properties, {
    findings_confirmed_total: 2, kovo_version: 'dev', $ip: null, $geoip_disable: true, $process_person_profile: false,
  })
  const allBodies = calls.map(c => c.body).join('\n')
  for (const leak of leaks) assert.ok(!allBodies.includes(leak), `leaked: ${leak}`)
  assert.ok(!allBodies.includes('acme'), 'no customer-identifying fragment')
})

test('model IDs: public providers keep safe preset IDs, custom endpoints and unsafe IDs normalize to "custom"', async t => {
  assert.equal(classifyModelProvider('https://openrouter.ai/api/v1'), 'openrouter')
  assert.equal(classifyModelProvider('https://api.anthropic.com/v1'), 'anthropic')
  assert.equal(classifyModelProvider('https://api.openai.com/v1'), 'openai')
  assert.equal(classifyModelProvider('https://generativelanguage.googleapis.com/v1beta'), 'gemini')
  assert.equal(classifyModelProvider('http://localhost:11434/v1'), 'ollama')
  assert.equal(classifyModelProvider('https://llm.internal.acme.com/v1'), 'custom')
  assert.equal(classifyModelProvider('not a url'), 'custom')
  const norm = (model_provider_class: string, model_id: string) =>
    sanitizeTelemetryProperties('kovo_onboarding_milestone', { milestone: 'model_configured', model_provider_class, model_id })?.model_id
  const publicIds: Array<[string, string, string?]> = [
    ['openrouter', 'deepseek/deepseek-v4.1-flash-1017'],
    ['openrouter', 'anthropic/claude-sonnet-5-5'],
    ['openrouter', 'openai/gpt-4o-mini'],
    ['openrouter', 'google/gemini-2.5-flash-preview-05-20'],
    ['openrouter', 'meta-llama/llama-4-maverick-17b-128e-instruct'],
    ['openrouter', 'mistralai/mixtral-8x7b-instruct'],
    ['openrouter', 'qwen/qwen3-235b-a22b-2507'],
    ['openrouter', 'moonshotai/kimi-k2:free'],
    ['openrouter', 'Z-AI/GLM-4.6', 'z-ai/glm-4.6'],
    ['anthropic', 'claude-opus-5-5'],
    ['anthropic', 'claude-3-5-sonnet-20241022'],
    ['openai', 'gpt-4.1-mini'],
    ['openai', 'o4-mini'],
    ['openai', 'gpt-5-chat-latest'],
    ['gemini', 'gemini-2.5-pro'],
    ['gemini', 'models/gemini-2.0-flash', 'gemini-2.0-flash'],
  ]
  for (const [provider, id, expected] of publicIds) assert.equal(norm(provider, id), expected ?? id, `${provider} ${id}`)
  assert.equal(norm('ollama', 'llama3:8b'), 'custom', 'self-hosted providers never send the model name')
  assert.equal(norm('custom', 'gpt-5'), 'custom')
  for (const unsafe of ['https://x.acme.com/m', 'a//b', 'alice@acme.com', '10.1.2.3', 'sk-ant-0123456789abcdef0123', 'x'.repeat(81), '/etc/passwd']) {
    assert.equal(norm('openrouter', unsafe), 'custom', unsafe)
  }
  // Rule 3: fine-tunes, tuned models, and private org slugs carry customer identity → never sent.
  const orgLeaks: Array<[string, string]> = [
    ['openai', 'ft:gpt-4o-mini-2024-07-18:acme-corp:billing:9xYz'],
    ['openai', 'ft:gpt-4o-mini-2024-07-18:acme-corp::9xYz'],
    ['openrouter', 'openai/ft:gpt-4o-mini-2024-07-18:acme-corp:billing:9xYz'],
    ['openrouter', 'acme-corp/private-router'],
    ['openrouter', 'acme-corp/gpt-4o'],
    ['openrouter', 'openai/gpt-4o-acme-corp'],
    ['openrouter', 'anthropic/claude-opus-5-5:acme'],
    ['openrouter', 'openai/gpt-4o/acme'],
    ['openrouter', 'deepseek/acme-deepseek'],
    ['gemini', 'tunedModels/acme-bot'],
    ['gemini', 'tunedmodels/acme-bot'],
    ['gemini', 'models/acme-bot'],
    ['gemini', 'gemini-2.5-pro-acme1'],
    ['anthropic', 'claude-acme-billing'],
    ['anthropic', 'acme-corp/claude-opus-5-5'],
    ['openai', 'gpt-4o:acme'],
    ['openai', 'acme-llm'],
  ]
  for (const [provider, leak] of orgLeaks) assert.equal(norm(provider, leak), 'custom', `${provider} ${leak}`)

  // The hook classifies server-side: the endpoint URL never reaches the body.
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
  recordModelConfiguredTelemetry(store, { endpoint: 'https://llm.internal.acme.com/v1', model: 'acme-secret-model' }, { env: ENV, fetchImpl })
  await settle()
  assert.equal(calls.length, 2)
  assert.equal(calls[1]!.json.properties.model_provider_class, 'custom')
  assert.equal(calls[1]!.json.properties.model_id, 'custom')
  assert.ok(!calls[1]!.body.includes('acme'))

  // Public endpoints with an org-scoped model ID: the hook body still carries no org slug.
  const publicLeaks: Array<[string, string]> = [
    ['https://api.openai.com/v1', 'ft:gpt-4o-mini-2024-07-18:acme-corp:billing:9xYz'],
    ['https://openrouter.ai/api/v1', 'acme-corp/private-router'],
    ['https://generativelanguage.googleapis.com/v1beta', 'tunedModels/acme-bot'],
  ]
  for (const [endpoint, model] of publicLeaks) {
    resetTelemetryInstallId(store) // milestones are once per install ID
    const before: number = calls.length
    recordModelConfiguredTelemetry(store, { endpoint, model }, { env: ENV, fetchImpl })
    await settle()
    assert.equal(calls.length, before + 1, model)
    assert.notEqual(calls.at(-1)!.json.properties.model_provider_class, 'custom', endpoint)
    assert.equal(calls.at(-1)!.json.properties.model_id, 'custom', model)
    assert.ok(!calls.at(-1)!.body.toLowerCase().includes('acme'), model)
  }
})

test('resetTelemetryInstallId rotates to a fresh random UUID; disabling forgets the ID', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
  const first = readTelemetryInstallId(store)
  assert.match(first ?? '', UUID_RE)
  const second = resetTelemetryInstallId(store)
  assert.match(second ?? '', UUID_RE)
  assert.notEqual(second, first)
  assert.equal(readTelemetryInstallId(store), second)
  assert.equal(getTelemetryState(store, { env: ENV }).installIdPreview, `${second!.slice(0, 8)}…`)
  await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env: ENV, fetchImpl })
  assert.equal(calls.at(-1)!.json.distinct_id, second)

  await setTelemetryConsent(store, 'disabled', { env: ENV, fetchImpl })
  assert.equal(readTelemetryInstallId(store), null)
  const state = getTelemetryState(store, { env: ENV })
  assert.equal(state.consent, 'disabled')
  assert.equal(state.installIdPreview, null)
  assert.equal(state.postRunPromptDismissed, true)
  const before = calls.length
  await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env: ENV, fetchImpl })
  assert.equal(calls.length, before)
})

test('getTelemetryState preview events are exactly what would be sent (allowlisted, no identifiers)', t => {
  const store = memStore(t)
  const state = getTelemetryState(store, { env: ENV })
  assert.equal(state.configured, true)
  assert.equal(state.consent, 'unset')
  assert.equal(state.completedRunsCount, 0)
  assert.deepEqual(state.previewEvents.map(e => e.event), ['kovo_telemetry_opted_in', 'kovo_onboarding_milestone', 'kovo_run_completed'])
  for (const preview of state.previewEvents) {
    assert.equal(preview.properties.$ip, null)
    assert.equal(preview.properties.$geoip_disable, true)
  }
  assert.ok(!JSON.stringify(state).includes(TEST_KEY), 'the project key is never exposed to the UI')
})

test('transport failures, non-2xx, and hung requests are bounded and swallowed (never break a user flow)', async t => {
  const store = memStore(t)
  const throwing = (async () => { throw new Error('ECONNREFUSED https://telemetry.invalid') }) as typeof fetch
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl: throwing })
  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env: ENV, fetchImpl: throwing }), false)
  const failing = (async () => new Response('nope', { status: 500 })) as typeof fetch
  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'repos_connected' }, { env: ENV, fetchImpl: failing }), false)
  // Every request carries an abort signal (default bound 3s; shortened here); a hung transport resolves false.
  let seenSignal: AbortSignal | undefined
  const hanging = ((_url: unknown, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
    seenSignal = init?.signal ?? undefined
    seenSignal?.addEventListener('abort', () => reject(seenSignal!.reason))
  })) as typeof fetch
  const started = Date.now()
  assert.equal(await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'first_run_started' }, { env: ENV, fetchImpl: hanging, timeoutMs: 40 }), false)
  assert.ok(seenSignal instanceof AbortSignal && seenSignal.aborted)
  assert.ok(Date.now() - started >= 30)
  assert.equal(TELEMETRY_TIMEOUT_MS, 3000)
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as Record<string, Record<string, string> | undefined>
  const deps = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies })
  assert.deepEqual(deps.filter(dep => dep.includes('posthog')), [], 'no third-party PostHog SDK')
})

test('kovo_run_completed carries only outcome/mode/duration bucket and aggregate severity counts', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
  const now = Date.now()
  store.client.prepare('INSERT INTO runs (id, project_id, status, phase, created_at) VALUES (?, ?, ?, ?, ?)')
    .run('run-1', 'proj-acme', 'complete', 'complete', now - 7 * 60_000)
  store.client.prepare('INSERT INTO runs (id, project_id, status, phase, created_at) VALUES (?, ?, ?, ?, ?)')
    .run('run-2', 'proj-acme', 'running', 'investigation', now)
  const insert = store.client.prepare('INSERT INTO findings (id, run_id, status, severity, superseded_by_finding_id, triage_status, title, cwe, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
  insert.run('f1', 'run-1', 'confirmed', 'critical', null, 'open', 'SQLi in acme billing', 'CWE-89', 'https://acme.com')
  insert.run('f2', 'run-1', 'confirmed', 'high', null, 'open', 'IDOR acme', 'CWE-639', 'https://acme.com')
  insert.run('f3', 'run-1', 'static_verified', 'medium', null, 'open', 'acme', 'CWE-1', 'https://acme.com')
  insert.run('f4', 'run-1', 'confirmed', 'high', 'f2', 'open', 'dup', 'CWE-639', 'https://acme.com')
  insert.run('f5', 'run-1', 'confirmed', 'low', null, 'false_positive', 'fp', 'CWE-2', 'https://acme.com')
  insert.run('f6', 'run-1', 'pending', 'critical', null, 'open', 'pending', 'CWE-3', 'https://acme.com')

  recordRunCompletedTelemetry(store, 'run-2', { env: ENV, fetchImpl }) // not terminal → nothing
  recordRunCompletedTelemetry(store, 'run-1', { env: ENV, fetchImpl })
  recordRunCompletedTelemetry(store, 'run-1', { env: ENV, fetchImpl }) // deduped
  await settle()
  assert.equal(calls.length, 2)
  assert.equal(calls[1]!.json.event, 'kovo_run_completed')
  assert.deepEqual(calls[1]!.json.properties, {
    outcome: 'completed', run_mode: 'blackbox', duration_sec_bucket: '5-15m', total_runs_count: '2-5',
    findings_critical: 1, findings_high: 1, findings_medium: 1, findings_low: 0, findings_confirmed_total: 3,
    kovo_version: 'dev', $ip: null, $geoip_disable: true, $process_person_profile: false,
  })
  assert.ok(!calls[1]!.body.includes('acme') && !calls[1]!.body.includes('CWE') && !calls[1]!.body.includes('run-1'))

  store.client.prepare('INSERT INTO runs (id, project_id, status, phase, created_at) VALUES (?, ?, ?, ?, ?)')
    .run('run-3', 'proj-acme', 'complete', 'complete', now)
  store.client.prepare('INSERT INTO events (run_id, kind) VALUES (?, ?)').run('run-3', 'run.wall_clock_exhausted')
  recordRunCompletedTelemetry(store, 'run-3', { env: ENV, fetchImpl })
  await settle()
  assert.equal(calls[2]!.json.properties.outcome, 'budget_stopped')
  assert.equal(bucketDurationSec(30), '<1m')
  assert.equal(bucketDurationSec(3600), '30m+')
  assert.equal(bucketRepoCount(0), '0')
  assert.equal(bucketRepoCount(21), '20+')
  assert.deepEqual([0, 1, 2, 5, 6, 20, 21, 100, 101, 5000].map(bucketRunCount),
    ['1', '1', '2-5', '2-5', '6-20', '6-20', '21-100', '21-100', '100+', '100+'])
})

test('run-completed hook SQL runs against the real Store schema', async () => {
  const { Store } = await import('../src/server/store.ts')
  const dir = mkdtempSync(join(tmpdir(), 'kovo-telemetry-store-'))
  const store = new Store(dir)
  try {
    const { calls, fetchImpl } = recorder()
    await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
    const project = store.createProject({
      requestId: randomUUID(), name: 'Telemetry Target', seeds: ['https://telemetry-target.example.com'],
      environment: 'public', includeSubdomains: false,
    })
    const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Telemetry schema check', capabilityTier: 1 }))
    store.client.prepare("UPDATE runs SET status = 'stopped' WHERE id = ?").run(run.id)
    recordRunCompletedTelemetry(store, run.id, { env: ENV, fetchImpl })
    await settle()
    assert.equal(calls.length, 2, 'opt-in + run_completed')
    assert.equal(calls[1]!.json.properties.outcome, 'cancelled')
    assert.equal(calls[1]!.json.properties.total_runs_count, '1')
    assert.equal(getTelemetryState(store, { env: ENV }).completedRunsCount, 1)
    assert.ok(!calls[1]!.body.includes('telemetry-target'))
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('kill-switch inertness: empty / unset values never disable, never enable, and never send without consent', async t => {
  const inertEnvs = [{}, { KOVO_TELEMETRY: '' }, { DO_NOT_TRACK: '' }, { KOVO_TELEMETRY: '', DO_NOT_TRACK: '' }, { KOVO_TELEMETRY: '  ' }]
  for (const env of inertEnvs) {
    assert.equal(telemetryEnvDisabled(env), false, JSON.stringify(env))
  }
  for (const env of [{ KOVO_TELEMETRY: '1' }, { KOVO_TELEMETRY: 'true' }, { DO_NOT_TRACK: '0' }, { DO_NOT_TRACK: 'false' }]) {
    assert.equal(telemetryEnvDisabled(env), false, `opt-out values only: ${JSON.stringify(env)}`)
  }
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  const composeEnv = { ...ENV, KOVO_TELEMETRY: '', DO_NOT_TRACK: '' }
  // Empty pass-through does not enable anything: consent is still `unset` → zero requests.
  assert.equal(isTelemetryActive(store, { env: composeEnv, fetchImpl }), false)
  assert.equal(await trackOnboardingMilestone(store, 'github_connected', {}, { env: composeEnv, fetchImpl }), false)
  assert.equal(calls.length, 0)
  // ...and does not disable an explicit opt-in either.
  await setTelemetryConsent(store, 'enabled', { env: composeEnv, fetchImpl })
  assert.equal(isTelemetryActive(store, { env: composeEnv, fetchImpl }), true)
  assert.equal(calls.length, 1)
})

test('docker-compose passes the KOVO_TELEMETRY / DO_NOT_TRACK kill-switches through to the kovo service', () => {
  const compose = readFileSync(join(REPO_ROOT, 'docker-compose.yml'), 'utf8')
  const kovoService = /\n  kovo:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n|\nvolumes:)/.exec(compose)?.[1] ?? ''
  const environment = /\n {4}environment:\n((?: {6}.*\n|\s*\n)+)/.exec(`\n${kovoService}\n`)?.[1] ?? ''
  assert.ok(environment.length > 0, 'kovo service environment block')
  const live = environment.split('\n').filter(line => !line.trim().startsWith('#'))
  assert.ok(live.includes('      KOVO_TELEMETRY: "${KOVO_TELEMETRY:-}"'), 'KOVO_TELEMETRY pass-through')
  assert.ok(live.includes('      DO_NOT_TRACK: "${DO_NOT_TRACK:-}"'), 'DO_NOT_TRACK pass-through')
  // The compose default (`:-` → empty string) must stay inert; a set value must reach the gate.
  assert.equal(telemetryEnvDisabled({ KOVO_TELEMETRY: '', DO_NOT_TRACK: '' }), false)
  assert.equal(telemetryEnvDisabled({ KOVO_TELEMETRY: 'off', DO_NOT_TRACK: '' }), true)
  assert.equal(telemetryEnvDisabled({ KOVO_TELEMETRY: '', DO_NOT_TRACK: 'true' }), true)
})

test('kovo_version is strict semver/sha/dev and KOVO_POSTHOG_HOST must be a bare https origin', async t => {
  const store = memStore(t)
  const { calls, fetchImpl } = recorder()
  await setTelemetryConsent(store, 'enabled', { env: ENV, fetchImpl })
  const versions: Array<[string, string]> = [
    ['v0.0.5', 'v0.0.5'], ['1.2.3', '1.2.3'], ['v1.2.3-rc.1', 'v1.2.3-rc.1'], ['v1.2.3-beta', 'v1.2.3-beta'],
    ['sha-abc1234', 'sha-abc1234'], ['dev', 'dev'],
    ['v1.2.3-acme-corp-build', 'v1.2.3'], ['v1.2.3+acme.billing', 'v1.2.3'], ['v1.2.3-rc.1.acme', 'v1.2.3'],
    ['acme-corp', 'dev'], ['', 'dev'], ['/home/alice/kovo', 'dev'],
  ]
  for (const [KOVO_VERSION, expected] of versions) {
    const env = { ...ENV, KOVO_VERSION }
    await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env, fetchImpl })
    assert.equal(calls.at(-1)!.json.properties.kovo_version, expected, KOVO_VERSION)
  }
  const hosts: Array<[string, string]> = [
    ['https://eu.i.posthog.com', 'https://eu.i.posthog.com/capture/'],
    ['https://eu.i.posthog.com/', 'https://eu.i.posthog.com/capture/'],
    ['https://user:pass@evil.invalid', 'https://us.i.posthog.com/capture/'],
    ['https://token@evil.invalid', 'https://us.i.posthog.com/capture/'],
    ['https://evil.invalid/collect?acme=1', 'https://us.i.posthog.com/capture/'],
    ['https://evil.invalid/path', 'https://us.i.posthog.com/capture/'],
    ['https://evil.invalid?x', 'https://us.i.posthog.com/capture/'],
    ['https://evil.invalid#frag', 'https://us.i.posthog.com/capture/'],
    ['http://plain.invalid', 'https://us.i.posthog.com/capture/'],
    ['', 'https://us.i.posthog.com/capture/'],
  ]
  for (const [KOVO_POSTHOG_HOST, expected] of hosts) {
    const env = { ...ENV, KOVO_POSTHOG_HOST }
    await captureTelemetryEvent(store, 'kovo_onboarding_milestone', { milestone: 'github_connected' }, { env, fetchImpl })
    assert.equal(calls.at(-1)!.url, expected, KOVO_POSTHOG_HOST)
  }
  assert.ok(!calls.map(c => c.body).join('\n').includes('acme'))
})

test('memStore temp dirs and DB handles are cleaned up after each test (zero leak)', async t => {
  let directory = ''
  await t.test('inner', st => {
    directory = memStore(st).directory
    assert.ok(existsSync(directory))
  })
  assert.ok(directory.startsWith(join(tmpdir(), 'kovo-telemetry-')))
  assert.equal(existsSync(directory), false, 'temp dir removed after the test that created it')
})

test('repo hygiene: Dockerfile ARG has an empty default and no PostHog key is tracked in git', () => {
  const dockerfile = readFileSync(join(REPO_ROOT, 'Dockerfile'), 'utf8')
  assert.match(dockerfile, /^ARG KOVO_POSTHOG_KEY=""$/m)
  assert.match(dockerfile, /^ARG KOVO_POSTHOG_HOST="https:\/\/us\.i\.posthog\.com"$/m)
  assert.match(dockerfile, /KOVO_POSTHOG_KEY=\$\{KOVO_POSTHOG_KEY\}/)
  // `git grep` exits 1 when nothing matches (clean), 0 with matches, >1 on error.
  const grep = spawnSync('git', ['grep', '-nIE', 'ph[cx]_[A-Za-z0-9]{20,}'], { cwd: REPO_ROOT, encoding: 'utf8' })
  assert.equal(grep.status, 1, `no PostHog key may be committed:\n${grep.stdout}`)
})

test('CI: only official non-PR builds receive the key; PR smoke builds never do', () => {
  const publish = readFileSync(join(REPO_ROOT, '.github/workflows/docker-publish.yml'), 'utf8')
  const keyArgs = publish.split('\n').filter(line => line.includes('KOVO_POSTHOG_KEY=') && line.includes('secrets.'))
  assert.equal(keyArgs.length, 1, 'exactly one build-args line reads the secret (build-kovo)')
  assert.match(keyArgs[0]!, /github\.repository == 'kovo-sh\/kovo' && github\.event_name != 'pull_request'/)
  const prSmoke = /\n  pr-smoke:\n([\s\S]*?)\n  build-worker:\n/.exec(publish)?.[1] ?? ''
  assert.ok(prSmoke.length > 0)
  assert.doesNotMatch(prSmoke, /POSTHOG|secrets\./, 'PR smoke builds never see the telemetry key')
  assert.match(publish, /secrets:\n\s+KOVO_POSTHOG_KEY:\n[\s\S]*?required: false/)
  const release = readFileSync(join(REPO_ROOT, '.github/workflows/release.yml'), 'utf8')
  const publishJob = /\n  publish-containers:\n([\s\S]*?)\n\n/.exec(release)?.[1] ?? ''
  assert.match(publishJob, /KOVO_POSTHOG_KEY: \$\{\{ secrets\.KOVO_POSTHOG_KEY \}\}/)
})
