/**
 * SPEEDUP-DYAD S1 behavioral guards (dyad.sh 21-host scan: Phase 0 took 350s):
 * 1. `mapOriginsWithConcurrency` fans Phase-0 per-origin work across DISTINCT origins in bounded lanes
 *    (default 6, `KOVO_PHASE0_ORIGIN_CONCURRENCY` clamped 1..12), starting in priority order and
 *    returning results in input order.
 * 2. `createPhase0Semaphore` never exceeds its permit count (direct hand-off to FIFO waiters).
 * 3. The Phase-0 subdomain pass reuses a fresh identical scope-review pass instead of re-querying
 *    CT/DNS, and refuses reuse whenever it could hide a host a fresh pass would surface.
 * 4. Egress HTTP/1.1 dial honors `timeoutMs` during TCP connect (a blackholed SYN used to hang >80s).
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { test } from 'node:test'
import {
  createPhase0Semaphore,
  mapOriginsWithConcurrency,
  resolvePhase0BrowserConcurrency,
  resolvePhase0OriginConcurrency,
} from '../src/server/discovery/providers/phase0-concurrency.ts'
import { discoverSubdomainsForOrigins, type SubdomainDnsResolver } from '../src/server/discovery/surface/subdomain-discovery.ts'
import { egressFetch } from '../src/server/boundary/egress/gateway.ts'
import { resolveTargetLoadPolicy } from '../src/server/target-load-policy.ts'

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

function withEnv(t: { after: (fn: () => void) => void }, key: string, value: string | undefined): void {
  const prev = process.env[key]
  if (value === undefined) delete process.env[key]
  else process.env[key] = value
  t.after(() => {
    if (prev === undefined) delete process.env[key]
    else process.env[key] = prev
  })
}

const SIX_ORIGINS = Array.from({ length: 6 }, (_, i) => `https://h${i}.speedup.example`)

test('mapOriginsWithConcurrency probes 6 delayed origins in parallel and keeps input order', async t => {
  withEnv(t, 'KOVO_PHASE0_ORIGIN_CONCURRENCY', undefined)
  const started: string[] = []
  const t0 = Date.now()
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (origin, index) => {
    started.push(origin)
    await sleep(100)
    return `${index}:${new URL(origin).hostname}`
  })
  const elapsed = Date.now() - t0
  assert.ok(elapsed < 250, `expected parallel wall time < 250ms, got ${elapsed}ms (serial would be >= 600ms)`)
  assert.deepEqual(results, SIX_ORIGINS.map((o, i) => `${i}:${new URL(o).hostname}`))
  assert.deepEqual(started, SIX_ORIGINS, 'origins must START in priority (input) order')
})

test('mapOriginsWithConcurrency respects KOVO_PHASE0_ORIGIN_CONCURRENCY and stays bounded', async t => {
  withEnv(t, 'KOVO_PHASE0_ORIGIN_CONCURRENCY', '2')
  let inFlight = 0
  let peak = 0
  const t0 = Date.now()
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (_origin, index) => {
    inFlight += 1
    peak = Math.max(peak, inFlight)
    await sleep(40)
    inFlight -= 1
    return index
  })
  assert.equal(peak, 2)
  assert.ok(Date.now() - t0 >= 110, 'three waves of 40ms with two lanes')
  assert.deepEqual(results, [0, 1, 2, 3, 4, 5])

  let serialPeak = 0
  let serialInFlight = 0
  await mapOriginsWithConcurrency(SIX_ORIGINS, async () => {
    serialInFlight += 1
    serialPeak = Math.max(serialPeak, serialInFlight)
    await sleep(5)
    serialInFlight -= 1
  }, { concurrency: 1 })
  assert.equal(serialPeak, 1, 'explicit concurrency overrides env')
})

test('mapOriginsWithConcurrency stops claiming origins once shouldStop fires', async () => {
  let claimed = 0
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (_o, index) => {
    claimed += 1
    await sleep(5)
    return index
  }, { concurrency: 2, shouldStop: () => claimed >= 2 })
  assert.equal(claimed, 2)
  assert.deepEqual(results, [0, 1, undefined, undefined, undefined, undefined])
})

test('origin/browser lane resolvers clamp env and agree with the target-load policy snapshot', () => {
  assert.equal(resolvePhase0OriginConcurrency(undefined), 6)
  assert.equal(resolvePhase0OriginConcurrency(''), 6)
  assert.equal(resolvePhase0OriginConcurrency('garbage'), 6)
  assert.equal(resolvePhase0OriginConcurrency('0'), 6)
  assert.equal(resolvePhase0OriginConcurrency('3'), 3)
  assert.equal(resolvePhase0OriginConcurrency('99'), 12)
  assert.equal(resolvePhase0BrowserConcurrency(undefined), 3)
  assert.equal(resolvePhase0BrowserConcurrency('99'), 4)
  for (const raw of [undefined, '1', '5', '12', '40']) {
    const env = raw === undefined ? {} : { KOVO_PHASE0_ORIGIN_CONCURRENCY: raw }
    assert.equal(resolveTargetLoadPolicy({ env }).lanes.phase0OriginConcurrency, resolvePhase0OriginConcurrency(raw))
  }
})

test('createPhase0Semaphore never exceeds its permit count under contention', async () => {
  const sem = createPhase0Semaphore(2)
  let inFlight = 0
  let peak = 0
  const task = async () => {
    inFlight += 1
    peak = Math.max(peak, inFlight)
    await sleep(10)
    inFlight -= 1
  }
  await Promise.all(Array.from({ length: 8 }, () => sem.withPermit(task)))
  assert.equal(peak, 2)
  assert.equal(sem.active, 0)

  const ctl = new AbortController()
  const blocker = sem.withPermit(() => sleep(30))
  const blocker2 = sem.withPermit(() => sleep(30))
  const waiting = sem.withPermit(async () => 'never', ctl.signal)
  ctl.abort()
  await assert.rejects(waiting, /aborted/)
  await Promise.all([blocker, blocker2])
  assert.equal(sem.active, 0)
})

interface CountingDeps {
  fetchImpl: typeof fetch
  dnsResolver: SubdomainDnsResolver
  counts: { fetch: number; dns: number }
}

/** Hermetic passive sources: every CT source answers cleanly (empty), DNS sweep finds `api`/`admin`. */
function countingDeps(apex: string): CountingDeps {
  const counts = { fetch: 0, dns: 0 }
  const live = new Set([`api.${apex}`, `admin.${apex}`])
  const fetchImpl = (async (input: string | URL | Request) => {
    counts.fetch += 1
    const url = String(input instanceof Request ? input.url : input)
    const body = url.includes('hackertarget') ? '' : '[]'
    return new Response(body, { status: 200, headers: { 'content-type': url.includes('hackertarget') ? 'text/plain' : 'application/json' } })
  }) as typeof fetch
  const dnsResolver: SubdomainDnsResolver = async host => {
    counts.dns += 1
    return live.has(host) ? { cnames: [], addresses: ['93.184.216.34'] } : { cnames: [], addresses: [] }
  }
  return { fetchImpl, dnsResolver, counts }
}

test('Phase-0 subdomain pass reuses the fresh scope-review pass for the same seeds (no second CT/DNS pass)', async t => {
  withEnv(t, 'KOVO_SUBDOMAIN_REUSE_TTL_MS', undefined)
  const apex = 'kovo-reuse-a.com'
  const deps = countingDeps(apex)
  const opts = { fetchImpl: deps.fetchImpl, dnsResolver: deps.dnsResolver, retryDelayMs: 0, wildcardProbeLabel: 'kovo-nx-fixed' }

  // Pass 1 — scope review (`discovery.subdomains_discovered`) from the project seed.
  const first = await discoverSubdomainsForOrigins([`https://${apex}`], opts)
  assert.deepEqual(first.warnings, [])
  assert.deepEqual(first.discovered.map(d => d.hostname).sort(), [`admin.${apex}`, `api.${apex}`])
  assert.equal(first.reusedApexes, undefined)
  const after1 = { ...deps.counts }
  assert.ok(after1.fetch > 0 && after1.dns > 0)

  // Pass 2 — Phase 0 with the approved origins (seed + an approved discovered host).
  const second = await discoverSubdomainsForOrigins([`https://${apex}`, `https://api.${apex}`], opts)
  assert.deepEqual(deps.counts, after1, 'no CT fetch or DNS lookup on the duplicate pass')
  assert.deepEqual(second.reusedApexes, [apex])
  assert.deepEqual(second.queriedApexes, [apex])
  assert.deepEqual(second.discovered.map(d => d.hostname), [`admin.${apex}`], 'approved hosts are excluded exactly like a fresh pass')
  assert.equal(second.discovered[0]!.parentOrigin, `https://${apex}`)
  assert.equal(second.discovered[0]!.origin, `https://admin.${apex}`)
})

test('subdomain reuse is refused when it could hide hosts or deps/config differ', async t => {
  withEnv(t, 'KOVO_SUBDOMAIN_REUSE_TTL_MS', undefined)
  const apex = 'kovo-reuse-b.com'
  const deps = countingDeps(apex)
  const opts = { fetchImpl: deps.fetchImpl, dnsResolver: deps.dnsResolver, retryDelayMs: 0, wildcardProbeLabel: 'kovo-nx-fixed' }
  // Pass 1 excluded `admin` as a seed; a later pass that no longer excludes it must re-discover it.
  await discoverSubdomainsForOrigins([`https://${apex}`, `https://admin.${apex}`], opts)
  const before = deps.counts.fetch
  const fresh = await discoverSubdomainsForOrigins([`https://${apex}`], opts)
  assert.ok(deps.counts.fetch > before, 'a dropped seed host forces a fresh pass')
  assert.equal(fresh.reusedApexes, undefined)
  assert.deepEqual(fresh.discovered.map(d => d.hostname).sort(), [`admin.${apex}`, `api.${apex}`])

  // Different injected resolver identity => fresh pass.
  const other = countingDeps(apex)
  const viaOther = await discoverSubdomainsForOrigins([`https://${apex}`], { ...opts, dnsResolver: other.dnsResolver })
  assert.equal(viaOther.reusedApexes, undefined)
  assert.ok(other.counts.dns > 0)

  // Different maxCandidates => fresh pass; TTL 0 disables reuse entirely.
  const capped = await discoverSubdomainsForOrigins([`https://${apex}`], { ...opts, dnsResolver: other.dnsResolver, maxCandidates: 1 })
  assert.equal(capped.reusedApexes, undefined)
  withEnv(t, 'KOVO_SUBDOMAIN_REUSE_TTL_MS', '0')
  const fetchBefore = deps.counts.fetch
  const disabled = await discoverSubdomainsForOrigins([`https://${apex}`], opts)
  assert.equal(disabled.reusedApexes, undefined)
  assert.ok(deps.counts.fetch > fetchBefore)
})

test('subdomain reuse never caches an apex whose pass hit a source error', async t => {
  withEnv(t, 'KOVO_SUBDOMAIN_REUSE_TTL_MS', undefined)
  const apex = 'kovo-reuse-c.com'
  const deps = countingDeps(apex)
  const failingFetch = (async () => new Response('busy', { status: 503 })) as typeof fetch
  const opts = { fetchImpl: failingFetch, dnsResolver: deps.dnsResolver, retryDelayMs: 0, wildcardProbeLabel: 'kovo-nx-fixed' }
  const first = await discoverSubdomainsForOrigins([`https://${apex}`], opts)
  assert.ok(first.warnings.length > 0)
  const dnsBefore = deps.counts.dns
  const second = await discoverSubdomainsForOrigins([`https://${apex}`], opts)
  assert.equal(second.reusedApexes, undefined)
  assert.ok(deps.counts.dns > dnsBefore, 'errored apex is re-queried')
})

/**
 * Hermetic blackhole: a loopback listener with backlog 0 whose accept queue is pre-filled and never
 * drained, so Linux silently drops further SYNs and `connect()` hangs (like an unreachable IP).
 */
function startBlackhole(): Promise<{ port: number; stop: () => void } | null> {
  if (process.platform !== 'linux') return Promise.resolve(null)
  if (spawnSync('python3', ['-c', 'pass']).status !== 0) return Promise.resolve(null)
  const script = [
    'import socket, sys, time',
    's = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(0)',
    'port = s.getsockname()[1]; fill = []',
    'for _ in range(3):',
    '    c = socket.socket(); c.setblocking(False)',
    '    try: c.connect(("127.0.0.1", port))',
    '    except BlockingIOError: pass',
    '    fill.append(c)',
    'time.sleep(0.3); print(port, flush=True); time.sleep(60)',
  ].join('\n')
  const child = spawn('python3', ['-c', script], { stdio: ['ignore', 'pipe', 'ignore'] })
  return new Promise(resolve => {
    let buf = ''
    child.stdout.on('data', (chunk: Buffer) => {
      buf += chunk.toString()
      const port = Number.parseInt(buf.trim(), 10)
      if (buf.includes('\n') && Number.isFinite(port)) resolve({ port, stop: () => child.kill('SIGKILL') })
    })
    child.once('exit', () => resolve(null))
  })
}

test('egressFetch aborts a blackholed TCP connect within its timeout budget', async t => {
  const hole = await startBlackhole()
  if (!hole) {
    t.skip('blackhole listener unavailable (needs linux + python3)')
    return
  }
  t.after(hole.stop)
  const t0 = Date.now()
  await assert.rejects(
    egressFetch(`http://127.0.0.1:${hole.port}/`, {}, { allowLocalLab: true, allowHttp: true, timeoutMs: 400 }),
    /timed out after 400ms/,
  )
  const elapsed = Date.now() - t0
  assert.ok(elapsed < 2_500, `connect must abort near timeoutMs (400ms), took ${elapsed}ms`)
})
