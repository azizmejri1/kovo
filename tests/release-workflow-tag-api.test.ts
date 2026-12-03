/**
 * V005-PROMOTE-FIX behavioral contract for the two release-path fixes:
 *
 *  1. `release.yml` `approve-and-tag` creates the annotated release tag through the GitHub Git Data
 *     REST API (`gh api`), never `git push` (which git-receive-pack rejects for a `contents: write`
 *     App when the tagged commit's workflows differ from `main`). The real step script is executed
 *     against a fake `gh` that simulates the API: create, idempotent reuse (annotated + lightweight),
 *     fail-closed on a different commit, concurrent-create race, and promote_from TOCTOU.
 *  2. `release-smoke-vm.sh` accepts a clean-site scan (`workerCount >= 1`, zero replay-verification
 *     worker containers) only when the hardened `kovo-worker` image handshake succeeded.
 *  3. Layer 4 clean-room KVM hard invariants (ROBUST-TEST-PLAN: a): the final scorecard gate also
 *     requires the README compose + docker-proxy (`EXEC: "0"`) topology, `browserSandboxOk`,
 *     `zeroInternalProviderStrings`, `turnsUsed > 0 => durableTranscriptTurns > 0` (read from
 *     `kovo.sqlite` + `agent-sessions/*.sqlite` on disk), and `phase0Completed || endpointsCount >= 1`.
 *
 * Hermetic: no network, no Docker, no real GitHub API.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const RELEASE_YML = join(ROOT, '.github', 'workflows', 'release.yml')
const SMOKE_VM = join(ROOT, 'scripts', 'release-smoke-vm.sh')

const REPO = 'kovo-sh/kovo'
const RELEASE_SHA = 'a'.repeat(40)
const OTHER_SHA = 'b'.repeat(40)
const TAG_OBJ_SHA = 'c'.repeat(40)

type Step = { name?: string; run?: string; uses?: string; env?: Record<string, string>; with?: Record<string, unknown> }
type Job = { permissions?: Record<string, string>; steps?: Step[] }

function loadApproveJob(): Job {
  const py = spawnSync(
    'python3',
    ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
    { input: readFileSync(RELEASE_YML, 'utf8'), encoding: 'utf8' },
  )
  assert.equal(py.status, 0, `release.yml is not valid YAML: ${py.stderr}`)
  const job = (JSON.parse(py.stdout) as { jobs: Record<string, Job> }).jobs['approve-and-tag']
  assert.ok(job, 'release.yml must define approve-and-tag')
  return job
}

function tagStep(job: Job): Step {
  const step = job.steps?.find(s => typeof s.run === 'string' && s.run.includes('git/tags'))
  assert.ok(step?.run, 'approve-and-tag must have a Git Data API tag step')
  return step
}

type RefObj = { type: 'commit' | 'tag'; sha: string }
type GhState = {
  refs: Record<string, RefObj>
  tagObjects: Record<string, { object: RefObj }>
  /** When set, POST git/refs first lets a concurrent writer create this ref, then answers 422. */
  raceRef?: RefObj
  calls: Array<{ method: string; path: string; fields: Record<string, string> }>
}

// Minimal `gh api` simulator: GET git/ref/tags/<t>, GET git/tags/<sha>, POST git/tags, POST git/refs.
const FAKE_GH = `#!/usr/bin/env node
const fs = require('node:fs')
const statePath = process.env.FAKE_GH_STATE
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'))
const args = process.argv.slice(2)
if (args.shift() !== 'api') { process.stderr.write('fake gh: only api is supported\\n'); process.exit(2) }
let method = 'GET', path = '', jqExpr = ''
const fields = {}
while (args.length) {
  const a = args.shift()
  if (a === '--method' || a === '-X') method = args.shift()
  else if (a === '-f' || a === '-F' || a === '--raw-field' || a === '--field') {
    const kv = args.shift(); const i = kv.indexOf('='); fields[kv.slice(0, i)] = kv.slice(i + 1)
  } else if (a === '--jq' || a === '-q') jqExpr = args.shift()
  else path = a
}
if (!process.env.GH_TOKEN) { process.stderr.write('gh: missing token (HTTP 401)\\n'); process.exit(1) }
state.calls.push({ method, path, fields })
const save = () => fs.writeFileSync(statePath, JSON.stringify(state))
const out = obj => { save(); process.stdout.write((jqExpr === '.sha' ? obj.sha : JSON.stringify(obj)) + '\\n'); process.exit(0) }
const fail = (msg) => { save(); process.stderr.write('gh: ' + msg + '\\n'); process.exit(1) }
const prefix = 'repos/${REPO}/'
if (!path.startsWith(prefix)) fail('Not Found (HTTP 404)')
const rel = path.slice(prefix.length)
if (method === 'GET' && rel.startsWith('git/ref/tags/')) {
  const ref = 'refs/tags/' + rel.slice('git/ref/tags/'.length)
  if (!state.refs[ref]) fail('Not Found (HTTP 404)')
  out({ ref, object: state.refs[ref] })
}
if (method === 'GET' && rel.startsWith('git/tags/')) {
  const sha = rel.slice('git/tags/'.length)
  if (!state.tagObjects[sha]) fail('Not Found (HTTP 404)')
  out({ sha, object: state.tagObjects[sha].object })
}
if (method === 'POST' && rel === 'git/tags') {
  const sha = '${TAG_OBJ_SHA}'
  state.tagObjects[sha] = { object: { type: fields.type, sha: fields.object } }
  out({ sha, tag: fields.tag })
}
if (method === 'POST' && rel === 'git/refs') {
  if (state.raceRef) { state.refs[fields.ref] = state.raceRef; delete state.raceRef }
  if (state.refs[fields.ref]) fail('Reference already exists (HTTP 422)')
  state.refs[fields.ref] = { type: state.tagObjects[fields.sha] ? 'tag' : 'commit', sha: fields.sha }
  out({ ref: fields.ref, object: state.refs[fields.ref] })
}
fail('unexpected ' + method + ' ' + path + ' (HTTP 500)')
`

// Any git invocation (e.g. a `git push` regression) is recorded and fails the step.
const FAKE_GIT = `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$FAKE_GIT_LOG"
exit 97
`

function runTagStep(initial: Partial<GhState>, env: { PROMOTE_FROM?: string; RELEASE_VERSION?: string } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tag-api-'))
  try {
    const bin = join(dir, 'bin')
    spawnSync('mkdir', ['-p', bin])
    writeFileSync(join(bin, 'gh'), FAKE_GH)
    writeFileSync(join(bin, 'git'), FAKE_GIT)
    chmodSync(join(bin, 'gh'), 0o755)
    chmodSync(join(bin, 'git'), 0o755)
    const statePath = join(dir, 'state.json')
    const state: GhState = { refs: {}, tagObjects: {}, calls: [], ...initial }
    writeFileSync(statePath, JSON.stringify(state))
    const scriptPath = join(dir, 'step.sh')
    writeFileSync(scriptPath, tagStep(loadApproveJob()).run!)
    const summaryPath = join(dir, 'summary.md')
    writeFileSync(summaryPath, '')
    const res = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', scriptPath], {
      encoding: 'utf8',
      env: {
        PATH: `${bin}:${process.env.PATH}`,
        HOME: dir,
        GH_TOKEN: 'fake-app-token',
        GITHUB_REPOSITORY: REPO,
        GITHUB_STEP_SUMMARY: summaryPath,
        RELEASE_VERSION: env.RELEASE_VERSION ?? 'v0.0.5',
        RELEASE_SHA,
        PUBLISH_LATEST: 'true',
        PROMOTE_FROM: env.PROMOTE_FROM ?? '',
        FAKE_GH_STATE: statePath,
        FAKE_GIT_LOG: join(dir, 'git.log'),
      },
    })
    let gitLog = ''
    try { gitLog = readFileSync(join(dir, 'git.log'), 'utf8') } catch { /* no git calls */ }
    return {
      status: res.status,
      stdout: res.stdout,
      stderr: res.stderr,
      state: JSON.parse(readFileSync(statePath, 'utf8')) as GhState,
      summary: readFileSync(summaryPath, 'utf8'),
      gitLog,
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const posts = (s: GhState) => s.calls.filter(c => c.method === 'POST')

test('approve-and-tag keeps kovo-release-bot least-privilege (contents: write only, no workflows) and passes GH_TOKEN from the App token', () => {
  const job = loadApproveJob()
  assert.deepEqual(job.permissions, { contents: 'read' })
  const mint = job.steps?.find(s => s.uses?.startsWith('actions/create-github-app-token@'))
  assert.ok(mint, 'approve-and-tag must mint the release App token')
  const permKeys = Object.keys(mint.with ?? {}).filter(k => k.startsWith('permission-'))
  assert.deepEqual(permKeys, ['permission-contents'])
  assert.equal(mint.with?.['permission-contents'], 'write')
  const step = tagStep(job)
  assert.equal(step.env?.GH_TOKEN, '${{ steps.app-token.outputs.token }}')
})

test('approve-and-tag creates an annotated tag object + ref via the Git Data API when the tag is absent (no git push)', () => {
  const r = runTagStep({})
  assert.equal(r.status, 0, r.stderr + r.stdout)
  assert.equal(r.gitLog, '', 'the tag step must not invoke git at all')
  const [createTag, createRef] = posts(r.state)
  assert.equal(posts(r.state).length, 2)
  assert.equal(createTag?.path, `repos/${REPO}/git/tags`)
  assert.equal(createTag?.fields.tag, 'v0.0.5')
  assert.equal(createTag?.fields.message, 'Release v0.0.5')
  assert.equal(createTag?.fields.object, RELEASE_SHA)
  assert.equal(createTag?.fields.type, 'commit')
  assert.equal(createTag?.fields['tagger[name]'], 'kovo-release-bot[bot]')
  assert.equal(createTag?.fields['tagger[email]'], 'kovo-release-bot[bot]@users.noreply.github.com')
  assert.match(createTag?.fields['tagger[date]'] ?? '', /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/)
  assert.deepEqual(createRef, { method: 'POST', path: `repos/${REPO}/git/refs`, fields: { ref: 'refs/tags/v0.0.5', sha: TAG_OBJ_SHA } })
  assert.deepEqual(r.state.refs['refs/tags/v0.0.5'], { type: 'tag', sha: TAG_OBJ_SHA })
  assert.ok(r.summary.includes('tag created'))
  assert.equal(r.stdout.includes('fake-app-token') || r.stderr.includes('fake-app-token'), false, 'token must never be echoed')
})

test('approve-and-tag promote_from: verifies the prerelease tag commit and records it in the tag message', () => {
  const r = runTagStep(
    { refs: { 'refs/tags/v0.0.5-rc.1': { type: 'tag', sha: OTHER_SHA } }, tagObjects: { [OTHER_SHA]: { object: { type: 'commit', sha: RELEASE_SHA } } } },
    { PROMOTE_FROM: 'v0.0.5-rc.1' },
  )
  assert.equal(r.status, 0, r.stderr + r.stdout)
  assert.equal(posts(r.state)[0]?.fields.message, 'Release v0.0.5 (promoted by digest from v0.0.5-rc.1)')
  assert.ok(r.summary.includes('Promoted by digest from'))
})

test('approve-and-tag promote_from fails closed when the prerelease tag moved to another commit', () => {
  const r = runTagStep(
    { refs: { 'refs/tags/v0.0.5-rc.1': { type: 'commit', sha: OTHER_SHA } } },
    { PROMOTE_FROM: 'v0.0.5-rc.1' },
  )
  assert.notEqual(r.status, 0)
  assert.equal(posts(r.state).length, 0)
  assert.ok(r.stdout.includes('promote_from tag v0.0.5-rc.1 now points to'))
})

test('approve-and-tag is idempotent when the tag already resolves to the same commit (annotated and lightweight)', () => {
  for (const initial of [
    { refs: { 'refs/tags/v0.0.5': { type: 'tag' as const, sha: TAG_OBJ_SHA } }, tagObjects: { [TAG_OBJ_SHA]: { object: { type: 'commit' as const, sha: RELEASE_SHA } } } },
    { refs: { 'refs/tags/v0.0.5': { type: 'commit' as const, sha: RELEASE_SHA } } },
  ]) {
    const r = runTagStep(initial)
    assert.equal(r.status, 0, r.stderr + r.stdout)
    assert.equal(posts(r.state).length, 0, 'an existing matching tag must not be re-created')
    assert.ok(r.stdout.includes('reusing it (idempotent)'))
    assert.ok(r.summary.includes('tag reused'))
  }
})

test('approve-and-tag fails closed when the tag already exists at a different commit (annotated and lightweight)', () => {
  for (const initial of [
    { refs: { 'refs/tags/v0.0.5': { type: 'tag' as const, sha: TAG_OBJ_SHA } }, tagObjects: { [TAG_OBJ_SHA]: { object: { type: 'commit' as const, sha: OTHER_SHA } } } },
    { refs: { 'refs/tags/v0.0.5': { type: 'commit' as const, sha: OTHER_SHA } } },
  ]) {
    const r = runTagStep(initial)
    assert.notEqual(r.status, 0)
    assert.equal(posts(r.state).length, 0, 'must never overwrite an existing tag')
    assert.ok(r.stdout.includes(`Tag v0.0.5 already exists at ${OTHER_SHA}, refusing to overwrite for ${RELEASE_SHA}`))
  }
})

test('approve-and-tag tolerates a concurrent create of the same commit but fails closed on a racing different commit', () => {
  const same = runTagStep({ raceRef: { type: 'commit', sha: RELEASE_SHA } })
  assert.equal(same.status, 0, same.stderr + same.stdout)
  assert.ok(same.stdout.includes('created concurrently'))

  const different = runTagStep({ raceRef: { type: 'commit', sha: OTHER_SHA } })
  assert.notEqual(different.status, 0)
  assert.ok(different.stdout.includes(`it now resolves to '${OTHER_SHA}'`))
})

// ---------------------------------------------------------------------------------------------
// release-smoke-vm.sh: clean-site worker assertion + hardened worker image handshake.

function vmDriver(): string {
  const res = spawnSync('bash', ['-c', 'source "$1" && vm_driver_sh', 'driver', SMOKE_VM], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
  return res.stdout
}

function finalAssertion(driver: string): string {
  const m = driver.match(/printf 'KOVO_SMOKE_SUMMARY=%s\\n' "\$summary"\njq -e '([\s\S]*?)' >\/dev\/null <<<"\$summary"/)
  assert.ok(m, 'driver must end with a jq -e scorecard assertion on $summary')
  return m[1]!
}

const CLEAN_SITE_SCORECARD = {
  healthHttp: 200, uiUnauthHttp: 401, uiHttp: 200, modelProfileSeeded: true, cliExit: 0, runId: 'run_1', runUiHttp: 200,
  status: 'complete', probes: 4, findings: 0, costUsd: 0.0006, budgetUsd: 0.5, workerCount: 2, workerContainersStarted: 0,
  workerImageHandshakeOk: true, composeTopologyOk: true, dockerProxyExecBlocked: true,
  browserSandboxOk: true, zeroInternalProviderStrings: true,
  turnsUsed: 12, durableTranscriptTurns: 12, phase0Completed: true, endpointsCount: 7,
  errors: { workerAssignmentsFailed: 0, workerContainerCrashes: 0, serverRestarts: 0, serverState: 'running', fatalLogMarkers: 0 },
}

function scorecardPasses(filter: string, card: object): boolean {
  return spawnSync('jq', ['-e', filter], { input: JSON.stringify(card), encoding: 'utf8' }).status === 0
}

test('release smoke scorecard: a clean-site scan (workerCount>=1, 0 worker containers) passes only with a good worker image handshake', () => {
  const filter = finalAssertion(vmDriver())
  assert.equal(scorecardPasses(filter, CLEAN_SITE_SCORECARD), true, 'the v0.0.5-rc.1 clean-site scorecard must pass')
  assert.equal(scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, workerCount: 0, workerContainersStarted: 1 }), true)
  assert.equal(scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, workerImageHandshakeOk: false }), false)
  assert.equal(scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, workerCount: 0, workerContainersStarted: 0 }), false)
  const { workerImageHandshakeOk: _omit, ...noHandshake } = CLEAN_SITE_SCORECARD
  assert.equal(scorecardPasses(filter, noHandshake), false, 'a missing handshake field must fail closed')
  assert.equal(scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, errors: { ...CLEAN_SITE_SCORECARD.errors, workerContainerCrashes: 1 } }), false)
})

function runHandshake(dockerBody: string): { ok: string; argv: string } {
  const driver = vmDriver()
  const start = driver.indexOf('step=worker-image-handshake')
  const end = driver.indexOf('\n# end worker-image-handshake', start)
  assert.ok(start > 0 && end > start, 'driver must run a worker-image-handshake step')
  assert.ok(driver.indexOf('step=compose-up') < start, 'the handshake runs through docker-proxy, after compose up')
  assert.ok(start < driver.indexOf('step=bounded-scan'), 'the handshake runs before the scan window (not a worker start)')
  const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-handshake-'))
  try {
    writeFileSync(join(dir, 'docker'), `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "$ARGV_LOG"\n${dockerBody}\n`)
    chmodSync(join(dir, 'docker'), 0o755)
    const script = [
      'set -euo pipefail',
      'say() { printf "[vm] %s\\n" "$*" >&2; }',
      'WORKER_IMAGE=ghcr.io/kovo-sh/kovo-worker:v0.0.5; CONTAINER=kovo-ctr; worker_handshake_ok=false',
      driver.slice(start, end),
      'printf "%s\\n" "$worker_handshake_ok"',
    ].join('\n')
    const res = spawnSync('bash', ['-c', script], {
      encoding: 'utf8',
      env: { PATH: `${dir}:${process.env.PATH}`, ARGV_LOG: join(dir, 'argv') },
    })
    assert.equal(res.status, 0, res.stderr)
    let argv = ''
    try { argv = readFileSync(join(dir, 'argv'), 'utf8') } catch { /* docker never ran */ }
    return { ok: res.stdout.trim(), argv }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('release smoke VM: worker image handshake runs a hardened sibling container and records workerImageHandshakeOk', () => {
  const good = runHandshake(`printf '{"sentinel":"%s","ok":true,"uid":10001}\\n' "\${@: -1}"`)
  assert.equal(good.ok, 'true')
  const argv = good.argv.split('\n')
  for (const flag of ['--rm', '--read-only', '--network', 'none', '--cap-drop', 'ALL', 'no-new-privileges:true', '10001:10001']) {
    assert.ok(argv.includes(flag), `handshake must pass ${flag}`)
  }
  assert.ok(argv.includes('ghcr.io/kovo-sh/kovo-worker:v0.0.5'), 'handshake must run the pulled worker image')
  // Through docker-proxy: the kovo container's own Docker client (DOCKER_HOST=tcp://docker-proxy:2375).
  assert.deepEqual(argv.slice(0, 4), ['exec', 'kovo-ctr', 'docker', 'run'], 'handshake must run via docker exec <kovo> docker run')

  assert.equal(runHandshake(`printf '{"sentinel":"%s","ok":true,"uid":0}\\n' "\${@: -1}"`).ok, 'false', 'root uid must fail')
  assert.equal(runHandshake(`echo 'not json'`).ok, 'false')
  assert.equal(runHandshake(`echo 'boom' >&2; exit 125`).ok, 'false', 'a failed docker run must record false, not abort the driver')

  const driver = vmDriver()
  assert.ok(driver.includes('workerContainersStarted: $workerStarts, workerImageHandshakeOk: $workerHandshake'),
    'scorecard must print workerContainersStarted and workerImageHandshakeOk')
  assert.ok(driver.includes('workerCount: ($scan.workerCount // 0)'), 'scorecard must still print workerCount')
})

// ---------------------------------------------------------------------------------------------
// Layer 4 clean-room KVM hard invariants (ROBUST-TEST-PLAN: a).

test('release smoke scorecard: every Layer 4 hard invariant is required (StatusGator regression fails)', () => {
  const filter = finalAssertion(vmDriver())
  const pass = (patch: object) => scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, ...patch })
  assert.equal(pass({}), true, 'all invariants true must pass')
  assert.equal(pass({ turnsUsed: 48, durableTranscriptTurns: 0 }), false, 'turnsUsed 48 with 0 durable transcripts (StatusGator) must fail')
  assert.equal(pass({ turnsUsed: 0, durableTranscriptTurns: 0 }), true, 'a run with no turns needs no transcript')
  assert.equal(pass({ zeroInternalProviderStrings: false }), false, 'internal provider strings in /settings or JS must fail')
  assert.equal(pass({ browserSandboxOk: false }), false, 'a broken chromiumSandbox sign-in must fail')
  assert.equal(pass({ workerImageHandshakeOk: false }), false)
  assert.equal(pass({ phase0Completed: false, endpointsCount: 0 }), false, 'no phase0 and no endpoints must fail')
  assert.equal(pass({ phase0Completed: false, endpointsCount: 3 }), true, 'discovered endpoints satisfy the phase0 invariant')
  assert.equal(pass({ composeTopologyOk: false }), false, 'a non-README topology must fail')
  assert.equal(pass({ dockerProxyExecBlocked: false }), false, 'docker-proxy must deny EXEC')
  assert.equal(pass({ costUsd: 0.75 }), false, 'spend above --budget-usd must fail')
  for (const field of ['browserSandboxOk', 'zeroInternalProviderStrings', 'composeTopologyOk', 'dockerProxyExecBlocked', 'phase0Completed', 'durableTranscriptTurns'] as const) {
    const card: Record<string, unknown> = { ...CLEAN_SITE_SCORECARD, endpointsCount: 0 }
    delete card[field]
    assert.equal(scorecardPasses(filter, card), false, `a missing ${field} must fail closed`)
  }
})

test('release smoke VM: the scorecard emits and prints every new hard-invariant field', () => {
  const driver = vmDriver()
  for (const needle of [
    'workerImageHandshakeOk: $workerHandshake', 'browserSandboxOk: $browserSandboxOk', 'zeroInternalProviderStrings: $zeroProvider',
    'turnsUsed: ($scan.turnsUsed // 0)', 'durableTranscriptTurns: ($scan.durableTranscriptTurns // 0)',
    'phase0Completed: ($scan.phase0Completed // false)', 'endpointsCount: ($scan.endpointsCount // 0)',
    'composeTopologyOk: $composeTopologyOk', 'dockerProxyExecBlocked: $proxyExecBlocked',
  ]) {
    assert.ok(driver.includes(needle), `scorecard must emit ${needle}`)
  }
  // Ubuntu 24.04 userns gate relaxed exactly like docs/DOCKER.md + CI, before compose up.
  assert.ok(driver.includes('if [ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then\n  sysctl -w kernel.apparmor_restrict_unprivileged_userns=0'))
  assert.ok(driver.indexOf('step=userns') < driver.indexOf('step=compose-up'))
  // README compose + seccomp profile fetched at the release tag; only image pins are overridden.
  assert.ok(driver.includes('"$COMPOSE_BASE_URL/docker-compose.yml"'))
  assert.ok(driver.includes('"$COMPOSE_BASE_URL/docker/chromium-seccomp.json"'))
  const override = /cat > "\$COMPOSE_DIR\/compose\.release-smoke\.yml" <<YAML\n([\s\S]*?)\nYAML/.exec(driver)?.[1] ?? ''
  assert.equal(override, 'services:\n  kovo:\n    image: ${KOVO_IMAGE}\n    environment:\n      KOVO_WORKER_IMAGE: ${WORKER_IMAGE}')
  // Real chromiumSandbox sign-in as UID 10001 with the insecure escape hatch unset, then a zombie sweep.
  assert.match(driver, /docker exec -u 10001:10001 -w \/app "\$CONTAINER" env -u KOVO_INSECURE_NO_SANDBOX/)
  assert.ok(driver.includes("jq -e '.chromium == 0 and .zombies == 0'"))
  // Human-readable per-invariant breakdown on the host.
  const res = spawnSync('bash', ['-c', 'source "$1" && print_invariants', 'x', SMOKE_VM], {
    input: JSON.stringify({ ...CLEAN_SITE_SCORECARD, turnsUsed: 48, durableTranscriptTurns: 0, transcriptsMissing: 3,
      providerStringScan: { settingsHttp: 200, jsBundles: 9, hits: [] } }),
    encoding: 'utf8',
  })
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /\[FAIL\] durable transcripts \(turnsUsed > 0 => durableTranscriptTurns > 0\): turnsUsed=48 durableTranscriptTurns=0/)
  assert.match(res.stdout, /\[PASS\] browserSandboxOk/)
  assert.match(res.stdout, /\[PASS\] zeroInternalProviderStrings .*jsBundles=9 hits=0/)
})

test('release smoke VM: compose topology filter certifies the README docker-proxy (EXEC=0) stack only', () => {
  const driver = vmDriver()
  const filter = /docker inspect "\$CONTAINER" "\$PROXY_CONTAINER" \| jq -c '([\s\S]*?)' 2>\/dev\/null/.exec(driver)?.[1]
  assert.ok(filter, 'driver must derive composeTopology from docker inspect of kovo + docker-proxy')
  const kovo = {
    Mounts: [{ Destination: '/data', RW: true }],
    Config: { Env: ['KOVO_DATA_DIR=/data', 'DOCKER_HOST=tcp://docker-proxy:2375'] },
    HostConfig: { CapDrop: ['ALL'], CapAdd: null, SecurityOpt: ['no-new-privileges:true', 'seccomp={"defaultAction":"SCMP_ACT_ERRNO"}', 'apparmor=unconfined'], Init: true, Privileged: false },
  }
  const proxy = { Mounts: [{ Destination: '/var/run/docker.sock', RW: false }], Config: { Env: ['EXEC=0', 'CONTAINERS=1'] } }
  const topo = (k: object, p: object) => {
    const out = spawnSync('jq', ['-c', filter!], { input: JSON.stringify([k, p]), encoding: 'utf8' })
    assert.equal(out.status, 0, out.stderr)
    const parsed = JSON.parse(out.stdout) as Record<string, boolean>
    return Object.values(parsed).every(v => v === true)
  }
  assert.equal(topo(kovo, proxy), true)
  assert.equal(topo({ ...kovo, Mounts: [{ Destination: '/var/run/docker.sock', RW: true }] }, proxy), false, 'raw docker.sock on kovo must fail')
  assert.equal(topo(kovo, { ...proxy, Config: { Env: ['EXEC=1'] } }), false, 'docker-proxy with EXEC enabled must fail')
  assert.equal(topo({ ...kovo, HostConfig: { ...kovo.HostConfig, SecurityOpt: ['no-new-privileges:true', 'seccomp=unconfined'] } }, proxy), false)
  assert.equal(topo({ ...kovo, HostConfig: { ...kovo.HostConfig, Init: false } }, proxy), false, 'no tini init (zombie reaping) must fail')
  assert.equal(topo({ ...kovo, Config: { Env: ['KOVO_DATA_DIR=/data'] } }, proxy), false, 'kovo must reach Docker via docker-proxy')
})

/** Runs the driver's provider-string scan against a fake curl that serves files from `site`. */
function runProviderScan(site: Record<string, string>, settingsCode = 200) {
  const driver = vmDriver()
  const start = driver.indexOf('# Internal benchmark/provider identifiers')
  const fnStart = driver.indexOf('# Hashed Vite JS chunk basenames')
  const fnEnd = driver.indexOf('\nemit() {')
  assert.ok(start > 0 && fnStart > start && fnEnd > fnStart)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-provider-'))
  try {
    const siteDir = join(dir, 'site')
    mkdirSync(join(siteDir, 'assets'), { recursive: true })
    for (const [path, body] of Object.entries(site)) writeFileSync(join(siteDir, path), body)
    writeFileSync(join(dir, 'curl'), `#!/usr/bin/env bash
out=""; url=""
while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; -w|-b|--max-time) shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
path="\${url#http://127.0.0.1:8000}"
[[ "$path" == /settings ]] && path=/settings.html
code=${settingsCode}
[[ "$path" == /settings.html ]] || code=200
if [[ -f "$SITE$path" && "$code" == 200 ]]; then cp "$SITE$path" "$out"; printf '%s' "$code"; else printf '404'; fi
`)
    chmodSync(join(dir, 'curl'), 0o755)
    const script = [
      'set -euo pipefail',
      'say() { printf "[vm] %s\\n" "$*" >&2; }',
      `SMOKE_DIR=${JSON.stringify(dir)}; COOKIE_JAR=/dev/null`,
      'settings_code=0; js_bundles=0; provider_hits="[]"; zero_provider_strings=false',
      'to_code() { if [[ "${1-}" =~ ^[0-9]+$ ]]; then printf "%s\\n" "$((10#$1))"; else printf "0\\n"; fi; }',
      driver.slice(start, driver.indexOf('\nsay() {', start)),
      driver.slice(fnStart, fnEnd),
      'provider_strings_check',
      'jq -cn --argjson ok "$zero_provider_strings" --argjson n "$js_bundles" --argjson hits "$provider_hits" --argjson code "$settings_code" \'{ok: $ok, n: $n, hits: $hits, code: $code}\'',
    ].join('\n')
    const res = spawnSync('bash', ['-c', script], { encoding: 'utf8', env: { PATH: `${dir}:${process.env.PATH}`, SITE: siteDir } })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(res.stdout.includes('function'), false, 'never prints bundle bodies')
    return JSON.parse(res.stdout.trim().split('\n').pop()!) as { ok: boolean; n: number; hits: string[]; code: number }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('release smoke VM: zeroInternalProviderStrings scans /settings plus every transitively referenced JS bundle', () => {
  const html = '<!doctype html><html><script type="module" src="/assets/index-abc.js"></script></html>'
  const clean = runProviderScan({
    'settings.html': html,
    'assets/index-abc.js': 'import("./settings-def.js");const a="Providers";',
    'assets/settings-def.js': 'export const presets=["OpenRouter"];',
  })
  assert.deepEqual(clean, { ok: true, n: 2, hits: [], code: 200 })

  // A forbidden label hidden in a lazily imported chunk is still found.
  const dirty = runProviderScan({
    'settings.html': html,
    'assets/index-abc.js': 'import("./settings-def.js");',
    'assets/settings-def.js': 'export const presets=["morph ultra","https://api.morphllm.com/v1"];',
  })
  assert.equal(dirty.ok, false)
  assert.deepEqual(dirty.hits, ['Morph Ultra', 'api.morphllm.com'])

  assert.equal(runProviderScan({ 'settings.html': '<html>OpenScale</html>', 'assets/x.js': '' }).ok, false, 'HTML hits count too')
  assert.equal(runProviderScan({ 'settings.html': '<html>no bundles</html>' }).ok, false, 'zero scanned bundles fails closed')
  assert.equal(runProviderScan({ 'settings.html': html, 'assets/index-abc.js': 'x' }, 404).ok, false, '/settings not 200 fails closed')
})

/** Runs summary_js against an on-disk data dir with the Store import swapped for a stub. */
function runSummary(setup: (dataDir: string, db: DatabaseSync) => void, runTurnsUsed = 0) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-summary-'))
  try {
    const dataDir = join(dir, 'data')
    mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
    const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    db.exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, turns_used INTEGER NOT NULL DEFAULT 0, phase0_completed_at INTEGER);
      CREATE TABLE assignments (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, session_id TEXT NOT NULL, turns_used INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE endpoints (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, origin TEXT NOT NULL);`)
    setup(dataDir, db)
    db.close()
    const stub = join(dir, 'store-stub.mjs')
    writeFileSync(stub, `export class Store {
  constructor() {}
  run() { return { status: 'complete', phase: 'done', spentRequests: 4, spentUsd: 0.001, spentTokens: 10, turnsUsed: ${runTurnsUsed} } }
  workerList() { return [{ status: 'done' }] }
  runDetail() { return { findings: [] } }
  close() {}
}`)
    const src = spawnSync('bash', ['-c', 'source "$1" && summary_js', 'x', SMOKE_VM], { encoding: 'utf8' }).stdout
    assert.ok(src.includes("from '/app/src/server/store.ts'"))
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', src.replace("'/app/src/server/store.ts'", JSON.stringify(stub))], {
      encoding: 'utf8',
      env: { ...process.env, SMOKE_DATA_DIR: dataDir, SMOKE_RUN_ID: 'run_1' },
    })
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout.trim().split('\n').pop()!) as Record<string, unknown>
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function writeSession(dataDir: string, sessionId: string, entries: number) {
  const s = new DatabaseSync(join(dataDir, 'agent-sessions', `${sessionId}.sqlite`))
  s.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)')
  for (let i = 0; i < entries; i++) s.prepare('INSERT INTO entries (commit_seq, record) VALUES (?, ?)').run(i, '{}')
  s.close()
}

test('release smoke VM: durableTranscriptTurns / phase0Completed / endpointsCount come from kovo.sqlite + agent-sessions on disk', () => {
  const good = runSummary((dataDir, db) => {
    db.prepare('INSERT INTO runs VALUES (?, ?, ?)').run('run_1', 12, Date.now())
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a1', 'run_1', 'sess_a1', 7)
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a2', 'run_1', 'sess_a2', 5)
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a3', 'run_1', 'sess_idle', 0)
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('x1', 'run_other', 'sess_other', 40)
    for (const [i, origin] of ['https://a.test', 'https://a.test', 'https://b.test'].entries()) {
      db.prepare('INSERT INTO endpoints VALUES (?, ?, ?)').run(`e${i}`, 'run_1', origin)
    }
    writeSession(dataDir, 'sess_a1', 9)
    writeSession(dataDir, 'sess_a2', 3)
  })
  assert.equal(good.turnsUsed, 12)
  assert.equal(good.assignmentsWithTurns, 2)
  assert.equal(good.durableTranscriptTurns, 12)
  assert.equal(good.durableTranscriptSessions, 2)
  assert.equal(good.transcriptsMissing, 0)
  assert.equal(good.phase0Completed, true)
  assert.equal(good.endpointsCount, 3)
  assert.equal(good.endpointOrigins, 2)

  // StatusGator regression: 48 turns ran but no durable transcript was recorded on disk.
  const regressed = runSummary((dataDir, db) => {
    db.prepare('INSERT INTO runs VALUES (?, ?, ?)').run('run_1', 48, null)
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a1', 'run_1', 'sess_a1', 30)
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a2', 'run_1', 'sess_a2', 18)
    writeSession(dataDir, 'sess_a2', 0)
  })
  assert.equal(regressed.turnsUsed, 48)
  assert.equal(regressed.durableTranscriptTurns, 0)
  assert.equal(regressed.transcriptsMissing, 2)
  assert.equal(regressed.phase0Completed, false)
  assert.equal(regressed.endpointsCount, 0)
  const filter = finalAssertion(vmDriver())
  assert.equal(scorecardPasses(filter, { ...CLEAN_SITE_SCORECARD, ...regressed }), false)

  // A path-traversal session id is never followed; run-level turns are never under-counted.
  const traversal = runSummary((_dataDir, db) => {
    db.prepare('INSERT INTO runs VALUES (?, ?, ?)').run('run_1', 0, Date.now())
    db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)').run('a1', 'run_1', '../../kovo', 2)
  }, 5)
  assert.equal(traversal.turnsUsed, 5)
  assert.equal(traversal.durableTranscriptTurns, 0)
  assert.equal(traversal.transcriptsMissing, 1)

  // Inspection errors fail closed (no kovo.sqlite rows for the run): turns kept, invariants false.
  const missing = runSummary(() => {}, 9)
  assert.equal(missing.turnsUsed, 9)
  assert.equal(missing.durableTranscriptTurns, 0)
  assert.equal(missing.phase0Completed, false)
  assert.match(String(missing.transcriptInspectionError), /run row missing/)
})

// ---------------------------------------------------------------------------------------------------
// Release DAG skip-propagation regression (run 47045362546, v0.0.7-rc.1).
//
// A job `if:` with no status-check function is implicitly `success() && (...)`, and `success()` is
// false whenever ANY transitive ancestor was skipped. When candidate-smoke was skipped on the
// reused-green fast path, publish-containers (bare `if:`) was silently skipped, cascading into
// publish-release and publish-cli. This simulates GitHub's job-level evaluation over the real
// release.yml `if:` expressions so the whole class (not just one job) stays fixed.
// ---------------------------------------------------------------------------------------------------

type DagJob = { needs?: string | string[]; if?: string }
type JobResult = 'success' | 'failure' | 'cancelled' | 'skipped'

function loadReleaseJobs(): Record<string, DagJob> {
  const py = spawnSync(
    'python3',
    ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
    { input: readFileSync(RELEASE_YML, 'utf8'), encoding: 'utf8' },
  )
  assert.equal(py.status, 0, `release.yml is not valid YAML: ${py.stderr}`)
  return (JSON.parse(py.stdout) as { jobs: Record<string, DagJob> }).jobs
}

const needsList = (j: DagJob): string[] => (j.needs === undefined ? [] : Array.isArray(j.needs) ? j.needs : [j.needs])

type EvalCtx = {
  needs: Record<string, { result: JobResult; outputs: Record<string, string> }>
  inputs: Record<string, string | boolean>
  ancestorsOk: boolean
  workflowCancelled: boolean
}

/** Minimal evaluator for the expression subset release.yml uses (&&, ||, !, ==, !=, parens, status fns). */
function evalIf(raw: string, ctx: EvalCtx): boolean {
  let src = raw.trim()
  const wrapped = /^\$\{\{([\s\S]*)\}\}$/.exec(src)
  if (wrapped) src = wrapped[1]!.trim()
  if (!/\b(always|success|failure|cancelled)\(\)/.test(src)) src = `success() && (${src})`
  const toks = src.match(/'[^']*'|\|\||&&|==|!=|!|\(\)|[()]|[A-Za-z_][\w.-]*/g) ?? []
  let i = 0
  const peek = () => toks[i]
  const take = (t?: string) => {
    const tok = toks[i++]
    if (t !== undefined) assert.equal(tok, t, `expected ${t} in: ${raw}`)
    return tok
  }
  type V = string | boolean | null
  const truthy = (v: V) => v !== null && v !== false && v !== ''
  const resolve = (path: string): V => {
    const parts = path.split('.')
    if (parts[0] === 'needs') {
      const n = ctx.needs[parts[1]!]
      assert.ok(n, `unknown needs.${parts[1]} in: ${raw}`)
      if (parts[2] === 'result') return n.result
      if (parts[2] === 'outputs') return n.outputs[parts[3]!] ?? ''
    }
    if (parts[0] === 'inputs') return ctx.inputs[parts[1]!] ?? null
    if (path === 'true') return true
    if (path === 'false') return false
    throw new Error(`unsupported reference ${path} in: ${raw}`)
  }
  const primary = (): V => {
    const t = take()!
    if (t === '!') return !truthy(primary())
    if (t === '(') { const v = or(); take(')'); return v }
    if (t.startsWith("'")) return t.slice(1, -1)
    if (peek() === '()') {
      take('()')
      if (t === 'always') return true
      if (t === 'cancelled') return ctx.workflowCancelled
      if (t === 'success') return ctx.ancestorsOk && !ctx.workflowCancelled
      if (t === 'failure') return false
      throw new Error(`unsupported function ${t}() in: ${raw}`)
    }
    return resolve(t)
  }
  const cmp = (): V => {
    const l = primary()
    if (peek() === '==' || peek() === '!=') {
      const op = take()
      const r = primary()
      const eq = String(l).toLowerCase() === String(r).toLowerCase()
      return op === '==' ? eq : !eq
    }
    return l
  }
  const and = (): V => { let v = cmp(); while (peek() === '&&') { take(); const r = cmp(); v = truthy(v) ? r : v } return v }
  const or = (): V => { let v = and(); while (peek() === '||') { take(); const r = and(); v = truthy(v) ? v : r } return v }
  const out = or()
  assert.equal(i, toks.length, `trailing tokens in: ${raw}`)
  return truthy(out)
}

type Scenario = {
  outputs: Record<string, string>
  inputs?: Record<string, string | boolean>
  /** Result a job reports when it actually runs (default success). */
  runResult?: Record<string, JobResult>
  workflowCancelled?: boolean
}

function simulate(jobs: Record<string, DagJob>, sc: Scenario): Record<string, JobResult> {
  const results: Record<string, JobResult> = {}
  const ancestors = (name: string, acc = new Set<string>()): Set<string> => {
    for (const n of needsList(jobs[name]!)) if (!acc.has(n)) { acc.add(n); ancestors(n, acc) }
    return acc
  }
  const pending = new Set(Object.keys(jobs))
  while (pending.size > 0) {
    const ready = [...pending].find(n => needsList(jobs[n]!).every(d => d in results))
    assert.ok(ready, 'release.yml job graph must be acyclic')
    pending.delete(ready)
    const needs = Object.fromEntries(needsList(jobs[ready]!).map(d => [d, {
      result: results[d]!,
      outputs: d === 'prepare' && results[d] === 'success' ? sc.outputs : {},
    }]))
    const ctx: EvalCtx = {
      needs,
      inputs: { publish_npm: true, ...sc.inputs },
      ancestorsOk: [...ancestors(ready)].every(a => results[a] === 'success'),
      workflowCancelled: sc.workflowCancelled ?? false,
    }
    const runs = evalIf(jobs[ready]!.if ?? 'success()', ctx)
    results[ready] = runs ? (sc.runResult?.[ready] ?? 'success') : 'skipped'
  }
  return results
}

const FULL = { promote_mode: 'false', promote_from: '', candidate_smoke_passed: 'false' }
const REUSED_GREEN = { promote_mode: 'false', promote_from: '', candidate_smoke_passed: 'true' }
const PROMOTE = { promote_mode: 'true', promote_from: 'v0.0.7-rc.1', candidate_smoke_passed: 'false' }
const PUBLISH_JOBS = ['publish-containers', 'promote-containers', 'publish-release', 'publish-cli'] as const

test('release DAG: every job downstream of candidate-smoke uses always() && !cancelled() + explicit needs.*.result == success', () => {
  const jobs = loadReleaseJobs()
  for (const name of PUBLISH_JOBS) {
    const job = jobs[name]
    assert.ok(job, `release.yml must define ${name}`)
    const expr = (job.if ?? '').replace(/\s+/g, ' ').trim()
    assert.match(expr, /^always\(\) && !cancelled\(\) && /, `${name} must start with always() && !cancelled() (bare if: is implicitly success())`)
    for (const dep of needsList(job)) {
      if (dep === 'publish-containers' || dep === 'promote-containers') continue // mode-exclusive, checked below
      assert.ok(expr.includes(`needs.${dep}.result == 'success'`), `${name} must require needs.${dep}.result == 'success'`)
    }
  }
  const release = (jobs['publish-release']!.if ?? '').replace(/\s+/g, ' ')
  assert.ok(release.includes("needs.prepare.outputs.promote_mode != 'true' && needs.publish-containers.result == 'success'"))
  assert.ok(release.includes("needs.prepare.outputs.promote_mode == 'true' && needs.promote-containers.result == 'success'"))
})

test('release DAG: reused-green fast path (candidate-smoke skipped) still publishes containers, release, and CLI (run 47045362546)', () => {
  const r = simulate(loadReleaseJobs(), { outputs: REUSED_GREEN })
  assert.equal(r['candidate-smoke'], 'skipped')
  assert.deepEqual(
    PUBLISH_JOBS.map(j => [j, r[j]]),
    [['publish-containers', 'success'], ['promote-containers', 'skipped'], ['publish-release', 'success'], ['publish-cli', 'success']],
  )
})

test('release DAG: full build and promote-by-digest each publish through exactly one container path', () => {
  const jobs = loadReleaseJobs()
  const full = simulate(jobs, { outputs: FULL })
  assert.equal(full['candidate-smoke'], 'success')
  assert.deepEqual(PUBLISH_JOBS.map(j => full[j]), ['success', 'skipped', 'success', 'success'])

  const promote = simulate(jobs, { outputs: PROMOTE })
  assert.equal(promote['candidate-smoke'], 'skipped')
  assert.deepEqual(PUBLISH_JOBS.map(j => promote[j]), ['skipped', 'success', 'success', 'success'])

  const noNpm = simulate(jobs, { outputs: REUSED_GREEN, inputs: { publish_npm: false } })
  assert.equal(noNpm['publish-release'], 'success')
  assert.equal(noNpm['publish-cli'], 'skipped')
})

test('release DAG: fails closed when a required upstream fails or the run is cancelled', () => {
  const jobs = loadReleaseJobs()
  const failures: Array<[string, Scenario]> = [
    ['candidate-smoke', { outputs: FULL, runResult: { 'candidate-smoke': 'failure' } }],
    ['candidate-smoke cancelled', { outputs: FULL, runResult: { 'candidate-smoke': 'cancelled' } }],
    ['approve-and-tag', { outputs: REUSED_GREEN, runResult: { 'approve-and-tag': 'failure' } }],
  ]
  for (const [label, sc] of failures) {
    const r = simulate(jobs, sc)
    for (const j of PUBLISH_JOBS) assert.equal(r[j], 'skipped', `${label}: ${j} must not run`)
  }

  const pubFail = simulate(jobs, { outputs: REUSED_GREEN, runResult: { 'publish-containers': 'failure' } })
  assert.equal(pubFail['publish-release'], 'skipped', 'a failed container publish must not create a GitHub Release')
  assert.equal(pubFail['publish-cli'], 'skipped')

  const promoteFail = simulate(jobs, { outputs: PROMOTE, runResult: { 'promote-containers': 'failure' } })
  assert.equal(promoteFail['publish-release'], 'skipped')
  assert.equal(promoteFail['publish-cli'], 'skipped')

  const relFail = simulate(jobs, { outputs: FULL, runResult: { 'publish-release': 'failure' } })
  assert.equal(relFail['publish-cli'], 'skipped')

  const cancelled = simulate(jobs, { outputs: REUSED_GREEN, workflowCancelled: true })
  for (const j of PUBLISH_JOBS) assert.equal(cancelled[j], 'skipped', `cancelled run: ${j} must not run`)
})

test('release DAG simulator reproduces the original bug for a bare if: (guards the guard)', () => {
  const jobs = loadReleaseJobs()
  const buggy = { ...jobs, 'publish-containers': { ...jobs['publish-containers']!, if: "needs.prepare.outputs.promote_mode != 'true'" } }
  const r = simulate(buggy, { outputs: REUSED_GREEN })
  assert.equal(r['publish-containers'], 'skipped')
  assert.equal(r['publish-release'], 'skipped')
  assert.equal(r['publish-cli'], 'skipped')
})
