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
 *
 * Hermetic: no network, no Docker, no real GitHub API.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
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
  status: 'complete', probes: 4, findings: 0, costUsd: 0.0006, workerCount: 2, workerContainersStarted: 0,
  workerImageHandshakeOk: true,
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
  const end = driver.indexOf('\nsock_gid=', start)
  assert.ok(start > 0 && end > start, 'driver must run a worker-image-handshake step before starting the server')
  const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-handshake-'))
  try {
    writeFileSync(join(dir, 'docker'), `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "$ARGV_LOG"\n${dockerBody}\n`)
    chmodSync(join(dir, 'docker'), 0o755)
    const script = [
      'set -euo pipefail',
      'say() { printf "[vm] %s\\n" "$*" >&2; }',
      'WORKER_IMAGE=ghcr.io/kovo-sh/kovo-worker:v0.0.5; worker_handshake_ok=false',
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

  assert.equal(runHandshake(`printf '{"sentinel":"%s","ok":true,"uid":0}\\n' "\${@: -1}"`).ok, 'false', 'root uid must fail')
  assert.equal(runHandshake(`echo 'not json'`).ok, 'false')
  assert.equal(runHandshake(`echo 'boom' >&2; exit 125`).ok, 'false', 'a failed docker run must record false, not abort the driver')

  const driver = vmDriver()
  assert.ok(driver.includes('workerContainersStarted: $workerStarts, workerImageHandshakeOk: $workerHandshake'),
    'scorecard must print workerContainersStarted and workerImageHandshakeOk')
  assert.ok(driver.includes('workerCount: ($scan.workerCount // 0)'), 'scorecard must still print workerCount')
})
