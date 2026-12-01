/**
 * CI-SMOKE-GATE contract: the production `kovo` container boot smoke (`scripts/docker-prod-smoke.sh`)
 * gates every `verify.yml` run and runs as the pre-tag `candidate-smoke` job in `release.yml`
 * before the human `release` approval / tag push. Hermetic: never touches Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT_PATH = join(ROOT, 'scripts', 'docker-prod-smoke.sh')
const VERIFY_YML = join(ROOT, '.github', 'workflows', 'verify.yml')
const RELEASE_YML = join(ROOT, '.github', 'workflows', 'release.yml')

type Step = { name?: string; run?: string; uses?: string; with?: Record<string, unknown>; env?: Record<string, unknown> }
type Job = { needs?: string[] | string; permissions?: Record<string, string>; environment?: string; steps?: Step[] }
type Workflow = { jobs: Record<string, Job> }

function loadWorkflow(path: string): Workflow {
  const py = spawnSync(
    'python3',
    ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
    { input: readFileSync(path, 'utf8'), encoding: 'utf8' },
  )
  assert.equal(py.status, 0, `${path} is not valid YAML: ${py.stderr}`)
  const doc = JSON.parse(py.stdout) as Workflow
  assert.ok(doc.jobs, `${path} must define jobs`)
  return doc
}

function needsOf(job: Job | undefined): string[] {
  if (!job?.needs) return []
  return Array.isArray(job.needs) ? job.needs : [job.needs]
}

function stepIndex(steps: Step[], pred: (s: Step) => boolean, label: string): number {
  const idx = steps.findIndex(pred)
  assert.ok(idx >= 0, `missing step: ${label}`)
  return idx
}

const isProdDockerfileBuild = (s: Step) =>
  typeof s.uses === 'string' && s.uses.startsWith('docker/build-push-action@')
  && s.with?.context === '.' && s.with?.file === './Dockerfile'

const isWorkerBuild = (s: Step) =>
  typeof s.uses === 'string' && s.uses.startsWith('docker/build-push-action@')
  && s.with?.context === './worker'

function runScript(args: readonly string[]) {
  return spawnSync('bash', [SCRIPT_PATH, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 10_000,
    // No docker on PATH is fine: --dry-run / --help / arg validation must never reach Docker.
    env: { PATH: '/usr/bin:/bin', HOME: '/nonexistent' },
  })
}

test('verify.yml docker-and-boundaries builds the production Dockerfile and runs docker-prod-smoke.sh after the worker smoke', () => {
  const steps = loadWorkflow(VERIFY_YML).jobs['docker-and-boundaries']?.steps ?? []
  const workerBuild = stepIndex(steps, isWorkerBuild, 'kovo-worker build')
  const workerSmoke = stepIndex(steps, s => s.run === 'bash scripts/docker-smoke.sh', 'docker-smoke.sh')
  const prodBuild = stepIndex(steps, isProdDockerfileBuild, 'production Dockerfile build')
  const prodSmoke = stepIndex(
    steps,
    s => typeof s.run === 'string' && s.run.includes('bash scripts/docker-prod-smoke.sh'),
    'docker-prod-smoke.sh',
  )
  assert.ok(workerBuild < workerSmoke && workerSmoke < prodBuild && prodBuild < prodSmoke, 'step order drifted')

  const build = steps[prodBuild]!.with!
  assert.equal(build.load, true, 'production image must be loaded locally')
  assert.equal(build.push, false, 'verify.yml must never push the production image')
  assert.equal(build.tags, 'kovo-ci-smoke:local')
  assert.equal(build['cache-from'], 'type=gha,scope=kovo-server')
  assert.match(String(build['cache-to']), /type=gha,mode=max,scope=kovo-server/)
  assert.equal(
    steps[prodSmoke]!.run,
    'bash scripts/docker-prod-smoke.sh --kovo-image kovo-ci-smoke:local --worker-image kovo-worker:local',
  )
})

test('release.yml candidate-smoke gates approve-and-tag and smokes the exact prepare SHA without publishing', () => {
  const wf = loadWorkflow(RELEASE_YML)
  const smoke = wf.jobs['candidate-smoke']
  assert.ok(smoke, 'release.yml must define candidate-smoke')
  assert.deepEqual(needsOf(smoke), ['prepare'], 'candidate-smoke runs right after prepare')
  assert.equal(smoke.environment, undefined, 'candidate-smoke must run BEFORE the human release environment gate')
  assert.deepEqual(smoke.permissions, { contents: 'read' }, 'candidate-smoke must be read-only (no packages:write, no contents:write)')

  const approve = wf.jobs['approve-and-tag']
  assert.ok(needsOf(approve).includes('candidate-smoke'), 'approve-and-tag.needs must include candidate-smoke')
  assert.ok(needsOf(approve).includes('prepare'), 'approve-and-tag.needs must still include prepare')
  assert.equal(approve?.environment, 'release')

  const steps = smoke.steps ?? []
  const checkout = steps.find(s => typeof s.uses === 'string' && s.uses.startsWith('actions/checkout@'))
  assert.equal(checkout?.with?.ref, '${{ needs.prepare.outputs.sha }}', 'must check out the validated prepare SHA')
  assert.equal(checkout?.with?.['persist-credentials'], false)

  const workerBuild = stepIndex(steps, isWorkerBuild, 'candidate worker build')
  const prodBuild = stepIndex(steps, isProdDockerfileBuild, 'candidate kovo build')
  const prodSmoke = stepIndex(
    steps,
    s => s.run === 'bash scripts/docker-prod-smoke.sh --kovo-image kovo:release-candidate --worker-image kovo-worker:release-candidate',
    'candidate docker-prod-smoke.sh',
  )
  assert.ok(workerBuild < prodSmoke && prodBuild < prodSmoke)
  assert.equal(steps[workerBuild]!.with!.tags, 'kovo-worker:release-candidate')
  assert.equal(steps[prodBuild]!.with!.tags, 'kovo:release-candidate')
  for (const idx of [workerBuild, prodBuild]) {
    const w = steps[idx]!.with!
    assert.equal(w.push, false, 'candidate images must never be pushed')
    assert.equal(w.load, true)
    assert.equal(w['cache-to'], undefined, 'candidate-smoke reads the GHA cache but never writes it')
  }
  assert.match(String(steps[workerBuild]!.with!['cache-from']), /scope=kovo-worker/)
  assert.match(String(steps[prodBuild]!.with!['cache-from']), /scope=kovo-server/)

  const raw = JSON.stringify(smoke)
  assert.doesNotMatch(raw, /git (tag|push)|ghcr\.io|secrets\./, 'candidate-smoke must not tag, push, or read secrets')

  // Publishing still flows strictly after the human gate.
  assert.ok(needsOf(wf.jobs['publish-containers']).includes('approve-and-tag'))
  assert.ok(needsOf(wf.jobs['publish-release']).includes('approve-and-tag'))
})

test('docker-prod-smoke.sh is executable, strict, passes bash -n, and always cleans up', () => {
  assert.ok((statSync(SCRIPT_PATH).mode & 0o111) !== 0, 'script must be chmod +x')
  const syntax = spawnSync('bash', ['-n', SCRIPT_PATH], { encoding: 'utf8' })
  assert.equal(syntax.status, 0, syntax.stderr)
  const script = readFileSync(SCRIPT_PATH, 'utf8')
  assert.match(script, /^set -euo pipefail$/m)
  assert.match(script, /^trap cleanup EXIT$/m)
  assert.match(script, /^trap 'exit 130' INT$/m)
  assert.match(script, /^trap 'exit 143' TERM$/m)
  const cleanup = /^cleanup\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.match(cleanup, /docker rm -f "\$CONTAINER"/, 'cleanup must remove the smoke container')
  assert.match(cleanup, /--filter "label=\$\{LABEL\}"/, 'cleanup must remove labeled sibling containers')
  assert.match(cleanup, /rm -rf -- "\$WORKDIR"/, 'cleanup must remove the temp dir')
  // Production wiring the smoke must exercise.
  assert.match(script, /-v \/var\/run\/docker\.sock:\/var\/run\/docker\.sock --group-add "\$SOCK_GID"/)
  assert.match(script, /-e KOVO_WORKER_IMAGE="\$WORKER_IMAGE"/)
  assert.match(script, /\/health/)
  assert.match(script, /scripts\/cli\.ts --help/)
  assert.match(script, /docker exec "\$CONTAINER" docker image inspect "\$WORKER_IMAGE"/)
  assert.match(script, /docker exec "\$CONTAINER" docker run --rm --label "\$LABEL"/)
  assert.match(script, /--user 10001:10001 --read-only --network none --cap-drop ALL --security-opt no-new-privileges/)
  // The bootstrap secret never reaches argv or stdout.
  assert.doesNotMatch(script, /(echo|say)[^\n]*\$\{?secret/)
  assert.match(script, /-K - -c "\$COOKIE_JAR"/)
})

test('docker-prod-smoke.sh --dry-run and --help exit 0 without touching Docker', () => {
  const dry = runScript(['--dry-run'])
  assert.equal(dry.status, 0, dry.stderr)
  assert.ok(dry.stdout.includes('kovo image:     kovo-ci-smoke:local'))
  assert.ok(dry.stdout.includes('worker image:   kovo-worker:local'))
  assert.match(dry.stdout, /DRY RUN: no containers started\./)

  const custom = runScript(['--kovo-image', 'kovo:release-candidate', '--worker-image', 'kovo-worker:release-candidate', '--dry-run'])
  assert.equal(custom.status, 0, custom.stderr)
  assert.ok(custom.stdout.includes('kovo image:     kovo:release-candidate'))
  assert.ok(custom.stdout.includes('KOVO_WORKER_IMAGE=kovo-worker:release-candidate'))

  const help = runScript(['--help'])
  assert.equal(help.status, 0, help.stderr)
  assert.match(help.stdout, /--kovo-image <image>/)
  assert.match(help.stdout, /--worker-image <image>/)
})

test('docker-prod-smoke.sh rejects invalid arguments before touching Docker', () => {
  for (const args of [
    ['--bogus'],
    ['--kovo-image'],
    ['--kovo-image', 'Bad Image', '--dry-run'],
    ['--worker-image', 'x;rm -rf /', '--dry-run'],
    ['--boot-timeout', '0', '--dry-run'],
    ['--boot-timeout', 'soon', '--dry-run'],
  ]) {
    const res = runScript(args)
    assert.notEqual(res.status, 0, `expected non-zero exit for: ${args.join(' ')}`)
    assert.equal(res.stdout.includes('Docker prod smoke plan'), false, `must not print a plan for: ${args.join(' ')}`)
  }
})
