/**
 * CI-SMOKE-GATE contract: the production `kovo` container full-stack 0-LLM E2E smoke
 * (`scripts/docker-prod-smoke.sh`) gates every `verify.yml` run and runs as the pre-tag
 * `candidate-smoke` job in `release.yml` before the human `release` approval / tag push.
 * Also pins the promote-by-digest (`promote_from`) release contract. Hermetic: never touches Docker.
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
const CLI_TS = join(ROOT, 'scripts', 'cli.ts')
const COMPOSE_YML = join(ROOT, 'docker-compose.yml')

type Step = {
  id?: string
  name?: string
  if?: string
  run?: string
  uses?: string
  with?: Record<string, unknown>
  env?: Record<string, unknown>
}
type Job = {
  needs?: string[] | string
  if?: string
  permissions?: Record<string, string>
  environment?: string
  outputs?: Record<string, string>
  uses?: string
  steps?: Step[]
}
type WorkflowInput = { type?: string; required?: boolean; default?: unknown }
// PyYAML (YAML 1.1) loads the bare `on:` key as boolean true.
type Workflow = { jobs: Record<string, Job>; on?: Trigger; true?: Trigger }
type Trigger = { workflow_dispatch?: { inputs?: Record<string, WorkflowInput> } }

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

/** Collapse folded `if: >-` expressions to single-space form for exact matching. */
function cond(expr: string | undefined): string {
  return (expr ?? '').replace(/\s+/g, ' ').trim()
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
  assert.equal(cond(smoke.if), "needs.prepare.outputs.promote_mode != 'true'", 'candidate-smoke is skipped only in promote-by-digest mode')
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
  assert.match(cleanup, /docker rm -f "\$CONTAINER" "\$VIEWER" "\$FIXTURE"/, 'cleanup must remove server, viewer, and fixture')
  assert.match(cleanup, /label=dev\.kovo\.assignment=\$\{ASSIGNMENT_ID\}/, 'cleanup must remove kovo-spawned worker containers')
  assert.match(cleanup, /docker network rm "\$NETWORK"/, 'cleanup must remove the ephemeral bridge network')
  assert.match(cleanup, /docker volume rm -f "\$DATA_VOLUME" "\$SCRATCH_VOLUME"/, 'cleanup must remove the ephemeral volumes')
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
  assert.match(script, /-K - -c "\$jar"/)
})

test('docker-prod-smoke.sh Pillar 1: static assets, compose parity, real 0-LLM scan, real worker session, SSR run view', () => {
  const script = readFileSync(SCRIPT_PATH, 'utf8')

  // Static client assets referenced by the authenticated SSR shell are fetched with the session cookie.
  assert.ok(script.includes("grep -oE '/assets/[A-Za-z0-9._-]+\\.(js|css)' \"$HOME_HTML\""), 'must extract /assets/*.js|css from GET / HTML')
  assert.match(script, /\(\( js_count >= 1 \)\)/)
  assert.match(script, /\(\( css_count >= 1 \)\)/)
  assert.match(script, /-b "\$COOKIE_JAR" -o "\$ASSET_BODY"/)
  assert.match(script, /\[\[ "\$asset_code" == "200" \]\]/)
  assert.match(script, /\[\[ -s "\$ASSET_BODY" \]\]/)

  // docker-compose.yml runtime parity, enforced against both the compose file and the booted container.
  for (const needle of ['-v "$DATA_VOLUME:/data"', '-v "$SCRATCH_VOLUME:/scratch"', '-e KOVO_WORKER_SCRATCH_VOLUME="$SCRATCH_VOLUME"',
    '-e PORT="$CONTAINER_PORT"', '-e KOVO_LISTEN_HOST=0.0.0.0', '-e KOVO_DATA_DIR=/data', '-e KOVO_CONTAINER_SCRATCH_DIR=/scratch']) {
    assert.ok(script.includes(needle), `server container must be booted with ${needle}`)
  }
  const compose = readFileSync(COMPOSE_YML, 'utf8')
  for (const needle of ['PORT: "8000"', 'KOVO_LISTEN_HOST: "0.0.0.0"', 'KOVO_DATA_DIR: /data', 'KOVO_CONTAINER_SCRATCH_DIR: /scratch',
    'KOVO_WORKER_SCRATCH_VOLUME: ', '- kovo_data:/data', '- kovo_scratch:/scratch', '- /var/run/docker.sock:/var/run/docker.sock']) {
    assert.ok(compose.includes(needle), `docker-compose.yml drifted from the smoke parity contract: ${needle}`)
    assert.ok(script.includes(`'${needle}'`), `smoke must check docker-compose.yml for ${needle}`)
  }
  assert.match(script, /volume \$\{DATA_VOLUME\} \/data/)
  assert.match(script, /volume \$\{SCRATCH_VOLUME\} \/scratch/)

  // Hermetic fixture on a dedicated ephemeral bridge network.
  assert.match(script, /docker network create --driver bridge --label "\$LABEL" "\$NETWORK"/)
  assert.match(script, /--network "\$NETWORK" --network-alias "\$FIXTURE_ALIAS"/)
  assert.match(script, /--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \\\n\s+--entrypoint node "\$KOVO_IMAGE"/)

  // Real 0-LLM `kovo scan` inside the production container; every flag must exist in scripts/cli.ts.
  const scanCall = /node "\$\{NODE_HARDENING_FLAGS\[@\]\}" scripts\/cli\.ts scan([\s\S]*?)>"\$SCAN_LOG"/.exec(script)?.[1] ?? ''
  assert.ok(scanCall, 'smoke must run `scripts/cli.ts scan`')
  assert.match(script, /docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w \/app "\$CONTAINER" \\\n\s+node "\$\{NODE_HARDENING_FLAGS\[@\]\}" scripts\/cli\.ts scan --local-lab/)
  const flags = [...scanCall.matchAll(/(?<![\w-])(--[a-z][a-z-]+)/g)].map(m => m[1]!)
  assert.deepEqual([...new Set(flags)].sort(), ['--local-lab', '--origin', '--output-dir', '--timeout-sec'])
  const cli = readFileSync(CLI_TS, 'utf8')
  for (const flag of flags) assert.ok(cli.includes(`case '${flag}':`), `scripts/cli.ts has no ${flag} flag`)
  assert.doesNotMatch(scanCall, /--no-llm|--verifier/, 'scripts/cli.ts scan has no --no-llm / --verifier flags')
  assert.match(script, /--output-dir "\$SMOKE_OUT"/)
  assert.match(script, /^SMOKE_OUT="\/data\/smoke-out"$/m)
  assert.match(script, /\[\[ "\$scan_rc" -ne 0 \]\]/)

  // summary.json + SQLite + zero false positives.
  for (const needle of ['path.join(out, "summary.json")', 's.status !== "complete"', 's.confirmedCount !== 0',
    'path.join(out, "data", "kovo.sqlite")', 'SELECT status, phase FROM runs WHERE id = ?', 'run.status !== "complete"',
    'notComplete.length', 'f.status === "confirmed" || f.status === "static_verified"', 'sarif.version !== "2.1.0"']) {
    assert.ok(script.includes(needle), `scan verification must check: ${needle}`)
  }

  // kovo's own LinuxWorkerBackend spawns a real hardened sibling worker.
  assert.ok(script.includes('import("/app/src/server/runtime/sandbox/worker-backend.ts")'))
  assert.ok(script.includes('backend.openSession(assignmentId'))
  for (const needle of ['c.Config.User !== "10001:10001"', 'c.HostConfig.NetworkMode !== "none"', 'c.HostConfig.ReadonlyRootfs !== true',
    'includes("ALL")', 'no-new-privileges', '/var/run/docker.sock', 'm.Name === scratchVolume', 'session.close()', 'left after session.close()']) {
    assert.ok(script.includes(needle), `worker session probe must assert: ${needle}`)
  }

  // CLI-written store rendered by the production SSR UI with an authenticated session.
  assert.match(script, /-e KOVO_DATA_DIR="\$SMOKE_OUT\/data"/)
  assert.match(script, /"\$\{BASE_URL\}\/runs\/\$\{SCAN_RUN_ID\}"/)
  assert.match(script, /\[\[ "\$run_code" != "200" \]\]/)
  assert.match(script, /grep -qF -- "\$SCAN_RUN_ID" "\$RUN_HTML"/)
  const viewerRun = /docker run -d --name "\$VIEWER"([\s\S]*?)"\$KOVO_IMAGE"/.exec(script)?.[1] ?? ''
  assert.ok(viewerRun, 'viewer server must be started')
  assert.doesNotMatch(viewerRun, /docker\.sock/, 'the read-only viewer must not get the docker socket')

  // E2E legs are on by default; --quick is the explicit opt-out.
  assert.match(script, /^QUICK=0$/m)
  assert.match(script, /^if \[\[ "\$QUICK" -eq 0 \]\]; then$/m)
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

  assert.match(dry.stdout, /e2e legs: +enabled/)
  assert.match(dry.stdout, /scripts\/cli\.ts scan --local-lab/)
  assert.match(dry.stdout, /GET \/runs\/<runId> == 200/)
  assert.match(dry.stdout, /\/assets\/\*\.js \+ \/assets\/\*\.css == 200 non-empty/)
  assert.match(dry.stdout, /LinuxWorkerBackend\.openSession/)

  const quick = runScript(['--quick', '--scan-timeout', '120', '--dry-run'])
  assert.equal(quick.status, 0, quick.stderr)
  assert.match(quick.stdout, /e2e legs: +skipped \(--quick\)/)
  assert.match(quick.stdout, /scan timeout: +120s/)

  const help = runScript(['--help'])
  assert.equal(help.status, 0, help.stderr)
  assert.match(help.stdout, /--kovo-image <image>/)
  assert.match(help.stdout, /--worker-image <image>/)
  assert.match(help.stdout, /--scan-timeout <sec>/)
  assert.match(help.stdout, /--quick/)
})

test('docker-prod-smoke.sh rejects invalid arguments before touching Docker', () => {
  for (const args of [
    ['--bogus'],
    ['--kovo-image'],
    ['--kovo-image', 'Bad Image', '--dry-run'],
    ['--worker-image', 'x;rm -rf /', '--dry-run'],
    ['--boot-timeout', '0', '--dry-run'],
    ['--boot-timeout', 'soon', '--dry-run'],
    ['--scan-timeout'],
    ['--scan-timeout', '4', '--dry-run'],
    ['--scan-timeout', '601', '--dry-run'],
    ['--scan-timeout', '90s', '--dry-run'],
  ]) {
    const res = runScript(args)
    assert.notEqual(res.status, 0, `expected non-zero exit for: ${args.join(' ')}`)
    assert.equal(res.stdout.includes('Docker prod smoke plan'), false, `must not print a plan for: ${args.join(' ')}`)
  }
})

test('release.yml Pillar 2: promote_from promote-by-digest skips rebuilds but keeps the human release gate', () => {
  const wf = loadWorkflow(RELEASE_YML)
  const inputs = (wf.on ?? wf.true)?.workflow_dispatch?.inputs ?? {}
  assert.deepEqual(
    { type: inputs.promote_from?.type, required: inputs.promote_from?.required, default: inputs.promote_from?.default },
    { type: 'string', required: false, default: '' },
    'promote_from must be an optional string input defaulting to ""',
  )

  // prepare: validates promote_from, resolves its SHA + verified multi-arch digests (read-only).
  const prepare = wf.jobs.prepare!
  assert.deepEqual(prepare.permissions, { contents: 'read', actions: 'read', packages: 'read' })
  for (const out of ['sha', 'promote_mode', 'promote_from', 'kovo_digest', 'worker_digest']) {
    assert.ok(prepare.outputs?.[out], `prepare must output ${out}`)
  }
  const validate = prepare.steps?.find(s => s.id === 'validate')?.run ?? ''
  assert.ok(validate.includes('INPUT_PROMOTE_FROM'))
  assert.ok(validate.includes('"$promote_from" =~ ^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)-[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*$ ]]; then'),
    'promote_from must be a strict prerelease semver tag')
  assert.match(validate, /promote_from requires a final \(non-prerelease\) target version/)
  assert.ok(validate.includes('sha="$(git rev-list -n 1 "refs/tags/${promote_from}")"'), 'promote SHA must come from the promote_from tag')
  assert.ok(validate.includes('actions/workflows/verify.yml/runs?head_sha=${sha}'), 'Verify Kovo must still gate the promoted SHA')
  assert.ok(validate.includes('git ls-remote --exit-code --tags origin "refs/tags/${version}"'), 'target version tag must not already exist')
  assert.ok(validate.includes('git merge-base --is-ancestor "$sha" origin/main'))
  const digests = prepare.steps?.find(s => s.id === 'promote-digests')
  assert.equal(digests?.if, "steps.validate.outputs.promote_mode == 'true'")
  for (const needle of ['docker buildx imagetools inspect --raw "${repo}:${PROMOTE_FROM}"', 'for image in kovo kovo-worker; do',
    'linux/amd64 linux/arm64', 'org.opencontainers.image.revision', '"$rev" != "$RELEASE_SHA"', 'exit 1']) {
    assert.ok(digests?.run?.includes(needle), `promote-digests must fail closed via: ${needle}`)
  }

  // The human `release` approval is still mandatory when promoting.
  const approve = wf.jobs['approve-and-tag']!
  assert.deepEqual(needsOf(approve), ['prepare', 'candidate-smoke'])
  assert.equal(approve.environment, 'release')
  assert.equal(
    cond(approve.if),
    "always() && needs.prepare.result == 'success' && (needs.candidate-smoke.result == 'success' || (needs.candidate-smoke.result == 'skipped' && needs.prepare.outputs.promote_mode == 'true'))",
  )

  // Full builds publish; promotions never rebuild.
  const publish = wf.jobs['publish-containers']!
  assert.equal(cond(publish.if), "needs.prepare.outputs.promote_mode != 'true'")
  assert.equal(publish.uses, './.github/workflows/docker-publish.yml')

  const promote = wf.jobs['promote-containers']
  assert.ok(promote, 'release.yml must define promote-containers')
  assert.deepEqual(needsOf(promote), ['prepare', 'approve-and-tag'])
  assert.equal(
    cond(promote.if),
    "always() && needs.prepare.result == 'success' && needs.approve-and-tag.result == 'success' && needs.prepare.outputs.promote_mode == 'true'",
  )
  assert.equal(promote.environment, undefined, 'promotion runs after (not instead of) the release approval')
  assert.deepEqual(promote.permissions, { contents: 'read', packages: 'write' })
  assert.deepEqual(Object.keys(promote.outputs ?? {}).sort(), ['kovo_digest', 'worker_digest'])
  const promoteSteps = promote.steps ?? []
  assert.ok(promoteSteps.some(s => s.uses?.startsWith('docker/login-action@')), 'promote-containers must log in to GHCR')
  assert.ok(!promoteSteps.some(s => s.uses?.startsWith('docker/build-push-action@') || s.uses?.startsWith('actions/checkout@')),
    'promote-containers must not check out or rebuild anything')
  const promoteRun = promoteSteps.find(s => s.id === 'promote')?.run ?? ''
  assert.ok(promoteRun.includes('docker buildx imagetools create "${TAG_ARGS[@]}" "${repo}@${digest}"'), 'must re-tag the exact manifest by digest')
  assert.ok(promoteRun.includes('KOVO_DIGEST') && promoteRun.includes('WORKER_DIGEST'))
  assert.match(promoteRun, /moved from \$\{digest\} to \$\{current\} after prepare; refusing to promote/, 'TOCTOU guard on the prerelease tag')
  assert.match(promoteRun, /resolves to \$\{promoted\}, expected the promoted digest/, 'post-promotion digest equality check')
  assert.ok(promoteRun.includes('TAGS=("${repo}:${RELEASE_VERSION}")'))
  assert.ok(promoteRun.includes('TAGS+=("${repo}:${MINOR_TAG}")'))
  assert.ok(promoteRun.includes('[[ "$PUBLISH_LATEST" == "true" ]] && TAGS+=("${repo}:latest")'))
  assert.doesNotMatch(promoteRun, /docker (build|push|pull)\b/)

  // publish-release accepts either path and attaches the same digest table.
  const release = wf.jobs['publish-release']!
  assert.deepEqual(needsOf(release), ['prepare', 'approve-and-tag', 'publish-containers', 'promote-containers'])
  assert.equal(
    cond(release.if),
    "always() && needs.approve-and-tag.result == 'success' && (needs.publish-containers.result == 'success' || needs.promote-containers.result == 'success')",
  )
  const releaseStep = release.steps?.find(s => s.name === 'Create GitHub Release')
  assert.equal(releaseStep?.env?.KOVO_DIGEST, '${{ needs.publish-containers.outputs.kovo_digest || needs.promote-containers.outputs.kovo_digest }}')
  assert.equal(releaseStep?.env?.WORKER_DIGEST, '${{ needs.publish-containers.outputs.worker_digest || needs.promote-containers.outputs.worker_digest }}')
  assert.match(releaseStep?.run ?? '', /refusing to publish release notes without the digest table/)
})
