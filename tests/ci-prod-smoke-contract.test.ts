/**
 * CI-SMOKE-GATE contract: the production `kovo` container full-stack 0-LLM E2E smoke
 * (`scripts/docker-prod-smoke.sh`) gates every `verify.yml` run and runs as the pre-tag
 * `candidate-smoke` job in `release.yml` before the human `release` approval / tag push.
 * Also pins the promote-by-digest (`promote_from`) release contract. Hermetic: never touches Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT_PATH = join(ROOT, 'scripts', 'docker-prod-smoke.sh')
const VERIFY_YML = join(ROOT, '.github', 'workflows', 'verify.yml')
const RELEASE_YML = join(ROOT, '.github', 'workflows', 'release.yml')
const CLI_TS = join(ROOT, 'scripts', 'cli.ts')
const COMPOSE_YML = join(ROOT, 'docker-compose.yml')
const SECCOMP_JSON = join(ROOT, 'docker', 'chromium-seccomp.json')

type Step = {
  id?: string
  name?: string
  if?: string
  run?: string
  uses?: string
  with?: Record<string, unknown>
  env?: Record<string, unknown>
  'working-directory'?: string
}
type Job = {
  'runs-on'?: string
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

type SeccompRule = {
  names: string[]
  action: string
  args?: unknown[]
  errnoRet?: number
  comment?: string
  includes?: { caps?: string[]; arches?: string[]; minKernel?: string }
  excludes?: { caps?: string[]; arches?: string[] }
}
type SeccompProfile = {
  defaultAction: string
  defaultErrnoRet?: number
  architectures?: string[]
  archMap?: unknown
  syscalls: SeccompRule[]
}
type ComposeService = Record<string, unknown> & {
  security_opt?: string[]
  cap_drop?: string[]
  cap_add?: string[]
  shm_size?: string | number
  init?: boolean
  privileged?: boolean
}

function loadYaml<T>(path: string): T {
  const py = spawnSync(
    'python3',
    ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
    { input: readFileSync(path, 'utf8'), encoding: 'utf8' },
  )
  assert.equal(py.status, 0, `${path} is not valid YAML: ${py.stderr}`)
  return JSON.parse(py.stdout) as T
}

/** Syscalls the profile must never allow (in any rule), even inside Chromium's own user namespace. */
const SECCOMP_MUST_BLOCK = [
  'kexec_load', 'kexec_file_load', 'reboot', 'mount', 'umount', 'umount2', 'mount_setattr', 'fsopen', 'fsmount', 'fsconfig',
  'fspick', 'move_mount', 'open_tree', 'pivot_root', 'ptrace', 'process_vm_readv', 'process_vm_writev', 'kcmp', 'pidfd_getfd',
  'bpf', 'perf_event_open', 'keyctl', 'add_key', 'request_key', 'swapon', 'swapoff', 'init_module', 'finit_module',
  'delete_module', 'setns', 'sethostname', 'setdomainname', 'open_by_handle_at', 'userfaultfd', 'io_uring_setup', 'acct',
  'syslog', 'iopl', 'ioperm', 'settimeofday', 'clock_settime', 'quotactl', 'lookup_dcookie', 'fanotify_init', 'vhangup',
]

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
  // prepare sets promote_mode='true' iff promote_from is non-empty, so `promote_from == ''` is the
  // non-promote (full build) case. candidate-smoke is skipped ONLY in promote-by-digest mode or when
  // prepare reused an already-green main-branch candidate-smoke.yml run for this exact SHA.
  assert.equal(
    cond(smoke.if),
    "needs.prepare.outputs.promote_from == '' && needs.prepare.outputs.candidate_smoke_passed != 'true'",
    'candidate-smoke is skipped only in promote-by-digest mode or when a green candidate-smoke.yml run on main is reused',
  )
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

test('verify.yml and release.yml lift the ubuntu-24.04 AppArmor userns restriction before docker-prod-smoke.sh', () => {
  const isUsernsStep = (s: Step) => typeof s.run === 'string'
    && s.run.includes('if [ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then')
    && s.run.includes('sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0')
  for (const [path, jobName] of [[VERIFY_YML, 'docker-and-boundaries'], [RELEASE_YML, 'candidate-smoke']] as const) {
    const job = loadWorkflow(path).jobs[jobName]
    assert.equal(job?.['runs-on'], 'ubuntu-24.04', `${jobName} runner drifted`)
    const steps = job?.steps ?? []
    const userns = stepIndex(steps, isUsernsStep, `${jobName} apparmor userns sysctl`)
    const prodSmoke = stepIndex(steps, s => typeof s.run === 'string' && s.run.includes('bash scripts/docker-prod-smoke.sh'), `${jobName} docker-prod-smoke.sh`)
    assert.ok(userns < prodSmoke, `${jobName}: userns sysctl must run before docker-prod-smoke.sh`)
    // Only the host AppArmor userns gate is relaxed: never a seccomp/sandbox escape hatch.
    assert.doesNotMatch(steps[userns]!.run!, /seccomp=unconfined|--privileged|KOVO_INSECURE_NO_SANDBOX|unprivileged_userns_clone/)
  }
  assert.ok(existsSync(SECCOMP_JSON), 'docker/chromium-seccomp.json must stay in place')
  const dockerMd = readFileSync(join(ROOT, 'docs', 'DOCKER.md'), 'utf8')
  assert.match(dockerMd, /sudo sysctl -w kernel\.apparmor_restrict_unprivileged_userns=0/, 'DOCKER.md must give the sysctl one-liner')
  assert.match(dockerMd, /profile kovo-chromium-userns [^\n]*\{\n\s*userns,/, 'DOCKER.md must give the scoped AppArmor userns profile')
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
  assert.match(cleanup, /docker network rm "\$NETWORK" "\$PROXY_NETWORK"/, 'cleanup must remove both ephemeral bridge networks')
  assert.match(cleanup, /docker rm -f "\$PROXY"/, 'cleanup must remove the docker-proxy sidecar')
  assert.match(cleanup, /--filter "network=\$\{PROXY_NETWORK\}"/, 'cleanup must remove anything left on the docker_socket_net')
  assert.match(cleanup, /label=dev\.kovo\.run=\$\{VERIFY_RUN_ID\}/, 'cleanup must remove kovo_verify pool containers')
  assert.match(cleanup, /docker volume rm -f "\$DATA_VOLUME" "\$SCRATCH_VOLUME"/, 'cleanup must remove the ephemeral volumes')
  // Production wiring the smoke must exercise.
  assert.match(script, /-e DOCKER_HOST="\$DOCKER_PROXY_HOST"/)
  assert.doesNotMatch(script, /SOCK_GID|--group-add/, 'kovo no longer needs the host socket group: Docker is reached via docker-proxy')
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
    'KOVO_WORKER_SCRATCH_VOLUME: ', '- kovo_data:/data', '- kovo_scratch:/scratch', 'DOCKER_HOST: tcp://docker-proxy:2375',
    '- /var/run/docker.sock:/var/run/docker.sock:ro']) {
    assert.ok(compose.includes(needle), `docker-compose.yml drifted from the smoke parity contract: ${needle}`)
    assert.ok(script.includes(`'${needle}'`), `smoke must check docker-compose.yml for ${needle}`)
  }
  assert.match(script, /volume \$\{DATA_VOLUME\} \/data/)
  assert.match(script, /volume \$\{SCRATCH_VOLUME\} \/scratch/)

  // Hermetic fixture on a dedicated ephemeral bridge network.
  assert.match(script, /docker network create --driver bridge --label "\$LABEL" "\$NETWORK"/)
  assert.match(script, /--network "\$NETWORK" --network-alias "\$FIXTURE_ALIAS"/)
  assert.match(script, /--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \\\n\s+--entrypoint node "\$KOVO_IMAGE"/)

  // Real 0-LLM `kovo scan --no-llm` inside the production container; every flag must exist in scripts/cli.ts.
  // Pure-v9 Stage 1 removed the silent unconfigured-model fallback, so the clean scan MUST pass --no-llm explicitly,
  // and a negative control without it must fail fast with V9_MODEL_REQUIRED (CLI parity with the Web RPC MODEL_REQUIRED gate).
  const scanCalls = new Map([...script.matchAll(/node "\$\{NODE_HARDENING_FLAGS\[@\]\}" scripts\/cli\.ts scan([^>]*)>"\$(\w+)"/g)].map(m => [m[2]!, m[1]!]))
  const scanCall = scanCalls.get('SCAN_LOG') ?? ''
  const modelRequiredCall = scanCalls.get('MODEL_REQUIRED_LOG') ?? ''
  assert.ok(scanCall, 'smoke must run `scripts/cli.ts scan`')
  assert.ok(modelRequiredCall, 'smoke must run the V9_MODEL_REQUIRED negative-control `scripts/cli.ts scan`')
  assert.match(script, /docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w \/app "\$CONTAINER" \\\n\s+node "\$\{NODE_HARDENING_FLAGS\[@\]\}" scripts\/cli\.ts scan --local-lab/)
  const flagsOf = (call: string) => [...new Set([...call.matchAll(/(?<![\w-])(--[a-z][a-z-]+)/g)].map(m => m[1]!))].sort()
  assert.deepEqual(flagsOf(scanCall), ['--local-lab', '--no-llm', '--origin', '--output-dir', '--timeout-sec'])
  assert.deepEqual(flagsOf(modelRequiredCall), ['--local-lab', '--origin', '--output-dir', '--timeout-sec'], 'negative control must omit --no-llm')
  const cli = readFileSync(CLI_TS, 'utf8')
  for (const flag of [...flagsOf(scanCall), ...flagsOf(modelRequiredCall)]) assert.ok(cli.includes(`case '${flag}':`), `scripts/cli.ts has no ${flag} flag`)
  assert.match(cli, /new Execution\(storage, \{[^}]*deterministicOnly: opts\.noLlm[^}]*\}\)/, '--no-llm must reach Execution.deterministicOnly')
  assert.doesNotMatch(scanCall, /--verifier/, 'scripts/cli.ts scan has no --verifier flag')
  assert.match(script, /--output-dir "\$SMOKE_OUT_MODEL_REQUIRED"/)
  assert.match(script, /\[\[ "\$mr_rc" -ne 1 \]\]/)
  for (const needle of ['s.status !== "failed"', '"v9.option7.unconfigured", "V9_MODEL_REQUIRED%"']) {
    assert.ok(script.includes(needle), `V9_MODEL_REQUIRED negative control must check: ${needle}`)
  }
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

test('docker/chromium-seccomp.json is Docker\'s default seccomp profile plus ONLY the Chromium userns sandbox syscalls', () => {
  const profile = JSON.parse(readFileSync(SECCOMP_JSON, 'utf8')) as SeccompProfile
  assert.equal(profile.defaultAction, 'SCMP_ACT_ERRNO', 'default-deny like Docker\'s default profile')
  assert.equal(profile.defaultErrnoRet, 1)
  assert.deepEqual([...(profile.architectures ?? [])].sort(), ['SCMP_ARCH_AARCH64', 'SCMP_ARCH_X86_64'],
    'must cover Linux/WSL2 x86_64 and Apple Silicon / arm64 hosts')
  assert.equal(profile.archMap, undefined, 'use one explicit architectures list (Docker rejects archMap + architectures)')
  assert.ok(Array.isArray(profile.syscalls) && profile.syscalls.length > 0)

  for (const rule of profile.syscalls) {
    assert.equal(rule.action, 'SCMP_ACT_ALLOW', `only allow-list rules on top of the default deny: ${rule.names.join(',')}`)
    assert.equal(rule.includes?.caps, undefined, 'capability-gated rules are dead under cap_drop: [ALL] and must be removed')
    assert.equal(rule.excludes?.caps, undefined, 'capability-excluded rules (e.g. masked clone) must be removed')
    assert.equal(rule.includes?.minKernel, undefined, 'the kernel-version-gated ptrace/process_vm_* rule must be removed')
  }
  const allowed = new Set(profile.syscalls.flatMap(r => r.names))
  assert.ok(allowed.size > 300 && allowed.size < 420, `unexpected allow-list size ${allowed.size} (drifted from Docker\'s default profile?)`)
  for (const name of ['read', 'write', 'openat', 'mmap', 'futex', 'execve', 'socket', 'arch_prctl', 'seccomp', 'prctl']) {
    assert.ok(allowed.has(name), `Docker default baseline syscall ${name} must stay allowed`)
  }

  // The single Kovo addition: Chromium's unprivileged user-namespace sandbox, unconditionally (no arg filter).
  const userns = profile.syscalls.filter(r => r.names.some(n => ['chroot', 'clone', 'clone3', 'unshare'].includes(n)))
  assert.equal(userns.length, 1, 'chroot/clone/clone3/unshare must live in exactly one audited rule')
  assert.deepEqual([...userns[0]!.names].sort(), ['chroot', 'clone', 'clone3', 'unshare'])
  assert.equal(userns[0]!.args, undefined)
  assert.match(userns[0]!.comment ?? '', /moby\/profiles seccomp\/default\.json/, 'rule must cite the upstream profile it derives from')
  for (const name of ['clone', 'unshare', 'chroot', 'clone3']) assert.ok(allowed.has(name), `${name} must be allowed`)

  for (const name of SECCOMP_MUST_BLOCK) assert.ok(!allowed.has(name), `${name} must stay blocked`)
  assert.doesNotMatch(readFileSync(SECCOMP_JSON, 'utf8'), /unconfined|SCMP_ACT_LOG|SCMP_ACT_TRACE|SCMP_ACT_NOTIFY/)
})

test('docker-compose.yml runs kovo with chromium-seccomp.json, no-new-privileges, cap_drop ALL, shm 512m, and init', () => {
  const compose = loadYaml<{ services: Record<string, ComposeService> }>(COMPOSE_YML)
  const kovo = compose.services.kovo
  assert.ok(kovo, 'docker-compose.yml must define services.kovo')
  assert.deepEqual(kovo.security_opt, ['no-new-privileges:true', 'seccomp=./docker/chromium-seccomp.json', 'apparmor=unconfined'])
  assert.deepEqual(kovo.cap_drop, ['ALL'])
  assert.equal(kovo.cap_add, undefined, 'kovo must not add back any capability (no CAP_SYS_ADMIN)')
  assert.equal(kovo.privileged, undefined)
  assert.equal(kovo.shm_size, '512m')
  assert.equal(kovo.init, true, 'tini as PID 1 reaps orphaned Chromium processes')
  const env = (kovo.environment ?? {}) as Record<string, unknown>
  assert.equal(env.KOVO_INSECURE_NO_SANDBOX, undefined, 'compose must never disable the Chromium sandbox')
  assert.ok(statSync(join(ROOT, 'docker', 'chromium-seccomp.json')).isFile(), 'the compose-relative seccomp path must exist')
  const raw = readFileSync(COMPOSE_YML, 'utf8').split('\n').filter(l => !/^\s*#/.test(l)).join('\n')
  assert.doesNotMatch(raw, /seccomp[=:]unconfined|SYS_ADMIN|privileged:\s*true|--no-sandbox/)
})

test('README Docker Compose quickstart fetches docker-compose.yml AND docker/chromium-seccomp.json before compose up', () => {
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
  const block = [...readme.matchAll(/```sh\n([\s\S]*?)```/g)].map(m => m[1]!).find(b => b.includes('docker compose up --pull always'))
  assert.ok(block, 'README must have a copy-pasteable `docker compose up --pull always` quickstart block')
  const raw = 'https://raw.githubusercontent.com/kovo-sh/kovo/main/'
  const composeAt = block.indexOf(`${raw}docker-compose.yml`)
  const seccompAt = block.indexOf(`--create-dirs -o docker/chromium-seccomp.json ${raw}docker/chromium-seccomp.json`)
  const upAt = block.indexOf('docker compose up')
  assert.ok(composeAt >= 0, 'quickstart must download docker-compose.yml')
  assert.ok(seccompAt >= 0, 'quickstart must download the seccomp profile to the compose-relative ./docker/chromium-seccomp.json')
  assert.ok(composeAt < upAt && seccompAt < upAt, 'both downloads must precede docker compose up')
  assert.match(block, /curl -fsSL/, 'downloads must fail on HTTP errors (-f) instead of writing an error page')
})

test('docker-prod-smoke.sh boots with the compose hardening and runs the chromiumSandbox: true browser-sandbox-e2e leg', () => {
  const script = readFileSync(SCRIPT_PATH, 'utf8')

  // The exact compose security options, applied to the server (and viewer) container.
  assert.ok(script.includes('SECCOMP_PROFILE="$(cd "$SCRIPT_DIR/.." && pwd)/docker/chromium-seccomp.json"'))
  const hardening = /^KOVO_HARDENING=\(\n([\s\S]*?)^\)$/m.exec(script)?.[1] ?? ''
  assert.deepEqual(hardening.trim().split('\n').map(l => l.trim()), [
    '--security-opt no-new-privileges:true',
    '--security-opt "seccomp=${SECCOMP_PROFILE}"',
    '--security-opt apparmor=unconfined',
    '--cap-drop=ALL',
    '--shm-size=512m',
    '--init',
  ])
  const serverRun = /docker create --name "\$CONTAINER"([\s\S]*?)"\$KOVO_IMAGE"/.exec(script)?.[1] ?? ''
  assert.ok(serverRun.includes('"${KOVO_HARDENING[@]}"'), 'server container must boot with KOVO_HARDENING')
  const viewerRun = /docker run -d --name "\$VIEWER"([\s\S]*?)"\$KOVO_IMAGE"/.exec(script)?.[1] ?? ''
  assert.ok(viewerRun.includes('"${KOVO_HARDENING[@]}"'), 'viewer container must boot with KOVO_HARDENING')
  for (const needle of ["'- no-new-privileges:true'", "'- seccomp=./docker/chromium-seccomp.json'", "'- apparmor=unconfined'",
    "'shm_size: 512m'", "'init: true'", '\'["ALL"] null 536870912 false true\'', 'applied seccomp profile differs from docker/chromium-seccomp.json',
    "'Seccomp: 2'", "'NoNewPrivs: 1'", "'CapBnd: 0000000000000000'"]) {
    assert.ok(script.includes(needle), `compose hardening parity must check ${needle}`)
  }
  assert.doesNotMatch(script, /-e KOVO_INSECURE_NO_SANDBOX|KOVO_INSECURE_NO_SANDBOX=1|--security-opt[= ]"?seccomp=unconfined|--privileged\b|--cap-add/)

  // browser-sandbox-e2e: the real "Sign in with browser" capture path, sandbox on, no injected launcher.
  const leg = /# --- 10\. browser-sandbox-e2e([\s\S]*?)# --- 11\./.exec(script)?.[1] ?? ''
  assert.ok(leg, 'smoke must define the browser-sandbox-e2e leg (step 10) inside the E2E block')
  assert.ok(script.indexOf('# --- 10. browser-sandbox-e2e') > script.indexOf('if [[ "$QUICK" -eq 0 ]]; then'))
  for (const needle of [
    'docker run -d --name "$LOGIN_FIXTURE" --label "$LABEL"', '--network "$NETWORK" --network-alias "$LOGIN_ALIAS"',
    'env -u KOVO_INSECURE_NO_SANDBOX', 'import("/app/src/server/boundary/auth/browser-session-auth.ts")',
    'auth.buildBrowserSessionChromiumLaunchOptions()', 'launchOpts.chromiumSandbox !== true',
    'auth.startInteractiveLoginCapture({ projectId: "kovo-prod-smoke", targetOrigin: origin, allowLocalLab: true, ttlMs: 120_000 })',
    'a === "--no-sandbox"', 'nspidDepth(p) >= 2', 'session.dispatchMouse(', 'session.dispatchKey({ type: "insertText"',
    '"/dashboard"', 'session.completeCapture()', 'c.name === "kovo_smoke_session"', 'cookie.httpOnly !== true',
    'still alive after the capture closed', 'zombies', '^KOVO_BROWSER_SANDBOX_OK chromiumSandbox=true ', 'No usable sandbox|--no-sandbox',
  ]) {
    assert.ok(leg.includes(needle), `browser-sandbox-e2e must include: ${needle}`)
  }
  assert.doesNotMatch(leg, /launchBrowser:/, 'must exercise the default launcher, not an injected one')

  // Negative control: same hardening minus the profile (Docker default seccomp) must fail closed.
  const negative = /nosandbox_out="\$\(timeout 90 docker run --rm --name "\$NO_SANDBOX_PROBE"([\s\S]*?)2>&1\)"/.exec(leg)?.[1] ?? ''
  assert.ok(negative, 'browser-sandbox-e2e must run the default-seccomp negative control')
  assert.doesNotMatch(negative, /seccomp=/, 'negative control must run under Docker\'s default seccomp profile')
  assert.match(negative, /--security-opt no-new-privileges:true --security-opt apparmor=unconfined --cap-drop=ALL --shm-size=512m/)
  assert.match(negative, /\/No usable sandbox\/\.test\(msg\) && \/refusing to fall back to --no-sandbox\/\.test\(msg\)/)
  assert.match(leg, /grep -q '\^NEGATIVE_CONTROL_FAILED_CLOSED\$'/)

  const cleanup = /^cleanup\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.match(cleanup, /"\$LOGIN_FIXTURE" "\$NO_SANDBOX_PROBE"/, 'cleanup must remove the login fixture and negative-control probe')
  assert.doesNotMatch(script, /(echo|say|printf)[^\n]*\$\{?LOGIN_PASS/, 'the throwaway fixture credential is never printed')
})

test('docker-prod-smoke.sh boots the EXACT compose topology: real docker-socket-proxy:0.3 (EXEC=0) sidecar, no docker.sock in kovo', () => {
  const script = readFileSync(SCRIPT_PATH, 'utf8')
  const compose = loadYaml<{ services: Record<string, ComposeService>; networks: Record<string, { internal?: boolean } | null> }>(COMPOSE_YML)
  const proxySvc = compose.services['docker-proxy']
  assert.ok(proxySvc, 'docker-compose.yml must define services.docker-proxy')

  // PROXY_IMAGE / PROXY_ENV are exactly compose's docker-proxy image + environment (EXEC=0 included).
  assert.match(script, /^PROXY_IMAGE="tecnativa\/docker-socket-proxy:0\.3"$/m)
  assert.equal(proxySvc.image, 'tecnativa/docker-socket-proxy:0.3')
  const proxyEnv = /^PROXY_ENV=\(\n([\s\S]*?)^\)$/m.exec(script)?.[1] ?? ''
  const smokeEnv = Object.fromEntries(proxyEnv.trim().split('\n').map(l => l.trim().split('=') as [string, string]))
  const composeEnv = Object.fromEntries(Object.entries(proxySvc.environment as Record<string, unknown>).map(([k, v]) => [k, String(v)]))
  assert.deepEqual(smokeEnv, composeEnv, 'PROXY_ENV must equal docker-compose.yml services.docker-proxy.environment')
  for (const [k, v] of Object.entries({ EXEC: '0', VOLUMES: '0', NETWORKS: '0', SYSTEM: '0', CONTAINERS: '1', IMAGES: '1', POST: '1', INFO: '1', PING: '1', LOG_LEVEL: 'warning' })) {
    assert.equal(smokeEnv[k], v, `PROXY_ENV must pin ${k}=${v}`)
  }
  assert.deepEqual(proxySvc.volumes, ['/var/run/docker.sock:/var/run/docker.sock:ro'])
  assert.equal(compose.networks.docker_socket_net?.internal, true)

  // The sidecar runs on an internal bridge with the read-only socket; kovo gets DOCKER_HOST, never the socket.
  assert.match(script, /docker network create --driver bridge --internal --label "\$LABEL" "\$PROXY_NETWORK"/)
  const proxyRun = /docker run -d --name "\$PROXY"([\s\S]*?)"\$PROXY_IMAGE"/.exec(script)?.[1] ?? ''
  assert.ok(proxyRun, 'smoke must boot the docker-proxy sidecar')
  for (const needle of ['--network "$PROXY_NETWORK" --network-alias "$PROXY_ALIAS"', '-v /var/run/docker.sock:/var/run/docker.sock:ro', '"${PROXY_ENV_ARGS[@]}"']) {
    assert.ok(proxyRun.includes(needle), `docker-proxy sidecar must be started with ${needle}`)
  }
  assert.match(script, /^PROXY_ALIAS="docker-proxy"$/m)
  assert.match(script, /^DOCKER_PROXY_HOST="tcp:\/\/\$\{PROXY_ALIAS\}:\$\{PROXY_PORT\}"$/m)
  const serverRun = /docker create --name "\$CONTAINER"([\s\S]*?)"\$KOVO_IMAGE"/.exec(script)?.[1] ?? ''
  assert.ok(serverRun.includes('-e DOCKER_HOST="$DOCKER_PROXY_HOST"'), 'kovo must reach Docker only through docker-proxy')
  assert.doesNotMatch(serverRun, /docker\.sock|--group-add/, 'kovo must not mount the Docker socket (compose parity)')
  assert.match(script, /docker network connect "\$PROXY_NETWORK" "\$CONTAINER"/)
  assert.match(script, /docker start "\$CONTAINER"/)
  for (const needle of ['must NOT mount docker.sock', "test ! -e /var/run/docker.sock", "'{{.Internal}}'",
    'bind /var/run/docker.sock /var/run/docker.sock rw=false', 'docker-proxy must sit ONLY on the internal docker_socket_net',
    'services.docker-proxy environment drifted from PROXY_ENV', "networks.docker_socket_net must be 'internal: true'",
    'services.kovo must not mount docker.sock', '"$proxy_final" == "running 0"']) {
    assert.ok(script.includes(needle), `topology parity must check: ${needle}`)
  }
  assert.doesNotMatch(script, /-v \/var\/run\/docker\.sock:\/var\/run\/docker\.sock(?!:ro)/, 'only the read-only proxy mount may reference docker.sock')

  // EXEC=0 negative control: direct `docker -H tcp://docker-proxy:2375 exec` (and VOLUMES/NETWORKS) => HTTP 403.
  assert.match(script, /docker exec "\$CONTAINER" docker -H "\$DOCKER_PROXY_HOST" "\$@"/)
  assert.match(script, /\[\[ "\$rc" -eq 0 \]\] \|\| ! grep -qiE '403\|forbidden'/)
  assert.match(script, /^expect_proxy_403 'EXEC docker exec' exec "\$CONTAINER" true$/m)
  assert.match(script, /^expect_proxy_403 'VOLUMES docker volume ls' volume ls$/m)
  assert.match(script, /^expect_proxy_403 'NETWORKS docker network ls' network ls$/m)
})

test('docker-prod-smoke.sh drives >64 KiB /kovo-ipc spill + kovo_verify through the EXEC=0 proxy with 0 exec / 0 HTTP 403 / 0 leaks', () => {
  const script = readFileSync(SCRIPT_PATH, 'utf8')
  assert.match(script, /^SPILL_BYTES=73728$/m)
  assert.ok(73728 > 64 * 1024, 'spill payload must exceed 64 KiB')
  const bridge = readFileSync(join(ROOT, 'worker', 'bridge.ts'), 'utf8')
  const threshold = /^const IPC_SPILL_THRESHOLD = (\d+) \* 1024$/m.exec(bridge)
  assert.ok(threshold && 73728 > Number(threshold[1]) * 1024, 'SPILL_BYTES must cross worker/bridge.ts IPC_SPILL_THRESHOLD')

  // Shared probe prelude: production runner wrapped to count exec calls + 403s, hardened-worker + leak checks.
  const prelude = /PROBE_PRELUDE='([\s\S]*?)\n  '\n/.exec(script)?.[1] ?? ''
  assert.ok(prelude, 'smoke must define the shared PROBE_PRELUDE')
  for (const needle of ['dockerCliRunner', 'countingRunner', '/\\b403\\b|forbidden/i', 'a[0] === "exec"',
    '"/dev/shm", "/scratch"', 'm.Destination === "/kovo-ipc"', 'KOVO_IPC_DIR=/kovo-ipc', 'c.HostConfig.NetworkMode !== "none"']) {
    assert.ok(prelude.includes(needle), `probe prelude must include: ${needle}`)
  }

  // Step 9: cold session spill with SHA-256 parity.
  const session = /# --- 9\. kovo's own LinuxWorkerBackend([\s\S]*?)# --- 9b\./.exec(script)?.[1] ?? ''
  assert.ok(session, 'smoke must define step 9 (worker session) before 9b (kovo_verify)')
  for (const needle of ['dockerRunner: countingRunner', 'backend.openSession(assignmentId', 'session.stage("spill.txt", spill',
    'sha256(big.stdout) !== sha256(spill)', 'sha256(spilledFile) !== sha256(spill)', 'still-alive', 'left after session.close()',
    'docker exec call(s) issued', 'answered HTTP 403 by docker-proxy', 'leaked /dev/shm or /scratch dir(s)', '"$SPILL_BYTES" 2>&1)"']) {
    assert.ok(session.includes(needle), `worker session spill leg must include: ${needle}`)
  }

  // Step 9b: real kovo_verify warm verify session (VerifyRpcServer + RunContainerPool reuse).
  const verify = /# --- 9b\. Real kovo_verify([\s\S]*?)# --- 10\./.exec(script)?.[1] ?? ''
  assert.ok(verify, 'smoke must define the kovo_verify leg (step 9b)')
  for (const needle of ['import("/app/src/server/verify/rpc/verify-rpc.ts")', 'import("/app/src/server/boundary/transport/broker.ts")',
    'evaluateClaims(first.transcript', 'rpcMountDir: server.hostDir, runId', 'session.verifyScript(', 'server.hostDir.startsWith("/scratch/")',
    '"--session"', 'did not reuse the warm verify container', 'verifyAttemptsReused < 1', 'backend.evictRunWarmPool(runId)',
    'verify container(s) left after evicting the run', 'docker exec call(s) issued', 'answered HTTP 403 by docker-proxy',
    'leaked /dev/shm or /scratch dir(s)', '--filter "label=dev.kovo.run=${VERIFY_RUN_ID}"', '^KOVO_VERIFY_SESSION_OK ']) {
    assert.ok(verify.includes(needle), `kovo_verify leg must include: ${needle}`)
  }
  assert.ok(script.indexOf('# --- 9b. Real kovo_verify') > script.indexOf('if [[ "$QUICK" -eq 0 ]]; then'))
})

test('docker-prod-smoke.sh Web-UI production contract: zero internal provider strings + createRun MODEL_REQUIRED with 0 models', () => {
  const script = readFileSync(SCRIPT_PATH, 'utf8')
  const leg = /# --- 5b\. Web-UI production contract([\s\S]*?)# --- 6\./.exec(script)?.[1] ?? ''
  assert.ok(leg, 'smoke must define the Web-UI production contract leg (step 5b), outside the --quick-skippable E2E block')
  assert.ok(script.indexOf('# --- 5b.') < script.indexOf('if [[ "$QUICK" -eq 0 ]]; then'))

  const providers = /^INTERNAL_PROVIDER_STRINGS=\(\n([\s\S]*?)^\)$/m.exec(script)?.[1] ?? ''
  assert.deepEqual(providers.trim().split('\n').map(l => l.trim().replace(/^'|'$/g, '')),
    ['Morph Ultra', 'OpenCode Go', 'morph-dsv41flash', 'api.morphllm.com', 'opencode.ai/inference', 'OpenScale'])
  for (const needle of ['"${BASE_URL}/settings"', '"$SETTINGS_HTML" "$HOME_HTML" "$UI_ASSET_DIR"', 'grep -rliF "${PROVIDER_GREP[@]}"',
    '/app/build/client', 'internal benchmark provider strings']) {
    assert.ok(leg.includes(needle), `provider-string scan must include: ${needle}`)
  }

  // createRun through the real TanStack Start server function, authenticated + same-origin.
  for (const needle of ['/app/build/server/server.js', 'createRun_createServerFn_handler', 'await import("seroval")', 'toJSONAsync({ data })',
    '"${BASE_URL}/_serverFn/${CREATE_RUN_FN}"', '-b "$COOKIE_JAR" -X POST', "'x-tsr-serverFn: true'", "'sec-fetch-site: same-origin'",
    '"$create_code" != "401"', '"$create_code" != "403"', "'^x-tss-serialized: *true'", '\'"k":["error"]\'', "'$TSR/Error'",
    '\'"s":"MODEL_REQUIRED: \'', 'SELECT COUNT(*) AS n FROM model_profiles', 'SELECT COUNT(*) AS n FROM runs']) {
    assert.ok(leg.includes(needle), `MODEL_REQUIRED gate check must include: ${needle}`)
  }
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
  assert.match(dry.stdout, /--security-opt no-new-privileges:true --security-opt seccomp=\S+\/docker\/chromium-seccomp\.json --security-opt apparmor=unconfined --cap-drop=ALL --shm-size=512m --init/)
  assert.match(dry.stdout, /browser-sandbox-e2e: login fixture/)
  assert.match(dry.stdout, /chromiumSandbox: true \(no --no-sandbox/)
  assert.match(dry.stdout, /Docker's default seccomp fails with "No usable sandbox!"/)
  assert.match(dry.stdout, /docker-proxy: +\S+ \(tecnativa\/docker-socket-proxy:0\.3, alias docker-proxy:2375\)/)
  assert.match(dry.stdout, /docker network create --internal /)
  assert.match(dry.stdout, /-v \/var\/run\/docker\.sock:\/var\/run\/docker\.sock:ro -e LOG_LEVEL=warning [^\n]*EXEC=0/)
  assert.match(dry.stdout, /-e DOCKER_HOST=tcp:\/\/docker-proxy:2375 \(NO docker\.sock mount\)/)
  assert.match(dry.stdout, /EXEC=0 negative control: docker -H tcp:\/\/docker-proxy:2375 exec/)
  assert.match(dry.stdout, /73728-byte \/kovo-ipc spill with SHA-256 parity/)
  assert.match(dry.stdout, /kovo_verify warm verify session through the EXEC=0 proxy/)
  assert.match(dry.stdout, /fails closed with MODEL_REQUIRED/)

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
    "always() && needs.prepare.result == 'success' && (needs.candidate-smoke.result == 'success' || (needs.candidate-smoke.result == 'skipped' && (needs.prepare.outputs.promote_mode == 'true' || needs.prepare.outputs.candidate_smoke_passed == 'true')))",
    'approve-and-tag accepts a skipped candidate-smoke only for promote mode or a reused green candidate-smoke.yml run; fails closed on failure/cancelled',
  )

  // Full builds publish; promotions never rebuild.
  const publish = wf.jobs['publish-containers']!
  assert.equal(
    cond(publish.if),
    "always() && !cancelled() && needs.prepare.result == 'success' && needs.approve-and-tag.result == 'success' && needs.prepare.outputs.promote_mode != 'true'",
    'a bare if: is implicitly success() && (...), which is false when candidate-smoke was skipped (run 47045362546)',
  )
  assert.equal(publish.uses, './.github/workflows/docker-publish.yml')

  const promote = wf.jobs['promote-containers']
  assert.ok(promote, 'release.yml must define promote-containers')
  assert.deepEqual(needsOf(promote), ['prepare', 'approve-and-tag'])
  assert.equal(
    cond(promote.if),
    "always() && !cancelled() && needs.prepare.result == 'success' && needs.approve-and-tag.result == 'success' && needs.prepare.outputs.promote_mode == 'true'",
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
    "always() && !cancelled() && needs.prepare.result == 'success' && needs.approve-and-tag.result == 'success' && ((needs.prepare.outputs.promote_mode != 'true' && needs.publish-containers.result == 'success') || (needs.prepare.outputs.promote_mode == 'true' && needs.promote-containers.result == 'success'))",
  )
  const releaseStep = release.steps?.find(s => s.name === 'Create GitHub Release')
  assert.equal(releaseStep?.env?.KOVO_DIGEST, '${{ needs.publish-containers.outputs.kovo_digest || needs.promote-containers.outputs.kovo_digest }}')
  assert.equal(releaseStep?.env?.WORKER_DIGEST, '${{ needs.publish-containers.outputs.worker_digest || needs.promote-containers.outputs.worker_digest }}')
  assert.match(releaseStep?.run ?? '', /refusing to publish release notes without the digest table/)
})

test('release.yml publish-cli: @kovo-sh/cli via npm OIDC Trusted Publishing --provenance after publish-release, no NPM_TOKEN', () => {
  const wf = loadWorkflow(RELEASE_YML)
  const inputs = (wf.on ?? wf.true)?.workflow_dispatch?.inputs ?? {}
  assert.deepEqual(
    { type: inputs.publish_npm?.type, required: inputs.publish_npm?.required, default: inputs.publish_npm?.default },
    { type: 'boolean', required: false, default: true },
    'publish_npm must be an optional boolean input defaulting to true',
  )

  const job = wf.jobs['publish-cli']
  assert.ok(job, 'release.yml must define publish-cli')
  assert.deepEqual(needsOf(job), ['prepare', 'approve-and-tag', 'publish-containers', 'promote-containers', 'publish-release'])
  assert.equal(
    cond(job.if),
    "always() && !cancelled() && inputs.publish_npm != false && needs.prepare.result == 'success' && needs.approve-and-tag.result == 'success' && needs.publish-release.result == 'success'",
  )
  assert.equal(job.environment, undefined, 'approve-and-tag already holds the release approval; a second environment would double-pause')
  assert.deepEqual(job.permissions, { contents: 'read', 'id-token': 'write' }, 'OIDC needs id-token: write and nothing broader')

  const steps = job.steps ?? []
  const checkout = steps[stepIndex(steps, s => s.uses?.startsWith('actions/checkout@') === true, 'checkout')]!
  assert.equal(checkout.with?.ref, '${{ needs.prepare.outputs.sha }}', 'publish the exact approved SHA')
  assert.equal(checkout.with?.['persist-credentials'], false)
  const node = steps[stepIndex(steps, s => s.uses?.startsWith('actions/setup-node@') === true, 'setup-node')]!
  assert.equal(String(node.with?.['node-version']), '24')
  assert.equal(node.with?.['registry-url'], 'https://registry.npmjs.org')

  const testIdx = stepIndex(steps, s => s.run?.trim() === 'node --test tests/kovo-cli.test.ts', 'CLI test gate')
  const stampIdx = stepIndex(steps, s => s.id === 'stamp', 'version stamp')
  const packIdx = stepIndex(steps, s => s.run?.includes('npm pack --dry-run') === true, 'npm pack --dry-run')
  const publishIdx = stepIndex(steps, s => s.run?.includes('npm publish') === true, 'npm publish')
  assert.ok(testIdx < stampIdx && stampIdx < packIdx && packIdx < publishIdx, 'test -> stamp/verify -> pack check -> publish')

  const stamp = steps[stampIdx]!
  assert.equal(stamp.env?.RELEASE_TAG, '${{ needs.prepare.outputs.version }}')
  for (const needle of ['VERSION_NO_V="${RELEASE_TAG#v}"', 'npm version "$VERSION_NO_V" --no-git-tag-version', 'DEFAULT_IMAGE_TAG !== tag',
    'ghcr.io/kovo-sh/kovo-worker:${tag}', '"dependencies"', '"postinstall"', 'cmp docker-compose.yml packages/cli/assets/docker-compose.yml',
    'cmp docker/chromium-seccomp.json packages/cli/assets/chromium-seccomp.json', 'NPM_DIST_TAG="next"', 'NPM_DIST_TAG="latest"', '11.5.1']) {
    assert.ok(stamp.run?.includes(needle), `stamp step must include: ${needle}`)
  }
  assert.match(stamp.run ?? '', /if \[\[ "\$IS_PRERELEASE" == "true" \]\]; then\s+NPM_DIST_TAG="next"/, 'prereleases never move the latest dist-tag')

  const publish = steps[publishIdx]!
  assert.equal(publish['working-directory'], 'packages/cli')
  assert.ok(publish.run?.includes('npm publish --provenance --access public --tag "$NPM_DIST_TAG"'))
  assert.ok(publish.run?.includes('>> "$GITHUB_STEP_SUMMARY"'))
  const jobText = JSON.stringify(job)
  assert.doesNotMatch(jobText, /NPM_TOKEN|NODE_AUTH_TOKEN|secrets\./, 'Trusted Publishing only: no long-lived npm token')
})
