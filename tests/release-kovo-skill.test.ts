import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SKILL_PATH = join(ROOT, '.agents', 'skills', 'release-kovo', 'SKILL.md')
const SCRIPT_PATH = join(ROOT, 'scripts', 'release-smoke-vm.sh')
const WORKFLOW_PATH = join(ROOT, '.github', 'workflows', 'release.yml')
const CANDIDATE_SMOKE_PATH = join(ROOT, '.github', 'workflows', 'candidate-smoke.yml')

const SECRET_PATTERNS: readonly RegExp[] = [
  /sk-or-v1-[A-Za-z0-9]{16,}/,
  /sk-[A-Za-z0-9_-]{32,}/,
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[0-9a-f]{48}\b/,
]

function readSkill(): string {
  return readFileSync(SKILL_PATH, 'utf8')
}

function readScript(): string {
  return readFileSync(SCRIPT_PATH, 'utf8')
}

/** Runs the smoke script hermetically: HOME/XDG cache point at an empty temp dir so no host key is discovered. */
function runScript(args: readonly string[]) {
  const home = mkdtempSync(join(tmpdir(), 'release-kovo-skill-'))
  try {
    return spawnSync('bash', [SCRIPT_PATH, ...args], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        PATH: process.env.PATH ?? '/usr/bin:/bin',
        HOME: home,
        XDG_CACHE_HOME: join(home, '.cache'),
        KOVO_DATA_DIR: join(home, 'kovo-data'),
      },
    })
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
}

function parseFrontmatter(markdown: string): Record<string, string> {
  const match = /^---\n([\s\S]*?)\n---\n/.exec(markdown)
  assert.ok(match, 'SKILL.md must start with a YAML frontmatter block')
  const fields: Record<string, string> = {}
  let currentKey: string | null = null
  for (const line of match[1].split('\n')) {
    const kv = /^([a-z][a-z0-9_-]*):\s*(.*)$/.exec(line)
    if (kv) {
      currentKey = kv[1]
      fields[currentKey] = kv[2] === '>-' || kv[2] === '|' ? '' : kv[2]
    } else if (currentKey && /^\s+\S/.test(line)) {
      fields[currentKey] = `${fields[currentKey]} ${line.trim()}`.trim()
    } else if (line.trim()) {
      assert.fail(`Unexpected frontmatter line: ${line}`)
    }
  }
  return fields
}

test('release-kovo SKILL.md has valid frontmatter matching the skill convention', () => {
  const fm = parseFrontmatter(readSkill())
  assert.equal(fm.name, 'release-kovo')
  assert.ok(fm.description && fm.description.length >= 80, 'description must be a meaningful trigger summary')
  assert.match(fm.description, /release/i)
  assert.deepEqual(Object.keys(fm).sort(), ['description', 'name'])
})

test('release-kovo SKILL.md documents all five stages in order', () => {
  const skill = readSkill()
  const stages = [
    /^## Stage 1 — Preflight & Version Confirmation$/m,
    /^## Stage 2 — Trigger `\.github\/workflows\/release\.yml`$/m,
    /^## Stage 3 — Watch for Second-Party Approval & Release Completion$/m,
    /^## Stage 4 — Ephemeral Local KVM\/QEMU Clean-Room Smoke VM$/m,
    /^## Stage 5 — Guaranteed Teardown & Release Smoke Scorecard$/m,
  ]
  let last = -1
  for (const re of stages) {
    const idx = skill.search(re)
    assert.ok(idx > last, `stage heading ${re} missing or out of order`)
    last = idx
  }
})

test('release-kovo SKILL.md covers preflight, confirmation, approval watch, images, and smoke target', () => {
  const skill = readSkill()
  for (const needle of [
    'git fetch --tags',
    'git log --oneline',
    'actions/workflows/verify.yml/runs?head_sha=',
    'conclusion == "success"',
    'RELEASE: a (',
    'wait for explicit user confirmation',
    'gh workflow run release.yml',
    '-f version=<ver>',
    '-f ref=<TARGET_SHA>',
    '-f publish_latest=<true|false>',
    'gh run view <RUN_ID>',
    'status,conclusion,jobs,url',
    'actions/runs/<RUN_ID>/pending_deployments',
    'status == "waiting"',
    'approval URL',
    'second-party',
    'docker manifest inspect ghcr.io/kovo-sh/kovo:<ver>',
    'docker manifest inspect ghcr.io/kovo-sh/kovo-worker:<ver>',
    'bash scripts/release-smoke-vm.sh --version <ver> --target https://will.dyad.sh/',
    '--budget-usd 0.50 --duration-min 5',
    'deepseek/deepseek-v4.1-flash-1017',
    'Release Smoke Scorecard',
  ]) {
    assert.ok(skill.includes(needle), `SKILL.md must mention: ${needle}`)
  }
  assert.match(skill, /never spin-loop|without spin-looping/i)
  assert.match(skill, /Never print, echo, log, or paste the OpenRouter API key/)
})

test('release-kovo SKILL.md defaults Stage 1 to the latest already-green origin/main SHA', () => {
  const skill = readSkill()
  const stage1 = skill.slice(
    skill.indexOf('## Stage 1 — Preflight & Version Confirmation'),
    skill.indexOf('## Stage 2 — Trigger'),
  )
  assert.ok(stage1.length > 0, 'Stage 1 section must exist')
  for (const needle of [
    'git fetch --tags --prune origin main',
    'TIP_SHA="$(git rev-parse origin/main)"',
    'GREEN_SHA',
    'actions/workflows/verify.yml/runs?branch=main&status=success',
    'select(.status == "completed" and .conclusion == "success")',
    'actions/workflows/verify.yml/runs?head_sha=${TIP_SHA}',
    '`GREEN_SHA == TIP_SHA`',
    'git merge-base --is-ancestor "$GREEN_SHA" origin/main',
    'TARGET_SHA="$GREEN_SHA"',
    'git rev-list --count "${GREEN_SHA}..${TIP_SHA}"',
    'actions/workflows/verify.yml/runs?head_sha=${TARGET_SHA}',
    'git log --oneline "${PREV_TAG}..${TARGET_SHA}"',
    'RELEASE: a (v0.0.5-rc.1 on already-green <GREEN_SHA> (Recommended)) | b (v0.0.5 patch + move :latest on <GREEN_SHA>) | c (wait for tip <TIP_SHA> CI, then cut v0.0.5-rc.1)',
    'When `GREEN_SHA != TIP_SHA`',
  ]) {
    assert.ok(stage1.includes(needle), `Stage 1 must mention: ${needle}`)
  }
  assert.match(stage1, /in_progress/)
  assert.match(stage1, /pending/)
  assert.match(stage1, /never stalls on CI queues/)
  // Steps stay ordered: resolve SHAs → choose TARGET_SHA → summarize → tag check → tagged prompt.
  let last = -1
  for (const step of [/^1\. Refresh `origin\/main`/m, /^2\. Choose `TARGET_SHA`/m, /^3\. Summarize what ships/m, /^4\. Confirm the candidate tag/m, /^5\. Propose the next version/m]) {
    const idx = stage1.search(step)
    assert.ok(idx > last, `Stage 1 step ${step} missing or out of order`)
    last = idx
  }
  assert.doesNotMatch(stage1, /^\s*RELEASE-(VER|LATEST|REF):/m, 'Stage 1 must use one cohesive RELEASE: tag instead of split RELEASE-VER/LATEST/REF tags')
})

test('release-kovo SKILL.md documents the pinned-SHA + lazy hotfix release-branch policy', () => {
  const skill = readSkill()
  const heading = '### Release-ref policy: pinned green SHA + lazy hotfix branches'
  const start = skill.indexOf(heading)
  assert.ok(start > skill.indexOf('## Stage 1 —'), 'policy subsection must live inside Stage 1')
  assert.ok(start < skill.indexOf('## Stage 2 —'), 'policy subsection must precede Stage 2')
  const policy = skill.slice(start, skill.indexOf('## Stage 2 —'))
  assert.match(policy, /exact, already-verified commit SHA on `main`/)
  assert.match(policy, /no long-lived release branches up front/)
  assert.match(policy, /after `main` has moved on/)
  assert.ok(policy.includes('git checkout -b release/vX.Y vX.Y.0'), 'hotfix branches are cut lazily from the release tag')
  assert.match(policy, /git cherry-pick -x /)
  assert.match(policy, /Land the fix on `main` first/)
  // The policy must stay honest about what release.yml enforces today.
  const workflow = readFileSync(WORKFLOW_PATH, 'utf8')
  if (workflow.includes('merge-base --is-ancestor "$sha" origin/main')) {
    assert.match(policy, /rejects commits that are not ancestors of `origin\/main`/)
  }
})

test('release-kovo SKILL.md stays in lockstep with release.yml inputs, jobs, and environment', () => {
  const skill = readSkill()
  const workflow = readFileSync(WORKFLOW_PATH, 'utf8')
  assert.match(workflow, /^name: Release Kovo$/m)
  assert.ok(skill.includes('`Release Kovo`'), 'skill must name the workflow')
  for (const input of ['version', 'ref', 'publish_latest']) {
    assert.match(workflow, new RegExp(`^      ${input}:$`, 'm'), `release.yml input ${input} drifted`)
    assert.ok(skill.includes(`-f ${input}=`), `skill must pass workflow input ${input}`)
  }
  for (const job of ['prepare', 'candidate-smoke', 'approve-and-tag', 'publish-containers', 'publish-release']) {
    assert.match(workflow, new RegExp(`^  ${job}:$`, 'm'), `release.yml job ${job} drifted`)
    assert.ok(skill.includes(`\`${job}\``), `skill must reference job ${job}`)
  }
  assert.match(workflow, /^    environment: release$/m)
  assert.ok(skill.includes('`release` environment'), 'skill must reference the release environment gate')
  assert.match(workflow, /ghcr\.io\/\$\{owner\}\/kovo:\$\{RELEASE_VERSION\}/)
  assert.match(workflow, /ghcr\.io\/\$\{owner\}\/kovo-worker:\$\{RELEASE_VERSION\}/)
  assert.ok(workflow.includes('actions/workflows/verify.yml/runs?head_sha='), 'release.yml must still gate on Verify Kovo')
})

test('release-kovo SKILL.md documents the candidate-smoke pre-tag container gate in job order', () => {
  const skill = readSkill()
  const workflow = readFileSync(WORKFLOW_PATH, 'utf8')
  assert.match(workflow, /^    needs: \[prepare, candidate-smoke\]$/m, 'approve-and-tag must need candidate-smoke')
  assert.ok(workflow.includes('bash scripts/docker-prod-smoke.sh'), 'release.yml must run the shared prod container smoke')
  const jobsLine = /^- Jobs: ([\s\S]*?)\n- /m.exec(skill)?.[1] ?? ''
  let last = -1
  for (const job of ['prepare', 'candidate-smoke', 'approve-and-tag', 'publish-containers', 'publish-release']) {
    const idx = jobsLine.indexOf(`\`${job}\``)
    assert.ok(idx > last, `Jobs list must order ${job} after the previous job`)
    last = idx
  }
  for (const needle of [
    'scripts/docker-prod-smoke.sh',
    'kovo:release-candidate',
    'kovo-worker:release-candidate',
    'nothing pushed to GHCR',
    'before any tag is pushed',
  ]) {
    assert.ok(skill.includes(needle), `SKILL.md must mention: ${needle}`)
  }
})

test('release-kovo SKILL.md defaults Option a to an -rc.1 prerelease with a post-smoke promotion prompt', () => {
  const skill = readSkill()
  const stage1 = skill.slice(skill.indexOf('## Stage 1 —'), skill.indexOf('## Stage 2 —'))
  const verLine = /^\s*RELEASE: (.*)$/m.exec(stage1)?.[1] ?? ''
  assert.match(verLine, /^a \(v\d+\.\d+\.\d+-rc\.1 prerelease, promote to :latest after KVM smoke \(Recommended\)\) \| b \(v\d+\.\d+\.\d+ patch \+ move :latest\) \| c \(v\d+\.\d+\.\d+ patch, keep :latest\) \| d \(v\d+\.\d+\.\d+ minor \+ move :latest\)$/)
  assert.match(stage1, /`publish_latest=false`/)
  assert.ok(stage1.includes('https://will.dyad.sh/'), 'rc flow must run the Stage 4 clean-room smoke target')
  assert.ok(stage1.includes('`SMOKE: PASS`'))
  assert.match(stage1, /never emit a separate `RELEASE-LATEST` or/)
  const promote = 'RELEASE-PROMOTE: yes (cut final v0.0.5 on same verified SHA with publish_latest=true) | no'
  assert.ok(stage1.includes(promote), 'Stage 1 must preview the promotion prompt')
  const stage5 = skill.slice(skill.indexOf('## Stage 5 —'))
  assert.ok(stage5.includes(promote), 'Stage 5 must issue the promotion prompt after SMOKE: PASS')
  assert.ok(stage5.includes('-f publish_latest=true'), 'promotion dispatches the final tag with publish_latest=true')
  assert.match(stage5, /same `TARGET_SHA`/)
})

test('release-kovo SKILL.md and smoke script never embed secrets', () => {
  for (const [label, text] of [['SKILL.md', readSkill()], ['release-smoke-vm.sh', readScript()]] as const) {
    for (const re of SECRET_PATTERNS) {
      assert.doesNotMatch(text, re, `${label} must not contain secret-like material (${re})`)
    }
  }
})

test('release-smoke-vm.sh is executable and passes bash -n', () => {
  assert.ok((statSync(SCRIPT_PATH).mode & 0o111) !== 0, 'script must be chmod +x')
  const res = spawnSync('bash', ['-n', SCRIPT_PATH], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
  assert.match(readScript(), /^set -euo pipefail$/m)
})

test('release-smoke-vm.sh --dry-run exits 0 with a redacted plan and touches no keys', () => {
  const res = runScript(['--version', 'v0.0.3', '--dry-run'])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes('ghcr.io/kovo-sh/kovo:v0.0.3'))
  assert.ok(res.stdout.includes('ghcr.io/kovo-sh/kovo-worker:v0.0.3'))
  assert.ok(res.stdout.includes('https://will.dyad.sh/'))
  assert.ok(res.stdout.includes('deepseek/deepseek-v4.1-flash-1017'))
  assert.match(res.stdout, /redacted/i)
  assert.match(res.stdout, /DRY RUN: no VM booted, no keys read\./)
})

test('release-smoke-vm.sh --dry-run accepts a positional release tag and lists every hard invariant', () => {
  const res = runScript(['--dry-run', 'v0.0.5-rc.2'])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes('ghcr.io/kovo-sh/kovo:v0.0.5-rc.2'))
  assert.ok(res.stdout.includes('https://raw.githubusercontent.com/kovo-sh/kovo/v0.0.5-rc.2/{docker-compose.yml,docker/chromium-seccomp.json}'))
  for (const needle of [
    'kernel.apparmor_restrict_unprivileged_userns=0', 'docker compose up -d --no-build', 'EXEC: "0"',
    'composeTopologyOk', 'dockerProxyExecBlocked', 'workerImageHandshakeOk', 'zeroInternalProviderStrings',
    'browserSandboxOk', 'chromiumSandbox: true', 'durableTranscriptTurns', 'agent-sessions/<session_id>.sqlite',
    'phase0Completed', 'endpointsCount', 'turnsUsed == 0 or durableTranscriptTurns > 0',
  ]) {
    assert.ok(res.stdout.includes(needle), `dry-run plan must mention: ${needle}`)
  }
  assert.notEqual(runScript(['--dry-run', 'v0.0.5-rc.2', 'v0.0.6']).status, 0, 'a second positional tag is rejected')
  assert.notEqual(runScript(['--dry-run', 'v0.0.5', '--source-repo', 'a/../b']).status, 0, 'unsafe --source-repo is rejected')
})

test('release-smoke-vm.sh --dry-run honours overrides', () => {
  const res = runScript([
    '--version', 'v1.2.3-rc.1', '--image-owner', 'example-org', '--target', 'https://example.test/',
    '--budget-usd', '0.25', '--duration-min', '3', '--dry-run',
  ])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes('ghcr.io/example-org/kovo:v1.2.3-rc.1'))
  assert.ok(res.stdout.includes('https://raw.githubusercontent.com/example-org/kovo/v1.2.3-rc.1/'), 'compose source follows --image-owner')
  assert.ok(res.stdout.includes('https://example.test/'))
  assert.ok(res.stdout.includes('--timeout-sec 180'))
})

test('release-smoke-vm.sh rejects invalid arguments with a non-zero exit', () => {
  for (const args of [
    ['--version', 'bad', '--dry-run'],
    ['--version', '0.0.3', '--dry-run'],
    ['--version', 'v01.0.0', '--dry-run'],
    ['--dry-run'],
    ['--version', 'v0.0.3', '--target', 'ftp://x', '--dry-run'],
    ['--version', 'v0.0.3', '--budget-usd', 'lots', '--dry-run'],
    ['--version', 'v0.0.3', '--duration-min', '0', '--dry-run'],
    ['--version', 'v0.0.3', '--image-owner', 'Bad_Owner', '--dry-run'],
    ['--version', 'v0.0.3', '--bogus'],
  ]) {
    const res = runScript(args)
    assert.notEqual(res.status, 0, `expected non-zero exit for: ${args.join(' ')}`)
    assert.equal(res.stdout.includes('Release smoke plan'), false, `must not print a plan for: ${args.join(' ')}`)
  }
})

test('release-smoke-vm.sh --check-prereqs reports every tool and an Arch install hint when missing', () => {
  const res = runScript(['--check-prereqs'])
  assert.ok(res.status === 0 || res.status === 3, `unexpected exit ${res.status}: ${res.stderr}`)
  for (const tool of ['/dev/kvm', 'qemu-system-x86_64', 'qemu-img', 'ssh', 'ssh-keygen', 'seed ISO builder']) {
    assert.ok(res.stdout.includes(tool), `prereq output must mention ${tool}`)
  }
  if (res.status === 3) {
    assert.match(res.stdout, /sudo pacman -S --needed /)
  } else {
    assert.match(res.stdout, /prerequisites: OK/)
  }
})

test('release-smoke-vm.sh installs cleanup traps on EXIT, INT, and TERM that kill QEMU and remove the workdir', () => {
  const script = readScript()
  assert.match(script, /^\s*trap '?cleanup'? EXIT$/m)
  assert.match(script, /^\s*trap 'cleanup \d+' INT$/m)
  assert.match(script, /^\s*trap 'cleanup \d+' TERM$/m)
  const cleanup = /^cleanup\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.ok(cleanup, 'cleanup() function must exist')
  assert.match(cleanup, /kill -TERM "\$QEMU_PID"/)
  assert.match(cleanup, /kill -KILL "\$QEMU_PID"/)
  assert.match(cleanup, /rm -rf -- "\$WORKDIR"/)
  // Traps must be installed before the VM workdir/QEMU are created.
  assert.ok(script.indexOf('\n  install_traps\n') < script.indexOf('\n  boot_vm\n'), 'traps must precede boot_vm')
})

test('release-smoke-vm.sh keeps the OpenRouter key out of cloud-init, argv, and logs', () => {
  const script = readScript()
  const seed = /^build_seed_iso\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.ok(seed, 'build_seed_iso() must exist')
  assert.match(seed, /user-data/)
  assert.doesNotMatch(seed, /KEY_FILE|openrouter\.key|OPENROUTER|api[_-]?key/i, 'cloud-init seed must be secret-free')
  // The key is streamed over SSH stdin into a 0600 file, never passed as an argument.
  assert.match(script, /vm_ssh 'umask 077;[^']*cat > \/tmp\/kovo-smoke\/openrouter\.key[^']*' < "\$KEY_FILE"/)
  assert.match(script, /docker exec -i [\s\S]*?< "\$KEY_PATH"/)
  // The host never reads key bytes into a variable or prints them.
  assert.doesNotMatch(script, /\$\(\s*cat\s+[^)]*KEY_FILE/)
  assert.doesNotMatch(script, /(echo|printf)[^\n]*\$\{?KEY_VALUE/)
  assert.doesNotMatch(script, /cat\s+"?\$KEY_FILE"?\s*\|/)
  // VM is booted with KVM and the documented sizing.
  assert.match(script, /-enable-kvm/)
  assert.match(script, /VM_MEMORY_MB=6144/)
  assert.match(script, /VM_CPUS=4/)
  assert.match(script, /qemu-img create -q -f qcow2 -F qcow2 -b /)
})

/** Sources the smoke script (main does not run) and evaluates `body` in a hermetic env. */
function sourceAndRun(body: string, env: Record<string, string> = {}) {
  return spawnSync('bash', ['-c', `set -euo pipefail; source "$1"; ${body}`, 'harness', SCRIPT_PATH], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 20_000,
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: tmpdir(), ...env },
  })
}

const FAKE_BASE_SHA = 'a'.repeat(64)

test('release-smoke-vm.sh bakes a secret-free, clean-room Docker-ready base (cloud-init spec)', () => {
  const res = sourceAndRun('bake_user_data')
  assert.equal(res.status, 0, res.stderr)
  const spec = res.stdout
  assert.match(spec, /^#cloud-config$/m)
  for (const pkg of ['docker.io', 'docker-compose-v2', 'curl', 'jq']) assert.match(spec, new RegExp(`^  - ${pkg.replace('.', '\\.')}$`, 'm'))
  // Only those four packages are installed (docker-compose-v2 runs the README compose topology).
  const pkgs = /^packages:\n((?:  - .*\n)+)/m.exec(spec)?.[1].trim().split('\n') ?? []
  assert.equal(pkgs.length, 4, `unexpected bake packages: ${pkgs.join(', ')}`)
  assert.ok(spec.includes('docker compose version >/dev/null 2>&1 || result=failed'), 'bake must verify the compose plugin')
  // No users, SSH keys, API keys, Docker images, or /data are injected into the build VM.
  assert.doesNotMatch(spec, /ssh_authorized_keys|ssh-ed25519|^users:/m)
  assert.doesNotMatch(spec, /KEY_FILE|openrouter|api[_-]?key|docker (pull|load|run)|ghcr\.io/i)
  // Clean-room scrub before a clean poweroff.
  for (const needle of [
    'rm -f /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /etc/ssh/ssh_host_*',
    'rm -rf /var/lib/cloud/instances',
    'truncate -s 0 /etc/machine-id',
    'cloud-init clean --logs --seed',
    '/data',
    "[ -z \"$(docker images -aq 2>/dev/null)\" ] || result=failed",
    "[ -z \"$(docker ps -aq 2>/dev/null)\" ] || result=failed",
    'systemctl poweroff',
  ]) {
    assert.ok(spec.includes(needle), `bake spec must include: ${needle}`)
  }
  assert.ok(spec.indexOf('kovo-bake-result') < spec.indexOf('systemctl poweroff'), 'result marker precedes poweroff')
  // The success marker literal never appears in the spec itself, so a failed bake cannot fake it.
  assert.equal(spec.includes('kovo-bake-result: ok'), false)
})

test('release-smoke-vm.sh keys the Docker-ready base by (base SHA256 + bake spec + schema)', () => {
  const res = sourceAndRun(
    `docker_base_bake_hash "${FAKE_BASE_SHA}"; docker_base_bake_hash "${FAKE_BASE_SHA}"; docker_base_bake_hash "${'b'.repeat(64)}";` +
      ' docker_base_bake_hash "not-a-sha" && echo BAD || echo REJECTED',
  )
  assert.equal(res.status, 0, res.stderr)
  const [h1, h2, h3, rejected] = res.stdout.trim().split('\n')
  assert.match(h1, /^[0-9a-f]{16}$/)
  assert.equal(h1, h2, 'hash must be deterministic')
  assert.notEqual(h1, h3, 'a different upstream base image must invalidate the cache key')
  assert.equal(rejected, 'REJECTED')
  const script = readScript()
  assert.match(script, /^readonly DOCKER_BASE_PREFIX="ubuntu-24\.04-docker-ready"$/m)
  assert.match(script, /^readonly DOCKER_BASE_BAKE_SCHEMA="\d+"$/m)
  const path = sourceAndRun(`docker_base_path "${h1}"`, { KOVO_RELEASE_VM_CACHE: '/cache' })
  assert.equal(path.stdout.trim(), `/cache/ubuntu-24.04-docker-ready-${h1}.qcow2`)
})

test('release-smoke-vm.sh only boots a read-only (0444), SHA256-verified golden base', () => {
  const cache = mkdtempSync(join(tmpdir(), 'release-kovo-base-'))
  try {
    const img = join(cache, 'ubuntu-24.04-docker-ready-0123456789abcdef.qcow2')
    const res = sourceAndRun(
      [
        `img=${JSON.stringify(img)}`,
        'printf golden > "$img"; (cd "$CACHE_DIR" && sha256sum -- "$(basename "$img")" > "$img.sha256")',
        'chmod 644 "$img"; docker_base_valid "$img" && echo writable-ok || echo writable-rejected',
        'chmod 444 "$img"; docker_base_valid "$img" && echo ro-ok || echo ro-rejected',
        'chmod 644 "$img"; printf tampered > "$img"; chmod 444 "$img"; docker_base_valid "$img" && echo tamper-ok || echo tamper-rejected',
        'rm -f "$img.sha256"; docker_base_valid "$img" && echo nosidecar-ok || echo nosidecar-rejected',
      ].join('\n'),
      { KOVO_RELEASE_VM_CACHE: cache },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(res.stdout.trim().split('\n'), ['writable-rejected', 'ro-ok', 'tamper-rejected', 'nosidecar-rejected'])
  } finally {
    rmSync(cache, { recursive: true, force: true })
  }
})

test('release-smoke-vm.sh publishes the baked base atomically, read-only, and boots a disposable CoW overlay', () => {
  const script = readScript()
  const bake = /^bake_docker_base_image\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.ok(bake, 'bake_docker_base_image() must exist')
  // Bake workdir lives in the cache dir so the final mv is an atomic same-filesystem rename.
  assert.match(bake, /BAKE_DIR="\$\(mktemp -d "\$CACHE_DIR\/\.bake\.XXXXXXXX"\)"/)
  assert.match(bake, /grep -qa 'kovo-bake-result: ok'/)
  assert.match(bake, /qemu-img convert -q -O qcow2 /)
  assert.match(bake, /chmod 444 -- "\$part"/)
  assert.match(bake, /mv -f -- "\$part" "\$final"/)
  assert.ok(bake.indexOf('chmod 444 -- "$part"') < bake.indexOf('mv -f -- "$part" "$final"'), 'read-only before publish')
  assert.match(bake, /rm -rf -- "\$BAKE_DIR"/)
  // The bake VM never gets an SSH port forward or key.
  assert.doesNotMatch(bake, /hostfwd|id_ed25519|KEY_FILE/)
  const ensure = /^ensure_docker_base_image\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.match(ensure, /REBUILD_BASE/)
  assert.match(ensure, /docker_base_valid "\$DOCKER_BASE_IMG"/)
  assert.match(ensure, /flock/)
  // Smoke runs write only to their own overlay on top of the chosen (read-only) base.
  assert.match(script, /qemu-img create -q -f qcow2 -F qcow2 -b "\$BOOT_BASE_IMG" "\$WORKDIR\/overlay\.qcow2"/)
  const main = /^main\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  const order = ['install_traps', 'ensure_base_image', 'ensure_docker_base_image', 'BOOT_BASE_IMG="$DOCKER_BASE_IMG"', 'boot_vm']
  let last = -1
  for (const step of order) {
    const idx = main.indexOf(step, last + 1)
    assert.ok(idx > last, `main() must run ${step} in order`)
    last = idx
  }
  // An interrupted bake is cleaned up by the same trap.
  const cleanup = /^cleanup\(\) \{([\s\S]*?)^\}/m.exec(script)?.[1] ?? ''
  assert.match(cleanup, /rm -rf -- "\$BAKE_DIR"/)
})

test('release-smoke-vm.sh run seed injects only the ephemeral SSH key on the Docker-ready base', () => {
  const work = mkdtempSync(join(tmpdir(), 'release-kovo-seed-'))
  try {
    const body = (useBase: number) =>
      `WORKDIR=${JSON.stringify(work)}; USE_DOCKER_BASE=${useBase}; make_seed_iso() { :; };` +
      ' printf "ssh-ed25519 AAAAtestkey kovo-release-smoke-ephemeral\\n" > "$WORKDIR/id_ed25519.pub";' +
      ' build_seed_iso; cat "$WORKDIR/seed/user-data"'
    const fast = sourceAndRun(body(1))
    assert.equal(fast.status, 0, fast.stderr)
    assert.ok(fast.stdout.includes('ssh-ed25519 AAAAtestkey'))
    assert.match(fast.stdout, /^package_update: false$/m)
    assert.doesNotMatch(fast.stdout, /^packages:|apt-get|docker\.io|runcmd/m)
    const legacy = sourceAndRun(body(0))
    assert.equal(legacy.status, 0, legacy.stderr)
    assert.match(legacy.stdout, /^packages:\n  - docker\.io$/m)
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
})

test('release-smoke-vm.sh --rebuild-base / --no-docker-cache flags and a side-effect-free dry run', () => {
  const home = mkdtempSync(join(tmpdir(), 'release-kovo-flags-'))
  const run = (args: readonly string[]) =>
    spawnSync('bash', [SCRIPT_PATH, ...args], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, KOVO_DATA_DIR: join(home, 'kovo-data') },
    })
  try {
    const both = run(['--version', 'v0.0.3', '--rebuild-base', '--no-docker-cache', '--dry-run'])
    assert.equal(both.status, 2)
    const rebuild = run(['--version', 'v0.0.3', '--rebuild-base', '--dry-run'])
    assert.equal(rebuild.status, 0, rebuild.stderr)
    assert.match(rebuild.stdout, /docker-ready base: .*ubuntu-24\.04-docker-ready-<bakeHash>\.qcow2/)
    assert.match(rebuild.stdout, /--rebuild-base: re-bake/)
    assert.match(rebuild.stdout, /chmod 444/)
    assert.match(rebuild.stdout, /runUiHttp/)
    const legacy = run(['--version', 'v0.0.3', '--no-docker-cache', '--dry-run'])
    assert.equal(legacy.status, 0, legacy.stderr)
    assert.match(legacy.stdout, /docker-ready base: disabled \(--no-docker-cache\)/)
    assert.equal(spawnSync('ls', ['-A', home], { encoding: 'utf8' }).stdout.trim(), '', 'dry run must not create any cache/state')
    const help = run(['--help'])
    assert.match(help.stdout, /--rebuild-base/)
    assert.match(help.stdout, /--no-docker-cache/)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('release-smoke-vm.sh --dry-run resolves the bake hash from a cached base sidecar without side effects', () => {
  const home = mkdtempSync(join(tmpdir(), 'release-kovo-sidecar-'))
  const cache = join(home, 'cache')
  try {
    spawnSync('bash', ['-c', `mkdir -p "$1" && printf '%s  %s\\n' "$2" ubuntu-24.04-minimal-cloudimg-amd64.img > "$1/ubuntu-24.04-minimal-cloudimg-amd64.img.sha256"`, 'x', cache, FAKE_BASE_SHA])
    const res = spawnSync('bash', [SCRIPT_PATH, '--version', 'v0.0.3', '--dry-run'], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, KOVO_RELEASE_VM_CACHE: cache, KOVO_DATA_DIR: join(home, 'd') },
    })
    assert.equal(res.status, 0, res.stderr)
    const expected = sourceAndRun(`docker_base_bake_hash "${FAKE_BASE_SHA}"`).stdout.trim()
    assert.ok(res.stdout.includes(`ubuntu-24.04-docker-ready-${expected}.qcow2 (one-time bake on next run)`), res.stdout)
    assert.deepEqual(spawnSync('ls', ['-A', cache], { encoding: 'utf8' }).stdout.trim().split('\n'), [
      'ubuntu-24.04-minimal-cloudimg-amd64.img.sha256',
    ])
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('release-smoke-vm.sh records and asserts runUiHttp == 200 for the authenticated run page', () => {
  const res = sourceAndRun('vm_driver_sh')
  assert.equal(res.status, 0, res.stderr)
  const driver = res.stdout
  assert.equal(spawnSync('bash', ['-n'], { input: driver, encoding: 'utf8' }).status, 0, 'generated VM driver must parse')
  assert.match(driver, /runUiHttp: \$runUi/)
  assert.match(driver, /runId: \(if \$runId == "" then null else \$runId end\)/)
  assert.match(driver, /\(\.runId == null or \.runUiHttp == 200\) and/)
  // The run page is fetched with the bootstrap session cookie jar after the scan's runId is known.
  assert.match(driver, /curl -s -o \/dev\/null -w '%\{http_code\}' -b "\$COOKIE_JAR" [^\n]*\\\n\s*"http:\/\/127\.0\.0\.1:\$\{VIEW_PORT\}\/runs\/\$\{run_id\}"/)
  assert.match(driver, /\[\[ "\$run_id" =~ \^\[A-Za-z0-9_-\]\{1,128\}\$ \]\]/)
  assert.ok(driver.indexOf('step=bounded-scan') < driver.indexOf('step=run-ui-check'))
  assert.ok(driver.indexOf('step=run-ui-check') < driver.indexOf('step=collect-telemetry'))
  // Both servers come from the SAME compose `kovo` service (one config path, README topology);
  // the bootstrap secret still only travels via curl -K stdin.
  assert.match(driver, /"\$\{COMPOSE\[@\]\}" up -d --no-build --pull never/)
  assert.match(driver, /CONTAINER="\$\("\$\{COMPOSE\[@\]\}" ps -q kovo\)"/)
  assert.match(driver, /"\$\{COMPOSE\[@\]\}" run -d --no-deps --name "\$VIEW_CONTAINER" -p "127\.0\.0\.1:\$\{VIEW_PORT\}:8000" \\\n\s*-e KOVO_PORT="\$VIEW_PORT" -e KOVO_DATA_DIR="\$DATA_DIR" kovo/)
  assert.doesNotMatch(driver, /-v \/var\/run\/docker\.sock/, 'kovo must never get the raw docker.sock (docker-proxy only)')
  assert.match(driver, /\| curl -K - -s -L --max-redirs 3 -c "\$COOKIE_JAR"/)
  assert.doesNotMatch(driver, /curl[^\n|]*\?bootstrap=/, 'bootstrap URL must never be on curl argv')
  // The cookie jar is shredded on every driver exit path.
  assert.match(driver, /shred -u "\$COOKIE_JAR"/)
})

test('release-kovo SKILL.md documents promote-by-digest and the fast Docker-ready base image', () => {
  const skill = readSkill()
  const stage4 = skill.slice(skill.indexOf('## Stage 4 —'), skill.indexOf('## Stage 5 —'))
  for (const needle of [
    'ubuntu-24.04-docker-ready-<bakeHash>.qcow2',
    '~12s',
    'chmod 444',
    'overlay.qcow2',
    '--rebuild-base',
    '--no-docker-cache',
    '`runUiHttp == 200`',
    'GET /runs/<runId>',
    'zero API keys, zero SSH keys',
    '`docker-compose.yml`',
    '`docker/chromium-seccomp.json`',
    '`EXEC: "0"`',
    'kernel.apparmor_restrict_unprivileged_userns',
    '`workerImageHandshakeOk == true`',
    '`browserSandboxOk == true`',
    '`zeroInternalProviderStrings == true`',
    '`durableTranscriptTurns > 0`',
    '`phase0Completed == true`',
    '`composeTopologyOk == true`',
    '`dockerProxyExecBlocked == true`',
  ]) {
    assert.ok(stage4.includes(needle), `Stage 4 must mention: ${needle}`)
  }
  assert.match(stage4, /read-only/)
  // The old shallow worker-only gate must not come back as the documented contract.
  assert.doesNotMatch(stage4, /`workerContainersStarted >= 1` \(Docker worker container spawned cleanly\)/)
  const stage5 = skill.slice(skill.indexOf('## Stage 5 —'))
  assert.ok(
    stage5.includes('-f version=<final-ver> -f promote_from=<rc-ver> -f publish_latest=true'),
    'Stage 5 must dispatch the digest promotion',
  )
  assert.ok(stage5.includes('gh workflow run release.yml --repo kovo-sh/kovo'))
  assert.match(stage5, /exact, already-smoke-tested multi-arch manifest\s+digests/)
  assert.match(stage5, /~15 seconds/)
  assert.ok(stage5.includes('docker buildx imagetools inspect ghcr.io/kovo-sh/kovo:<final-ver>'))
  assert.ok(stage5.indexOf('promote_from') > stage5.indexOf('RELEASE-PROMOTE: yes'), 'promotion follows the prompt')
  // Stays honest with release.yml: once the workflow exposes promote_from, it must be a real input.
  const workflow = readFileSync(WORKFLOW_PATH, 'utf8')
  if (workflow.includes('promote_from')) {
    assert.match(workflow, /^      promote_from:$/m, 'release.yml promote_from must be a workflow_dispatch input')
  }
})

/** Returns the body of a top-level `jobs.<name>` block (until the next 2-space job key or EOF). */
function jobBlock(workflow: string, job: string): string {
  const start = workflow.search(new RegExp(`^  ${job}:$`, 'm'))
  assert.ok(start >= 0, `workflow job ${job} must exist`)
  const rest = workflow.slice(start + 1)
  const next = rest.search(/^  [a-z][a-z0-9-]*:$/m)
  return next >= 0 ? rest.slice(0, next) : rest
}

/** Workflow steps text (`- name:` onward) of a job, so comments never satisfy step assertions. */
function stepRuns(block: string): string[] {
  return [...block.matchAll(/^\s+run: (.+)$/gm)].map((m) => m[1].trim())
}

test('candidate-smoke.yml pre-smokes main read-only with cancel-in-progress and never pushes to GHCR', () => {
  const workflow = readFileSync(CANDIDATE_SMOKE_PATH, 'utf8')
  // Triggers: every main push + manual dispatch with an optional ref defaulting to main.
  assert.match(workflow, /^on:\n  push:\n    branches: \[main\]\n  workflow_dispatch:\n/m)
  assert.match(workflow, /^      ref:\n(?:        .*\n)*?        required: false\n        default: 'main'\n/m)
  // Concurrency: per-ref group, cancel superseded tips; separate group from verify.yml.
  assert.match(workflow, /^concurrency:\n  group: candidate-smoke-\$\{\{ github\.ref \}\}\n  cancel-in-progress: true$/m)
  // Strictly read-only: every permissions block grants contents: read and nothing else.
  const permissionBlocks = [...workflow.matchAll(/^(\s*)permissions:\n((?:\1  .*\n)+)/gm)]
  assert.ok(permissionBlocks.length >= 1, 'candidate-smoke.yml must declare permissions explicitly')
  for (const [, , body] of permissionBlocks) {
    assert.deepEqual(body.trim().split('\n').map((l) => l.trim()), ['contents: read'])
  }
  assert.doesNotMatch(workflow, /packages:\s*write/)
  assert.doesNotMatch(workflow, /write-all|id-token:|attestations:/)
  // Never pushes or logs in to GHCR; builds stay local.
  assert.doesNotMatch(workflow, /ghcr\.io/)
  assert.doesNotMatch(workflow, /docker\/login-action/)
  assert.doesNotMatch(workflow, /^\s*push: true$/m)
  assert.doesNotMatch(workflow, /docker (?:image )?push|imagetools create|cache-to:/)
  assert.equal((workflow.match(/^\s+push: false$/gm) ?? []).length, 2)
  assert.equal((workflow.match(/^\s+load: true$/gm) ?? []).length, 2)
  // The run's head_sha must be exactly the smoked commit (release.yml reuses runs by head_sha).
  assert.ok(workflow.includes('ref: ${{ github.sha }}'))
  assert.match(workflow, /if \[\[ "\$ref_sha" != "\$RUN_SHA" \]\]; then/)
})

test('candidate-smoke.yml runs the exact same smoke steps as release.yml candidate-smoke', () => {
  const release = jobBlock(readFileSync(WORKFLOW_PATH, 'utf8'), 'candidate-smoke')
  const main = jobBlock(readFileSync(CANDIDATE_SMOKE_PATH, 'utf8'), 'candidate-smoke')
  // Same build actions + inputs (local-only images) and the same smoke scripts, in the same order.
  const buildSteps = (block: string) =>
    [...block.matchAll(/^      - name: (Build [^\n]+)\n        uses: ([^\n]+)\n        with:\n((?:          .*\n)+)/gm)].map(
      (m) => `${m[1]}|${m[2]}|${m[3]}`,
    )
  assert.equal(buildSteps(main).length, 2)
  assert.deepEqual(buildSteps(main), buildSteps(release))
  const smokeRuns = (block: string) => stepRuns(block).filter((r) => r.startsWith('bash scripts/'))
  assert.deepEqual(smokeRuns(main), [
    'bash scripts/docker-smoke.sh',
    'bash scripts/docker-prod-smoke.sh --kovo-image kovo:release-candidate --worker-image kovo-worker:release-candidate',
  ])
  assert.deepEqual(smokeRuns(main), smokeRuns(release))
  for (const block of [main, release]) {
    assert.ok(block.includes('KOVO_WORKER_IMAGE: kovo-worker:release-candidate'))
    assert.ok(block.includes('sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0'))
    assert.ok(block.includes('echo "worker_source_hash=$(git rev-parse --verify HEAD:worker)" >> "$GITHUB_ENV"'))
    assert.ok(block.includes('uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6'))
    assert.match(block, /^    runs-on: ubuntu-24\.04$/m)
    assert.match(block, /^    timeout-minutes: 30$/m)
  }
})

test('release.yml reuses a green candidate-smoke.yml run for TARGET_SHA and falls back to inline smoke', () => {
  const workflow = readFileSync(WORKFLOW_PATH, 'utf8')
  const prepare = jobBlock(workflow, 'prepare')
  // prepare outputs the skip gate.
  assert.match(prepare, /^      candidate_smoke_passed: \$\{\{ steps\.validate\.outputs\.candidate_smoke_passed \}\}$/m)
  assert.match(prepare, /^      candidate_smoke_url: \$\{\{ steps\.validate\.outputs\.candidate_smoke_url \}\}$/m)
  assert.ok(prepare.includes('echo "candidate_smoke_passed=${candidate_smoke_passed}"'))
  assert.ok(prepare.includes('echo "candidate_smoke_url=${candidate_smoke_url}"'))
  // Defaults to false (fail toward running the inline gate) and only looks up runs outside promote mode.
  assert.match(prepare, /candidate_smoke_passed="false"\n\s+candidate_smoke_url=""\n\s+if \[\[ "\$promote_mode" != "true" \]\]; then/)
  // Primary head_sha query + the same unfiltered-runs fallback used for verify.yml.
  assert.ok(prepare.includes('actions/workflows/candidate-smoke.yml/runs?head_sha=${sha}&per_page=20'))
  assert.ok(prepare.includes('actions/workflows/candidate-smoke.yml/runs?per_page=100'))
  assert.ok(prepare.includes('actions/workflows/verify.yml/runs?per_page=100'))
  const fallbacks = [...prepare.matchAll(/jq -r --arg sha "\$sha" '([^']+)'/g)].map((m) => m[1])
  assert.equal(fallbacks.length, 2, 'verify.yml + candidate-smoke.yml must both use the jq --arg sha fallback')
  for (const filter of fallbacks) {
    assert.ok(filter.includes('.head_sha == $sha and'), 'fallback must match the exact head_sha')
    assert.ok(filter.includes('.status == "completed" and .conclusion == "success"'), 'fallback requires completed + success')
  }
  // Only main-branch candidate-smoke runs count (a branch dispatch runs that branch's workflow copy).
  assert.ok(fallbacks[1].includes('.head_branch == "main"'))
  // candidate-smoke runs only when not promoting AND no green main run was found.
  const smoke = jobBlock(workflow, 'candidate-smoke')
  assert.match(
    smoke,
    /^    if: needs\.prepare\.outputs\.promote_from == '' && needs\.prepare\.outputs\.candidate_smoke_passed != 'true'$/m,
  )
  // approve-and-tag: prepare must succeed; candidate-smoke success, or skipped only for promote / reuse.
  const approve = jobBlock(workflow, 'approve-and-tag')
  const cond = /^    if: >-\n((?:      .*\n)+)/m.exec(approve)?.[1].replace(/\s+/g, ' ').trim() ?? ''
  assert.equal(
    cond,
    "always() && needs.prepare.result == 'success' && (needs.candidate-smoke.result == 'success' || (needs.candidate-smoke.result == 'skipped' && (needs.prepare.outputs.promote_mode == 'true' || needs.prepare.outputs.candidate_smoke_passed == 'true')))",
  )
  assert.doesNotMatch(cond, /failure|cancelled/, 'approve-and-tag must fail closed on candidate-smoke failure/cancel')
})

test('release-kovo SKILL.md documents candidate-smoke.yml reuse in lockstep with the workflows', () => {
  const skill = readSkill()
  const constants = skill.slice(0, skill.indexOf('## Security hygiene'))
  for (const needle of [
    '.github/workflows/candidate-smoke.yml',
    '`contents: read`',
    'no `packages: write`',
    'no GHCR push',
    'cancel-in-progress:',
    '`candidate_smoke_passed`',
    '~15s',
    'falls back to running inline',
    'fails closed',
  ]) {
    assert.ok(constants.includes(needle), `SKILL.md constants must mention: ${needle}`)
  }
  assert.match(constants, /cancel-in-progress:\s+true/)
  const candidate = readFileSync(CANDIDATE_SMOKE_PATH, 'utf8')
  const name = /^name: (.+)$/m.exec(candidate)?.[1] ?? ''
  assert.equal(name, 'Candidate Container Smoke')
  assert.ok(constants.includes(`\`${name}\``), 'SKILL.md must name the candidate-smoke.yml workflow')
  const release = readFileSync(WORKFLOW_PATH, 'utf8')
  assert.ok(release.includes('candidate_smoke_passed'), 'release.yml must expose the documented skip gate')
})
