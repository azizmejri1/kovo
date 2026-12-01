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
    'RELEASE-VER: a (',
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
    'RELEASE-REF: a (<GREEN_SHA> already green — recommended) | b (<TIP_SHA> wait for CI)',
    'only when `GREEN_SHA != TIP_SHA`',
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
  assert.ok(
    stage1.indexOf('RELEASE-REF:') > stage1.indexOf('RELEASE-VER:'),
    'RELEASE-REF belongs in the same tagged prompt as RELEASE-VER',
  )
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
  const verLine = /^\s*RELEASE-VER: (.*)$/m.exec(stage1)?.[1] ?? ''
  assert.match(verLine, /^a \(v\d+\.\d+\.\d+-rc\.1 prerelease — recommended\) \| b \(v\d+\.\d+\.\d+ patch\) \| c \(v\d+\.\d+\.\d+ minor\)$/)
  assert.match(stage1, /`publish_latest=false`/)
  assert.ok(stage1.includes('https://will.dyad.sh/'), 'rc flow must run the Stage 4 clean-room smoke target')
  assert.ok(stage1.includes('`SMOKE: PASS`'))
  assert.match(stage1, /use them only when the user explicitly selects them/)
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

test('release-smoke-vm.sh --dry-run honours overrides', () => {
  const res = runScript([
    '--version', 'v1.2.3-rc.1', '--image-owner', 'example-org', '--target', 'https://example.test/',
    '--budget-usd', '0.25', '--duration-min', '3', '--dry-run',
  ])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes('ghcr.io/example-org/kovo:v1.2.3-rc.1'))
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
