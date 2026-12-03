// `kovo doctor`: structured PASS/WARN/FAIL diagnostics for the local Kovo stack.
import { existsSync, readFileSync } from 'node:fs'
import { checkHealth, resolveHome } from './rpc.mjs'
import { BUNDLED_COMPOSE, BUNDLED_SECCOMP, compose, maybePrintUpdateHint, resolveStackConfig, stackPaths } from './stack.mjs'
import { table } from './util.mjs'
import { MIN_NODE_VERSION, compareVersions } from './version.mjs'

const PASS = 'PASS'
const WARN = 'WARN'
const FAIL = 'FAIL'

const isDockerSock = path => /(^|\/)docker\.sock$/.test(String(path ?? ''))

function check(id, title, required, status, detail, hint) {
  return { id, title, required, status, detail, ...(status === PASS ? {} : hint ? { hint } : {}) }
}

function firstLine(text) {
  return String(text ?? '').trim().split('\n').filter(Boolean).at(-1)?.slice(0, 200) ?? ''
}

function parseJson(text) {
  try {
    return JSON.parse(String(text ?? ''))
  } catch {
    return undefined
  }
}

async function containerId(ctx, config, service) {
  const res = await compose(ctx, config, ['ps', '-q', service])
  return res.code === 0 ? firstLine(res.stdout) : ''
}

async function inspectContainer(ctx, id) {
  if (!id) return null
  const res = await ctx.runner('docker', ['inspect', id], {})
  const parsed = res.code === 0 ? parseJson(res.stdout) : undefined
  return Array.isArray(parsed) ? parsed[0] ?? null : null
}

/** Static isolation contract from the resolved compose model (`docker compose config --format json`). */
export function evaluateComposeIsolation(model) {
  const problems = []
  const kovo = model?.services?.kovo
  const proxy = model?.services?.['docker-proxy']
  if (!kovo || !proxy) return ['compose model is missing the kovo or docker-proxy service']
  for (const v of kovo.volumes ?? []) {
    const source = typeof v === 'string' ? v.split(':')[0] : v?.source
    const target = typeof v === 'string' ? v.split(':')[1] : v?.target
    if (isDockerSock(source) || isDockerSock(target)) problems.push('kovo mounts the Docker socket')
  }
  if (kovo.privileged === true) problems.push('kovo runs privileged')
  const env = Array.isArray(proxy.environment)
    ? Object.fromEntries(proxy.environment.map(e => String(e).split('=')))
    : proxy.environment ?? {}
  if (String(env.EXEC) !== '0') problems.push('docker-proxy does not set EXEC=0')
  if (!(kovo.security_opt ?? []).some(o => /^seccomp[=:]/.test(String(o)) && !/unconfined/.test(String(o)))) {
    problems.push('kovo has no Chromium seccomp profile (security_opt seccomp=...)')
  }
  return problems
}

/** Runtime isolation contract from `docker inspect` of the running containers. */
export function evaluateRuntimeIsolation(kovo, proxy) {
  const problems = []
  if (kovo) {
    if ((kovo.Mounts ?? []).some(m => isDockerSock(m.Source) || isDockerSock(m.Destination))) {
      problems.push('running kovo container mounts /var/run/docker.sock')
    }
    if (kovo.HostConfig?.Privileged === true) problems.push('running kovo container is privileged')
  }
  if (proxy) {
    const env = new Set(proxy.Config?.Env ?? [])
    if (!env.has('EXEC=0')) problems.push('running docker-proxy lacks EXEC=0')
  }
  return problems
}

export async function runDoctor(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const paths = stackPaths(home)
  const checks = []

  // 1. Node.js runtime
  const nodeOk = compareVersions(ctx.nodeVersion, MIN_NODE_VERSION) >= 0
  checks.push(check('node', 'Node.js runtime', true, nodeOk ? PASS : FAIL, `v${ctx.nodeVersion} (need >= ${MIN_NODE_VERSION})`,
    `Install Node.js ${MIN_NODE_VERSION} or newer (https://nodejs.org).`))

  // 2. Docker CLI + daemon
  const info = await ctx.runner('docker', ['info', '--format', '{{.ServerVersion}}'], {})
  const dockerOk = info.code === 0
  checks.push(check('docker', 'Docker CLI & daemon', true, dockerOk ? PASS : FAIL,
    dockerOk ? `server ${firstLine(info.stdout)}` : firstLine(info.stderr) || `docker info exited ${info.code}`,
    info.code === 127 ? 'Install Docker (https://docs.docker.com/get-docker/).' : 'Start the Docker daemon / Docker Desktop and make sure your user can reach it.'))

  // 3. docker compose v2
  const cv = await ctx.runner('docker', ['compose', 'version', '--short'], {})
  const composeVersion = firstLine(cv.stdout).replace(/^v/, '')
  const composeOk = cv.code === 0 && compareVersions(composeVersion, '2.0.0') >= 0
  checks.push(check('compose', 'docker compose v2', true, composeOk ? PASS : FAIL,
    cv.code === 0 ? `v${composeVersion}` : firstLine(cv.stderr) || 'docker compose unavailable',
    'Install the Docker Compose v2 plugin (https://docs.docker.com/compose/install/).'))

  // 4. Materialized stack files (compose + seccomp)
  const haveCompose = existsSync(paths.compose)
  const haveSeccomp = existsSync(paths.seccomp)
  let seccompValid = false
  if (haveSeccomp) {
    const parsed = parseJson(readFileSync(paths.seccomp, 'utf8'))
    seccompValid = Boolean(parsed && typeof parsed === 'object' && Array.isArray(parsed.syscalls))
  }
  if (!haveCompose && !haveSeccomp) {
    checks.push(check('stack-files', 'Stack files', false, WARN, `not materialized in ${home}`, 'Run `kovo up` to materialize and start the stack.'))
  } else if (!haveCompose || !haveSeccomp || !seccompValid) {
    const missing = [!haveCompose && 'docker-compose.yml', !haveSeccomp && 'docker/chromium-seccomp.json', haveSeccomp && !seccompValid && 'valid chromium-seccomp.json']
      .filter(Boolean).join(', ')
    checks.push(check('stack-files', 'Stack files', true, FAIL, `missing ${missing} in ${home}`, 'Run `kovo up` to restore the bundled stack files.'))
  } else {
    const drift = [
      readFileSync(paths.compose, 'utf8') !== readFileSync(BUNDLED_COMPOSE, 'utf8') && 'docker-compose.yml',
      readFileSync(paths.seccomp, 'utf8') !== readFileSync(BUNDLED_SECCOMP, 'utf8') && 'chromium-seccomp.json',
    ].filter(Boolean)
    checks.push(check('stack-files', 'Stack files', true, drift.length ? WARN : PASS,
      drift.length ? `${drift.join(', ')} differ from this CLI's bundled copy` : `docker-compose.yml + docker/chromium-seccomp.json in ${home}`,
      'Run `kovo up` to resync (edited files are backed up first).'))
  }

  // 5 + 6. Running containers: /health and isolation
  const canCompose = dockerOk && composeOk && haveCompose
  const kovoId = canCompose ? await containerId(ctx, config, 'kovo') : ''
  const proxyId = canCompose ? await containerId(ctx, config, 'docker-proxy') : ''
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }
  const health = await checkHealth(ctx, conn)
  const running = Boolean(kovoId)
  checks.push(check('health', 'Kovo /health', running || Boolean(flags.url), health.ok ? PASS : running || flags.url ? FAIL : WARN,
    `${conn.origin}/health -> ${health.ok ? '200 ok' : health.status || health.error || 'unreachable'}`,
    running ? 'Check `kovo logs --service kovo`; the server may still be starting.' : 'Start the stack with `kovo up`.'))

  const problems = []
  let isolationDetail = ''
  if (canCompose) {
    const cfg = await compose(ctx, config, ['config', '--format', 'json'])
    const model = cfg.code === 0 ? parseJson(cfg.stdout) : undefined
    if (model) problems.push(...evaluateComposeIsolation(model))
    else problems.push('`docker compose config` failed')
    if (running || proxyId) {
      problems.push(...evaluateRuntimeIsolation(await inspectContainer(ctx, kovoId), await inspectContainer(ctx, proxyId)))
      isolationDetail = 'compose model + running containers'
    } else {
      isolationDetail = 'compose model (stack not running)'
    }
  }
  checks.push(canCompose
    ? check('isolation', 'Docker isolation (docker-proxy EXEC=0, no docker.sock in kovo)', true, problems.length ? FAIL : PASS,
      problems.length ? problems.join('; ') : `ok (${isolationDetail})`,
      'Restore the bundled topology with `kovo up` and never mount /var/run/docker.sock into kovo.')
    : check('isolation', 'Docker isolation (docker-proxy EXEC=0, no docker.sock in kovo)', false, WARN, 'skipped (no stack or Docker unavailable)',
      'Run `kovo up`, then re-run `kovo doctor`.'))

  // 7. Pinned worker image present locally
  const worker = dockerOk ? await ctx.runner('docker', ['image', 'inspect', '--format', '{{.Id}}', config.workerImage], {}) : { code: 1 }
  checks.push(check('worker-image', 'kovo-worker image', false, worker.code === 0 ? PASS : WARN,
    `${config.workerImage}${worker.code === 0 ? ' present' : ' not pulled yet'}`,
    `Run \`kovo up --pull\` (or \`docker pull ${config.workerImage}\`).`))

  const ok = checks.every(c => !c.required || c.status !== FAIL)
  if (flags.json) {
    ctx.out(JSON.stringify({ ok, dir: home, checks }, null, 2))
  } else {
    ctx.out(table(checks.map(c => [c.status, c.title, c.detail]), ['STATUS', 'CHECK', 'DETAIL']))
    const hints = checks.filter(c => c.status !== PASS && c.hint)
    if (hints.length) {
      ctx.out('')
      for (const c of hints) ctx.out(`${c.status === FAIL ? 'fix' : 'tip'}: ${c.hint}`)
    }
    ctx.out('')
    ctx.out(ok ? 'kovo doctor: all required checks passed.' : 'kovo doctor: required checks failed.')
    // Informational only: never changes the exit code and stays silent when offline.
    await maybePrintUpdateHint(ctx, flags, config.tag)
  }
  return ok ? 0 : 1
}
