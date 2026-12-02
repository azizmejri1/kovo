// Shared helpers: structured CLI errors, injectable process I/O, and the default command runner.
import { spawn } from 'node:child_process'
import { homedir } from 'node:os'

/** An expected, user-facing failure with an explicit exit code and an optional 1-line fix hint. */
export class CliError extends Error {
  constructor(message, { exitCode = 1, hint } = {}) {
    super(message)
    this.name = 'CliError'
    this.exitCode = exitCode
    this.hint = hint
  }
}

/** Strip anything that looks like a 64-hex session/pairing secret or a bearer value from text. */
export function redactSecrets(text) {
  return String(text)
    .replace(/\b[0-9a-f]{64}\b/gi, '[redacted]')
    .replace(/(kovo_local=)[^;\s]+/gi, '$1[redacted]')
    .replace(/(bootstrap=)[^&\s]+/gi, '$1[redacted]')
}

/**
 * Default command runner (injectable for tests). `stdio: 'inherit'` streams to the terminal;
 * otherwise stdout/stderr are captured (bounded) and returned.
 */
export function defaultRunner(command, args, options = {}) {
  return new Promise(resolve => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: options.stdio === 'inherit' ? 'inherit' : ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    })
    let stdout = ''
    let stderr = ''
    const cap = 16 * 1024 * 1024
    let timer
    if (options.timeoutMs) {
      timer = setTimeout(() => child.kill('SIGTERM'), options.timeoutMs)
    }
    if (child.stdout) child.stdout.on('data', d => { if (stdout.length < cap) stdout += d })
    if (child.stderr) child.stderr.on('data', d => { if (stderr.length < cap) stderr += d })
    if (child.stdin) {
      if (options.input !== undefined) child.stdin.end(options.input)
      else child.stdin.end()
    }
    child.on('error', err => {
      clearTimeout(timer)
      resolve({ code: 127, stdout, stderr: stderr || String(err.message) })
    })
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code: code ?? 1, stdout, stderr })
    })
  })
}

/** Build the runtime context (all process-level effects are injectable for hermetic tests). */
export function createContext(overrides = {}) {
  const out = overrides.stdout ?? (s => process.stdout.write(s))
  const err = overrides.stderr ?? (s => process.stderr.write(s))
  return {
    env: overrides.env ?? process.env,
    homedir: overrides.homedir ?? homedir(),
    cwd: overrides.cwd ?? process.cwd(),
    runner: overrides.runner ?? defaultRunner,
    request: overrides.request,
    sleep: overrides.sleep ?? (ms => new Promise(r => setTimeout(r, ms))),
    now: overrides.now ?? (() => Date.now()),
    pollMs: overrides.pollMs,
    nodeVersion: overrides.nodeVersion ?? process.versions.node,
    platform: overrides.platform ?? process.platform,
    out: line => out(`${line}\n`),
    err: line => err(`${line}\n`),
    write: s => out(s),
  }
}

/** Render rows as an aligned plain-text table. */
export function table(rows, headers) {
  const all = [headers, ...rows].map(r => r.map(c => String(c ?? '')))
  const widths = headers.map((_, i) => Math.max(...all.map(r => r[i].length)))
  return all.map(r => r.map((c, i) => (i === r.length - 1 ? c : c.padEnd(widths[i]))).join('  ').trimEnd()).join('\n')
}

/** Parse a positive integer option, failing with a clear message. */
export function parseIntOption(name, raw, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined) return undefined
  if (!/^\d+$/.test(String(raw))) throw new CliError(`--${name} must be an integer (got "${raw}").`)
  const value = Number(raw)
  if (value < min || value > max) throw new CliError(`--${name} must be between ${min} and ${max}.`)
  return value
}

/** Parse a positive number option. */
export function parseNumberOption(name, raw, { min = 0, max = Number.MAX_VALUE } = {}) {
  if (raw === undefined) return undefined
  const value = Number(raw)
  if (!Number.isFinite(value) || String(raw).trim() === '') throw new CliError(`--${name} must be a number (got "${raw}").`)
  if (value < min || value > max) throw new CliError(`--${name} must be between ${min} and ${max}.`)
  return value
}
