#!/usr/bin/env node
/**
 * AGENTS.md hard size cap (<1ms, hermetic, read-only).
 *
 * `agy` (and other agent harnesses) silently truncate `AGENTS.md` near ~24 KB, which once cut off the
 * bottom sections (*UI visual & geometry QA gate*, *User decision prompts*) for every agent. This check
 * fails closed when `AGENTS.md` exceeds `MAX_AGENTS_MD_BYTES` (22 KB = 22528 bytes, UTF-8 on-disk size),
 * leaving ~2 KB of headroom below the truncation point. Orchestrator-only guidance belongs in
 * `.agents/skills/room-manager/SKILL.md` (or `.agents/skills/coordinator/SKILL.md`), not `AGENTS.md`.
 *
 * Exit 0 within the cap, 1 over the cap or when the file cannot be read.
 *   node scripts/check-agents-md-size.ts [--json] [--file <path>] [--max-bytes <n>]
 */
import { statSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** Hard cap: 22 KB. `agy` truncates AGENTS.md near ~24 KB; keep ~2 KB of headroom. */
export const MAX_AGENTS_MD_BYTES = 22 * 1024

export const DEFAULT_AGENTS_MD_PATH = resolve(REPO_ROOT, 'AGENTS.md')

export interface AgentsMdSizeReport {
  ok: boolean
  file: string
  bytes: number | null
  maxBytes: number
  /** Actionable failure description; absent on PASS. */
  error?: string
}

/** Pure size check: measures the on-disk byte size of `filePath` against `maxBytes`. Never throws. */
export function checkAgentsMdSize(filePath: string = DEFAULT_AGENTS_MD_PATH, maxBytes: number = MAX_AGENTS_MD_BYTES): AgentsMdSizeReport {
  const file = resolve(filePath)
  let bytes: number
  try {
    bytes = statSync(file).size
  } catch (err) {
    return { ok: false, file, bytes: null, maxBytes, error: `cannot read ${file}: ${err instanceof Error ? err.message : String(err)}` }
  }
  if (bytes <= maxBytes) return { ok: true, file, bytes, maxBytes }
  return {
    ok: false,
    file,
    bytes,
    maxBytes,
    error:
      `AGENTS.md is ${bytes} bytes, over the hard cap of ${maxBytes} bytes (${formatKb(maxBytes)}) by ${bytes - maxBytes} bytes. ` +
      'agy truncates AGENTS.md near ~24 KB, silently dropping the bottom sections for every agent. ' +
      'Move orchestrator-only guidance (room hosting, swarm/stream mechanics, consult cadence) to ' +
      '.agents/skills/room-manager/SKILL.md (or .agents/skills/coordinator/SKILL.md) and leave a short pointer.',
  }
}

function formatKb(bytes: number): string {
  return bytes % 1024 === 0 ? `${bytes / 1024} KB` : `${(bytes / 1024).toFixed(1)} KB`
}

export function formatAgentsMdSizeReport(r: AgentsMdSizeReport): string {
  if (r.ok) return `agents-md-size PASS ${r.bytes}/${r.maxBytes} bytes (${r.maxBytes - (r.bytes ?? 0)} bytes headroom)`
  return `agents-md-size FAIL ${r.bytes ?? '?'}/${r.maxBytes} bytes\n  ${r.error}`
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const fileIdx = argv.indexOf('--file')
  const file = fileIdx >= 0 && argv[fileIdx + 1] ? resolve(argv[fileIdx + 1]!) : DEFAULT_AGENTS_MD_PATH
  const maxIdx = argv.indexOf('--max-bytes')
  let maxBytes = MAX_AGENTS_MD_BYTES
  if (maxIdx >= 0) {
    const n = Number(argv[maxIdx + 1])
    if (!Number.isInteger(n) || n <= 0) {
      console.error('check-agents-md-size: FAIL — --max-bytes requires a positive integer')
      return 1
    }
    maxBytes = n
  }
  const report = checkAgentsMdSize(file, maxBytes)
  const out = argv.includes('--json') ? JSON.stringify(report, null, 2) : formatAgentsMdSizeReport(report)
  if (report.ok) console.log(out)
  else console.error(out)
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  main().then(code => { process.exitCode = code }, (err: unknown) => {
    console.error(`check-agents-md-size: FAIL — ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
  })
}
