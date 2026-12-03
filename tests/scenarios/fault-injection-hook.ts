/**
 * Bug Museum in-memory fault injection (preload via `node --import`).
 *
 * When `KOVO_LEDGER_FAULT` carries a JSON `{ id, file, find, replace }` spec, a synchronous `module.registerHooks`
 * load hook rewrites the source text of exactly one repo module (`file`, repo-relative) as it is loaded — BEFORE
 * Node's TypeScript type stripping — replacing the single exact `find` anchor with `replace`. The working tree is
 * never touched; the mutation lives only in this process's module cache.
 *
 * Fail-closed: an anchor that is missing or ambiguous (matches more than once) leaves the module unmodified and is
 * reported through {@link faultInjectionStatus} as not applied, so a stale museum exhibit can never masquerade as a
 * caught fault. Importing this module without the env var is a no-op.
 */
import { registerHooks } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export interface LedgerFaultSpec { readonly id: string; readonly file: string; readonly find: string; readonly replace: string }
export interface FaultInjectionStatus { readonly id: string | null; readonly applied: boolean; readonly anchorMatches: number; readonly loaded: boolean }

export const LEDGER_FAULT_ENV = 'KOVO_LEDGER_FAULT'
const REPO_ROOT = resolve(join(dirname(fileURLToPath(import.meta.url)), '..', '..'))

const state: { id: string | null; applied: boolean; anchorMatches: number; loaded: boolean } = { id: null, applied: false, anchorMatches: 0, loaded: false }

function countOccurrences(haystack: string, needle: string): number {
  let n = 0
  for (let at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + needle.length)) n += 1
  return n
}

function parseSpec(raw: string | undefined): LedgerFaultSpec | null {
  if (!raw) return null
  const spec = JSON.parse(raw) as Partial<LedgerFaultSpec>
  if (typeof spec.id !== 'string' || typeof spec.file !== 'string' || typeof spec.find !== 'string' || typeof spec.replace !== 'string' || spec.find.length === 0) {
    throw new Error(`${LEDGER_FAULT_ENV}: malformed fault spec (requires id, file, find, replace)`)
  }
  return spec as LedgerFaultSpec
}

const spec = parseSpec(process.env[LEDGER_FAULT_ENV])
if (spec) {
  state.id = spec.id
  const targetUrl = pathToFileURL(join(REPO_ROOT, spec.file)).href
  registerHooks({
    load(url, context, nextLoad) {
      const result = nextLoad(url, context)
      if (url !== targetUrl || result.source === undefined || result.source === null) return result
      state.loaded = true
      const text = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source as Uint8Array)
      state.anchorMatches = countOccurrences(text, spec.find)
      if (state.anchorMatches !== 1) return result
      state.applied = true
      return { ...result, source: text.replace(spec.find, () => spec.replace) }
    },
  })
}

/** Whether the requested fault was actually injected into a loaded module (exactly one anchor match). */
export function faultInjectionStatus(): FaultInjectionStatus {
  return { ...state }
}
