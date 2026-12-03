#!/usr/bin/env node
/**
 * Extension Footprint Gate + Layer-Map Schema (Wave 0 stream W0-C).
 *
 * Owns the TypeScript-free half of `scripts/layer-map.json` handling (schema types, glob matching,
 * structural validation) so `--self-check` stays well under 100ms; `scripts/check-layer-boundaries.ts`
 * imports these helpers for the full DAG ratchet.
 *
 * Modes:
 *   --self-check
 *       Validate `layer-map.json` structure: `version === 1`, layers (globs, ranks, flags), the
 *       `allow` matrix (known layers, own-layer value edge, strictly-decreasing ranks => DAG,
 *       isolated layers admit no cross-layer edges), `legacyAssign`, `workerProtocol`, `fileCaps`,
 *       `maxFlatServerFiles`, and the five required extension seams
 *       (`auth`, `discovery`, `verification`, `sandbox`, `provider`): non-empty `files` globs,
 *       non-empty `registry` path, positive-integer `maxRegistryLines`.
 *
 *   --seam <id> --base <ref> [--head <ref>]
 *       Diff `merge-base(<base>, <head|HEAD>)` against `<head>` (or the working tree + untracked
 *       files when `--head` is omitted) and fail closed unless:
 *         1. every changed file matches one of the seam's `files` globs or is its `registry`
 *            (or `secondaryRegistry`) file — touching any other file fails;
 *         2. the registry edit stays within `maxRegistryLines` changed non-blank lines
 *            (max of added / removed non-blank lines, so pure deletions are bounded too).
 *
 * Usage:
 *   node scripts/check-extension-footprint.ts --self-check [--root <dir>] [--layer-map <path>] [--json]
 *   node scripts/check-extension-footprint.ts --seam auth --base main [--head HEAD] [--root <dir>] [--json]
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

// ---------------------------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------------------------

export interface LayerDef {
  readonly rank?: number
  readonly globs: readonly string[]
  readonly description?: string
  readonly forbidNodeBuiltins?: boolean
  readonly purity?: 'strict'
  readonly dbWriter?: boolean
  readonly isolated?: boolean
}

export interface LayerAllow {
  readonly value: readonly string[]
  readonly typeOnly: readonly string[]
}

export interface SeamDef {
  readonly files: readonly string[]
  readonly registry: string
  readonly maxRegistryLines: number
  readonly secondaryRegistry?: string
  readonly description?: string
}

export interface WorkerProtocolRule {
  readonly file: string
  readonly typeOnlyImporters: readonly string[]
}

export interface LayerMap {
  readonly version: 1
  readonly layers: Readonly<Record<string, LayerDef>>
  readonly allow: Readonly<Record<string, LayerAllow>>
  readonly workerProtocol: WorkerProtocolRule
  readonly legacyAssign: Readonly<Record<string, string>>
  readonly entrypoints: readonly string[]
  readonly seams: Readonly<Record<string, SeamDef>>
  readonly fileCaps: { readonly default: number; readonly data: readonly string[] }
  readonly maxFlatServerFiles: number
}

export const REQUIRED_SEAMS = ['auth', 'discovery', 'verification', 'sandbox', 'provider'] as const
export const DEFAULT_LAYER_MAP = 'scripts/layer-map.json'

// ---------------------------------------------------------------------------------------------
// Globs
// ---------------------------------------------------------------------------------------------

const GLOB_CACHE = new Map<string, RegExp>()

/** Minimal POSIX glob: `**` spans segments, `*` / `?` stay within one segment, `{a,b}` alternation. */
export function globToRegExp(glob: string): RegExp {
  const cached = GLOB_CACHE.get(glob)
  if (cached) return cached
  let re = ''
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i]!
    if (c === '*') {
      if (glob[i + 1] === '*') {
        const slash = glob[i + 2] === '/'
        re += slash ? '(?:.*/)?' : '.*'
        i += slash ? 2 : 1
      } else re += '[^/]*'
    } else if (c === '?') re += '[^/]'
    else if (c === '{') {
      const end = glob.indexOf('}', i)
      if (end < 0) throw new Error(`unbalanced '{' in glob '${glob}'`)
      re += `(?:${glob.slice(i + 1, end).split(',').map(escapeRe).join('|')})`
      i = end
    } else re += escapeRe(c)
  }
  const out = new RegExp(`^${re}$`)
  GLOB_CACHE.set(glob, out)
  return out
}

function escapeRe(s: string): string {
  return s.replace(/[.+^${}()|[\]\\*?]/g, '\\$&')
}

export function matchesGlob(path: string, glob: string): boolean {
  return globToRegExp(glob).test(path)
}

export function matchesAnyGlob(path: string, globs: readonly string[]): boolean {
  return globs.some(g => matchesGlob(path, g))
}

function isGlobPattern(s: string): boolean {
  return /[*?{]/.test(s)
}

// ---------------------------------------------------------------------------------------------
// Schema validation (shared with check-extension-footprint.ts --self-check)
// ---------------------------------------------------------------------------------------------

function isStringArray(v: unknown, nonEmpty = false): v is string[] {
  return Array.isArray(v) && v.every(x => typeof x === 'string' && x.trim() !== '') && (!nonEmpty || v.length > 0)
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function validGlob(g: string): boolean {
  if (g.startsWith('/') || g.split('/').includes('..')) return false
  try {
    globToRegExp(g)
    return true
  } catch {
    return false // malformed glob reported as a schema error by the caller
  }
}

/** Validate the seams section; returns human-readable errors (empty = valid). */
export function validateSeams(seams: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(seams)) return ['seams: must be an object keyed by seam id']
  for (const id of REQUIRED_SEAMS) if (!(id in seams)) errors.push(`seams: missing required seam '${id}'`)
  for (const [id, raw] of Object.entries(seams)) {
    if (!isRecord(raw)) { errors.push(`seams.${id}: must be an object`); continue }
    if (!isStringArray(raw.files, true)) errors.push(`seams.${id}.files: must be a non-empty array of glob strings`)
    else for (const g of raw.files) if (!validGlob(g)) errors.push(`seams.${id}.files: invalid glob '${g}'`)
    if (typeof raw.registry !== 'string' || raw.registry.trim() === '' || isGlobPattern(raw.registry) || !validGlob(raw.registry)) {
      errors.push(`seams.${id}.registry: must be a non-empty repo-relative file path`)
    }
    if (!Number.isInteger(raw.maxRegistryLines) || (raw.maxRegistryLines as number) <= 0) {
      errors.push(`seams.${id}.maxRegistryLines: must be a positive integer`)
    }
    if (raw.secondaryRegistry !== undefined && (typeof raw.secondaryRegistry !== 'string' || isGlobPattern(raw.secondaryRegistry))) {
      errors.push(`seams.${id}.secondaryRegistry: must be a repo-relative file path when present`)
    }
    for (const k of Object.keys(raw)) {
      if (!['files', 'registry', 'maxRegistryLines', 'secondaryRegistry', 'description'].includes(k)) errors.push(`seams.${id}: unknown key '${k}'`)
    }
  }
  return errors
}

function validateLayers(map: Record<string, unknown>, errors: string[]): string[] {
  if (!isRecord(map.layers) || Object.keys(map.layers).length === 0) {
    errors.push('layers: must be a non-empty object')
    return []
  }
  const names = Object.keys(map.layers)
  for (const [name, raw] of Object.entries(map.layers)) {
    if (!/^[a-z][a-z0-9-]*$/.test(name)) errors.push(`layers.${name}: invalid layer name`)
    if (!isRecord(raw)) { errors.push(`layers.${name}: must be an object`); continue }
    if (!isStringArray(raw.globs, true)) errors.push(`layers.${name}.globs: must be a non-empty glob array`)
    else for (const g of raw.globs) if (!validGlob(g)) errors.push(`layers.${name}.globs: invalid glob '${g}'`)
    if (raw.rank !== undefined && (!Number.isInteger(raw.rank) || (raw.rank as number) < 0)) errors.push(`layers.${name}.rank: must be a non-negative integer`)
    if (raw.rank === undefined && raw.isolated !== true) errors.push(`layers.${name}.rank: required unless the layer is isolated`)
    for (const flag of ['forbidNodeBuiltins', 'dbWriter', 'isolated'] as const) {
      if (raw[flag] !== undefined && typeof raw[flag] !== 'boolean') errors.push(`layers.${name}.${flag}: must be boolean`)
    }
    if (raw.purity !== undefined && raw.purity !== 'strict') errors.push(`layers.${name}.purity: only 'strict' is supported`)
  }
  return names
}

function validateAllow(map: Record<string, unknown>, names: readonly string[], errors: string[]): void {
  if (!isRecord(map.allow)) { errors.push('allow: must be an object'); return }
  const layers = map.layers as Record<string, LayerDef>
  for (const name of names) if (!(name in map.allow)) errors.push(`allow: missing entry for layer '${name}'`)
  for (const [from, raw] of Object.entries(map.allow)) {
    if (!names.includes(from)) { errors.push(`allow.${from}: unknown layer`); continue }
    if (!isRecord(raw) || !isStringArray(raw.value) || !isStringArray(raw.typeOnly)) {
      errors.push(`allow.${from}: must be { value: string[], typeOnly: string[] }`)
      continue
    }
    if (!raw.value.includes(from)) errors.push(`allow.${from}.value: must include its own layer`)
    for (const to of [...raw.value, ...raw.typeOnly]) {
      if (!names.includes(to)) { errors.push(`allow.${from}: references unknown layer '${to}'`); continue }
      if (to === from) continue
      if (layers[from]?.isolated || layers[to]?.isolated) { errors.push(`allow.${from}: isolated layers admit no cross-layer edge ('${to}')`); continue }
      const rf = layers[from]?.rank
      const rt = layers[to]?.rank
      if (rf !== undefined && rt !== undefined && rt >= rf) errors.push(`allow.${from} -> ${to}: target rank ${rt} must be strictly below ${rf} (DAG)`)
    }
    for (const to of raw.typeOnly) if (raw.value.includes(to)) errors.push(`allow.${from}: '${to}' listed in both value and typeOnly`)
  }
}

/** Structural validation of a parsed layer map (version, layers, allow DAG, seams, caps, legacy map). */
export function validateLayerMap(raw: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(raw)) return ['layer map: must be a JSON object']
  if (raw.version !== 1) errors.push('version: must be 1')
  const names = validateLayers(raw, errors)
  validateAllow(raw, names, errors)
  if (!isRecord(raw.legacyAssign)) errors.push('legacyAssign: must be an object')
  else for (const [k, v] of Object.entries(raw.legacyAssign)) {
    if (!validGlob(k)) errors.push(`legacyAssign: invalid path/glob '${k}'`)
    if (typeof v !== 'string' || !names.includes(v)) errors.push(`legacyAssign.${k}: unknown layer '${String(v)}'`)
  }
  const wp = raw.workerProtocol
  if (!isRecord(wp) || typeof wp.file !== 'string' || !isStringArray(wp.typeOnlyImporters, true)) {
    errors.push('workerProtocol: must be { file: string, typeOnlyImporters: string[] }')
  }
  if (!isStringArray(raw.entrypoints, true)) errors.push('entrypoints: must be a non-empty glob array')
  errors.push(...validateSeams(raw.seams))
  const caps = raw.fileCaps
  if (!isRecord(caps) || !Number.isInteger(caps.default) || (caps.default as number) <= 0 || !isStringArray(caps.data)) {
    errors.push('fileCaps: must be { default: positive integer, data: string[] }')
  }
  if (!Number.isInteger(raw.maxFlatServerFiles) || (raw.maxFlatServerFiles as number) < 0) {
    errors.push('maxFlatServerFiles: must be a non-negative integer')
  }
  return errors
}

export function loadLayerMap(path: string): LayerMap {
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown
  const errors = validateLayerMap(parsed)
  if (errors.length > 0) throw new Error(`${path}: invalid layer map:\n  - ${errors.join('\n  - ')}`)
  return parsed as LayerMap
}

// ---------------------------------------------------------------------------------------------
// --self-check
// ---------------------------------------------------------------------------------------------

export interface SelfCheckResult {
  readonly ok: boolean
  readonly layerMapPath: string
  readonly errors: string[]
  readonly seams: string[]
  readonly durationMs: number
}

function defaultRoot(): string {
  return resolve(join(fileURLToPath(import.meta.url), '../..'))
}

export function selfCheckLayerMap(options: { rootDir?: string; layerMapPath?: string } = {}): SelfCheckResult {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? defaultRoot())
  const layerMapPath = resolve(rootDir, options.layerMapPath ?? DEFAULT_LAYER_MAP)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(layerMapPath, 'utf8'))
  } catch (err) {
    return { ok: false, layerMapPath, errors: [`cannot read layer map: ${(err as Error).message}`], seams: [], durationMs: Date.now() - t0 }
  }
  const errors = validateLayerMap(raw)
  const seams = isRecord(raw) && isRecord(raw.seams) ? Object.keys(raw.seams).sort() : []
  return { ok: errors.length === 0, layerMapPath, errors, seams, durationMs: Date.now() - t0 }
}

// ---------------------------------------------------------------------------------------------
// --seam <id> --base <ref>
// ---------------------------------------------------------------------------------------------

export interface FootprintOptions {
  readonly seam: string
  readonly base: string
  readonly head?: string
  readonly rootDir?: string
  readonly layerMapPath?: string
}

export interface FootprintViolation {
  readonly kind: 'outside-seam' | 'registry-overflow' | 'unknown-seam' | 'git'
  readonly file?: string
  readonly detail: string
}

export interface FootprintReport {
  readonly ok: boolean
  readonly seam: string
  readonly baseSha: string | null
  readonly head: string
  readonly changedFiles: string[]
  readonly registryChangedLines: number
  readonly maxRegistryLines: number
  readonly violations: FootprintViolation[]
  readonly durationMs: number
}

function git(rootDir: string, args: readonly string[]): string {
  return execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
    cwd: rootDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  })
}

function nulList(out: string): string[] {
  return out.split('\0').filter(s => s !== '')
}

/** Count non-blank added/removed lines of a unified diff; returns max(added, removed). */
export function countChangedNonBlankLines(unifiedDiff: string): number {
  let added = 0
  let removed = 0
  for (const line of unifiedDiff.split('\n')) {
    if (line.startsWith('+++') || line.startsWith('---')) continue
    if (line.startsWith('+') && line.slice(1).trim() !== '') added += 1
    else if (line.startsWith('-') && line.slice(1).trim() !== '') removed += 1
  }
  return Math.max(added, removed)
}

function untrackedNonBlankLines(rootDir: string, file: string): number {
  try {
    return readFileSync(join(rootDir, file), 'utf8').split('\n').filter(l => l.trim() !== '').length
  } catch (err) {
    throw new Error(`cannot read untracked registry ${file}: ${(err as Error).message}`)
  }
}

export function checkExtensionFootprint(options: FootprintOptions): FootprintReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? defaultRoot())
  const map = loadLayerMap(resolve(rootDir, options.layerMapPath ?? DEFAULT_LAYER_MAP))
  const head = options.head ?? 'WORKTREE'
  const seam = map.seams[options.seam]
  const report = (fields: Partial<FootprintReport> & { violations: FootprintViolation[] }): FootprintReport => ({
    ok: fields.violations.length === 0,
    seam: options.seam,
    baseSha: fields.baseSha ?? null,
    head,
    changedFiles: fields.changedFiles ?? [],
    registryChangedLines: fields.registryChangedLines ?? 0,
    maxRegistryLines: seam?.maxRegistryLines ?? 0,
    violations: fields.violations,
    durationMs: Date.now() - t0,
  })
  if (!seam) {
    return report({ violations: [{ kind: 'unknown-seam', detail: `unknown seam '${options.seam}' (known: ${Object.keys(map.seams).sort().join(', ')})` }] })
  }
  let baseSha: string
  let changed: string[]
  let untracked: string[] = []
  try {
    baseSha = git(rootDir, ['merge-base', options.base, options.head ?? 'HEAD']).trim()
    const range = options.head ? [baseSha, options.head] : [baseSha]
    changed = nulList(git(rootDir, ['diff', '--name-only', '--no-renames', '-z', ...range, '--']))
    if (!options.head) {
      untracked = nulList(git(rootDir, ['ls-files', '--others', '--exclude-standard', '-z']))
      changed = [...new Set([...changed, ...untracked])]
    }
  } catch (err) {
    return report({ violations: [{ kind: 'git', detail: `git diff against '${options.base}' failed: ${(err as Error).message.split('\n')[0]}` }] })
  }
  changed.sort()
  const registries = [seam.registry, ...(seam.secondaryRegistry ? [seam.secondaryRegistry] : [])]
  const violations: FootprintViolation[] = []
  let registryChangedLines = 0
  for (const file of changed) {
    if (registries.includes(file)) {
      if (untracked.includes(file)) registryChangedLines += untrackedNonBlankLines(rootDir, file)
      else {
        const range = options.head ? [baseSha, options.head] : [baseSha]
        registryChangedLines += countChangedNonBlankLines(git(rootDir, ['diff', '-U0', '--no-renames', ...range, '--', file]))
      }
      continue
    }
    if (!matchesAnyGlob(file, seam.files)) {
      violations.push({ kind: 'outside-seam', file, detail: `not part of seam '${options.seam}' (files: ${seam.files.join(', ')}; registry: ${seam.registry})` })
    }
  }
  if (registryChangedLines > seam.maxRegistryLines) {
    violations.push({
      kind: 'registry-overflow',
      file: seam.registry,
      detail: `${registryChangedLines} changed non-blank registry line(s) > maxRegistryLines ${seam.maxRegistryLines}`,
    })
  }
  return report({ baseSha, changedFiles: changed, registryChangedLines, violations })
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

interface CliArgs {
  selfCheck: boolean
  seam?: string
  base?: string
  head?: string
  rootDir?: string
  layerMapPath?: string
  json: boolean
  help: boolean
}

function parseArgs(argv: readonly string[]): CliArgs {
  const out: CliArgs = { selfCheck: false, json: false, help: false }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (!v || v.startsWith('--')) throw new Error(`${flag} requires a value`)
    return v
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--self-check') out.selfCheck = true
    else if (a === '--json') out.json = true
    else if (a === '--seam') { out.seam = value(i, a); i += 1 }
    else if (a === '--base') { out.base = value(i, a); i += 1 }
    else if (a === '--head') { out.head = value(i, a); i += 1 }
    else if (a === '--root') { out.rootDir = value(i, a); i += 1 }
    else if (a === '--layer-map') { out.layerMapPath = value(i, a); i += 1 }
    else if (a === '-h' || a === '--help') out.help = true
    else throw new Error(`unknown option: ${a}`)
  }
  if (!out.help && out.selfCheck === Boolean(out.seam)) throw new Error('pass exactly one of --self-check or --seam <id> --base <ref>')
  if (out.seam && !out.base) throw new Error('--seam requires --base <ref>')
  return out
}

export function main(): void {
  let args: CliArgs
  try {
    args = parseArgs(process.argv.slice(2))
  } catch (err) {
    console.error(`check-extension-footprint: ${(err as Error).message}`)
    process.exit(2)
  }
  if (args.help) {
    console.log('Usage: node scripts/check-extension-footprint.ts --self-check | --seam <id> --base <ref> [--head <ref>] [--root <dir>] [--layer-map <p>] [--json]')
    return
  }
  try {
    if (args.selfCheck) {
      const r = selfCheckLayerMap(args)
      if (args.json) console.log(JSON.stringify(r, null, 2))
      else {
        console.log(`check-extension-footprint --self-check ${r.ok ? 'PASS' : 'FAIL'} (${r.durationMs}ms): seams [${r.seams.join(', ')}]`)
        for (const e of r.errors) console.error(`FAIL [schema] ${e}`)
      }
      process.exit(r.ok ? 0 : 1)
    }
    const r = checkExtensionFootprint({ seam: args.seam!, base: args.base!, head: args.head, rootDir: args.rootDir, layerMapPath: args.layerMapPath })
    if (args.json) console.log(JSON.stringify(r, null, 2))
    else {
      console.log(
        `check-extension-footprint --seam ${r.seam} ${r.ok ? 'PASS' : 'FAIL'} (${r.durationMs}ms): ${r.changedFiles.length} changed file(s); ` +
          `registry ${r.registryChangedLines}/${r.maxRegistryLines} line(s)`,
      )
      for (const v of r.violations) console.error(`FAIL [${v.kind}] ${v.file ? `${v.file}: ` : ''}${v.detail}`)
    }
    process.exit(r.ok ? 0 : 1)
  } catch (err) {
    console.error(`FAIL [config] check-extension-footprint: ${(err as Error).message}`)
    process.exit(1)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
