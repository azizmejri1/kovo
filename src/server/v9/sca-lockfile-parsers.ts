/**
 * WB-2 SCA lockfile parsers: deterministic, zero-network extraction of pinned versions from npm-family
 * (`package-lock.json` v1-v3, `pnpm-lock.yaml` v5-v9, `yarn.lock` classic/berry, `package.json` exact pins),
 * Python (`requirements*.txt`, `pyproject.toml`, `poetry.lock`) and Go (`go.mod`) manifests, plus a
 * dependency-free semver/PEP 440-tolerant version comparator for advisory range matching.
 * Consumed only by `sca-lockfile-scanner.ts`.
 */

export interface ScaAdvisoryRange { readonly introduced?: string; readonly fixed: string }
export interface RawDep { name: string; version: string; line?: number; dev: boolean; direct?: boolean }
export interface NpmManifest { prod: Set<string>; dev: Set<string>; exact: RawDep[] }

const DEV_GROUP_NAMES: ReadonlySet<string> = new Set(['dev', 'test', 'tests', 'lint', 'typing', 'docs', 'develop'])

// ---------------------------------------------------------------------------------------------------------
// Version comparison (semver-compatible; lenient for PEP 440 / Go module versions). Zero external deps.
// ---------------------------------------------------------------------------------------------------------
interface ParsedVersion { readonly release: number[]; readonly pre: Array<string | number> | null }

function splitAlnumRuns(token: string): Array<string | number> {
  const out: Array<string | number> = []
  for (const m of token.matchAll(/(\d+|[A-Za-z]+)/g)) out.push(/^\d+$/.test(m[1]) ? Number(m[1]) : m[1].toLowerCase())
  return out
}

function parseVersion(raw: string): ParsedVersion | null {
  let s = raw.trim()
  while (s.startsWith('=')) s = s.slice(1)
  if (s.startsWith('v') || s.startsWith('V')) s = s.slice(1)
  const plus = s.indexOf('+')
  if (plus >= 0) s = s.slice(0, plus)
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(s)
  if (!m) return null
  const release = m[1].split('.').map(Number)
  let rest = m[2]
  if (!rest) return { release, pre: null }
  if (rest.startsWith('-') || rest.startsWith('.') || rest.startsWith('_')) rest = rest.slice(1)
  const tokens = rest.split(/[.\-_]/).filter(Boolean).flatMap(splitAlnumRuns)
  if (tokens.length === 0) return { release, pre: null }
  if (tokens[0] === 'post' || tokens[0] === 'p' || tokens[0] === 'r') {
    const n = typeof tokens[1] === 'number' ? tokens[1] : 0
    while (release.length < 4) release.push(0)
    release.push(n)
    return { release, pre: null }
  }
  return { release, pre: tokens }
}

function compareParsed(a: ParsedVersion, b: ParsedVersion): number {
  const len = Math.max(a.release.length, b.release.length)
  for (let i = 0; i < len; i += 1) {
    const d = (a.release[i] ?? 0) - (b.release[i] ?? 0)
    if (d !== 0) return d < 0 ? -1 : 1
  }
  if (a.pre === null && b.pre === null) return 0
  if (a.pre === null) return 1
  if (b.pre === null) return -1
  const plen = Math.max(a.pre.length, b.pre.length)
  for (let i = 0; i < plen; i += 1) {
    const x = a.pre[i], y = b.pre[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (x === y) continue
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1
    if (typeof x === 'number') return -1
    if (typeof y === 'number') return 1
    return x < y ? -1 : 1
  }
  return 0
}

export function matchingRange(version: string, ranges: readonly ScaAdvisoryRange[]): ScaAdvisoryRange | null {
  const v = parseVersion(version)
  if (!v) return null
  for (const r of ranges) {
    const fixed = parseVersion(r.fixed)
    if (!fixed) continue
    const intro = r.introduced ? parseVersion(r.introduced) : null
    if (r.introduced && !intro) continue
    if (intro && compareParsed(v, intro) < 0) continue
    if (compareParsed(v, fixed) < 0) return r
  }
  return null
}


function lineStarts(text: string): number[] {
  const starts = [0]
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1)
  return starts
}

function lineAtOffset(starts: readonly number[], offset: number): number {
  let lo = 0, hi = starts.length - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (starts[mid] <= offset) lo = mid
    else hi = mid - 1
  }
  return lo + 1
}

const stripQuotes = (s: string): string => {
  const t = s.trim()
  return t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0] ? t.slice(1, -1) : t
}
export const normalizePyName = (name: string): string => name.trim().toLowerCase().split('_').join('-').split('.').join('-')


// ---------------------------------------------------------------------------------------------------------
// npm-family parsers
// ---------------------------------------------------------------------------------------------------------
export function parsePackageLock(text: string, warnings: string[], label: string): RawDep[] {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch (err) {
    warnings.push(`${label}: invalid JSON (${(err as Error).message.slice(0, 80)})`)
    return []
  }
  const out: RawDep[] = []
  if (!json || typeof json !== 'object') return out
  const root = json as { packages?: Record<string, unknown>; dependencies?: Record<string, unknown> }
  const starts = lineStarts(text)
  if (root.packages && typeof root.packages === 'object') {
    let cursor = 0
    for (const [key, raw] of Object.entries(root.packages)) {
      if (!key || !raw || typeof raw !== 'object') continue
      const entry = raw as { name?: unknown; version?: unknown; dev?: unknown; link?: unknown }
      if (entry.link === true || typeof entry.version !== 'string') continue
      const idx = key.lastIndexOf('node_modules/')
      if (idx < 0) continue
      const name = typeof entry.name === 'string' && entry.name ? entry.name : key.slice(idx + 'node_modules/'.length)
      const at = text.indexOf(JSON.stringify(key), cursor)
      let line: number | undefined
      if (at >= 0) { cursor = at; line = lineAtOffset(starts, at) }
      out.push({ name, version: entry.version, dev: entry.dev === true, line })
    }
    return out
  }
  const walk = (deps: Record<string, unknown>, depth: number): void => {
    if (depth > 64) return
    for (const [name, raw] of Object.entries(deps)) {
      if (!raw || typeof raw !== 'object') continue
      const entry = raw as { version?: unknown; dev?: unknown; dependencies?: unknown }
      if (typeof entry.version === 'string' && parseVersion(entry.version)) out.push({ name, version: entry.version, dev: entry.dev === true })
      if (entry.dependencies && typeof entry.dependencies === 'object') walk(entry.dependencies as Record<string, unknown>, depth + 1)
    }
  }
  if (root.dependencies && typeof root.dependencies === 'object') walk(root.dependencies, 0)
  return out
}

const leadingSpaces = (line: string): number => line.length - line.trimStart().length

function parsePnpmKey(rawKey: string, legacySlashForm: boolean): { name: string; version: string } | null {
  let k = stripQuotes(rawKey.trim())
  if (k.startsWith('/')) k = k.slice(1)
  let name: string, version: string
  if (legacySlashForm) {
    const underscore = k.indexOf('_', k.lastIndexOf('/') + 1)
    if (underscore > 0) k = k.slice(0, underscore)
    const slash = k.lastIndexOf('/')
    if (slash <= 0) return null
    name = k.slice(0, slash); version = k.slice(slash + 1)
  } else {
    const paren = k.indexOf('(')
    if (paren > 0) k = k.slice(0, paren)
    const at = k.lastIndexOf('@')
    if (at <= 0) return null
    name = k.slice(0, at); version = k.slice(at + 1)
  }
  if (!name || !parseVersion(version) || version.includes(':')) return null
  return { name, version }
}

export function parsePnpmLock(text: string, appImporterKey: string): RawDep[] {
  const lines = text.split('\n')
  let major = 9
  for (const l of lines.slice(0, 5)) {
    const m = /^lockfileVersion:\s*['"]?(\d+)/.exec(l)
    if (m) { major = Number(m[1]); break }
  }
  const legacy = major < 6
  const deps = new Map<string, RawDep>()
  const importers = new Map<string, { prod: Set<string>; dev: Set<string> }>()
  const importerSets = (key: string): { prod: Set<string>; dev: Set<string> } => {
    let s = importers.get(key)
    if (!s) { s = { prod: new Set(), dev: new Set() }; importers.set(key, s) }
    return s
  }
  let section = '', importer = '', depKind = '', current: RawDep | null = null, sawDevFlag = false
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].replace(/\r$/, '')
    if (!line.trim() || line.trimStart().startsWith('#')) continue
    const indent = leadingSpaces(line)
    const t = line.trim()
    if (indent === 0) {
      section = t.endsWith(':') ? t.slice(0, -1) : ''
      current = null; importer = ''; depKind = ''
      continue
    }
    if (section === 'packages' || section === 'snapshots') {
      if (indent === 2 && t.endsWith(':')) {
        const parsed = parsePnpmKey(t.slice(0, -1), legacy)
        current = null
        if (!parsed) continue
        const key = `${parsed.name}@${parsed.version}`
        const existing = deps.get(key)
        if (existing) { current = section === 'packages' ? existing : null; continue }
        current = { name: parsed.name, version: parsed.version, dev: false, line: i + 1 }
        deps.set(key, current)
      } else if (current && indent === 4 && t.startsWith('dev:')) {
        sawDevFlag = true
        current.dev = t.slice(4).trim() === 'true'
      }
      continue
    }
    const kindOf = (s: string): string => (s === 'devDependencies:' ? 'dev' : s === 'dependencies:' || s === 'optionalDependencies:' ? 'prod' : '')
    if (section === 'importers') {
      if (indent === 2 && t.endsWith(':')) { importer = stripQuotes(t.slice(0, -1)); depKind = ''; continue }
      if (indent === 4) { depKind = kindOf(t); continue }
      if (indent === 6 && depKind && importer && t.includes(':')) {
        const name = stripQuotes(t.slice(0, t.indexOf(':')).trim())
        const sets = importerSets(importer)
        ;(depKind === 'dev' ? sets.dev : sets.prod).add(name)
      }
      continue
    }
    if (section === 'dependencies' || section === 'devDependencies' || section === 'optionalDependencies') {
      if (indent === 2 && t.includes(':')) {
        const name = stripQuotes(t.slice(0, t.indexOf(':')).trim())
        const sets = importerSets('.')
        ;(section === 'devDependencies' ? sets.dev : sets.prod).add(name)
      }
    }
  }
  const scoped = importers.get(appImporterKey)
  const prod = new Set<string>(), dev = new Set<string>()
  for (const s of scoped ? [scoped] : importers.values()) {
    for (const n of s.prod) prod.add(n)
    for (const n of s.dev) dev.add(n)
  }
  const out: RawDep[] = []
  for (const d of deps.values()) {
    if (!sawDevFlag) d.dev = dev.has(d.name) && !prod.has(d.name)
    if (prod.has(d.name) || dev.has(d.name)) d.direct = true
    out.push(d)
  }
  return out
}

function yarnSpecName(spec: string): string | null {
  const s = stripQuotes(spec.trim())
  const at = s.indexOf('@', 1)
  if (at <= 0) return null
  const range = s.slice(at + 1)
  if (range.startsWith('workspace:') || range.startsWith('link:') || range.startsWith('portal:') || range.startsWith('file:')) return null
  return s.slice(0, at)
}

export function parseYarnLock(text: string): RawDep[] {
  const out: RawDep[] = []
  const lines = text.split('\n')
  let names: string[] = [], headerLine = 0
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].replace(/\r$/, '')
    if (!line.trim() || line.startsWith('#')) continue
    if (leadingSpaces(line) === 0) {
      names = []
      if (!line.endsWith(':')) continue
      const uniq = new Set<string>()
      for (const spec of line.slice(0, -1).split(',')) {
        const n = yarnSpecName(spec)
        if (n) uniq.add(n)
      }
      names = [...uniq]; headerLine = i + 1
      continue
    }
    if (names.length === 0) continue
    const m = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line)
    if (!m) continue
    if (parseVersion(m[1]) && !m[1].includes('use.local')) for (const name of names) out.push({ name, version: m[1], dev: false, line: headerLine })
    names = []
  }
  return out
}

export function parsePackageJson(text: string, warnings: string[], label: string): NpmManifest | null {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch (err) {
    warnings.push(`${label}: invalid JSON (${(err as Error).message.slice(0, 80)})`)
    return null
  }
  if (!json || typeof json !== 'object') return null
  const pkg = json as Record<string, unknown>
  const prod = new Set<string>(), dev = new Set<string>(), exact: RawDep[] = []
  const starts = lineStarts(text)
  const take = (field: string, target: Set<string>, isDev: boolean): void => {
    const block = pkg[field]
    if (!block || typeof block !== 'object') return
    for (const [name, spec] of Object.entries(block as Record<string, unknown>)) {
      target.add(name)
      if (typeof spec !== 'string') continue
      const pinned = spec.trim().startsWith('=') ? spec.trim().slice(1) : spec.trim()
      if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]*)?$/.test(pinned)) continue
      const at = text.indexOf(JSON.stringify(name))
      exact.push({ name, version: pinned, dev: isDev, direct: true, line: at >= 0 ? lineAtOffset(starts, at) : undefined })
    }
  }
  take('dependencies', prod, false)
  take('optionalDependencies', prod, false)
  take('peerDependencies', prod, false)
  take('devDependencies', dev, true)
  return { prod, dev, exact }
}

// ---------------------------------------------------------------------------------------------------------
// Python / Go parsers
// ---------------------------------------------------------------------------------------------------------
function parsePep508Pin(spec: string): { name: string; version: string } | null {
  let s = spec
  const semi = s.indexOf(';')
  if (semi >= 0) s = s.slice(0, semi)
  s = s.trim()
  if (!s || s.startsWith('-') || s.includes('://')) return null
  const eq = s.indexOf('==')
  if (eq <= 0) return null
  let name = s.slice(0, eq).trim()
  const bracket = name.indexOf('[')
  if (bracket >= 0) name = name.slice(0, bracket).trim()
  let version = s.slice(eq + 2).trim()
  if (version.startsWith('=')) version = version.slice(1).trim()
  const comma = version.indexOf(',')
  if (comma >= 0) version = version.slice(0, comma).trim()
  if (!name || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name) || version.includes('*') || !parseVersion(version)) return null
  return { name: normalizePyName(name), version }
}

export function parseRequirements(text: string, isDev: boolean): RawDep[] {
  const out: RawDep[] = []
  const lines = text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].replace(/\r$/, '')
    const hash = line.search(/(^|\s)#/)
    if (hash >= 0) line = line.slice(0, hash)
    const pin = parsePep508Pin(line)
    if (pin) out.push({ ...pin, dev: isDev, direct: true, line: i + 1 })
  }
  return out
}

export function parsePyproject(text: string): RawDep[] {
  const out: RawDep[] = []
  const lines = text.split('\n')
  let table = '', inArray = false, arrayDev = false
  const devTable = (t: string): boolean =>
    t === 'tool.poetry.dev-dependencies' || (t.startsWith('tool.poetry.group.') && t.endsWith('.dependencies') && DEV_GROUP_NAMES.has(t.split('.')[3] ?? ''))
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i].replace(/\r$/, '').trim()
    if (!t || t.startsWith('#')) continue
    if (!inArray && t.startsWith('[') && t.endsWith(']')) { table = t.slice(1, -1).trim(); continue }
    if (inArray) {
      for (const m of t.matchAll(/"([^"]+)"|'([^']+)'/g)) {
        const pin = parsePep508Pin(m[1] ?? m[2] ?? '')
        if (pin) out.push({ ...pin, dev: arrayDev, direct: true, line: i + 1 })
      }
      if (t.includes(']')) inArray = false
      continue
    }
    const eq = t.indexOf('=')
    if (eq <= 0) continue
    const key = stripQuotes(t.slice(0, eq).trim())
    const value = t.slice(eq + 1).trim()
    const arrayTable = (table === 'project' && key === 'dependencies') || table === 'project.optional-dependencies' || table === 'dependency-groups'
    if (arrayTable && value.startsWith('[')) {
      arrayDev = table !== 'project' && DEV_GROUP_NAMES.has(key.toLowerCase())
      inArray = !value.includes(']')
      for (const m of value.matchAll(/"([^"]+)"|'([^']+)'/g)) {
        const pin = parsePep508Pin(m[1] ?? m[2] ?? '')
        if (pin) out.push({ ...pin, dev: arrayDev, direct: true, line: i + 1 })
      }
      continue
    }
    const poetryTable = table === 'tool.poetry.dependencies' || devTable(table)
    if (!poetryTable || key.toLowerCase() === 'python') continue
    let spec: string | null = null
    if (value.startsWith('"') || value.startsWith("'")) spec = stripQuotes(value)
    else if (value.startsWith('{')) {
      const vm = /\bversion\s*=\s*["']([^"']+)["']/.exec(value)
      spec = vm ? vm[1] : null
    }
    if (!spec) continue
    const cleaned = spec.startsWith('==') ? spec.slice(2) : spec.startsWith('=') ? spec.slice(1) : spec
    if (/[\^~<>*,!]/.test(cleaned) || !parseVersion(cleaned)) continue
    out.push({ name: normalizePyName(key), version: cleaned.trim(), dev: devTable(table), direct: true, line: i + 1 })
  }
  return out
}

export function parsePoetryLock(text: string): RawDep[] {
  const out: RawDep[] = []
  const lines = text.split('\n')
  let cur: RawDep | null = null, inPackage = false
  const flush = (): void => { if (cur && cur.name && parseVersion(cur.version)) out.push(cur); cur = null }
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i].replace(/\r$/, '').trim()
    if (t.startsWith('[')) {
      if (t === '[[package]]') { flush(); inPackage = true; cur = { name: '', version: '', dev: false, line: i + 1 } }
      else { if (!t.startsWith('[package.')) { flush(); inPackage = false } }
      continue
    }
    if (!inPackage || !cur) continue
    const m = /^(name|version|category)\s*=\s*"([^"]*)"/.exec(t)
    if (!m) continue
    if (m[1] === 'name') cur.name = normalizePyName(m[2])
    else if (m[1] === 'version') cur.version = m[2]
    else cur.dev = m[2] === 'dev'
  }
  flush()
  return out
}

export function parseGoMod(text: string): RawDep[] {
  const out: RawDep[] = []
  const lines = text.split('\n')
  let inBlock = false
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].replace(/\r$/, '')
    const commentAt = raw.indexOf('//')
    const comment = commentAt >= 0 ? raw.slice(commentAt + 2).trim() : ''
    const t = (commentAt >= 0 ? raw.slice(0, commentAt) : raw).trim()
    if (!t) continue
    if (t === 'require (' || t === 'require(') { inBlock = true; continue }
    if (inBlock && t === ')') { inBlock = false; continue }
    let parts: string[] | null = null
    if (inBlock) parts = t.split(/\s+/)
    else if (t.startsWith('require ')) parts = t.slice('require '.length).trim().split(/\s+/)
    if (!parts || parts.length < 2 || !parseVersion(parts[1])) continue
    out.push({ name: parts[0], version: parts[1], dev: false, direct: comment !== 'indirect', line: i + 1 })
  }
  return out
}
