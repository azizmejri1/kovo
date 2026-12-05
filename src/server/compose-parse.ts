/**
 * Bounded Docker Compose YAML parser (v6 Phase 4, LabRunner cleanup).
 *
 * The v5 LabRunner parsed Compose with indentation-sensitive regexes that silently mis-parsed
 * anchors, aliases, flow collections, merge keys, block scalars and `${VAR}` interpolation. This
 * module replaces that with a real, dependency-free parser for a deliberately bounded YAML subset:
 *
 *   - block mappings / block sequences (spaces only, no tab indentation)
 *   - flow sequences `[a, b]` and flow mappings `{a: b}`
 *   - single/double quoted scalars with escapes
 *   - block scalars (`|`, `>`, with `-`/`+` chomping)
 *   - anchors (`&name`), aliases (`*name`) and merge keys (`<<`)
 *   - `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:?err}`, `${VAR?err}` interpolation
 *
 * Anything outside that subset is rejected with an explicit `ComposeParseError` instead of being
 * guessed at. Security decisions (privileged, host ports, bind mounts, non-root user, env keys)
 * stay in `lab-runner.ts`; this module is purely structural and never emits container argv.
 *
 * Defensive QA note: this parser is used to sanitize *local-lab* fixture stacks only. It is
 * intentionally strict so an unsupported construct fails closed rather than launching a
 * mis-modelled stack.
 */

import type { ComposeParseOptions, ParsedComposeDocument } from './core/compose/compose-parse-types.ts'
import { ComposeParseError } from './core/compose/compose-parse-types.ts'
import { isPlainMapping, prepareLines } from './core/compose/compose-parse-lines.ts'
import {
  MAX_ANCHORS,
  MAX_COMPOSE_LINES,
  MAX_EXPANDED_NODES,
  MAX_FLOW_ITEMS,
  MAX_SCALAR_LENGTH,
  MAX_YAML_DEPTH,
} from './core/compose/compose-parse-limits.ts'
import { YamlSubsetParser } from './core/compose/compose-parse-yaml.ts'
import {
  ensureStringScalar,
  normalizeService,
  REJECTED_TOP_LEVEL_KEYS,
  TOP_LEVEL_KEYS,
} from './core/compose/compose-parse-normalize.ts'

import { validateOciImageReference } from './core/compose/compose-parse-oci.ts'

export { ComposeParseError } from './core/compose/compose-parse-types.ts'
export { validateOciImageReference } from './core/compose/compose-parse-oci.ts'
export type { OciImageValidationResult } from './core/compose/compose-parse-oci.ts'
export type {
  ComposeBuildSpec,
  ComposeHealthcheckSpec,
  ComposeParseOptions,
  ComposeServiceSource,
  ComposeVolumeSpec,
  NormalizedComposeService,
  ParsedComposeDocument,
} from './core/compose/compose-parse-types.ts'

const MAX_COMPOSE_BYTES = 262_144
const MAX_SERVICE_COUNT = 6
const MAX_INTERPOLATION_DEPTH = 16

export function isValidOciImageReference(image: unknown): boolean {
  return validateOciImageReference(image).ok
}

// ---------------------------------------------------------------------------
// `${VAR}` interpolation
// ---------------------------------------------------------------------------

export function interpolateComposeString(
  text: string,
  env: Record<string, string | undefined>,
  lineNumber?: number,
  depth = 0,
): string {
  if (depth > MAX_INTERPOLATION_DEPTH) {
    throw new ComposeParseError(`interpolation nesting exceeds ${MAX_INTERPOLATION_DEPTH} levels`, lineNumber)
  }
  // Never resolve against host `process.env`; only explicit env maps (e.g. from compose `.env`).
  const safeEnv: Record<string, string | undefined> = env === process.env ? {} : env
  let out = ''
  let i = 0
  while (i < text.length) {
    const ch = text[i]
    if (ch !== '$') { out += ch; i += 1; continue }
    const next = text[i + 1]
    if (next === '$') { out += '$'; i += 2; continue }
    if (next === '{') {
      const close = text.indexOf('}', i + 2)
      if (close < 0) throw new ComposeParseError('unterminated "${...}" interpolation', lineNumber)
      const expression = text.slice(i + 2, close)
      if (expression.length > MAX_SCALAR_LENGTH) {
        throw new ComposeParseError(`interpolation expression exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
      }
      const match = /^([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-|:\?|\?)([\s\S]*))?$/.exec(expression)
      if (!match) throw new ComposeParseError('invalid interpolation expression', lineNumber)
      const name = match[1]
      const operator = match[2]
      const argument = match[3] ?? ''
      const raw = Object.prototype.hasOwnProperty.call(safeEnv, name) ? safeEnv[name] : undefined
      const present = raw !== undefined && raw !== ''
      if (!operator) {
        if (raw === undefined) {
          throw new ComposeParseError(`required environment variable "${name}" is not set`, lineNumber)
        }
        out += raw
      } else if (operator === ':-') {
        out += present ? raw : interpolateComposeString(argument, safeEnv, lineNumber, depth + 1)
      } else if (operator === '-') {
        out += raw !== undefined ? raw : interpolateComposeString(argument, safeEnv, lineNumber, depth + 1)
      } else {
        if (operator === ':?' ? !present : raw === undefined) {
          throw new ComposeParseError(
            `required environment variable "${name}" is missing${argument ? `: ${argument}` : ''}`,
            lineNumber,
          )
        }
        out += raw
      }
      i = close + 1
      continue
    }
    if (next && /[A-Za-z_]/.test(next)) {
      let j = i + 1
      while (j < text.length && /[A-Za-z0-9_]/.test(text[j])) j += 1
      const name = text.slice(i + 1, j)
      const raw = Object.prototype.hasOwnProperty.call(safeEnv, name) ? safeEnv[name] : undefined
      if (raw === undefined) {
        throw new ComposeParseError(`required environment variable "${name}" is not set`)
      }
      out += raw
      i = j
      continue
    }
    out += '$'
    i += 1
  }
  if (out.length > MAX_SCALAR_LENGTH) {
    throw new ComposeParseError(`interpolated scalar exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
  }
  return out
}

/** Parse a compose `.env` file body into an explicit key/value map without touching `process.env`. */
export function parseComposeEnvFile(content: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const rawLine of content.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const line = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed
    const eq = line.indexOf('=')
    if (eq <= 0) continue
    const key = line.slice(0, eq).trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key)) continue
    let val = line.slice(eq + 1).trim()
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1)
    }
    out[key] = val
  }
  return out
}

function interpolateTree(value: unknown, env: Record<string, string | undefined>): unknown {
  if (typeof value === 'string') return interpolateComposeString(value, env)
  if (Array.isArray(value)) return value.map(entry => interpolateTree(entry, env))
  if (isPlainMapping(value)) {
    const out: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value)) out[key] = interpolateTree(entry, env)
    return out
  }
  return value
}

/** Parse the bounded YAML subset into plain JS values (exported for parser tests). */
export function parseYamlSubset(yamlText: string, options: { env?: Record<string, string | undefined>; maxBytes?: number } = {}): unknown {
  const lines = prepareLines(yamlText, options.maxBytes ?? MAX_COMPOSE_BYTES)
  const parsed = new YamlSubsetParser(lines).parseRoot()
  const explicitEnv: Record<string, string | undefined> =
    options.env && options.env !== process.env ? options.env : {}
  return interpolateTree(parsed, explicitEnv)
}

/**
 * Parse and normalize a Docker Compose document. Structural only: security whitelisting happens
 * in `lab-runner.ts` so the policy stays in one place.
 */
export function parseComposeDocument(yamlText: string, options: ComposeParseOptions = {}): ParsedComposeDocument {
  const maxServices = options.maxServices ?? MAX_SERVICE_COUNT
  const root = parseYamlSubset(yamlText, { env: options.env, maxBytes: options.maxBytes })
  if (!isPlainMapping(root)) throw new ComposeParseError('compose document root must be a mapping')

  for (const key of Object.keys(root)) {
    if (key.startsWith('x-')) continue
    if (REJECTED_TOP_LEVEL_KEYS.has(key)) {
      throw new ComposeParseError(`unsupported top-level compose key "${key}"`)
    }
    if (!TOP_LEVEL_KEYS.has(key)) {
      throw new ComposeParseError(`unsupported top-level compose key "${key}"`)
    }
  }

  const servicesRaw = root.services
  if (!isPlainMapping(servicesRaw)) throw new ComposeParseError('compose document must define a "services" mapping')
  const serviceNames = Object.keys(servicesRaw)
  if (serviceNames.length === 0) throw new ComposeParseError('compose document contains no services')
  if (serviceNames.length > maxServices) {
    throw new ComposeParseError(`compose document declares ${serviceNames.length} services; the limit is ${maxServices}`)
  }

  const document: ParsedComposeDocument = { services: [] }
  if (root.version !== undefined && root.version !== null) {
    document.version = ensureStringScalar(root.version, 'version')
  }
  if (root.name !== undefined && root.name !== null) {
    document.name = ensureStringScalar(root.name, 'name')
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(document.name)) {
      throw new ComposeParseError(`invalid compose project name "${document.name}"`)
    }
  }

  const declaredNetworks = root.networks
  if (declaredNetworks !== undefined && declaredNetworks !== null && !isPlainMapping(declaredNetworks)) {
    throw new ComposeParseError('top-level "networks" must be a mapping')
  }
  const declaredVolumes = root.volumes
  if (declaredVolumes !== undefined && declaredVolumes !== null && !isPlainMapping(declaredVolumes)) {
    throw new ComposeParseError('top-level "volumes" must be a mapping')
  }

  for (const name of serviceNames) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) {
      throw new ComposeParseError(`invalid service name "${name}"`)
    }
    document.services.push(normalizeService(name, servicesRaw[name]))
  }
  return document
}

/** Synchronous alias for `parseComposeDocument`; untrusted ingestion should prefer `parseComposeInWorker`. */
export const parseCompose = parseComposeDocument

export const COMPOSE_PARSER_LIMITS = {
  maxBytes: MAX_COMPOSE_BYTES,
  maxLines: MAX_COMPOSE_LINES,
  maxDepth: MAX_YAML_DEPTH,
  maxAnchors: MAX_ANCHORS,
  maxFlowItems: MAX_FLOW_ITEMS,
  maxScalarLength: MAX_SCALAR_LENGTH,
  maxExpandedNodes: MAX_EXPANDED_NODES,
} as const
