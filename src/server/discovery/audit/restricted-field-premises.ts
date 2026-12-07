/**
 * Static restricted-field premises for the `authority_twin_mass_assign` lane (host discovery, never findings).
 *
 * A mass-assignment probe that persists a value only proves the field is writable. It is CWE-915 only when the
 * field is provably restricted. This module derives that premise from three structural, framework-grammar sources:
 *
 *   1. OpenAPI `readOnly: true` on a write operation's request-body property (`$ref` / `allOf` resolved);
 *   2. OpenAPI closed input omission: a response property absent from a CLOSED request schema
 *      (`additionalProperties: false` / `unevaluatedProperties: false`); an open schema yields nothing;
 *   3. ORM field-authority facts (per-adapter grammar collectors, injected by the composition root):
 *      - `declarative_non_editable` / `derived_recompute` facts only count when joined with a
 *        `permissive_schema_mass_assignment` obligation on the same model (an unfiltered bind alone never does);
 *      - declared allowlist / denylist exclusions are role-dependent `whitebox_declared_restriction` premises.
 *
 * Pure structural types only (no kernel import). `derived_recompute` premises stay `hostVerified: false` until the
 * verify side discharges the `sanctioned_write_absence` conjunct against recorded write traffic. Never throws.
 */
import {
  FIELD_AUTHORITY_SCAN_BUDGETS,
  type DataAccessObligationScanBudgets,
} from '../../run-safety-budgets.ts'
import {
  balancedSlice,
  type DataAccessObligation,
  type RepoSourceFile,
} from './data-access-obligations.ts'
import { parseYamlSubset, readOpenApiSpecFiles } from './policy-schema-premises.ts'

export type FieldAuthorityMarker =
  | 'declarative_non_editable'
  | 'derived_recompute'
  | 'declared_allowlist_exclusion'
  | 'declared_denylist'

/** One ORM field-authority fact (framework grammar only; `grammar` names the token that produced it). */
export interface FieldAuthorityFact {
  readonly model: string
  readonly field: string
  readonly marker: FieldAuthorityMarker
  readonly file: string
  readonly line: number
  readonly grammar: string
}

/** A `FIELD_AUTHORITY_SCAN_BUDGETS` ceiling (structured truncation telemetry key). */
export type FieldAuthorityScanCap =
  | 'declaration_body_chars'
  | 'serializer_block_lines'
  | 'entity_line_chars'
  | 'schema_depth'

/** Called once per cap hit; the clipped declaration / schema contributes no facts (fail closed). */
export type FieldAuthorityTruncationSink = (cap: FieldAuthorityScanCap) => void

/** Per-adapter grammar collector over the session's bounded source index. */
export type FieldAuthorityCollector = (
  files: readonly RepoSourceFile[],
  onTruncated?: FieldAuthorityTruncationSink,
) => FieldAuthorityFact[]

const CLOSER_OF: Readonly<Record<string, string>> = { '(': ')', '{': '}', '[': ']' }

/**
 * `balancedSlice` bounded by `maxDeclarationBodyChars`, reporting `declaration_body_chars` when the scan window ran
 * out before the body closed (`''` is returned for a clipped body, exactly as for an unbalanced one).
 */
export function declarationBody(
  text: string,
  open: number,
  onTruncated?: FieldAuthorityTruncationSink,
): string {
  const max = FIELD_AUTHORITY_SCAN_BUDGETS.maxDeclarationBodyChars
  const body = balancedSlice(text, open, max)
  const empty = open >= 0 && text[open + 1] === CLOSER_OF[text[open] ?? '']
  if (body === '' && open >= 0 && !empty && text.length - open > max)
    onTruncated?.('declaration_body_chars')
  return body
}

export interface StaticPremiseTarget {
  readonly method: string
  /** OpenAPI template (`{x}` = one segment), prefixed with the spec's base path. */
  readonly pathTemplate: string
}

interface StaticPremiseBase {
  readonly hostVerified: boolean
  /** Operation binding; `null` for model-bound white-box premises (the verify side binds model -> operation). */
  readonly target: StaticPremiseTarget | null
  readonly model: string | null
  /** DTO-relative field path. */
  readonly fieldPath: readonly string[]
}

export type StaticRestrictedFieldPremise = StaticPremiseBase &
  (
    | {
        readonly kind: 'schema_read_only'
        readonly declaration: 'read_only' | 'closed_input_omission'
        readonly schemaRef: string
        readonly file: string
        readonly line: number
      }
    | {
        readonly kind: 'whitebox_server_managed'
        readonly marker: 'declarative_non_editable' | 'derived_recompute'
        readonly bindSite: {
          readonly file: string
          readonly line: number
          readonly obligationId: string
        }
        readonly managedSite: { readonly file: string; readonly line: number }
        /** Conjuncts the verify side must discharge before attesting (`derived_recompute` only). */
        readonly pendingConjuncts: readonly 'sanctioned_write_absence'[]
      }
    | {
        readonly kind: 'whitebox_declared_restriction'
        readonly file: string
        readonly line: number
        readonly restriction: string
      }
  )

export type RestrictedPremiseKind = StaticRestrictedFieldPremise['kind']

export interface RestrictedFieldPremiseReport {
  readonly premises: readonly StaticRestrictedFieldPremise[]
  readonly byKind: Readonly<Partial<Record<RestrictedPremiseKind, number>>>
  readonly fieldFacts: number
  readonly specFiles: number
  /** Spec walk, premise cap or any field-authority scan cap hit (structured truncation telemetry). */
  readonly truncated: boolean
  readonly premisesDropped: number
  /** Field-authority / schema scan cap hits, per `FIELD_AUTHORITY_SCAN_BUDGETS` ceiling (counts only). */
  readonly scanTruncations: Readonly<Partial<Record<FieldAuthorityScanCap, number>>>
  readonly collectorErrors: readonly string[]
}

// ---- OpenAPI ----------------------------------------------------------------------------------------------------

const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isTrue = (v: unknown): boolean => v === true || v === 'true'
const isFalse = (v: unknown): boolean => v === false || v === 'false'
const WRITE_METHODS: readonly string[] = ['post', 'put', 'patch']
const MAX_SCHEMA_DEPTH = FIELD_AUTHORITY_SCAN_BUDGETS.maxSchemaDepth

/** One parsed spec document plus its truncation sink. */
interface SpecWalk {
  readonly doc: Record<string, unknown>
  readonly onTruncated?: FieldAuthorityTruncationSink
}

/** Local JSON pointer `#/a/b` into the document; external refs resolve to nothing. */
function deref(w: SpecWalk, node: unknown, seen: Set<string>): unknown {
  let cur = node,
    hops = 0
  for (; isRec(cur) && typeof cur.$ref === 'string'; hops += 1) {
    if (hops >= MAX_SCHEMA_DEPTH) {
      w.onTruncated?.('schema_depth')
      return undefined
    }
    const ref = cur.$ref
    if (!ref.startsWith('#/') || seen.has(ref)) return undefined
    seen.add(ref)
    let at: unknown = w.doc
    for (const raw of ref.slice(2).split('/')) {
      const key = raw.replaceAll('~1', '/').replaceAll('~0', '~')
      at = isRec(at) ? at[key] : undefined
    }
    cur = at
  }
  return cur
}

interface FlatSchema {
  readonly props: Map<string, unknown>
  readonly closed: boolean
  readonly ref: string
}

/** Resolve `$ref` + `allOf` into one property map. Closed iff the top level is closed or every `allOf` part is. */
function flatten(w: SpecWalk, node: unknown, depth = 0, seen = new Set<string>()): FlatSchema {
  const ref = isRec(node) && typeof node.$ref === 'string' ? node.$ref : ''
  const props = new Map<string, unknown>()
  if (depth > MAX_SCHEMA_DEPTH) {
    if (isRec(node)) w.onTruncated?.('schema_depth')
    return { props, closed: false, ref }
  }
  const s = deref(w, node, seen)
  if (!isRec(s)) return { props, closed: false, ref }
  if (isRec(s.properties)) for (const [k, v] of Object.entries(s.properties)) props.set(k, v)
  const parts = Array.isArray(s.allOf)
    ? s.allOf.map(p => flatten(w, p, depth + 1, new Set(seen)))
    : []
  for (const p of parts) for (const [k, v] of p.props) if (!props.has(k)) props.set(k, v)
  const selfClosed = isFalse(s.additionalProperties) || isFalse(s.unevaluatedProperties)
  const closed = selfClosed || (parts.length > 0 && parts.every(p => p.closed))
  return { props, closed, ref: ref || parts.find(p => p.ref)?.ref || '' }
}

/** First JSON-ish media type schema, else the first media type's schema. */
function mediaSchema(content: unknown): unknown {
  if (!isRec(content)) return undefined
  const keys = Object.keys(content)
  const key = keys.find(k => k.includes('json')) ?? keys[0]
  const media = key ? content[key] : undefined
  return isRec(media) ? media.schema : undefined
}

function requestSchema(
  w: SpecWalk,
  op: Record<string, unknown>,
  item: Record<string, unknown>,
): unknown {
  const body = deref(w, op.requestBody, new Set())
  if (isRec(body)) return mediaSchema(body.content)
  const params = [
    ...(Array.isArray(item.parameters) ? item.parameters : []),
    ...(Array.isArray(op.parameters) ? op.parameters : []),
  ]
  for (const p of params) {
    const param = deref(w, p, new Set())
    if (isRec(param) && param.in === 'body') return param.schema
  }
  return undefined
}

function responseSchema(w: SpecWalk, op: Record<string, unknown>): unknown {
  if (!isRec(op.responses)) return undefined
  for (const [code, raw] of Object.entries(op.responses)) {
    if (!code.startsWith('2')) continue
    const res = deref(w, raw, new Set())
    if (!isRec(res)) continue
    const schema = res.schema ?? mediaSchema(res.content)
    if (schema !== undefined) return schema
  }
  return undefined
}

function basePathOf(doc: Record<string, unknown>): string {
  let base = typeof doc.basePath === 'string' ? doc.basePath : ''
  const server = Array.isArray(doc.servers) ? doc.servers[0] : undefined
  if (!base && isRec(server) && typeof server.url === 'string') {
    const url = server.url
    if (url.startsWith('/')) base = url
    else if (URL.canParse(url)) base = new URL(url).pathname
  }
  return base.endsWith('/') ? base.slice(0, -1) : base
}

function keyLine(text: string, key: string): number {
  const hits = [`"${key}"`, `'${key}'`, `${key}:`].map(n => text.indexOf(n)).filter(i => i >= 0)
  return hits.length === 0 ? 1 : text.slice(0, Math.min(...hits)).split('\n').length
}

/**
 * `readOnly` properties (nested objects included) of a flattened request schema, bounded by `MAX_SCHEMA_DEPTH`.
 * An ancestor `$ref` (recursive schema) stops the walk without a cap hit: its fields were already visited above.
 */
function readOnlyPaths(
  w: SpecWalk,
  flat: FlatSchema,
  prefix: readonly string[],
  depth: number,
  ancestors: ReadonlySet<string> = new Set(flat.ref ? [flat.ref] : []),
): string[][] {
  const out: string[][] = []
  for (const [name, raw] of flat.props) {
    const resolved = deref(w, raw, new Set())
    if ((isRec(raw) && isTrue(raw.readOnly)) || (isRec(resolved) && isTrue(resolved.readOnly))) {
      out.push([...prefix, name])
      continue
    }
    const nested = flatten(w, raw)
    if (nested.props.size === 0 || (nested.ref && ancestors.has(nested.ref))) continue
    if (depth >= MAX_SCHEMA_DEPTH) {
      w.onTruncated?.('schema_depth')
      continue
    }
    const next = nested.ref ? new Set([...ancestors, nested.ref]) : ancestors
    out.push(...readOnlyPaths(w, nested, [...prefix, name], depth + 1, next))
  }
  return out
}

/** Schema premises from one parsed OpenAPI / Swagger document. */
export function openApiRestrictedFieldPremises(
  docRaw: unknown,
  file: string,
  text: string,
  onTruncated?: FieldAuthorityTruncationSink,
): StaticRestrictedFieldPremise[] {
  if (!isRec(docRaw) || !isRec(docRaw.paths)) return []
  const w: SpecWalk = { doc: docRaw, onTruncated },
    base = basePathOf(docRaw),
    out: StaticRestrictedFieldPremise[] = []
  for (const [path, itemRaw] of Object.entries(docRaw.paths as Record<string, unknown>)) {
    const item = deref(w, itemRaw, new Set())
    if (!isRec(item) || !path.startsWith('/')) continue
    for (const method of WRITE_METHODS) {
      const op = item[method]
      if (!isRec(op)) continue
      const reqNode = requestSchema(w, op, item)
      if (reqNode === undefined) continue
      const req = flatten(w, reqNode),
        target = { method: method.toUpperCase(), pathTemplate: `${base}${path}` }
      const schemaRef = req.ref || `${method.toUpperCase()} ${path} requestBody`
      for (const fieldPath of readOnlyPaths(w, req, [], 0)) {
        out.push({
          hostVerified: true,
          target,
          model: null,
          fieldPath,
          kind: 'schema_read_only',
          declaration: 'read_only',
          schemaRef,
          file,
          line: keyLine(text, fieldPath.at(-1)!),
        })
      }
      if (!req.closed || req.props.size === 0) continue
      const res = flatten(w, responseSchema(w, op))
      for (const name of res.props.keys()) {
        if (req.props.has(name)) continue
        out.push({
          hostVerified: true,
          target,
          model: null,
          fieldPath: [name],
          kind: 'schema_read_only',
          declaration: 'closed_input_omission',
          schemaRef,
          file,
          line: keyLine(text, name),
        })
      }
    }
  }
  return out
}

function parseSpec(f: { readonly ext: string; readonly text: string }): unknown {
  if (f.ext !== '.json') return parseYamlSubset(f.text)
  try {
    return JSON.parse(f.text) as unknown
  } catch (err) {
    if (err instanceof SyntaxError) return undefined // malformed spec: no premises, never a fault
    throw err
  }
}

// ---- white-box join ---------------------------------------------------------------------------------------------

/**
 * Join ORM field-authority facts with permissive-bind obligations. Server-managed markers need an unfiltered bind
 * on the SAME model; declared allowlist / denylist exclusions stand alone (role-dependent premise kind).
 */
export function joinFieldAuthorityPremises(
  obligations: readonly DataAccessObligation[],
  facts: readonly FieldAuthorityFact[],
): StaticRestrictedFieldPremise[] {
  const binds = new Map<string, DataAccessObligation>()
  for (const o of obligations) {
    const key = o.model.toLowerCase()
    if (o.kind === 'permissive_schema_mass_assignment' && !binds.has(key)) binds.set(key, o)
  }
  const out: StaticRestrictedFieldPremise[] = []
  for (const f of facts) {
    const base = { target: null, model: f.model, fieldPath: [f.field] }
    if (f.marker === 'declared_allowlist_exclusion' || f.marker === 'declared_denylist') {
      out.push({
        ...base,
        hostVerified: true,
        kind: 'whitebox_declared_restriction',
        file: f.file,
        line: f.line,
        restriction: f.grammar,
      })
      continue
    }
    const bind = binds.get(f.model.toLowerCase())
    if (!bind) continue
    const derived = f.marker === 'derived_recompute'
    out.push({
      ...base,
      hostVerified: !derived,
      kind: 'whitebox_server_managed',
      marker: f.marker,
      bindSite: { file: bind.file, line: bind.line, obligationId: bind.id },
      managedSite: { file: f.file, line: f.line },
      pendingConjuncts: derived ? ['sanctioned_write_absence'] : [],
    })
  }
  return out
}

// ---- composition ------------------------------------------------------------------------------------------------

const premiseKey = (p: StaticRestrictedFieldPremise): string =>
  [
    p.kind,
    p.target?.method ?? '',
    p.target?.pathTemplate ?? '',
    (p.model ?? '').toLowerCase(),
    p.fieldPath.join('.'),
  ].join('|')

export interface ExtractRestrictedFieldPremisesInput {
  readonly repoRoot: string
  readonly files: readonly RepoSourceFile[]
  readonly obligations: readonly DataAccessObligation[]
  readonly collectors: readonly FieldAuthorityCollector[]
  readonly budgets: DataAccessObligationScanBudgets
  /** Prebuilt spec files (tests); else the bounded standalone OpenAPI spec walk under `repoRoot`. */
  readonly specFiles?: readonly {
    readonly rel: string
    readonly ext: string
    readonly text: string
  }[]
}

/** Every static restricted-field premise for one repo, deduplicated and capped at `budgets.maxObligations`. */
export function extractRestrictedFieldPremises(
  input: ExtractRestrictedFieldPremisesInput,
): RestrictedFieldPremiseReport {
  const walk = input.specFiles
    ? { files: input.specFiles, truncated: false }
    : readOpenApiSpecFiles(input.repoRoot, input.budgets)
  const raw: StaticRestrictedFieldPremise[] = [],
    collectorErrors: string[] = [],
    facts: FieldAuthorityFact[] = [],
    scanTruncations: Partial<Record<FieldAuthorityScanCap, number>> = {}
  const onTruncated: FieldAuthorityTruncationSink = cap => {
    scanTruncations[cap] = (scanTruncations[cap] ?? 0) + 1
  }
  for (const f of walk.files)
    raw.push(...openApiRestrictedFieldPremises(parseSpec(f), f.rel, f.text, onTruncated))
  for (const collect of input.collectors) {
    try {
      facts.push(...collect(input.files, onTruncated))
    } catch (err) {
      collectorErrors.push(
        `${collect.name || 'collector'}: ${err instanceof Error ? err.name : 'unknown'}`,
      )
    }
  }
  raw.push(...joinFieldAuthorityPremises(input.obligations, facts))
  const seen = new Set<string>(),
    unique = raw.filter(p => !seen.has(premiseKey(p)) && !!seen.add(premiseKey(p)))
  const premises = unique.slice(0, input.budgets.maxObligations)
  const byKind: Partial<Record<RestrictedPremiseKind, number>> = {}
  for (const p of premises) byKind[p.kind] = (byKind[p.kind] ?? 0) + 1
  return {
    premises,
    byKind,
    fieldFacts: facts.length,
    specFiles: walk.files.length,
    truncated:
      walk.truncated || unique.length > premises.length || Object.keys(scanTruncations).length > 0,
    premisesDropped: unique.length - premises.length,
    scanTruncations,
    collectorErrors,
  }
}
