// Zero-dependency codec for the TanStack Start server-function wire format (seroval JSON nodes).
//
// Kovo's Web-RPC is the same `/_serverFn/<id>` transport the web UI uses. Requests carry a seroval
// `toJSON` envelope (`{ t, f, m }`) and responses carry a seroval cross-JSON node tree. The CLI only
// ever sends plain JSON data (objects, arrays, strings, numbers, booleans, null/undefined), and only
// needs to decode the plain-data subset Kovo's RPC handlers return (plus Date/Map/Set/Error and
// back-references). Anything else fails closed with a clear error instead of guessing.

import { createHash } from 'node:crypto'

/** seroval node type tags (SerovalNodeType). */
const T = Object.freeze({
  Number: 0,
  String: 1,
  Constant: 2,
  BigInt: 3,
  IndexedValue: 4,
  Date: 5,
  RegExp: 6,
  Set: 7,
  Map: 8,
  Array: 9,
  Object: 10,
  NullConstructor: 11,
  Promise: 12,
  Error: 13,
  AggregateError: 14,
})

/** seroval constants (SerovalConstant). */
const CONSTANT = Object.freeze({ null: 0, undefined: 1, true: 2, false: 3, negZero: 4, inf: 5, negInf: 6, nan: 7 })
const CONSTANT_VALUE = new Map([
  [0, null], [1, undefined], [2, true], [3, false], [4, -0], [5, Infinity], [6, -Infinity], [7, Number.NaN],
])
const ERROR_CONSTRUCTORS = [Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError]

/** All seroval features enabled (matches `toJSONAsync` default). */
const ALL_FEATURES = 127
const MAX_DEPTH = 1000

const ESCAPES = new Map([
  ['"', '\\"'], ['\\', '\\\\'], ['\n', '\\n'], ['\r', '\\r'], ['\b', '\\b'], ['\t', '\\t'], ['\f', '\\f'],
  ['<', '\\x3C'], ['\u2028', '\\u2028'], ['\u2029', '\\u2029'],
])
const NEEDS_ESCAPE = /["\\\n\r\b\t\f<\u2028\u2029]/g
const UNESCAPES = new Map([...ESCAPES].map(([raw, escaped]) => [escaped, raw]))
const ESCAPE_SEQUENCE = /\\\\|\\"|\\n|\\r|\\b|\\t|\\f|\\x3C|\\u2028|\\u2029/g

/** Encode a JS string exactly as seroval's `serializeString` does (decode-equivalent). */
export function encodeString(value) {
  return String(value).replace(NEEDS_ESCAPE, ch => ESCAPES.get(ch) ?? ch)
}

/** Inverse of `encodeString` / seroval `deserializeString`. */
export function decodeString(value) {
  const str = String(value)
  if (!str.includes('\\')) return str
  return str.replace(ESCAPE_SEQUENCE, seq => UNESCAPES.get(seq) ?? seq)
}

/**
 * Encode plain JSON-like data as a seroval `toJSON` envelope accepted by `fromJSON` on the server.
 * Rejects cycles and non-plain values (functions, symbols, class instances) loudly.
 */
export function encodePayload(value) {
  let nextId = 0
  const seen = new Set()
  const encode = (input, depth) => {
    if (depth > MAX_DEPTH) throw new Error('RPC payload is nested too deeply.')
    if (input === null) return { t: T.Constant, s: CONSTANT.null }
    switch (typeof input) {
      case 'undefined': return { t: T.Constant, s: CONSTANT.undefined }
      case 'boolean': return { t: T.Constant, s: input ? CONSTANT.true : CONSTANT.false }
      case 'string': return { t: T.String, s: encodeString(input) }
      case 'number':
        if (Number.isNaN(input)) return { t: T.Constant, s: CONSTANT.nan }
        if (input === Infinity) return { t: T.Constant, s: CONSTANT.inf }
        if (input === -Infinity) return { t: T.Constant, s: CONSTANT.negInf }
        if (Object.is(input, -0)) return { t: T.Constant, s: CONSTANT.negZero }
        return { t: T.Number, s: input }
      case 'object': break
      default: throw new TypeError(`RPC payload cannot encode a ${typeof input} value.`)
    }
    if (seen.has(input)) throw new TypeError('RPC payload cannot contain cycles or shared references.')
    seen.add(input)
    try {
      if (Array.isArray(input)) {
        const id = nextId++
        return { t: T.Array, i: id, a: Array.from(input, item => encode(item, depth + 1)), o: 0 }
      }
      const proto = Object.getPrototypeOf(input)
      if (proto !== Object.prototype && proto !== null) {
        throw new TypeError('RPC payload only supports plain objects and arrays.')
      }
      const id = nextId++
      const keys = Object.keys(input)
      return {
        t: T.Object,
        i: id,
        p: { k: keys.map(encodeString), v: keys.map(key => encode(input[key], depth + 1)) },
        o: 0,
      }
    } finally {
      seen.delete(input)
    }
  }
  return { t: encode(value, 0), f: ALL_FEATURES, m: [] }
}

/** Decode a seroval (cross-)JSON node tree produced by the server into plain JS values. */
export function decodeNode(root) {
  const refs = new Map()
  const assign = (id, value) => {
    if (id !== undefined) refs.set(id, value)
    return value
  }
  const decodeProps = (props, target, depth) => {
    if (!props) return target
    const keys = props.k ?? []
    const vals = props.v ?? []
    if (!Array.isArray(keys) || !Array.isArray(vals)) throw new Error('Malformed RPC response (object properties).')
    for (let i = 0; i < keys.length; i += 1) {
      const rawKey = keys[i]
      const key = typeof rawKey === 'string' ? decodeString(rawKey) : decode(rawKey, depth)
      if (typeof key !== 'string') continue
      if (key === '__proto__') {
        Object.defineProperty(target, key, { value: decode(vals[i], depth), enumerable: true, writable: true, configurable: true })
      } else {
        target[key] = decode(vals[i], depth)
      }
    }
    return target
  }
  const decode = (node, depth) => {
    if (depth > MAX_DEPTH) throw new Error('RPC response is nested too deeply.')
    if (node === null || typeof node !== 'object') throw new Error('Malformed RPC response node.')
    depth += 1
    switch (node.t) {
      case T.Number: return Number(node.s)
      case T.String: return decodeString(node.s)
      case T.Constant:
        if (!CONSTANT_VALUE.has(node.s)) throw new Error('Malformed RPC response (unknown constant).')
        return CONSTANT_VALUE.get(node.s)
      case T.BigInt: return BigInt(String(node.s))
      case T.IndexedValue:
        if (!refs.has(node.i)) throw new Error('Malformed RPC response (dangling reference).')
        return refs.get(node.i)
      case T.Date: return assign(node.i, new Date(node.s))
      case T.Array: {
        if (!Array.isArray(node.a)) throw new Error('Malformed RPC response (array).')
        const out = assign(node.i, new Array(node.a.length))
        for (let i = 0; i < node.a.length; i += 1) {
          if (node.a[i]) out[i] = decode(node.a[i], depth)
        }
        return out
      }
      case T.Object:
      case T.NullConstructor: {
        const out = assign(node.i, node.t === T.Object ? {} : Object.create(null))
        return decodeProps(node.p, out, depth)
      }
      case T.Set: {
        const out = assign(node.i, new Set())
        for (const item of node.a ?? []) out.add(decode(item, depth))
        return out
      }
      case T.Map: {
        const out = assign(node.i, new Map())
        const keys = node.e?.k ?? []
        const vals = node.e?.v ?? []
        for (let i = 0; i < keys.length; i += 1) out.set(decode(keys[i], depth), decode(vals[i], depth))
        return out
      }
      case T.Error:
      case T.AggregateError: {
        const Ctor = node.t === T.Error ? (ERROR_CONSTRUCTORS[node.s] ?? Error) : Error
        const err = assign(node.i, new Ctor(decodeString(node.m ?? '')))
        const extra = decodeProps(node.p, {}, depth)
        for (const [key, value] of Object.entries(extra)) {
          if (key !== 'stack') Object.defineProperty(err, key, { value, enumerable: true, writable: true, configurable: true })
        }
        return err
      }
      case T.Promise: {
        const value = decode(node.f, depth)
        return assign(node.i, node.s ? value : Object.assign(new Error('RPC promise rejected.'), { cause: value }))
      }
      default:
        throw new Error(`Unsupported RPC response node type ${String(node.t)}; upgrade @kovo-sh/cli to match the server.`)
    }
  }
  return decode(root, 0)
}

/** Decode a seroval `toJSON` envelope (`{ t, f, m }`) — used by tests and request round-trips. */
export function decodePayload(envelope) {
  if (!envelope || typeof envelope !== 'object' || !('t' in envelope)) throw new Error('Malformed RPC payload envelope.')
  return decodeNode(envelope.t)
}

/** Source modules that define Kovo's `createServerFn` handlers (repo-relative, as hashed by the compiler). */
export const SERVER_FN_MODULES = Object.freeze({
  workspaceData: 'src/actions.ts',
  projectData: 'src/actions.ts',
  createProject: 'src/actions.ts',
  addProjectAsset: 'src/actions.ts',
  runData: 'src/actions.ts',
  runShellData: 'src/actions.ts',
  createRun: 'src/actions.ts',
  commandRun: 'src/actions.ts',
  downloadReportMarkdown: 'src/actions.ts',
  exportSarifAction: 'src/actions.ts',
})

/** HTTP method each server function is registered with (`createServerFn({ method })`). */
export const SERVER_FN_METHODS = Object.freeze({
  workspaceData: 'GET',
  projectData: 'GET',
  createProject: 'POST',
  addProjectAsset: 'POST',
  runData: 'GET',
  runShellData: 'GET',
  createRun: 'POST',
  commandRun: 'POST',
  downloadReportMarkdown: 'GET',
  exportSarifAction: 'GET',
})

/**
 * Production server-function id: TanStack Start hashes `<repo-relative file>--<var>_createServerFn_handler`
 * with SHA-256 (see `start-compiler/compiler.js#generateFunctionId`).
 */
export function serverFnId(name, module = SERVER_FN_MODULES[name]) {
  if (!module) throw new Error(`Unknown Kovo server function: ${name}`)
  return createHash('sha256').update(`${module}--${name}_createServerFn_handler`).digest('hex')
}
