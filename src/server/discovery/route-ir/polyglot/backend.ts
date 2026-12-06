/**
 * Polyglot parser backend for the `RouteGuardIR` pass (Council 9, Wave 2B).
 *
 * Zero native addons, zero npm installs: a single-pass O(N) lexer (strings, comments, raw / triple-quoted literals,
 * Ruby symbols, PHP variables, Rust lifetimes) plus a bracket-matching table gives every extractor structured
 * tokens and scopes with no keyword regexes. `PolyglotWasmManifest` pins optional vendored tree-sitter `.wasm`
 * grammar blobs by SHA-256: a configured blob that is missing or whose digest differs is refused (fail-closed,
 * the backend is never built), and a verified blob is only ever handed to an injected pure-WASM `instantiate`.
 */
import { createHash } from 'node:crypto'
import type { RouteIRFramework, RouteIRParamSlot } from '../types.ts'

export type PolyglotLanguage = 'python' | 'go' | 'java' | 'ruby' | 'php' | 'rust'
export type PolyTokKind = 'id' | 'str' | 'num' | 'sym' | 'punct'
/** `text` is the decoded body for `str`, the bare name for `sym`. `first` = first token on its source line. */
export interface PolyToken { readonly kind: PolyTokKind; readonly text: string; readonly line: number; readonly indent: number; readonly first: boolean }
/** `close[i]` = index of the bracket closing an opening `(` / `[` / `{` at `i`, else -1. */
export interface TokenStream { readonly language: PolyglotLanguage; readonly toks: readonly PolyToken[]; readonly close: Int32Array }
export interface Span { readonly s: number; readonly e: number }

export interface PolyglotGrammarPin { readonly language: PolyglotLanguage; readonly file: string; readonly sha256: string }
export interface PolyglotWasmManifest { readonly version: 1; readonly grammars: readonly PolyglotGrammarPin[] }
/**
 * `readGrammar` reads a pinned blob (repo-vendored path) and is required whenever the manifest pins a grammar;
 * `instantiate` is the pure-WASM runtime hook (e.g. `web-tree-sitter`) and only ever receives digest-verified bytes.
 */
export interface PolyglotBackendOptions {
  readonly manifest?: PolyglotWasmManifest; readonly readGrammar?: (file: string) => Uint8Array
  readonly instantiate?: (language: PolyglotLanguage, wasm: Uint8Array) => (source: string) => TokenStream
}
/** `verifiedGrammars`: language -> verified SHA-256 of its pinned grammar (empty for the built-in lexical backend). */
export interface PolyglotParserBackend {
  readonly id: 'lexical' | 'wasm'; readonly verifiedGrammars: ReadonlyMap<PolyglotLanguage, string>; tokenize(language: PolyglotLanguage, source: string): TokenStream
}

/** Polyglot fact contract shared by the extractors and the cross-file linker in `../index.ts`. */
export type PolyFramework = Extract<
  RouteIRFramework,
  'fastapi' | 'django' | 'flask' | 'gin' | 'chi' | 'echo' | 'net-http' | 'spring' | 'jaxrs' | 'rails' | 'laravel' | 'axum' | 'actix'
>
/** Cross-file reference: `module` is a dotted / `::` / slash path hint matched against the declaring file path. */
export interface PolyRef { readonly name: string; readonly module?: string; readonly member?: string }
export interface PolyUnit {
  readonly name: string; readonly framework: PolyFramework; readonly prefix: string; readonly guards: readonly string[]; readonly root: boolean
  /** File-local handle on a unit declared elsewhere (`from . import bp`): its routes / mounts merge into the target. */
  readonly alias?: PolyRef
}
export interface PolyRoute {
  /** Owning router unit (file-local name), or null when `path` is already absolute (`mountChain` then applies). */
  readonly unit: string | null; readonly framework: PolyFramework; readonly method: string; readonly path: string; readonly line: number
  readonly guards: readonly string[]; readonly slots: readonly RouteIRParamSlot[]; readonly proven: boolean
  readonly mountChain?: readonly string[]; readonly handler?: PolyRef
}
export interface PolyMount {
  readonly parent: string; readonly child: PolyRef; readonly prefix: string; readonly guards: readonly string[]; readonly proven: boolean
  /** Mount prefix replaces the child's own prefix (Flask `register_blueprint(url_prefix=)`). */
  readonly overridePrefix?: boolean
  /** Speculative edge (router passed to an arbitrary call): unresolved is not a diagnostic. */
  readonly optional?: boolean
}
export interface PolyScopedGuard { readonly guard: string; readonly only?: readonly string[]; readonly except?: readonly string[]; readonly skip?: boolean }
/** Controller / view / handler symbol whose guards apply to every route bound to it (inherited through `parents`). */
export interface PolyHandler {
  readonly name: string; readonly parents: readonly string[]; readonly guards: readonly PolyScopedGuard[]
  /** Member (action method) -> 1-based declaration line. */
  readonly members?: Readonly<Record<string, number>>
}
export interface PolyFileFacts { readonly units: PolyUnit[]; readonly routes: PolyRoute[]; readonly mounts: PolyMount[]; readonly handlers: PolyHandler[]; readonly rootRefs: PolyRef[] }
export type PolyExtractor = (file: string, stream: TokenStream) => PolyFileFacts
export const emptyFacts = (): PolyFileFacts => ({ units: [], routes: [], mounts: [], handlers: [], rootRefs: [] })

const EXT_LANGUAGE: ReadonlyMap<string, PolyglotLanguage> = new Map([['py', 'python'], ['go', 'go'], ['java', 'java'], ['rb', 'ruby'], ['php', 'php'], ['rs', 'rust']])
export const polyglotLanguageOf = (path: string): PolyglotLanguage | null => EXT_LANGUAGE.get(path.slice(path.lastIndexOf('.') + 1)) ?? null

const isIdStart = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c > 127
const isIdChar = (c: number): boolean => isIdStart(c) || (c >= 48 && c <= 57)
const TWO_CHAR_PUNCT: ReadonlySet<string> = new Set(['::', '->', '=>', '==', '!=', '<=', '>=', ':=', '&&', '||', '**', '..'])

/** One-pass lexer: every branch advances `i`, so the scan is O(N) in source length. */
function lex(language: PolyglotLanguage, src: string): TokenStream {
  const toks: PolyToken[] = [], opens: number[] = [], pairs: Array<[number, number]> = []
  const hashComments = language === 'python' || language === 'ruby' || language === 'php', slashComments = language !== 'python' && language !== 'ruby'
  let i = 0, line = 1, lineStart = 0, lineHasTok = false, indent = 0
  const push = (kind: PolyTokKind, text: string, at: number, atLine: number, atLineStart = lineStart): void => {
    if (!lineHasTok) indent = at - atLineStart
    toks.push({ kind, text, line: atLine, indent, first: !lineHasTok })
    lineHasTok = true
  }
  const skipTo = (end: string): void => {
    for (const j = src.indexOf(end, i), stop = j < 0 ? src.length : j + end.length; i < stop; i++) if (src.charCodeAt(i) === 10) { line++; lineStart = i + 1 }
  }
  const readString = (at: number, quote: string, raw: boolean, hashes: number): void => {
    const startLine = line, startLineStart = lineStart, terminator = quote + '#'.repeat(hashes)
    let text = ''
    while (i < src.length && !src.startsWith(terminator, i)) {
      const ch = src[i]!
      if (ch === '\n') { line++; lineStart = i + 1 }
      // PHP / Ruby single quotes escape only `\\` and the quote itself; raw literals escape nothing.
      const literalOnly = quote === "'" && (language === 'php' || language === 'ruby') && src[i + 1] !== '\\' && src[i + 1] !== "'"
      if (ch === '\\' && !raw && !literalOnly && i + 1 < src.length) { i++; if (src[i] === '\n') { line++; lineStart = i + 1 } text += src[i]; i++; continue }
      text += ch; i++
    }
    i += terminator.length
    push('str', text, at, startLine, startLineStart)
  }
  while (i < src.length) {
    const c = src.charCodeAt(i), ch = src[i]!, next = src[i + 1] ?? ''
    if (c === 10) { line++; i++; lineStart = i; lineHasTok = false; continue }
    if (c === 32 || c === 9 || c === 13 || c === 12) { i++; continue }
    if ((hashComments && ch === '#' && !(language === 'php' && next === '[')) || (slashComments && ch === '/' && next === '/')) { const j = src.indexOf('\n', i); i = j < 0 ? src.length : j; continue }
    if (slashComments && ch === '/' && next === '*') { i += 2; skipTo('*/'); continue }
    if (language === 'ruby' && !lineHasTok && src.startsWith('=begin', i)) { skipTo('\n=end'); continue }
    const at = i
    if (isIdStart(c) || (language === 'php' && ch === '$' && isIdStart(src.charCodeAt(i + 1)))) {
      i++
      while (i < src.length && isIdChar(src.charCodeAt(i))) i++
      const word = src.slice(at, i), q = src[i]
      if (language === 'ruby' && (q === '!' || q === '?') && src[i + 1] !== '=') { i++; push('id', src.slice(at, i), at, line); continue }
      const prefixChars = language === 'python' ? 'rbfuRBFU' : language === 'rust' ? 'rb' : ''
      const strPrefix = prefixChars !== '' && word.length <= 2 && [...word].every(w => prefixChars.includes(w))
      let hashes = 0
      while (strPrefix && language === 'rust' && src[i + hashes] === '#') hashes++
      if (strPrefix && (src[i + hashes] === '"' || (language === 'python' && q === "'"))) {
        const triple = language === 'python' && src.startsWith(q!.repeat(3), i)
        i += hashes + (triple ? 3 : 1)
        readString(at, triple ? q!.repeat(3) : src[i - 1]!, word.toLowerCase().includes('r'), hashes)
        continue
      }
      push('id', word, at, line)
      continue
    }
    if (c >= 48 && c <= 57) { i++; while (i < src.length && (isIdChar(src.charCodeAt(i)) || (src[i] === '.' && src.charCodeAt(i + 1) >= 48 && src.charCodeAt(i + 1) <= 57))) i++; push('num', src.slice(at, i), at, line); continue }
    if (ch === '"' || ch === '`' || (ch === "'" && language !== 'rust')) {
      const triple = language === 'python' && src.startsWith(ch.repeat(3), i)
      i += triple ? 3 : 1
      readString(at, triple ? ch.repeat(3) : ch, ch === '`', 0)
      continue
    }
    if (ch === "'") {
      if (next === '\\' || src[i + 2] === "'") { i++; readString(at, "'", false, 0); continue }
      i++; while (i < src.length && isIdChar(src.charCodeAt(i))) i++
      continue
    }
    if (language === 'ruby' && ch === ':' && isIdStart(src.charCodeAt(i + 1)) && !(at > 0 && (isIdChar(src.charCodeAt(at - 1)) || src[at - 1] === ':'))) {
      i++; while (i < src.length && isIdChar(src.charCodeAt(i))) i++
      push('sym', src.slice(at + 1, src[i] === '!' || src[i] === '?' ? ++i : i), at, line)
      continue
    }
    const punct = TWO_CHAR_PUNCT.has(ch + next) ? ch + next : ch
    i += punct.length
    if (ch === '(' || ch === '[' || ch === '{') opens.push(toks.length)
    else if ((ch === ')' || ch === ']' || ch === '}') && opens.length > 0) pairs.push([opens.pop()!, toks.length])
    push('punct', punct, at, line)
  }
  const close = new Int32Array(toks.length).fill(-1)
  for (const [o, cl] of pairs) close[o] = cl
  return { language, toks, close }
}

function verifyGrammar(pin: PolyglotGrammarPin, read: PolyglotBackendOptions['readGrammar']): Uint8Array {
  const expected = pin.sha256.toLowerCase()
  if (expected.length !== 64 || [...expected].some(ch => !'0123456789abcdef'.includes(ch))) throw new Error(`polyglot grammar ${pin.language}: manifest sha256 is not a 64-char hex digest`)
  if (!read) throw new Error(`polyglot grammar ${pin.language}: manifest pins a blob but no readGrammar was configured`)
  const bytes = ((): Uint8Array => { try { return read(pin.file) } catch { throw new Error(`polyglot grammar ${pin.language}: pinned blob is unreadable`) } })()
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== expected) throw new Error(`polyglot grammar ${pin.language}: sha256 mismatch (expected ${expected.slice(0, 12)}…, got ${actual.slice(0, 12)}…); refusing to load`)
  return bytes
}

/** Build the parser backend. Throws (fail-closed) on any pinned grammar that is unreadable or digest-mismatched. */
export function createPolyglotBackend(options: PolyglotBackendOptions = {}): PolyglotParserBackend {
  const verified = new Map<PolyglotLanguage, string>(), wasm = new Map<PolyglotLanguage, (source: string) => TokenStream>()
  for (const pin of options.manifest?.grammars ?? []) {
    const bytes = verifyGrammar(pin, options.readGrammar)
    verified.set(pin.language, pin.sha256.toLowerCase())
    if (options.instantiate) wasm.set(pin.language, options.instantiate(pin.language, bytes))
  }
  return { id: wasm.size > 0 ? 'wasm' : 'lexical', verifiedGrammars: verified, tokenize: (language, source) => (wasm.get(language) ?? (src => lex(language, src)))(source) }
}

/** Bracket matching the opener at `i`, or -1 (unbalanced / not an opener). Never a backward index. */
export const matchOf = (s: TokenStream, i: number): number => ((s.close[i] ?? -1) > i ? s.close[i]! : -1)
/** Index just past the bracket closing the opener at `i`; `i + 1` when unbalanced, so scans always move forward. */
export const afterClose = (s: TokenStream, i: number): number => (matchOf(s, i) > i ? matchOf(s, i) + 1 : i + 1)

/** Top-level comma-separated argument spans inside the bracket opened at `open`. */
export function argSpans(s: TokenStream, open: number): Span[] {
  const end = matchOf(s, open), out: Span[] = []
  let start = open + 1
  for (let i = open + 1; i < end; i++) {
    if (matchOf(s, i) > i) i = matchOf(s, i)
    else if (s.toks[i]!.kind === 'punct' && s.toks[i]!.text === ',') { if (i > start) out.push({ s: start, e: i }); start = i + 1 }
  }
  if (end > start) out.push({ s: start, e: end })
  return out
}

/** `key=value` (Python), `key: value` (Ruby / PHP named / Rust), `'key' => value` (PHP arrays). */
export function keyedArg(s: TokenStream, a: Span): { key: string | null; value: Span } {
  const k = s.toks[a.s], sep = s.toks[a.s + 1]
  if (k && sep && (k.kind === 'id' || k.kind === 'str') && sep.kind === 'punct' && (sep.text === '=' || sep.text === ':' || sep.text === '=>')) return { key: k.text, value: { s: a.s + 2, e: a.e } }
  return { key: null, value: a }
}

/** The string literal (or Ruby symbol) a span consists of, else null. */
export const strOf = (s: TokenStream, a: Span): string | null => (a.e - a.s === 1 && (s.toks[a.s]?.kind === 'str' || s.toks[a.s]?.kind === 'sym') ? s.toks[a.s]!.text : null)

/** Every string / symbol literal in a span (list literals, single values). */
export const literalsIn = (s: TokenStream, a: Span): string[] => s.toks.slice(a.s, a.e).filter(t => t.kind === 'str' || t.kind === 'sym').map(t => t.text)

/** Source-ish text of a span (`users.router`, `web::get`, `Depends(auth)`), tokens joined without spaces. */
export const textOf = (s: TokenStream, a: Span): string => s.toks.slice(a.s, a.e).map(t => (t.kind === 'str' ? JSON.stringify(t.text) : t.kind === 'sym' ? `:${t.text}` : t.text)).join('')

/** `{id}`, `{id:int}`, `{*rest}`, `{p...}`, `<int:id>`, `:id`, `*path`, `(?P<id>..)` -> `:id` / `:rest*`; anchors stripped. */
export function normalizePolyPath(raw: string): string {
  const body = raw.startsWith('^') ? raw.slice(1) : raw
  const segs: string[] = []
  for (const seg of (body.endsWith('$') ? body.slice(0, -1) : body).split('/')) {
    if (!seg) continue
    if (seg.startsWith(':') || (seg.startsWith('*') && seg.length > 1)) { segs.push(seg.startsWith('*') ? `:${seg.slice(1)}*` : seg); continue }
    let out = ''
    for (let i = 0; i < seg.length; i++) {
      const open = seg[i]!
      const groupName = seg.startsWith('(?P<', i)
      const closeCh = groupName ? '>' : open === '{' ? '}' : open === '<' ? '>' : ''
      const end = closeCh ? seg.indexOf(closeCh, i + 1) : -1
      if (end < 0) { out += open; continue }
      const inner = seg.slice(groupName ? i + 4 : i + 1, end)
      const colon = inner.indexOf(':')
      const [conv, rawName] = open === '<' && !groupName ? (colon < 0 ? ['', inner] : [inner.slice(0, colon), inner.slice(colon + 1)]) : (colon < 0 ? ['', inner] : [inner.slice(colon + 1), inner.slice(0, colon)])
      const name = rawName.replace('...', '').replace('?', '').replace('*', '')
      const wild = rawName.startsWith('*') || rawName.endsWith('...') || conv === 'path' || conv === '.*' || conv === '.+'
      out += `:${name}${wild ? '*' : ''}`
      if (groupName) { let depth = 1, j = end + 1; for (; j < seg.length && depth > 0; j++) depth += seg[j] === '(' ? 1 : seg[j] === ')' ? -1 : 0; i = j - 1 } else i = end
    }
    segs.push(out)
  }
  return `/${segs.join('/')}`
}
