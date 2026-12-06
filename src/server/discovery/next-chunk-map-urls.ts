/**
 * C20: Next.js client chunk-URL harvesting from runtimes, build manifests, and flight payloads (split out of
 * `nextjs-server-actions.ts`, which re-exports it). Pure and bounded by {@link DISCOVERY_PARSE_CEILINGS}.
 */
import { DISCOVERY_PARSE_CEILINGS } from '../run-safety-budgets.ts'

const CHUNK_LITERAL_RE =
  /["'`]((?:\/?_next\/)?static\/chunks\/[A-Za-z0-9_.~%@()[\]\/-]{1,240}\.m?js)\\?["'`]/g
const WEBPACK_CHUNK_TEMPLATE_MARKER = '"static/chunks/"'
const CHUNK_MAP_ENTRY_RE = /(?:^|[{,])\s*(?:"([^"\\]{1,128})"|(\d{1,12}))\s*:\s*"([^"\\]{1,128})"/g
const HEX_HASH_RE = /^[0-9a-f]{6,64}$/i
const {
  nextChunkMapUrlsPerBody: chunkUrlCeiling,
  nextChunkTemplateWindowChars: chunkTemplateWindow,
  nextChunkMapLiteralEntries: chunkMapEntryCeiling,
  nextChunkTemplateSepLookbehindChars: chunkSepLookbehind,
} = DISCOVERY_PARSE_CEILINGS

/** Structured truncation sink (`category`, `cap`, `observed` lower bound) — Phase-0 `noteTruncation`. */
export type ChunkMapTruncationSink = (category: string, cap: number, observed: number) => void

/** One chunk id->value object literal; `clipped` = entries seen past the registered per-literal ceiling (reported). */
function parseChunkMapLiteral(text: string): {
  readonly map: Map<string, string>
  readonly clipped: number
} {
  const map = new Map<string, string>()
  let clipped = 0
  CHUNK_MAP_ENTRY_RE.lastIndex = 0
  for (let m = CHUNK_MAP_ENTRY_RE.exec(text); m; m = CHUNK_MAP_ENTRY_RE.exec(text)) {
    const id = m[1] ?? m[2]!
    if (map.size < chunkMapEntryCeiling || map.has(id)) map.set(id, m[3]!)
    else clipped += 1
  }
  return { map, clipped }
}

/**
 * C20: every client chunk URL a Next.js runtime or build manifest can load, so Server Action references in lazily
 * loaded route chunks are not missed. Harvests (1) `static/chunks/*.js` literals (`__BUILD_MANIFEST`, turbopack chunk
 * lists, app-build manifests) and (2) the webpack runtime chunk-URL template `"static/chunks/"+(names[e]||e)+"."+hashes[e]+".js"`,
 * reconstructing one URL per chunk id from its id->hash (and optional id->name) object literals. Same-origin
 * `/_next/static/chunks/...` paths only; pure and bounded by {@link DISCOVERY_PARSE_CEILINGS}. Every ceiling hit is
 * reported to `onTruncate` (`next_chunk_map_urls` / `next_chunk_template_window` / `next_chunk_map_literal_entries`)
 * instead of being dropped silently.
 */
export function extractNextChunkMapUrls(
  code: string,
  onTruncate?: ChunkMapTruncationSink,
): string[] {
  if (!code || !code.includes('static/chunks/')) return []
  const out = new Set<string>()
  let full = false,
    oversizedTemplates = 0,
    widestTemplate = 0,
    widestLiteral = 0
  const add = (raw: string): void => {
    if (raw.includes('//') || raw.includes('..')) return
    const url = `/_next/${raw.replace(/^\/?(?:_next\/)?/, '')}`
    if (out.size < chunkUrlCeiling) out.add(url)
    else if (!out.has(url)) full = true
  }
  CHUNK_LITERAL_RE.lastIndex = 0
  for (let m = CHUNK_LITERAL_RE.exec(code); m && !full; m = CHUNK_LITERAL_RE.exec(code)) add(m[1]!)
  const marker = WEBPACK_CHUNK_TEMPLATE_MARKER
  for (let at = code.indexOf(marker); at >= 0 && !full; at = code.indexOf(marker, at + 1)) {
    const end = code.indexOf('".js"', at)
    if (end < 0) continue
    if (end - at > chunkTemplateWindow) {
      oversizedTemplates += 1
      widestTemplate = Math.max(widestTemplate, end - at)
      continue
    }
    const tmpl = code.slice(at + marker.length, end)
    const maps: Array<{ map: Map<string, string>; sep: string }> = []
    for (let i = tmpl.indexOf('{'); i >= 0; i = tmpl.indexOf('{', i + 1)) {
      const close = tmpl.indexOf('}', i)
      if (close < 0) break
      const { map, clipped } = parseChunkMapLiteral(tmpl.slice(i, close + 1))
      if (clipped > 0) widestLiteral = Math.max(widestLiteral, map.size + clipped)
      const sepWindow = tmpl.slice(Math.max(0, i - chunkSepLookbehind), i)
      if (map.size > 0)
        maps.push({ map, sep: /"([.-])"\s*\+\s*\(?\s*$/.exec(sepWindow)?.[1] ?? '.' })
      i = close
    }
    const hashes = [...maps]
      .reverse()
      .find(e => [...e.map.values()].every(v => HEX_HASH_RE.test(v)))
    if (!hashes) continue
    const names = maps.find(e => e !== hashes)?.map
    for (const [id, hash] of hashes.map) {
      const name = names?.get(id) ?? id
      if (/^[A-Za-z0-9_.~@()[\]\/-]{1,200}$/.test(name))
        add(`static/chunks/${name}${hashes.sep}${hash}.js`)
    }
  }
  if (full) onTruncate?.('next_chunk_map_urls', chunkUrlCeiling, chunkUrlCeiling + 1)
  if (oversizedTemplates > 0)
    onTruncate?.('next_chunk_template_window', chunkTemplateWindow, widestTemplate)
  if (widestLiteral > 0)
    onTruncate?.('next_chunk_map_literal_entries', chunkMapEntryCeiling, widestLiteral)
  return [...out]
}
