/**
 * Pure bounded HTML / YAML / JSON surface parsers shared by Phase-0 host synchronous callers and the
 * discovery untrusted-compute worker entry (`untrusted-task-worker-entry.ts`).
 */
const STATIC_ASSET_EXTENSIONS: ReadonlySet<string> = new Set([
  'css',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'webp',
  'ico',
  'woff',
  'woff2',
  'ttf',
  'eot',
  'mp4',
  'webm',
  'mp3',
  'zip',
  'tar',
  'gz',
  'pdf',
])

/** True when any `?`-delimited piece of `path` ends in a static-asset extension (`/a.css`, `/a.png?v=1`). */
function isStaticAssetPath(path: string): boolean {
  return path
    .toLowerCase()
    .split('?')
    .some(piece => {
      const dot = piece.lastIndexOf('.')
      return dot >= 0 && STATIC_ASSET_EXTENSIONS.has(piece.slice(dot + 1))
    })
}

/** Keeps SPA hash routes (`#/admin/users`, `#!/admin/users`); bare in-page anchors (`#section`) are still dropped. */
export function sanitizeSameOriginPath(raw: string, baseOrigin: string): string | null {
  const trimmed = raw.trim()
  const hashRoute = (h: string): boolean => h.startsWith('#/') || h.startsWith('#!/')
  if (
    !trimmed ||
    trimmed.startsWith('javascript:') ||
    trimmed.startsWith('mailto:') ||
    trimmed.startsWith('data:') ||
    (trimmed.startsWith('#') && !hashRoute(trimmed))
  ) {
    return null
  }
  try {
    const expectedOrigin = new URL(baseOrigin).origin
    const parsed = new URL(trimmed, baseOrigin)
    if (parsed.origin !== expectedOrigin) return null
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    const hash = hashRoute(parsed.hash) ? parsed.hash : ''
    if (/[\r\n\0\\]/.test(parsed.pathname + parsed.search + hash)) return null
    return parsed.pathname + parsed.search + hash
  } catch {
    return null
  }
}

export interface ExtractedHtmlSurface {
  links: string[]
  scripts: string[]
  forms: Array<{ action: string; method: string; inputs: string[]; enctype: string }>
  inputs: Array<{ name: string; id: string | null; type: string | null }>
}

const MAX_HTML_SCAN_BYTES = 512 * 1024

export function extractHtmlLinksAndScripts(html: string, origin: string): ExtractedHtmlSurface {
  const boundedHtml = html.length > MAX_HTML_SCAN_BYTES ? html.slice(0, MAX_HTML_SCAN_BYTES) : html
  const links = new Set<string>()
  const scripts = new Set<string>()
  const forms: Array<{ action: string; method: string; inputs: string[]; enctype: string }> = []
  const inputs: Array<{ name: string; id: string | null; type: string | null }> = []
  const seenInputs = new Set<string>()

  for (const m of boundedHtml.matchAll(
    /<a\b[^>]{0,1024}\bhref[ \t]{0,8}=[ \t]{0,8}["']([^"'\r\n]{1,1024})["']/gi,
  )) {
    const clean = sanitizeSameOriginPath(m[1] ?? '', origin)
    if (clean && !isStaticAssetPath(clean)) links.add(clean)
  }
  for (const m of boundedHtml.matchAll(
    /<script\b[^>]{0,1024}\bsrc[ \t]{0,8}=[ \t]{0,8}["']([^"'\r\n]{1,1024})["']/gi,
  )) {
    const clean = sanitizeSameOriginPath(m[1] ?? '', origin)
    if (clean) scripts.add(clean)
  }
  for (const m of boundedHtml.matchAll(/<form\b([^>]{0,1024})>([\s\S]{0,65536}?)<\/form>/gi)) {
    const attrs = m[1] ?? ''
    const inner = m[2] ?? ''
    const actionMatch = /\baction[ \t]{0,8}=[ \t]{0,8}["']([^"'\r\n]{1,1024})["']/i.exec(attrs)
    const methodMatch = /\bmethod[ \t]{0,8}=[ \t]{0,8}["']([a-zA-Z]{1,16})["']/i.exec(attrs)
    const enctypeMatch = /\benctype[ \t]{0,8}=[ \t]{0,8}["']([^"'\r\n]{1,128})["']/i.exec(attrs)
    const action = sanitizeSameOriginPath(actionMatch?.[1] ?? '/', origin) ?? '/'
    const method = (methodMatch?.[1] ?? 'GET').toUpperCase()
    const inputsInForm: string[] = []
    for (const im of inner.matchAll(
      /<(?:input|select|textarea)\b[^>]{0,512}\bname[ \t]{0,8}=[ \t]{0,8}["']([^"'\r\n]{1,128})["']/gi,
    )) {
      if (im[1]) inputsInForm.push(im[1])
    }
    forms.push({
      action,
      method,
      inputs: inputsInForm,
      enctype: (enctypeMatch?.[1] ?? 'application/x-www-form-urlencoded').toLowerCase(),
    })
  }
  for (const tm of boundedHtml.matchAll(/<(?:input|select|textarea)\b([^>]{0,512})>/gi)) {
    const attrs = tm[1] ?? ''
    const nameMatch =
      /\bname[ \t]{0,8}=[ \t]{0,8}(?:"([^"\r\n]{0,128})"|'([^'\r\n]{0,128})'|([^\s>]{1,128}))/i.exec(
        attrs,
      )
    const idMatch =
      /\bid[ \t]{0,8}=[ \t]{0,8}(?:"([^"\r\n]{0,128})"|'([^'\r\n]{0,128})'|([^\s>]{1,128}))/i.exec(
        attrs,
      )
    const typeMatch =
      /\btype[ \t]{0,8}=[ \t]{0,8}(?:"([^"\r\n]{0,64})"|'([^'\r\n]{0,64})'|([^\s>]{1,64}))/i.exec(
        attrs,
      )
    const name = (
      nameMatch?.[1] ??
      nameMatch?.[2] ??
      nameMatch?.[3] ??
      idMatch?.[1] ??
      idMatch?.[2] ??
      idMatch?.[3] ??
      ''
    ).trim()
    if (!name) continue
    const id = idMatch?.[1] ?? idMatch?.[2] ?? idMatch?.[3] ?? null
    const type = typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? null
    const key = `${name}|${id ?? ''}`
    if (seenInputs.has(key)) continue
    seenInputs.add(key)
    inputs.push({ name, id: id ? id.trim() : null, type: type ? type.toLowerCase() : null })
  }
  return { links: [...links], scripts: [...scripts], forms, inputs }
}

function stripYamlComment(line: string): string {
  let quote: string | null = null
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (quote) {
      if (ch === quote && line[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1] ?? ''))) return line.slice(0, i)
  }
  return line
}

function splitYamlKeyValue(text: string): { key: string; rest: string } | null {
  let quote: string | null = null
  let depth = 0
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (quote) {
      if (ch === quote && text[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '{' || ch === '[') depth += 1
    else if (ch === '}' || ch === ']') depth -= 1
    else if (ch === ':' && depth === 0 && (i + 1 >= text.length || /\s/.test(text[i + 1] ?? ''))) {
      const rawKey = text.slice(0, i).trim()
      const key = rawKey.replace(/^['"]|['"]$/g, '')
      if (!key) return null
      return { key, rest: text.slice(i + 1).trim() }
    }
  }
  return null
}

function parseYamlScalar(raw: string): unknown {
  const text = raw.trim()
  if (!text) return null
  if (
    (text.startsWith('"') && text.endsWith('"')) ||
    (text.startsWith("'") && text.endsWith("'"))
  ) {
    return text.slice(1, -1)
  }
  if (/^(?:true|false)$/i.test(text)) return text.toLowerCase() === 'true'
  if (/^(?:null|~)$/i.test(text)) return null
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return Number(text)
  if (
    (text.startsWith('{') && text.endsWith('}')) ||
    (text.startsWith('[') && text.endsWith(']'))
  ) {
    try {
      return JSON.parse(text)
    } catch {
      return text
    }
  }
  return text
}

/** Bounded YAML parser for mapping/sequence documents (OpenAPI, route maps). Not a full YAML engine. */
export function parseYamlLikeDocument(text: string): unknown {
  interface Line {
    indent: number
    text: string
    raw: string
  }
  const lines: Line[] = []
  for (const rawLine of text.replace(/\r\n?/g, '\n').split('\n')) {
    if (lines.length > 6000) break
    const stripped = stripYamlComment(rawLine)
    const body = stripped.trimEnd()
    const trimmed = body.trim()
    if (!trimmed || trimmed === '---' || trimmed === '...') continue
    const indent = body.length - body.trimStart().length
    lines.push({ indent, text: trimmed, raw: body })
  }
  if (lines.length === 0) return null
  let index = 0
  const blockScalar = (indent: number): string => {
    const parts: string[] = []
    while (index < lines.length && lines[index]!.indent > indent) {
      parts.push(lines[index]!.text)
      index += 1
    }
    return parts.join('\n')
  }
  const parseNode = (indent: number): unknown => {
    const first = lines[index]
    if (!first) return null
    return first.text === '-' || first.text.startsWith('- ')
      ? parseSequence(indent)
      : parseMapping(indent)
  }
  const parseSequence = (indent: number): unknown[] => {
    const out: unknown[] = []
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) {
        index += 1
        continue
      }
      if (!(line.text === '-' || line.text.startsWith('- '))) break
      const afterDash = line.text.slice(1)
      if (!afterDash.trim()) {
        index += 1
        const next = lines[index]
        out.push(next && next.indent > indent ? parseNode(next.indent) : null)
        continue
      }
      if (splitYamlKeyValue(afterDash.trim())) {
        const dashes = /^(\s*)-(\s*)/.exec(line.raw)
        const childIndent = (dashes?.[1]?.length ?? indent) + 1 + (dashes?.[2]?.length ?? 1)
        lines[index] = {
          indent: childIndent,
          text: afterDash.trim(),
          raw: ' '.repeat(childIndent) + afterDash.trim(),
        }
        out.push(parseMapping(childIndent))
        continue
      }
      out.push(parseYamlScalar(afterDash))
      index += 1
    }
    return out
  }
  const parseMapping = (indent: number): Record<string, unknown> => {
    const out: Record<string, unknown> = {}
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) {
        index += 1
        continue
      }
      if (line.text === '-' || line.text.startsWith('- ')) break
      const kv = splitYamlKeyValue(line.text)
      if (!kv) {
        index += 1
        continue
      }
      index += 1
      if (kv.rest) {
        if (/^[|>][+-]?$/.test(kv.rest)) {
          out[kv.key] = blockScalar(indent)
          continue
        }
        out[kv.key] = parseYamlScalar(kv.rest)
        continue
      }
      const next = lines[index]
      out[kv.key] = next && next.indent > indent ? parseNode(next.indent) : null
    }
    return out
  }
  return parseNode(lines[0]!.indent)
}

/** Parse a JSON or YAML document body into an object (null when neither parses). */
export function parseJsonOrYaml(rawBody: string): unknown {
  const text = rawBody.replace(/^\uFEFF/, '').trim()
  if (!text) return null
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      return JSON.parse(text) as unknown
    } catch {
      /* fall through to YAML */
    }
  }
  const parsed = parseYamlLikeDocument(text)
  if (parsed !== null && typeof parsed === 'object') return parsed
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}
