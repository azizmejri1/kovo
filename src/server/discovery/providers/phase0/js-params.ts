/**
 * Same-origin JS bundle harvesting of request shapes: fetch/axios request params, config-held
 * route bindings, tRPC procedures, and XML hint tags.
 */
import { phase0Host } from './host.ts'
import {
  MAX_PHASE0_JS_SCAN_BYTES,
  isSafeParamName,
  sliceBalancedCall,
  type JsRequestParam,
  type JsRequestSpec,
  type RouteMapParamBinding,
  type TrpcProcedure,
} from './js-harvest.ts'

/** Pull XML element names out of an error/echo response (e.g. "expected &lt;lookup&gt;&lt;name&gt;"). */
export function extractXmlHintTags(body: string): string[] {
  const { XML_HINT_NOISE_TAG_RE } = phase0Host()
  const decoded = body
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/&apos;/g, "'")
  const expectedIdx = decoded.search(/\b(?:expected|required|missing|invalid)\b/i)
  const scope =
    expectedIdx >= 0 ? decoded.slice(expectedIdx, expectedIdx + 512) : decoded.slice(0, 512)
  const tags: string[] = []
  for (const m of scope.matchAll(/<\s*\/?\s*([A-Za-z_][A-Za-z0-9_.-]{0,31})\b[^>]*>/g)) {
    const tag = m[1]
    if (!tag) continue
    if (XML_HINT_NOISE_TAG_RE.test(tag)) continue
    if (!tags.includes(tag)) tags.push(tag)
  }
  return tags
}

export function harvestJsRequestParams(rawCode: string): JsRequestSpec[] {
  const { JS_RESERVED_BODY_KEYS, capJsRequestParams } = phase0Host()
  const code =
    rawCode.length > MAX_PHASE0_JS_SCAN_BYTES ? rawCode.slice(0, MAX_PHASE0_JS_SCAN_BYTES) : rawCode
  const out: JsRequestSpec[] = []
  const seen = new Set<string>()
  const pushSpec = (method: string, rawPath: string, params: JsRequestParam[]) => {
    const path = rawPath.trim()
    if (
      !path.startsWith('/') ||
      path.startsWith('//') ||
      path.length > 200 ||
      /[\r\n\0\\]/.test(path)
    )
      return
    const cleanPath = path.split('?')[0] ?? path
    const deduped: JsRequestParam[] = []
    const keys = new Set<string>()
    for (const p of params) {
      if (!p.name || !isSafeParamName(p.name)) continue
      const key = `${p.name}|${p.location}`
      if (keys.has(key)) continue
      keys.add(key)
      deduped.push(p)
    }
    // Preserve query parameters that were already present in the URL literal.
    const qIdx = path.indexOf('?')
    if (qIdx >= 0) {
      try {
        for (const name of new URL(path, 'http://kovo.invalid').searchParams.keys()) {
          if (!isSafeParamName(name)) continue
          const key = `${name}|query`
          if (keys.has(key)) continue
          keys.add(key)
          deduped.push({ name, location: 'query' })
        }
      } catch {
        /* ignore malformed query */
      }
    }
    const methodUpper = method.toUpperCase()
    const key = `${methodUpper} ${cleanPath}`
    if (seen.has(`${key}|${JSON.stringify(deduped)}`)) return
    seen.add(`${key}|${JSON.stringify(deduped)}`)
    if (out.length < 160)
      out.push({ method: methodUpper, path: cleanPath, params: capJsRequestParams(deduped) })
  }

  /**
   * Dotted paths for keys in a JS object literal (`{ filter: { name } }` -> filter, filter.name).
   * Bounded to `maxDepth` and only used to name request parameters, never to execute code.
   */
  const objectLiteralPaths = (source: string, maxDepth = 2): string[] => {
    const out: string[] = []
    const skipValue = (i: number): number => {
      let depth = 0
      while (i < source.length) {
        const ch = source[i]
        if (ch === '"' || ch === "'" || ch === '`') {
          const q = ch
          i += 1
          while (i < source.length && source[i] !== q) i += source[i] === '\\' ? 2 : 1
        } else if (ch === '{' || ch === '[' || ch === '(') depth += 1
        else if (ch === '}' || ch === ']' || ch === ')') {
          if (depth === 0) return i
          depth -= 1
        } else if ((ch === ',' || ch === '\n') && depth === 0) return i
        i += 1
      }
      return i
    }
    const parseObject = (start: number, prefix: string, depth: number): number => {
      let i = start + 1
      while (i < source.length) {
        while (i < source.length && /[\s,]/.test(source[i])) i += 1
        if (i >= source.length || source[i] === '}') return i + 1
        const keyMatch = /^[A-Za-z_$][\w$]*/.exec(source.slice(i))
        if (!keyMatch) return skipValue(i) + 1
        const key = keyMatch[0]
        i += key.length
        while (i < source.length && /\s/.test(source[i])) i += 1
        if (source[i] !== ':') {
          // Object shorthand (`{ filter: { name } }`): the identifier itself is the value.
          if (source[i] === ',' || source[i] === '}' || i >= source.length) {
            const full = prefix ? `${prefix}.${key}` : key
            if (depth <= maxDepth) out.push(full)
            continue
          }
          return i + 1
        }
        i += 1
        while (i < source.length && /\s/.test(source[i])) i += 1
        const full = prefix ? `${prefix}.${key}` : key
        if (source[i] === '{' && depth < maxDepth) {
          i = parseObject(i, full, depth + 1)
        } else {
          if (depth <= maxDepth) out.push(full)
          i = skipValue(i) + 1
        }
      }
      return i
    }
    // The balanced-call slice includes the wrapping parentheses; start at the first object brace.
    const objStart = source.indexOf('{')
    if (objStart >= 0) parseObject(objStart, '', 0)
    return out
  }

  const scanInit = (defaultMethod: string, path: string, initText: string) => {
    const methodMatch = /\bmethod\s*:\s*['"`]([A-Za-z]+)['"`]/i.exec(initText)
    const method = (methodMatch?.[1] ?? defaultMethod).toUpperCase()
    const contentType =
      /content-type['"]?\s*:\s*['"]([^'"]+)['"]/i.exec(initText)?.[1]?.toLowerCase() ?? ''
    if (contentType.includes('xml') || /\bapplication\/xml\b/i.test(initText)) {
      const concatTag = /<([A-Za-z_][\w.-]{0,31})>\s*['"`]\s*\+/.exec(initText)?.[1]
      const literalTags = [...initText.matchAll(/<([A-Za-z_][\w.-]{0,31})[^>]*>/g)]
        .map(m => m[1])
        .filter(t => !/^(?:request|root|kovo|envelope|body)$/i.test(t))
      const name = concatTag ?? literalTags[literalTags.length - 1]
      pushSpec(method, path, name ? [{ name, location: 'xml' }] : [])
      return
    }
    const params: JsRequestParam[] = []
    const collect = (
      block: string,
      location: 'json' | 'form',
      skipInitOptions: boolean,
      target: JsRequestParam[] = params,
    ) => {
      for (const m of block.matchAll(/(?<![\w$])([A-Za-z_$][\w$]{0,63})[ \t]{0,16}:/g)) {
        const name = m[1]
        if (skipInitOptions && JS_RESERVED_BODY_KEYS.test(name)) continue
        if (!skipInitOptions && /^(?:query|variables|operationName)$/i.test(name)) continue
        target.push({ name, location })
      }
    }
    // Keys inside an explicit serialize call are body fields (a field may legitimately be named "body").
    // Nested objects become dotted paths (`filter.name`) so probes can reach the real sink.
    const dotted: string[] = []
    for (const m of initText.matchAll(/JSON\.stringify\s*\(/g)) {
      const openIdx = (m.index ?? 0) + m[0].length - 1
      const arg = sliceBalancedCall(initText, openIdx)
      dotted.push(...objectLiteralPaths(arg))
    }
    for (const name of dotted) params.push({ name, location: 'json' })
    // Other object-literal keys in the call init (direct axios data object, etc.); skip request options.
    const nestedLeaf = new Set(dotted.filter(p => p.includes('.')).map(p => p.split('.').at(-1)!))
    const flatParams: JsRequestParam[] = []
    collect(initText, 'json', true, flatParams)
    for (const p of flatParams) if (!nestedLeaf.has(p.name)) params.push(p)
    for (const m of initText.matchAll(/URLSearchParams\s*\(\s*\{([^{}]{0,500})\}/g))
      collect(m[1], 'form', false)
    for (const m of initText.matchAll(/\b(new\s+FormData|FormData)\s*\(/g)) {
      const tail = initText.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 400)
      for (const am of tail.matchAll(/\.append\s*\(\s*['"]([^'"]+)['"]/g))
        params.push({ name: am[1], location: 'form' })
    }
    pushSpec(method, path, params)
  }

  for (const m of code.matchAll(/fetch\s*\(\s*(['"`])([^'"`]{1,200})\1\s*(?:,\s*)?/g)) {
    if (!m[2].startsWith('/')) continue
    const openIdx = (m.index ?? 0) + m[0].indexOf('(')
    scanInit('GET', m[2], sliceBalancedCall(code, openIdx))
  }
  for (const m of code.matchAll(
    /axios\.(?:get|post|put|patch|delete)\s*\(\s*(['"`])([^'"`]{1,200})\1\s*,?\s*/g,
  )) {
    if (!m[2].startsWith('/')) continue
    const openIdx = (m.index ?? 0) + m[0].indexOf('(')
    const method = /axios\.([a-z]+)/i.exec(m[0])?.[1] ?? 'GET'
    scanInit(method, m[2], sliceBalancedCall(code, openIdx))
  }
  for (const m of code.matchAll(
    /\.open\s*\(\s*(['"`])([A-Za-z]+)\1\s*,\s*(['"`])([^'"`]{1,200})\3/g,
  )) {
    if (!m[4].startsWith('/')) continue
    const callEnd = (m.index ?? 0) + m[0].length
    const tail = code.slice(callEnd, Math.min(code.length, callEnd + 700))
    const sendIdx = tail.search(/\.send\s*\(/)
    scanInit(
      m[2],
      m[4],
      sendIdx >= 0 ? sliceBalancedCall(tail, sendIdx + tail.slice(sendIdx).indexOf('(')) : '',
    )
  }
  return out
}

/** Extract runtime parameter names that the SPA binds to a named API client call. */
export function harvestConfigParamBindings(rawCode: string): RouteMapParamBinding[] {
  const { configBindingUsageRe } = phase0Host()
  const code =
    rawCode.length > MAX_PHASE0_JS_SCAN_BYTES ? rawCode.slice(0, MAX_PHASE0_JS_SCAN_BYTES) : rawCode
  const out: RouteMapParamBinding[] = []
  const seen = new Set<string>()
  const aliasRe =
    /(?<![\w$])(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,63})[ \t]{0,16}=[ \t]{0,16}\(?[ \t]{0,16}[A-Za-z_$][\w$.]{0,127}\.params[ \t]{0,16}&&[ \t]{0,16}[A-Za-z_$][\w$.]{0,127}\.params(?:\.([A-Za-z_$][\w$]{0,63})|\[[ \t]{0,16}(['"])([^'"\r\n]{1,64})\3[ \t]{0,16}\])/g
  for (const match of code.matchAll(aliasRe)) {
    const alias = match[1] ?? ''
    const paramName = (match[2] ?? match[4] ?? '').trim()
    if (!alias || !isSafeParamName(paramName)) continue
    const start = match.index ?? 0
    const declarationWindow = code.slice(start, Math.min(code.length, start + 1600))
    const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const usage = configBindingUsageRe(escaped).exec(declarationWindow)
    if (!usage) continue
    const window = declarationWindow.slice(
      usage.index,
      Math.min(declarationWindow.length, usage.index + 900),
    )
    const call =
      /(?:api|call|routePath|request|mutate|send)[ \t]{0,16}\([ \t]{0,16}(['"])([A-Za-z0-9_.:-]{1,80})\1/.exec(
        window,
      )
    if (!call) continue
    const routeKey = call[2]
    const probes = window.slice(0, 500)
    const location: RouteMapParamBinding['location'] = /URLSearchParams|FormData[ \t]{0,8}\(/.test(
      probes,
    )
      ? 'form'
      : /JSON\.stringify[ \t]{0,8}\(/.test(probes)
        ? 'json'
        : 'form'
    const dedupe = `${routeKey}|${paramName}|${location}`
    if (seen.has(dedupe)) continue
    seen.add(dedupe)
    out.push({ routeKey, name: paramName, location })
    if (out.length >= 20) break
  }
  return out
}

/** Bounded scan for tRPC procedure references (`trpc.<router>.<proc>.useQuery`, literal paths). */
export function harvestTrpcProcedures(rawCode: string): TrpcProcedure[] {
  const { trpcClientCallRe } = phase0Host()
  const code =
    rawCode.length > MAX_PHASE0_JS_SCAN_BYTES ? rawCode.slice(0, MAX_PHASE0_JS_SCAN_BYTES) : rawCode
  const out: TrpcProcedure[] = []
  const seen = new Set<string>()
  const push = (router: string | undefined, procedure: string | undefined) => {
    const r = (router ?? '').trim()
    const p = (procedure ?? '').trim()
    if (!r || !p || !/^[A-Za-z_$][\w$]{0,63}$/.test(r) || !/^[A-Za-z_$][\w$]{0,63}$/.test(p)) return
    const key = `${r}.${p}`
    if (seen.has(key) || out.length >= 40) return
    seen.add(key)
    out.push({ router: r, procedure: p })
  }
  for (const match of code.matchAll(trpcClientCallRe())) {
    push(match[1], match[2])
  }
  for (const match of code.matchAll(
    /\btrpc[ \t]{0,8}\[[ \t]{0,8}['"]([\w$]{1,64})['"][ \t]{0,8}\][ \t]{0,8}\[[ \t]{0,8}['"]([\w$]{1,64})['"][ \t]{0,8}\]/g,
  ))
    push(match[1], match[2])
  for (const match of code.matchAll(/["'`]\/trpc\/([A-Za-z0-9_$]{1,64})\.([A-Za-z0-9_$]{1,64})/g))
    push(match[1], match[2])
  return out
}
