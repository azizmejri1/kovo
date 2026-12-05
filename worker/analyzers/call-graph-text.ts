/**
 * Text-level call-graph extraction: comment/string masking, guard/sanitizer/sink occurrence detection,
 * JS fallback routes, and non-JS (Python/Ruby/PHP/Go/Java/...) route extraction.
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { lineNumberAtOffset, uniq } from './ast-utils.ts'
import type { AstNode, SwcSpan } from './ast-utils.ts'
import {
  BUILTIN_SINK_PATTERNS,
  DEFAULT_GUARD_RE,
  DEFAULT_SANITIZER_RE,
  NEST_ROUTE_DECORATORS,
  isGuardLikeName,
  joinRoutePath,
} from './call-graph-model.ts'
import type {
  CallGraphBuildOptions,
  CallGraphSinkKind,
  ExtractedRoute,
} from './call-graph-model.ts'

/**
 * Blank out comments and string/template literals while preserving offsets and
 * newlines, so guard/sanitizer matches only come from executable code.
 */
export function maskCommentsAndStrings(text: string): string {
  const out = text.split('')
  let mode: 'code' | 'line' | 'block' | 'single' | 'double' | 'template' = 'code'
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    const next = text[i + 1]
    if (mode === 'code') {
      if (ch === '/' && next === '/') {
        out[i] = ' '
        out[i + 1] = ' '
        mode = 'line'
        i += 1
        continue
      }
      if (ch === '/' && next === '*') {
        out[i] = ' '
        out[i + 1] = ' '
        mode = 'block'
        i += 1
        continue
      }
      if (ch === "'") {
        out[i] = ' '
        mode = 'single'
        continue
      }
      if (ch === '"') {
        out[i] = ' '
        mode = 'double'
        continue
      }
      if (ch === '`') {
        out[i] = ' '
        mode = 'template'
        continue
      }
      continue
    }
    if (mode === 'line') {
      if (ch === '\n') {
        mode = 'code'
        continue
      }
      out[i] = ' '
      continue
    }
    if (mode === 'block') {
      if (ch === '*' && next === '/') {
        out[i] = ' '
        out[i + 1] = ' '
        mode = 'code'
        i += 1
        continue
      }
      if (ch !== '\n') out[i] = ' '
      continue
    }
    // String / template literal body.
    if (ch === '\\') {
      out[i] = ' '
      if (i + 1 < text.length) {
        if (text[i + 1] !== '\n') out[i + 1] = ' '
        i += 1
      }
      continue
    }
    const closer = mode === 'single' ? "'" : mode === 'double' ? '"' : '`'
    if (ch === closer) {
      out[i] = ' '
      mode = 'code'
      continue
    }
    if (ch !== '\n') out[i] = ' '
  }
  return out.join('')
}

export interface PatternOccurrence {
  name: string
  offset: number
}

export function findOccurrences(
  text: string,
  source: string,
  customPatterns?: readonly string[],
): PatternOccurrence[] {
  const masked = maskCommentsAndStrings(text)
  const found: PatternOccurrence[] = []
  for (const match of masked.matchAll(new RegExp(source, 'g'))) {
    if (typeof match.index === 'number' && match[0]) {
      found.push({ name: match[0], offset: match.index })
    }
  }
  for (const pattern of customPatterns ?? []) {
    if (!pattern) continue
    let index = masked.indexOf(pattern)
    while (index >= 0) {
      found.push({ name: pattern, offset: index })
      index = masked.indexOf(pattern, index + pattern.length)
    }
  }
  return found
}

export function findSinkOccurrences(
  text: string,
  customSinks?: ReadonlyArray<{ pattern: string; sinkKind: CallGraphSinkKind }>,
): Array<{ sinkKind: CallGraphSinkKind; label: string; offset: number }> {
  const masked = maskCommentsAndStrings(text)
  const hits: Array<{ sinkKind: CallGraphSinkKind; label: string; offset: number }> = []
  for (const builtin of BUILTIN_SINK_PATTERNS) {
    const re = new RegExp(
      builtin.re.source,
      builtin.re.flags.includes('g') ? builtin.re.flags : `${builtin.re.flags}g`,
    )
    for (const match of masked.matchAll(re)) {
      if (typeof match.index === 'number') {
        hits.push({ sinkKind: builtin.sinkKind, label: builtin.label, offset: match.index })
      }
    }
  }
  for (const custom of customSinks ?? []) {
    if (!custom.pattern) continue
    let index = masked.indexOf(custom.pattern)
    while (index >= 0) {
      hits.push({ sinkKind: custom.sinkKind, label: custom.pattern, offset: index })
      index = masked.indexOf(custom.pattern, index + custom.pattern.length)
    }
  }
  return hits.sort((a, b) => a.offset - b.offset)
}

export function detectSinksInText(
  text: string,
  customSinks?: ReadonlyArray<{ pattern: string; sinkKind: CallGraphSinkKind }>,
): Array<{ sinkKind: CallGraphSinkKind; label: string }> {
  const hits = findSinkOccurrences(text, customSinks)
  const seen = new Set<string>()
  const out: Array<{ sinkKind: CallGraphSinkKind; label: string }> = []
  for (const hit of hits) {
    const key = `${hit.sinkKind}:${hit.label}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ sinkKind: hit.sinkKind, label: hit.label })
  }
  return out
}

export function detectGuardsAndSanitizers(
  text: string,
  customGuards?: readonly string[],
  customSanitizers?: readonly string[],
): { guards: string[]; sanitizers: string[] } {
  const guards = uniq(
    findOccurrences(text, DEFAULT_GUARD_RE.source, customGuards).map(o => o.name),
    20,
  )
  const sanitizers = uniq(
    findOccurrences(text, DEFAULT_SANITIZER_RE.source, customSanitizers).map(o => o.name),
    20,
  )
  return { guards, sanitizers }
}

export function extractBodyRange(
  node: AstNode,
  content: string,
  lineOffsets?: readonly number[],
  preSplitLines?: readonly string[],
): { startLine: number; endLine: number; text: string } {
  const loc = node.loc as { start?: { line?: number }; end?: { line?: number } } | undefined
  const span = node.span as SwcSpan | undefined
  const startLine = loc?.start?.line ?? lineNumberAtOffset(content, span?.start, lineOffsets) ?? 1
  const endLine = loc?.end?.line ?? lineNumberAtOffset(content, span?.end, lineOffsets) ?? startLine
  const lines = preSplitLines ?? content.split('\n')
  const text = lines.slice(Math.max(0, startLine - 1), Math.min(lines.length, endLine)).join('\n')
  return { startLine, endLine, text }
}

function extractJsFallbackRoutes(
  file: string,
  content: string,
  options: CallGraphBuildOptions,
): ExtractedRoute[] {
  const routes: ExtractedRoute[] = []
  const lines = content.split('\n')
  const localPrefix = new Map<string, { prefix: string; guards: string[] }>()
  const globals: string[] = []
  const blockFrom = (index: number, limit = 26): { endLine: number; text: string } => {
    const text = lines.slice(index, Math.min(lines.length, index + limit)).join('\n')
    return { endLine: Math.min(lines.length, index + limit), text }
  }
  const push = (r: ExtractedRoute) => routes.push(r)

  // Mounts must be known before routes are emitted.
  for (const [index, line] of lines.entries()) {
    const use = line.match(
      /\b([A-Za-z_$][A-Za-z0-9_$]*)\.use\s*\(\s*(["'])([^"']+)\2\s*,?\s*([^)]*)/,
    )
    if (use) {
      const guards = collectTextGuardNames(use[4])
      const routerVar = use[4].match(/([A-Za-z_$][A-Za-z0-9_$]*)\s*$/)?.[1]
      if (routerVar) localPrefix.set(routerVar, { prefix: use[3], guards })
      continue
    }
    const pathless = line.match(
      /\b[A-Za-z_$][A-Za-z0-9_$]*\.use\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*(?:,\s*([A-Za-z_$][A-Za-z0-9_$.]*))?\s*\)/,
    )
    if (pathless) globals.push(...collectTextGuardNames(pathless[1]))
    void index
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]
    const call = line.match(
      /\b([A-Za-z_$][A-Za-z0-9_$]*)\.(get|post|put|patch|delete|all)\s*\(\s*(["'])([^"']+)\3\s*,?\s*(.*)$/,
    )
    if (call) {
      const owner = call[1]
      const method = call[2].toUpperCase()
      const mount = localPrefix.get(owner)
      const routePath = mount ? joinRoutePath(mount.prefix, call[4]) : call[4]
      const block = blockFrom(i)
      const guards = uniq(
        [...(mount?.guards ?? []), ...globals, ...collectTextGuardNames(call[5])],
        20,
      )
      push({
        file,
        line: i + 1,
        endLine: block.endLine,
        text: block.text,
        method,
        routePath,
        symbol: `${method} ${routePath}`,
        kind: 'entrypoint',
        guards,
        sinks: detectSinksInText(block.text, options.customSinkPatterns),
        calls: textCalls(block.text),
        owner,
      })
      continue
    }

    // NestJS-style decorated controllers.
    const controller = line.match(/@Controller\s*\(\s*["']?([^"')]*)["']?\s*\)/)
    if (controller) {
      const prefix = controller[1] ?? ''
      for (let j = i + 1; j < Math.min(lines.length, i + 80); j += 1) {
        const deco = lines[j].match(
          /@(Get|Post|Put|Patch|Delete|Options|Head|All|RequestMapping)\s*\(\s*["']?([^"')]*)["']?\s*\)/,
        )
        if (!deco) continue
        const method = NEST_ROUTE_DECORATORS[deco[1]] ?? 'GET'
        const routePath = joinRoutePath(prefix, deco[2] ?? '')
        const guardText = lines.slice(Math.max(0, i - 2), Math.min(lines.length, j + 6)).join('\n')
        const block = blockFrom(j, 22)
        push({
          file,
          line: j + 1,
          endLine: block.endLine,
          text: `${guardText}\n${block.text}`,
          method,
          routePath,
          symbol: `${method} ${routePath}`,
          kind: 'entrypoint',
          guards: collectTextGuardNames(guardText),
          sinks: detectSinksInText(block.text, options.customSinkPatterns),
          calls: textCalls(block.text),
        })
      }
    }

    const fn =
      line.match(
        /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)/,
      ) ??
      line.match(
        /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(?[^=]*?\)?\s*=>/,
      )
    if (fn) {
      const block = blockFrom(i, 30)
      const gs = detectGuardsAndSanitizers(
        block.text,
        options.customGuardPatterns,
        options.customSanitizerPatterns,
      )
      const sinks = detectSinksInText(block.text, options.customSinkPatterns)
      push({
        file,
        line: i + 1,
        endLine: block.endLine,
        text: block.text,
        routePath: fn[1],
        symbol: fn[1],
        kind: sinks.length > 0 ? 'sink' : 'function',
        guards: gs.guards,
        sinks,
        calls: textCalls(block.text),
      })
    }
  }
  return routes
}

function textCalls(text: string): string[] {
  const calls: string[] = []
  for (const match of text.matchAll(/\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) calls.push(match[1])
  return uniq(calls, 40)
}

function pythonIndent(line: string): number {
  return line.length - line.trimStart().length
}

function pythonBlock(lines: string[], defIndex: number, maxLines = 60): string {
  const defIndent = pythonIndent(lines[defIndex] ?? '')
  const out: string[] = []
  for (let i = defIndex; i < Math.min(lines.length, defIndex + maxLines); i += 1) {
    const line = lines[i]
    if (
      i > defIndex &&
      line.trim() !== '' &&
      pythonIndent(line) <= defIndent &&
      !/^\s*[)\]}]/.test(line)
    )
      break
    out.push(line)
  }
  return out.join('\n')
}

function quotedStrings(text: string): string[] {
  return [...text.matchAll(/["']([^"']{1,256})["']/g)].map(m => m[1])
}

/**
 * Structural, language-aware route extraction for non-JS/TS stacks. This replaces
 * the v4 25-line regex fallback which only recognised literal `.get('/x')` calls.
 */
export function extractNonJsRoutes(
  file: string,
  content: string,
  options: CallGraphBuildOptions,
): ExtractedRoute[] {
  const routes: ExtractedRoute[] = []
  const lines = content.split('\n')
  const ext = file.split('.').pop()?.toLowerCase() ?? ''
  const base = file.split('/').pop() ?? ''
  const push = (input: {
    line: number
    method?: string
    routePath: string
    symbol: string
    text: string
    guards?: string[]
    sinkText?: string
  }) => {
    const text = input.text
    const gs = detectGuardsAndSanitizers(
      text,
      options.customGuardPatterns,
      options.customSanitizerPatterns,
    )
    const calls: string[] = []
    for (const match of text.matchAll(/\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) calls.push(match[1])
    routes.push({
      file,
      line: input.line,
      text,
      ...(input.method ? { method: input.method } : {}),
      routePath: input.routePath,
      symbol: input.symbol,
      kind: 'entrypoint',
      guards: uniq([...(input.guards ?? []), ...gs.guards], 20),
      sinks: detectSinksInText(input.sinkText ?? text, options.customSinkPatterns),
      calls: uniq(calls, 40),
    })
  }

  if (['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs'].includes(ext)) {
    return extractJsFallbackRoutes(file, content, options)
  }

  if (ext === 'py') {
    const prefixes = new Map<string, string>()
    for (const line of lines) {
      const m = line.match(/([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:APIRouter|Blueprint)\s*\(([\s\S]*)/)
      if (m) {
        const prefix = m[2].match(/(?:prefix|url_prefix)\s*=\s*["']([^"']+)["']/)?.[1]
        if (prefix) prefixes.set(m[1], prefix.startsWith('/') ? prefix : `/${prefix}`)
      }
    }
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]
      const deco = line.match(
        /^\s*@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|route|api_route)\s*\((.*)$/,
      )
      if (deco) {
        let argText = deco[3]
        let lookahead = 1
        while (!argText.includes(')') && i + lookahead < lines.length && lookahead < 4) {
          argText += ' ' + lines[i + lookahead]
          lookahead += 1
        }
        const path = quotedStrings(argText)[0]
        if (!path) continue
        let defIndex = -1
        for (let j = i + 1; j < Math.min(lines.length, i + 8); j += 1) {
          if (/^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.test(lines[j])) {
            defIndex = j
            break
          }
        }
        if (defIndex < 0) continue
        const fnName =
          lines[defIndex].match(/def\s+([A-Za-z_][A-Za-z0-9_]*)/)?.[1] ?? `handler_${i}`
        const block = pythonBlock(lines, defIndex)
        const prefix = prefixes.get(deco[1]) ?? ''
        const methods =
          deco[2].toLowerCase() === 'route'
            ? (
                argText.match(/methods\s*=\s*\[([^\]]+)\]/)?.[1].match(/["']([A-Za-z]+)["']/g) ?? [
                  'GET',
                ]
              ).map(s => s.replace(/["']/g, '').toUpperCase())
            : [deco[2].toUpperCase()]
        const guardNames = [
          ...(argText.match(/Depends\(\s*([A-Za-z_][A-Za-z0-9_.]*)/g) ?? []).map(s =>
            s.replace(/Depends\(\s*/, ''),
          ),
          ...(block.match(/Depends\(\s*([A-Za-z_][A-Za-z0-9_.]*)/g) ?? []).map(s =>
            s.replace(/Depends\(\s*/, ''),
          ),
          ...(/login_required|permission_required|requires_auth|authenticated/i.test(
            argText + block,
          )
            ? ['auth-decorator']
            : []),
        ]
        const fullPath = joinRoutePath(prefix, path)
        for (const method of methods) {
          push({
            line: defIndex + 1,
            method,
            routePath: fullPath,
            symbol: `${method} ${fullPath}`,
            text: `${lines[i]}\n${block}`,
            guards: guardNames,
          })
        }
        continue
      }
      if (base === 'urls.py' || /urlpatterns/.test(line)) {
        const dj = line.match(
          /(?:path|re_path)\s*\(\s*r?["']([^"']+)["']\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)/,
        )
        if (dj) {
          const routePath = dj[1].startsWith('/') ? dj[1] : `/${dj[1]}`
          push({
            line: i + 1,
            routePath,
            symbol: `ANY ${routePath}`,
            text: lines.slice(i, i + 8).join('\n'),
            guards: [],
          })
        }
      }
      const drf = line.match(
        /router\.register\s*\(\s*r?["']([^"']+)["']\s*,\s*([A-Za-z_][A-Za-z0-9_]*)/,
      )
      if (drf) {
        const collection = `/${drf[1].replace(/^\/+/, '')}`
        push({
          line: i + 1,
          method: 'GET',
          routePath: collection,
          symbol: `GET ${collection}`,
          text: line,
          guards: [],
        })
        push({
          line: i + 1,
          method: 'POST',
          routePath: collection,
          symbol: `POST ${collection}`,
          text: line,
          guards: [],
        })
        push({
          line: i + 1,
          method: 'GET',
          routePath: `${collection}/:id`,
          symbol: `GET ${collection}/:id`,
          text: line,
          guards: [],
        })
        push({
          line: i + 1,
          method: 'PATCH',
          routePath: `${collection}/:id`,
          symbol: `PATCH ${collection}/:id`,
          text: line,
          guards: [],
        })
      }
      const djRest = line.match(
        /(?:path|re_path)\s*\(\s*r?["']([^"']+)["'][\s\S]*?\.as_view\s*\(\s*\{([^}]*)\}/,
      )
      if (djRest) {
        const routePath = djRest[1].startsWith('/') ? djRest[1] : `/${djRest[1]}`
        for (const m of djRest[2].matchAll(/["'](get|post|put|patch|delete)["']/g)) {
          push({
            line: i + 1,
            method: m[1].toUpperCase(),
            routePath,
            symbol: `${m[1].toUpperCase()} ${routePath}`,
            text: lines.slice(i, i + 6).join('\n'),
          })
        }
      }
    }
    return routes
  }

  if (ext === 'java' || ext === 'kt') {
    const classPrefix =
      content.match(/@RequestMapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/)?.[1] ?? ''
    const classGuards = [
      ...(content.match(/@PreAuthorize\s*\(([^)]*)\)/g) ?? []).map(s => s),
      ...(content.match(/@(?:Secured|RolesAllowed)\s*\(([^)]*)\)/g) ?? []).map(s =>
        s.replace(/@(?:Secured|RolesAllowed)\s*\(/, ''),
      ),
    ]
    const mappingMethods: Record<string, string> = {
      GetMapping: 'GET',
      PostMapping: 'POST',
      PutMapping: 'PUT',
      PatchMapping: 'PATCH',
      DeleteMapping: 'DELETE',
      RequestMapping: 'ANY',
    }
    for (let i = 0; i < lines.length; i += 1) {
      const deco = lines[i].match(/@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(([^)]*)\))?/)
      if (!deco) continue
      const argText = deco[2] ?? ''
      const path = quotedStrings(argText)[0] ?? ''
      let methodIndex = -1
      for (let j = i + 1; j < Math.min(lines.length, i + 8); j += 1) {
        if (
          /\b(?:public|private|protected)\b[\w<>\[\], .?]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.test(
            lines[j],
          )
        ) {
          methodIndex = j
          break
        }
      }
      if (methodIndex < 0) continue
      const methodName =
        lines[methodIndex].match(/\s([A-Za-z_][A-Za-z0-9_]*)\s*\(/)?.[1] ?? `handler_${i}`
      const text = lines
        .slice(Math.max(0, i - 3), Math.min(lines.length, methodIndex + 30))
        .join('\n')
      const methodGuards = [
        ...(lines
          .slice(Math.max(0, i - 3), i)
          .join('\n')
          .match(/@(?:PreAuthorize|Secured|RolesAllowed)\s*\(([^)]*)\)/g) ?? []),
        ...classGuards,
      ]
      const methods = deco[1] === 'Request' ? ['ANY'] : [mappingMethods[`${deco[1]}Mapping`]]
      for (const method of methods) {
        const fullPath = joinRoutePath(classPrefix, path)
        push({
          line: methodIndex + 1,
          method,
          routePath: fullPath,
          symbol: `${method} ${fullPath}`,
          text,
          guards: methodGuards,
        })
      }
    }
    return routes
  }

  if (ext === 'go') {
    const groups = new Map<string, { prefix: string; guards: string[] }>()
    for (const line of lines) {
      const g = line.match(
        /([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*([A-Za-z_][A-Za-z0-9_]*)\.(?:Group|Route)\s*\(\s*["']([^"']+)["']\s*,?\s*([^)]*)/,
      )
      if (g) groups.set(g[1], { prefix: g[3], guards: collectTextGuardNames(g[4]) })
    }
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]
      const httpRoute = line.match(
        /http\.(?:HandleFunc|Handle)\s*\(\s*["']([^"']+)["']\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)/,
      )
      if (httpRoute) {
        const routePath = httpRoute[1]
        push({
          line: i + 1,
          routePath,
          symbol: `ANY ${routePath}`,
          text: lines.slice(i, Math.min(lines.length, i + 12)).join('\n'),
          guards: [],
        })
        continue
      }
      const call = line.match(
        /\b([A-Za-z_][A-Za-z0-9_]*)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\s*\(\s*["']([^"']+)["']\s*,?\s*([^)]*)/,
      )
      if (!call) continue
      const group = groups.get(call[1])
      const prefix = group?.prefix ?? ''
      const routePath = joinRoutePath(prefix, call[3])
      const methodRaw = call[2].toUpperCase()
      const method = methodRaw === 'HANDLEFUNC' || methodRaw === 'HANDLE' ? undefined : methodRaw
      impactGuardScan: {
        // Inline middleware arguments (gin/chi/echo) inherit as guards when they look auth-related.
      }
      const guards = uniq([...(group?.guards ?? []), ...collectTextGuardNames(call[4])], 12)
      push({
        line: i + 1,
        ...(method ? { method } : {}),
        routePath,
        symbol: `${method ?? 'ANY'} ${routePath}`,
        text: lines.slice(i, Math.min(lines.length, i + 14)).join('\n'),
        guards,
      })
    }
    return routes
  }

  if (ext === 'rb' || base === 'routes.rb') {
    // routes.rb -> controller#action lookup table
    const routeTable = new Map<string, { path: string; method: string }>()
    for (const line of lines) {
      const r = line.match(
        /^\s*(get|post|put|patch|delete)\s+["']([^"']+)["'](?:[\s\S]*?to:\s*["']([A-Za-z0-9_]+)#([A-Za-z0-9_]+)["'])?/,
      )
      if (r) {
        const path = r[2].startsWith('/') ? r[2] : `/${r[2]}`
        if (r[3] && r[4]) routeTable.set(`${r[3]}#${r[4]}`, { path, method: r[1].toUpperCase() })
        routes.push({
          file,
          line: 1,
          text: line,
          method: r[1].toUpperCase(),
          routePath: path,
          symbol: `${r[1].toUpperCase()} ${path}`,
          kind: 'entrypoint',
          guards: [],
          sinks: detectSinksInText(line, options.customSinkPatterns),
          calls: textCalls(line),
        })
      }
      const res = line.match(/^\s*resources?\s+:([A-Za-z0-9_]+)/)
      if (res) {
        const collection = `/${res[1]}`
        for (const [method, p] of [
          ['GET', collection],
          ['POST', collection],
          ['GET', `${collection}/:id`],
          ['PATCH', `${collection}/:id`],
          ['DELETE', `${collection}/:id`],
        ] as Array<[string, string]>) {
          routes.push({
            file,
            line: 1,
            text: line,
            method,
            routePath: p,
            symbol: `${method} ${p}`,
            kind: 'entrypoint',
            guards: [],
            sinks: [],
            calls: [],
          })
        }
      }
    }
    const controllerName = base.replace(/_controller\.rb$/i, '')
    if (controllerName !== base) {
      const beforeActions = [...content.matchAll(/before_action\s+:([A-Za-z0-9_!?]+)/g)].map(
        m => m[1],
      )
      for (let i = 0; i < lines.length; i += 1) {
        const def = lines[i].match(/^\s*def\s+([A-Za-z0-9_!?]+)/)
        if (!def) continue
        const action = def[1]
        const mapped = routeTable.get(`${controllerName}#${action}`)
        const routePath = mapped?.path ?? `/${controllerName}/${action}`
        const method = mapped?.method ?? 'ANY'
        const text = lines.slice(i, Math.min(lines.length, i + 25)).join('\n')
        routes.push({
          file,
          line: i + 1,
          text,
          ...(method !== 'ANY' ? { method } : {}),
          routePath,
          symbol: `${method} ${routePath}`,
          kind: 'entrypoint',
          guards: uniq(
            [
              ...beforeActions,
              ...detectGuardsAndSanitizers(
                text,
                options.customGuardPatterns,
                options.customSanitizerPatterns,
              ).guards,
            ],
            12,
          ),
          sinks: detectSinksInText(text, options.customSinkPatterns),
          calls: uniq(
            [...text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)].map(m => m[1]),
            40,
          ),
        })
      }
      return routes
    }
    return routes
  }

  if (ext === 'php') {
    for (let i = 0; i < lines.length; i += 1) {
      const r = lines[i].match(
        /Route::(get|post|put|patch|delete|any)\s*\(\s*["']([^"']+)["']\s*,\s*([^)]*)/,
      )
      if (!r) continue
      const routePath = r[2].startsWith('/') ? r[2] : `/${r[2]}`
      push({
        line: i + 1,
        method: r[1].toUpperCase(),
        routePath,
        symbol: `${r[1].toUpperCase()} ${routePath}`,
        text: lines.slice(i, i + 15).join('\n'),
        guards: collectTextGuardNames(r[3]),
      })
    }
    return routes
  }

  return routes
}

export function collectTextGuardNames(text: string): string[] {
  const out: string[] = []
  for (const match of text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (isGuardLikeName(match[1]) && !out.includes(match[1])) out.push(match[1])
  }
  return out.slice(0, 8)
}
