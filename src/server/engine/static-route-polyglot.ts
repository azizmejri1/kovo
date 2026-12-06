/**
 * WB-1 structural (line-oriented, static patterns only) route extraction for Python (FastAPI / Flask), Go
 * (`net/http`, chi, gin, echo, fiber), SQL migration signals and agent skill / instruction files.
 */
import type { FnSummary, MwRef, RawRoute, StaticConfigSignal, StaticSinkHit, StaticSinkTag, WalkedFile } from './static-route-types.ts'
import { dottedModuleSegment } from '../core/url/dotted-module-path.ts'
import { callRole, guardRoleOfName, isValidatorCall, joinPath, MAX_SINKS_PER_ROUTE, newSummary } from './static-route-vocab.ts'
// ---- Python / Go structural scanning --------------------------------------------------------------------------

const PY_ROUTE_RE = /^\s*@([A-Za-z_][\w.]*)\.(get|post|put|patch|delete|route|api_route|options|head)\(\s*(['"])([^'"]*)\3(.*)$/
const PY_DEF_RE = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/
const PY_CALL_RE = /([A-Za-z_][\w.]*)\s*\(/g
const PY_DECORATOR_RE = /^\s*@([A-Za-z_][\w.]*)/
const PY_ROUTER_RE = /^\s*([A-Za-z_]\w*)\s*=\s*(?:fastapi\.)?(APIRouter|Blueprint|FastAPI|Flask)\((.*)$/
const QUOTED_LIT_RE = /(['"])([^'"]*)\1/g
const GO_ROUTE_RE = /\b([A-Za-z_]\w*)\.(HandleFunc|Handle|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|Any|Options|OPTIONS)\(\s*"([^"]*)"\s*,\s*(.+)\)\s*;?\s*$/
const GO_USE_RE = /\b([A-Za-z_]\w*)\.Use\((.+)\)\s*;?\s*$/
const GO_GROUP_RE = /\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.Group\(\s*"([^"]*)"\s*(?:,\s*(.+))?\)\s*;?\s*$/
const GO_FUNC_RE = /^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/
const GO_CALL_RE = /([A-Za-z_][\w.]*)\s*\(/g
const IDENT_TOKEN_RE = /[A-Za-z_][\w.]*/g

/** Name-only sink / auth classification for Python and Go (no import graph). */
function classifyNamedCall(callee: string, lang: 'py' | 'go', firstArgDynamic: boolean): StaticSinkTag | undefined {
  const parts = callee.split('.'), root = (parts[0] ?? '').toLowerCase(), last = parts[parts.length - 1] ?? '', ll = last.toLowerCase()
  if (lang === 'py') {
    if (root === 'subprocess' || callee === 'os.system' || callee === 'os.popen' || root === 'pexpect') return 'shell_or_sandbox_exec'
    if (callee === 'eval' || callee === 'exec' || ll === 'mark_safe' || ll === 'render_template_string') return 'html_or_eval'
    if (root === 'stripe') return 'stripe_or_billing'
    if (['requests', 'httpx', 'aiohttp', 'urllib', 'openai', 'anthropic', 'firecrawl', 'replicate', 'cohere'].includes(root) || callee === 'urlopen') return 'external_fetch_or_paid_api'
    if (ll === 'generate_presigned_url' || ll === 'generate_presigned_post' || ll === 'generate_signed_url') return 'signed_url_mint'
    if (ll === 'send_mail' || ll === 'sendmail' || ll === 'send_email' || root === 'smtplib' || root === 'sendgrid') return 'email_send'
    if (ll === 'set_cookie') return 'cookie_set'
    if (ll === 'redirect' || ll === 'redirectresponse') return firstArgDynamic ? 'oauth_redirect' : undefined
    if (['execute', 'executemany', 'query', 'raw', 'filter', 'get_or_create', 'bulk_create', 'commit', 'scalars', 'insert_one', 'find_one', 'update_one'].includes(ll) && parts.length > 1) return 'db_query_or_orm'
    if (ll === 'save' && root === 'file') return 'file_write'
    return undefined
  }
  if (callee === 'exec.Command' || callee === 'exec.CommandContext') return 'shell_or_sandbox_exec'
  if (callee === 'template.HTML' || callee === 'template.JS') return 'html_or_eval'
  if (root === 'stripe' || root.startsWith('checkout') || root === 'paymentintent') return 'stripe_or_billing'
  if (['http.Get', 'http.Post', 'http.PostForm', 'http.NewRequest', 'http.NewRequestWithContext'].includes(callee) || (ll === 'do' && parts.length > 1 && root.includes('client'))) return 'external_fetch_or_paid_api'
  if (ll.startsWith('presign') || ll === 'signedurl') return 'signed_url_mint'
  if (callee === 'smtp.SendMail' || ll.includes('sendmail') || ll.includes('sendemail')) return 'email_send'
  if (callee === 'http.SetCookie') return 'cookie_set'
  if (callee === 'http.Redirect') return firstArgDynamic ? 'oauth_redirect' : undefined
  if (['os.WriteFile', 'os.Create', 'ioutil.WriteFile', 'os.OpenFile'].includes(callee)) return 'file_write'
  if (['query', 'queryrow', 'exec', 'querycontext', 'execcontext', 'queryrowcontext', 'create', 'save', 'updates', 'first', 'find', 'raw'].includes(ll) && ['db', 'tx', 'pool', 'conn', 'gorm', 'database', 's.db', 'h.db', 'r.db'].some(r => callee.toLowerCase().startsWith(`${r}.`))) return 'db_query_or_orm'
  return undefined
}

function summarizeLines(lines: readonly string[], start: number, end: number, cite: string, lang: 'py' | 'go', name: string): FnSummary {
  const s = newSummary(name, start + 1, end + 1)
  const re = lang === 'py' ? PY_CALL_RE : GO_CALL_RE
  for (let i = start; i <= end && i < lines.length; i += 1) {
    const line = lines[i]!
    const trimmed = line.trim()
    if (trimmed.startsWith('#') || trimmed.startsWith('//')) continue
    if (line.includes('headers') || line.includes('Header.Get') || line.includes('Cookie(') || line.includes('cookies')) s.readsHeaders = true
    for (const m of line.matchAll(re)) {
      const callee = m[1]!
      const after = line.slice((m.index ?? 0) + m[0].length).trimStart()
      const firstArgDynamic = !(after.startsWith('"') || after.startsWith("'") || after.startsWith('`') || after.startsWith('http.Status'))
      const tag = classifyNamedCall(callee, lang, firstArgDynamic && !after.startsWith('url_for'))
      if (lang === 'py' && callee === 'open' && (after.includes("'w") || after.includes('"w') || after.includes("'a") || after.includes('"a'))) s.sinks.push({ tag: 'file_write', callee, file: cite, line: i + 1 })
      if (tag) { s.sinks.push({ tag, callee, file: cite, line: i + 1 }); continue }
      const chain = callee.split('.')
      const role = callRole(chain, undefined)
      const validates = isValidatorCall(chain, undefined) || callee.endsWith('compare_digest') || callee.endsWith('ConstantTimeCompare') || callee.startsWith('jwt.')
      if (validates) s.validates = true
      if (role) s.authCalls.push({ name: callee, role, validates, file: cite, line: i + 1 })
    }
    if (lang === 'py' && (line.includes('Depends(') || line.includes('Security('))) {
      for (const dep of line.split('Depends(').slice(1).concat(line.split('Security(').slice(1))) {
        const nm = dep.split(')')[0]!.split(',')[0]!.trim()
        const role = guardRoleOfName(nm)
        if (nm && role) s.authCalls.push({ name: nm, role, validates: false, file: cite, line: i + 1 })
      }
    }
  }
  return s
}

function pyBlockEnd(lines: readonly string[], defIdx: number, indent: number): number {
  let end = defIdx
  for (let i = defIdx + 1; i < lines.length; i += 1) {
    const l = lines[i]!
    if (!l.trim()) continue
    const ind = l.length - l.trimStart().length
    if (ind <= indent && !l.trimStart().startsWith(')')) break
    end = i
  }
  return end
}

function pyDependencyMws(text: string, line: number): MwRef[] {
  const out: MwRef[] = []
  for (const part of text.split('Depends(').slice(1)) {
    const nm = part.split(')')[0]!.split(',')[0]!.trim()
    if (nm) out.push({ name: nm, chain: nm.split('.'), line })
  }
  return out
}

export function parsePyFile(file: WalkedFile, cite: string): { routes: RawRoute[]; functions: Map<string, FnSummary> } {
  const lines = file.text.split('\n'), routes: RawRoute[] = [], functions = new Map<string, FnSummary>()
  const routerInfo = new Map<string, { prefix: string; mws: MwRef[] }>()
  const beforeRequest = new Map<string, MwRef[]>()
  for (let i = 0; i < lines.length; i += 1) {
    const rm = PY_ROUTER_RE.exec(lines[i]!)
    if (rm) {
      const rest = rm[3]!
      const prefixPart = rest.includes('prefix=') ? rest.split('prefix=')[1]! : ''
      const prefix = [...prefixPart.matchAll(QUOTED_LIT_RE)][0]?.[2] ?? ''
      routerInfo.set(rm[1]!, { prefix, mws: pyDependencyMws(rest, i + 1) })
    }
    const before = /^\s*@([A-Za-z_]\w*)\.before_request\b/.exec(lines[i]!)
    if (before) {
      for (let j = i + 1; j < Math.min(lines.length, i + 4); j += 1) {
        const dm = PY_DEF_RE.exec(lines[j]!)
        if (dm) { beforeRequest.set(before[1]!, [...(beforeRequest.get(before[1]!) ?? []), { name: dm[2]!, chain: [dm[2]!], line: j + 1 }]); break }
      }
    }
  }
  for (let i = 0; i < lines.length; i += 1) {
    const dm = PY_DEF_RE.exec(lines[i]!)
    if (!dm) continue
    const end = pyBlockEnd(lines, i, dm[1]!.length)
    functions.set(dm[2]!, summarizeLines(lines, i, end, cite, 'py', dm[2]!))
  }
  for (let i = 0; i < lines.length; i += 1) {
    const m = PY_ROUTE_RE.exec(lines[i]!)
    if (!m) continue
    const receiver = m[1]!, verb = m[2]!, path = m[4]!, rest = m[5]!
    // `@mock.patch('pkg.mod.fn')` patches a test symbol; a dotted module target is never a mounted path.
    if (/(?:^|\.)mock$/i.test(receiver) || dottedModuleSegment(path) !== undefined) continue
    const methods = verb === 'route' || verb === 'api_route'
      ? (rest.includes('methods=') ? [...rest.split('methods=')[1]!.split(']')[0]!.matchAll(QUOTED_LIT_RE)].map(x => x[2]!.toUpperCase()) : ['GET'])
      : [verb.toUpperCase()]
    const mws: MwRef[] = [...(routerInfo.get(receiver)?.mws ?? []), ...(beforeRequest.get(receiver) ?? []), ...pyDependencyMws(rest, i + 1)]
    let defIdx = -1
    for (let j = i + 1; j < Math.min(lines.length, i + 12); j += 1) {
      if (PY_DEF_RE.test(lines[j]!)) { defIdx = j; break }
      const dec = PY_DECORATOR_RE.exec(lines[j]!)
      if (dec && !PY_ROUTE_RE.test(lines[j]!)) mws.push({ name: dec[1]!, chain: dec[1]!.split('.'), line: j + 1 })
    }
    if (defIdx < 0) continue
    const fnName = PY_DEF_RE.exec(lines[defIdx]!)![2]!
    const handler = functions.get(fnName)
    const routerMws = new Set([...(routerInfo.get(receiver)?.mws ?? []), ...(beforeRequest.get(receiver) ?? [])])
    for (const method of methods.length > 0 ? methods : ['GET']) {
      routes.push({
        kind: 'http_route', method, path: joinPath(routerInfo.get(receiver)?.prefix ?? '', path), line: i + 1, endLine: handler?.endLine ?? defIdx + 1,
        pos: i, receiver, mws: [...mws], scopeOf: mw => (routerMws.has(mw) ? 'router' : 'decorator'), ...(handler ? { handler } : {}), signals: [],
      })
    }
  }
  return { routes, functions }
}

function splitTopLevelArgs(s: string): string[] {
  const out: string[] = []
  let depth = 0, cur = ''
  for (const ch of s) {
    if (ch === '(' || ch === '{' || ch === '[') depth += 1
    if (ch === ')' || ch === '}' || ch === ']') depth -= 1
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue }
    cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

function goArgRefs(arg: string, line: number): { mws: MwRef[]; handler?: string } {
  const toks = [...arg.matchAll(IDENT_TOKEN_RE)].map(m => m[0]).filter(t => t !== 'func' && t !== 'http.HandlerFunc' && t !== 'http.Handler')
  if (toks.length === 0) return { mws: [] }
  const handler = toks[toks.length - 1]!
  return { mws: toks.slice(0, -1).map(t => ({ name: t, chain: t.split('.'), line })), handler: handler.split('.').pop()! }
}

function goAllRefs(arg: string, line: number): MwRef[] {
  const r = goArgRefs(arg, line)
  return [...r.mws, ...(r.handler ? [{ name: r.handler, chain: [r.handler], line }] : [])]
}

export function parseGoFile(file: WalkedFile, cite: string): { routes: RawRoute[]; functions: Map<string, FnSummary> } {
  const lines = file.text.split('\n'), routes: RawRoute[] = [], functions = new Map<string, FnSummary>()
  for (let i = 0; i < lines.length; i += 1) {
    const fm = GO_FUNC_RE.exec(lines[i]!)
    if (!fm) continue
    let end = i
    for (let j = i + 1; j < lines.length; j += 1) { end = j; if (lines[j]!.startsWith('}')) break }
    functions.set(fm[1]!, summarizeLines(lines, i, end, cite, 'go', fm[1]!))
  }
  const groups = new Map<string, { prefix: string; mws: MwRef[] }>()
  const uses = new Map<string, MwRef[]>()
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    const gm = GO_GROUP_RE.exec(line)
    if (gm) {
      const parent = groups.get(gm[2]!) ?? { prefix: '', mws: [] }
      const extra = gm[4] ? splitTopLevelArgs(gm[4]).flatMap(a => goAllRefs(a, i + 1)) : []
      groups.set(gm[1]!, { prefix: joinPath(parent.prefix, gm[3]!), mws: [...parent.mws, ...(uses.get(gm[2]!) ?? []), ...extra] })
      continue
    }
    const um = GO_USE_RE.exec(line)
    if (um) {
      const refs = splitTopLevelArgs(um[2]!).flatMap(a => goAllRefs(a, i + 1))
      uses.set(um[1]!, [...(uses.get(um[1]!) ?? []), ...refs])
      continue
    }
    const rm = GO_ROUTE_RE.exec(line)
    if (!rm) continue
    const recv = rm[1]!, verb = rm[2]!
    let path = rm[3]!, method = verb.startsWith('Handle') ? 'ALL' : verb === 'Any' ? 'ALL' : verb.toUpperCase()
    const sp = path.indexOf(' ')
    if (sp > 0 && path.startsWith('/') === false) { method = path.slice(0, sp).toUpperCase(); path = path.slice(sp + 1).trim() }
    if (!path.startsWith('/')) continue
    const args = splitTopLevelArgs(rm[4]!)
    const mws: MwRef[] = [...(groups.get(recv)?.mws ?? []), ...(uses.get(recv) ?? [])]
    const routerLevel = new Set(mws)
    let handlerName: string | undefined
    args.forEach((a, idx) => {
      const r = goArgRefs(a, i + 1)
      mws.push(...r.mws)
      if (idx === args.length - 1) handlerName = r.handler
      else if (r.handler) mws.push({ name: r.handler, chain: [r.handler], line: i + 1 })
    })
    const handler = handlerName ? functions.get(handlerName) : undefined
    routes.push({
      kind: 'http_route', method, path: joinPath(groups.get(recv)?.prefix ?? '', path), line: i + 1, endLine: i + 1, pos: i, receiver: recv, mws,
      scopeOf: mw => (routerLevel.has(mw) ? 'router' : 'route'), ...(handler ? { handler } : {}), signals: [],
    })
  }
  return { routes, functions }
}

export function parseSqlSignals(file: WalkedFile, cite: string): StaticConfigSignal[] {
  const out: StaticConfigSignal[] = []
  file.text.split('\n').forEach((raw, i) => {
    const l = raw.toLowerCase()
    if (l.trimStart().startsWith('--')) return
    if (l.includes(' jsonb')) out.push({ code: 'sql_jsonb_column', file: cite, line: i + 1 })
    if (l.includes('disable row level security')) out.push({ code: 'sql_rls_disabled', file: cite, line: i + 1 })
    if (l.includes('grant ') && (l.includes(' to public') || l.includes(' to anon'))) out.push({ code: 'sql_grant_public', file: cite, line: i + 1 })
  })
  return out
}

export function parseSkill(file: WalkedFile, cite: string): RawRoute {
  const lines = file.text.split('\n'), sinks: StaticSinkHit[] = [], signals: StaticConfigSignal[] = []
  lines.forEach((raw, i) => {
    const l = raw.toLowerCase()
    const toolLine = l.includes('allowed-tools') || l.includes('allowed_tools') || l.trimStart().startsWith('tools:') || l.includes('`bash`') || l.includes('```bash') || l.includes('```sh')
    if (toolLine && (l.includes('bash') || l.includes('shell') || l.includes('```sh'))) {
      sinks.push({ tag: 'shell_or_sandbox_exec', callee: 'skill.shell', file: cite, line: i + 1 }); signals.push({ code: 'skill_shell_tool', file: cite, line: i + 1 })
    }
    if ((toolLine && (l.includes('webfetch') || l.includes('fetch') || l.includes('http'))) || l.includes('curl ')) {
      sinks.push({ tag: 'external_fetch_or_paid_api', callee: 'skill.network', file: cite, line: i + 1 }); signals.push({ code: 'skill_network_tool', file: cite, line: i + 1 })
    }
  })
  const handler = newSummary('skill', 1, lines.length)
  handler.sinks.push(...sinks.slice(0, MAX_SINKS_PER_ROUTE))
  return { kind: 'agent_skill', method: 'SKILL', path: `skill:${file.appRel}`, line: 1, endLine: lines.length, pos: 0, mws: [], scopeOf: () => 'route', handler, signals: signals.slice(0, 8), routerGroup: 'skills' }
}
