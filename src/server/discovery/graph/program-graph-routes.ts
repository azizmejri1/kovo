/**
 * Program Graph — framework route extractors (NestJS, Next.js, Flask/FastAPI, Django); Spring, Gin, Chi, and
 * Rails live in `program-graph-routes-java-go-ruby.ts`.
 * Each appends raw routes / router definitions to the shared per-file `Extraction`.
 */
import { stripNextAppRouterUrlLessPath } from '../../core/url/next-app-route.ts'
import {
  ADMIN_GUARD_RE,
  AUTH_GUARD_RE,
  EMPTY_STRINGS,
  MAX_CALL_ARGS_SCAN_BYTES,
  MAX_MIDDLEWARE_PER_ROUTE,
  MAX_MIDDLEWARE_PER_ROUTER,
  MAX_MOUNT_PATH_LENGTH,
  MAX_SCAN_LINE_LENGTH,
  TENANT_GUARD_RE,
  decoratorGuards,
  guardsFromMiddleware,
  handlerNameFromToken,
  inputFromSignature,
  joinPathsBounded,
  nextBraceOpen,
  splitTopLevel,
  stringListValue,
  stringLiteralValue,
  valueOrFallback,
} from './program-graph-helpers.ts'
import type { Extraction, FileExtractCtx, RouterDef } from './program-graph-types.ts'

export function extractNest(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  let matchedAnyController = false
  for (const match of content.matchAll(/@Controller[ \t]{0,16}\(([^)]{0,512})\)/g)) {
    matchedAnyController = true
    if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
    const classIndex = content.indexOf('class', match.index + match[0].length)
    if (classIndex < 0) break
    const bodyOpen = nextBraceOpen(ctx.delimiters.braceOpens, classIndex)
    if (bodyOpen < 0) break
    const bodyClose = ctx.findBraceClose(bodyOpen)
    if (bodyClose < 0) continue
    const classPrefix = stringListValue(splitTopLevel(match[1], 0, match[1].length)[0])[0] ?? ''
    const header = content.slice(match.index, Math.min(classIndex, match.index + 2048))
    const classGuards = decoratorGuards(header)
    const body = content.slice(bodyOpen + 1, bodyClose)

    for (const routeMatch of body.matchAll(
      /@(Get|Post|Put|Patch|Delete|Options|Head|All)[ \t]{0,16}\(([^)]{0,512})\)/g,
    )) {
      if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
      const decoratorStart = bodyOpen + 1 + routeMatch.index
      const routeArgs = splitTopLevel(routeMatch[2], 0, routeMatch[2].length)
      const routePath = stringListValue(routeArgs[0])[0] ?? ''
      const decoratorRegion = content.slice(
        decoratorStart,
        Math.min(content.length, decoratorStart + 700),
      )
      const handlerMatch =
        /(?:^|\n)[ \t]{0,64}(?:(?:public|private|protected|static|async|readonly)[ \t]{1,16}){0,6}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}\(/g
      let handler = 'anonymous'
      let handlerLine: number | undefined
      let methodDecorators = ''
      let handlerSignature = ''
      for (const hm of decoratorRegion.matchAll(handlerMatch)) {
        if (['if', 'for', 'while', 'switch', 'catch'].includes(hm[1])) continue
        handler = hm[1]
        const signatureOpen = decoratorStart + (hm.index ?? 0) + hm[0].length - 1
        handlerSignature = ctx.argsAtCall(signatureOpen, MAX_CALL_ARGS_SCAN_BYTES).args.join(', ')
        handlerLine = ctx.lineAt(decoratorStart + (hm.index ?? 0))
        methodDecorators = decoratorRegion.slice(0, hm.index)
        break
      }
      const methodGuards = decoratorGuards(methodDecorators)
      const method = routeMatch[1].toUpperCase() === 'ALL' ? 'ANY' : routeMatch[1].toUpperCase()
      const basePrefix = joinPathsBounded('', classPrefix, out.warnings, file)
      const fullPath =
        basePrefix !== null ? joinPathsBounded(basePrefix, routePath, out.warnings, file) : null
      if (fullPath === null) continue
      const combinedGuards = [...new Set([...classGuards, ...methodGuards])].slice(
        0,
        MAX_MIDDLEWARE_PER_ROUTE,
      )
      if (
        !ctx.addRoute({
          framework: 'nestjs',
          method,
          path: fullPath,
          file,
          line: ctx.lineAt(decoratorStart),
          handler,
          ...(handlerLine ? { handlerLine } : {}),
          middleware: combinedGuards,
          guards: combinedGuards,
          input: inputFromSignature(handlerSignature),
          extraction: 'ast',
        })
      )
        break
    }
  }
  return matchedAnyController
}

export function extractNext(
  file: string,
  content: string,
  _out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  const normalized = file.replaceAll('\\', '/')
  const appRoute = /(?:^|\/)(?:src\/)?app\/(.+)\/route\.(?:[jt]sx?)$/.exec(normalized),
    pagesRoute = /(?:^|\/)(?:src\/)?pages\/(api\/.+)\.(?:[jt]sx?)$/.exec(normalized)
  if (!appRoute && !pagesRoute) return false

  const routePath = `/${(appRoute ? stripNextAppRouterUrlLessPath(appRoute[1]) : (pagesRoute?.[1] ?? '')).replace(/\[\[?\.\.\.([^\]]+)\]\]?/g, ':$1').replace(/\[([^\]]+)\]/g, ':$1')}`
  const methods = new Map<string, number>()
  if (appRoute) {
    for (const match of content.matchAll(
      /(?<![\w$])export[ \t]{1,16}(?:async[ \t]{1,16})?(?:function|const)[ \t]{1,16}(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g,
    )) {
      methods.set(match[1], ctx.lineAt(match.index))
    }
    if (!methods.size) methods.set('ANY', 1)
  } else {
    for (const match of content.matchAll(
      /(?<![\w$])req\.method[ \t]{0,16}===?[ \t]{0,16}['"](\w{1,16})['"]/g,
    )) {
      methods.set(match[1].toUpperCase(), ctx.lineAt(match.index))
    }
    if (!methods.size) methods.set('ANY', 1)
  }
  const middleware: string[] = []
  const mwSeen = new Set<string>()
  for (const match of content.matchAll(
    /(?<![\w$])with(?:Auth|Admin|User|Role|Permission)[ \t]{0,16}\(/g,
  )) {
    const tok = match[0].replace(/[ \t]*\($/, '')
    if (!mwSeen.has(tok) && middleware.length < MAX_MIDDLEWARE_PER_ROUTE) {
      mwSeen.add(tok)
      middleware.push(tok)
    }
  }
  const guards = guardsFromMiddleware(middleware)
  for (const [method, line] of methods) {
    if (
      !ctx.addRoute({
        framework: 'nextjs',
        method,
        path: routePath,
        file,
        line,
        handler: appRoute ? method : 'default',
        middleware,
        guards,
        input: valueOrFallback(routePath),
        extraction: 'ast',
      })
    )
      break
  }
  return true
}

export function extractPythonRoutes(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  const hasFastApi = /(?:FastAPI|APIRouter)[ \t]{0,16}\(/.test(content)
  const hasFlask = /(?:Flask|Blueprint)[ \t]{0,16}\(/.test(content)
  if (!hasFastApi && !hasFlask) return false

  const routerVars = new Map<string, RouterDef>()
  const addRouter = (
    name: string,
    prefix: string,
    middleware: string[],
    framework: 'fastapi' | 'flask',
  ) => {
    if (routerVars.size >= 256) return
    const key = `${file}#${framework}:${name}`
    const router: RouterDef = {
      key,
      name,
      file,
      prefix: prefix.slice(0, MAX_MOUNT_PATH_LENGTH),
      middleware: middleware.slice(0, MAX_MIDDLEWARE_PER_ROUTER),
    }
    routerVars.set(name, router)
    out.routers.push(router)
  }

  if (hasFastApi) {
    for (const match of content.matchAll(
      /(?<![\w$])([A-Za-z_]\w{0,63})[ \t]{0,16}=[ \t]{0,16}(?:fastapi[ \t]{0,8}\.[ \t]{0,8})?(?:FastAPI|APIRouter)[ \t]{0,16}\(/g,
    )) {
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const prefix =
        args
          .map(a => /prefix[ \t]{0,8}=[ \t]{0,8}(['"])([^'"\r\n]{0,256})\1/.exec(a)?.[2])
          .find(Boolean) ?? ''
      const deps = args
        .map(a => /dependencies[ \t]{0,8}=[ \t]{0,8}\[([^\]]{0,1024})\]/.exec(a)?.[1])
        .find(Boolean)
      const middleware = deps
        ? [...deps.matchAll(/Depends[ \t]{0,8}\([ \t]{0,8}([\w.]{1,64})/g)]
            .map(m => `Depends(${m[1]})`)
            .slice(0, MAX_MIDDLEWARE_PER_ROUTER)
        : []
      addRouter(match[1], prefix, middleware, 'fastapi')
    }
    for (const match of content.matchAll(
      /@[ \t]{0,16}([A-Za-z_]\w{0,63})[ \t]{0,8}\.[ \t]{0,8}(get|post|put|patch|delete|head|options)[ \t]{0,16}\(/g,
    )) {
      if (!ctx.routesRemaining()) break
      const router = routerVars.get(match[1])
      if (!router) continue
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const routePath = stringListValue(args[0])[0]
      if (routePath === undefined) continue
      const deps = args
        .map(a => /dependencies[ \t]{0,8}=[ \t]{0,8}\[([^\]]{0,1024})\]/.exec(a)?.[1])
        .find(Boolean)
      const routeMiddleware = deps
        ? [...deps.matchAll(/Depends[ \t]{0,8}\([ \t]{0,8}([\w.]{1,64})/g)]
            .map(m => `Depends(${m[1]})`)
            .slice(0, MAX_MIDDLEWARE_PER_ROUTE)
        : EMPTY_STRINGS
      const afterStart = open
      const defMatch = /(?:async[ \t]{1,16})?def[ \t]{1,16}([A-Za-z_]\w{0,63})[ \t]{0,16}\(/.exec(
        content.slice(afterStart, afterStart + 1200),
      )
      const defOpen = defMatch ? afterStart + (defMatch.index ?? 0) + defMatch[0].length - 1 : -1
      const signature =
        defMatch && defOpen >= 0
          ? ctx.argsAtCall(defOpen, MAX_CALL_ARGS_SCAN_BYTES).args.join(', ')
          : ''
      if (
        !ctx.addRoute({
          framework: 'fastapi',
          method: match[2].toUpperCase(),
          path: routePath,
          file,
          line: ctx.lineAt(match.index),
          handler: defMatch?.[1] ?? 'anonymous',
          routerKey: router.key,
          middleware: routeMiddleware,
          guards: guardsFromMiddleware(routeMiddleware),
          input: defMatch ? inputFromSignature(signature) : valueOrFallback(routePath),
          extraction: 'ast',
        })
      )
        break
    }
    for (const match of content.matchAll(/(?<![\w$])include_router[ \t]{0,16}\(/g)) {
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const childToken = args[0]?.trim() ?? ''
      const childName = childToken.split('.').pop() ?? childToken
      const prefix =
        args
          .map(a => /prefix[ \t]{0,8}=[ \t]{0,8}(['"])([^'"\r\n]{0,256})\1/.exec(a)?.[2])
          .find(Boolean) ?? ''
      const parent =
        routerVars.get('app') ??
        routerVars.get('application') ??
        [...routerVars.values()].find(r => r.name === 'app')
      if (
        !ctx.addMount({
          ...(parent ? { parentKey: parent.key } : {}),
          parentFile: file,
          parentName: parent?.name ?? 'app',
          ...(routerVars.get(childName) ? { childKey: routerVars.get(childName)!.key } : {}),
          childName,
          childFile: file,
          prefix,
          middleware: EMPTY_STRINGS,
          file,
          line: ctx.lineAt(match.index),
        })
      )
        break
    }
  }

  if (hasFlask) {
    for (const match of content.matchAll(
      /(?<![\w$])([A-Za-z_]\w{0,63})[ \t]{0,16}=[ \t]{0,16}(?:flask[ \t]{0,8}\.[ \t]{0,8})?(?:Flask|Blueprint)[ \t]{0,16}\(/g,
    )) {
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const prefix =
        args
          .map(a => /url_prefix[ \t]{0,8}=[ \t]{0,8}(['"])([^'"\r\n]{0,256})\1/.exec(a)?.[2])
          .find(Boolean) ?? ''
      addRouter(match[1], prefix, [], 'flask')
    }
    for (const match of content.matchAll(
      /@[ \t]{0,16}([A-Za-z_]\w{0,63})[ \t]{0,8}\.[ \t]{0,8}(get|post|put|patch|delete|head|options|route)[ \t]{0,16}\(/g,
    )) {
      if (!ctx.routesRemaining()) break
      const router = routerVars.get(match[1])
      if (!router) continue
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const routePath = stringListValue(args[0])[0]
      if (routePath === undefined) continue
      const methodsArg = args
        .map(a => /methods[ \t]{0,8}=[ \t]{0,8}\[([^\]]{0,256})\]/.exec(a)?.[1])
        .find(Boolean)
      const methods = methodsArg
        ? stringListValue(`[${methodsArg}]`)
            .map(m => m.toUpperCase())
            .slice(0, 12)
        : [match[2].toUpperCase()]
      const defMatch = /(?:async[ \t]{1,16})?def[ \t]{1,16}([A-Za-z_]\w{0,63})[ \t]{0,16}\(/.exec(
        content.slice(open, open + 800),
      )
      const defOpen = defMatch ? open + (defMatch.index ?? 0) + defMatch[0].length - 1 : -1
      const signature =
        defMatch && defOpen >= 0
          ? ctx.argsAtCall(defOpen, MAX_CALL_ARGS_SCAN_BYTES).args.join(', ')
          : ''
      const line = ctx.lineAt(match.index)
      for (const method of methods) {
        if (
          !ctx.addRoute({
            framework: 'flask',
            method: method === 'ROUTE' ? 'ANY' : method,
            path: routePath,
            file,
            line,
            handler: defMatch?.[1] ?? 'anonymous',
            routerKey: router.key,
            middleware: EMPTY_STRINGS,
            guards: EMPTY_STRINGS,
            input: defMatch ? inputFromSignature(signature) : valueOrFallback(routePath),
            extraction: 'ast',
          })
        )
          break
      }
    }
    for (const match of content.matchAll(/(?<![\w$])register_blueprint[ \t]{0,16}\(/g)) {
      if (!ctx.consumeMatchAttempt()) break
      const open = match.index + match[0].length - 1
      const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
      const childName = (args[0] ?? '').trim().split('.').pop() ?? ''
      const prefix =
        args
          .map(a => /url_prefix[ \t]{0,8}=[ \t]{0,8}(['"])([^'"\r\n]{0,256})\1/.exec(a)?.[2])
          .find(Boolean) ?? ''
      const parent = [...routerVars.values()].find(r => r.name === 'app')
      if (
        !ctx.addMount({
          ...(parent ? { parentKey: parent.key } : {}),
          parentFile: file,
          parentName: parent?.name ?? 'app',
          ...(routerVars.get(childName) ? { childKey: routerVars.get(childName)!.key } : {}),
          childName,
          childFile: file,
          prefix,
          middleware: EMPTY_STRINGS,
          file,
          line: ctx.lineAt(match.index),
        })
      )
        break
    }
  }
  return true
}

export function extractDjango(
  file: string,
  content: string,
  out: Extraction,
  ctx: FileExtractCtx,
): boolean {
  if (!/(?<![\w$])urlpatterns[ \t]{0,16}=/.test(content)) return false
  const moduleName = file.replaceAll('\\', '/').replace(/\.py$/, '').replaceAll('/', '.')
  const moduleKey = `${file}#django:${moduleName}`
  out.routers.push({ key: moduleKey, name: moduleName, file, prefix: '', middleware: [] })

  // Linear O(n) line-by-line decorator collector (replaces nested-quantifier multiline regex).
  const viewGuards = new Map<string, string[]>()
  const lines = content.split('\n')
  let pendingDecorators: string[] = []
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i]
    if (rawLine.length > MAX_SCAN_LINE_LENGTH) {
      pendingDecorators = []
      continue
    }
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    if (trimmed.startsWith('@')) {
      if (pendingDecorators.length < 16) pendingDecorators.push(trimmed.slice(0, 256))
      continue
    }
    const defMatch = /^(?:async[ \t]{1,16})?def[ \t]{1,16}([A-Za-z_]\w{0,63})\b/.exec(trimmed)
    if (defMatch && pendingDecorators.length > 0) {
      const guards: string[] = []
      for (const dec of pendingDecorators) {
        const dm = /^@(\w{1,64})[ \t]{0,8}(?:\(([^)]{0,160})\))?/.exec(dec)
        if (!dm) continue
        const label = `${dm[1]}(${dm[2] ?? ''})`
        if (
          AUTH_GUARD_RE.test(label) ||
          ADMIN_GUARD_RE.test(label) ||
          TENANT_GUARD_RE.test(label)
        ) {
          guards.push(label)
        }
      }
      if (guards.length > 0) viewGuards.set(defMatch[1], guards)
    }
    pendingDecorators = []
  }

  for (const match of content.matchAll(/(?<![\w$])(?:path|re_path)[ \t]{0,16}\(/g)) {
    if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
    const open = match.index + match[0].length - 1
    const { args } = ctx.argsAtCall(open, MAX_CALL_ARGS_SCAN_BYTES)
    const routePath = stringLiteralValue(args[0])
    if (routePath === null) continue
    const viewToken = args[1] ?? ''
    const line = ctx.lineAt(match.index)
    const includeMatch = /(?<![\w$])include[ \t]{0,8}\([ \t]{0,8}['"]([^'"\r\n]{1,256})['"]/.exec(
      viewToken,
    )
    if (includeMatch) {
      const target = includeMatch[1]
      if (
        !ctx.addMount({
          parentKey: moduleKey,
          parentFile: file,
          parentName: moduleName,
          childName: target,
          childFile: target.includes('.')
            ? `${target.replaceAll('.', '/')}.py`
            : `${target.replace(/\/$/, '')}/urls.py`,
          prefix: routePath.slice(0, MAX_MOUNT_PATH_LENGTH),
          middleware: EMPTY_STRINGS,
          file,
          line,
        })
      )
        break
      continue
    }
    const viewName = handlerNameFromToken(
      viewToken.replace(/\.as_view[ \t]{0,8}\([^)]{0,128}\)/, ''),
    )
    const guards = viewGuards.get(viewName) ?? EMPTY_STRINGS
    const methods = [...viewToken.matchAll(/['"](GET|POST|PUT|PATCH|DELETE)['"]/g)].map(m => m[1])
    const djangoPath = routePath
      .slice(0, MAX_MOUNT_PATH_LENGTH)
      .replace(/<(?:\w{1,32}:)?(\w{1,64})>/g, ':$1')
      .replace(/\(\?P<(\w{1,64})>[^)]{1,128}\)/g, ':$1')
    if (
      !ctx.addRoute({
        framework: 'django',
        method: methods[0] ?? 'ANY',
        path: djangoPath,
        file,
        line,
        handler: viewName,
        routerKey: moduleKey,
        middleware: EMPTY_STRINGS,
        guards,
        input: valueOrFallback(djangoPath),
        extraction: 'ast',
      })
    )
      break
  }
  for (const match of content.matchAll(
    /(?<![\w$])router[ \t]{0,16}\.[ \t]{0,16}register[ \t]{0,16}\([ \t]{0,16}(['"])([^'"\r\n]{1,256})\1/g,
  )) {
    if (!ctx.routesRemaining() || !ctx.consumeMatchAttempt()) break
    const base = match[2].startsWith('/') ? match[2] : `/${match[2]}`
    const line = ctx.lineAt(match.index)
    const crud: Array<[string, string, string]> = [
      ['GET', base, 'list'],
      ['POST', base, 'create'],
      ['GET', `${base}/:pk`, 'retrieve'],
      ['PUT', `${base}/:pk`, 'update'],
      ['PATCH', `${base}/:pk`, 'partial_update'],
      ['DELETE', `${base}/:pk`, 'destroy'],
    ]
    for (const [method, routePath, action] of crud) {
      if (
        !ctx.addRoute({
          framework: 'django',
          method,
          path: routePath,
          file,
          line,
          handler: `${base.slice(1)}_${action}`,
          routerKey: moduleKey,
          middleware: EMPTY_STRINGS,
          guards: EMPTY_STRINGS,
          input: valueOrFallback(routePath),
          extraction: 'ast',
        })
      )
        break
    }
  }
  return true
}
