/**
 * Program Graph — monorepo service-to-origin mapping (docker-compose services, Traefik labels,
 * Kubernetes ingress rules and Dockerfile `EXPOSE` ports). Split out of `program-graph.ts`, which
 * re-exports `mapServicesToOrigins` unchanged.
 */
import type {
  MonorepoOriginInput,
  ParsedComposeService,
  ServiceOriginMapping,
} from './program-graph-types.ts'
import {
  MAX_COMPOSE_HOSTS_PER_SERVICE,
  MAX_COMPOSE_LINES,
  MAX_COMPOSE_PORTS_PER_SERVICE,
  MAX_COMPOSE_PREFIXES_PER_SERVICE,
  MAX_COMPOSE_SERVICES,
  MAX_INGRESS_RULES,
  MAX_SCAN_LINE_LENGTH,
} from './program-graph-helpers.ts'

function dirOfRelativePath(filePath: string): string {
  const norm = filePath.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(0, idx) : ''
}

function joinRelativeDir(baseDir: string, rel: string): string {
  const cleanRel = rel
    .trim()
    .replace(/^['"]|['"]$/g, '')
    .replaceAll('\\', '/')
  if (!cleanRel || cleanRel === '.') return baseDir
  const parts = baseDir ? baseDir.split('/').filter(Boolean) : []
  for (const seg of cleanRel.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') parts.pop()
    else parts.push(seg)
  }
  return parts.join('/')
}

const TRAEFIK_HOST_OPEN_RE = /\bHost[ \t]{0,8}\(/g
const TRAEFIK_PATH_PREFIX_OPEN_RE = /\bPathPrefix[ \t]{0,8}\(/g
// kovo-cap: physical:R3-H-12 — linear-scan window for one Traefik rule label (anti-ReDoS input bound).
const MAX_TRAEFIK_RULE_SPAN = 512
// kovo-cap: physical:R3-H-12 — `Host(`/`PathPrefix(` openers scanned per compose line (anti-ReDoS input bound).
const MAX_TRAEFIK_MATCHES_PER_LINE = 16
// kovo-cap: physical:RFC1035 — maximum DNS hostname length.
const MAX_TRAEFIK_HOST_LENGTH = 253
// kovo-cap: physical:R3-H-12 — longest accepted `PathPrefix` argument (anti-ReDoS input bound).
const MAX_TRAEFIK_PREFIX_LENGTH = 256

/**
 * Strictly linear, bounded Traefik rule extractor for `Host(...)` and `PathPrefix(...)`.
 * Avoids backtracking and unbounded captures on adversarial compose labels (`R3-H-12`).
 */
function extractTraefikRuleArgs(
  line: string,
  openRe: RegExp,
  mode: 'host' | 'pathPrefix',
  out: string[],
  maxOut: number,
): void {
  if (out.length >= maxOut) return
  openRe.lastIndex = 0
  let match: RegExpExecArray | null
  let attempts = 0
  while ((match = openRe.exec(line)) !== null) {
    if (out.length >= maxOut || attempts >= MAX_TRAEFIK_MATCHES_PER_LINE) break
    attempts += 1
    const open = match.index + match[0].length - 1
    const windowSlice = line.slice(
      open + 1,
      Math.min(line.length, open + 1 + MAX_TRAEFIK_RULE_SPAN),
    )
    const relClose = windowSlice.indexOf(')')
    if (relClose < 0) continue
    const inner = windowSlice.slice(0, relClose)
    for (const part of inner.split(',')) {
      if (out.length >= maxOut) break
      const cleaned = part
        .trim()
        .replace(/^[`'"]+|[`'"]+$/g, '')
        .trim()
      if (!cleaned) continue
      if (mode === 'host') {
        if (cleaned.length > MAX_TRAEFIK_HOST_LENGTH || /[\s`'")(]/.test(cleaned)) continue
      } else {
        if (cleaned.length > MAX_TRAEFIK_PREFIX_LENGTH || /[\s`'")(]/.test(cleaned)) continue
      }
      if (!out.includes(cleaned)) out.push(cleaned)
    }
    openRe.lastIndex = open + 1 + relClose + 1
  }
}

function parseComposeServicesFromFiles(
  files: ReadonlyArray<{ path: string; content: string }>,
): ParsedComposeService[] {
  const byKey = new Map<string, ParsedComposeService>()
  for (const file of files) {
    const dirPrefix = dirOfRelativePath(file.path)
    const lines = file.content.split('\n')
    const lineCount = Math.min(lines.length, MAX_COMPOSE_LINES)
    let inServices = false
    let servicesIndent = -1
    let current: ParsedComposeService | null = null
    let serviceIndent = -1
    let inPorts = false
    let portsIndent = -1
    let inBuild = false
    let buildIndent = -1
    for (let li = 0; li < lineCount; li += 1) {
      const rawLine = lines[li]
      const raw =
        rawLine.length > MAX_SCAN_LINE_LENGTH ? rawLine.slice(0, MAX_SCAN_LINE_LENGTH) : rawLine
      if (/^[ \t]{0,64}services[ \t]{0,16}:/.test(raw)) {
        inServices = true
        servicesIndent = raw.length - raw.trimStart().length
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      if (!inServices) continue
      const indent = raw.length - raw.trimStart().length
      if (
        raw.trim() &&
        !raw.trim().startsWith('#') &&
        indent <= servicesIndent &&
        !/^[ \t]{0,64}services[ \t]{0,16}:/.test(raw)
      ) {
        inServices = false
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      const serviceMatch = /^([ \t]{1,64})([A-Za-z0-9_.-]{1,128})[ \t]{0,16}:[ \t]{0,16}$/.exec(raw)
      if (serviceMatch && indent <= servicesIndent + 2) {
        const svcName = serviceMatch[2]
        const key = `${dirPrefix}\0${svcName.toLowerCase()}`
        let entry = byKey.get(key)
        if (!entry) {
          if (byKey.size >= MAX_COMPOSE_SERVICES) {
            current = null
            continue
          }
          entry = {
            name: svcName,
            hosts: [],
            ports: [],
            pathPrefixes: [],
            rootHints: dirPrefix ? [dirPrefix] : [],
            sourceFiles: [file.path],
          }
          byKey.set(key, entry)
        } else if (!entry.sourceFiles.includes(file.path)) {
          entry.sourceFiles.push(file.path)
        }
        current = entry
        serviceIndent = indent
        inPorts = false
        inBuild = false
        continue
      }
      if (!current) continue
      if (raw.trim() && indent <= serviceIndent && !raw.trim().startsWith('#')) {
        current = null
        inPorts = false
        inBuild = false
        continue
      }
      if (/^[ \t]{0,64}build[ \t]{0,16}:/.test(raw)) {
        const inlineBuild =
          /^[ \t]{0,64}build[ \t]{0,16}:[ \t]{0,16}['"]?([^\s'"#]{1,256})['"]?[ \t]{0,16}$/.exec(
            raw,
          )?.[1]
        if (inlineBuild) {
          const resolved = joinRelativeDir(dirPrefix, inlineBuild)
          if (resolved && !current.rootHints.includes(resolved) && current.rootHints.length < 16)
            current.rootHints.push(resolved)
          inBuild = false
        } else {
          inBuild = true
          buildIndent = indent
        }
        continue
      }
      if (inBuild && indent <= buildIndent && raw.trim() && !raw.trim().startsWith('#')) {
        inBuild = false
      }
      if (inBuild) {
        const ctxMatch =
          /^[ \t]{0,64}context[ \t]{0,16}:[ \t]{0,16}['"]?([^\s'"#]{1,256})['"]?/.exec(raw)?.[1]
        if (ctxMatch) {
          const resolved = joinRelativeDir(dirPrefix, ctxMatch)
          if (resolved && !current.rootHints.includes(resolved) && current.rootHints.length < 16)
            current.rootHints.push(resolved)
        }
      }
      if (/^[ \t]{0,64}ports[ \t]{0,16}:/.test(raw)) {
        inPorts = true
        portsIndent = indent
        const inline = /ports[ \t]{0,16}:[ \t]{0,16}\[([^\]]{0,512})\]/.exec(raw)?.[1]
        if (inline) {
          for (const port of inline.matchAll(
            /(?:^|,)[ \t]{0,16}['"]?(?:[\d.]{1,32}:)?(\d{2,5})(?::(\d{2,5}))?(?:\/(?:tcp|udp))?['"]?/g,
          )) {
            if (current.ports.length >= MAX_COMPOSE_PORTS_PER_SERVICE) break
            const p1 = Number(port[1])
            if (p1 > 0 && p1 <= 65535 && !current.ports.includes(p1)) current.ports.push(p1)
            if (port[2] && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
              const p2 = Number(port[2])
              if (p2 > 0 && p2 <= 65535 && !current.ports.includes(p2)) current.ports.push(p2)
            }
          }
          inPorts = false
        }
        continue
      }
      if (inPorts && indent <= portsIndent && raw.trim() && !/^[ \t]{0,64}-/.test(raw)) {
        inPorts = false
      }
      if (inPorts && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
        const singlePort =
          /^[ \t]{0,64}-[ \t]{0,16}['"]?(?:[\d.]{1,32}:)?(\d{2,5})(?::(\d{2,5}))?(?:\/(?:tcp|udp))?['"]?[ \t]{0,16}$/.exec(
            raw,
          )
        if (singlePort) {
          const p1 = Number(singlePort[1])
          if (p1 > 0 && p1 <= 65535 && !current.ports.includes(p1)) current.ports.push(p1)
          if (singlePort[2] && current.ports.length < MAX_COMPOSE_PORTS_PER_SERVICE) {
            const p2 = Number(singlePort[2])
            if (p2 > 0 && p2 <= 65535 && !current.ports.includes(p2)) current.ports.push(p2)
          }
        }
      }
      if (raw.includes('Host')) {
        extractTraefikRuleArgs(
          raw,
          TRAEFIK_HOST_OPEN_RE,
          'host',
          current.hosts,
          MAX_COMPOSE_HOSTS_PER_SERVICE,
        )
      }
      if (raw.includes('PathPrefix')) {
        extractTraefikRuleArgs(
          raw,
          TRAEFIK_PATH_PREFIX_OPEN_RE,
          'pathPrefix',
          current.pathPrefixes,
          MAX_COMPOSE_PREFIXES_PER_SERVICE,
        )
      }
      if (current.hosts.length < MAX_COMPOSE_HOSTS_PER_SERVICE) {
        const containerName =
          /container_name[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)?.[1]
        if (containerName && !current.hosts.includes(containerName))
          current.hosts.push(containerName)
      }
    }
  }
  return [...byKey.values()]
}

function parseIngressRulesFromFiles(
  files: ReadonlyArray<{ path: string; content: string }>,
): Array<{ host: string; service: string; path?: string; sourceFile: string; dirPrefix: string }> {
  const rules: Array<{
    host: string
    service: string
    path?: string
    sourceFile: string
    dirPrefix: string
  }> = []
  for (const file of files) {
    if (rules.length >= MAX_INGRESS_RULES) break
    const dirPrefix = dirOfRelativePath(file.path)
    // Support multi-document YAML separated by `---`.
    const docs = file.content.split(/^[ \t]{0,64}---[ \t]{0,64}$/m)
    let totalLinesScanned = 0
    for (const doc of docs) {
      if (rules.length >= MAX_INGRESS_RULES || totalLinesScanned >= MAX_COMPOSE_LINES) break
      const lines = doc.split('\n')
      let host = ''
      let path: string | undefined
      let pendingService = false
      for (const rawLine of lines) {
        if (rules.length >= MAX_INGRESS_RULES || totalLinesScanned >= MAX_COMPOSE_LINES) break
        totalLinesScanned += 1
        const raw =
          rawLine.length > MAX_SCAN_LINE_LENGTH ? rawLine.slice(0, MAX_SCAN_LINE_LENGTH) : rawLine
        const hostMatch =
          /^[ \t]{0,64}-[ \t]{0,16}host[ \t]{0,16}:[ \t]{0,16}['"]?([^'"\s]{1,253})/.exec(raw)
        if (hostMatch) {
          host = hostMatch[1]
          path = undefined
        }
        const quotedHost = /host[ \t]{0,16}:[ \t]{0,16}['"]([^'"]{1,253})['"]/.exec(raw)
        if (quotedHost && !hostMatch) {
          host = quotedHost[1]
          path = undefined
        }
        const pathMatch = /path[ \t]{0,16}:[ \t]{0,16}['"]?([^'"\s]{1,256})/.exec(raw)
        if (pathMatch) path = pathMatch[1]
        if (/service[ \t]{0,16}:[ \t]{0,16}$/.test(raw)) {
          pendingService = true
          continue
        }
        const serviceNameInline =
          /^[ \t]{0,64}serviceName[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)
        if (serviceNameInline) {
          rules.push({
            host,
            service: serviceNameInline[1],
            ...(path ? { path } : {}),
            sourceFile: file.path,
            dirPrefix,
          })
          pendingService = false
          continue
        }
        const nameMatch =
          /^[ \t]{0,64}name[ \t]{0,16}:[ \t]{0,16}['"]?([A-Za-z0-9_.-]{1,128})/.exec(raw)
        if (pendingService && nameMatch) {
          rules.push({
            host,
            service: nameMatch[1],
            ...(path ? { path } : {}),
            sourceFile: file.path,
            dirPrefix,
          })
          pendingService = false
        }
      }
    }
  }
  return rules
}

/**
 * Map monorepo services to concrete target origins using ALL parsed compose files (with build
 * contexts, ports, labels, and path prefixes), Dockerfile EXPOSE, ALL k8s ingress host/path
 * backends, and manifest names. Genuinely unmapped services are marked `unmapped` instead of
 * silently misattributing their routes to `origins[0]`.
 */
/**
 * Strictly linear O(n) line-wise Dockerfile `EXPOSE` port scanner (R4-H-16).
 * Uses only horizontal `[ \t]*` whitespace skipping per line so multiline whitespace
 * Dockerfiles can never trigger regex backtracking.
 */
function extractDockerfileExposePorts(content: string): number[] {
  const ports: number[] = []
  const len = content.length
  let pos = 0
  while (pos < len) {
    let nl = content.indexOf('\n', pos)
    if (nl === -1) nl = len
    const lineEnd = nl > pos && content.charCodeAt(nl - 1) === 13 ? nl - 1 : nl
    let i = pos
    while (i < lineEnd && (content.charCodeAt(i) === 32 || content.charCodeAt(i) === 9)) i += 1
    if (lineEnd - i >= 8) {
      const kw = content.slice(i, i + 6)
      if (kw === 'EXPOSE' || kw.toUpperCase() === 'EXPOSE') {
        let j = i + 6
        if (j < lineEnd && (content.charCodeAt(j) === 32 || content.charCodeAt(j) === 9)) {
          let linePorts = 0
          while (j < lineEnd && linePorts < 16) {
            while (j < lineEnd && (content.charCodeAt(j) === 32 || content.charCodeAt(j) === 9))
              j += 1
            if (j >= lineEnd || content.charCodeAt(j) === 35 /* '#' */) break
            const tokenStart = j
            while (j < lineEnd && content.charCodeAt(j) !== 32 && content.charCodeAt(j) !== 9)
              j += 1
            let digitEnd = tokenStart
            while (
              digitEnd < j &&
              content.charCodeAt(digitEnd) >= 48 &&
              content.charCodeAt(digitEnd) <= 57 &&
              digitEnd - tokenStart < 5
            ) {
              digitEnd += 1
            }
            const digitCount = digitEnd - tokenStart
            if (
              digitCount >= 2 &&
              (digitEnd === j || content.charCodeAt(digitEnd) === 47) /* '/' */
            ) {
              const port = Number(content.slice(tokenStart, digitEnd))
              if (Number.isInteger(port) && port >= 1 && port <= 65535) {
                ports.push(port)
                linePorts += 1
              }
            }
          }
        }
      }
    }
    pos = nl + 1
  }
  return ports
}

export function mapServicesToOrigins(input: MonorepoOriginInput): ServiceOriginMapping[] {
  const composeFileList: Array<{ path: string; content: string }> = [
    ...(input.composeFiles ?? []),
    ...(input.compose && !(input.composeFiles ?? []).some(f => f.content === input.compose)
      ? [{ path: 'docker-compose.yml', content: input.compose }]
      : []),
  ]
  const ingressFileList: Array<{ path: string; content: string }> = [
    ...(input.ingressFiles ?? []),
    ...(input.ingress && !(input.ingressFiles ?? []).some(f => f.content === input.ingress)
      ? [{ path: 'ingress.yaml', content: input.ingress }]
      : []),
  ]

  const composeEntries = parseComposeServicesFromFiles(composeFileList)
  const ingressRules = parseIngressRulesFromFiles(ingressFileList)
  const dockerPorts = new Map<string, number[]>()
  for (const dockerfile of input.dockerfiles ?? []) {
    const root = dockerfile.path.replace(/(?:\/)?Dockerfile(?:\..*)?$/i, '').replace(/\/$/, '')
    const ports = extractDockerfileExposePorts(dockerfile.content)
    if (ports.length) dockerPorts.set(root || '/', ports)
  }
  const manifestNames = new Map<string, string>()
  for (const manifest of input.manifests ?? []) {
    try {
      const parsed = JSON.parse(manifest.content) as { name?: string }
      if (parsed.name)
        manifestNames.set(
          manifest.path.replace(/(?:\/)?package\.json$/, '').replace(/\/$/, ''),
          parsed.name.split('/').pop() ?? parsed.name,
        )
    } catch {
      /* ignore non-json manifests */
    }
  }

  const results: ServiceOriginMapping[] = []
  for (const service of input.services) {
    const root = service.root?.replace(/\/$/, '')
    const aliases = new Set<string>([service.name.toLowerCase()])
    // Match all compose entries belonging to this service (preferring build-context/dir-prefix matches).
    const matchingCompose = composeEntries.filter(entry => {
      if (
        root &&
        entry.rootHints.some(
          hint => hint === root || root.endsWith(`/${hint}`) || hint.endsWith(`/${root}`),
        )
      ) {
        return (
          entry.name.toLowerCase() === service.name.toLowerCase() || entry.rootHints.includes(root)
        )
      }
      return entry.name.toLowerCase() === service.name.toLowerCase()
    })
    const evidence: string[] = []
    for (const host of service.hosts ?? []) aliases.add(host.toLowerCase())
    const composePathPrefixes: string[] = []
    const ports = new Set<number>([...(service.ports ?? [])])
    for (const composeEntry of matchingCompose) {
      for (const host of composeEntry.hosts) aliases.add(host.toLowerCase())
      for (const port of composeEntry.ports) ports.add(port)
      for (const prefix of composeEntry.pathPrefixes) {
        if (!composePathPrefixes.includes(prefix)) composePathPrefixes.push(prefix)
      }
    }
    if (root && manifestNames.has(root)) aliases.add(manifestNames.get(root)!.toLowerCase())
    if (root) for (const port of dockerPorts.get(root) ?? []) ports.add(port)

    let best: ServiceOriginMapping | null = null
    for (const origin of input.origins) {
      let host = ''
      let originPort = 0
      try {
        const url = new URL(origin)
        host = url.hostname.toLowerCase()
        originPort = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
      } catch {
        continue
      }
      const hostMatch = [...aliases].find(
        alias =>
          host === alias ||
          host.startsWith(`${alias}.`) ||
          host.includes(`-${alias}.`) ||
          host.includes(`.${alias}.`),
      )
      const ingressMatch = ingressRules.find(
        rule =>
          (rule.service.toLowerCase() === service.name.toLowerCase() ||
            aliases.has(rule.service.toLowerCase())) &&
          (!rule.host || rule.host.toLowerCase() === host),
      )
      const portMatch = ports.has(originPort)
      const retainedPathPrefix = ingressMatch?.path ?? composePathPrefixes[0]
      if (hostMatch) {
        const candidate: ServiceOriginMapping = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(retainedPathPrefix ? { pathPrefix: retainedPathPrefix } : {}),
          confidence: 'exact',
          evidence: [
            `host ${host} matches alias ${hostMatch}`,
            ...(retainedPathPrefix ? [`path prefix ${retainedPathPrefix}`] : []),
          ],
        }
        if (!best || best.confidence !== 'exact') best = candidate
      } else if (ingressMatch) {
        const candidate: ServiceOriginMapping = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(ingressMatch.path ? { pathPrefix: ingressMatch.path } : {}),
          confidence: ingressMatch.path ? 'path' : 'host',
          evidence: [
            `ingress ${ingressMatch.sourceFile} host ${ingressMatch.host || host}${ingressMatch.path ? ` path ${ingressMatch.path}` : ''} -> service ${ingressMatch.service}`,
          ],
        }
        if (
          !best ||
          best.confidence === 'port' ||
          (best.confidence === 'host' && candidate.confidence === 'path')
        )
          best = candidate
      } else if (portMatch && !best) {
        best = {
          service: service.name,
          ...(root ? { root } : {}),
          origin,
          ...(composePathPrefixes[0] ? { pathPrefix: composePathPrefixes[0] } : {}),
          confidence: 'port',
          evidence: [`port ${originPort} exposed by service`],
        }
      }
    }
    if (best) {
      results.push({ ...best, evidence: [...best.evidence, ...evidence] })
    } else if (input.origins.length === 1 && input.services.length === 1) {
      results.push({
        service: service.name,
        ...(root ? { root } : {}),
        origin: input.origins[0],
        confidence: 'exact',
        evidence: ['single service mapped to single approved origin'],
      })
    } else {
      results.push({
        service: service.name,
        ...(root ? { root } : {}),
        confidence: 'unmapped',
        evidence: [
          input.origins.length
            ? 'no host/port/ingress/compose match; service marked unmapped instead of misattributing to origins[0]'
            : 'no target origins configured',
        ],
      })
    }
  }
  return results
}
