import { normalizeHostname, VALID_HOSTNAME_RE } from './subdomain-discovery-hosts.ts'

const PRIORITY_PREFIXES = [
  'www',
  'api',
  'app',
  'auth',
  'oauth',
  'admin',
  'billing',
  'portal',
  'dashboard',
  'account',
  'accounts',
  'login',
  'sso',
  'staging',
  'dev',
  'docs',
  'blog',
  'status',
]

function candidateRank(hostname: string, apex: string): [number, number, string] {
  const prefix = hostname.slice(0, -(apex.length + 1))
  const priorityIdx = PRIORITY_PREFIXES.indexOf(prefix)
  const depth = prefix.split('.').length
  return [
    priorityIdx >= 0 ? priorityIdx : PRIORITY_PREFIXES.length + depth,
    hostname.length,
    hostname,
  ]
}

export function normalizeCandidateHost(
  raw: string,
  normalizedApex: string,
  excludedHosts: ReadonlySet<string>,
): string | null {
  const suffix = `.${normalizedApex}`
  let host = normalizeHostname(raw)
  if (!host) return null
  if (host.startsWith('*.')) host = host.slice(2)
  if (!host || host.includes('*') || host.includes('@')) return null
  if (!host.endsWith(suffix)) return null
  if (host.length > 253 || !VALID_HOSTNAME_RE.test(host)) return null
  if (excludedHosts.has(host)) return null
  return host
}

export function sprawlPatternKey(prefix: string): string | null {
  const labels = prefix.split('.')
  let changed = false
  const generalized = labels.map(label => {
    if (/^pr-\d+$/.test(label)) {
      changed = true
      return 'pr-*'
    }
    if (/^deploy-preview-\d+$/.test(label)) {
      changed = true
      return 'deploy-preview-*'
    }
    if (/^preview-\d+$/.test(label)) {
      changed = true
      return 'preview-*'
    }
    const numShard = /^([a-z0-9-]+)-\d{3,}$/.exec(label)
    if (numShard) {
      changed = true
      return `${numShard[1]}-*`
    }
    const hexDeploy = /^([a-z0-9-]+)-([0-9a-f]{7,})$/.exec(label)
    if (hexDeploy && /\d/.test(hexDeploy[2])) {
      changed = true
      return `${hexDeploy[1]}-*`
    }
    return label
  })
  return changed ? generalized.join('.') : null
}

/**
 * Collapse repetitive generated preview/shard subdomains (`pr-\d+.*`, `deploy-preview-\d+.*`,
 * `preview-\d+.*`, `[a-z0-9-]+-\d{3,}.*`, hex deploy hashes) to at most 1 representative per
 * pattern so noisy preview deploys never crowd out high-signal first-party hosts.
 */
export function collapseSprawlCandidates(
  hosts: readonly string[],
  normalizedApex: string,
): string[] {
  const suffix = `.${normalizedApex}`
  const seenPatterns = new Set<string>()
  const out: string[] = []
  for (const host of hosts) {
    if (!host.endsWith(suffix)) {
      out.push(host)
      continue
    }
    const prefix = host.slice(0, -suffix.length)
    const key = sprawlPatternKey(prefix)
    if (!key) {
      out.push(host)
      continue
    }
    if (seenPatterns.has(key)) continue
    seenPatterns.add(key)
    out.push(host)
  }
  return out
}

export function rankAndCapCandidates(
  hosts: Iterable<string>,
  normalizedApex: string,
  maxCandidates: number,
  options: { collapseSprawl?: boolean } = {},
): string[] {
  const deduped = [...new Set(hosts)]
  deduped.sort((a, b) => {
    const [ar0, ar1, ar2] = candidateRank(a, normalizedApex)
    const [br0, br1, br2] = candidateRank(b, normalizedApex)
    if (ar0 !== br0) return ar0 - br0
    if (ar1 !== br1) return ar1 - br1
    return ar2.localeCompare(br2)
  })
  const filtered =
    options.collapseSprawl === false ? deduped : collapseSprawlCandidates(deduped, normalizedApex)
  return filtered.slice(0, Math.max(1, Math.min(Math.floor(maxCandidates), 200)))
}

export function extractOriginHostname(origin: string): string {
  try {
    return normalizeHostname(new URL(origin).hostname)
  } catch {
    return normalizeHostname(
      origin
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, ''),
    )
  }
}

export function collectCtHosts(
  entries: readonly { name_value?: unknown; common_name?: unknown }[],
  normalizedApex: string,
  excludedHosts: ReadonlySet<string>,
): string[] {
  const found = new Set<string>()
  const consider = (raw: string) => {
    for (const piece of raw.split(/[\r\n\s,]+/)) {
      const host = normalizeCandidateHost(piece, normalizedApex, excludedHosts)
      if (host) found.add(host)
    }
  }
  for (const entry of entries) {
    if (typeof entry?.name_value === 'string') consider(entry.name_value)
    if (typeof entry?.common_name === 'string') consider(entry.common_name)
  }
  return [...found]
}
