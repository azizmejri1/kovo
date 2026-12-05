import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type {
  ExtractSiblingVerbOptions,
  SiblingVerbCandidate,
  SiblingVerbOriginIds,
} from './phase0-sibling-verbs-types.ts'

const PARAM_TOKEN_RE = /^(?::[A-Za-z_][A-Za-z0-9_-]*|\{[^}]+\}|\[[^\]]+\]|<[^>]+>)$/
const VERB_SEGMENT_RE = /^[a-z][a-z_-]{0,30}[a-z]$/
const RESOURCE_SEGMENT_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/
const PREFIX_SEGMENT_RE = /^[A-Za-z0-9_-]{1,64}$/
const VERSION_ONLY_RE = /^v\d+$/i
export const ALLOWED_RECORDED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])

interface ResourceFamilyRecord {
  prefix: string
  resource: string
  familyPath: string
  concreteIds: string[]
  existingVerbs: Set<string>
}

interface ParsedObservedRoute {
  kind: 'verb' | 'detail'
  prefix: string
  resource: string
  familyPath: string
  concreteId: string | null
  verb?: string
  templatePath: string
}

interface ObservedVerbState {
  knownTemplatesByOrigin: Map<string, Set<string>>
  familiesByOrigin: Map<string, Map<string, ResourceFamilyRecord>>
  verbsByOriginPrefix: Map<string, Map<string, Set<string>>>
  verbsBySharedPrefix: Map<string, Map<string, { origins: Set<string>; methods: Set<string> }>>
}

export function normalizeOriginSafe(raw: string): string | null {
  try {
    return new URL(raw).origin
  } catch {
    return null
  }
}

export function stripPathExtras(rawPath: string): string {
  const trimmed = rawPath.trim()
  if (!trimmed) return '/'
  let pathname = trimmed
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    try {
      pathname = new URL(trimmed).pathname || '/'
    } catch {
      pathname = trimmed
    }
  }
  const qIdx = pathname.indexOf('?')
  if (qIdx >= 0) pathname = pathname.slice(0, qIdx)
  const hIdx = pathname.indexOf('#')
  if (hIdx >= 0) pathname = pathname.slice(0, hIdx)
  if (!pathname.startsWith('/')) pathname = `/${pathname}`
  const clean = pathname.replace(/\/{2,}/g, '/').replace(/\/+$/, '')
  return clean || '/'
}

function normalizeConcreteId(rawSegment: string): string | null {
  let value = rawSegment.trim()
  if (value.includes('%')) {
    try {
      value = decodeURIComponent(value).trim()
    } catch {
      value = rawSegment.trim()
    }
  }
  if (!value || value.length > 128) return null
  if (PARAM_TOKEN_RE.test(value)) return null
  if (value === '.' || value === '..' || value.includes('..')) return null
  if (/[/\\?#\s\r\n\0]/.test(value)) return null
  return value
}

function isValidPrefix(segments: readonly string[]): boolean {
  return segments.every(
    seg => seg !== ':id' && !PARAM_TOKEN_RE.test(seg) && PREFIX_SEGMENT_RE.test(seg),
  )
}

function isValidResource(segment: string): boolean {
  return (
    segment !== ':id' &&
    !PARAM_TOKEN_RE.test(segment) &&
    RESOURCE_SEGMENT_RE.test(segment) &&
    !VERSION_ONLY_RE.test(segment)
  )
}

function canonicalTemplate(rawPath: string): string {
  return normalizeRouteTemplate(rawPath, {
    preserveCase: true,
    preserveParamNames: false,
    collapseConcreteIds: true,
  })
}

function parseObservedRoute(rawPath: string): {
  parsed: ParsedObservedRoute | null
  concretePairs: Array<{ familyPath: string; prefix: string; resource: string; concreteId: string }>
} {
  const bare = stripPathExtras(rawPath)
  const rawSegs = bare.split('/').filter(Boolean)
  const normPath = canonicalTemplate(bare)
  const normSegs = normPath.split('/').filter(Boolean)
  const concretePairs: Array<{
    familyPath: string
    prefix: string
    resource: string
    concreteId: string
  }> = []

  if (rawSegs.length === normSegs.length) {
    for (let i = 1; i < normSegs.length; i += 1) {
      if (normSegs[i] !== ':id') continue
      const prefixSegs = normSegs.slice(0, i - 1)
      const resourceSeg = normSegs[i - 1]!
      const concreteId = normalizeConcreteId(rawSegs[i]!)
      if (!isValidPrefix(prefixSegs) || !isValidResource(resourceSeg) || !concreteId) continue
      const prefix = prefixSegs.length > 0 ? `/${prefixSegs.join('/')}` : ''
      concretePairs.push({
        familyPath: `${prefix}/${resourceSeg}`,
        prefix,
        resource: resourceSeg,
        concreteId,
      })
    }
  }

  const n = normSegs.length
  if (n >= 3 && rawSegs.length === n && normSegs[n - 2] === ':id' && normSegs[n - 1] !== ':id') {
    const prefixSegs = normSegs.slice(0, n - 3)
    const resourceSeg = normSegs[n - 3]!
    const verbSeg = rawSegs[n - 1]!
    if (
      isValidPrefix(prefixSegs) &&
      isValidResource(resourceSeg) &&
      VERB_SEGMENT_RE.test(verbSeg)
    ) {
      const prefix = prefixSegs.length > 0 ? `/${prefixSegs.join('/')}` : ''
      const familyPath = `${prefix}/${resourceSeg}`
      const concreteId = normalizeConcreteId(rawSegs[n - 2]!)
      return {
        parsed: {
          kind: 'verb',
          prefix,
          resource: resourceSeg,
          familyPath,
          concreteId,
          verb: verbSeg,
          templatePath: `${familyPath}/:id/${verbSeg}`,
        },
        concretePairs,
      }
    }
  }

  if (n >= 2 && rawSegs.length === n && normSegs[n - 1] === ':id') {
    const prefixSegs = normSegs.slice(0, n - 2)
    const resourceSeg = normSegs[n - 2]!
    if (isValidPrefix(prefixSegs) && isValidResource(resourceSeg)) {
      const prefix = prefixSegs.length > 0 ? `/${prefixSegs.join('/')}` : ''
      const familyPath = `${prefix}/${resourceSeg}`
      const concreteId = normalizeConcreteId(rawSegs[n - 1]!)
      return {
        parsed: {
          kind: 'detail',
          prefix,
          resource: resourceSeg,
          familyPath,
          concreteId,
          templatePath: `${familyPath}/:id`,
        },
        concretePairs,
      }
    }
  }

  return { parsed: null, concretePairs }
}

function ensureFamily(
  familiesByOrigin: Map<string, Map<string, ResourceFamilyRecord>>,
  origin: string,
  prefix: string,
  resource: string,
  familyPath: string,
): ResourceFamilyRecord {
  let byFamily = familiesByOrigin.get(origin)
  if (!byFamily) {
    byFamily = new Map<string, ResourceFamilyRecord>()
    familiesByOrigin.set(origin, byFamily)
  }
  let rec = byFamily.get(familyPath)
  if (!rec) {
    rec = { prefix, resource, familyPath, concreteIds: [], existingVerbs: new Set<string>() }
    byFamily.set(familyPath, rec)
  }
  return rec
}

function appendUniqueId(ids: string[], candidateId: string): void {
  if (ids.length >= 8 || ids.includes(candidateId)) return
  ids.push(candidateId)
}

function iterateEntries<V>(
  source: ReadonlyMap<string, V> | Readonly<Record<string, V>> | undefined,
): Array<[string, V]> {
  if (!source) return []
  return source instanceof Map
    ? [...source.entries()]
    : Object.entries(source as Readonly<Record<string, V>>)
}

export function collectObservedVerbState(
  options: ExtractSiblingVerbOptions,
  allowedOrigins: ReadonlySet<string> | null,
): ObservedVerbState {
  const knownTemplatesByOrigin = new Map<string, Set<string>>()
  const familiesByOrigin = new Map<string, Map<string, ResourceFamilyRecord>>()
  const verbsByOriginPrefix = new Map<string, Map<string, Set<string>>>()
  const verbsBySharedPrefix = new Map<
    string,
    Map<string, { origins: Set<string>; methods: Set<string> }>
  >()

  for (const ep of options.endpoints) {
    const origin = normalizeOriginSafe(ep.origin)
    if (!origin || (allowedOrigins && !allowedOrigins.has(origin))) continue
    const normTemplate = canonicalTemplate(ep.path)
    let known = knownTemplatesByOrigin.get(origin)
    if (!known) {
      known = new Set<string>()
      knownTemplatesByOrigin.set(origin, known)
    }
    known.add(normTemplate)

    const { parsed, concretePairs } = parseObservedRoute(ep.path)
    for (const pair of concretePairs) {
      const fam = ensureFamily(
        familiesByOrigin,
        origin,
        pair.prefix,
        pair.resource,
        pair.familyPath,
      )
      appendUniqueId(fam.concreteIds, pair.concreteId)
    }
    if (!parsed) continue
    const family = ensureFamily(
      familiesByOrigin,
      origin,
      parsed.prefix,
      parsed.resource,
      parsed.familyPath,
    )
    if (parsed.concreteId) appendUniqueId(family.concreteIds, parsed.concreteId)
    if (parsed.kind !== 'verb' || !parsed.verb) continue

    family.existingVerbs.add(parsed.verb)
    const upperMethod = (ep.method ?? '').trim().toUpperCase()
    const validMethod = ALLOWED_RECORDED_METHODS.has(upperMethod) ? upperMethod : null

    const opKey = `${origin}|${parsed.prefix}`
    let localVerbs = verbsByOriginPrefix.get(opKey)
    if (!localVerbs) {
      localVerbs = new Map<string, Set<string>>()
      verbsByOriginPrefix.set(opKey, localVerbs)
    }
    let methodSet = localVerbs.get(parsed.verb)
    if (!methodSet) {
      methodSet = new Set<string>()
      localVerbs.set(parsed.verb, methodSet)
    }
    if (validMethod) methodSet.add(validMethod)

    if (parsed.prefix.length > 0) {
      let sharedVerbs = verbsBySharedPrefix.get(parsed.prefix)
      if (!sharedVerbs) {
        sharedVerbs = new Map<string, { origins: Set<string>; methods: Set<string> }>()
        verbsBySharedPrefix.set(parsed.prefix, sharedVerbs)
      }
      let sharedEntry = sharedVerbs.get(parsed.verb)
      if (!sharedEntry) {
        sharedEntry = { origins: new Set<string>(), methods: new Set<string>() }
        sharedVerbs.set(parsed.verb, sharedEntry)
      }
      sharedEntry.origins.add(origin)
      if (validMethod) sharedEntry.methods.add(validMethod)
    }
  }

  for (const [rawOrigin, paths] of iterateEntries(options.observedConcretePathsByOrigin)) {
    const origin = normalizeOriginSafe(rawOrigin)
    if (!origin || (allowedOrigins && !allowedOrigins.has(origin))) continue
    const originFamilies = familiesByOrigin.get(origin)
    if (!originFamilies) continue
    for (const rawPath of paths) {
      const { concretePairs } = parseObservedRoute(rawPath)
      for (const pair of concretePairs) {
        const existing = originFamilies.get(pair.familyPath)
        if (existing) appendUniqueId(existing.concreteIds, pair.concreteId)
      }
    }
  }

  const idsOriginEntries: Array<
    [string, ReadonlyMap<string, readonly string[]> | SiblingVerbOriginIds]
  > =
    options.idsByOrigin instanceof Map
      ? [...options.idsByOrigin.entries()]
      : options.idsByOrigin
        ? Object.entries(options.idsByOrigin)
        : []
  for (const [rawOrigin, collections] of idsOriginEntries) {
    const origin = normalizeOriginSafe(rawOrigin)
    if (!origin || (allowedOrigins && !allowedOrigins.has(origin))) continue
    for (const [rawCollectionPath, rawIds] of iterateEntries(collections)) {
      const safeIds = rawIds.map(normalizeConcreteId).filter((id): id is string => Boolean(id))
      if (safeIds.length === 0) continue
      const normCollection = canonicalTemplate(rawCollectionPath)
      const segs = normCollection.split('/').filter(Boolean)
      if (segs.length === 0) continue
      const prefixSegs = segs.slice(0, -1)
      const resourceSeg = segs[segs.length - 1]!
      if (!isValidPrefix(prefixSegs) || !isValidResource(resourceSeg)) continue
      const prefix = prefixSegs.length > 0 ? `/${prefixSegs.join('/')}` : ''
      const familyPath = `${prefix}/${resourceSeg}`
      const fam = ensureFamily(familiesByOrigin, origin, prefix, resourceSeg, familyPath)
      for (const id of safeIds) appendUniqueId(fam.concreteIds, id)
    }
  }

  return { knownTemplatesByOrigin, familiesByOrigin, verbsByOriginPrefix, verbsBySharedPrefix }
}

export function buildPriorityBuckets(
  state: ObservedVerbState,
  sortedOrigins: readonly string[],
): {
  sameOriginBuckets: Map<string, SiblingVerbCandidate[]>
  siblingOriginBuckets: Map<string, SiblingVerbCandidate[]>
} {
  const sameOriginBuckets = new Map<string, SiblingVerbCandidate[]>()
  const siblingOriginBuckets = new Map<string, SiblingVerbCandidate[]>()

  for (const origin of sortedOrigins) {
    const families = [...(state.familiesByOrigin.get(origin)?.values() ?? [])].sort((a, b) =>
      a.familyPath.localeCompare(b.familyPath),
    )
    const knownTemplates = state.knownTemplatesByOrigin.get(origin) ?? new Set<string>()
    const emittedTemplates = new Set<string>()
    const sameList: SiblingVerbCandidate[] = []
    const siblingList: SiblingVerbCandidate[] = []

    for (const family of families) {
      if (family.concreteIds.length === 0) continue
      const concreteId = family.concreteIds[0]!
      const encodedId = encodeURIComponent(concreteId)

      const localVerbs = state.verbsByOriginPrefix.get(`${origin}|${family.prefix}`)
      if (localVerbs) {
        for (const verb of [...localVerbs.keys()].sort((a, b) => a.localeCompare(b))) {
          if (
            family.existingVerbs.has(verb) ||
            verb.toLowerCase() === family.resource.toLowerCase()
          )
            continue
          const templatePath = `${family.familyPath}/:id/${verb}`
          if (knownTemplates.has(templatePath) || emittedTemplates.has(templatePath)) continue
          emittedTemplates.add(templatePath)
          sameList.push({
            origin,
            prefix: family.prefix,
            resource: family.resource,
            concreteId,
            verb,
            concretePath: `${family.familyPath}/${encodedId}/${verb}`,
            templatePath,
            sourceScope: 'same_origin',
            observedMethods: [...(localVerbs.get(verb) ?? [])].sort(),
          })
        }
      }

      if (family.prefix.length > 0) {
        const sharedVerbs = state.verbsBySharedPrefix.get(family.prefix)
        if (sharedVerbs) {
          for (const verb of [...sharedVerbs.keys()].sort((a, b) => a.localeCompare(b))) {
            if (
              family.existingVerbs.has(verb) ||
              verb.toLowerCase() === family.resource.toLowerCase()
            )
              continue
            const sharedInfo = sharedVerbs.get(verb)!
            if (![...sharedInfo.origins].some(o => o !== origin)) continue
            const templatePath = `${family.familyPath}/:id/${verb}`
            if (knownTemplates.has(templatePath) || emittedTemplates.has(templatePath)) continue
            emittedTemplates.add(templatePath)
            siblingList.push({
              origin,
              prefix: family.prefix,
              resource: family.resource,
              concreteId,
              verb,
              concretePath: `${family.familyPath}/${encodedId}/${verb}`,
              templatePath,
              sourceScope: 'sibling_origin',
              observedMethods: [...sharedInfo.methods].sort(),
            })
          }
        }
      }
    }

    if (sameList.length > 0) sameOriginBuckets.set(origin, sameList)
    if (siblingList.length > 0) siblingOriginBuckets.set(origin, siblingList)
  }

  return { sameOriginBuckets, siblingOriginBuckets }
}

export function drainRoundRobin(
  bucketsByOrigin: Map<string, SiblingVerbCandidate[]>,
  sortedOrigins: readonly string[],
  perOriginCounts: Map<string, number>,
  selected: SiblingVerbCandidate[],
  maxPerOrigin: number,
  maxTotal: number,
): void {
  const cursors = new Map<string, number>()
  let advanced = true
  while (advanced && selected.length < maxTotal) {
    advanced = false
    for (const origin of sortedOrigins) {
      if (selected.length >= maxTotal) break
      const bucket = bucketsByOrigin.get(origin)
      if (!bucket || bucket.length === 0) continue
      const used = perOriginCounts.get(origin) ?? 0
      if (used >= maxPerOrigin) continue
      const idx = cursors.get(origin) ?? 0
      if (idx >= bucket.length) continue
      selected.push(bucket[idx]!)
      cursors.set(origin, idx + 1)
      perOriginCounts.set(origin, used + 1)
      advanced = true
    }
  }
}
