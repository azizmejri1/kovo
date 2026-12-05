import { redactHost } from './redact-host.ts'
import type { NamedSecret } from './redact-types.ts'
import { getCachedEncodingVariants } from './redact-variants.ts'

/** Aho-Corasick exact + encoded secret matcher and its bounded caches (split from `src/server/redact.ts`). */

const AC_PREFIX_DEPTH = 16

const AC_BUCKET_SPLIT_THRESHOLD = 8

const AC_MAX_SPLIT_DEPTH = 256

export interface SecretMatcherOptions {
  minLength?: number
  maxSecrets?: number
  variantMinLengthFloor?: number
}

interface MatchSpan {
  start: number
  end: number
  placeholder: string
}

/**
 * Compiled multi-needle matcher backed by an adaptive-depth prefix Aho-Corasick trie.
 * Compiles variants + automaton once per secret set and scrubs arbitrary strings in linear O(n + matches) time.
 */
export class SecretMatcher {
  readonly secretCount: number
  readonly needleCount: number
  readonly minNeedleLength: number
  readonly dedupedSecrets: readonly NamedSecret[]
  private readonly needles: readonly string[]
  private readonly placeholders: readonly string[]
  private readonly primarySecretIdx: readonly number[]
  private readonly sharedSecretIndices: ReadonlyMap<number, readonly number[]>
  private readonly onlyChar: readonly number[]
  private readonly onlyChild: readonly number[]
  private readonly branch: ReadonlyArray<Map<number, number> | undefined>
  private readonly bucket: ReadonlyArray<number[] | undefined>
  private readonly depth: readonly number[]
  private readonly fail: Int32Array
  private readonly dict: Int32Array

  constructor(
    dedupedSecrets: readonly NamedSecret[],
    needles: readonly string[],
    placeholders: readonly string[],
    primarySecretIdx: readonly number[],
    sharedSecretIndices: ReadonlyMap<number, readonly number[]>,
    minNeedleLength: number,
  ) {
    this.dedupedSecrets = dedupedSecrets
    this.secretCount = dedupedSecrets.length
    this.needles = needles
    this.needleCount = needles.length
    this.placeholders = placeholders
    this.primarySecretIdx = primarySecretIdx
    this.sharedSecretIndices = sharedSecretIndices
    this.minNeedleLength = minNeedleLength

    const onlyChar: number[] = [-1]
    const onlyChild: number[] = [-1]
    const branch: Array<Map<number, number> | undefined> = [undefined]
    const bucket: Array<number[] | undefined> = [undefined]
    const depth: number[] = [0]

    const getNext = (state: number, ch: number): number | undefined => {
      const oc = onlyChar[state]!
      if (oc === ch) return onlyChild[state]!
      const map = branch[state]
      return map ? map.get(ch) : undefined
    }

    const addEdge = (state: number, ch: number, nxt: number): void => {
      const oc = onlyChar[state]!
      if (oc === -1) {
        onlyChar[state] = ch
        onlyChild[state] = nxt
      } else if (oc >= 0) {
        const map = new Map<number, number>()
        map.set(oc, onlyChild[state]!)
        map.set(ch, nxt)
        onlyChar[state] = -2
        onlyChild[state] = -1
        branch[state] = map
      } else {
        branch[state]!.set(ch, nxt)
      }
    }

    const newNode = (d: number): number => {
      const id = onlyChar.length
      onlyChar.push(-1)
      onlyChild.push(-1)
      branch.push(undefined)
      bucket.push(undefined)
      depth.push(d)
      return id
    }

    for (let ni = 0; ni < needles.length; ni += 1) {
      const w = needles[ni]!
      const lim = Math.min(w.length, AC_PREFIX_DEPTH)
      let cur = 0
      for (let i = 0; i < lim; i += 1) {
        const ch = w.charCodeAt(i)
        let nxt = getNext(cur, ch)
        if (nxt === undefined) {
          nxt = newNode(i + 1)
          addEdge(cur, ch, nxt)
        }
        cur = nxt
      }
      const b = bucket[cur]
      if (!b) bucket[cur] = [ni]
      else b.push(ni)
    }

    // Adaptively split oversized buckets (e.g. thousands of tokens sharing a long prefix)
    // so worst-case matching remains linear in text length.
    for (let st = 0; st < bucket.length; st += 1) {
      const b = bucket[st]
      if (!b || b.length <= AC_BUCKET_SPLIT_THRESHOLD) continue
      const d = depth[st]!
      if (d >= AC_MAX_SPLIT_DEPTH) continue
      const stay: number[] = []
      for (const ni of b) {
        const w = needles[ni]!
        if (w.length <= d) {
          stay.push(ni)
          continue
        }
        const ch = w.charCodeAt(d)
        let nxt = getNext(st, ch)
        if (nxt === undefined) {
          nxt = newNode(d + 1)
          addEdge(st, ch, nxt)
        }
        const nb = bucket[nxt]
        if (!nb) bucket[nxt] = [ni]
        else nb.push(ni)
      }
      bucket[st] = stay.length > 0 ? stay : undefined
    }

    const fail = new Int32Array(onlyChar.length)
    const dict = new Int32Array(onlyChar.length).fill(-1)
    const queue: number[] = []
    if (onlyChar[0]! >= 0) {
      const child = onlyChild[0]!
      fail[child] = 0
      queue.push(child)
    } else if (onlyChar[0] === -2) {
      for (const child of branch[0]!.values()) {
        fail[child] = 0
        queue.push(child)
      }
    }

    for (let qi = 0; qi < queue.length; qi += 1) {
      const u = queue[qi]!
      const fu = fail[u]!
      dict[u] = bucket[fu] ? fu : dict[fu]!
      const oc = onlyChar[u]!
      if (oc >= 0) {
        const v = onlyChild[u]!
        let f = fu
        while (f !== 0 && getNext(f, oc) === undefined) f = fail[f]!
        fail[v] = getNext(f, oc) ?? 0
        queue.push(v)
      } else if (oc === -2) {
        for (const [ch, v] of branch[u]!) {
          let f = fu
          while (f !== 0 && getNext(f, ch) === undefined) f = fail[f]!
          fail[v] = getNext(f, ch) ?? 0
          queue.push(v)
        }
      }
    }

    this.onlyChar = onlyChar
    this.onlyChild = onlyChild
    this.branch = branch
    this.bucket = bucket
    this.depth = depth
    this.fail = fail
    this.dict = dict
  }

  private step(state: number, ch: number): number {
    const oc = this.onlyChar[state]!
    if (oc === ch) return this.onlyChild[state]!
    if (oc === -2) {
      const hit = this.branch[state]!.get(ch)
      if (hit !== undefined) return hit
    }
    let s = state
    while (s !== 0) {
      s = this.fail[s]!
      const soc = this.onlyChar[s]!
      if (soc === ch) return this.onlyChild[s]!
      if (soc === -2) {
        const hit = this.branch[s]!.get(ch)
        if (hit !== undefined) return hit
      }
    }
    return 0
  }

  /** Replaces all exact & encoded secret variants in longest-first order in a single linear pass. */
  redact(text: string): string {
    if (!text || this.needleCount === 0 || text.length < this.minNeedleLength) return text
    const candidates: MatchSpan[] = []
    let state = 0
    for (let i = 0; i < text.length; i += 1) {
      state = this.step(state, text.charCodeAt(i))
      let d = this.bucket[state] ? state : this.dict[state]!
      while (d !== -1) {
        const b = this.bucket[d]!
        const nodeDepth = this.depth[d]!
        const start = i - nodeDepth + 1
        for (let bi = 0; bi < b.length; bi += 1) {
          const ni = b[bi]!
          const needle = this.needles[ni]!
          const end = start + needle.length
          if (
            end <= text.length &&
            (needle.length === nodeDepth || text.startsWith(needle, start))
          ) {
            candidates.push({ start, end, placeholder: this.placeholders[ni]! })
          }
        }
        d = this.dict[d]!
      }
    }

    if (candidates.length === 0) return text
    if (candidates.length === 1) {
      const c = candidates[0]!
      return text.slice(0, c.start) + c.placeholder + text.slice(c.end)
    }

    candidates.sort((a, b) => b.end - b.start - (a.end - a.start) || a.start - b.start)
    const accepted = selectNonOverlappingSpans(candidates, text.length)
    const parts: string[] = []
    let cursor = 0
    for (const span of accepted) {
      parts.push(text.slice(cursor, span.start), span.placeholder)
      cursor = span.end
    }
    parts.push(text.slice(cursor))
    return parts.join('')
  }

  /** Returns indices into `this.dedupedSecrets` for any secret whose variant occurs in `text`. */
  findMatchedSecretIndices(text: string): Set<number> {
    const matched = new Set<number>()
    if (!text || this.needleCount === 0 || text.length < this.minNeedleLength) return matched
    let state = 0
    for (let i = 0; i < text.length; i += 1) {
      state = this.step(state, text.charCodeAt(i))
      let d = this.bucket[state] ? state : this.dict[state]!
      while (d !== -1) {
        const b = this.bucket[d]!
        const nodeDepth = this.depth[d]!
        const start = i - nodeDepth + 1
        for (let bi = 0; bi < b.length; bi += 1) {
          const ni = b[bi]!
          const needle = this.needles[ni]!
          if (
            start + needle.length <= text.length &&
            (needle.length === nodeDepth || text.startsWith(needle, start))
          ) {
            matched.add(this.primarySecretIdx[ni]!)
            const extra = this.sharedSecretIndices.get(ni)
            if (extra) {
              for (const si of extra) matched.add(si)
            }
          }
        }
        d = this.dict[d]!
      }
    }
    return matched
  }
}

function selectNonOverlappingSpans(
  sortedCandidates: readonly MatchSpan[],
  textLength: number,
): MatchSpan[] {
  if (sortedCandidates.length <= 256) {
    const accepted: MatchSpan[] = []
    for (const cand of sortedCandidates) {
      let lo = 0
      let hi = accepted.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (accepted[mid]!.end <= cand.start) lo = mid + 1
        else hi = mid
      }
      if (lo < accepted.length && accepted[lo]!.start < cand.end) continue
      accepted.splice(lo, 0, cand)
    }
    return accepted
  }

  const used = new Uint8Array(textLength)
  const accepted: MatchSpan[] = []
  for (const cand of sortedCandidates) {
    if (used[cand.start] || used[cand.end - 1]) continue
    if (used.subarray(cand.start, cand.end).includes(1)) continue
    used.fill(1, cand.start, cand.end)
    accepted.push(cand)
  }
  accepted.sort((a, b) => a.start - b.start)
  return accepted
}

const EMPTY_SECRET_MATCHER = new SecretMatcher([], [], [], [], new Map(), Infinity)

interface WeakMatcherEntry {
  minLen: number
  maxSecrets: number
  variantFloor: number
  rawSnapshot: readonly NamedSecret[]
  matcher: SecretMatcher
}

interface LruMatcherEntry {
  minLen: number
  variantFloor: number
  deduped: readonly NamedSecret[]
  matcher: SecretMatcher
}

const matcherWeakCache = new WeakMap<readonly NamedSecret[], WeakMatcherEntry>()

const matcherLruCache = new Map<string, LruMatcherEntry>()

function hashSecretList(
  secrets: readonly NamedSecret[],
  minLen: number,
  variantFloor: number,
): string {
  let h1 = 2166136261 ^ minLen
  let h2 = 2166136261 ^ variantFloor
  for (let i = 0; i < secrets.length; i += 1) {
    const { value, placeholder } = secrets[i]!
    for (let j = 0; j < value.length; j += 1) {
      h1 = Math.imul(h1 ^ value.charCodeAt(j), 16777619)
    }
    h1 = Math.imul(h1 ^ 0xff, 16777619)
    for (let j = 0; j < placeholder.length; j += 1) {
      h2 = Math.imul(h2 ^ placeholder.charCodeAt(j), 16777619)
    }
    h2 = Math.imul(h2 ^ 0xff, 16777619)
  }
  return `${secrets.length}:${minLen}:${variantFloor}:${h1 >>> 0}:${h2 >>> 0}`
}

/**
 * Compiles (or retrieves from bounded LRU/WeakMap cache) a deduplicated, bounded `SecretMatcher`
 * for exact + encoded secret scrubbing.
 */
export function compileSecretMatcher(
  secrets: readonly NamedSecret[] = [],
  options: SecretMatcherOptions = {},
): SecretMatcher {
  const {
    DEFAULT_MAX_EXACT_SECRETS,
    MAX_EXACT_SECRET_CHARS,
    MAX_MATCHER_LRU_ENTRIES,
    MAX_SECRET_VARIANT_INPUT_CHARS,
    sameSecretEntries,
  } = redactHost()
  if (secrets.length === 0) return EMPTY_SECRET_MATCHER
  const minLen = Math.max(1, options.minLength ?? 4)
  const maxSecrets = Math.max(1, options.maxSecrets ?? DEFAULT_MAX_EXACT_SECRETS)
  const variantFloor = Math.min(options.variantMinLengthFloor ?? 4, minLen)

  const weakHit = matcherWeakCache.get(secrets)
  if (
    weakHit &&
    weakHit.minLen === minLen &&
    weakHit.maxSecrets === maxSecrets &&
    weakHit.variantFloor === variantFloor &&
    sameSecretEntries(weakHit.rawSnapshot, secrets)
  ) {
    return weakHit.matcher
  }

  const deduped: NamedSecret[] = []
  const seenValues = new Set<string>()
  for (let i = 0; i < secrets.length; i += 1) {
    const s = secrets[i]
    if (!s || !s.value || s.value.length < minLen) continue
    const boundedVal =
      s.value.length > MAX_EXACT_SECRET_CHARS ? s.value.slice(0, MAX_EXACT_SECRET_CHARS) : s.value
    if (seenValues.has(boundedVal)) continue
    seenValues.add(boundedVal)
    deduped.push(boundedVal === s.value ? s : { value: boundedVal, placeholder: s.placeholder })
    if (deduped.length >= maxSecrets) break
  }

  if (deduped.length === 0) return EMPTY_SECRET_MATCHER

  const cacheKey = hashSecretList(deduped, minLen, variantFloor)
  const lruHit = matcherLruCache.get(cacheKey)
  if (
    lruHit &&
    lruHit.minLen === minLen &&
    lruHit.variantFloor === variantFloor &&
    sameSecretEntries(lruHit.deduped, deduped)
  ) {
    matcherLruCache.delete(cacheKey)
    matcherLruCache.set(cacheKey, lruHit)
    matcherWeakCache.set(secrets, {
      minLen,
      maxSecrets,
      variantFloor,
      rawSnapshot: secrets.map(s => ({ value: s.value, placeholder: s.placeholder })),
      matcher: lruHit.matcher,
    })
    return lruHit.matcher
  }

  const needles: string[] = []
  const placeholders: string[] = []
  const primarySecretIdx: number[] = []
  const sharedSecretIndices = new Map<number, number[]>()
  const needleToIdx = new Map<string, number>()
  let minNeedleLength = Infinity

  for (let si = 0; si < deduped.length; si += 1) {
    const secret = deduped[si]!
    const forms =
      secret.value.length > MAX_SECRET_VARIANT_INPUT_CHARS
        ? [secret.value]
        : getCachedEncodingVariants(secret.value, variantFloor)
    for (let fi = 0; fi < forms.length; fi += 1) {
      const variant = forms[fi]!
      const existingIdx = needleToIdx.get(variant)
      if (existingIdx !== undefined) {
        if (primarySecretIdx[existingIdx] !== si) {
          let extra = sharedSecretIndices.get(existingIdx)
          if (!extra) {
            extra = []
            sharedSecretIndices.set(existingIdx, extra)
          }
          if (!extra.includes(si)) extra.push(si)
        }
        continue
      }
      const ni = needles.length
      needleToIdx.set(variant, ni)
      needles.push(variant)
      placeholders.push(secret.placeholder)
      primarySecretIdx.push(si)
      if (variant.length < minNeedleLength) minNeedleLength = variant.length
    }
  }

  const matcher =
    needles.length === 0
      ? EMPTY_SECRET_MATCHER
      : new SecretMatcher(
          deduped,
          needles,
          placeholders,
          primarySecretIdx,
          sharedSecretIndices,
          minNeedleLength,
        )

  if (matcherLruCache.size >= MAX_MATCHER_LRU_ENTRIES) {
    const oldest = matcherLruCache.keys().next().value
    if (oldest !== undefined) matcherLruCache.delete(oldest)
  }
  matcherLruCache.set(cacheKey, { minLen, variantFloor, deduped, matcher })
  matcherWeakCache.set(secrets, {
    minLen,
    maxSecrets,
    variantFloor,
    rawSnapshot: secrets.map(s => ({ value: s.value, placeholder: s.placeholder })),
    matcher,
  })
  return matcher
}
