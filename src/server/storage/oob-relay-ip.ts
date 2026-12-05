/**
 * Source-IP helpers for OOB callback ingest: IP normalization, allowlist matching, and the
 * bounded-memory (LRU) per-IP rate limiter.
 */
import type { OobIpRateLimitResult } from './oob-relay-types.ts'

const HARD_MAX_TRACKED_SOURCE_IPS = 65_536
const LRU_EXPIRED_PROBE_LIMIT = 8

interface IpWindowEntry {
  windowStart: number
  count: number
}

/**
 * Bounded-memory (LRU) per-IP fixed-window rate limiter for OOB callback ingest.
 *
 * Guarantees O(1) memory and O(1) time per check even under spoofed-IP floods:
 *  - Active entries are refreshed to the MRU tail on every access.
 *  - When full, up to `LRU_EXPIRED_PROBE_LIMIT` oldest entries are checked for expiry before
 *    evicting the least-recently-used entry.
 */
export class BoundedIpRateLimiter {
  private readonly entries = new Map<string, IpWindowEntry>()
  readonly maxPerWindow: number
  readonly windowMs: number
  readonly maxTrackedIps: number

  constructor(options: { maxPerWindow: number; windowMs: number; maxTrackedIps: number }) {
    this.maxPerWindow = Math.max(1, Math.trunc(options.maxPerWindow))
    this.windowMs = Math.max(100, Math.trunc(options.windowMs))
    this.maxTrackedIps = Math.max(
      1,
      Math.min(HARD_MAX_TRACKED_SOURCE_IPS, Math.trunc(options.maxTrackedIps)),
    )
  }

  get size(): number {
    return this.entries.size
  }

  consume(rawIp: string | undefined, now: number): OobIpRateLimitResult {
    const key = normalizeIp(rawIp) || '(unknown)'
    let entry = this.entries.get(key)
    if (entry) {
      // Refresh LRU position.
      this.entries.delete(key)
      if (now - entry.windowStart >= this.windowMs) {
        entry = { windowStart: now, count: 0 }
      }
      this.entries.set(key, entry)
    } else {
      if (this.entries.size >= this.maxTrackedIps) {
        this.evictOne(now)
      }
      entry = { windowStart: now, count: 0 }
      this.entries.set(key, entry)
    }

    const resetAt = entry.windowStart + this.windowMs
    if (entry.count >= this.maxPerWindow) {
      return {
        allowed: false,
        sourceIp: key,
        count: entry.count,
        limit: this.maxPerWindow,
        resetAt,
      }
    }
    entry.count += 1
    return {
      allowed: true,
      sourceIp: key,
      count: entry.count,
      limit: this.maxPerWindow,
      resetAt,
    }
  }

  private evictOne(now: number): void {
    let checked = 0
    let oldestKey: string | undefined
    for (const [k, v] of this.entries) {
      if (oldestKey === undefined) oldestKey = k
      if (now - v.windowStart >= this.windowMs) {
        this.entries.delete(k)
        return
      }
      checked += 1
      if (checked >= LRU_EXPIRED_PROBE_LIMIT) break
    }
    if (oldestKey !== undefined) {
      this.entries.delete(oldestKey)
    }
  }
}

export function normalizeIp(raw: string | undefined): string {
  const ip = (raw ?? '').trim().toLowerCase()
  if (ip.startsWith('::ffff:') && ip.includes('.')) return ip.slice('::ffff:'.length)
  return ip
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let out = 0
  for (const part of parts) {
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    out = (out << 8) | n
  }
  return out >>> 0
}

/** Exact IP, IPv4 CIDR, or `*` wildcard. IPv6 is compared textually. */
export function ipInAllowlist(rawIp: string | undefined, allowlist: readonly string[]): boolean {
  if (allowlist.length === 0) return true
  const ip = normalizeIp(rawIp)
  if (!ip) return false
  for (const entryRaw of allowlist) {
    const entry = entryRaw.trim().toLowerCase()
    if (!entry) continue
    if (entry === '*') return true
    const [base, bitsRaw] = entry.split('/')
    const bits = bitsRaw === undefined ? null : Number(bitsRaw)
    if (bits === null) {
      if (normalizeIp(base) === ip) return true
      continue
    }
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) continue
    const baseInt = ipv4ToInt(normalizeIp(base))
    const ipInt = ipv4ToInt(ip)
    if (baseInt === null || ipInt === null) continue
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
    if ((baseInt & mask) === (ipInt & mask)) return true
  }
  return false
}
