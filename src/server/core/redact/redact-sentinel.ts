/** Opaque v9 capability-handle and anon probe-sentinel primitives (split from `src/server/redact.ts`). */

export const OPAQUE_V9_CAP_HANDLE_RE = /^cap:cap\d+$/

export const OPAQUE_V9_CAP_HANDLE_QUOTED_RE = /^"cap:cap\d+"$/

export const OPAQUE_V9_CAP_HEADER_RE = /^(?:Bearer\s+)?cap:cap\d+$/i

export const OPAQUE_V9_CAP_FOLLOWING_RE = /^\s+cap:cap\d+(?![A-Za-z0-9_:=-]|\.[A-Za-z0-9_-])/

/** `Basic <base64>` credentials; redacted only when token-shaped so prose such as `Basic authentication` stays readable. */
export const BASIC_AUTH_TOKEN_RE = /\bBasic[ \t]+([A-Za-z0-9+/=._~-]{8,})/gi

/**
 * C12-A: the broker's fixed, public, low-entropy anon header-presence probe sentinel (mirrors
 * `SYNTHETIC_INVALID_BEARER_SENTINEL` in `boundary/transport/request-admission.ts`; drift-guarded by
 * `tests/v9-c12-sentinel-flight-refresh-split.test.ts`). It is not a secret, so the exact value (optionally
 * `Bearer `-prefixed, case-insensitive) is never scrubbed; any longer/other token still redacts identically.
 */
const SYNTHETIC_PROBE_SENTINEL_VALUE_RE = /^[ \t]*(?:Bearer[ \t]+)?kovo-invalid-probe[ \t]*$/i

/** Characters that may legitimately follow the sentinel without extending it into a different token. */
const SYNTHETIC_PROBE_SENTINEL_TERMINATOR_RE = /^(?:$|[\s"'`,;)\]}>\\])/

export function isSyntheticProbeSentinelValue(value: string): boolean {
  return SYNTHETIC_PROBE_SENTINEL_VALUE_RE.test(value)
}

/** True when `match` (at `index` in `orig`) is exactly the sentinel and is not glued to further token characters. */
export function isSyntheticProbeSentinelMatch(orig: string, match: string, index: number): boolean {
  return (
    isSyntheticProbeSentinelValue(match) &&
    SYNTHETIC_PROBE_SENTINEL_TERMINATOR_RE.test(
      orig.slice(index + match.length, index + match.length + 1),
    )
  )
}

export const SYNTHETIC_PROBE_SENTINEL_HEADER_LEAD_RE =
  /^[ \t]*Bearer[ \t]+kovo-invalid-probe(?=$|[\s"'`,;)\]}>\\])/i

const SYNTHETIC_PROBE_SENTINEL_FOLLOWING_RE = /^[ \t]+kovo-invalid-probe(?=$|[\s"'`,;)\]}>\\])/i

/** Key/value match (`credentialPatterns[4]`) whose value is exactly the sentinel, or `Bearer` immediately followed by it. */
export function isSyntheticProbeSentinelKeyValue(
  match: string,
  jsonPrefix: string | undefined,
  following: string,
): boolean {
  let value = (
    jsonPrefix ? match.slice(jsonPrefix.length) : match.slice(match.search(/[:=]/) + 1)
  ).trim()
  if (
    value.length >= 2 &&
    ((value[0] === '"' && value.endsWith('"')) || (value[0] === "'" && value.endsWith("'")))
  )
    value = value.slice(1, -1)
  if (isSyntheticProbeSentinelValue(value)) return true
  return (
    !jsonPrefix && /^bearer$/i.test(value) && SYNTHETIC_PROBE_SENTINEL_FOLLOWING_RE.test(following)
  )
}
