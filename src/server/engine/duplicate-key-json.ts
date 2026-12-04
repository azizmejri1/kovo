/**
 * Duplicate-key JSON body builder for `http_send` `duplicateKeyEntries` (parser-differential probes).
 *
 * `JSON.stringify` cannot emit repeated object keys, so the body is assembled verbatim from ordered
 * `[key, value]` pairs. Delivery stays on the brokered transport seam; the retired raw-socket
 * last-byte race primitive (V9-A3) is superseded by the brokered `race_burst` tool.
 */
export function buildDuplicateKeyJsonBody(entries: ReadonlyArray<readonly [string, unknown]>): string {
  const parts: string[] = []
  for (let i = 0; i < entries.length; i++) {
    const [key, value] = entries[i]!
    if (typeof key !== 'string') {
      throw new TypeError(`Duplicate-key JSON entry at index ${i} must have a string key`)
    }
    const serializedValue = JSON.stringify(value)
    if (serializedValue === undefined) {
      throw new TypeError(`Duplicate-key JSON entry "${key}" at index ${i} has a non-JSON-serializable value`)
    }
    parts.push(`${JSON.stringify(key)}:${serializedValue}`)
  }
  return `{${parts.join(',')}}`
}
