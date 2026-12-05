/**
 * Agentic trace value helpers: hashing, UTF-8 bounding, and numeric/text normalization.
 * Split out of `agent-trace.ts`.
 */
import { createHash } from 'node:crypto'
import { maxTracePreviewBytes, type ModelParams, type Usage } from './agent-trace-schema.ts'

export const maxArrayItems = 64

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

export function byteLength(text: string): number {
  return Buffer.byteLength(text, 'utf8')
}

/** Truncate to `maxBytes` UTF-8 bytes on a codepoint boundary. */
export function truncateUtf8(
  text: string,
  maxBytes = maxTracePreviewBytes,
): { text: string; truncated: boolean; bytes: number } {
  const totalBytes = byteLength(text)
  if (totalBytes <= maxBytes) return { text, truncated: false, bytes: totalBytes }
  const marker = '…[truncated]'
  const markerBytes = byteLength(marker)
  const budget = Math.max(0, maxBytes - markerBytes)
  const buf = Buffer.from(text, 'utf8')
  let end = Math.min(budget, buf.length)
  while (end > 0 && end < buf.length && (buf[end]! & 0xc0) === 0x80) end -= 1
  const preview = buf.subarray(0, end).toString('utf8') + marker
  return { text: preview, truncated: true, bytes: totalBytes }
}

export function finiteNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

export function optionalNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

export function textValue(value: unknown, fallback = ''): string {
  return typeof value === 'string'
    ? value
    : value === null || value === undefined
      ? fallback
      : String(value)
}

export function normalizeModelParams(input?: Partial<ModelParams> | null): ModelParams {
  return {
    temperature: optionalNumber(input?.temperature),
    thinkingLevel:
      input?.thinkingLevel === undefined ? null : textValue(input.thinkingLevel) || null,
    maxTokens: optionalNumber(input?.maxTokens),
    protocol: input?.protocol === undefined ? null : textValue(input.protocol) || null,
  }
}

export function normalizeUsage(input?: Partial<Usage> | null): Usage {
  return {
    input: finiteNumber(input?.input),
    cachedInput: finiteNumber(input?.cachedInput),
    output: finiteNumber(input?.output),
    reasoning: finiteNumber(input?.reasoning),
    costUsd: finiteNumber(input?.costUsd),
  }
}

export function idList(values: readonly string[] | undefined): string[] {
  if (!Array.isArray(values)) return []
  return values
    .slice(0, maxArrayItems)
    .map(value => textValue(value))
    .filter(value => value.length > 0)
}

/** Drop nested inline previews when an event would exceed {@link maxTraceEventBytes}. */
export function dropInlinePayloads(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(dropInlinePayloads)
  if (!value || typeof value !== 'object') return value
  const record = value as Record<string, unknown>
  const out: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(record)) {
    if (key === 'inline' && typeof entry === 'string') continue
    out[key] = dropInlinePayloads(entry)
  }
  return out
}
