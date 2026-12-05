/**
 * Portable ProofReceipt export — shared hashing, redaction, and record-digest primitives.
 */
import { createHash } from 'node:crypto'
import { redact, redactHeaders, redactPii } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { canonicalJson } from '../../core/scope/policy.ts'
import type {
  PortableCompositeReceiptRecord,
  PortableReceiptRecord,
} from './receipt-export-types.ts'

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

export function scrubText(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return zdr ? redactPii(value, { secrets }) : redact(value, secrets)
}

/** Redacted transcript body preview (first 2048 chars of the broker-recorded preview). */
export function scrubBodyPreview(
  bodyPreview: string,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): string {
  return scrubText(bodyPreview.slice(0, 2048), secrets, zdr)
}

export function scrubHeaders(
  headers: Record<string, string>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): Record<string, string> {
  const base = redactHeaders(headers, secrets)
  if (!zdr) return base
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(base)) {
    out[k] = redactPii(v, { secrets })
  }
  return out
}

export function recordDigest(record: Omit<PortableReceiptRecord, 'recordSha256'>): string {
  return sha256Hex(`kovo.receipt-record.v1\n${canonicalJson(record)}`)
}

export function compositeRecordDigest(
  record: Omit<PortableCompositeReceiptRecord, 'recordSha256'>,
): string {
  return sha256Hex(`kovo.composite-receipt-record.v1\n${canonicalJson(record)}`)
}
