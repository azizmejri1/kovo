import type { EvidenceSummary } from '../../../domain.ts'
import { redact, redactZdr } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'

/** One numbered evidence / redacted-exchange appendix entry referenced from the report body. */
export type Attachment = {
  number: number
  origin: string
  kind?: EvidenceSummary['kind']
  label?: string
  json?: string
  sources?: Attachment[]
}

export const evidenceLabels: Partial<Record<EvidenceSummary['kind'], string>> = {
  observation: 'Response observation',
  'access-policy': 'Supplied access policy records',
  analysis: 'Analysis record',
  verification: 'Deterministic verification',
  replay: 'Zero-LLM replay verification',
  exchange: 'Redacted broker exchange',
  dns: 'DNS inspection',
  tls: 'TLS handshake audit',
  browser: 'Scoped browser capture',
  'threat-model': 'Round-0 threat model',
  digest: 'Cold-graph digest',
  sast: 'Offline SAST scan',
  surface: 'Brokered surface probe',
  patch: 'Air-gapped patch verification',
  ws: 'Brokered WebSocket probe',
}

/** Redact, collapse whitespace, and escape Markdown/HTML metacharacters for single-line report copy. */
export function inline(value: string, secrets: readonly NamedSecret[]) {
  return redact(value, secrets)
    .replace(/\s+/g, ' ')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replace(/[\\`*_{}\[\]()#|~]/g, '\\$&')
}

export function linkTo({ number }: Attachment) {
  return `[Evidence ${number}](#evidence-${number})`
}

export function scrubMarkdownText(
  value: string,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): string {
  return zdr ? redactZdr(value, secrets) : redact(value, secrets)
}

export function codeSpan(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  const clean = scrubMarkdownText(value, secrets, zdr)
    .replace(/[`\r\n]+/g, ' ')
    .trim()
  return `\`${clean}\``
}
