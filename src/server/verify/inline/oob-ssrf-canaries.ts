/**
 * SSRF canary companions for `prove.oob`: a per-token `responseSecret` readback canary
 * (`CanaryBroker.issueReadbackToken`) and the run's air-gapped simulated IMDS target
 * (`CanaryBroker.getImdsMetadataTarget`). Evidence is a non-gating shadow beside the OOB claim: it reports
 * only whether the listener served the secret and whether the target response echoed it back — never the raw
 * secret or the synthetic IMDS credential token.
 */
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import type { VerifyCanaryBroker } from '../../verify-claims.ts'

type SsrfCanaryBroker = VerifyCanaryBroker &
  Partial<Pick<CanaryBroker, 'issueReadbackToken' | 'getImdsMetadataTarget'>>

interface ReadbackCanary {
  token: string
  url: string
  responseSecret: string
}

interface ImdsCanary {
  token: string
  metadataBaseUrl: string
  credentialsUrl: string
  imdsCanaryToken: string
}

export interface OobSsrfCanaries {
  readback: ReadbackCanary | null
  imds: ImdsCanary | null
}

/** Keys of the synthetic IMDS credential document the canary listener serves. */
const IMDS_DOCUMENT_KEYS = ['AccessKeyId', 'SecretAccessKey', 'Token', 'Expiration'] as const
const SSRF_PLACEHOLDER_RE = /\{\{(?:readbackUrl|imdsUrl|imdsBaseUrl)\}\}/

/** SSRF-class OOB probes (or any inject template naming an SSRF placeholder) get readback + IMDS canaries. */
export function mintOobSsrfCanaries(
  broker: VerifyCanaryBroker | undefined,
  runId: string,
  vulnClass: string,
  inject: unknown,
): OobSsrfCanaries {
  const none: OobSsrfCanaries = { readback: null, imds: null }
  const templ = typeof inject === 'string' ? inject : (JSON.stringify(inject ?? null) ?? '')
  if (!broker || (!/ssrf/i.test(vulnClass) && !SSRF_PLACEHOLDER_RE.test(templ))) return none
  const ssrf = broker as SsrfCanaryBroker
  const minted = ssrf.issueReadbackToken?.(runId, 'oob-ssrf-readback', undefined, {
    assignmentId: 'prove-oob-ssrf',
  })
  const imds = ssrf.getImdsMetadataTarget?.(runId, { assignmentId: 'prove-oob-ssrf' })
  return {
    readback: minted
      ? { token: minted.token, url: minted.httpUrl, responseSecret: minted.responseSecret }
      : null,
    imds: imds
      ? {
          token: imds.token,
          metadataBaseUrl: imds.metadataBaseUrl,
          credentialsUrl: imds.credentialsUrl,
          imdsCanaryToken: imds.imdsCanaryToken,
        }
      : null,
  }
}

/** Renders `{{readbackUrl}}`, `{{imdsUrl}}` (credentials URL), `{{imdsBaseUrl}}`; unminted placeholders stay literal. */
export function renderOobSsrfPlaceholders(tpl: string, canaries: OobSsrfCanaries): string {
  let out = tpl
  if (canaries.readback) out = out.split('{{readbackUrl}}').join(canaries.readback.url)
  if (canaries.imds) {
    out = out
      .split('{{imdsUrl}}')
      .join(canaries.imds.credentialsUrl)
      .split('{{imdsBaseUrl}}')
      .join(canaries.imds.metadataBaseUrl)
  }
  return out
}

function servedReceipt(
  broker: VerifyCanaryBroker,
  token: string,
  runId: string,
  kind: 'readback_served' | 'imds_hit',
): boolean {
  const hits = broker.checkCanary(token, { runId }).hits as Array<{ receiptKind?: string }>
  return hits.some(hit => hit.receiptKind === kind)
}

/** Secret-free readback / IMDS evidence; `null` when no SSRF canary was minted. */
export function summarizeOobSsrfCanaries(
  broker: VerifyCanaryBroker | undefined,
  runId: string,
  canaries: OobSsrfCanaries,
  responseBody: string | null,
): Record<string, unknown> | null {
  if (!broker || (!canaries.readback && !canaries.imds)) return null
  const body = responseBody ?? ''
  const { readback, imds } = canaries
  return {
    readback: readback
      ? {
          token: readback.token,
          url: readback.url,
          served: servedReceipt(broker, readback.token, runId, 'readback_served'),
          echoed: body.includes(readback.responseSecret),
        }
      : null,
    imds: imds
      ? {
          token: imds.token,
          credentialsUrl: imds.credentialsUrl,
          hit: servedReceipt(broker, imds.token, runId, 'imds_hit'),
          credentialEchoed: body.includes(imds.imdsCanaryToken),
          // Host transcripts redact credential-named JSON values, so a reflected IMDS document is visible by shape.
          credentialDocumentEchoed: IMDS_DOCUMENT_KEYS.every(key => body.includes(`"${key}"`)),
        }
      : null,
  }
}
