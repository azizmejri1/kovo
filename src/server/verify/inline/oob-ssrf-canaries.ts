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
  Partial<
    Pick<CanaryBroker, 'issueReadbackToken' | 'bindReadbackToToken' | 'getImdsMetadataTarget'>
  >

interface ReadbackCanary {
  token: string
  url: string
  jsonUrl: string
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
const SSRF_CLASS_RE = /ssrf|outbound[-_\s]?fetch/i
const SSRF_PLACEHOLDER_RE = /\{\{(?:readbackUrl|readbackJsonUrl|imdsUrl|imdsBaseUrl)\}\}/

export function toReadbackJsonUrl(url: string): string {
  const qIdx = url.indexOf('?')
  const base = qIdx >= 0 ? url.slice(0, qIdx) : url
  const query = qIdx >= 0 ? url.slice(qIdx) : ''
  return base.toLowerCase().endsWith('.json') ? url : `${base}.json${query}`
}

/** SSRF-class OOB probes (or any inject template naming an SSRF placeholder) get readback + IMDS canaries. */
export function mintOobSsrfCanaries(
  broker: VerifyCanaryBroker | undefined,
  runId: string,
  vulnClass: string,
  inject: unknown,
  opts?: {
    readonly handle?: { readonly token: string; readonly url: string }
    readonly force?: boolean
  },
): OobSsrfCanaries {
  const none: OobSsrfCanaries = { readback: null, imds: null }
  const templ = typeof inject === 'string' ? inject : (JSON.stringify(inject ?? null) ?? '')
  if (
    !broker ||
    (!opts?.force && !SSRF_CLASS_RE.test(vulnClass) && !SSRF_PLACEHOLDER_RE.test(templ))
  )
    return none
  const ssrf = broker as SsrfCanaryBroker
  const ownedHandle =
    opts?.handle?.token && broker.checkCanary(opts.handle.token, { runId }).found
      ? opts.handle
      : null
  const minted =
    (ownedHandle ? ssrf.bindReadbackToToken?.(ownedHandle.token, runId, ownedHandle.url) : null) ??
    ssrf.issueReadbackToken?.(runId, 'oob-ssrf-readback', undefined, {
      assignmentId: 'prove-oob-ssrf',
    })
  const imds = ssrf.getImdsMetadataTarget?.(runId, { assignmentId: 'prove-oob-ssrf' })
  return {
    readback: minted
      ? {
          token: minted.token,
          url: minted.httpUrl,
          jsonUrl: toReadbackJsonUrl(minted.httpUrl),
          responseSecret: minted.responseSecret,
        }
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

/** Renders `{{readbackUrl}}`, `{{readbackJsonUrl}}`, `{{imdsUrl}}`, `{{imdsBaseUrl}}`; unminted stay literal. */
export function renderOobSsrfPlaceholders(tpl: string, canaries: OobSsrfCanaries): string {
  let out = tpl
  if (canaries.readback) {
    out = out
      .split('{{readbackUrl}}')
      .join(canaries.readback.url)
      .split('{{readbackJsonUrl}}')
      .join(canaries.readback.jsonUrl)
  }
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

/** Enrich a `prove.oob` handle with readback / IMDS URLs when minted (upgrades `url` to `readback.url`). */
export function enrichOobHandleWithCanaries<
  T extends { readonly token: string; readonly url: string },
>(
  handle: T,
  canaries: OobSsrfCanaries,
): T & {
  readbackUrl?: string
  readbackJsonUrl?: string
  imdsUrl?: string
  imdsBaseUrl?: string
} {
  return {
    ...handle,
    url: canaries.readback?.url ?? handle.url,
    ...(canaries.readback
      ? { readbackUrl: canaries.readback.url, readbackJsonUrl: canaries.readback.jsonUrl }
      : {}),
    ...(canaries.imds
      ? { imdsUrl: canaries.imds.credentialsUrl, imdsBaseUrl: canaries.imds.metadataBaseUrl }
      : {}),
  }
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
          jsonUrl: readback.jsonUrl,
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
