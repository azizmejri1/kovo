/**
 * Pure R3-05 confirmation-kernel `signed_url_mint` Variant A (`key_traversal`) evaluator (W4-A3).
 *
 * Same-persona 2xx control vs 2xx probe: the probe must differ in a single parameter carrying a
 * traversal/separator construct, keep host & bucket (host/bucket differences are non-evidence), and
 * be re-signed by the server with a distinct non-echoed signature for a path escaping the control
 * parent prefix; an optional in-prefix ablation arm must stay inside the control prefix.
 * Extracted unchanged from `assessSignedUrlMintDifferential` (`signed-url-mint.ts`).
 */
import { carrierEchoesSignedUrlNeedles, hasTraversalOrSeparatorDifferential } from '../../proof-kernel/reflection.ts'
import { extractSignedCloudUrls, hasPathInjectionIntoNestedDir, normalizedPersonaHandle } from './signed-url-exchange.ts'
import type { ParsedSignedCloudUrl, SignedUrlMintAssessment, SignedUrlMintContext } from './signed-url-parse.ts'

/** Variant A evaluator over an already gate-checked control/probe context. */
export function assessKeyTraversalVariant(ctx: SignedUrlMintContext): SignedUrlMintAssessment {
  const { input, control, probe, ablation, fail, ctlCarrier, prbCarrier, ablCarrier, nonEchoedProbeUrls } = ctx
  const ctlPersona = normalizedPersonaHandle(control.actorHandle ?? control.wireCredentialProvenance?.personaHandle)
  const prbPersona = normalizedPersonaHandle(probe.actorHandle ?? probe.wireCredentialProvenance?.personaHandle)
  const ctlSess = (input.controlSessionId ?? control.wireCredentialProvenance?.session ?? null) || null
  const prbSess = (input.probeSessionId ?? probe.wireCredentialProvenance?.session ?? null) || null
  const ctlAuthed = Boolean(ctlPersona || ctlSess || control.wireCredentialProvenance?.authenticated)
  const prbAuthed = Boolean(prbPersona || prbSess || probe.wireCredentialProvenance?.authenticated)
  if (ctlPersona !== prbPersona || ctlSess !== prbSess || ctlAuthed !== prbAuthed) {
    return fail(
      'signed_url_persona_mismatch',
      ['same_persona_control_and_probe'],
      `Signed-URL key_traversal rejected (R4-C-6): control (${ctlPersona ?? 'anon'}) and probe (${prbPersona ?? 'anon'}) must execute under the exact same persona/session.`,
    )
  }

  const ctlExtracted = extractSignedCloudUrls(control)
  if (ctlExtracted.urls.length === 0) {
    return fail(
      'signed_url_control_missing',
      ['control_signed_url'],
      'Control returned 2xx but did not contain a valid cloud-storage signed URL for baseline comparison.',
    )
  }
  const nonEchoedControlUrls = ctlExtracted.urls.filter(u => !carrierEchoesSignedUrlNeedles(ctlCarrier, [u.signature, u.rawUrl]))
  if (nonEchoedControlUrls.length === 0) {
    return fail(
      'signed_url_control_echoed',
      ['server_generated_control_signature'],
      'Control signed URL or cryptographic signature was echoed from the normalized control request carrier.',
    )
  }
  if (ctlCarrier.raw === prbCarrier.raw) {
    return fail(
      'signed_url_identical_request',
      ['differing_probe_input'],
      'Control and probe requests are identical; a traversal differential requires distinct control vs probe input.',
    )
  }

  const hasBoundTraversalInput = hasTraversalOrSeparatorDifferential(ctlCarrier, prbCarrier, 'single_param')
  const ablationUrls = (() => {
    if (!ablation || !ablCarrier) return null
    if (ablation.status === null || ablation.status < 200 || ablation.status >= 300) return []
    return extractSignedCloudUrls(ablation).urls.filter(u => !carrierEchoesSignedUrlNeedles(ablCarrier, [u.signature, u.rawUrl]))
  })()

  const { escape, sawSameSignature, sawNoEscape, sawHostOrBucketOnly, sawNoTraversalInput, sawAblationEscaped } = scanKeyTraversalEscapes(ctx, nonEchoedControlUrls, hasBoundTraversalInput, ablationUrls)
  if (escape) return escape
  if (sawAblationEscaped) {
    return fail(
      'signed_url_ablation_escaped',
      ['in_prefix_ablation_control'],
      'In-prefix ablation arm also escaped the control directory prefix; prefix change is not bound to the traversal construct.',
    )
  }
  if (sawNoTraversalInput) {
    return fail(
      'signed_url_no_traversal_input',
      ['traversal_or_separator_input'],
      'Signed-URL key_traversal rejected (R4-C-6): probe must differ in a single parameter carrying a traversal or path-separator construct (benign multi-folder presign is not CWE-22).',
    )
  }
  if (sawHostOrBucketOnly && !sawNoEscape) {
    return fail(
      'signed_url_host_or_bucket_non_evidence',
      ['bound_prefix_traversal'],
      'Signed-URL key_traversal rejected (R4-C-6): host/bucket differences alone are non-evidence without a bound prefix traversal.',
    )
  }
  if (sawSameSignature && !sawNoEscape) {
    return fail(
      'signed_url_identical_signature',
      ['distinct_server_signature'],
      'Control and probe returned the identical cryptographic signature; the server did not re-sign a traversed object path.',
    )
  }
  return fail(
    'signed_url_no_prefix_escape',
    ['canonical_prefix_or_bucket_escape'],
    'Probe signed URL remained inside the control directory/prefix with no parent-prefix escape.',
    {
      controlPathname: nonEchoedControlUrls[0]?.canonicalPathname ?? null,
      probePathname: nonEchoedProbeUrls[0]?.canonicalPathname ?? null,
    },
  )
}

interface KeyTraversalScan {
  /** The confirmed escape assessment (first qualifying probe/control URL pair), if any. */
  escape: SignedUrlMintAssessment | null
  sawSameSignature: boolean
  sawNoEscape: boolean
  sawHostOrBucketOnly: boolean
  sawNoTraversalInput: boolean
  sawAblationEscaped: boolean
}

/** Pairwise probe x control signed-URL scan for a bound parent-prefix escape. */
function scanKeyTraversalEscapes(
  ctx: SignedUrlMintContext,
  nonEchoedControlUrls: readonly ParsedSignedCloudUrl[],
  hasBoundTraversalInput: boolean,
  ablationUrls: readonly ParsedSignedCloudUrl[] | null,
): KeyTraversalScan {
  const { ablation, prbCarrier, ctlStatus, prbStatus, nonEchoedProbeUrls } = ctx
  let sawSameSignature = false
  let sawNoEscape = false
  let sawHostOrBucketOnly = false
  let sawNoTraversalInput = false
  let sawAblationEscaped = false
  for (const prbUrl of nonEchoedProbeUrls) {
    for (const ctlUrl of nonEchoedControlUrls) {
      if (ctlUrl.signature === prbUrl.signature) {
        sawSameSignature = true
        continue
      }
      const hostEscaped = prbUrl.host !== ctlUrl.host
      const bucketEscaped = prbUrl.bucket !== ctlUrl.bucket
      if (hostEscaped || bucketEscaped) {
        sawHostOrBucketOnly = true
        continue
      }
      const escapedParentPrefix = !prbUrl.normalizedParentDir.startsWith(ctlUrl.normalizedParentDir)
      const injectedNestedDir = !escapedParentPrefix && hasPathInjectionIntoNestedDir(ctlUrl, prbUrl, prbCarrier)
      if (escapedParentPrefix || injectedNestedDir) {
        if (!hasBoundTraversalInput) {
          sawNoTraversalInput = true
          continue
        }
        if (ablationUrls && ablationUrls.length > 0) {
          const ablationStaysInPrefix = ablationUrls.some(
            au => au.host === ctlUrl.host && au.bucket === ctlUrl.bucket && au.normalizedParentDir.startsWith(ctlUrl.normalizedParentDir),
          )
          if (!ablationStaysInPrefix) {
            sawAblationEscaped = true
            continue
          }
        }
        const escapeKind = escapedParentPrefix ? 'parent_prefix_escape' : 'injected_prefix_escape'
        const escape: SignedUrlMintAssessment = {
          confirmed: true,
          variant: 'key_traversal',
          provider: prbUrl.provider,
          reason: `Server re-signed a canonicalized ${prbUrl.provider} object path (${prbUrl.canonicalPathname}) escaping control prefix (${ctlUrl.parentDir}) via ${escapeKind} with a distinct server-generated cryptographic signature (${prbUrl.signatureParam}).`,
          rejectedBy: null,
          missingEvidence: [],
          evidence: {
            variant: 'key_traversal',
            escapeKind,
            provider: prbUrl.provider,
            controlStatus: ctlStatus,
            probeStatus: prbStatus,
            controlHost: ctlUrl.host,
            probeHost: prbUrl.host,
            controlBucket: ctlUrl.bucket,
            probeBucket: prbUrl.bucket,
            controlPathname: ctlUrl.canonicalPathname,
            probePathname: prbUrl.canonicalPathname,
            controlParentDir: ctlUrl.parentDir,
            probeParentDir: prbUrl.parentDir,
            signatureParam: prbUrl.signatureParam,
            algorithm: prbUrl.algorithm,
            signatureDistinct: true,
            ...(ablation ? { ablationVerifiedInPrefix: Boolean(ablationUrls && ablationUrls.length > 0) } : {}),
          },
        }
        return { escape, sawSameSignature, sawNoEscape, sawHostOrBucketOnly, sawNoTraversalInput, sawAblationEscaped }
      }
      sawNoEscape = true
    }
  }
  return { escape: null, sawSameSignature, sawNoEscape, sawHostOrBucketOnly, sawNoTraversalInput, sawAblationEscaped }
}
