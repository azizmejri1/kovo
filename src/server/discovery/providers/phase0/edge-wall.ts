/**
 * Edge-protection wall classification (Cloudflare Access, Vercel, AWS WAF, generic edge auth)
 * of an origin response, so walled origins are reported instead of crawled.
 */
import type { BrokerExchangeResult } from '../../../boundary/transport/broker.ts'
import { phase0Host } from './host.ts'
import {
  CF_ACCESS_BODY_RE,
  CF_ACCESS_HOST_RE,
  CF_ACCESS_PATH_RE,
  VERCEL_WALL_BODY_RE,
  VERCEL_WALL_LOCATION_RE,
} from './origin-runtime.ts'
import type { EdgeProtectionVendor } from './types.ts'

/**
 * Pure fingerprint for uniform edge-protection authentication walls (Vercel Deployment Protection,
 * Cloudflare Access, Cloud IAP / edge auth proxies). Used by Phase 0 to quarantine edge-walled
 * origins once `>= 3` distinct initial paths return only edge-wall responses with 0 non-wall hits.
 */
export function classifyEdgeProtectionWallResponse(
  ex: Pick<
    BrokerExchangeResult,
    | 'status'
    | 'respHeaders'
    | 'body'
    | 'mediaType'
    | 'finalOrigin'
    | 'finalPathAndQuery'
    | 'redirectOrigins'
    | 'redirectPaths'
  >,
): { vendor: EdgeProtectionVendor; reason: string; evidence: string[] } | null {
  const { capAwsWafActionHeader, capCfRayHeader, capEdgeAuthHeader, capVercelIdHeader } =
    phase0Host()
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(ex.respHeaders ?? {})) {
    if (typeof v === 'string') headers[k.toLowerCase()] = v
  }
  const server = headers['server'] ?? ''
  const location = headers['location'] ?? ''
  const setCookie = headers['set-cookie'] ?? ''
  const wwwAuth = headers['www-authenticate'] ?? ''
  const bodyHead = (ex.body ?? '').slice(0, 4096)
  const isRedirect =
    ex.status === 301 ||
    ex.status === 302 ||
    ex.status === 303 ||
    ex.status === 307 ||
    ex.status === 308
  const redirectOrigins = Array.isArray(ex.redirectOrigins) ? ex.redirectOrigins : []
  const redirectPaths = Array.isArray(ex.redirectPaths) ? ex.redirectPaths : []

  // 1. Cloudflare Access (403 CF Access wall or 3xx/followed redirect to *.cloudflareaccess.com or /cdn-cgi/access/login)
  const hitCfAccessRedirect =
    CF_ACCESS_HOST_RE.test(location) ||
    CF_ACCESS_PATH_RE.test(location) ||
    (ex.finalOrigin ? CF_ACCESS_HOST_RE.test(ex.finalOrigin) : false) ||
    (ex.finalPathAndQuery ? CF_ACCESS_PATH_RE.test(ex.finalPathAndQuery) : false) ||
    redirectOrigins.some(ro => CF_ACCESS_HOST_RE.test(ro)) ||
    redirectPaths.some(rp => CF_ACCESS_HOST_RE.test(rp) || CF_ACCESS_PATH_RE.test(rp))
  if (hitCfAccessRedirect) {
    return {
      vendor: 'cloudflare_access',
      reason: `cloudflare_access_redirect_http_${ex.status}`,
      evidence: [
        `status=${ex.status}`,
        ...(location ? [`location=${location.slice(0, 120)}`] : []),
        ...(ex.finalOrigin && CF_ACCESS_HOST_RE.test(ex.finalOrigin)
          ? [`final_origin=${ex.finalOrigin}`]
          : []),
      ],
    }
  }
  if (
    ex.status === 403 &&
    (Boolean(headers['cf-ray']) || /cloudflare/i.test(server)) &&
    CF_ACCESS_BODY_RE.test(bodyHead)
  ) {
    return {
      vendor: 'cloudflare_access',
      reason: 'cloudflare_access_403',
      evidence: [
        'status=403',
        ...(headers['cf-ray'] ? [`cf-ray=${capCfRayHeader(headers['cf-ray'])}`] : []),
        ...(server ? [`server=${server.slice(0, 48)}`] : []),
      ],
    }
  }

  // 2. Vercel Deployment Protection (401/403 with x-vercel-id / Vercel SSO cookie / auth wall HTML)
  const hasVercelHeader =
    Boolean(headers['x-vercel-id'] || headers['x-vercel-error'] || headers['x-vercel-mitigated']) ||
    /vercel/i.test(server)
  const hasVercelWallSignal =
    /_vercel_sso_nonce/i.test(setCookie) ||
    /vercel/i.test(wwwAuth) ||
    VERCEL_WALL_LOCATION_RE.test(location) ||
    VERCEL_WALL_BODY_RE.test(bodyHead)
  if (
    (ex.status === 401 || ex.status === 403) &&
    (hasVercelWallSignal ||
      (ex.status === 401 &&
        hasVercelHeader &&
        !/json/i.test(ex.mediaType ?? headers['content-type'] ?? '')))
  ) {
    return {
      vendor: 'vercel_deployment_protection',
      reason: `vercel_deployment_protection_${ex.status}`,
      evidence: [
        `status=${ex.status}`,
        ...(headers['x-vercel-id']
          ? [`x-vercel-id=${capVercelIdHeader(headers['x-vercel-id'])}`]
          : []),
        ...(/_vercel_sso_nonce/i.test(setCookie) ? ['cookie=_vercel_sso_nonce'] : []),
        ...(VERCEL_WALL_BODY_RE.test(bodyHead) ? ['body=vercel_auth_wall'] : []),
      ],
    }
  }
  if (isRedirect && hasVercelHeader && VERCEL_WALL_LOCATION_RE.test(location)) {
    return {
      vendor: 'vercel_deployment_protection',
      reason: `vercel_sso_redirect_${ex.status}`,
      evidence: [`status=${ex.status}`, `location=${location.slice(0, 120)}`],
    }
  }

  // 3. Generic edge auth proxy walls (Google Cloud IAP / AWS WAF edge block)
  if (
    (ex.status === 401 || ex.status === 403) &&
    (Boolean(headers['x-goog-iap-generated-response']) ||
      Boolean(headers['x-amzn-waf-action']) ||
      Boolean(headers['x-edge-auth']))
  ) {
    return {
      vendor: 'edge_auth_wall',
      reason: `edge_auth_wall_${ex.status}`,
      evidence: [
        `status=${ex.status}`,
        ...(headers['x-goog-iap-generated-response']
          ? ['header=x-goog-iap-generated-response']
          : []),
        ...(headers['x-amzn-waf-action']
          ? [`x-amzn-waf-action=${capAwsWafActionHeader(headers['x-amzn-waf-action'])}`]
          : []),
        ...(headers['x-edge-auth']
          ? [`x-edge-auth=${capEdgeAuthHeader(headers['x-edge-auth'])}`]
          : []),
      ],
    }
  }

  return null
}
