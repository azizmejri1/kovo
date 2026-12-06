/**
 * The ONE `verify_finding` broker transport (witness replay, non-authz trace verify, Mode C reproducer).
 *
 * Verification choreography never follows redirects: a `3xx` IS the control's outcome. Following an anonymous
 * `307 -> /auth/login` re-sends the original method/body/headers (e.g. a Next.js `next-action` POST) to the login
 * page, whose `400`/`200` erases the auth denial the kernel's same-object anon control needs. The broker defaults
 * to following, so this adapter pins `followRedirects: false` on every request, the same as the inline tenancy
 * baseline and universal prove handlers.
 */
import type { LiveChoreographTransport } from '../verify/inline/verify-auto-choreograph.ts'
import type { V9EngineHttpRequest } from './live-egress.ts'
import type { EngineHttpResponse } from './option7-types.ts'

export type V9BrokerSend = (req: V9EngineHttpRequest) => Promise<EngineHttpResponse>

export function createVerifyFindingTransport(send: V9BrokerSend): LiveChoreographTransport {
  return async req => {
    const res = await send({
      origin: req.origin,
      method: req.method,
      path: req.path,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(req.principalId !== undefined ? { principalId: req.principalId } : {}),
      followRedirects: false,
    })
    return {
      exchangeId: res.exchangeId,
      status: res.status,
      headers: res.headers ?? {},
      bodyText: res.bodyText ?? '',
    }
  }
}
