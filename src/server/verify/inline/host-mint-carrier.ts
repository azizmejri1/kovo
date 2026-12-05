/**
 * Host mint binding carrier predicate: a recorded exchange may bind a host-minted seed canary only when it is a
 * protocol-decoded mutation whose response decodes as `ok` (GraphQL / tRPC error envelopes and reads never bind).
 */
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../compiler/trace-proof-compiler-types.ts'

export function isOkMutationCarrier(ex: RecordedRequestExchange): boolean {
  const body = ex.requestJson ?? ex.requestBody
  const req = decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(body !== undefined ? { body } : {}),
  })
  if (req.isReadOperation) return false
  return (
    decodeProtocolResponse(req, {
      status: ex.status,
      ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
      ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}),
      ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
    }).outcome === 'ok'
  )
}
