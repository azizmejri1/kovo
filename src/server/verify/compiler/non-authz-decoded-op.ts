/**
 * Protocol-decoded read / write classification of host-recorded exchanges for the non-AuthZ choreographies. A
 * `POST`-transported GraphQL / tRPC query is a read (never the mutating arm), and multiplexed endpoints
 * (`POST /graphql`, `POST /api/trpc`) are told apart by their decoded logical operation key, not by method + path.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

const MUTATING_METHODS: ReadonlySet<string> = new Set('POST PUT PATCH DELETE'.split(' '))

export const protocolRequestOf = (f: Readonly<HostExchangeFact>) => ({
  origin: f.origin,
  method: f.method,
  path: f.pathAndQuery,
  headers: f.requestHeaders,
  ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
})

/** A read the kernel readback view accepts: a GET, or a non-batch GraphQL / tRPC query on any method. */
export function isDecodedRead(f: Readonly<HostExchangeFact>): boolean {
  if (f.method.toUpperCase() === 'GET') return true
  const d = decodeProtocolRequest(protocolRequestOf(f))
  return d.isReadOperation && !d.isBatch && (d.transport === 'graphql' || d.transport === 'trpc')
}

/** A state-changing exchange: a mutating HTTP method that is not a protocol-decoded read (POST GraphQL query). */
export function isDecodedWrite(f: Readonly<HostExchangeFact>): boolean {
  return MUTATING_METHODS.has(f.method.toUpperCase()) && !isDecodedRead(f)
}

/** Canonical logical operation key (origin excluded; multiplexed transports carry `#<opId>`). */
export function decodedOperationKey(f: Readonly<HostExchangeFact>): string {
  return decodeProtocolRequest(protocolRequestOf(f)).operationKey
}
