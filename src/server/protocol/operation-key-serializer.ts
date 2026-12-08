// C31-K1: the ONE operation-key serializer behind `formatOperationKey` and `mintOperationKey`. Pure, zero imports.
declare const BRAND: unique symbol
/** Branded canonical operation identity; minted only by {@link serializeOperationKey}. */
export type CanonicalOperationKey = string & { readonly [BRAND]: true }

export const OVERSIZED_OP_ID = 'oversized_body'

/** `[socketio:]METHOD path[#opId]`. */
export function serializeOperationKey(method: string, path: string, opId: string, socketIo: boolean): CanonicalOperationKey {
  return `${socketIo ? 'socketio:' : ''}${method} ${path}${opId ? `#${opId}` : ''}` as CanonicalOperationKey
}

/** `''` for REST / path-encoded tRPC, except the explicit `oversized_body` operation. */
export function operationKeySuffixOf(transport: string, opId: string): string {
  return opId === OVERSIZED_OP_ID || (transport !== 'rest' && transport !== 'trpc') ? opId : ''
}
