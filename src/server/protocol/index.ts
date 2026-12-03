/**
 * V10-P1 protocol barrel — the public, pure Operation IR surface (`decodeProtocolRequest`,
 * `decodeProtocolResponse`, semantic-outcome predicates, canonical `OperationKey` formatting).
 * Codecs stay internal to `./codecs/*`; every consumer imports through this module.
 */
export {
  decodeProtocolRequest, decodeProtocolResponse, describeSemanticOutcome, formatOperationKey, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess,
  semanticHttpStatus,
} from './operation-ir.ts'
export type {
  ArgSlot, DecodedRequest, DecodedResponse, OperationKey, ProtocolRequestInput, ProtocolResponseInput, ProtocolTransport, SemanticOutcome,
} from './operation-ir.ts'
