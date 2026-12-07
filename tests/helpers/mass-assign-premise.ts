/**
 * Test-only host premise facts for the R3-05 `mass_assignment` restricted-field premise gate: a host-verified
 * OpenAPI `readOnly` declaration (`schema_read_only`, role-independent) on one operation template + DTO path(s).
 */
import type { RestrictedFieldPremise } from '../../src/server/kernel/oracles/protocol-state-mass-premise.ts'

export function readOnlyPremises(
  method: string,
  pathTemplate: string,
  ...fieldPaths: readonly (readonly string[])[]
): RestrictedFieldPremise[] {
  return fieldPaths.map(fieldPath => ({
    kind: 'schema_read_only',
    hostVerified: true,
    target: { method, pathTemplate },
    fieldPath: [...fieldPath],
    declaration: 'read_only',
    schemaRef: '#/components/schemas/Input',
    file: 'openapi.yaml',
    line: 1,
  }))
}

/** Binds premises to decoded multiplexed operations (GraphQL / JSON-RPC / Server Action share one path). */
export function onOps(
  premises: readonly RestrictedFieldPremise[],
  ...opIds: readonly string[]
): RestrictedFieldPremise[] {
  return premises.flatMap(p => opIds.map(opId => ({ ...p, target: { ...p.target, opId } })))
}
