/**
 * Static policy-grammar scan ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * `maxCallOpenerLookbackLines`: lines a multi-line `roles:` key walks back (masked bracket balance) to find its
 * enclosing call opener (`where: buildXWhereQuery({` ... `roles: MAP['MANAGE_X']`). Past the bound the line keeps the
 * default 2-line lead-in, so the key is read without call context and fails closed (no premise).
 */
export const POLICY_ROLE_KEY_SCAN_BUDGETS = Object.freeze({
  maxCallOpenerLookbackLines: 24,
} as const)

/**
 * Static ORM field-authority + OpenAPI `readOnly` scan ceilings (restricted-field premises, mass-assignment lane).
 * Every hit is counted per cap in `RestrictedFieldPremiseReport.scanTruncations` and flips `truncated`; the clipped
 * declaration contributes no facts (fail closed: a missing premise, never a spurious one).
 *
 * - `maxDeclarationBodyChars`: balanced-bracket scan of one model class / migration / struct / entity body
 *   (Eloquent `Schema::create` + model class, GORM struct, TypeORM `@Entity` class).
 * - `maxSerializerBlockLines`: indented lines of a DRF serializer / form class walked for its `model = X` binding.
 * - `maxEntityLineChars`: one JPA entity source line; longer (minified / generated) lines skip the per-line regexes.
 * - `maxSchemaDepth`: OpenAPI `$ref` hops, `allOf` nesting and nested `readOnly` property recursion (ancestor `$ref`
 *   cycles stop the recursion without counting as a cap hit).
 */
// kovo-cap: physical:FIELD_AUTHORITY_SCAN_BUDGETS (chars / lines / schema depth; per-cap truncation telemetry)
export const FIELD_AUTHORITY_SCAN_BUDGETS = Object.freeze({
  maxDeclarationBodyChars: 60_000,
  maxSerializerBlockLines: 200,
  maxEntityLineChars: 400,
  maxSchemaDepth: 6,
} as const)
