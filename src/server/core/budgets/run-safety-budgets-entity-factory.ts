/**
 * RunEntityFactory body-decode ceiling (split from `run-safety-budgets.ts`).
 *
 * `maxParseBodyBytes` is a finite physical OOM bound on one request / response body decoded (JSON or React Flight) for
 * create echo, canary detection and minted-id binding. An oversized body is never silently treated as "no body": every
 * hit increments `fixture.parse_body_truncated` in the factory counters (emitted with the pre-swarm fixture telemetry).
 */
export const ENTITY_FACTORY_PARSE_BUDGETS = Object.freeze({
  maxParseBodyBytes: 256 * 1024,
} as const)

// kovo-cap: physical:ENTITY_FACTORY_LEAF_WALK_DEPTH — nesting depth `jsonLeaves` walks in one decoded body (recursion /
// stack bound on hostile deeply nested JSON or Flight). Never silent: a body whose walk is clipped at this depth
// increments `fixture.parse_body_truncated` once per walk.
export const ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH = 12
