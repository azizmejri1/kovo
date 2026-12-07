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
