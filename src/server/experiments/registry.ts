/**
 * Quarantined experiment-engine registry (EXPERIMENT-HARNESS-ARCH b).
 *
 * Strictly single-selector: one slug resolves to exactly one engine — experiments never compose (no `a+b`,
 * `a,b` or array selectors), so N experiments stay N arms instead of 2^N combinations. Consumed only by
 * `scripts/arena-race.ts` and bench tooling; the 1-way fence (`scripts/check-experiments.ts`,
 * `scripts/check-layer-boundaries.ts`) forbids every `src/server/**` module outside `src/server/experiments/**`
 * from importing it, so the default production engine can never pick an experiment up implicitly.
 */
import type { ExperimentManifest, KovoEngine } from '../core/ports/kovo-scan-runtime.ts'

export interface RegisteredExperiment {
  readonly manifest: Readonly<ExperimentManifest>
  readonly engine: KovoEngine
}

const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/
const entries = new Map<string, RegisteredExperiment>()

export class ExperimentRegistryError extends Error {}

function assertSlug(slug: string): void {
  if (!SLUG_RE.test(slug)) {
    throw new ExperimentRegistryError(
      `experiment selector '${slug}' must be one kebab-case slug (experiments never compose)`,
    )
  }
}

/** Register one experiment engine; `engine.id` must equal `manifest.id` and be flagged `experimental`. */
export function registerExperimentEngine(manifest: ExperimentManifest, engine: KovoEngine): void {
  assertSlug(manifest.id)
  if (engine.id !== manifest.id) {
    throw new ExperimentRegistryError(
      `engine id '${engine.id}' does not match manifest id '${manifest.id}'`,
    )
  }
  if (engine.experimental !== true) {
    throw new ExperimentRegistryError(
      `experiment engine '${engine.id}' must set experimental: true`,
    )
  }
  const prev = entries.get(manifest.id)
  if (prev && prev.engine !== engine) {
    throw new ExperimentRegistryError(`experiment '${manifest.id}' is already registered`)
  }
  entries.set(manifest.id, { manifest: Object.freeze({ ...manifest }), engine })
}

/** Resolve exactly one experiment engine by slug; unknown or composite selectors fail closed. */
export function resolveExperimentEngine(slug: string): RegisteredExperiment {
  assertSlug(slug)
  const hit = entries.get(slug)
  if (!hit) {
    const known = [...entries.keys()].sort().join(', ') || '(none)'
    throw new ExperimentRegistryError(`unknown experiment engine '${slug}' (registered: ${known})`)
  }
  return hit
}

/** Every registered experiment, sorted by id (inventory visibility for arena / bench tooling). */
export function listExperimentEngines(): RegisteredExperiment[] {
  return [...entries.values()].sort((a, b) => a.manifest.id.localeCompare(b.manifest.id))
}
