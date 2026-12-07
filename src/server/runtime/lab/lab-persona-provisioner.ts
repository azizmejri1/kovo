/**
 * C27-E14 generic multi-tenant persona & custody-sentinel provisioner for local-lab targets.
 *
 *   1. `planLabPersonas` mints a target-agnostic plan (tenant x role grid, one 128-bit canary per persona) that the
 *      target's own seed hook receives as `KOVO_LAB_PERSONA_PLAN` JSON (`seedCommandWithPersonaPlan`).
 *   2. After seeding, `provisionLabPersonasAndCustody` joins the seeded personas with the plan and the per-run FS
 *      custody sentinels, records counts-only provenance metadata for the run, and emits
 *      `lab.oss_onboard.personas_and_custody_seeded`.
 *   3. `SessionStaticSurface` reads that metadata (`readLabProvisioning`) on lab runs.
 *
 * Secret-free: metadata carries counts and sha256 fingerprints only (never persona secrets, canaries, or sentinels).
 * Entries live exactly as long as the lab target: `LabRunner` forgets them on stop and on failed starts.
 */
import { createHash, randomBytes } from 'node:crypto'
import type {
  LabFsSentinelMount,
  LabPersonaPlan,
  LabPlannedPersona,
  SeededPersonaSummary,
} from './lab-runner-types.ts'

/** Env var carrying the persona plan JSON into the target seed hook. */
export const LAB_PERSONA_PLAN_ENV = 'KOVO_LAB_PERSONA_PLAN'
const SAFE_LABEL = /^[a-z0-9][a-z0-9_-]{0,31}$/

export interface LabProvisioningMetadata {
  readonly personas: number
  readonly plannedPersonas: number
  /** Planned handles the seed hook actually seeded. */
  readonly planCoverage: number
  readonly tenants: number
  readonly roles: number
  /** Same-role persona pairs in distinct tenants (horizontal / cross-tenant comparison pairs). */
  readonly crossTenantPairs: number
  /** Distinct-role persona pairs inside one tenant (vertical / role comparison pairs). */
  readonly intraTenantRolePairs: number
  /** FS custody sentinels mounted for the run (read file + writable dir). */
  readonly fsCustodySentinels: number
  /** sha256 prefixes of the custody sentinel secrets (provenance only). */
  readonly custodyFingerprints: readonly string[]
}

/** Lab-scoped provenance store: one entry per LIVE lab target, dropped by `LabRunner` on stop / failed start. */
class LabProvisioningStore {
  private readonly byLab = new Map<string, LabProvisioningMetadata>()

  set(runId: string, metadata: LabProvisioningMetadata): void {
    this.byLab.set(runId, metadata)
  }

  get(runId: string): LabProvisioningMetadata | undefined {
    return this.byLab.get(runId)
  }

  forget(runId: string): void {
    this.byLab.delete(runId)
  }
}

const liveLabProvisioning = new LabProvisioningStore()

/** Mint a generic tenant x role persona plan; `roles` are caller-supplied labels (validated, never interpreted). */
export function planLabPersonas(input: {
  tenants: number
  roles: readonly string[]
  random?: (bytes: number) => Buffer
}): LabPersonaPlan {
  const random = input.random ?? randomBytes
  const tenants = Math.max(1, Math.floor(input.tenants))
  const roles = [...new Set(input.roles)]
  for (const role of roles) {
    if (!SAFE_LABEL.test(role)) throw new Error(`Unsafe persona role label "${role}" rejected.`)
  }
  const personas: LabPlannedPersona[] = []
  for (let t = 1; t <= tenants; t += 1) {
    for (const roleLabel of roles) {
      personas.push({
        handle: `t${t}-${roleLabel}`,
        tenant: `t${t}`,
        roleLabel,
        canaryMarker: random(16).toString('hex'),
      })
    }
  }
  return { personas }
}

/** Prefix the seed hook with the exported persona plan (single-quoted JSON; `'` is shell-escaped). */
export function seedCommandWithPersonaPlan(seedCommand: string, plan: LabPersonaPlan): string {
  const json = JSON.stringify({ personas: plan.personas }).replaceAll("'", `'\\''`)
  return `export ${LAB_PERSONA_PLAN_ENV}='${json}'; ${seedCommand.trim()}`
}

function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 16)
}

/** Join seeded personas with the plan + FS custody sentinels, record run metadata, and emit the provenance event. */
export function provisionLabPersonasAndCustody(input: {
  runId: string
  seeded: readonly SeededPersonaSummary[]
  plan?: LabPersonaPlan
  fsSentinel?: LabFsSentinelMount
  emit?: (kind: string, message: string, detail: Record<string, unknown>) => void
}): LabProvisioningMetadata {
  const planned = new Map((input.plan?.personas ?? []).map(p => [p.handle, p]))
  const roleSlots = new Map<string, number>()
  const rows = input.seeded.map(p => {
    const plannedRow = planned.get(p.handle)
    const slot = (roleSlots.get(p.roleLabel) ?? 0) + 1
    roleSlots.set(p.roleLabel, slot)
    return {
      roleLabel: p.roleLabel,
      tenant: plannedRow?.tenant ?? `slot${slot}`,
      planned: plannedRow !== undefined,
    }
  })
  let crossTenantPairs = 0
  let intraTenantRolePairs = 0
  for (let i = 0; i < rows.length; i += 1) {
    for (let j = i + 1; j < rows.length; j += 1) {
      if (rows[i].roleLabel === rows[j].roleLabel && rows[i].tenant !== rows[j].tenant)
        crossTenantPairs += 1
      if (rows[i].roleLabel !== rows[j].roleLabel && rows[i].tenant === rows[j].tenant)
        intraTenantRolePairs += 1
    }
  }
  const custodyFingerprints = input.fsSentinel ? [fingerprint(input.fsSentinel.readSecret)] : []
  const metadata: LabProvisioningMetadata = {
    personas: rows.length,
    plannedPersonas: planned.size,
    planCoverage: rows.filter(r => r.planned).length,
    tenants: new Set(rows.map(r => r.tenant)).size,
    roles: roleSlots.size,
    crossTenantPairs,
    intraTenantRolePairs,
    fsCustodySentinels: input.fsSentinel ? 2 : 0,
    custodyFingerprints,
  }
  liveLabProvisioning.set(input.runId, metadata)
  input.emit?.(
    'lab.oss_onboard.personas_and_custody_seeded',
    `Lab seeded ${metadata.personas} persona(s) across ${metadata.tenants} tenant(s); ` +
      `${metadata.fsCustodySentinels} FS custody sentinel(s) mounted.`,
    { ...metadata, custodyFingerprints: [...custodyFingerprints] },
  )
  return metadata
}

/** Provisioning metadata of a live lab run (`undefined` on non-lab runs or once the lab stopped). */
export function readLabProvisioning(runId: string): LabProvisioningMetadata | undefined {
  return liveLabProvisioning.get(runId)
}

/** Drop a run's metadata (lab stop / failed start). */
export function forgetLabProvisioning(runId: string): void {
  liveLabProvisioning.forget(runId)
}
