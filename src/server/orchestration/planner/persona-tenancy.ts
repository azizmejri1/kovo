/**
 * Persona tenant-role context for grey-box multi-hop planning (labels only, never credentials).
 *
 * Extracted from the retired v8 `llm-planner.ts` (KILL-DEAD-ENGINE Tier A); the live consumer is
 * `greybox-multihop.ts` (persona selection for multi-hop chain steps).
 */
import { classifyPersonaMetadata, classifyPersonaPrivilege } from '../../persona-privilege.ts'

const TENANCY_PERSONA_CAP = 8
const TENANCY_TENANT_CAP = 6
const TENANCY_ROLE_RE = /(?:^|[^a-z])(owner|admin|administrator|maintainer|manager|editor|developer|operator|support|billing|analyst|contributor|member|reader|viewer|readonly|guest|outsider|external|unauthenticated|anonymous|anon)(?=$|[^a-z])/i

/** One typed planner step proposal (a synthesized grey-box multi-hop chain step before persistence). */
export interface LlmPlannerStepProposal {
  title: string
  hypothesis: string
  category: string
  priority: number
  origins: string[]
  skills: string[]
  dependsOnFactIds: string[]
  dependsOnStepIds: string[]
  stepKind?: 'single_surface' | 'multi_hop_chain'
  chainHops?: Array<{ hop?: number; origin?: string; method?: string; endpoint: string; role?: string }>
  terminalVulnClass?: string
}

/** Credential-free persona metadata used to derive tenant-role context (never secrets/sessions). */
export interface PersonaTenancyInput {
  handle: string; roleLabel: string; tenantRef?: string | null; privilege?: string | null
  rolesByTenant?: Readonly<Record<string, string | null | undefined>> | null
}
/** Compact per-persona tenant→role map surfaced to the planner (labels only). */
export interface PersonaTenancy { handle: string; rolesByTenant: Record<string, string> }

/**
 * Derive `rolesByTenant` per persona from structured persona metadata. Explicit `rolesByTenant`
 * maps win when provided; otherwise tenants come from the authoritative `classifyPersonaMetadata`
 * and each tenant's role is extracted from its co-located membership segment (handling bracketed
 * `[memberships=...]` blocks and hyphenated tenant names), falling back to explicit `privilege`
 * for single-tenant personas. Only labels are read — secrets, login config and sessions are never accepted.
 */
export function derivePersonaTenancy(personas: readonly PersonaTenancyInput[]): PersonaTenancy[] {
  const ordered = personas
    .map((persona, idx) => ({
      persona,
      rank: classifyPersonaPrivilege({ handle: persona.handle, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege }).rank,
      idx,
    }))
    .sort((a, b) => (a.rank - b.rank) || (a.idx - b.idx))
    .map(entry => entry.persona)
  return ordered.slice(0, TENANCY_PERSONA_CAP).flatMap(persona => {
    const rolesByTenant: Record<string, string> = {}
    if (persona.rolesByTenant && typeof persona.rolesByTenant === 'object') {
      for (const [rawTenant, rawRole] of Object.entries(persona.rolesByTenant).slice(0, TENANCY_TENANT_CAP)) {
        const tenant = rawTenant.trim().toLowerCase().replace(/[\s-]+/g, '_')
        if (!tenant) continue
        rolesByTenant[clip(tenant, 40)] = clip((rawRole ?? 'unknown').trim().toLowerCase() || 'unknown', 32)
      }
      if (Object.keys(rolesByTenant).length > 0) return [{ handle: clip(persona.handle, 48), rolesByTenant }]
    }
    const roleLabel = persona.roleLabel ?? ''
    const { tenants } = classifyPersonaMetadata({ handle: persona.handle, roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege })
    if (!tenants.length) {
      const role = (persona.privilege ?? TENANCY_ROLE_RE.exec(roleLabel)?.[1] ?? TENANCY_ROLE_RE.exec(persona.handle)?.[1] ?? 'unknown').trim().toLowerCase() || 'unknown'
      return [{ handle: clip(persona.handle, 48), rolesByTenant: { _none: clip(role, 32) } }]
    }
    const membershipBlock = /\bmemberships?\s*[:=]\s*([^\])]+)/i.exec(roleLabel)?.[1] ?? roleLabel
    const segments = membershipBlock.split(/[,;|]+/).map(seg => ({ seg, norm: seg.trim().toLowerCase().replace(/[\s-]+/g, '_') }))
    const fallback = tenants.length === 1 ? (persona.privilege ?? TENANCY_ROLE_RE.exec(roleLabel)?.[1]) : undefined
    for (const tenant of tenants.slice(0, TENANCY_TENANT_CAP)) {
      const segNorm = segments.find(s => s.norm.includes(tenant))?.norm ?? ''
      rolesByTenant[clip(tenant, 40)] = (TENANCY_ROLE_RE.exec(segNorm.replace(tenant, ' '))?.[1] ?? fallback ?? 'unknown').toLowerCase()
    }
    return [{ handle: clip(persona.handle, 48), rolesByTenant }]
  })
}

/** Multi-tenant run: some persona holds roles in >1 real tenant, or personas span >1 distinct real tenant. */
export function isMultiTenantTenancy(tenancy: readonly PersonaTenancy[]): boolean {
  const realTenants = (p: PersonaTenancy) => Object.keys(p.rolesByTenant).filter(t => t !== '_none')
  if (tenancy.some(p => realTenants(p).length > 1)) return true
  return new Set(tenancy.flatMap(realTenants)).size > 1
}

function clip(text: string, max: number): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}
