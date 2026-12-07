import type { PersonaPrivilege } from '../../domain.ts'
import { personaSlotRows } from './persona-slots.ts'
import type { ProjectLoaderData } from './types.ts'

type Slots = ProjectLoaderData['personaSlots']
export type PersonaCaptureSlotKey = keyof Slots

/** Account-step seed for one guided Owner A / Member A / Owner B capture (non-secret metadata only). */
export interface PersonaCaptureSlotPreset {
  slot: PersonaCaptureSlotKey
  roleLabel: string
  privilege: PersonaPrivilege
  tenantRef: string
}

/** What the readiness strip offers for one slot: nothing (ready), a fresh capture, or fixing the filled account. */
export type PersonaSlotAction =
  | { kind: 'ready' }
  | { kind: 'capture'; preset: PersonaCaptureSlotPreset; buttonLabel: string }
  | { kind: 'set_tenant'; handle: string; buttonLabel: string }

const SLOT_PRIVILEGE: Record<PersonaCaptureSlotKey, PersonaPrivilege> = {
  ownerA: 'owner',
  memberA: 'member',
  ownerB: 'owner',
}

/** Editable placeholder tenants used only when the project has no known tenant for that side yet. */
const PRIMARY_TENANT_FALLBACK = 'org-a'
const PEER_TENANT_FALLBACK = 'org-b'
const PEER_TENANT_ALTERNATE = 'org-c'

/** Owner A and Member A share the primary tenant; Owner B must sit in a different one. */
function presetTenants(slots: Slots): { primary: string; peer: string } {
  const primary = slots.ownerA.tenantRef ?? slots.memberA.tenantRef ?? PRIMARY_TENANT_FALLBACK
  const peerKnown = slots.ownerB.tenantRef
  if (peerKnown !== null && peerKnown !== primary) return { primary, peer: peerKnown }
  return {
    primary,
    peer: primary === PEER_TENANT_FALLBACK ? PEER_TENANT_ALTERNATE : PEER_TENANT_FALLBACK,
  }
}

/** Seed for capturing `key` with the slot's role label, privilege, and an editable tenant that pairs correctly. */
export function personaCapturePreset(
  slots: Slots,
  key: PersonaCaptureSlotKey,
): PersonaCaptureSlotPreset {
  const label = personaSlotRows(slots).find(row => row.key === key)?.label ?? key
  const tenants = presetTenants(slots)
  return {
    slot: key,
    roleLabel: label,
    privilege: SLOT_PRIVILEGE[key],
    tenantRef: key === 'ownerB' ? tenants.peer : tenants.primary,
  }
}

/** First slot (Owner A → Member A → Owner B) that is not ready yet; `null` once all three are ready. */
export function nextPersonaCaptureSlot(slots: Slots): PersonaCaptureSlotKey | null {
  return personaSlotRows(slots).find(row => !row.ready)?.key ?? null
}

/** Per-slot strip action: a filled slot that only lacks a tenant is edited, an unfilled slot is captured fresh. */
export function personaSlotAction(slots: Slots, key: PersonaCaptureSlotKey): PersonaSlotAction {
  const slot = slots[key]
  if (slot.missing === null) return { kind: 'ready' }
  if (slot.handle !== null && slot.missing === 'tenant') {
    return { kind: 'set_tenant', handle: slot.handle, buttonLabel: 'Set tenant' }
  }
  const preset = personaCapturePreset(slots, key)
  return { kind: 'capture', preset, buttonLabel: `Capture ${preset.roleLabel}` }
}

/** Strip summary line, built from parts so nullable values are never interpolated. */
export function personaSlotsProgressLabel(slots: Slots): string {
  const rows = personaSlotRows(slots)
  const readyCount = rows.filter(row => row.ready).length
  if (readyCount === rows.length) return `All ${rows.length} cross-account slots ready`
  const next = nextPersonaCaptureSlot(slots)
  const nextLabel = rows.find(row => row.key === next)?.label
  return [`${readyCount} of ${rows.length} ready`, nextLabel ? `Next: ${nextLabel}` : '']
    .filter(Boolean)
    .join(' · ')
}
