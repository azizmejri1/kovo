import type { ProjectLoaderData } from './types.ts'

type Slots = ProjectLoaderData['personaSlots']
type Slot = Slots['ownerA']

/** One rendered Owner A / Member A / Owner B readiness row (non-secret metadata only). */
export interface PersonaSlotRow {
  key: keyof Slots
  label: string
  ready: boolean
  value: string
  hint: string
}

const SLOT_ORDER: ReadonlyArray<{ key: keyof Slots; label: string }> = [
  { key: 'ownerA', label: 'Owner A' },
  { key: 'memberA', label: 'Member A' },
  { key: 'ownerB', label: 'Owner B' },
]

const GAP_HINT: Record<NonNullable<Slot['missing']>, string> = {
  missing_persona: 'Add a test account for this slot',
  privilege: 'Needs an account with a different privilege level',
  tenant: 'Set the account’s tenant so cross-tenant checks can pair it',
  disjoint_tenant: 'Needs an elevated account in a different tenant',
}

/** Map the crawler-derived readiness slots onto display rows, never interpolating nullable values. */
export function personaSlotRows(slots: Slots): PersonaSlotRow[] {
  return SLOT_ORDER.map(({ key, label }) => {
    const slot = slots[key]
    const value =
      slot.handle === null
        ? 'Not filled'
        : [slot.handle, slot.roleLabel, slot.tenantRef].filter(Boolean).join(' · ')
    return {
      key,
      label,
      ready: slot.missing === null,
      value,
      hint: slot.missing === null ? 'Ready' : GAP_HINT[slot.missing],
    }
  })
}
