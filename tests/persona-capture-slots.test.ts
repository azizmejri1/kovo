import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  nextPersonaCaptureSlot,
  personaCapturePreset,
  personaSlotAction,
  personaSlotsProgressLabel,
} from '../src/components/project/persona-capture-slots.ts'
import { stratifiedPersonaSlots } from '../src/server/persona-privilege.ts'
import type { PersonaMetadataInput } from '../src/server/persona-privilege.ts'

const slotsOf = (personas: PersonaMetadataInput[]) => stratifiedPersonaSlots(personas)

test('empty project: guided capture starts at Owner A with a shared primary tenant and a disjoint peer', () => {
  const slots = slotsOf([])
  assert.equal(nextPersonaCaptureSlot(slots), 'ownerA')
  assert.deepEqual(personaCapturePreset(slots, 'ownerA'), {
    slot: 'ownerA',
    roleLabel: 'Owner A',
    privilege: 'owner',
    tenantRef: 'org-a',
  })
  assert.equal(personaCapturePreset(slots, 'memberA').privilege, 'member')
  assert.equal(personaCapturePreset(slots, 'memberA').tenantRef, 'org-a')
  assert.equal(personaCapturePreset(slots, 'ownerB').tenantRef, 'org-b')
  assert.equal(personaSlotsProgressLabel(slots), '0 of 3 ready · Next: Owner A')
  const action = personaSlotAction(slots, 'ownerA')
  assert.equal(action.kind, 'capture')
  assert.equal(action.kind === 'capture' && action.buttonLabel, 'Capture Owner A')
})

test('capturing each preset in order walks Owner A -> Member A -> Owner B -> all ready', () => {
  const personas: PersonaMetadataInput[] = []
  const seen: string[] = []
  for (let i = 0; i < 3; i += 1) {
    const slots = slotsOf(personas)
    const next = nextPersonaCaptureSlot(slots)
    assert.ok(next, `step ${i} still has a missing slot`)
    seen.push(personaSlotsProgressLabel(slots))
    const preset = personaCapturePreset(slots, next)
    personas.push({
      handle: preset.roleLabel.toLowerCase().replace(/\s+/g, '-'),
      roleLabel: preset.roleLabel,
      privilege: preset.privilege,
      tenantRef: preset.tenantRef,
    })
    assert.equal(
      slotsOf(personas)[next].missing,
      null,
      `${next} is ready after capturing its preset`,
    )
  }
  const done = slotsOf(personas)
  assert.equal(nextPersonaCaptureSlot(done), null)
  assert.equal(personaSlotsProgressLabel(done), 'All 3 cross-account slots ready')
  assert.deepEqual(seen, [
    '0 of 3 ready · Next: Owner A',
    '1 of 3 ready · Next: Member A',
    '2 of 3 ready · Next: Owner B',
  ])
  assert.equal(personaSlotAction(done, 'ownerB').kind, 'ready')
})

test('presets reuse the known primary tenant and keep Owner B disjoint from it', () => {
  const slots = slotsOf([
    { handle: 'boss', roleLabel: 'Boss', privilege: 'owner', tenantRef: 'org-b' },
  ])
  assert.equal(personaCapturePreset(slots, 'memberA').tenantRef, 'org-b')
  const peer = personaCapturePreset(slots, 'ownerB').tenantRef
  assert.notEqual(peer, 'org-b')
  assert.equal(peer, 'org-c')
})

test('a filled slot that only lacks a tenant is fixed in place, never re-captured', () => {
  const slots = slotsOf([
    { handle: 'boss', roleLabel: 'Boss', privilege: 'owner', tenantRef: null },
    { handle: 'staff', roleLabel: 'Staff', privilege: 'member', tenantRef: null },
  ])
  assert.equal(slots.ownerA.missing, 'tenant')
  assert.deepEqual(personaSlotAction(slots, 'ownerA'), {
    kind: 'set_tenant',
    handle: 'boss',
    buttonLabel: 'Set tenant',
  })
  assert.equal(nextPersonaCaptureSlot(slots), 'ownerA')
})

test('progress copy and presets never interpolate nullable values', () => {
  const variants = [
    slotsOf([]),
    slotsOf([{ handle: 'x', roleLabel: null, privilege: 'member', tenantRef: null }]),
    slotsOf([{ handle: 'y', roleLabel: 'Y', privilege: 'admin', tenantRef: 'acme' }]),
  ]
  for (const slots of variants) {
    const text = [
      personaSlotsProgressLabel(slots),
      ...(['ownerA', 'memberA', 'ownerB'] as const).flatMap(key => {
        const action = personaSlotAction(slots, key)
        const preset = personaCapturePreset(slots, key)
        return [
          action.kind === 'ready' ? '' : action.buttonLabel,
          preset.roleLabel,
          preset.tenantRef,
        ]
      }),
    ].join('|')
    assert.doesNotMatch(text, /\bnull\b|\bundefined\b/)
  }
})
