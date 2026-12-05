/**
 * `flow_canary` confirmation rendering: a same-path anonymous control recorded AFTER the cross-tenant probe must stay a
 * control. Regression for chronological "last same-path exchange is the probe" tagging, which rendered a confirmed
 * cross-tenant read as "Missing authentication ... the server answered HTTP 401".
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  claimProbeExchangeId,
  composeKernelFindingNarrative,
  kernelFindingVulnClass,
  kernelReceiptShape,
  replayStepRoles,
  roleTaggedClaimSteps,
  type CitedClaimExchange,
} from '../src/server/engine/finding-narrative.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify-finding-identity.ts'

const ORIGIN = 'http://tenant-lab.test'
const TARGET = '/api/storages/s3/?project=4'

/** Chronological order: victim seed (201) -> cross-tenant probe (200) -> anonymous control (401). */
const cited: CitedClaimExchange[] = [
  {
    exchangeId: 'gx-seed',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/storages/s3/',
    status: 201,
    persona: 'org_b_owner',
  },
  {
    exchangeId: 'gx-probe',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: TARGET,
    status: 200,
    persona: 'org_a_member',
  },
  { exchangeId: 'gx-anon', origin: ORIGIN, method: 'GET', pathAndQuery: TARGET, status: 401 },
]
const claim = {
  oracle: 'flow_canary',
  canary: 'tc',
  seedExchangeId: 'gx-seed',
  probeExchangeId: 'gx-probe',
  anonControlExchangeId: 'gx-anon',
}

function narrate(steps: ReturnType<typeof roleTaggedClaimSteps>) {
  const shape = kernelReceiptShape(
    {},
    steps.map(ex => ex.personaHandle),
  )
  const vulnClass = kernelFindingVulnClass({
    vulnClass: 'cross_tenant_data_access',
    hopActors: shape.hopActors,
    method: 'GET',
    path: TARGET,
    exchanges: steps,
  })
  return composeKernelFindingNarrative({
    vulnClass,
    attribution: agentProofAttribution(vulnClass),
    method: 'GET',
    path: TARGET,
    ...shape,
    exchanges: steps,
  })
}

describe('flow_canary finding narrative', () => {
  it('tags the explicit claim probe, not the chronologically last same-path anon control', () => {
    const steps = roleTaggedClaimSteps(cited, {
      probeExchangeId: claimProbeExchangeId(claim),
      targetPathAndQuery: TARGET,
    })
    assert.deepEqual(replayStepRoles(steps), ['control', 'probe', 'control'])
    assert.equal(steps[1]!.sessionRole, 'probe')
    assert.equal(steps[2]!.sessionRole, 'control')
  })

  it('never picks a rejected anonymous exchange as the probe without an explicit pointer', () => {
    const steps = roleTaggedClaimSteps(cited, { targetPathAndQuery: TARGET })
    assert.deepEqual(replayStepRoles(steps), ['control', 'probe', 'control'])
  })

  it('renders a cross-tenant read with probe HTTP 200 and control HTTP 401', () => {
    const story = narrate(
      roleTaggedClaimSteps(cited, { probeExchangeId: 'gx-probe', targetPathAndQuery: TARGET }),
    )
    assert.equal(story.title, 'Cross-tenant data access on GET /api/storages/s3/')
    assert.equal(story.actorMode, 'cross_account')
    assert.match(story.reason, /signed in as org_a_member/)
    assert.match(story.reason, /belongs to org_b_owner/)
    assert.match(
      story.reason,
      /the server answered HTTP 200 \(the control request received HTTP 401\)/,
    )
    assert.doesNotMatch(story.title, /Missing authentication/)
  })

  it('does not describe a rejected anon control as a missing-authentication probe even when roles arrive inverted', () => {
    const inverted = roleTaggedClaimSteps(cited, {
      probeExchangeId: 'gx-anon',
      targetPathAndQuery: TARGET,
    })
    const story = narrate(inverted)
    assert.doesNotMatch(story.title, /Missing authentication/)
    assert.doesNotMatch(story.reason, /answered HTTP 401/)
    assert.match(story.reason, /the server answered HTTP 200/)
  })
})
