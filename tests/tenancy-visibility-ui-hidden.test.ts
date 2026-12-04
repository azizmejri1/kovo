/**
 * tenancy-visibility-ui-hidden (R3-05 kernel): a `hidden` token inside a UI-element key (`isBackButtonHidden`,
 * `hiddenFields`, `isLogoHidden`) is a presentation/layout flag and must never veto a cross-tenant read as
 * `victim_anchor_public_or_shared`. Resource-level hidden/private/public keys stay fail-closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { objectHasPublicShareIntent, objectHasShareKey } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { evaluateTenancyCanary, type TenancyCanaryExchange } from '../src/server/kernel/oracles/tenancy-canary.ts'

const flagged = (node: unknown): boolean => objectHasShareKey(node) || objectHasPublicShareIntent(node)

test('UI-element hidden compounds are layout flags, not public/shared resource flags (Formbricks survey shape)', () => {
  const survey = {
    id: 'srv_1', name: 'Churn', isBackButtonHidden: false, isLogoHidden: false, isProgressBarHidden: false,
    hiddenFields: { enabled: true, fieldIds: ['ref'] }, includeHiddenFields: true,
    hideBackButton: false, hideCloseButton: false, isNavHidden: false, progressHidden: false, columnsHidden: 0,
    styling: { cardArrangement: { linkSurveys: 'straight' }, isBrandingHidden: false },
  }
  assert.equal(objectHasShareKey(survey), false)
  assert.equal(objectHasPublicShareIntent(survey), false)
  for (const [k, v] of Object.entries(survey)) assert.equal(flagged({ [k]: v }), false, `${k} must not read public/shared`)
})

test('resource-level hidden/private/public keys stay fail-closed (public/shared)', () => {
  const cases: ReadonlyArray<Record<string, unknown>> = [
    { hidden: false }, { isHidden: false }, { isPrivate: false }, { private: false }, { recordHidden: false },
    { itemHidden: false }, { resourceHidden: false }, { visibility: 'public' }, { isPublic: true },
    { sharedWith: ['user_b'] }, { notHidden: true }, { is_hidden: 'false' }, { hidden: 0 },
  ]
  for (const c of cases) assert.equal(flagged(c), true, `${JSON.stringify(c)} must read public/shared`)
})

test('UI keys never mask a resource-level flag in the same object, and only `hidden` is demoted in UI keys', () => {
  assert.equal(flagged({ isBackButtonHidden: false, hiddenFields: { enabled: true }, isHidden: false }), true)
  assert.equal(flagged({ isBackButtonHidden: false, survey: { hidden: false } }), true)
  // Non-`hidden` stems keep their polarity inside UI-element keys.
  assert.equal(flagged({ isButtonPrivate: false }), true)
  assert.equal(flagged({ buttonVisible: true }), true)
  assert.equal(flagged({ isPublicBadge: true }), false, '`publicBadge` is a metadata compound, unchanged by this fix')
  // Boundary-free lowercase compounds stay ambiguous and fail closed.
  assert.equal(flagged({ backbuttonhidden: false }), true)
})

interface CorpusEx {
  id: string; method: string; pathAndQuery: string; persona: string | null; status: number; body: string
  responseHeaders: Record<string, string>; requestJson?: unknown
}
const CASE = JSON.parse(readFileSync(join(import.meta.dirname, 'parity/corpus/fp-visibility-hidden-resource-public.json'), 'utf8')) as {
  personas: Array<{ handle: string; tenant: string; role: string; headerName: string; headerValue: string }>; exchanges: CorpusEx[]
}
function toEx(ex: CorpusEx, seq: number, rewrite: (b: string) => string): TenancyCanaryExchange {
  const p = CASE.personas.find(x => x.handle === ex.persona)
  const body = rewrite(ex.body)
  return {
    exchangeId: ex.id, seq, origin: 'http://127.0.0.1:4400', method: ex.method, path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {}, ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders, responseBody: body, responseJson: JSON.parse(body),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}
function verdict(rewrite: (b: string) => string): ReturnType<typeof evaluateTenancyCanary> {
  const [setup, prb, anon] = CASE.exchanges.map((ex, i) => toEx(ex, i + 1, rewrite)) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  return evaluateTenancyCanary({
    mode: 'read', victimCanary: canary,
    hostMintLedger: [{ canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a', purpose: 'victim_seed', mintedInExchangeId: 'setup' }],
    victimSetupExchange: setup, probeExchange: prb, anonExchanges: [anon], controlExchanges: [], transcript: [anon],
  })
}

test('end to end: UI-hidden-only survey confirms the cross-tenant read; resource-level isHidden:false still rejects', () => {
  const fp = verdict(b => b)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'victim_anchor_public_or_shared')
  const tp = verdict(b => b.replace('"isHidden":false,', ''))
  assert.equal(tp.confirmed, true, `UI-only hidden keys must not veto: ${tp.rejectedBy ?? ''} ${tp.reason}`)
})

test('R3-05 review: `hidden` is a layout flag only when predicated of a pure UI-element phrase', () => {
  // A UI noun elsewhere in the key (not what `hidden` describes) must not demote a resource-level flag.
  for (const k of ['hiddenByAccessControl', 'isHiddenByRowPolicy', 'hidden_by_row_security', 'hiddenBySensitivityLabel',
    'hiddenUntilNextRelease', 'isHiddenAfterClose', 'isHiddenRecordCard', 'hiddenFieldsRecord']) {
    assert.equal(flagged({ [k]: false }), true, `${k}:false must read public/shared`)
  }
  for (const k of ['isBackButtonHidden', 'isLogoHidden', 'isProgressBarHidden', 'hiddenFields', 'includeHiddenFields', 'isCardHidden']) {
    assert.equal(flagged({ [k]: false }), false, `${k}:false is a layout flag without a routed resource noun`)
  }
  // A UI noun that names the routed resource (`/cards/:id`, `/fields/:id`) is the resource, not layout.
  assert.equal(flagged({ isCardHidden: false }), false)
  const res = new Set(['api', 'board', 'card'])
  assert.equal(objectHasShareKey({ isCardHidden: false }, 0, res) || objectHasPublicShareIntent({ isCardHidden: false }, 0, res), true)
  assert.equal(objectHasPublicShareIntent({ isBackButtonHidden: false, hiddenFields: { enabled: true } }, 0, res), false)
})
