import test from 'node:test'
import assert from 'node:assert/strict'

import { collectExchangeSecretMatches } from '../src/server/boundary/transport/broker.ts'
import { sha256Prefix } from '../src/server/redact.ts'
import {
  buildWorldGraphSnapshot,
  serializeWorldGraph,
} from '../src/server/discovery/graph/world-graph.ts'
import { plannerMessages } from '../src/server/llm-planner.ts'
import {
  KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN,
  workerInvestigationPrompt,
} from '../src/server/runtime/agent/agent-prompts.ts'
import type { GreyBoxBehavioralDossier } from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'

const ORIGIN_A = 'https://app-a.example.invalid'

test('Fix 1a: collectExchangeSecretMatches preserves exact sanitized JSON/text/header key names with zero raw secret leakage', () => {
  const rawSalt = 'synthetic_salt_value_9f2a4c8e1100'
  const rawWebhookSecret = 'synthetic_whsec_val_7b3e5d9a2200'
  const rawApiToken = 'synthetic_api_tok_6a1c8f0e3300'
  const rawDelegationKey = 'synthetic_del_key_4e8b2c7d4400'
  const rawNamedSecret = 'synthetic_named_secret_5500'

  const jsonBody = JSON.stringify({
    jobId: 'job-42',
    webhookSigningSalt: rawSalt,
    nested: {
      webhookSigningSecret: rawWebhookSecret,
      apiToken: rawApiToken,
    },
    webhookUrl: 'https://hooks.example.invalid/events',
  })
  const headers = {
    'content-type': 'application/json',
    'x-delegation-key': rawDelegationKey,
  }

  const matches = collectExchangeSecretMatches(jsonBody, headers, [
    { value: rawNamedSecret, placeholder: '<named>' },
  ])

  const saltMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawSalt))
  const webhookMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawWebhookSecret))
  const tokenMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawApiToken))
  const delegationMatch = matches.find(m => m.sha256Prefix === sha256Prefix(rawDelegationKey))

  assert.ok(saltMatch, 'webhookSigningSalt must be fingerprinted')
  assert.equal(saltMatch.kind, 'key_value')
  assert.equal(saltMatch.fieldPath, 'body.webhookSigningSalt')

  assert.ok(webhookMatch, 'nested webhookSigningSecret must be fingerprinted')
  assert.equal(webhookMatch.fieldPath, 'body.nested.webhookSigningSecret')

  assert.ok(tokenMatch, 'nested apiToken must retain key path instead of collapsing to generic body')
  assert.equal(tokenMatch.fieldPath, 'body.nested.apiToken')

  assert.ok(delegationMatch, 'x-delegation-key response header must be fingerprinted')
  assert.equal(delegationMatch.kind, 'key_value')
  assert.equal(delegationMatch.fieldPath, 'header.x-delegation-key')

  // Benign non-secret URL fields must not be fingerprinted.
  assert.equal(matches.some(m => (m.fieldPath ?? '').includes('webhookUrl')), false)

  // Safety invariant: zero raw secret bytes anywhere in SecretMatch metadata.
  const serialized = JSON.stringify(matches)
  for (const secret of [rawSalt, rawWebhookSecret, rawApiToken, rawDelegationKey, rawNamedSecret]) {
    assert.equal(serialized.includes(secret), false, 'raw secret value must never appear in secretMatches')
    assert.equal(serialized.includes(secret.slice(0, 10)), false, 'raw secret prefix must never appear in secretMatches')
  }

  // Plain-text key_value + header-style lines preserve exact sanitized keys.
  const textSecret = 'synthetic_text_sig_8811223344'
  const textMatches = collectExchangeSecretMatches(
    `signing_secret=${textSecret}\nx-delegation-key: ${rawDelegationKey}\n`,
    {},
  )
  assert.equal(
    textMatches.find(m => m.sha256Prefix === sha256Prefix(textSecret))?.fieldPath,
    'body.signing_secret',
  )
  assert.equal(
    textMatches.find(m => m.sha256Prefix === sha256Prefix(rawDelegationKey))?.fieldPath,
    'body.x-delegation-key',
  )

  // Oversized or invalid keys safely fall back to generic `body` and never leak.
  const oversizedKey = `${'k'.repeat(70)}_secret`
  const badKeySecret = 'synthetic_fallback_val_99887766'
  const badMatches = collectExchangeSecretMatches(
    JSON.stringify({
      [oversizedKey]: badKeySecret,
      'invalid key/with spaces': badKeySecret,
      [rawNamedSecret]: badKeySecret,
    }),
    {},
    [{ value: rawNamedSecret, placeholder: '<named>' }],
  )
  const badJson = JSON.stringify(badMatches)
  assert.equal(badJson.includes(oversizedKey), false)
  assert.equal(badJson.includes('invalid key/with spaces'), false)
  assert.equal(badJson.includes(rawNamedSecret), false)
  assert.equal(badJson.includes(badKeySecret), false)
})

test('Fix 2: world-graph projects observedHeaders; llm-planner enforces verbatim fidelity & HMAC chain priority', () => {
  const runId = 'run-fidelity-1'

    // Behavioral dossier custom headers are surfaced verbatim in observedHeaders and survive dossier pruning.
    const dossier: GreyBoxBehavioralDossier = {
      version: 1,
      probesExecuted: 4,
      budgetLimit: 20,
      timedOut: false,
      personaTiers: { elevatedExcluded: [] },
      routes: [
        {
          origin: ORIGIN_A,
          method: 'GET',
          path: '/public/profile/sample.css',
          statuses: { anonymous: 200 },
          headers: { 'cache-control': 'public, max-age=60', 'x-delegation-key': '[redacted]' },
        },
      ],
      anomalies: [
        {
          kind: 'public_cache_with_custom_header',
          origin: ORIGIN_A,
          method: 'GET',
          path: '/public/profile/sample.css',
          persona: 'anonymous',
          status: 200,
          detail: 'Cache-Control=public, max-age=60 with x-delegation-key',
        },
      ],
      producerConsumerLinks: [],
      graphql: [],
    }

    const snapWithDossier = buildWorldGraphSnapshot({
      runId: runId,
      approvedOrigins: [ORIGIN_A],
      endpoints: [],
      exchanges: [],
      // Host-promoted secret capabilities (signing_material field + scoped_token header) as the planner sees them.
      capabilities: [
        { capId: 'cap:secret:signing', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'unknown', endpoint: '/v1/jobs/:id/trace', producerRoute: 'GET /v1/jobs/:id/trace', field: 'webhookSigningSalt' },
        { capId: 'cap:secret:token', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'unknown', endpoint: '/public/profile/sample.css', producerRoute: 'GET /public/profile/sample.css', header: 'x-delegation-key' },
        { capId: 'cap:hop_1:opaque_ref_1', kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_a', endpoint: '/v1/items/:id' },
      ],
      behavioralDossier: dossier,
    })
    assert.deepEqual(snapWithDossier.observedHeaders, [
      { origin: ORIGIN_A, route: 'GET /public/profile/sample.css', header: 'x-delegation-key' },
    ])

    // Even under a tight byte budget where behavioralDossier is pruned, observedHeaders survives.
    const fullBytes = Buffer.byteLength(JSON.stringify(snapWithDossier), 'utf8')
    const tightBudget = Math.max(1200, fullBytes - 200)
    const tightJson = serializeWorldGraph(snapWithDossier, tightBudget)
    const parsedTight = JSON.parse(tightJson) as typeof snapWithDossier
    assert.equal(parsedTight.behavioralDossier, undefined, 'tight budget should prune full behavioralDossier first')
    assert.ok(parsedTight.observedHeaders?.some(h => h.header === 'x-delegation-key' && h.route === 'GET /public/profile/sample.css'))

    // Planner prompt includes verbatim artifact-name fidelity and HMAC signing-material chain instructions.
    const msg = plannerMessages(
      {
        runId: runId,
        goal: 'Verify multi-hop authorization and webhook signing boundaries',
        roundNo: 1,
        remainingStepCap: 4,
        approvedOrigins: [ORIGIN_A],
        snapshot: snapWithDossier,
        profiles: [],
      },
      tightJson,
      4,
    )
    assert.match(msg.systemPrompt, /verbatim/i)
    assert.match(msg.systemPrompt, /NEVER paraphrase or invent synonym header\/field names/i)
    assert.match(msg.systemPrompt, /signing_material[\s\S]*ctx\.seal_capability[\s\S]*ctx\.hmac_sign/i)
})

test('Fix 3: agent-prompts preserves verbatim binding fidelity and signed-URL prefix-overlap guidance within byte budgets', () => {
  assert.ok(KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.length <= 2000)
  assert.ok(KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.split('\n').length <= 6)

  const promptJson = workerInvestigationPrompt({
    goal: 'Verify tenant export and delegated header bindings',
    step: {
      id: 'step-fidelity-1',
      title: 'Signed export & header binding verification',
      hypothesis: 'Verify exact producer header reuse and signed export tenant boundary',
      category: 'broken-access-control',
      skills: ['multihop-chains'],
    },
    origins: [ORIGIN_A],
    capabilityTier: 2,
    maxTurns: 10,
  })
  const parsed = JSON.parse(promptJson) as { explorationGuardrails?: { bindingFidelity?: string } }
  const hint = parsed.explorationGuardrails?.bindingFidelity ?? ''
  assert.ok(hint.includes('exact producer-observed header/field names verbatim'))
  assert.ok(hint.includes('path_outside_signed_prefix'))
  assert.ok(hint.includes('job_scope_mismatch'))
  assert.ok(hint.includes('prefix-overlap sibling tenant slugs'))
})
