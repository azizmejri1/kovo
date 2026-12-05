/**
 * `request-admission.ts` is a backward-compatible facade over cohesive sub-modules (types, headers, scope,
 * mutation, engine base). These checks pin the facade's public value surface, prove the re-exports are the
 * very same bindings the sub-modules own, and exercise the two facade-pinned seams (strict JSON validation
 * injected into the mutation classifier; destructive-content screening injected into the engine base).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/transport/request-admission.ts'
import type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionGrant,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from '../src/server/boundary/transport/request-admission.ts'
import { RequestAdmissionEngineBase } from '../src/server/boundary/transport/request-admission-engine-base.ts'
import * as headers from '../src/server/boundary/transport/request-admission-headers.ts'
import * as mutation from '../src/server/boundary/transport/request-admission-mutation.ts'
import * as scope from '../src/server/boundary/transport/request-admission-scope.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type RequestAdmissionFacadeTypes = [
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionGrant,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
]

const FACADE_VALUE_EXPORTS = [
  'FORBIDDEN_CALLER_HEADERS',
  'MAX_ADMISSION_PATH_LENGTH',
  'RequestAdmissionEngine',
  'SYNTHETIC_INVALID_API_KEY_PREFIX',
  'SYNTHETIC_INVALID_BEARER_PREFIX',
  'SYNTHETIC_INVALID_BEARER_SENTINEL',
  'admissionTierToCapabilityTier',
  'capabilityTierToAdmissionTier',
  'classifyRequestMutation',
  'defaultRequestAdmissionEngine',
  'extractBearerTokenDigest',
  'hasDestructiveContent',
  'inspectJsonRpcPayload',
  'isDurableRouteLeaseEligible',
  'isLocalLabEnabled',
  'isOriginInGrantScope',
  'isPortAllowed',
  'isSafeAdmissionUrl',
  'isSelfMintedBearer',
  'isSyntheticAuthMutation',
  'isSyntheticInvalidBearerHeader',
  'isValidHttpToken',
  'isValidWebsocketSubprotocol',
  'matchesSandboxWriteAllowlist',
  'operatorApprovedPorts',
  'resolveGrantApprovalContext',
  'resolveSyntheticApiKeyHeaderName',
  'validateCallerHeaders',
]

const APP_ORIGIN = 'https://app.example.com'

function grant(overrides: Partial<AdmissionGrant> = {}): AdmissionGrant {
  return { tier: 3, canRead: origin => origin === APP_ORIGIN, ...overrides }
}

function rpc(method: string): string {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} })
}

describe('request-admission facade split', () => {
  test('facade exposes exactly the pre-split value exports', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('facade re-exports are the sub-module bindings themselves', () => {
    const owners: Array<[Record<string, unknown>, readonly string[]]> = [
      [
        headers,
        [
          'FORBIDDEN_CALLER_HEADERS',
          'SYNTHETIC_INVALID_API_KEY_PREFIX',
          'SYNTHETIC_INVALID_BEARER_PREFIX',
          'SYNTHETIC_INVALID_BEARER_SENTINEL',
          'extractBearerTokenDigest',
          'isSelfMintedBearer',
          'isSyntheticAuthMutation',
          'isSyntheticInvalidBearerHeader',
          'isValidHttpToken',
          'isValidWebsocketSubprotocol',
          'resolveSyntheticApiKeyHeaderName',
          'validateCallerHeaders',
        ],
      ],
      [
        scope,
        [
          'admissionTierToCapabilityTier',
          'capabilityTierToAdmissionTier',
          'isDurableRouteLeaseEligible',
          'isLocalLabEnabled',
          'isOriginInGrantScope',
          'isPortAllowed',
          'isSafeAdmissionUrl',
          'matchesSandboxWriteAllowlist',
          'operatorApprovedPorts',
          'resolveGrantApprovalContext',
        ],
      ],
    ]
    const facadeRecord = facade as unknown as Record<string, unknown>
    for (const [owner, names] of owners) {
      for (const name of names) {
        assert.ok(owner[name] !== undefined, `${name} is owned by its sub-module`)
        assert.equal(facadeRecord[name], owner[name], `${name} is re-exported by identity`)
      }
    }
  })

  test('engine keeps one prototype chain: admit on the facade class, everything else inherited', () => {
    const engine = new facade.RequestAdmissionEngine({ env: {} })
    assert.ok(engine instanceof RequestAdmissionEngineBase)
    assert.ok(facade.defaultRequestAdmissionEngine instanceof facade.RequestAdmissionEngine)
    assert.ok(Object.hasOwn(facade.RequestAdmissionEngine.prototype, 'admit'))
    for (const method of ['admitOrigin', 'admitScopeHop', 'admitBatch']) {
      assert.ok(Object.hasOwn(RequestAdmissionEngineBase.prototype, method), method)
      assert.equal(
        typeof (engine as unknown as Record<string, unknown>)[method],
        'function',
        method,
      )
    }
    // Instances carry only the pre-split own state (no host fields bolted onto the engine).
    assert.deepEqual(Object.keys(engine), ['options'])
  })

  test('mutation classifier stays bound to the facade strict JSON validator (fails closed)', () => {
    assert.equal(facade.inspectJsonRpcPayload(rpc('users.getProfile')).allReadNamed, true)
    assert.equal(
      facade.inspectJsonRpcPayload(rpc('users.deleteAccount')).hasDestructiveMethod,
      true,
    )
    const duplicateKeys = '{"jsonrpc":"2.0","id":1,"method":"users.get","method":"users.list"}'
    const dup = facade.inspectJsonRpcPayload(duplicateKeys)
    assert.equal(dup.malformed, true)
    assert.equal(dup.hasMutationMethod, true)

    const classified = facade.classifyRequestMutation({
      method: 'POST',
      pathAndQuery: '/rpc',
      body: rpc('users.deleteAccount'),
      headers: { 'content-type': 'application/json' },
    })
    const viaHost = mutation.classifyRequestMutationWith(
      { validateStrictJsonValue: () => true, inspectJsonRpcPayload: facade.inspectJsonRpcPayload },
      {
        method: 'POST',
        pathAndQuery: '/rpc',
        body: rpc('users.deleteAccount'),
        headers: { 'content-type': 'application/json' },
      },
    )
    assert.deepEqual(viaHost, classified)

    // The injected validator is authoritative: a host that rejects everything marks JSON-RPC malformed.
    let consulted = 0
    const rejecting = mutation.inspectJsonRpcPayloadWith(
      {
        validateStrictJsonValue: () => {
          consulted += 1
          return false
        },
        inspectJsonRpcPayload: facade.inspectJsonRpcPayload,
      },
      rpc('users.getProfile'),
    )
    assert.equal(consulted, 1)
    assert.equal(rejecting.malformed, true)
    assert.equal(rejecting.allReadNamed, false)
  })

  test('engine base screens redirect hops through the facade destructive-content seam', () => {
    const url = new URL(`${APP_ORIGIN}/account/settings`)
    const stock = new facade.RequestAdmissionEngine({ env: {} }).admitScopeHop(url, grant(), {
      redirectHop: true,
    })
    assert.equal(stock.allowed, true, stock.reason)

    const screened: string[] = []
    class ScreenAllEngine extends facade.RequestAdmissionEngine {
      protected override hasDestructiveContent(text: string): boolean {
        screened.push(text)
        return true
      }
    }
    const denied = new ScreenAllEngine({ env: {} }).admitScopeHop(url, grant(), {
      redirectHop: true,
    })
    assert.equal(denied.allowed, false)
    assert.equal(denied.reasonCode, 'destructive_payload')
    assert.deepEqual(screened, ['/account/settings'])
  })

  test('authorization header guidance text is unchanged after line unpacking', () => {
    const base =
      'Header "Authorization" cannot be set directly; reference an approved persona handle instead, ' +
      'or for an in-run minted/leaked token use kovo_verify with ctx.seal_capability(...) + ' +
      '{ capability: { handle, target: "bearer" } } (omit as/persona).'
    const plain = facade.validateCallerHeaders(
      { Authorization: 'Bearer opaque' },
      { allowSelfMintedBearer: false },
    )
    assert.equal(plain.ok, false)
    assert.equal(!plain.ok && plain.reason, base)

    const withProbe = facade.validateCallerHeaders(
      { Authorization: 'Bearer opaque' },
      { allowSelfMintedBearer: true, allowSyntheticInvalidProbe: true },
    )
    assert.equal(
      !withProbe.ok && withProbe.reason,
      `${base} For an anon header-presence-only guard differential, the ONLY allowed synthetic value is exactly ` +
        `"Authorization: Bearer ${facade.SYNTHETIC_INVALID_BEARER_SENTINEL}".`,
    )

    const cookie = facade.validateCallerHeaders({ Cookie: 'sid=1' })
    assert.equal(
      !cookie.ok && cookie.reason,
      'Header "Cookie" cannot be set directly; reference an approved persona handle instead.',
    )
  })
})
