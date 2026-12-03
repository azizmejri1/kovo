import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  createHostVerifiedExchangeWitness,
  evaluateScaCorroboratedCve,
  type HostVerifiedExchangeWitness,
  type ScaCorroboratedCveInput,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { evaluateSignedUrlUploadPolicy, type SignedUrlUploadPolicyInput } from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import { evaluateXffRateLimitBypass, type XffRateLimitBypassInput, type XffRateLimitExchange } from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const HIGH_ENTROPY_SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const VALID_ISO_DATE = '20260601T115500Z'
const b64 = (obj: unknown): string => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64')
const witness = (id: string): HostVerifiedExchangeWitness => createHostVerifiedExchangeWitness(id, 'broker_transcript')
const forgedWitness = (id: string): HostVerifiedExchangeWitness => ({ signedExchangeId: id, verifiedBy: 'broker_transcript' } as unknown as HostVerifiedExchangeWitness)

const ANON_PROVENANCE = {
  authenticated: false, source: 'none', sources: [] as readonly string[],
  personaHandle: null, session: null, vaultHeaderNames: [] as readonly string[], vaultCookieNames: [] as readonly string[], jarCookieNames: [] as readonly string[],
}

function makeScaInput(overrides: Partial<{
  lockfile: Partial<ScaCorroboratedCveInput['lockfile']>
  config: Partial<ScaCorroboratedCveInput['config']>
  exchange: Partial<ScaCorroboratedCveInput['exchange']>
  negativeControl: Partial<ScaCorroboratedCveInput['negativeControl']>
  inScopeOrigins: readonly string[]
  expectApiResponse: boolean
}> = {}): ScaCorroboratedCveInput {
  return {
    lockfile: {
      advisoryId: 'CVE-2025-12345', packageName: 'example-cms', installedVersion: '3.14.1', fixedVersion: '3.15.2',
      vulnerableRange: '>= 3.0.0, < 3.15.2', lockfilePath: 'apps/portal/pnpm-lock.yaml', isDevOnly: false,
      ...overrides.lockfile,
    },
    config: {
      configStatus: 'confirmed_config_match', configFile: 'apps/portal/src/collections/users.ts',
      matchedSymbolOrDirective: 'auth: true', expectedRoutePattern: '/portal/api/users/forgot-password',
      basePath: '/portal', expectedMethod: 'POST', ...overrides.config,
    },
    exchange: {
      hostWitness: witness('ex-sca-live'), origin: 'https://app.example.test', method: 'POST',
      livePath: '/portal/api/users/forgot-password', status: 400, bodyHash: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      contentType: 'application/json; charset=utf-8', responseBody: '{"error":"email required"}', ...overrides.exchange,
    },
    negativeControl: {
      hostWitness: witness('ex-sca-neg'), origin: 'https://app.example.test', method: 'POST',
      livePath: '/portal/api/users/nonexistent-canary-9f3a', status: 404, bodyHash: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      contentType: 'application/json; charset=utf-8', responseBody: '{"error":"not found"}', ...overrides.negativeControl,
    },
    inScopeOrigins: overrides.inScopeOrigins ?? ['https://app.example.test'],
    expectApiResponse: overrides.expectApiResponse,
  }
}

function makeSignedUrlInput(overrides: Partial<{
  handler: Partial<SignedUrlUploadPolicyInput['handler']>
  exchange: Partial<SignedUrlUploadPolicyInput['exchange']>
  nowMs: number
}> = {}): SignedUrlUploadPolicyInput {
  const mintedUrl = overrides.exchange?.mintedUrl
    ?? `https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
  return {
    nowMs: overrides.nowMs ?? NOW_MS,
    handler: {
      handlerFile: 'src/app/api/uploads/presign/route.ts', handlerSymbol: 'POST',
      missingSizeBoundInSource: true, allowedBuckets: ['demo-uploads'], unauthenticatedMint: true, ...overrides.handler,
    },
    exchange: {
      hostWitness: witness('ex-url-001'), status: 200, persona: 'anon', personaPrivilege: 'anon',
      wireCredentialProvenance: ANON_PROVENANCE, requestBody: '{"filename":"report.pdf"}', requestHeaders: { 'content-type': 'application/json' },
      contentType: 'application/json', responseJson: { uploadUrl: mintedUrl }, mintedMethod: 'PUT', mintedUrl,
      ...overrides.exchange,
    },
  }
}

const DEFAULT_CRED_FP = 'a'.repeat(64)

function makeXffExchange(overrides: Partial<XffRateLimitExchange> = {}): XffRateLimitExchange {
  return {
    hostWitness: witness('ex-xff-base'), origin: 'https://api.example.test', method: 'POST', path: '/api/auth/login',
    status: 401, ts: NOW_MS, actor: 'anon', credentialFingerprint: DEFAULT_CRED_FP,
    requestBodyHash: '11111111111111111111111111111111', egressIp: '203.0.113.5',
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' },
    ...overrides,
  }
}

function makeXffInput(overrides: Partial<XffRateLimitBypassInput> = {}): XffRateLimitBypassInput {
  return {
    baseline: overrides.baseline ?? [
      makeXffExchange({ hostWitness: witness('ex-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
      makeXffExchange({ hostWitness: witness('ex-b2'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
      makeXffExchange({ hostWitness: witness('ex-b3'), ts: NOW_MS + 2000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'RateLimit-Reset': '58' } }),
    ],
    spoofed: overrides.spoofed ?? makeXffExchange({
      hostWitness: witness('ex-sp1'), ts: NOW_MS + 3000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' },
      responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' },
    }),
    spoofedFollowUp: overrides.spoofedFollowUp ?? makeXffExchange({
      hostWitness: witness('ex-sp2'), ts: NOW_MS + 4000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' },
      responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' },
    }),
    postSpoofControl: overrides.postSpoofControl ?? makeXffExchange({
      hostWitness: witness('ex-ctrl'), ts: NOW_MS + 5000,
      responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '6', 'RateLimit-Reset': '55' },
    }),
  }
}

describe('Oracle 1: evaluateScaCorroboratedCve (@kernel)', () => {
  it('TP: confirms 3-layer corroborated CVE with GHSA spaced range, OSV introduced "0", wildcard route, and distinct soft-404 control', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput())
    assert.equal(res.confirmed, true)
    assert.equal(res.rejectedBy, null)

    const osv = evaluateScaCorroboratedCve(makeScaInput({
      lockfile: { advisoryId: 'GHSA-abcd-1234-ef56', fixedVersion: null, installedVersion: '1.4.0', vulnerableRange: { introduced: '0', fixed: '1.5.0' } },
      config: { expectedRoutePattern: '/portal/api/:collection/*', basePath: '/portal', expectedMethod: 'GET' },
      exchange: { method: 'GET', livePath: '/portal/api/users/profile', status: 200, contentType: 'text/html; charset=utf-8', responseBody: '<html>ok</html>' },
      negativeControl: { method: 'GET', livePath: '/portal/api/users/nonexistent-canary', status: 404, contentType: 'text/html; charset=utf-8', bodyHash: 'cccccccc' },
      expectApiResponse: false,
    }))
    assert.equal(osv.confirmed, true)

    // W1: witness with valid contentDigest succeeds; invalid contentDigest throws
    assert.equal(createHostVerifiedExchangeWitness('ex-dig', 'proof_receipt', 'a'.repeat(64)).contentDigest, 'a'.repeat(64))
    assert.throws(() => createHostVerifiedExchangeWitness('ex-dig', 'proof_receipt', 'not-hex!'))
  })

  it('FP #1 (C2): rejects longer livePath on non-wildcard pattern and rejects expectedRoutePattern === basePath with sca_live_path_mismatch', () => {
    const longer = evaluateScaCorroboratedCve(makeScaInput({
      config: { expectedRoutePattern: '/portal/api/users', basePath: '/portal' },
      exchange: { livePath: '/portal/api/users/zzz', status: 400, contentType: 'application/json' },
    }))
    assert.equal(longer.confirmed, false)
    assert.equal(longer.rejectedBy, 'sca_live_path_mismatch')

    const eqBase = evaluateScaCorroboratedCve(makeScaInput({
      config: { expectedRoutePattern: '/portal', basePath: '/portal' },
      exchange: { livePath: '/portal/api/users' },
    }))
    assert.equal(eqBase.confirmed, false)
    assert.equal(eqBase.rejectedBy, 'sca_live_path_mismatch')
  })

  it('FP #2 (SCA-H1): rejects 405 Method Not Allowed on expectedMethod POST', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput({
      config: { expectedMethod: 'POST' },
      exchange: { method: 'POST', status: 405, contentType: 'application/xml' },
    }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sca_endpoint_not_reachable')
  })

  it('FP #3 (SCA-H3): rejects fixedVersion-only witness across major branches (backport 2.9.9 vs fixed 3.15.2)', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput({
      lockfile: { installedVersion: '2.9.9', fixedVersion: '3.15.2', vulnerableRange: null },
    }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sca_fixed_version_branch_mismatch')
  })

  it('FP #4 (Med): rejects semicolon matrix traversal /portal/api/users/..;/admin/forgot-password', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput({
      exchange: { livePath: '/portal/api/users/..;/admin/forgot-password' },
    }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sca_invalid_live_path')
  })

  it('FP #5 (SCA-H2 / M1): rejects soft-404 on true sibling and rejects off-prefix negativeControl path', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput({
      exchange: { status: 400, bodyHash: 'deadbeef0000', contentType: 'application/json' },
      negativeControl: { livePath: '/portal/api/users/random-7721', status: 400, bodyHash: 'deadbeef0000', contentType: 'application/json' },
    }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sca_soft_404_match')

    const offPrefix = evaluateScaCorroboratedCve(makeScaInput({
      config: { expectedRoutePattern: '/portal/api/:collection/*', basePath: '/portal', expectedMethod: 'GET' },
      exchange: { method: 'GET', livePath: '/portal/api/users/profile', status: 200, contentType: 'application/json' },
      negativeControl: { method: 'GET', livePath: '/portal/other-404-canary', status: 404, bodyHash: 'cccccccc' },
    }))
    assert.equal(offPrefix.confirmed, false)
    assert.equal(offPrefix.rejectedBy, 'sca_invalid_negative_control_path')
  })

  it('FP #6 (Med): rejects prerelease 3.15.2-rc.1 against >=3.0.0 <3.15.2 (npm-strict prerelease)', () => {
    const res = evaluateScaCorroboratedCve(makeScaInput({
      lockfile: { installedVersion: '3.15.2-rc.1', fixedVersion: null, vulnerableRange: '>=3.0.0 <3.15.2' },
    }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sca_version_outside_vulnerable_range')
  })

  it('FP (Med/Low): rejects unbranded witness, HTML comment/fragment SPA, missing body+type, case mismatch, workspace mismatch, non-false isDevOnly, and malformed types without throwing', () => {
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ exchange: { hostWitness: forgedWitness('ex-1') } })).rejectedBy, 'sca_unverified_exchange')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ exchange: { contentType: null, responseBody: '<!-- wrap --><!doctype html><html></html>' } })).rejectedBy, 'sca_spa_html_catchall')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ exchange: { contentType: null, responseBody: '<div id="root">SPA</div>' } })).rejectedBy, 'sca_spa_html_catchall')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ exchange: { contentType: null, responseBody: null } })).rejectedBy, 'sca_missing_content_type_and_body')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ exchange: { livePath: '/portal/api/Users/forgot-password' } })).rejectedBy, 'sca_live_path_mismatch')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ config: { configFile: 'apps/other/src/users.ts' } })).rejectedBy, 'sca_config_outside_lockfile_workspace')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ lockfile: { isDevOnly: undefined as unknown as boolean } })).rejectedBy, 'sca_dev_only_or_unclassified')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ inScopeOrigins: 'https://app.example.test' as unknown as readonly string[] })).rejectedBy, 'sca_missing_in_scope_origins')
    assert.equal(evaluateScaCorroboratedCve(makeScaInput({ config: { expectedMethod: 123 as unknown as string } })).rejectedBy, 'sca_invalid_expected_method')
  })
})

describe('Oracle 2: evaluateSignedUrlUploadPolicy (@kernel)', () => {
  it('TP: confirms unbounded GCS V4, AWS S3 V4, Azure SAS sp=cw, and S3 POST policy with non-expired timestamps & bucket allowlist', () => {
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput()).confirmed, true)

    const s3Url = `https://media-bucket.s3.us-east-1.amazonaws.com/uploads/item.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'], unauthenticatedMint: false },
      exchange: { persona: 'user-a', personaPrivilege: 'unprivileged', wireCredentialProvenance: null, mintedMethod: 'PUT', mintedUrl: s3Url, responseJson: { url: s3Url } },
    })).confirmed, true)

    const azUrl = `https://demoacct.blob.core.windows.net/uploads/a.bin?sv=2022-11-02&se=2026-06-02T00:00:00Z&sp=cw&sig=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['demoacct/uploads'] },
      exchange: { mintedMethod: undefined, mintedUrl: azUrl, responseJson: { url: azUrl } },
    })).confirmed, true)

    const policy = b64({ expiration: '2026-06-02T00:00:00Z', conditions: [{ bucket: 'media-bucket' }, ['starts-with', '$key', 'uploads/']] })
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'] },
      exchange: {
        mintedMethod: 'POST', mintedUrl: 'https://media-bucket.s3.amazonaws.com/',
        fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy },
        responseJson: { url: 'https://media-bucket.s3.amazonaws.com/', fields: { key: 'uploads/a.bin', policy } },
      },
    })).confirmed, true)
  })

  it('FP #1 (SU-H1): rejects admin1, orgAdmin, alice without personaPrivilege, and anon without wireCredentialProvenance.authenticated === false', () => {
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ handler: { unauthenticatedMint: false }, exchange: { persona: 'admin1', personaPrivilege: 'unprivileged' } })).rejectedBy, 'signed_url_privileged_persona_rejected')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ handler: { unauthenticatedMint: false }, exchange: { persona: 'orgAdmin', personaPrivilege: 'unprivileged' } })).rejectedBy, 'signed_url_privileged_persona_rejected')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ handler: { unauthenticatedMint: false }, exchange: { persona: 'alice', personaPrivilege: undefined as unknown as 'unprivileged' } })).rejectedBy, 'signed_url_invalid_persona_privilege')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { personaPrivilege: 'anon', wireCredentialProvenance: { ...ANON_PROVENANCE, authenticated: true } } })).rejectedBy, 'signed_url_anon_wire_provenance_missing')
  })

  it('FP #2 (Med): rejects duplicate X-Goog-SignedHeaders where second carries x-goog-content-length-range', () => {
    const dupUrl = `https://storage.googleapis.com/demo-uploads/a.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-SignedHeaders=host%3Bx-goog-content-length-range&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
    const res = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: dupUrl, responseJson: { url: dupUrl } } }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'signed_url_duplicate_auth_param')
  })

  it('FP #3 (Med): rejects signed content-md5, x-amz-checksum-sha256, non-UNSIGNED-PAYLOAD sha256, and responseJson hidden size headers', () => {
    const md5Url = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=content-md5%3Bhost&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: md5Url, responseJson: { url: md5Url } } })).rejectedBy, 'signed_url_bounded_signed_header')

    const csumUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=x-amz-checksum-sha256%3Bhost&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: csumUrl, responseJson: { url: csumUrl } } })).rejectedBy, 'signed_url_bounded_signed_header')

    const baseUrl = makeSignedUrlInput().exchange.mintedUrl
    const respBound = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { responseJson: { url: baseUrl, headers: { 'x-goog-content-length-range': '0,1048576' } } },
    }))
    assert.equal(respBound.rejectedBy, 'signed_url_bounded_response_json')

    // M2: mintedUrl not in responseJson, and mintedMethod conflicting with responseJson.method
    const missingInResp = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { responseJson: { url: 'https://storage.googleapis.com/demo-uploads/different-file.bin' } },
    }))
    assert.equal(missingInResp.rejectedBy, 'signed_url_not_in_response')

    const methodConflict = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedMethod: 'PUT', responseJson: { uploadUrl: baseUrl, method: 'POST' } },
    }))
    assert.equal(methodConflict.rejectedBy, 'signed_url_method_conflict_with_response')
  })

  it('FP #4 (SU-H2): rejects reflected mintedUrl in requestBody and rejects out-of-allowlist bucket', () => {
    const base = makeSignedUrlInput()
    const refl = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { requestBody: JSON.stringify({ next: base.exchange.mintedUrl }) },
    }))
    assert.equal(refl.rejectedBy, 'signed_url_reflected_from_request')

    const evilUrl = `https://evil-bucket.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    const badBucket = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedUrl: evilUrl, responseJson: { url: evilUrl } },
    }))
    assert.equal(badBucket.rejectedBy, 'signed_url_bucket_not_in_allowlist')
  })

  it('FP #5 (Med/Low): rejects expired, future-dated, >7d expiry, AWS example credential, double-encoded SignedHeaders, unbranded witness, and non-string mintedUrl', () => {
    const expUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20200101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: expUrl, responseJson: { url: expUrl } } })).rejectedBy, 'signed_url_expired')

    const futureUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20260601T121000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: futureUrl, responseJson: { url: futureUrl } } })).rejectedBy, 'signed_url_future_dated')

    const longExpUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=700000&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: longExpUrl, responseJson: { url: longExpUrl } } })).rejectedBy, 'signed_url_excessive_expiry')

    const exCredUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20260601/us-east-1/s3/aws4_request&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: exCredUrl, responseJson: { url: exCredUrl } } })).rejectedBy, 'signed_url_example_credential_rejected')

    const dblEncUrl = `https://storage.googleapis.com/demo-uploads/a.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host%253Bx-goog-content-length-range&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: dblEncUrl, responseJson: { url: dblEncUrl } } })).rejectedBy, 'signed_url_invalid_signed_header_token')

    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { hostWitness: forgedWitness('ex-url-001') } })).rejectedBy, 'signed_url_unverified_exchange')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: 12345 as unknown as string } })).rejectedBy, 'signed_url_invalid_url')
  })
})

describe('Oracle 3: evaluateXffRateLimitBypass (@kernel)', () => {
  it('TP: confirms 3-baseline + 2-spoof + control XFF bypass (IPv4 and IPv6 with 429 depletion)', () => {
    const res = evaluateXffRateLimitBypass(makeXffInput())
    assert.equal(res.confirmed, true)
    assert.equal(res.rejectedBy, null)
    assert.equal(res.evidence.step, 1)

    const ipv6 = evaluateXffRateLimitBypass({
      baseline: [
        makeXffExchange({ hostWitness: witness('v6-b1'), ts: NOW_MS, path: '/api/auth/login/', requestHeaders: { 'x-forwarded-for': '2001:db8::10' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '2', 'X-RateLimit-Reset': String(Math.floor((NOW_MS + 60_000) / 1000)) } }),
        makeXffExchange({ hostWitness: witness('v6-b2'), ts: NOW_MS + 500, path: '/api/auth/login', requestHeaders: { 'X-Forwarded-For': '2001:0db8::10' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '1', 'X-RateLimit-Reset': String(Math.floor((NOW_MS + 60_000) / 1000)) } }),
        makeXffExchange({ hostWitness: witness('v6-b3'), ts: NOW_MS + 1000, status: 429, path: '/api/auth/login?a=1', requestHeaders: { 'X-Forwarded-For': '2001:db8::10' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '0', 'Retry-After': '59' } }),
      ],
      spoofed: makeXffExchange({ hostWitness: witness('v6-s1'), ts: NOW_MS + 1500, status: 200, requestHeaders: { 'X-Forwarded-For': '2001:db8::99' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '2' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('v6-s2'), ts: NOW_MS + 2000, status: 200, requestHeaders: { 'X-Forwarded-For': '2001:0db8::99' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '1' } }),
      postSpoofControl: makeXffExchange({ hostWitness: witness('v6-c1'), ts: NOW_MS + 2500, status: 429, requestHeaders: { 'X-Forwarded-For': '2001:db8::10' }, responseHeaders: { 'X-RateLimit-Limit': '3', 'X-RateLimit-Remaining': '0' } }),
    })
    assert.equal(ipv6.confirmed, true)
  })

  it('FP #1 (C1): rejects missing postSpoofControl when no reset header is present and spoofed is at +25s', () => {
    const res = evaluateXffRateLimitBypass({
      ...makeXffInput({
        baseline: [
          makeXffExchange({ hostWitness: witness('c1-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
          makeXffExchange({ hostWitness: witness('c1-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8' } }),
          makeXffExchange({ hostWitness: witness('c1-b3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7' } }),
        ],
        spoofed: makeXffExchange({ hostWitness: witness('c1-s1'), ts: NOW_MS + 26_000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
      }),
      postSpoofControl: undefined as unknown as XffRateLimitExchange,
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'xff_missing_post_spoof_control')
  })

  it('FP #2 (XFF-H1): rejects multi-replica inconsistent second spoof (9 -> 6) and rejects missing spoofedFollowUp', () => {
    const badSecond = evaluateXffRateLimitBypass(makeXffInput({
      spoofedFollowUp: makeXffExchange({
        hostWitness: witness('ex-sp2-bad'), ts: NOW_MS + 4000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' },
        responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '6', 'RateLimit-Reset': '59' },
      }),
    }))
    assert.equal(badSecond.rejectedBy, 'xff_spoof_followup_inconsistent_decrement')

    const noSecond = evaluateXffRateLimitBypass({ ...makeXffInput(), spoofedFollowUp: undefined as unknown as XffRateLimitExchange })
    assert.equal(noSecond.rejectedBy, 'xff_missing_spoof_followup')
  })

  it('FP #3 (Med): rejects 429 baseline with Retry-After: 1 and spoofed at +1500ms', () => {
    const res = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('ra-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '2' } }),
        makeXffExchange({ hostWitness: witness('ra-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '1' } }),
        makeXffExchange({ hostWitness: witness('ra-b3'), ts: NOW_MS + 1000, status: 429, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '0', 'Retry-After': '1' } }),
      ],
      spoofed: makeXffExchange({ hostWitness: witness('ra-s1'), ts: NOW_MS + 2500, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '2' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('ra-s2'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '1' } }),
      postSpoofControl: makeXffExchange({ hostWitness: witness('ra-c1'), ts: NOW_MS + 3500, status: 429, responseHeaders: { 'RateLimit-Limit': '3', 'RateLimit-Remaining': '0' } }),
    }))
    assert.equal(res.rejectedBy, 'xff_ratelimit_window_rolled_over')
  })

  it('FP #4 (XFF-H1): rejects control equal to last baseline (7 -> 7) and rejects round-robin baseline (9, 9, 8)', () => {
    const sameCtrl = evaluateXffRateLimitBypass(makeXffInput({
      postSpoofControl: makeXffExchange({ hostWitness: witness('ctrl-same'), ts: NOW_MS + 5000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'RateLimit-Reset': '55' } }),
    }))
    assert.equal(sameCtrl.rejectedBy, 'xff_control_did_not_decrement')

    const roundRobin = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('rr-1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
        makeXffExchange({ hostWitness: witness('rr-2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '59' } }),
        makeXffExchange({ hostWitness: witness('rr-3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
      ],
    }))
    assert.equal(roundRobin.rejectedBy, 'xff_baseline_not_decrementing')
  })

  it('FP #5 (XFF-H2): rejects spoofed request differing in Cookie, Authorization, X-Real-IP, or requestBodyHash (username)', () => {
    const diffCookie = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('ck-s1'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', Cookie: 'sid=other', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(diffCookie.rejectedBy, 'xff_request_headers_asymmetric')

    const diffAuth = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('au-s1'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', Authorization: 'Bearer other', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(diffAuth.rejectedBy, 'xff_request_headers_asymmetric')

    const diffRealIp = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('ri-s1'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', 'X-Real-IP': '198.51.100.77', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(diffRealIp.rejectedBy, 'xff_alt_ip_header_asymmetry')

    const diffBody = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('bd-s1'), ts: NOW_MS + 3000, requestBodyHash: '22222222222222222222222222222222', requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(diffBody.rejectedBy, 'xff_request_body_mismatch')

    const baseRealIpHeaders = { 'content-type': 'application/json', 'x-real-ip': '203.0.113.10' }
    const smuggledRealIpHeaders = {
      'content-type': 'application/json',
      'x-forwarded-for': '198.51.100.7',
      'X-Real-IP': '198.51.100.7',
      'x-real-ip': '203.0.113.10',
    }
    const dupCaseHeader = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('dc-b1'), ts: NOW_MS, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
        makeXffExchange({ hostWitness: witness('dc-b2'), ts: NOW_MS + 1000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
        makeXffExchange({ hostWitness: witness('dc-b3'), ts: NOW_MS + 2000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'RateLimit-Reset': '58' } }),
      ],
      spoofed: makeXffExchange({ hostWitness: witness('dc-s1'), ts: NOW_MS + 3000, requestHeaders: smuggledRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('dc-s2'), ts: NOW_MS + 4000, requestHeaders: smuggledRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
      postSpoofControl: makeXffExchange({ hostWitness: witness('dc-c1'), ts: NOW_MS + 5000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '6', 'RateLimit-Reset': '55' } }),
    }))
    assert.equal(dupCaseHeader.confirmed, false)
    assert.equal(dupCaseHeader.rejectedBy, 'xff_request_headers_asymmetric')
    assert.equal(dupCaseHeader.evidence.header, '<duplicate>')

    const nonStringDupHeaders = {
      'content-type': 'application/json',
      'x-forwarded-for': '198.51.100.7',
      'X-Real-IP': ['198.51.100.7'] as unknown as string,
      'x-real-ip': '203.0.113.10',
    }
    const nonStringHeaderRes = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('ns-b1'), ts: NOW_MS, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
        makeXffExchange({ hostWitness: witness('ns-b2'), ts: NOW_MS + 1000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
        makeXffExchange({ hostWitness: witness('ns-b3'), ts: NOW_MS + 2000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'RateLimit-Reset': '58' } }),
      ],
      spoofed: makeXffExchange({ hostWitness: witness('ns-s1'), ts: NOW_MS + 3000, requestHeaders: nonStringDupHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('ns-s2'), ts: NOW_MS + 4000, requestHeaders: nonStringDupHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '59' } }),
      postSpoofControl: makeXffExchange({ hostWitness: witness('ns-c1'), ts: NOW_MS + 5000, requestHeaders: baseRealIpHeaders, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '6', 'RateLimit-Reset': '55' } }),
    }))
    assert.equal(nonStringHeaderRes.confirmed, false)
    assert.equal(nonStringHeaderRes.rejectedBy, 'xff_request_headers_asymmetric')
  })

  it('FP #6 (Med): rejects epoch X-RateLimit-Reset = floor((spoofTs + 500) / 1000) under 1000ms skew margin, non-epoch ts, and unbranded witness', () => {
    const spoofTs = NOW_MS + 3000
    const skewEpoch = String(Math.floor((spoofTs + 500) / 1000))
    const skewRes = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('sk-1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'X-RateLimit-Reset': skewEpoch } }),
        makeXffExchange({ hostWitness: witness('sk-2'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'X-RateLimit-Reset': skewEpoch } }),
        makeXffExchange({ hostWitness: witness('sk-3'), ts: NOW_MS + 2000, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'X-RateLimit-Reset': skewEpoch } }),
      ],
    }))
    assert.equal(skewRes.rejectedBy, 'xff_ratelimit_window_rolled_over')

    assert.equal(evaluateXffRateLimitBypass(makeXffInput({ spoofed: makeXffExchange({ hostWitness: witness('small-ts'), ts: 5000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' } }) })).rejectedBy, 'xff_invalid_timestamp')
    assert.equal(evaluateXffRateLimitBypass(makeXffInput({ spoofed: makeXffExchange({ hostWitness: forgedWitness('unbranded'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' } }) })).rejectedBy, 'xff_unverified_exchange')
    assert.equal(evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('same-egress-1'), ts: NOW_MS + 3000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '203.0.113.5' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('same-egress-2'), ts: NOW_MS + 4000, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '203.0.113.5' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8' } }),
    })).rejectedBy, 'xff_spoofed_ip_matches_egress_ip')
  })

  it('FP #7 (C1): rejects persona swap (alice -> bob with redacted cookies), rotated credentialFingerprint, and missing actor/fingerprint', () => {
    const aliceFp = '1'.repeat(64)
    const bobFp = '2'.repeat(64)
    const personaSwap = evaluateXffRateLimitBypass(makeXffInput({
      baseline: [
        makeXffExchange({ hostWitness: witness('ps-b1'), ts: NOW_MS, actor: 'alice', credentialFingerprint: aliceFp, requestHeaders: { cookie: '[redacted]' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
        makeXffExchange({ hostWitness: witness('ps-b2'), ts: NOW_MS + 500, actor: 'alice', credentialFingerprint: aliceFp, requestHeaders: { cookie: '[redacted]' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '60' } }),
        makeXffExchange({ hostWitness: witness('ps-b3'), ts: NOW_MS + 1000, actor: 'alice', credentialFingerprint: aliceFp, requestHeaders: { cookie: '[redacted]' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '7', 'RateLimit-Reset': '59' } }),
      ],
      spoofed: makeXffExchange({ hostWitness: witness('ps-s1'), ts: NOW_MS + 1500, actor: 'bob', credentialFingerprint: bobFp, requestHeaders: { cookie: '[redacted]', 'x-forwarded-for': '198.51.100.7' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
      spoofedFollowUp: makeXffExchange({ hostWitness: witness('ps-s2'), ts: NOW_MS + 2000, actor: 'bob', credentialFingerprint: bobFp, requestHeaders: { cookie: '[redacted]', 'x-forwarded-for': '198.51.100.7' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '8', 'RateLimit-Reset': '60' } }),
      postSpoofControl: makeXffExchange({ hostWitness: witness('ps-c1'), ts: NOW_MS + 2500, actor: 'alice', credentialFingerprint: aliceFp, requestHeaders: { cookie: '[redacted]' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '6', 'RateLimit-Reset': '58' } }),
    }))
    assert.equal(personaSwap.confirmed, false)
    assert.equal(personaSwap.rejectedBy, 'xff_actor_mismatch')

    const credSwap = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('cs-s1'), ts: NOW_MS + 3000, actor: 'anon', credentialFingerprint: bobFp, requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9', 'RateLimit-Reset': '60' } }),
    }))
    assert.equal(credSwap.confirmed, false)
    assert.equal(credSwap.rejectedBy, 'xff_credential_fingerprint_mismatch')

    const missingActor = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('ma-s1'), ts: NOW_MS + 3000, actor: '', requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(missingActor.rejectedBy, 'xff_actor_mismatch')

    const missingFp = evaluateXffRateLimitBypass(makeXffInput({
      spoofed: makeXffExchange({ hostWitness: witness('mf-s1'), ts: NOW_MS + 3000, credentialFingerprint: '', requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }, responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': '9' } }),
    }))
    assert.equal(missingFp.rejectedBy, 'xff_credential_fingerprint_mismatch')
  })
})
