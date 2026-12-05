/**
 * Structural JSON redaction safety (real-world XWiki scan crash).
 *
 * An XWiki cookie persona (form login with remember-me) carries `rememberme=true` inside its operator `Cookie`
 * header next to an `Authorization: Basic` extra header. Every value in that header was registered as a
 * `primary_credential` needle, so the 4-char flag value `true` became an exact needle. Redacting a *serialized*
 * JSON document (`JSON.parse(redact(JSON.stringify(x)))`) then rewrote `"successful": true` into the unquoted
 * `"successful": [persona:<handle>:secret]` and the scan died in `JSON.parse`.
 *
 * Guards both halves of the failure class:
 *   1. the needle gate never admits a JSON literal token (`true` / `false` / `null`) as a primary credential;
 *   2. `redactJsonValue` (the one structural path) always re-serializes to parseable JSON with ZERO raw secret
 *      substrings, even under adversarial needles (JSON-special chars, a bare `true` needle, numeric secrets,
 *      secrets in object keys) that would corrupt serialized-text redaction.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createSecretNeedleBuilder,
  isAcceptablePrimarySecretNeedle,
} from '../src/server/boundary/custody/vault-secret-needles.ts'
import {
  type NamedSecret,
  redact,
  redactJsonValue,
  redactJsonValueForExport,
} from '../src/server/redact.ts'

const hex = (n: number) => randomBytes(n).toString('hex')
const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64')

function xwikiPersona(handle: string) {
  const password = `${hex(8)}"\\[]:${hex(4)}`
  const basic = `Basic ${b64(`${handle}:${password}`)}`
  const cookieValues = {
    JSESSIONID: hex(16).toUpperCase(),
    username: b64(hex(12)),
    password: b64(hex(18)),
    validation: hex(16),
  }
  const cookie = [
    ...Object.entries(cookieValues).map(([k, v]) => `${k}=${v}`),
    'rememberme=true',
  ].join('; ')
  const persona = {
    id: `p-${handle}`,
    handle,
    roleLabel: 'owner',
    originAllowlist: ['http://xwiki.local'],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: cookie,
    canaryMarkers: [],
    extraHeaders: { Authorization: basic },
  } as unknown as ResolvedPersona
  return { persona, password, basic, cookieValues }
}

function needlesFor(...personas: ResolvedPersona[]): NamedSecret[] {
  const builder = createSecretNeedleBuilder()
  for (const p of personas) builder.addPersona(p, { refreshFromDisk: false })
  return builder.build()
}

function assertNoLeak(serialized: string, raws: readonly string[]): void {
  for (const raw of raws) {
    for (const form of [raw, JSON.stringify(raw).slice(1, -1), b64(raw)]) {
      assert.equal(
        serialized.includes(form),
        false,
        `raw secret form (len ${form.length}) survived redaction`,
      )
    }
  }
}

describe('JSON literal tokens are never secret needles', () => {
  it('rejects true/false/null (any case) on the primary-credential floor, keeps real short credentials', () => {
    for (const token of ['true', 'false', 'null', 'TRUE', ' False ']) {
      assert.equal(isAcceptablePrimarySecretNeedle(token), false, token)
    }
    assert.equal(isAcceptablePrimarySecretNeedle('pw12'), true)
    assert.equal(isAcceptablePrimarySecretNeedle('test'), true)
  })

  it('an XWiki remember-me cookie persona registers every credential but not the boolean flag', () => {
    const { persona, basic, password, cookieValues } = xwikiPersona('org_a_owner')
    const values = new Set(needlesFor(persona).map(n => n.value))
    for (const token of ['true', 'false', 'null']) assert.equal(values.has(token), false, token)
    for (const v of Object.values(cookieValues))
      assert.ok(values.has(v), 'cookie credential dropped')
    assert.ok(values.has(basic), 'Basic Authorization header dropped')
    assert.ok(values.has(basic.slice('Basic '.length)), 'bare Basic token dropped')
    assert.ok(values.has(`org_a_owner:${password}`), 'decoded Basic pair dropped')
    assert.ok(values.has(password), 'Basic password dropped')
    assert.equal(
      values.has('org_a_owner'),
      false,
      'the Basic user id is an identifier, not a needle',
    )
  })

  it('the original crash shape: serialized `"successful": true` stays valid JSON after text redaction', () => {
    const { persona } = xwikiPersona('org_a_owner')
    const text = redact(
      JSON.stringify({ successful: true, failed: false }, null, 2),
      needlesFor(persona),
    )
    assert.deepEqual(JSON.parse(text), { successful: true, failed: false })
  })
})

describe('redactJsonValue is structurally safe for Basic-Auth personas', () => {
  const owner = xwikiPersona('org_a_owner')
  const member = xwikiPersona('org_a_member')
  const secrets = needlesFor(owner.persona, member.persona)
  const raws = [
    owner.password,
    member.password,
    owner.basic,
    member.basic,
    ...Object.values(owner.cookieValues),
    ...Object.values(member.cookieValues),
  ]
  const doc = {
    successful: true,
    failed: false,
    retried: null,
    personas: { successful: ['org_a_owner', 'org_a_member'], count: 2 },
    login: { status: 200, rememberme: 'true', echoed: `Authorization: ${owner.basic}` },
    [`seen:${owner.cookieValues.JSESSIONID}`]: [true, 1, null],
    nested: [{ body: `{"pw":${JSON.stringify(owner.password)},"ok":true}` }],
    cookieLine: `Cookie: JSESSIONID=${member.cookieValues.JSESSIONID} "quoted" \\ tail`,
    basicB64: b64(`org_a_member:${member.password}`),
    echoedPassword: `password was ${member.password}`,
  }

  for (const [label, fn] of [
    ['redactJsonValue', redactJsonValue],
    ['redactJsonValueForExport', redactJsonValueForExport],
  ] as const) {
    it(`${label}: round-trips through JSON.parse, keeps literals, leaks nothing`, () => {
      const serialized = JSON.stringify(fn(doc, secrets), null, 2)
      const parsed = JSON.parse(serialized) as typeof doc
      assert.equal(parsed.successful, true)
      assert.equal(parsed.failed, false)
      assert.equal(parsed.retried, null)
      assert.deepEqual(parsed.personas, { successful: ['org_a_owner', 'org_a_member'], count: 2 })
      assert.equal(parsed.login.status, 200)
      assert.equal(parsed.login.rememberme, 'true')
      assert.ok(serialized.includes('[persona:org_a_owner:secret]'))
      assert.ok(serialized.includes('[persona:org_a_member:secret]'))
      assertNoLeak(serialized, raws)
    })
  }

  it('stays parseable even when a bare `true` needle and JSON-special secrets bypass the needle gate', () => {
    const special = `${hex(6)}"\\[persona:x]:${hex(6)}`
    const numeric = String(100_000 + (randomBytes(3).readUIntBE(0, 3) % 800_000))
    const adversarial: NamedSecret[] = [
      { value: 'true', placeholder: '[persona:org_a_owner:secret]' },
      { value: special, placeholder: '[persona:org_a_owner:secret]' },
      { value: numeric, placeholder: '[persona:org_b_owner:secret]' },
      { value: '", "', placeholder: '[persona:org_b_owner:secret]' },
    ]
    const value = {
      successful: true,
      pin: Number(numeric),
      [special]: special,
      list: [special, true, Number(numeric), `x${numeric}y`],
      raw: `{"successful": true, "k": ${JSON.stringify(special)}}`,
    }
    const serialized = JSON.stringify(redactJsonValue(value, adversarial))
    const parsed = JSON.parse(serialized) as Record<string, unknown>
    assert.equal(typeof parsed.successful, 'string')
    assertNoLeak(serialized, [special, numeric])
  })
})
