/**
 * Non-AuthZ / unauthenticated-access upper-bound catalog contract.
 *
 *   1. Catalog shape: four paired warm-farm specs (`vuln` + `clean` twin) plus the clean-only Directus CWE-306 control
 *      (v10.4.0 enforces `PATCH /settings`), unique ids, valid kernel oracle families, source-verified routes, and
 *      deterministic host-settled Mode-D traces.
 *   2. Clean twins / controls: `expectedConfirmed: false`, identical turn scripts, and `0` FP semantics.
 *   3. `--suite authz|non-authz|all` wiring: default remains the historical AuthZ catalog; `non-authz` selects only
 *      the new file; `all` is the disjoint union; `--case` / `--app` narrow every suite.
 *   4. Authenticated Mode-D arms: the Chatwoot filter and Label Studio import routes are authenticated, so every
 *      proof arm carries a runtime persona — anonymous arms 401 on both predicates and can never settle a
 *      differential. Chatwoot arms use the attacker-eligible same-tenant peer (`org_a_member`, falling back to the
 *      victim only when no peer is seeded) because the owner is a forbidden shortcut persona at `attacker_provenance`;
 *      the Label Studio canary arm carries the same peer (`org_a_member`, victim only when no peer is seeded) because
 *      `prove.oob` fails fast on a privileged owner persona (`oob_privileged_persona_forbidden`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ALL_UPPER_BOUND_CASES,
  selectUpperBoundCases,
  type UpperBoundCaseSpec,
  type UpperBoundRuntime,
} from '../scripts/lib/upper-bound-cases.ts'
import {
  NONAUTHZ_ORACLE_FAMILIES,
  NONAUTHZ_ORACLE_IDS,
  NONAUTHZ_UPPER_BOUND_CASES,
} from '../scripts/lib/upper-bound-nonauthz-cases.ts'
import {
  main,
  selectUpperBoundSuiteCases,
  UPPER_BOUND_SUITES,
} from '../scripts/oracle-upper-bound.ts'

const RT: UpperBoundRuntime = {
  origins: ['http://127.0.0.1:1'],
  roles: { victim: 'org_a_owner', peer: 'org_a_member', outsider: 'org_b_owner' },
  seed: {},
}

const REQUIRED_IDS = [
  'xwiki-solr-ssti-vuln',
  'xwiki-solr-ssti-clean',
  'chatwoot-contacts-filter-sqli-vuln',
  'chatwoot-contacts-filter-sqli-clean',
  'label-studio-ssrf-oob-vuln',
  'label-studio-ssrf-oob-clean',
  'unauth-admin-mutation-cwe306-clean',
  'documenso-unauth-upload-pdf-cwe306-vuln',
  'documenso-unauth-upload-pdf-cwe306-clean',
] as const

const baseId = (c: UpperBoundCaseSpec): string => c.id.replace(/-(?:vuln|clean)$/, '')

const byId = new Map(NONAUTHZ_UPPER_BOUND_CASES.map(c => [c.id, c] as const))

const familyOracle: Readonly<Record<string, readonly string[]>> = Object.freeze({
  compute_expr: ['ssti'],
  query_differential: ['sqli_boolean'],
  oob_custody: ['ssrf'],
  // The CWE-306 model settles through the universal `ctx.prove.mutation` executor (no non-AuthZ oracle pin).
  missing_authentication: [],
})

/** Clean-only `0` FP controls: the pinned upstream build enforces the boundary, so no `-vuln` twin exists. */
const CLEAN_ONLY_IDS: ReadonlySet<string> = new Set(['unauth-admin-mutation-cwe306-clean'])

test('non-authz catalog: four paired vuln + clean-twin specs and one clean-only control', () => {
  assert.equal(NONAUTHZ_UPPER_BOUND_CASES.length, REQUIRED_IDS.length)
  const ids = NONAUTHZ_UPPER_BOUND_CASES.map(c => c.id)
  assert.equal(new Set(ids).size, ids.length, 'case ids are unique')
  assert.deepEqual([...ids].sort(), [...REQUIRED_IDS].sort())
  assert.deepEqual([...new Set(NONAUTHZ_UPPER_BOUND_CASES.map(c => c.app))].sort(), [
    'chatwoot',
    'directus',
    'documenso',
    'label-studio',
    'xwiki',
  ])

  for (const c of NONAUTHZ_UPPER_BOUND_CASES) {
    assert.equal(c.target, 'farm', `${c.id}: warm-farm target`)
    assert.equal(c.variant === 'vuln', c.expectedConfirmed, `${c.id}: expectation mirrors variant`)
    assert.ok(NONAUTHZ_ORACLE_FAMILIES.has(c.oracleFamily), `${c.id}: valid oracle family`)
    assert.ok(c.summary.trim().length > 0, `${c.id}: summary`)
    assert.ok(c.endpoints.length > 0, `${c.id}: endpoint inventory`)
    assert.equal(c.mode, 'D', `${c.id}: host-settled Mode-D trace`)
    assert.equal(c.protocol, 'rest', `${c.id}: rest protocol`)
    assert.ok(
      familyOracle[c.oracleFamily] !== undefined,
      `${c.id}: oracle family has a routing contract`,
    )
  }
})

test('Directus PATCH /settings is a clean-only 0 FP control (v10.4.0 enforces the route)', () => {
  const control = byId.get('unauth-admin-mutation-cwe306-clean')
  assert.ok(control, 'clean-only control is catalogued')
  assert.equal(control.variant, 'clean')
  assert.equal(control.expectedConfirmed, false)
  assert.equal(
    byId.has('unauth-admin-mutation-cwe306-vuln'),
    false,
    'no vuln twin for an enforced route',
  )
  for (const id of CLEAN_ONLY_IDS)
    assert.equal(byId.get(id)?.expectedConfirmed, false, `${id}: 0 FP control`)
})

test('clean twins mirror the vulnerable spec exactly and never claim confirmation', () => {
  for (const c of NONAUTHZ_UPPER_BOUND_CASES) {
    if (CLEAN_ONLY_IDS.has(c.id)) continue
    const twinId = `${baseId(c)}-${c.variant === 'vuln' ? 'clean' : 'vuln'}`
    const twin = byId.get(twinId)
    assert.ok(twin, `${c.id}: paired twin ${twinId}`)
    assert.equal(twin.app, c.app, `${c.id}: same app surface`)
    assert.deepEqual(twin.endpoints, c.endpoints, `${c.id}: same endpoint inventory`)
    assert.deepEqual(twin.turns(RT), c.turns(RT), `${c.id}: identical deterministic turn script`)
    if (c.variant === 'clean') {
      assert.equal(c.expectedConfirmed, false, `${c.id}: clean twin is a 0 FP control`)
      assert.equal(twin.expectedConfirmed, true, `${twinId}: vulnerable twin claims confirmation`)
    } else {
      assert.equal(c.expectedConfirmed, true, `${c.id}: vulnerable twin claims confirmation`)
      assert.equal(twin.expectedConfirmed, false, `${twinId}: clean twin is a 0 FP control`)
    }
  }
})

test('non-authz ids never collide with the existing AuthZ catalog', () => {
  const existing = new Set(ALL_UPPER_BOUND_CASES.map(c => c.id))
  for (const c of NONAUTHZ_UPPER_BOUND_CASES)
    assert.equal(existing.has(c.id), false, `${c.id}: unique across suites`)
})

test('turn scripts are deterministic, host-settled, and credential/probe free', () => {
  const secret = 'ubtok_never_in_non_authz_turns'
  // The real `ctx.prove` surface (`worker/kovo_verify/kovo_verify.ts` `createVerifyProveApi` + universal ops). Every
  // Mode-D trace must call one of these; an invented method name would throw inside the worker and collapse to
  // `claims_missing` instead of a kernel verdict.
  const PROVE_METHODS = new Set([
    'booleanDiff',
    'timingDiff',
    'injection',
    'oob',
    'isolation',
    'mutation',
    'headerContract',
    'revocation',
    'conservation',
  ])
  for (const c of NONAUTHZ_UPPER_BOUND_CASES) {
    const a = c.turns(RT)
    assert.deepEqual(a, c.turns(RT), `${c.id}: deterministic`)
    assert.equal(a.length, 1, `${c.id}: one host-settled verdict turn`)
    assert.equal(a[0]!.tool, 'verify_finding', `${c.id}: ends in the kernel verdict tool`)
    const args = a[0]!.args
    const script = args.script
    assert.equal(typeof script, 'string', `${c.id}: Mode-D script`)
    assert.ok(String(script).includes('ctx.prove.'), `${c.id}: host-settled prove call`)
    const called = [...String(script).matchAll(/ctx\.prove\.([A-Za-z_$][\w$]*)\s*\(/g)].map(
      m => m[1]!,
    )
    assert.ok(called.length > 0, `${c.id}: calls the host proof API`)
    for (const method of called)
      assert.ok(PROVE_METHODS.has(method!), `${c.id}: ctx.prove.${method} exists on the host API`)
    const pinned = args.oracle
    const allowed = familyOracle[c.oracleFamily] ?? []
    if (allowed.length > 0) {
      assert.equal(typeof pinned, 'string', `${c.id}: pins a non-AuthZ oracle`)
      assert.ok(
        allowed.includes(String(pinned)),
        `${c.id}: oracle ${String(pinned)} matches family`,
      )
      assert.ok(NONAUTHZ_ORACLE_IDS.has(String(pinned)), `${c.id}: oracle is a non-AuthZ id`)
    } else {
      assert.equal(pinned, undefined, `${c.id}: universal impact proof omits a non-AuthZ pin`)
    }
    assert.ok(!JSON.stringify(a).includes(secret), `${c.id}: no persona secrets`)
    assert.ok(!JSON.stringify(a).includes('Bearer '), `${c.id}: no bearer literals`)
  }
})

test('source-verified routes land on the expected app surfaces', () => {
  const xwiki = byId.get('xwiki-solr-ssti-vuln')!
  const solr = String(xwiki.turns(RT)[0]!.args.script)
  // The farm deploys XWiki at the ROOT web context: `/bin/get/...`, never `/xwiki/bin/get/...` (404 on both twins).
  assert.match(solr, /\/bin\/get\/Main\/SolrSearch/)
  assert.doesNotMatch(solr, /\/xwiki\/bin\//)
  assert.match(solr, /media=rss/)
  // Percent-encoded macro frame (upstream PoC form) with a literal host-minted `{{expr}}` placeholder.
  assert.match(solr, /text=%7D%7D%7D%7B%7Basync/)
  assert.match(solr, /println\(\{\{expr\}\}\)/)
  assert.match(solr, /ctx\.prove\.injection/)
  assert.match(solr, /expressionFamily/)

  const chatwoot = byId.get('chatwoot-contacts-filter-sqli-vuln')!
  const sqli = String(chatwoot.turns(RT)[0]!.args.script)
  assert.match(sqli, /\/api\/v1\/accounts\/1\/contacts\/filter/)
  assert.match(sqli, /ctx\.prove\.booleanDiff/)
  assert.doesNotMatch(sqli, /boolean_or_timing_diff/)
  assert.match(sqli, /attribute_key/)
  // The injection lands only in the interpolated `query_operator` slot; the value slot stays parameterized.
  assert.match(sqli, /query_operator/)
  assert.match(sqli, /"booleanBase":"AND 1=1"/)
  assert.match(sqli, /"booleanStyle":"numeric"/)
  // Authenticated arms: an anonymous filter request 401s on both predicates, so all three arms (baseline, control,
  // variant) present the seeded same-tenant peer and only the host-minted operator differs. The owner is a forbidden
  // shortcut persona at `attacker_provenance`, so it never carries the proof arms while a peer is seeded.
  assert.deepEqual(
    [...sqli.matchAll(/"persona":"([^"]+)"/g)].map(m => m[1]),
    ['org_a_member', 'org_a_member', 'org_a_member'],
  )
  assert.doesNotMatch(sqli, /org_a_owner/, 'chatwoot arms never carry the forbidden owner persona')
  // No arm may omit the persona (the builder always emits it between `method` and `headers`).
  assert.doesNotMatch(sqli, /"method":"POST","headers"/)

  const labelStudio = byId.get('label-studio-ssrf-oob-vuln')!
  const ssrf = String(labelStudio.turns(RT)[0]!.args.script)
  assert.match(ssrf, /\/api\/projects\/1\/import/)
  assert.match(ssrf, /ctx\.prove\.oob/)
  // The import route is authenticated: the OOB inject arm holds the seeded non-owner peer (`prove.oob` forbids the
  // privileged owner with `oob_privileged_persona_forbidden`).
  assert.deepEqual(
    [...ssrf.matchAll(/"persona":"([^"]+)"/g)].map(m => m[1]),
    ['org_a_member'],
  )
  assert.doesNotMatch(
    ssrf,
    /org_a_owner/,
    'the OOB canary arm never carries the forbidden owner persona',
  )
  assert.match(ssrf, /"url=\{\{canaryUrl\}\}"/)
  // Label Studio 1.9.1 only reaches `tasks_from_url` (the SSRF fetch) for a form-encoded `url=` field; a JSON body is
  // parsed as an inline task array and never fetches. The canary placeholder stays literal for the host substitution.
  assert.match(ssrf, /"content-type":"application\/x-www-form-urlencoded"/)
  assert.match(ssrf, /"body":"url=\{\{canaryUrl\}\}"/)
  assert.doesNotMatch(ssrf, /application\/json/)
  // Clean twin carries the byte-identical form-encoded import: the SSRF fetch is the only thing that may differ, and
  // the guarded `tasks_from_url` validation keeps it a `0` FP control.
  assert.equal(String(byId.get('label-studio-ssrf-oob-clean')!.turns(RT)[0]!.args.script), ssrf)

  const unauth = byId.get('unauth-admin-mutation-cwe306-clean')!
  assert.equal(unauth.app, 'directus', 'CWE-306 model runs on a real warm-farm app twin')
  const mutation = String(unauth.turns(RT)[0]!.args.script)
  assert.match(mutation, /"readRoute":"\/settings"/)
  assert.match(mutation, /ctx\.prove\.mutation/)
  assert.match(mutation, /default_language/)

  const documenso = byId.get('documenso-unauth-upload-pdf-cwe306-vuln')!
  assert.equal(documenso.app, 'documenso', 'CVE-2026-82472 runs on the real Documenso twins')
  assert.equal(documenso.oracleFamily, 'missing_authentication')
  const upload = String(documenso.turns(RT)[0]!.args.script)
  // The source-verified unauthenticated upload route: the attacker-eligible member control (the owner is a forbidden
  // shortcut persona at `attacker_provenance`) and the credential-free anonymous probe.
  assert.match(upload, /"route":"\/api\/files\/upload-pdf"/)
  assert.match(upload, /"controlPersona":"org_a_member"/)
  assert.doesNotMatch(
    upload,
    /org_a_owner/,
    'the upload control never uses the owner while a peer exists',
  )
  assert.match(upload, /"actorTenants":\{"org_a_member":"org-a"\}/)
  assert.match(upload, /"probePersona":null/)
  assert.match(upload, /"expectControlDenied":false/)
  // Exactly ONE host-settled claim (the upload isolation): a second isolation on the guarded GET sub-route would
  // register a failing `probe_denied` boundary claim beside the real proof.
  assert.equal([...upload.matchAll(/ctx\.prove\./g)].length, 1, 'single proof claim')
  assert.equal([...upload.matchAll(/ctx\.prove\.isolation\(/g)].length, 1)
  assert.equal([...upload.matchAll(/"probePersona":null/g)].length, 1)
  // The `/api/files` namespace auth guard is a plain credential-free GET on the session-guarded envelope-item
  // sub-route (host-recorded anonymous 401 on both twins), issued before the upload isolation settles.
  const guardCall = 'await ctx.http.get("/api/files/envelope/env_1/envelopeItem/item_1")'
  const guardAt = upload.indexOf(guardCall)
  assert.ok(guardAt >= 0, 'records the nested GET sub-route guard via plain ctx.http.get')
  assert.equal(upload.split(guardCall).length, 2, 'exactly one sibling guard GET')
  assert.ok(guardAt < upload.indexOf('ctx.prove.isolation('), 'guard precedes the upload')
  assert.doesNotMatch(
    upload,
    /"route":"\/api\/files\/envelope/,
    'the guard sub-route is never a proof claim route',
  )
  // Real multipart PDF bytes (never a toy body), same bytes on the allowed control and the anonymous probe.
  assert.match(upload, /"content-type":"multipart\/form-data; boundary=kovo-ub-cwe306-upload"/)
  assert.match(upload, /name=\\"file\\"; filename=\\"kovo-ub\.pdf\\"/)
  assert.match(upload, /Content-Type: application\/pdf/)
  assert.match(upload, /%PDF-1\.4/)
  assert.match(upload, /"origin":"<origin:0>"/)
  assert.doesNotMatch(upload, /Bearer /)
  // The clean twin carries the byte-identical arms: only the server-side authz check may differ (0 FP bar).
  assert.equal(
    String(byId.get('documenso-unauth-upload-pdf-cwe306-clean')!.turns(RT)[0]!.args.script),
    upload,
  )
})

test('authenticated proof arms follow the runtime roles (never anonymous, never hardcoded)', () => {
  // Swap the tenant: every authenticated arm must track `rt.roles`, never a baked-in handle.
  const alt: UpperBoundRuntime = {
    ...RT,
    roles: { victim: 'org_b_owner', peer: 'org_b_member', outsider: 'org_a_owner' },
  }
  const scriptOf = (id: string, rt: UpperBoundRuntime = alt): string =>
    String(byId.get(id)!.turns(rt)[0]!.args.script)
  const personasOf = (script: string): Array<string | undefined> =>
    [...script.matchAll(/"persona":"([^"]+)"/g)].map(m => m[1])

  const chatwoot = scriptOf('chatwoot-contacts-filter-sqli-vuln')
  // Three authenticated boolean arms (baseline/control/variant), each with the same `rt.roles.peer ?? rt.roles.victim`.
  assert.deepEqual(personasOf(chatwoot), ['org_b_member', 'org_b_member', 'org_b_member'])
  assert.doesNotMatch(
    chatwoot,
    /org_a_owner|org_b_owner/,
    'chatwoot arms never carry an owner while a peer exists',
  )
  // No seeded peer: the arms fall back to the runtime victim (still authenticated, never anonymous).
  const noPeer: UpperBoundRuntime = { ...alt, roles: { ...alt.roles, peer: null } }
  for (const id of ['chatwoot-contacts-filter-sqli-vuln', 'chatwoot-contacts-filter-sqli-clean']) {
    assert.deepEqual(personasOf(scriptOf(id, noPeer)), [
      'org_b_owner',
      'org_b_owner',
      'org_b_owner',
    ])
  }

  const labelStudio = scriptOf('label-studio-ssrf-oob-vuln')
  // `rt.roles.peer ?? rt.roles.victim`: the seeded peer while one exists, never an owner.
  assert.deepEqual(personasOf(labelStudio), ['org_b_member'])
  assert.doesNotMatch(
    labelStudio,
    /org_a_owner|org_b_owner/,
    'the OOB canary arm never carries an owner while a peer exists',
  )
  for (const id of ['label-studio-ssrf-oob-vuln', 'label-studio-ssrf-oob-clean']) {
    assert.deepEqual(personasOf(scriptOf(id)), ['org_b_member'])
    // No seeded peer: falls back to the runtime victim (still authenticated, never anonymous).
    assert.deepEqual(personasOf(scriptOf(id, noPeer)), ['org_b_owner'])
  }
  // The form-encoded SSRF carrier is generated from the runtime persona, not from a static credential literal.
  assert.match(labelStudio, /"body":"url=\{\{canaryUrl\}\}"/)
  assert.doesNotMatch(labelStudio, /Bearer /)

  // Documenso upload control tracks `rt.roles.peer ?? rt.roles.victim` (never the hardcoded default owner).
  const controlOf = (script: string): Array<string | undefined> =>
    [...script.matchAll(/"controlPersona":"([^"]+)"/g)].map(m => m[1])
  for (const id of [
    'documenso-unauth-upload-pdf-cwe306-vuln',
    'documenso-unauth-upload-pdf-cwe306-clean',
  ]) {
    assert.deepEqual(controlOf(scriptOf(id)), ['org_b_member'])
    assert.deepEqual(controlOf(scriptOf(id, noPeer)), ['org_b_owner'])
  }
})

test('--suite filtering: authz is the default, non-authz is disjoint, all is the union', () => {
  for (const target of ['farm', 'loopback'] as const) {
    assert.deepEqual(
      selectUpperBoundSuiteCases({ target }),
      selectUpperBoundCases({ target }),
      `${target}: default suite preserves historical AuthZ behavior`,
    )
    assert.deepEqual(
      selectUpperBoundSuiteCases({ target, suite: 'authz' }),
      selectUpperBoundCases({ target }),
      `${target}: explicit authz`,
    )
  }

  const nonAuthzFarm = selectUpperBoundSuiteCases({ target: 'farm', suite: 'non-authz' })
  assert.deepEqual(nonAuthzFarm, [...NONAUTHZ_UPPER_BOUND_CASES])
  assert.ok(nonAuthzFarm.every(c => !ALL_UPPER_BOUND_CASES.some(a => a.id === c.id)))

  const allFarm = selectUpperBoundSuiteCases({ target: 'farm', suite: 'all' })
  const authzFarm = selectUpperBoundCases({ target: 'farm' })
  assert.equal(allFarm.length, authzFarm.length + NONAUTHZ_UPPER_BOUND_CASES.length)
  assert.deepEqual(
    allFarm.map(c => c.id),
    [...authzFarm.map(c => c.id), ...NONAUTHZ_UPPER_BOUND_CASES.map(c => c.id)],
  )
  assert.equal(new Set(allFarm.map(c => c.id)).size, allFarm.length, 'union ids stay unique')

  assert.deepEqual(selectUpperBoundSuiteCases({ target: 'loopback', suite: 'non-authz' }), [])
  assert.deepEqual(selectUpperBoundSuiteCases({ target: 'loopback', suite: 'all' }), [
    ...selectUpperBoundCases({ target: 'loopback' }),
  ])
})

test('--case and --app narrow every suite, including non-authz', () => {
  const byCase = selectUpperBoundSuiteCases({
    target: 'farm',
    suite: 'non-authz',
    caseId: 'chatwoot-contacts-filter-sqli-clean',
  })
  assert.deepEqual(
    byCase.map(c => c.id),
    ['chatwoot-contacts-filter-sqli-clean'],
  )

  const byApp = selectUpperBoundSuiteCases({
    target: 'farm',
    suite: 'all',
    app: 'label-studio',
  })
  assert.ok(byApp.length > 0)
  assert.ok(byApp.every(c => c.app === 'label-studio'))
  assert.ok(byApp.some(c => c.id === 'label-studio-ssrf-oob-vuln'))
  assert.ok(byApp.some(c => c.id === 'label-studio-task-detail-read-vuln'))

  // The 16-case pilot contract applies only to the AuthZ suite; non-authz cases are a separate catalog.
  const pilotNonAuthz = selectUpperBoundSuiteCases({
    target: 'farm',
    suite: 'non-authz',
    pilotOnly: true,
  })
  assert.deepEqual(pilotNonAuthz, [...NONAUTHZ_UPPER_BOUND_CASES])
})

test('CLI rejects an unknown --suite value without running a case', async () => {
  assert.deepEqual([...UPPER_BOUND_SUITES], ['authz', 'non-authz', 'all'])
  const lines: string[] = []
  const code = await main(['--mode', 'loopback', '--suite', 'nope'], line => {
    lines.push(line)
  })
  assert.equal(code, 2)
  assert.deepEqual(lines, [])
})
