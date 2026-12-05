/**
 * Class-level contract for the remaining certified default-ON feature flags (`KOVO_V10_POLICY_LEADS`,
 * `KOVO_V9_BROWSER_DISCOVERY`; the Lead Market, matrix sweep, World Builder and control choreography are unconditional
 * pipeline stages with no env read): every reader shares ONE parser, so unset/empty/any value is ON and only an explicit `0|false|off|no`
 * (case/whitespace-insensitive) opts out for A/B arms and rollback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isBrowserDiscoveryEnabled, V9_BROWSER_DISCOVERY_ENV } from '../src/server/engine/repo-bash.ts'
import { DEFAULT_ON_FLAG_OPT_OUT_VALUES, isDefaultOnFlagEnabled } from '../src/server/core/fx/runtime-env.ts'
import { POLICY_LEADS_ENV, policyLeadsEnabled } from '../src/server/engine/whitebox-deterministic-promotion.ts'

type Env = Readonly<Record<string, string | undefined>>
const FLAGS: ReadonlyArray<{ readonly name: string; readonly read: (env: Env) => boolean }> = [
  { name: POLICY_LEADS_ENV, read: policyLeadsEnabled },
  { name: V9_BROWSER_DISCOVERY_ENV, read: isBrowserDiscoveryEnabled },
]
const ON_VALUES = [undefined, '', '  ', '1', 'true', 'TRUE', 'on', 'yes', 'enabled']
const OFF_VALUES = ['0', 'false', 'off', 'no', ' 0 ', 'FALSE', 'Off', ' No']

test('the remaining default-ON flag env names are the documented ones', () => {
  assert.deepEqual(FLAGS.map(f => f.name), ['KOVO_V10_POLICY_LEADS', 'KOVO_V9_BROWSER_DISCOVERY'])
  assert.deepEqual([...DEFAULT_ON_FLAG_OPT_OUT_VALUES].sort(), ['0', 'false', 'no', 'off'])
})

test('every default-ON flag defaults ON (unset / empty / any non-opt-out value)', () => {
  for (const { name, read } of FLAGS) {
    assert.equal(read({}), true, `${name} unset => ON`)
    for (const v of ON_VALUES) assert.equal(read({ [name]: v }), true, `${name}=${JSON.stringify(v)} => ON`)
  }
})

test('every default-ON flag honours the explicit opt-out 0|false|off|no (case/whitespace-insensitive)', () => {
  for (const { name, read } of FLAGS) {
    for (const v of OFF_VALUES) assert.equal(read({ [name]: v }), false, `${name}=${JSON.stringify(v)} => OFF`)
    // Opting one flag out never affects the others (independent A/B arms).
    for (const other of FLAGS.filter(f => f.name !== name)) assert.equal(other.read({ [name]: '0' }), true, `${name}=0 leaves ${other.name} ON`)
  }
})

test('all default-ON readers agree with the shared parser on every value (one authoritative path)', () => {
  for (const v of [...ON_VALUES, ...OFF_VALUES]) {
    for (const { name, read } of FLAGS) assert.equal(read({ [name]: v }), isDefaultOnFlagEnabled(v), `${name}=${JSON.stringify(v)}`)
  }
})
