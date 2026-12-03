/**
 * Multi-branch SCA `fixedVersion` normalization (Cycle 16: 11 valid SCA leads rejected with
 * `sca_invalid_fixed_semver` because Trivy emitted one fix per release line, comma-separated).
 *
 * `selectScaFixedVersion` is a pure host-side helper: it picks the fix for the installed release line
 * and hands the confirmation kernel a single version; the kernel still runs every strict check.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { evaluateScaCorroboratedCve } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { selectScaFixedVersion } from '../src/server/v9/corroborated-verify.ts'

test('multi-branch fixedVersion picks the installed release line', () => {
  assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '15.3.1'), '15.5.18')
  assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '16.0.0'), '16.2.6')
  assert.equal(selectScaFixedVersion('16.2.6,15.5.18', '15.3.1'), '15.5.18', 'order and spacing do not matter')
  assert.equal(selectScaFixedVersion('3.90.0, 4.0.0-canary.34', '3.80.2'), '3.90.0')
  assert.equal(selectScaFixedVersion('3.90.0, 4.0.0-canary.34', '4.0.0-canary.10'), '4.0.0-canary.34')
})

test('multi-branch fixedVersion prefers the lowest stable fix above the installed version', () => {
  assert.equal(selectScaFixedVersion('15.1.8, 15.2.3, 16.0.1', '15.2.0'), '15.2.3', 'skips same-major fixes below installed')
  assert.equal(selectScaFixedVersion('15.3.0-rc.1, 15.3.1', '15.2.0'), '15.3.1', 'stable installed prefers a stable fix')
  assert.equal(selectScaFixedVersion('0.4.2, 0.5.1', '0.5.0'), '0.5.1', '0.x keeps the same minor line')
  // Already patched on its line: the highest same-line fix lets the kernel report `already_patched`.
  assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '15.6.0'), '15.5.18')
  // No matching line: lowest fix above installed; the kernel's branch-mismatch rule still fails closed.
  assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '14.2.0'), '15.5.18')
})

test('single or unparseable fixedVersion values pass through unchanged (kernel fails closed)', () => {
  assert.equal(selectScaFixedVersion('15.5.18', '15.3.1'), '15.5.18')
  assert.equal(selectScaFixedVersion('not-a-version', '15.3.1'), 'not-a-version')
  assert.equal(selectScaFixedVersion('not-a-version, also-bad', '15.3.1'), 'not-a-version, also-bad')
  assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', 'garbage'), '15.5.18, 16.2.6', 'unparseable installed version is left to the kernel')
  assert.equal(selectScaFixedVersion(null, '1.0.0'), null)
  assert.equal(selectScaFixedVersion(undefined, '1.0.0'), null)
})

function layerOneVerdict(fixedVersion: string, installedVersion: string) {
  // Layer 1 (lockfile) only: config is deliberately unconfirmed so a passing Layer 1 stops at Layer 2.
  return evaluateScaCorroboratedCve({
    lockfile: {
      advisoryId: 'CVE-2025-00001', packageName: 'next', installedVersion, fixedVersion,
      vulnerableRange: null, lockfilePath: 'package-lock.json', isDevOnly: false,
    },
    config: { configStatus: 'plausible_only' },
    exchange: {},
    negativeControl: {},
  } as unknown as Parameters<typeof evaluateScaCorroboratedCve>[0])
}

test('normalized multi-branch fixes clear the kernel lockfile layer; raw lists and junk do not', () => {
  assert.equal(layerOneVerdict('15.5.18, 16.2.6', '15.3.1').rejectedBy, 'sca_invalid_fixed_semver', 'raw list is not strict SemVer')
  for (const [fixed, installed] of [['15.5.18, 16.2.6', '15.3.1'], ['3.90.0, 4.0.0-canary.34', '3.80.2']] as const) {
    const verdict = layerOneVerdict(selectScaFixedVersion(fixed, installed)!, installed)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'sca_config_not_confirmed', `${fixed} @ ${installed} passes Layer 1`)
  }
  assert.equal(layerOneVerdict(selectScaFixedVersion('not-a-version', '15.3.1')!, '15.3.1').rejectedBy, 'sca_invalid_fixed_semver')
})
