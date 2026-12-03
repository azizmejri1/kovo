// Guards the @kovo-sh/cli publish manifest so a manual bootstrap
// `npm publish --access public` works off-CI and npm 11 has nothing to auto-fix.
// CI releases pass `--provenance` explicitly (.github/workflows/release.yml).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pkgDir = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'))

test('bin path has no leading ./ (avoids npm 11 bin[kovo] auto-correction)', () => {
  assert.equal(pkg.bin.kovo, 'bin/kovo.mjs')
})

test('publishConfig is public without forced provenance (CI passes --provenance)', () => {
  assert.equal(pkg.publishConfig.access, 'public')
  assert.equal(pkg.publishConfig.provenance, undefined)
})

test('npm publish --dry-run --access public exits 0 with zero publish warnings', () => {
  const res = spawnSync('npm', ['publish', '--dry-run', '--access', 'public'], {
    cwd: pkgDir,
    encoding: 'utf8',
    timeout: 60_000,
  })
  const out = `${res.stdout}\n${res.stderr}`
  assert.equal(res.status, 0, `npm publish --dry-run failed:\n${out}`)
  const warnings = out.split('\n').filter((line) => /npm warn publish/i.test(line))
  assert.deepEqual(warnings, [], `unexpected npm publish warnings:\n${warnings.join('\n')}`)
})
