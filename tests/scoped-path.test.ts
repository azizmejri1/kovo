/**
 * Council #31 filesystem jail (`src/server/core/fs/scoped-path.ts`): repo / scratch / artifact paths are minted
 * only inside the verified real root — NUL, absolute, `..` (either separator), symlink components and symlink
 * escapes all fail closed — and repo reads honour the workspace secret classifier (directory listing opt-in
 * only for directories).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  mintScopedArtifactPath,
  mintScopedRepoPath,
  mintScopedScratchPath,
} from '../src/server/core/fs/scoped-path.ts'
import type { ScopedRepoReadPolicy } from '../src/server/core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../src/server/static-workspace-snapshot.ts'

const POLICY: ScopedRepoReadPolicy = { isSecretPath: isSecretWorkspacePath }

function fixture(t: { after: (fn: () => void) => void }): { root: string; outside: string } {
  const base = mkdtempSync(join(tmpdir(), 'scoped-path-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const root = join(base, 'repo')
  const outside = join(base, 'outside')
  mkdirSync(join(root, 'src', 'lib'), { recursive: true })
  mkdirSync(join(root, '.ssh'), { recursive: true })
  mkdirSync(outside)
  writeFileSync(join(root, 'src', 'lib', 'a.ts'), 'export {}\n')
  writeFileSync(join(root, '.env'), 'K=1\n')
  writeFileSync(join(root, '.ssh', 'id_rsa'), 'k\n')
  writeFileSync(join(outside, 'loot.txt'), 'x\n')
  symlinkSync(outside, join(root, 'escape-dir'))
  symlinkSync(join(outside, 'loot.txt'), join(root, 'escape-file'))
  symlinkSync(join(root, 'src'), join(root, 'inside-link'))
  return { root, outside }
}

test('repo paths: existing in-root files and dirs mint to their canonical absolute path', t => {
  const { root } = fixture(t)
  assert.equal(mintScopedRepoPath(root, 'src/lib/a.ts', POLICY), join(root, 'src', 'lib', 'a.ts'))
  assert.equal(mintScopedRepoPath(root, './src//lib/', POLICY), join(root, 'src', 'lib'))
  assert.equal(mintScopedRepoPath(root, '', POLICY), root)
  assert.equal(
    mintScopedRepoPath(root, 'src/missing.ts', POLICY),
    null,
    'repo reads require an existing node',
  )
})

test('all jails reject NUL, absolute, drive-letter and traversal paths', t => {
  const { root, outside } = fixture(t)
  const bad = [
    'src/\u0000a.ts',
    '/etc/passwd',
    join(outside, 'loot.txt'),
    'C:\\Windows',
    '../outside/loot.txt',
    'src/../../outside',
    'src\\..\\..\\outside',
    'src/lib/../../..',
  ]
  for (const rel of bad) {
    assert.equal(mintScopedRepoPath(root, rel, POLICY), null, `repo: ${JSON.stringify(rel)}`)
    assert.equal(mintScopedScratchPath(root, rel), null, `scratch: ${JSON.stringify(rel)}`)
    assert.equal(mintScopedArtifactPath(root, rel), null, `artifact: ${JSON.stringify(rel)}`)
  }
})

test('symlink components fail closed (escaping and in-root alike)', t => {
  const { root } = fixture(t)
  for (const rel of [
    'escape-dir/loot.txt',
    'escape-dir',
    'escape-file',
    'inside-link/lib/a.ts',
    'escape-dir/new.txt',
  ]) {
    assert.equal(mintScopedRepoPath(root, rel, POLICY), null, `repo: ${rel}`)
    assert.equal(mintScopedScratchPath(root, rel), null, `scratch: ${rel}`)
    assert.equal(mintScopedArtifactPath(root, rel), null, `artifact: ${rel}`)
  }
})

test('scratch / artifact jails mint not-yet-existing write targets but never under a file', t => {
  const { root } = fixture(t)
  assert.equal(
    mintScopedScratchPath(root, 'out/run-1/log.json'),
    join(root, 'out', 'run-1', 'log.json'),
  )
  assert.equal(mintScopedArtifactPath(root, 'src/lib/new.bin'), join(root, 'src', 'lib', 'new.bin'))
  assert.equal(mintScopedScratchPath(root, 'src/lib/a.ts/child'), null)
})

test('jail roots must be existing absolute directories', t => {
  const { root } = fixture(t)
  assert.equal(mintScopedScratchPath('relative/root', 'a'), null)
  assert.equal(mintScopedScratchPath(join(root, 'nope'), 'a'), null)
  assert.equal(mintScopedScratchPath(join(root, 'src', 'lib', 'a.ts'), 'a'), null)
  assert.equal(mintScopedScratchPath(`${root}\u0000`, 'a'), null)
})

test('repo reads reject secret files; allowSecretDirList admits secret directories only', t => {
  const { root } = fixture(t)
  assert.equal(mintScopedRepoPath(root, '.env', POLICY), null)
  assert.equal(mintScopedRepoPath(root, '.ssh/id_rsa', POLICY), null)
  const listing: ScopedRepoReadPolicy = {
    isSecretPath: rel => rel === '.ssh' || isSecretWorkspacePath(rel),
  }
  assert.equal(mintScopedRepoPath(root, '.ssh', listing), null)
  const dirList = { ...listing, allowSecretDirList: true }
  assert.equal(mintScopedRepoPath(root, '.ssh', dirList), join(root, '.ssh'))
  assert.equal(mintScopedRepoPath(root, '.env', dirList), null, 'secret files are never minted')
  assert.equal(mintScopedRepoPath(root, '.ssh/id_rsa', dirList), null)
})
