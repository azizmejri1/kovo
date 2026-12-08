import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

// Node cannot import .tsx directly: extract the exported helper from the real source via the TS AST.
const SRC = new URL('../src/components/project/ProjectGuardrailsTab.tsx', import.meta.url)
const NAME = 'reconcileEditingIndexAfterRemove'

function loadHelper(): (editingIdx: number | null, removedIdx: number) => number | null {
  const sf = ts.createSourceFile(
    'g.tsx',
    readFileSync(SRC, 'utf8'),
    ts.ScriptTarget.ES2022,
    true,
    ts.ScriptKind.TSX,
  )
  let decl: ts.Node | undefined
  sf.forEachChild(node => {
    if (
      ts.isVariableStatement(node) &&
      node.declarationList.declarations.some(d => d.name.getText(sf) === NAME)
    )
      decl = node
    if (ts.isFunctionDeclaration(node) && node.name?.text === NAME) decl = node
  })
  assert.ok(decl, `${NAME} must be a top-level declaration in ProjectGuardrailsTab.tsx`)
  const js = ts.transpileModule(decl.getText(sf).replace(/^export\s+/, ''), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText
  return new Function(`${js}\nreturn ${NAME}`)()
}

const reconcile = loadHelper()

test('removing an earlier rule shifts the edit index so the form stays bound to the same rule', () => {
  // rules [A, B, C], editing B (1); remove A (0) -> [B, C], B is now 1 - 1 = 0
  assert.equal(reconcile(1, 0), 0)
  assert.equal(reconcile(3, 1), 2)
})

test('removing the edited rule clears the edit index', () => {
  assert.equal(reconcile(1, 1), null)
  assert.equal(reconcile(0, 0), null)
})

test('removing a later rule preserves the edit index', () => {
  assert.equal(reconcile(1, 2), 1)
  assert.equal(reconcile(0, 5), 0)
})

test('no active edit stays null', () => {
  assert.equal(reconcile(null, 0), null)
  assert.equal(reconcile(null, 3), null)
})

test('Remove handler routes through the helper (no stale equality-only check)', () => {
  const src = readFileSync(SRC, 'utf8')
  assert.match(
    src,
    /setEditingRuleIdx\(\(prev\) => reconcileEditingIndexAfterRemove\(prev, idx\)\)/,
  )
  assert.doesNotMatch(src, /if \(editingRuleIdx === idx\) setEditingRuleIdx\(null\)/)
})
