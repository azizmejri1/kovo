/**
 * Structural AST invariant: every broker.execute* invocation inside VerifyRpcServer
 * (`src/server/verify/rpc/verify-rpc.ts`) must route exclusively through
 * `executeTrackedBroker` so in-flight tracking and transcript recording cannot be bypassed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript'

test('VerifyRpcServer routes every broker.execute* call exclusively through executeTrackedBroker', () => {
  const rpcPath = join(process.cwd(), 'src/server/verify/rpc/verify-rpc.ts')
  const sf = ts.createSourceFile(rpcPath, readFileSync(rpcPath, 'utf8'), ts.ScriptTarget.Latest, true)
  const brokerExecCalls: Array<{ method: string; enclosing: string | null; line: number }> = []
  const visit = (node: ts.Node, enclosingMethod: string | null) => {
    let nextEnclosing = enclosingMethod
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) nextEnclosing = node.name.text
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const prop = node.expression.name.text
      const target = node.expression.expression
      const targetName = ts.isPropertyAccessExpression(target)
        ? target.name.text
        : ts.isIdentifier(target) ? target.text : ''
      if (targetName === 'broker' && prop.startsWith('execute')) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        brokerExecCalls.push({ method: prop, enclosing: nextEnclosing, line })
      }
    }
    ts.forEachChild(node, child => visit(child, nextEnclosing))
  }
  visit(sf, null)
  assert.ok(
    brokerExecCalls.length >= 3,
    'expected executeHttp, executeHttp2Exchange, and executeRaceBurst inside executeTrackedBroker',
  )
  const leaked = brokerExecCalls.filter(c => c.enclosing !== 'executeTrackedBroker')
  assert.deepEqual(
    leaked,
    [],
    `raw broker.execute* calls found outside executeTrackedBroker: ${JSON.stringify(leaked)}`,
  )
})
