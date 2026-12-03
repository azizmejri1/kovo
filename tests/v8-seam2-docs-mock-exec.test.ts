/**
 * v8 Seam 2 — Executable Prompt/Skill TS Contract Check + SQLite WAL Store Concurrency Chaos.
 *
 * Runs in < 5 seconds with zero live LLM calls, zero Docker, and 100% generic fixtures:
 *
 * Part A — Executable Prompt & Skill TS Contract Check:
 *   A.1 Exact 3-way parity of `DerivedSecretKind` across `worker/kovo_verify/kovo_verify.ts`,
 *       `src/server/derived-custody.ts`, and `src/server/verify-rpc.ts`.
 *   A.2 Every documented `ctx.*` member and `sealCapability` `kind` enum value referenced in
 *       `src/skills/multihop-chains.md` and `src/server/agent-prompts.ts` exists on `VerifyContext`
 *       and host custody enums.
 *   A.3 Compile-check (both `ts.transpileModule` syntax check and `ts.createProgram` semantic check
 *       against real `worker/kovo_verify/kovo_verify.ts`) of every TypeScript code fence in
 *       `src/skills/multihop-chains.md`, plus negative mutation
 *       guards proving broken syntax, invalid `ctx.*` calls, and invalid `kind` values fail immediately.
 *
 * Part B — SQLite WAL Store Concurrency Chaos:
 *   B.1 12 concurrent async worker tasks writing events, facts, artifacts, capabilities, and
 *       confirmed findings to a real SQLite WAL `Store` (with concurrent second-handle reads) ->
 *       0 `SQLITE_BUSY` errors and 0 confirmation-consistency conflicts.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { eq } from 'drizzle-orm'
import ts from 'typescript'

import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { formatDerivedCapabilityHandle } from '../src/server/capability-ledger.ts'
import { computeFindingFingerprint } from '../src/server/core/dedup/finding-fingerprint.ts'
import { events, findings } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { prepareVerifyScript } from '../src/server/verify/rpc/verify-rpc.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_TS_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
const DERIVED_CUSTODY_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/derived-custody.ts', loadRepoMoveLedger(REPO_ROOT)))
const VERIFY_RPC_PATH = join(REPO_ROOT, 'src/server/verify/rpc/verify-rpc.ts')
// The DERIVED_SECRET_KINDS allowlist that verify-rpc.ts applies via normalizeDerivedSecretKind now
// lives in the shared egress sanitizer (capability seal & RPC metadata helpers).
const RPC_SEAL_KINDS_PATH = join(REPO_ROOT, 'src/server/boundary/egress/sanitizer.ts')
const MULTIHOP_SKILL_PATH = join(REPO_ROOT, 'src/skills/multihop-chains.md')
const AGENT_PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

// ============================================================================
// Part A Helpers — AST Contract Extraction & Virtual TS Compiler Check
// ============================================================================

function parseTsFile(filePath: string): ts.SourceFile {
  return ts.createSourceFile(filePath, readFileSync(filePath, 'utf8'), ts.ScriptTarget.ES2024, true)
}

function extractVerifyContextMembers(sdkSource: ts.SourceFile): Set<string> {
  const members = new Set<string>()
  const visit = (node: ts.Node) => {
    if (ts.isClassDeclaration(node) && node.name?.text === 'VerifyContext') {
      for (const member of node.members) {
        if (!ts.isMethodDeclaration(member) && !ts.isPropertyDeclaration(member)) continue
        const isPrivate = member.modifiers?.some(m => m.kind === ts.SyntaxKind.PrivateKeyword)
        if (isPrivate) continue
        if (member.name && ts.isIdentifier(member.name)) {
          members.add(member.name.text)
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sdkSource)
  return members
}

function extractInterfaceUnionKinds(source: ts.SourceFile, ifaceName: string, propName: string): string[] {
  const kinds: string[] = []
  const visit = (node: ts.Node) => {
    if (ts.isInterfaceDeclaration(node) && node.name.text === ifaceName) {
      for (const member of node.members) {
        if (
          ts.isPropertySignature(member)
          && member.name
          && ts.isIdentifier(member.name)
          && member.name.text === propName
          && member.type
          && ts.isUnionTypeNode(member.type)
        ) {
          for (const item of member.type.types) {
            if (ts.isLiteralTypeNode(item) && ts.isStringLiteral(item.literal)) kinds.push(item.literal.text)
          }
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return kinds.sort()
}

function extractTypeAliasUnion(source: ts.SourceFile, aliasName: string): string[] {
  const values: string[] = []
  const visit = (node: ts.Node) => {
    if (ts.isTypeAliasDeclaration(node) && node.name.text === aliasName && ts.isUnionTypeNode(node.type)) {
      for (const item of node.type.types) {
        if (ts.isLiteralTypeNode(item) && ts.isStringLiteral(item.literal)) values.push(item.literal.text)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return values.sort()
}

function extractConstSetLiterals(source: ts.SourceFile, varName: string): string[] {
  const values: string[] = []
  const visit = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node)
      && ts.isIdentifier(node.name)
      && node.name.text === varName
      && node.initializer
      && ts.isNewExpression(node.initializer)
    ) {
      let arg: ts.Expression | undefined = node.initializer.arguments?.[0]
      while (arg && (ts.isAsExpression(arg) || ts.isSatisfiesExpression(arg) || ts.isParenthesizedExpression(arg))) arg = arg.expression
      if (arg && ts.isArrayLiteralExpression(arg)) {
        for (const el of arg.elements) {
          if (ts.isStringLiteral(el)) values.push(el.text)
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return values.sort()
}

function extractCtxReferences(text: string): string[] {
  const refs = new Set<string>()
  for (const match of text.matchAll(/\bctx\.([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const member = match[1]!
    const after = text.slice((match.index ?? 0) + match[0].length, (match.index ?? 0) + match[0].length + 2)
    // Skip wildcard placeholders like `ctx.prove_*` in prose guidance.
    if (member.endsWith('_') && after.startsWith('*')) continue
    refs.add(member)
  }
  return [...refs].sort()
}

function extractSealKindLiterals(text: string): string[] {
  const kinds = new Set<string>()
  for (const match of text.matchAll(/seal(?:Capability|_capability)\s*\(\{[^}]*\bkind\s*:\s*['"]([a-z0-9_]+)['"]/g)) {
    kinds.add(match[1]!)
  }
  // Also catch explicit prose rules documenting `kind: "bearer_token"` / `kind:"bearer_token"` for sealing.
  for (const match of text.matchAll(/(?:seal(?:ed|ing)?|minted[^.\n;]{0,40}token)[^.\n;]{0,60}\bkind\s*:\s*['"]([a-z0-9_]+)['"]/gi)) {
    kinds.add(match[1]!)
  }
  return [...kinds].sort()
}

function extractMarkdownTsFences(markdown: string, sourceLabel: string): Array<{ id: string; code: string }> {
  const fences: Array<{ id: string; code: string }> = []
  let idx = 0
  for (const match of markdown.matchAll(/```(?:ts|typescript)\r?\n([\s\S]*?)\r?\n```/g)) {
    idx += 1
    fences.push({ id: `${sourceLabel}#fence-${idx}`, code: match[1]! })
  }
  return fences
}

interface CompileCheckSnippet {
  id: string
  code: string
}

interface SnippetDiagnostic {
  code: number
  category: 'syntactic' | 'semantic'
  line: number
  column: number
  message: string
}

function compileCheckSnippetsAgainstSdk(snippets: readonly CompileCheckSnippet[]): Map<string, SnippetDiagnostic[]> {
  const virtualDir = dirname(SDK_TS_PATH)
  const virtualFiles = new Map<string, { id: string; source: string }>()
  for (const snippet of snippets) {
    const safeName = snippet.id.replace(/[^A-Za-z0-9_-]/g, '_')
    const vpath = resolve(virtualDir, `__doc_contract_${safeName}.ts`)
    const prepared = prepareVerifyScript(snippet.code, 'ts', snippet.id)
    virtualFiles.set(vpath, { id: snippet.id, source: prepared })
  }

  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2024,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    strict: true,
    skipLibCheck: true,
    noEmit: true,
    types: ['node'],
  }
  const defaultHost = ts.createCompilerHost(options)
  const host: ts.CompilerHost = {
    ...defaultHost,
    fileExists: fileName => virtualFiles.has(resolve(fileName)) || defaultHost.fileExists(fileName),
    readFile: fileName => virtualFiles.get(resolve(fileName))?.source ?? defaultHost.readFile(fileName),
    getSourceFile: (fileName, languageVersion, onError, shouldCreate) => {
      const entry = virtualFiles.get(resolve(fileName))
      if (entry) return ts.createSourceFile(fileName, entry.source, languageVersion, true)
      return defaultHost.getSourceFile(fileName, languageVersion, onError, shouldCreate)
    },
  }

  const program = ts.createProgram([SDK_TS_PATH, ...virtualFiles.keys()], options, host)
  const results = new Map<string, SnippetDiagnostic[]>()
  for (const [vpath, entry] of virtualFiles) {
    const sf = program.getSourceFile(vpath)
    assert.ok(sf, `Virtual source file missing for ${entry.id}`)
    const out: SnippetDiagnostic[] = []
    for (const d of program.getSyntacticDiagnostics(sf)) {
      const pos = d.file && d.start !== undefined ? d.file.getLineAndCharacterOfPosition(d.start) : { line: 0, character: 0 }
      out.push({
        code: d.code,
        category: 'syntactic',
        line: pos.line + 1,
        column: pos.character + 1,
        message: ts.flattenDiagnosticMessageText(d.messageText, ' '),
      })
    }
    for (const d of program.getSemanticDiagnostics(sf)) {
      const pos = d.file && d.start !== undefined ? d.file.getLineAndCharacterOfPosition(d.start) : { line: 0, character: 0 }
      out.push({
        code: d.code,
        category: 'semantic',
        line: pos.line + 1,
        column: pos.character + 1,
        message: ts.flattenDiagnosticMessageText(d.messageText, ' '),
      })
    }
    results.set(entry.id, out)
  }
  return results
}

// ============================================================================
// Part A — Executable Prompt & Skill TS Contract Check
// ============================================================================

test('Part A.1: DerivedSecretKind enum stays in exact 3-way parity across SDK, derived-custody.ts, and verify-rpc.ts', () => {
  const sdkKinds = extractInterfaceUnionKinds(parseTsFile(SDK_TS_PATH), 'SealCapabilityInput', 'kind')
  const custodyKinds = extractTypeAliasUnion(parseTsFile(DERIVED_CUSTODY_PATH), 'DerivedSecretKind')
  const importedFromSanitizer = parseTsFile(VERIFY_RPC_PATH).statements.some(stmt =>
    ts.isImportDeclaration(stmt)
    && ts.isStringLiteral(stmt.moduleSpecifier)
    && stmt.moduleSpecifier.text.endsWith('/boundary/egress/sanitizer.ts')
    && !!stmt.importClause?.namedBindings
    && ts.isNamedImports(stmt.importClause.namedBindings)
    && stmt.importClause.namedBindings.elements.some(el => el.name.text === 'normalizeDerivedSecretKind'))
  assert.equal(importedFromSanitizer, true, 'verify-rpc.ts must route seal kinds through the shared DERIVED_SECRET_KINDS normalizer')
  const rpcKinds = extractConstSetLiterals(parseTsFile(RPC_SEAL_KINDS_PATH), 'DERIVED_SECRET_KINDS')

  assert.ok(sdkKinds.length >= 8, `Expected >= 8 DerivedSecretKind entries, got ${sdkKinds.length}`)
  assert.deepEqual(sdkKinds, custodyKinds, 'SealCapabilityInput.kind in kovo_verify.ts must match DerivedSecretKind in derived-custody.ts')
  assert.deepEqual(rpcKinds, custodyKinds, 'DERIVED_SECRET_KINDS (verify-rpc seal allowlist in boundary/egress/sanitizer.ts) must match DerivedSecretKind in derived-custody.ts')
})

test('Part A.2: Every documented ctx.* method and sealCapability kind in multihop-chains.md and agent-prompts.ts exists on VerifyContext and host enums', () => {
  const verifyContextMembers = extractVerifyContextMembers(parseTsFile(SDK_TS_PATH))
  const validKinds = new Set(extractTypeAliasUnion(parseTsFile(DERIVED_CUSTODY_PATH), 'DerivedSecretKind'))

  const multihopText = readFileSync(MULTIHOP_SKILL_PATH, 'utf8')
  const promptsText = readFileSync(AGENT_PROMPTS_PATH, 'utf8')

  const multihopCtxRefs = extractCtxReferences(multihopText)
  const promptsCtxRefs = extractCtxReferences(promptsText)
  assert.ok(multihopCtxRefs.length >= 6, `Expected >= 6 ctx.* refs in multihop-chains.md, got ${multihopCtxRefs.length}`)

  for (const member of multihopCtxRefs) {
    assert.ok(verifyContextMembers.has(member), `multihop-chains.md references ctx.${member} which is missing on VerifyContext`)
  }
  for (const member of promptsCtxRefs) {
    assert.ok(verifyContextMembers.has(member), `agent-prompts.ts references ctx.${member} which is missing on VerifyContext`)
  }

  const documentedKinds = new Set([
    ...extractSealKindLiterals(multihopText),
    ...extractSealKindLiterals(promptsText),
  ])
  assert.ok(documentedKinds.size >= 1, `Expected >= 1 documented sealCapability kind, got ${documentedKinds.size}`)
  for (const kind of documentedKinds) {
    assert.ok(validKinds.has(kind), `Documented sealCapability kind "${kind}" is not in DerivedSecretKind`)
  }
})

test('Part A.3: Every TS code fence in multihop-chains.md compiles cleanly against kovo_verify.ts (with negative mutation guards)', () => {
  const multihopFences = extractMarkdownTsFences(readFileSync(MULTIHOP_SKILL_PATH, 'utf8'), 'multihop-chains.md')
  assert.ok(multihopFences.length >= 1, `Expected >= 1 TS code fence in multihop-chains.md, got ${multihopFences.length}`)

  const docSnippets = [...multihopFences]
  for (const snippet of docSnippets) {
    const wrapped = prepareVerifyScript(snippet.code, 'ts', snippet.id)
    const transpiled = ts.transpileModule(wrapped, {
      compilerOptions: { target: ts.ScriptTarget.ES2024, module: ts.ModuleKind.ESNext },
      reportDiagnostics: true,
    })
    assert.equal(
      transpiled.diagnostics?.length ?? 0,
      0,
      `${snippet.id} failed ts.transpileModule syntax check: ${JSON.stringify(transpiled.diagnostics)}`,
    )
  }

  const negSyntaxId = 'negative-broken-syntax'
  const negMethodId = 'negative-invalid-ctx-method'
  const negKindId = 'negative-invalid-seal-kind'
  const allDiags = compileCheckSnippetsAgainstSdk([
    ...docSnippets,
    { id: negSyntaxId, code: 'const broken = await ctx.http_send(' },
    { id: negMethodId, code: 'await ctx.nonexistent_sdk_method_v99({ route: "/api/v1/test" }); return ctx.result({ title: "bad" })' },
    { id: negKindId, code: 'await ctx.sealCapability({ exchangeId: "ex-1", slot: "tok", jsonPath: "$.tok", kind: "invalid_kind_v99" }); return ctx.result({ title: "bad" })' },
  ])

  for (const snippet of docSnippets) {
    const diags = allDiags.get(snippet.id) ?? []
    const syntactic = diags.filter(d => d.category === 'syntactic')
    assert.equal(syntactic.length, 0, `${snippet.id} has TS syntax errors: ${JSON.stringify(syntactic)}`)

    const semantic = diags.filter(d => d.category === 'semantic')
    assert.equal(
      semantic.length,
      0,
      `${snippet.id} has TS semantic diagnostics: ${JSON.stringify(semantic)}`,
    )
  }

  // Negative mutation guards prove the compiler check catches real doc regressions.
  assert.ok(
    (allDiags.get(negSyntaxId) ?? []).some(d => d.category === 'syntactic'),
    'Broken syntax mutation must fail syntactic diagnostics',
  )
  assert.ok(
    (allDiags.get(negMethodId) ?? []).some(d => d.category === 'semantic' && d.code === 2339),
    'Nonexistent ctx.* method mutation must fail TS2339 semantic check',
  )
  assert.ok(
    (allDiags.get(negKindId) ?? []).some(d => d.category === 'semantic' && d.code === 2322),
    'Invalid sealCapability kind mutation must fail TS2322 semantic check',
  )
})

// ============================================================================
// Part B Helpers — Temp Store & Confirming Fixtures
// ============================================================================

function makeTempStore(t: TestContext, prefix: string): { storage: Store; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { storage, dir }
}

function makeConfirmingSpec(origin: string, endpoint: string, title: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Cross-tenant object readback boundary.',
    impact: 'Unauthorized tenant record access.',
    remediation: 'Enforce strict tenant ownership checks.',
    recheckInstructions: 'Replay the control vs variant chain.',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "cross-tenant", expected: "denied" }',
    expectedImpactEvents: ['invariant_violation'],
    steps: [
      { id: 'c1', role: 'control', description: 'Control check', expectedStatus: 403, request: { origin, method: 'GET', pathAndQuery: endpoint, followRedirects: false } },
      { id: 'p1', role: 'probe', description: 'Variant check', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: endpoint, followRedirects: false } },
    ],
  } as unknown as DeclarativeReplaySpec
}

function makeConfirmingFeedback(): InlineVerifyFeedback {
  return {
    verdict: 'confirmed',
    verificationTier: 'runtime_confirmed',
    controlPassed: true,
    assertionSummary: { observed: 'variant crossed control boundary', expected: '403 denied' },
    stepStatuses: [
      { id: 'c1', role: 'control', status: 403, bodyLen: 21 },
      { id: 'p1', role: 'probe', status: 200, bodyLen: 64 },
    ],
    retriesRemaining: 0,
  }
}

// ============================================================================
// Part B — SQLite WAL Store Concurrency Chaos
// ============================================================================

test('Part B.1: 12 concurrent async tasks writing events, facts, artifacts, capabilities, and findings to SQLite WAL Store produce 0 SQLITE_BUSY errors', async (t) => {
  const origin = 'http://127.0.0.1:4190'
  const { storage, dir } = makeTempStore(t, 'kovo-v8-seam2-chaos-')
  const secondaryConn = new DatabaseSync(join(dir, 'kovo.sqlite'))
  secondaryConn.exec('PRAGMA busy_timeout = 5000;')
  t.after(() => secondaryConn.close())

  const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
  const run = storage.run(runId)
  const asset = run.candidates[0]!

  const workerCount = 12
  const workers = Array.from({ length: workerCount }, (_, idx) =>
    storage.makeWorker(run, 'investigation', asset, `Chaos Worker ${idx + 1}`, `Concurrent write stress slice #${idx + 1}`),
  )

  const busyErrors: string[] = []
  const yieldTick = () => new Promise<void>(r => setImmediate(r))

  await Promise.all(workers.map(async (worker, idx) => {
    const label = `w${idx + 1}`
    try {
      for (let e = 0; e < 5; e += 1) {
        storage.event(runId, 'chaos.worker.tick', `Worker ${label} tick ${e + 1}`, { worker: label, tick: e + 1 })
        if (e % 2 === 0) await yieldTick()
      }

      for (let f = 0; f < 3; f += 1) {
        storage.addFact(run, worker, {
          kind: 'note',
          origin,
          summary: `Worker ${label} observed surface signal #${f + 1}`,
          data: { worker: label, seq: f + 1, endpoint: `/api/v1/items/${label}/r${f + 1}` },
          sourceOrigins: [origin],
          secrets: [],
        })
        await yieldTick()
      }

      for (let a = 0; a < 2; a += 1) {
        storage.addArtifact(
          run,
          worker,
          'analysis',
          `Chaos artifact ${label}-${a + 1}`,
          JSON.stringify({ worker: label, artifact: a + 1 }),
          `chaos:${label}:${a + 1}`,
          [],
        )
        await yieldTick()
      }

      const capHandle = formatDerivedCapabilityHandle(`chaos_${label}`, 'tok')
      storage.capabilityLedger(runId).addCapability({
        capId: capHandle,
        kind: 'scoped_token',
        provenance: 'derived_hop',
        tenantScope: 'tenant_beta',
        actorPersona: 'member_b',
        serviceOrigin: origin,
        surface: 'http',
        artifactDigest: createHash('sha256').update(`digest-${label}`).digest('hex'),
        artifactSummary: `Derived handle from ${label}`,
      })
      await yieldTick()

      // Interleave concurrent reads via a second SQLite WAL connection handle on the same DB file.
      const row = secondaryConn.prepare('SELECT COUNT(*) AS cnt FROM facts WHERE run_id = ?').get(runId) as { cnt: number }
      assert.ok(row.cnt >= 1)

      const endpoint = `/api/v1/items/${label}/export`
      const findingId = randomUUID()
      const title = `Concurrent confirmed boundary finding ${label}`
      const specRow = storage.createReplaySpec(run, worker, findingId, makeConfirmingSpec(origin, endpoint, title), [origin], {
        verifiedInline: true,
        lastVerificationDiff: makeConfirmingFeedback(),
      })
      const fp = computeFindingFingerprint({ origin, cwe: 'CWE-639', category: 'broken-access-control', endpoint, method: 'GET' })
      const findingPayload: Finding = {
        id: findingId,
        origin,
        title,
        status: 'confirmed',
        severity: 'high',
        reason: 'Differential control/variant verification confirmed.',
        remediation: 'Enforce strict per-tenant ownership.',
        evidenceIds: [],
        scopeRevision: run.scopeRevision,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        confidence: 'high',
        verification: 'Verified via concurrent chaos fixture.',
        verificationTier: 'runtime_confirmed',
        findingKind: 'multi_step_chain',
        fingerprintHash: fp.hash,
      }
      storage.upsertChainFinding(run, asset.id, findingPayload, specRow.id, [origin])
    } catch (err) {
      busyErrors.push(`${label}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }))

  assert.deepEqual(busyErrors, [], `Expected 0 SQLITE_BUSY or write errors under 12-way concurrency, got: ${busyErrors.join('; ')}`)

  const chaosEvents = storage.eventsAfter(runId, 0, 500).filter(e => e.kind === 'chaos.worker.tick')
  const allFacts = storage.listFacts(runId, { includeTainted: false, limit: 200 })
  const allCaps = storage.capabilityLedger(runId).listCapabilities()
  const allFindings = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()

  assert.equal(chaosEvents.length, workerCount * 5, 'all 60 concurrent events must persist cleanly')
  assert.equal(allFacts.length, workerCount * 3, 'all 36 concurrent facts must persist cleanly')
  assert.equal(allCaps.length, workerCount, 'all 12 concurrent capability ledger entries must persist cleanly')
  assert.equal(allFindings.length, workerCount, 'all 12 concurrent distinct confirmed findings must persist cleanly')
  assert.equal(storage.confirmationConflictCount(runId), 0, 'zero confirmation-consistency conflicts allowed')
})
