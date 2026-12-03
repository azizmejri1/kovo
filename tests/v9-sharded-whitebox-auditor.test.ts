import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import type { InvestigatorAction, Option7TurnDriver } from '../src/server/v9/option7-coordinator.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import { executeReadSource, extractAuthXRayCodeSlices } from '../src/server/v9/source-tools.ts'
import {
  discoverAppAuditUnits, hasWorkspaceMonorepoApps, promoteDeterministicHypotheses, READ_APP_FILES_TOOL_NAME,
  resolveShardedAuditBudgets, runShardedAppAudit,
  type AppAuditUnit, type CodeGuidedHypothesis, type GuardAnomalySummary, type ScaLeadSummary, type StaticRouteSummary,
} from '../src/server/v9/whitebox-app-auditor.ts'
import { resolveShardedHypothesisCap } from '../src/server/v9/whitebox-hypothesis-selection.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/v9/whitebox-planner.ts'
import { resolveShardFilePath } from '../src/server/v9/whitebox-shard-paths.ts'
import { collectAppUnitSourceFiles, hasServerActionDirective } from '../src/server/v9/whitebox-source-walk.ts'

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}

function buildTurborepoMonorepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-mono-'))
  put(root, 'package.json', JSON.stringify({ name: 'acme-monorepo', private: true, workspaces: ['apps/*'] }))

  // App 1: Next.js web app with "use server" action + auth middleware + 26 noisy UI files
  put(root, 'apps/web/package.json', JSON.stringify({ name: '@acme/web', private: true }))
  put(root, 'apps/web/src/middleware.ts', [
    `export function middleware(req: { nextUrl: { pathname: string }; headers: Headers }) {`,
    `  if (req.nextUrl.pathname.startsWith('/admin') && !req.headers.get('authorization')) return { status: 401 }`,
    `  return { status: 200 }`,
    `}`,
  ].join('\n'))
  put(root, 'apps/web/src/actions/inviteMember.ts', [
    `'use server'`,
    `export async function inviteMember(orgId: string, email: string, role: string) {`,
    `  // Server action updates organization membership without verifying caller role`,
    `  return { invited: true, orgId, email, role }`,
    `}`,
  ].join('\n'))
  for (let i = 0; i < 26; i += 1) {
    put(root, `apps/web/src/components/Button${String(i).padStart(2, '0')}.tsx`, `export function Button${i}() { return null }\n`)
  }

  // App 2: API app with handler importing unread middleware + sink helper
  put(root, 'apps/api/package.json', JSON.stringify({ name: '@acme/api', private: true }))
  put(root, 'apps/api/src/routes/toolsRouter.ts', [
    `import { requireAuth } from '../middleware/requireAuth'`,
    `import { fetchRemoteDoc } from '../lib/fetchHelper'`,
    `export function registerTools(app: any) {`,
    `  app.post('/api/tools/preview', requireAuth, async (req: any, res: any) => {`,
    `    const data = await fetchRemoteDoc(req.body.sourceUrl)`,
    `    return res.json({ preview: data })`,
    `  })`,
    `}`,
  ].join('\n'))
  put(root, 'apps/api/src/middleware/requireAuth.ts', [
    `export function requireAuth(req: any, res: any, next: any) {`,
    `  const auth = String(req.headers.authorization ?? '')`,
    `  // Accepts any non-empty Bearer prefix without verifying signature`,
    `  if (auth.startsWith('Bearer ')) return next()`,
    `  return res.status(401).json({ error: 'unauthorized' })`,
    `}`,
  ].join('\n'))
  put(root, 'apps/api/src/lib/fetchHelper.ts', [
    `export async function fetchRemoteDoc(url: string) {`,
    `  return { target: url, status: 'fetched' }`,
    `}`,
  ].join('\n'))
  for (let i = 0; i < 20; i += 1) {
    put(root, `apps/api/src/routes/item${String(i).padStart(2, '0')}.ts`, `export const route_${i} = '/api/items/${i}'\n`)
  }

  // App 3: CMS app with collections, SQL RLS migrations, and security rules
  put(root, 'apps/cms/package.json', JSON.stringify({ name: '@acme/cms', private: true }))
  put(root, 'apps/cms/src/collections/Invoices.ts', [
    `export const Invoices = {`,
    `  slug: 'invoices',`,
    `  access: { read: () => true, update: () => true },`,
    `}`,
  ].join('\n'))
  put(root, 'apps/cms/migrations/001_rls.sql', `ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\nCREATE POLICY open_read ON invoices FOR SELECT USING (true);\n`)
  put(root, 'apps/cms/firestore.rules', `rules_version = '2';\nservice cloud.firestore { match /invoices/{id} { allow read, write: if true; } }\n`)
  for (let i = 0; i < 20; i += 1) {
    put(root, `apps/cms/src/routes/doc${String(i).padStart(2, '0')}.ts`, `export const cmsRoute${i} = '/api/cms/${i}'\n`)
  }

  // App 4: Agent app with skill markdown files + runner
  put(root, 'apps/agent/package.json', JSON.stringify({ name: '@acme/agent', private: true }))
  put(root, 'apps/agent/skills/deploy-agent.md', `# Deploy Agent Skill\nInvoke POST /api/agent/run with workspaceId.\n`)
  put(root, 'apps/agent/SKILL.md', `# Agent Root Skill\nUses internal runner endpoint.\n`)
  put(root, 'apps/agent/src/runner.ts', `export function runAgent(task: string) { return { task } }\n`)
  for (let i = 0; i < 18; i += 1) {
    put(root, `apps/agent/src/handlers/h${String(i).padStart(2, '0')}.ts`, `export const agentHandler${i} = true\n`)
  }

  return root
}

test('WB-3 monorepo auto-discovery, generous per-app packing (>60 org files), smart priority, and truncation telemetry', async () => {
  const root = buildTurborepoMonorepo()
  try {
    assert.equal(hasWorkspaceMonorepoApps(root), true)
    assert.equal(hasServerActionDirective(join(root, 'apps/web/src/actions/inviteMember.ts')), true)
    assert.equal(hasServerActionDirective(join(root, 'apps/web/src/middleware.ts')), false)

    const units = discoverAppAuditUnits({
      repoDir: root,
      allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
    })
    assert.deepEqual(units.map(u => u.appId), ['agent', 'api', 'cms', 'web'])
    assert.deepEqual(units.find(u => u.appId === 'api')?.origins, ['https://api.example.test'])

    // Smart priority walk inside apps/cms and apps/agent ranks migrations, rules, collections, and skill .md files high
    const cmsWalk = collectAppUnitSourceFiles(root, 'apps/cms')
    const topCms = cmsWalk.files.slice(0, 5).map(f => f.relPath)
    assert.ok(topCms.includes('apps/cms/src/collections/Invoices.ts'), `expected collections in top CMS files: ${topCms.join(', ')}`)
    assert.ok(topCms.includes('apps/cms/migrations/001_rls.sql'), `expected SQL migration in top CMS files: ${topCms.join(', ')}`)
    assert.ok(topCms.includes('apps/cms/firestore.rules'), `expected firestore.rules in top CMS files: ${topCms.join(', ')}`)

    const agentWalk = collectAppUnitSourceFiles(root, 'apps/agent')
    const topAgent = agentWalk.files.slice(0, 5).map(f => f.relPath)
    assert.ok(topAgent.includes('apps/agent/skills/deploy-agent.md'), `expected skill md in top agent files: ${topAgent.join(', ')}`)
    assert.ok(topAgent.includes('apps/agent/SKILL.md'), `expected SKILL.md in top agent files: ${topAgent.join(', ')}`)

    // Full sharded audit via planWhiteBoxHypothesesDetailed (auto-enabled by monorepo detection) packs > 60 files across 4 apps!
    const promptsByApp = new Map<string, string>()
    let inFlight = 0, maxInFlight = 0
    const turnDriver: Option7TurnDriver = async req => {
      inFlight += 1; maxInFlight = Math.max(maxInFlight, inFlight)
      await new Promise(r => setTimeout(r, 20))
      inFlight -= 1
      const user = req.messages.find(m => m.role === 'user')?.content ?? ''
      const appId = req.branchId.replace('wb_audit_', '')
      promptsByApp.set(appId, user)
      return [{
        tool: 'submit_whitebox_hypotheses',
        hypotheses: [{
          title: `${appId} authorization check gap`,
          assetKey: 'identity_access',
          priority: 92,
          routes: [`POST /api/${appId}/action`],
          steps: [`1. Compare control vs variant on /api/${appId}/action`],
          invariant: 'privilege_boundary',
          sourceFiles: [`apps/${appId}/src/index.ts:1`],
          evidenceSource: 'llm_audit',
          authState: 'user',
          verificationHint: {
            requiredHeaders: ['Authorization'],
            controlVsVariant: `Compare denied anon control vs active member on /api/${appId}/action`,
          },
        }],
      } as unknown as InvestigatorAction]
    }

    const res = await planWhiteBoxHypothesesDetailed({
      repoDir: root,
      allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
      allowedPersonas: ['anon', 'member_a', 'member_b'],
      turnDriver,
      maxParallelChunks: 4,
    })

    assert.equal(res.auditMode, 'sharded_app')
    assert.equal(res.appShardsTotal, 4)
    assert.equal(res.appShardsSucceeded, 4)
    assert.equal(res.followUpTurnsTotal, 0, 'single-turn mock LLM completes in 1 turn per shard')
    assert.ok(maxInFlight >= 2, `shards must run in parallel (maxInFlight=${maxInFlight})`)
    assert.ok(res.filesPacked > 60, `per-app sharding must break the flat 60-file org cap (packed ${res.filesPacked} files)`)
    assert.ok(promptsByApp.get('web')?.includes("'use server'"), 'full server action file must be packed intact')
    assert.ok(promptsByApp.get('cms')?.includes('CREATE POLICY open_read'), 'SQL migration must be packed intact')
    assert.ok(promptsByApp.get('agent')?.includes('Deploy Agent Skill'), 'agent skill .md must be packed intact')
    assert.equal(res.hypotheses.length, 4)
    assert.ok(res.hypotheses.every(h => h.evidenceSource === 'llm_audit' && h.verificationHint?.controlVsVariant))

    // Tight org budget & maxAppShards emit explicit truncation telemetry while fair-sharing remaining apps
    const tight = await runShardedAppAudit({
      repoDir: root,
      allowedOrigins: ['https://web.example.test', 'https://api.example.test', 'https://cms.example.test', 'https://agent.example.test'],
      allowedPersonas: ['anon', 'member_a'],
      turnDriver,
      maxAppShards: 3,
      env: { KOVO_WB_ORG_MAX_FILES: '12' },
    })
    assert.equal(tight.budgetTelemetry.orgBudgetTruncated, true)
    assert.equal(tight.budgetTelemetry.droppedAppIds.length, 1)
    assert.ok(tight.budgetTelemetry.appBudgetsTruncated >= 1)
    assert.ok(tight.filesPacked <= 12)
    for (const r of tight.shardResults) {
      assert.ok(r.filesPacked >= 3 && r.filesPacked <= 4, `fair share across 3 apps for 12 files: ${r.appId}=${r.filesPacked}`)
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('WB-3 iterative read_app_files follow-up turns (up to 2 turns, max 6 files/turn, strictly app-root jailed)', async () => {
  const root = buildTurborepoMonorepo()
  const outsideDir = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-outside-'))
  try {
    const outsideSecret = join(outsideDir, 'secret.txt')
    writeFileSync(outsideSecret, 'OUTSIDE_CANARY_NEVER_READ\n', 'utf8')
    symlinkSync(outsideSecret, join(root, 'apps/api/src/escape-link.ts'))

    const apiUnit: AppAuditUnit = {
      appId: 'api',
      relRoot: 'apps/api',
      framework: 'express',
      origins: ['https://api.example.test'],
      entryFiles: ['apps/api/src/routes/toolsRouter.ts'],
    }

    const seenToolNamesPerStep: Array<readonly string[]> = []
    const seenMessagesPerStep: string[] = []
    let turnCount = 0

    const turnDriver: Option7TurnDriver = async req => {
      turnCount += 1
      seenToolNamesPerStep.push(req.toolNames)
      // Follow-up source now arrives as paired tool-call / tool-result messages (no orphaned tool calls).
      seenMessagesPerStep.push(req.messages.filter(m => m.role === 'user' || m.role === 'tool').map(m => m.content).join('\n'))
      if (turnCount === 1) {
        // Turn 1: request 1 valid imported middleware + 3 hostile escapes + >6 total entries
        return [{
          tool: READ_APP_FILES_TOOL_NAME,
          files: [
            'src/middleware/requireAuth.ts',
            '../cms/src/collections/Invoices.ts',
            outsideSecret,
            'src/escape-link.ts',
            'src/routes/item00.ts',
            'src/routes/item01.ts',
            'src/routes/item02.ts', // 7th entry: must be dropped by 6-file/turn cap
          ],
        } as unknown as InvestigatorAction]
      }
      if (turnCount === 2) {
        // Turn 2: JSON-text follow-up request for the imported sink helper
        return [{
          tool: 'complete',
          summary: JSON.stringify({ read_app_files: ['apps/api/src/lib/fetchHelper.ts'] }),
        }]
      }
      // Turn 3 (final turn): emit rich CodeGuidedHypothesis citing full chain
      return [{
        tool: 'submit_whitebox_hypotheses',
        hypotheses: [{
          title: 'Dummy Bearer bypasses toolsRouter middleware into fetchRemoteDoc',
          assetKey: 'compute_deploy',
          priority: 97,
          routes: ['POST /api/tools/preview'],
          steps: ['1. Send control without Authorization (expect 401)', '2. Send variant with benign dummy Bearer token and inspect preview response'],
          invariant: 'privilege_boundary',
          sourceFiles: ['src/routes/toolsRouter.ts:4', 'src/middleware/requireAuth.ts:4', 'src/lib/fetchHelper.ts:1'],
          relatedFiles: ['apps/api/src/middleware/requireAuth.ts', 'apps/api/src/lib/fetchHelper.ts'],
          evidenceSource: 'llm_audit',
          authState: 'anon',
          verificationHint: {
            requiredHeaders: ['Authorization'],
            controlVsVariant: 'Compare missing Authorization (401) against unverified dummy Bearer prefix on POST /api/tools/preview',
            inspectSignal: 'HTTP 200 preview response without valid session',
          },
        }],
      } as unknown as InvestigatorAction]
    }

    const res = await runShardedAppAudit({
      repoDir: root,
      appUnits: [apiUnit],
      allowedOrigins: ['https://api.example.test'],
      allowedPersonas: ['anon', 'member_a'],
      turnDriver,
      maxFilesPerApp: 1, // Pack only toolsRouter.ts initially so middleware & sink require follow-up reads!
      maxFollowUpTurns: 2,
    })

    assert.equal(turnCount, 3, 'shard must execute initial turn + 2 bounded follow-up turns')
    assert.deepEqual(seenToolNamesPerStep[0], ['submit_whitebox_hypotheses', 'read_app_files', 'read_source', 'grep_source'])
    assert.deepEqual(seenToolNamesPerStep[1], ['submit_whitebox_hypotheses', 'read_app_files', 'read_source', 'grep_source'])
    assert.deepEqual(seenToolNamesPerStep[2], ['submit_whitebox_hypotheses'], 'final turn must lock to submit_whitebox_hypotheses')

    const shard = res.shardResults[0]!
    assert.equal(shard.status, 'ok')
    assert.equal(shard.followUpTurns, 2)
    assert.ok(shard.followUpFilesRead.includes('apps/api/src/middleware/requireAuth.ts'))
    assert.ok(shard.followUpFilesRead.includes('apps/api/src/lib/fetchHelper.ts'))
    assert.ok(!shard.followUpFilesRead.includes('apps/api/src/routes/item02.ts'), '7th file in one turn must be capped at 6')
    assert.ok(shard.followUpDeniedPaths.includes('../cms/src/collections/Invoices.ts'), 'sibling app traversal must be denied')
    assert.ok(shard.followUpDeniedPaths.includes(outsideSecret), 'absolute path outside app root must be denied')
    assert.ok(shard.followUpDeniedPaths.includes('src/escape-link.ts'), 'escaping symlink must be denied')

    // Verify full follow-up source reached the LLM and zero outside secrets leaked
    assert.ok(seenMessagesPerStep[1]!.includes("auth.startsWith('Bearer ')"), 'middleware source delivered on follow-up turn 1')
    assert.ok(seenMessagesPerStep[2]!.includes('fetchRemoteDoc'), 'sink helper source delivered on follow-up turn 2')
    assert.ok(!seenMessagesPerStep.join('\n').includes('OUTSIDE_CANARY_NEVER_READ'), 'outside canary must never leak')
    assert.ok(!seenMessagesPerStep.join('\n').includes("slug: 'invoices'"), 'sibling app source contents must never leak')

    const hyp = res.hypotheses[0]!
    assert.equal(hyp.appId, 'api')
    assert.equal(hyp.file, 'apps/api/src/routes/toolsRouter.ts')
    assert.equal(hyp.line, 4)
    assert.equal(hyp.authState, 'anon')
    assert.equal(hyp.evidenceSource, 'llm_audit')
    assert.ok(hyp.relatedFiles?.includes('apps/api/src/middleware/requireAuth.ts'))
    assert.ok(hyp.verificationHint?.requiredHeaders?.includes('Authorization'))
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outsideDir, { recursive: true, force: true })
  }
})

test('WB-3 deterministic promotion preserves high-confidence sibling_diff & confirmed_config_match SCA leads even when LLM shards fail', async () => {
  const root = buildTurborepoMonorepo()
  try {
    const units: AppAuditUnit[] = [
      { appId: 'web', relRoot: 'apps/web', framework: 'nextjs', origins: ['https://web.example.test'] },
      { appId: 'cms', relRoot: 'apps/cms', framework: 'payload', origins: ['https://cms.example.test'] },
    ]
    const staticRoutes: StaticRouteSummary[] = [
      { appId: 'web', method: 'POST', path: '/api/invite', file: 'apps/web/src/actions/inviteMember.ts', line: 2, isServerAction: true, guards: [] },
    ]
    const guardAnomalies: GuardAnomalySummary[] = [
      {
        appId: 'web', kind: 'missing_role_guard', severity: 'high', confidence: 'high',
        method: 'POST', path: '/api/invite', file: 'apps/web/src/actions/inviteMember.ts', line: 2,
        missingGuards: ['requireAdmin'], peerRoutes: ['POST /api/members/remove'],
        relatedFiles: ['apps/web/src/middleware.ts'],
        verificationHint: {
          requiredHeaders: ['Next-Action'],
          actionId: 'inviteMember',
          controlVsVariant: 'Compare denied non-admin call on POST /api/members/remove vs non-admin Next-Action call to inviteMember',
        },
      },
      {
        // Low-severity / low-confidence: must NOT be deterministically promoted on its own
        appId: 'web', kind: 'optional_logging_diff', severity: 'low', confidence: 'low',
        method: 'GET', path: '/api/health', file: 'apps/web/src/middleware.ts', line: 1,
        missingGuards: ['auditLog'],
      },
    ]
    const scaLeads: ScaLeadSummary[] = [
      {
        appId: 'cms', packageName: 'cms-core', version: '2.1.0', advisoryId: 'GHSA-test-0001',
        severity: 'critical', matchKind: 'confirmed_config_match',
        file: 'apps/cms/src/collections/Invoices.ts', line: 3,
        relatedFiles: ['apps/cms/migrations/001_rls.sql'],
        routes: ['GET /api/invoices/:id'],
        authState: 'anon',
        summary: 'Open collection access rule matches advisory config condition',
      },
      {
        // dependency_present only: must NOT be deterministically promoted without config match
        appId: 'cms', packageName: 'unused-pkg', version: '1.0.0', severity: 'medium',
        matchKind: 'dependency_present', file: 'apps/cms/package.json', summary: 'Package listed in manifest only',
      },
    ]

    // Direct unit check on promoteDeterministicHypotheses
    const directPromoted = promoteDeterministicHypotheses({
      units, guardAnomalies, scaLeads, allowedOrigins: ['https://web.example.test', 'https://cms.example.test'],
    })
    assert.equal(directPromoted.length, 2)
    assert.deepEqual(directPromoted.map(h => h.evidenceSource), ['sibling_diff', 'sca_config'])

    // Full sharded run where BOTH LLM shards fail (driver_error on web, parse_error on cms): promoted dossiers MUST survive!
    const seenPrompts: string[] = []
    const failingDriver: Option7TurnDriver = async req => {
      seenPrompts.push(req.messages.find(m => m.role === 'user')?.content ?? '')
      if (req.branchId.includes('web')) throw new Error('upstream 504 timeout')
      return [{ tool: 'complete', summary: 'Not valid JSON prose response from shard' }]
    }

    const res = await runShardedAppAudit({
      repoDir: root, appUnits: units, staticRoutes, guardAnomalies, scaLeads,
      allowedOrigins: ['https://web.example.test', 'https://cms.example.test'],
      allowedPersonas: ['anon', 'member_a'],
      turnDriver: failingDriver,
    })

    // Structured static context reached the shards before they failed
    const allPromptText = seenPrompts.join('\n')
    assert.ok(allPromptText.includes('## Sibling Guard Anomalies'), 'guard anomalies injected into shard prompt')
    assert.ok(allPromptText.includes('## SCA x Config Correlated Leads'), 'SCA leads injected into shard prompt')
    assert.ok(allPromptText.includes('## Static Route Matrix'), 'static routes injected into shard prompt')

    // Failures are surfaced in telemetry, AND both deterministic leads survive cleanly
    assert.equal(res.appShardsSucceeded, 0)
    assert.equal(res.deterministicPromotedCount, 2)
    assert.equal(res.hypotheses.length, 2)
    const diffHyp = res.hypotheses.find(h => h.evidenceSource === 'sibling_diff')!
    const scaHyp = res.hypotheses.find(h => h.evidenceSource === 'sca_config')!
    assert.equal(diffHyp.origin, 'https://web.example.test')
    assert.equal(diffHyp.verificationHint?.actionId, 'inviteMember')
    assert.deepEqual(diffHyp.verificationHint?.requiredHeaders, ['Next-Action'])
    assert.equal(scaHyp.origin, 'https://cms.example.test')
    assert.equal(scaHyp.authState, 'anon')
    assert.ok(scaHyp.relatedFiles?.includes('apps/cms/migrations/001_rls.sql'))

    // Budget resolution helper respects env overrides & clamps safely
    const envBudget = resolveShardedAuditBudgets({
      appCount: 10, budgetUsd: 5,
      env: { KOVO_WB_PER_APP_FILES: '18', KOVO_WB_PER_APP_CHARS: '36000', KOVO_WB_AUDITOR_FOLLOWUP_TURNS: '0' },
    })
    assert.equal(envBudget.maxFilesPerApp, 18)
    assert.equal(envBudget.maxCharsPerApp, 36_000)
    assert.equal(envBudget.maxFollowUpTurns, 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('WB-3 prompt-views renders origin-matched Code-Guided Verification Dossiers at the top of the white-box brief', () => {
  const asset: CrownJewelAsset = {
    assetId: 'asset_web_actions',
    category: 'identity_access',
    title: 'Web actions',
    origins: ['https://web.example.test'],
    routes: [
      {
        routeKey: 'https://web.example.test POST /api/invite',
        origin: 'https://web.example.test', method: 'POST', pathTemplate: '/api/invite',
        authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true,
      },
    ],
    principals: [],
    invariants: [],
    crossServiceSecretFlows: [],
    asymmetryCount: 1,
    score: 90,
  }
  const matchingDossier: CodeGuidedHypothesis = {
    id: 'wb_plan_1',
    appId: 'web',
    origin: 'https://web.example.test',
    method: 'POST',
    pathTemplate: '/api/invite',
    routeOrAction: 'POST /api/invite',
    file: 'apps/web/src/actions/inviteMember.ts',
    line: 2,
    relatedFiles: ['apps/web/src/middleware.ts'],
    evidenceSource: 'sibling_diff',
    authState: 'self_register',
    priority: 96,
    summary: 'Server action inviteMember omits admin role verification',
    verificationHint: {
      requiredHeaders: ['Next-Action'],
      actionId: 'inviteMember',
      selfRegisterEndpoint: 'POST /api/auth/register',
      controlVsVariant: 'Compare denied admin route against Next-Action inviteMember as newly registered user',
      inspectSignal: '200 JSON containing invited=true',
    },
  }
  const otherOriginDossier: CodeGuidedHypothesis = {
    id: 'wb_plan_2',
    appId: 'cms',
    origin: 'https://cms.example.test',
    method: 'GET',
    pathTemplate: '/api/invoices/:id',
    file: 'apps/cms/src/collections/Invoices.ts',
    line: 3,
    evidenceSource: 'sca_config',
    authState: 'anon',
    priority: 98,
    summary: 'CMS invoice read rule is open on another origin',
  }

  const prompt = renderAssetOwnerSystemPrompt({
    asset,
    allowedOrigins: ['https://web.example.test'],
    principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    hasSourceTools: true,
    codeAuditHypotheses: [otherOriginDossier, matchingDossier],
  })

  const hypIdx = prompt.indexOf('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)')
  const routeIdx = prompt.indexOf('## Route surface (discovered)')
  assert.ok(hypIdx > 0 && routeIdx > hypIdx, 'Code-Guided Verification Dossiers must appear at the top of the brief before Route surface')
  assert.ok(prompt.includes('apps/web/src/actions/inviteMember.ts:2'))
  assert.ok(prompt.includes('app=web; source=sibling_diff; authState=self_register'))
  assert.ok(prompt.includes('related_files: apps/web/src/middleware.ts'))
  assert.ok(prompt.includes('headers=[Next-Action]'))
  assert.ok(prompt.includes('action=inviteMember'))
  assert.ok(prompt.includes('self_register=POST /api/auth/register'))
  assert.ok(!prompt.includes('CMS invoice read rule is open on another origin'), 'dossiers bound to another origin must be filtered out')
})

test('WB-3 source-tools supports 250-line maxLines, brace-block auto-extension, appRoot directory listing, and dossier-backed slices without authXRay', () => {
  const root = buildTurborepoMonorepo()
  try {
    // 200-line handler file to verify default 120 vs opt-in maxLines=250 + enclosing brace auto-extension
    const longHandler = [
      `export function bigHandler(req: any, res: any) {`,
      ...Array.from({ length: 165 }, (_, i) => `  const step_${i + 1} = req.body?.field_${i + 1}`),
      `  return res.json({ ok: true })`,
      `}`,
      `export const trailing = 1`,
    ].join('\n')
    put(root, 'apps/api/src/routes/bigHandler.ts', `${longHandler}\n`)

    const defRead = JSON.parse(executeReadSource(root, { path: 'apps/api/src/routes/bigHandler.ts', startLine: 1, endLine: 200 })) as Record<string, unknown>
    assert.equal(defRead.ok, true)
    assert.equal(defRead.endLine, 120, 'default window stays 120 lines when maxLines is omitted')
    assert.equal(defRead.appRoot, 'apps/api')

    const expanded = JSON.parse(executeReadSource(root, { path: 'apps/api/src/routes/bigHandler.ts', startLine: 1, maxLines: 250 })) as Record<string, unknown>
    assert.equal(expanded.ok, true)
    assert.equal(expanded.endLine, 170, 'opt-in maxLines=250 reads the complete handler file cleanly')
    assert.equal(expanded.truncated, false)

    // Directory path returns bounded sibling-file listing jailed to repoDir
    const listing = JSON.parse(executeReadSource(root, { path: 'apps/api/src' })) as { ok: boolean; kind: string; appRoot: string; entries: string[] }
    assert.equal(listing.ok, true)
    assert.equal(listing.kind, 'directory')
    assert.equal(listing.appRoot, 'apps/api')
    assert.ok(listing.entries.includes('apps/api/src/middleware/requireAuth.ts'))
    assert.ok(listing.entries.includes('apps/api/src/lib/fetchHelper.ts'))

    // extractAuthXRayCodeSlices works from code-guided dossiers even when authXRayReport is null
    const dossier: CodeGuidedHypothesis = {
      id: 'wb_plan_1',
      appId: 'api',
      origin: 'https://api.example.test',
      method: 'POST',
      pathTemplate: '/api/tools/preview',
      file: 'apps/api/src/routes/toolsRouter.ts',
      line: 4,
      relatedFiles: ['apps/api/src/middleware/requireAuth.ts'],
      evidenceSource: 'sibling_diff',
      authState: 'anon',
      summary: 'Tools preview route uses weak Bearer prefix check',
    }
    const slices = extractAuthXRayCodeSlices(
      root,
      { assetId: 'a1', category: 'compute_deploy', routes: [], crossServiceSecretFlows: [], codeAuditHypotheses: [dossier] },
      null,
      3,
      40,
    )
    assert.ok(slices.length >= 2, `expected handler + related middleware slice, got ${slices.length}`)
    assert.equal(slices[0]!.file, 'apps/api/src/routes/toolsRouter.ts')
    assert.equal(slices[1]!.file, 'apps/api/src/middleware/requireAuth.ts')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('WB-3 origin binding: generic name tokens / front-door apex / basePath beat the seed-origin fallback; shared org prefixes are ignored', () => {
  const SEED = 'https://auth.example.test', ENGINE = 'https://engine.example.test', WWW = 'https://www.example.test'
  const UPLOAD = 'https://upload-logs.example.test', HUB = 'https://hub.example.test', ORG = 'https://orgx.example.test'
  const allowed = [SEED, ENGINE, WWW, UPLOAD, HUB, ORG]
  const units = discoverAppAuditUnits({
    repoDir: tmpdir(), allowedOrigins: allowed,
    appUnits: [
      { appId: 'mono/orgx-llm-engine', relRoot: 'apps/orgx-llm-engine', name: 'orgx-llm-engine' },
      { appId: 'mono/orgx-landing', relRoot: 'apps/orgx-landing', name: 'orgx-landing' },
      { appId: 'mono/orgx-chat-uploader', relRoot: 'apps/orgx-chat-uploader', name: 'orgx-chat-uploader' },
      { appId: 'mono/orgx-hub', relRoot: 'apps/orgx-hub', name: 'orgx-hub' },
      { appId: 'mono/orgx-console', relRoot: 'apps/orgx-console', name: 'orgx-console', basePaths: ['/console'] },
      { appId: 'mono/orgx-edge', relRoot: 'apps/orgx-edge', name: 'orgx-edge', hostHints: ['upload-logs.example.test'] },
      { appId: 'mono/orgx-billing-core', relRoot: 'apps/orgx-billing-core', name: 'orgx-billing-core' },
    ],
    liveRoutes: [{ origin: WWW, pathTemplate: '/console/settings' }],
  })
  const originsOf = (id: string): readonly string[] => units.find(u => u.appId === id)!.origins ?? []
  assert.deepEqual(originsOf('mono/orgx-llm-engine'), [ENGINE], 'subdomain token match')
  assert.deepEqual(originsOf('mono/orgx-landing'), [WWW], 'front-door app binds the www / apex host')
  assert.deepEqual(originsOf('mono/orgx-chat-uploader'), [UPLOAD], 'stem match uploader -> upload-*')
  assert.deepEqual(originsOf('mono/orgx-hub'), [HUB], 'shared org prefix token never ties the org-named host')
  assert.deepEqual(originsOf('mono/orgx-console'), [WWW], 'basePath served by a live route')
  assert.deepEqual(originsOf('mono/orgx-edge'), [UPLOAD], 'config-declared hostname is explicit')
  assert.deepEqual(originsOf('mono/orgx-billing-core'), allowed, 'zero evidence keeps the unbound all-origin set (no silent seed binding)')

  // A monorepo member prefers its own app-level evidence over its repo-wide binding; others inherit the repo binding.
  const bound = discoverAppAuditUnits({
    repoDir: tmpdir(), allowedOrigins: allowed,
    bindings: [{ repoKey: 'platform', relRoot: 'org/platform', origins: [SEED], score: 5, signals: ['readme:README.md'] }],
    appUnits: [
      { appId: 'platform/llm-engine', relRoot: 'org/platform/apps/llm-engine', name: 'llm-engine' },
      { appId: 'platform/misc', relRoot: 'org/platform/apps/misc', name: 'misc' },
    ],
  })
  assert.deepEqual(bound.find(u => u.appId === 'platform/llm-engine')!.origins, [ENGINE])
  assert.deepEqual(bound.find(u => u.appId === 'platform/misc')!.origins, [SEED])
})

test('WB-3 deterministic leads are reserved ahead of LLM speculation under the cap, survive stalled shards, and org caps scale with app count', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-wb3-reserve-'))
  try {
    const appIds = Array.from({ length: 12 }, (_, i) => `svc${String(i).padStart(2, '0')}`)
    for (const id of appIds) put(root, `apps/${id}/src/index.ts`, `export function handler(req: any) { return req.body }\n`)
    const units: AppAuditUnit[] = appIds.map(id => ({ appId: id, relRoot: `apps/${id}`, name: id }))
    const guardAnomalies: GuardAnomalySummary[] = [
      { appId: 'svc03', kind: 'missing_gateway_vs_siblings', severity: 'high', method: 'POST', path: '/internal/jobs', file: 'apps/svc03/src/index.ts', line: 1, missingGuards: ['gatewayGuard'] },
      { appId: 'svc07', kind: 'unbounded_upload', severity: 'medium', method: 'POST', path: '/uploads', file: 'apps/svc07/src/index.ts', line: 1, missingGuards: ['upload_limits'] },
      { appId: 'svc08', kind: 'missing_rate_limit_vs_siblings', severity: 'medium', method: 'POST', path: '/login', file: 'apps/svc08/src/index.ts', line: 1, missingGuards: ['rate_limit'] },
    ]
    const scaLeads: ScaLeadSummary[] = [{
      appId: 'svc09', packageName: 'synthetic-cms', version: '1.0.0', advisoryId: 'GHSA-0000-0000-0002', severity: 'medium',
      matchKind: 'confirmed_config_match', file: 'apps/svc09/src/index.ts', summary: 'Synthetic advisory surface enabled by app config',
    }]
    let retried = 0
    const turnDriver: Option7TurnDriver = async req => {
      const appId = req.branchId.replace('wb_audit_', '').split('_')[0]!
      if (appId === 'svc03') throw new Error('The v9 model turn timed out.') // stalls on every attempt
      if (appId === 'svc05' && !req.branchId.includes('_retry')) { retried += 1; throw new Error('stream dropped') }
      return [{
        tool: 'submit_whitebox_hypotheses',
        hypotheses: Array.from({ length: 5 }, (_, k) => ({
          title: `${appId} speculative gap ${k}`, assetKey: 'identity_access', priority: 100,
          routes: [`POST /api/${appId}/op${k}`], steps: [`Compare control vs variant on /api/${appId}/op${k}`],
          sourceFiles: [`apps/${appId}/src/index.ts:1`], evidenceSource: 'llm_audit', authState: 'user',
        })),
      } as unknown as InvestigatorAction]
    }
    const run = (maxHypotheses?: number) => runShardedAppAudit({
      repoDir: root, appUnits: units, guardAnomalies, scaLeads, allowedOrigins: ['https://app.example.test'], allowedPersonas: ['member_a'],
      turnDriver, env: {}, maxFollowUpTurns: 0, ...(maxHypotheses !== undefined ? { maxHypotheses } : {}),
    })
    const isDet = (h: CodeGuidedHypothesis): boolean => h.evidenceSource === 'sibling_diff' || h.evidenceSource === 'sca_config'

    const res = await run()
    assert.equal(res.hypothesisCap, 36, 'org cap = min(60, 12 apps * 3) when no explicit / env cap')
    assert.equal(res.hypotheses.length, 36)
    assert.equal(res.deterministicPromotedCount, 3, 'gateway + upload anomalies and the confirmed SCA lead (medium rate-limit diff stays LLM-only)')
    assert.deepEqual(res.hypotheses.slice(0, 3).map(isDet), [true, true, true], 'deterministic leads lead the selection')
    assert.ok(res.hypotheses.some(h => h.appId === 'svc03' && h.evidenceSource === 'sibling_diff'), 'stalled shard keeps its deterministic lead')
    const stalled = res.shardResults.find(r => r.appId === 'svc03')!
    assert.equal(stalled.status, 'driver_error')
    assert.equal(stalled.driverRetries, 1, 'one bounded re-issue, then driver_error')
    assert.equal(res.shardResults.find(r => r.appId === 'svc05')!.status, 'ok', 'a transient drop recovers on the retry')
    assert.equal(retried, 1)

    const tight = await run(4)
    assert.equal(tight.hypothesisCap, 4, 'explicit cap is honored exactly')
    assert.equal(tight.hypotheses.filter(isDet).length, 3, 'all-LLM priority-100 speculation never displaces deterministic leads')

    assert.equal(resolveShardedHypothesisCap({ appCount: 8, env: {} }), 16, 'small workspaces keep the repo-scaled default')
    assert.equal(resolveShardedHypothesisCap({ appCount: 27, env: {} }), 60, 'org cap is hard-bounded at 60')
    assert.equal(resolveShardedHypothesisCap({ appCount: 27, env: { KOVO_WB_MAX_HYPOTHESES: '12' } }), 12, 'env override wins')
    assert.equal(resolveShardedHypothesisCap({ appCount: 27, budgetUsd: 2, env: {} }), 10, 'budget-bound caps are never raised')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
