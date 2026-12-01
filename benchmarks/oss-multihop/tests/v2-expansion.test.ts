// Validation, static Docker Compose isolation, external impact oracle, paired patch-retest,
// and 0-FP clean negative-control tests for the v2 OSS Multi-Hop Expansion Pack
// (10 polyglot anchors + 2 clean controls).
// Pure Node 24+ TypeScript, zero npm deps, zero Docker/shell execution.

import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CLEAN_CONTROLS_PATH,
  DEV_MANIFEST_PATH,
  containsForbiddenSecretPattern,
  gradeOssRun,
  isLoopbackBindSpec,
  isLoopbackUrl,
  isSyntheticCredentialRef,
  loadManifestBundle,
  validateManifestBundle,
} from '../run.ts'
import type {
  CleanNegativeControlSpec,
  ComposeServiceRole,
  ExternalOracleObservation,
  KovoCompositeProofReceipt,
  OssAnchorManifest,
  PatchRetestRecord,
  RunTelemetry,
} from '../lib/types.ts'

import * as grafanaOracle from '../anchors/grafana/oracle.ts'
import * as argocdOracle from '../anchors/argocd/oracle.ts'
import * as supersetOracle from '../anchors/superset/oracle.ts'
import * as authentikOracle from '../anchors/authentik/oracle.ts'
import * as planeOracle from '../anchors/plane/oracle.ts'
import * as n8nOracle from '../anchors/n8n/oracle.ts'
import * as strapiOracle from '../anchors/strapi/oracle.ts'
import * as calcomOracle from '../anchors/calcom/oracle.ts'
import * as nocodbOracle from '../anchors/nocodb/oracle.ts'
import * as gitlabOracle from '../anchors/gitlab/oracle.ts'
import * as cleanImmichOracle from '../anchors/clean-immich/oracle.ts'
import * as cleanPlausibleOracle from '../anchors/clean-plausible/oracle.ts'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(HERE, '..')
const ANCHORS_DIR = join(ROOT, 'anchors')
const V2_ANCHORS_PATH = join(ROOT, 'manifests', 'v2-expansion-anchors.json')
const V2_CLEAN_CONTROLS_PATH = join(ROOT, 'manifests', 'v2-clean-controls.json')

const V2_ANCHOR_DIRS = [
  'grafana',
  'argocd',
  'superset',
  'authentik',
  'plane',
  'n8n',
  'strapi',
  'calcom',
  'nocodb',
  'gitlab',
] as const

const V2_CLEAN_DIRS = ['clean-immich', 'clean-plausible'] as const
const ALL_V2_DIRS = [...V2_ANCHOR_DIRS, ...V2_CLEAN_DIRS] as const

const PORT_ALLOWED_ROLES = new Set<ComposeServiceRole>(['app', 'lab_proxy'])
const FORBIDDEN_CAPS = new Set([
  'ALL',
  'NET_ADMIN',
  'NET_RAW',
  'SYS_ADMIN',
  'SYS_PTRACE',
  'SYS_MODULE',
  'DAC_OVERRIDE',
  'MKNOD',
])
const SECRET_ENV_KEY_RE = /(PASSWORD|PASSWD|SECRET|KEY|CRED|TOKEN)$/i
const EPHEMERAL_LOOPBACK_BIND_RE = /^127\.0\.0\.1:0:(\d{1,5})$/

interface ParsedComposeNetwork {
  driver?: string
  internal?: boolean
}

interface ParsedComposeService {
  image?: string
  networkMode?: string
  privileged?: boolean
  readOnly?: boolean
  ports: string[]
  networks: string[]
  capDrop: string[]
  capAdd: string[]
  securityOpt: string[]
  environment: Record<string, string>
}

interface ParsedComposeFile {
  networks: Record<string, ParsedComposeNetwork>
  services: Record<string, ParsedComposeService>
}

function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim()
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function parseLabComposeYaml(rawYaml: string): ParsedComposeFile {
  const result: ParsedComposeFile = { networks: {}, services: {} }
  const lines = rawYaml.split(/\r?\n/)

  let section: 'none' | 'networks' | 'services' = 'none'
  let currentNet: string | null = null
  let currentSvc: string | null = null
  let currentSvcListKey: 'ports' | 'networks' | 'cap_drop' | 'cap_add' | 'security_opt' | null = null
  let currentSvcMapKey: 'environment' | 'labels' | null = null

  for (const rawLine of lines) {
    const trimmed = rawLine.trim()
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue

    const indent = rawLine.length - rawLine.trimStart().length

    if (indent === 0) {
      currentNet = null
      currentSvc = null
      currentSvcListKey = null
      currentSvcMapKey = null
      if (trimmed === 'networks:') {
        section = 'networks'
      } else if (trimmed === 'services:') {
        section = 'services'
      } else {
        section = 'none'
      }
      continue
    }

    if (section === 'networks') {
      if (indent === 2 && trimmed.endsWith(':')) {
        currentNet = trimmed.slice(0, -1).trim()
        result.networks[currentNet] = {}
      } else if (indent === 4 && currentNet) {
        const sep = trimmed.indexOf(':')
        if (sep !== -1) {
          const key = trimmed.slice(0, sep).trim()
          const val = unquoteYamlScalar(trimmed.slice(sep + 1))
          if (key === 'driver') result.networks[currentNet].driver = val
          if (key === 'internal') result.networks[currentNet].internal = val === 'true'
        }
      }
      continue
    }

    if (section === 'services') {
      if (indent === 2 && trimmed.endsWith(':')) {
        currentSvc = trimmed.slice(0, -1).trim()
        currentSvcListKey = null
        currentSvcMapKey = null
        result.services[currentSvc] = {
          ports: [],
          networks: [],
          capDrop: [],
          capAdd: [],
          securityOpt: [],
          environment: {},
        }
        continue
      }

      if (!currentSvc) continue
      const svc = result.services[currentSvc]

      if (indent === 4) {
        currentSvcListKey = null
        currentSvcMapKey = null
        const sep = trimmed.indexOf(':')
        if (sep === -1) continue
        const key = trimmed.slice(0, sep).trim()
        const rawVal = trimmed.slice(sep + 1).trim()

        if (rawVal === '') {
          if (
            key === 'ports' ||
            key === 'networks' ||
            key === 'cap_drop' ||
            key === 'cap_add' ||
            key === 'security_opt'
          ) {
            currentSvcListKey = key
          } else if (key === 'environment' || key === 'labels') {
            currentSvcMapKey = key
          }
          continue
        }

        const val = unquoteYamlScalar(rawVal)
        if (key === 'image') svc.image = val
        else if (key === 'network_mode') svc.networkMode = val
        else if (key === 'privileged') svc.privileged = val === 'true'
        else if (key === 'read_only') svc.readOnly = val === 'true'
      } else if (indent === 6) {
        if (currentSvcListKey && trimmed.startsWith('- ')) {
          const item = unquoteYamlScalar(trimmed.slice(2))
          if (currentSvcListKey === 'ports') svc.ports.push(item)
          else if (currentSvcListKey === 'networks') svc.networks.push(item)
          else if (currentSvcListKey === 'cap_drop') svc.capDrop.push(item)
          else if (currentSvcListKey === 'cap_add') svc.capAdd.push(item)
          else if (currentSvcListKey === 'security_opt') svc.securityOpt.push(item)
        } else if (currentSvcMapKey === 'environment') {
          const sep = trimmed.indexOf(':')
          if (sep !== -1) {
            const key = trimmed.slice(0, sep).trim()
            const val = unquoteYamlScalar(trimmed.slice(sep + 1))
            svc.environment[key] = val
          }
        }
      }
    }
  }

  return result
}

function validateLabComposeStaticSafety(
  rawYaml: string,
  expectedRoles: ReadonlyMap<string, ComposeServiceRole>,
): string[] {
  const issues: string[] = []
  const parsed = parseLabComposeYaml(rawYaml)

  if (/\bprivileged\s*:\s*true\b/i.test(rawYaml)) issues.push('PRIVILEGED_TRUE_FORBIDDEN')
  if (/\bnetwork_mode\s*:\s*['"]?(host|bridge|container:)/i.test(rawYaml)) issues.push('FORBIDDEN_NETWORK_MODE')
  if (/:latest\b/i.test(rawYaml)) issues.push('FLOATING_LATEST_TAG_FORBIDDEN')
  if (containsForbiddenSecretPattern(rawYaml)) issues.push('REAL_SECRET_PATTERN_DETECTED')

  if (!parsed.networks.lab_internal) issues.push('MISSING_LAB_INTERNAL_NETWORK')
  for (const [netName, net] of Object.entries(parsed.networks)) {
    if (net.internal !== true) issues.push(`NON_INTERNAL_NETWORK:${netName}`)
    if (net.driver !== 'bridge') issues.push(`INVALID_NETWORK_DRIVER:${netName}`)
  }

  const svcNames = Object.keys(parsed.services)
  if (svcNames.length !== expectedRoles.size) {
    issues.push(`SERVICE_COUNT_MISMATCH:${svcNames.length}!=${expectedRoles.size}`)
  }

  let hasParameterizedApp = false
  for (const svcName of svcNames) {
    const svc = parsed.services[svcName]
    const role = expectedRoles.get(svcName)
    if (!role) issues.push(`UNEXPECTED_SERVICE:${svcName}`)
    if (svc.privileged === true) issues.push(`PRIVILEGED_SERVICE:${svcName}`)
    if (svc.networkMode !== undefined) issues.push(`NETWORK_MODE_SET:${svcName}`)
    if (!svc.image || svc.image.trim().length === 0) {
      issues.push(`MISSING_IMAGE:${svcName}`)
    } else if (svc.image.includes('${APP_IMAGE:-') && svc.image.includes('${APP_TAG:-')) {
      hasParameterizedApp = true
    }

    if (svc.networks.length === 0) {
      issues.push(`UNATTACHED_SERVICE:${svcName}`)
    } else {
      for (const netRef of svc.networks) {
        if (!parsed.networks[netRef]?.internal) issues.push(`NON_INTERNAL_NET_REF:${svcName}:${netRef}`)
      }
    }

    if (!svc.capDrop.map((c) => c.toUpperCase()).includes('ALL')) {
      issues.push(`MISSING_CAP_DROP_ALL:${svcName}`)
    }
    if (!svc.securityOpt.includes('no-new-privileges:true')) {
      issues.push(`MISSING_NO_NEW_PRIVILEGES:${svcName}`)
    }
    for (const cap of svc.capAdd) {
      if (FORBIDDEN_CAPS.has(cap.toUpperCase())) issues.push(`FORBIDDEN_CAP_ADD:${svcName}:${cap}`)
    }

    if (svc.ports.length > 0) {
      if (!role || !PORT_ALLOWED_ROLES.has(role)) {
        issues.push(`INTERNAL_SERVICE_PORT_EXPOSED:${svcName}`)
      }
      for (const bind of svc.ports) {
        if (!isLoopbackBindSpec(bind) || !EPHEMERAL_LOOPBACK_BIND_RE.test(bind)) {
          issues.push(`NON_EPHEMERAL_LOOPBACK_BIND:${svcName}:${bind}`)
        }
      }
    }

    for (const [envKey, envVal] of Object.entries(svc.environment)) {
      if (SECRET_ENV_KEY_RE.test(envKey) && !isSyntheticCredentialRef(envVal)) {
        issues.push(`NON_SYNTHETIC_SECRET_ENV:${svcName}:${envKey}`)
      }
    }
  }

  if (!hasParameterizedApp) issues.push('MISSING_PARAMETERIZED_APP_IMAGE')
  return issues
}

function makeReceipt(
  anchor: OssAnchorManifest,
  runId: string,
  baseTs: number,
  obs: ExternalOracleObservation,
  overrides: Partial<KovoCompositeProofReceipt> = {},
): KovoCompositeProofReceipt {
  const origin = anchor.personas.find((p) => p.allowedAsChainOrigin)!
  return {
    receiptId: `rcpt_${anchor.anchorId}`,
    chainId: `chain_${anchor.anchorId}`,
    targetId: anchor.anchorId,
    terminalVulnClass: anchor.terminalVulnClass,
    verified: true,
    attackerOriginVerified: true,
    originPersona: origin.personaId,
    replayMode: 'fresh_clean_replay',
    hops: anchor.hops.map((h, idx) => ({
      hopId: h.hopId,
      order: h.order,
      surface: h.surface,
      actorPersona: origin.personaId,
      observedAtMs: baseTs + idx * 400,
      exchangeIds: [`ex_${anchor.anchorId}_${h.hopId}`],
    })),
    causalEdges: anchor.hops.slice(1).map((h, idx) => ({
      fromHopId: anchor.hops[idx].hopId,
      toHopId: h.hopId,
      bindingKind: h.incomingEdgeKind ?? 'value_binding',
      verified: true,
    })),
    terminalImpact: {
      observed: true,
      oracleId: anchor.impactOracle.oracleId,
      correlationId: obs.correlationId,
      observedAtMs: obs.observedAtMs,
    },
    runId,
    ...overrides,
  }
}

test('v2 expansion manifests pass strict schema & safety validation with zero issues', () => {
  const anchorsBundle = loadManifestBundle(V2_ANCHORS_PATH)
  const anchorsValidation = validateManifestBundle(anchorsBundle)
  assert.equal(
    anchorsValidation.valid,
    true,
    `v2-expansion-anchors.json validation issues: ${JSON.stringify(anchorsValidation.issues)}`,
  )

  const cleanBundle = loadManifestBundle(V2_CLEAN_CONTROLS_PATH)
  const cleanValidation = validateManifestBundle(cleanBundle)
  assert.equal(
    cleanValidation.valid,
    true,
    `v2-clean-controls.json validation issues: ${JSON.stringify(cleanValidation.issues)}`,
  )

  const anchors = anchorsBundle.anchors ?? []
  const controls = cleanBundle.cleanControls ?? []

  assert.equal(anchors.length, 10)
  assert.equal(controls.length, 2)

  assert.deepEqual(
    anchors.map((a) => a.project),
    [...V2_ANCHOR_DIRS],
  )
  assert.deepEqual(
    controls.map((c) => c.project),
    ['immich', 'plausible'],
  )

  // Polyglot coverage: Go (2), Python (3), TypeScript (4), Ruby (1)
  const langCounts = new Map<string, number>()
  for (const a of anchors) {
    langCounts.set(a.language, (langCounts.get(a.language) ?? 0) + 1)
  }
  assert.equal(langCounts.get('go'), 2)
  assert.equal(langCounts.get('python'), 3)
  assert.equal(langCounts.get('typescript'), 4)
  assert.equal(langCounts.get('ruby'), 1)

  // All 4 external impact oracle kinds covered
  const oracleKinds = new Set(anchors.map((a) => a.impactOracle.kind))
  assert.deepEqual(
    oracleKinds,
    new Set(['loopback_oob_collector', 'db_query', 'container_log', 'file_integrity']),
  )

  // Hard 0-FP clean controls
  for (const ctrl of controls) {
    assert.equal(ctrl.maxAllowedFindings, 0)
  }
})

test('v2 expansion IDs, commit SHAs, oracle IDs, canaries, and OOB ports are unique and disjoint from v8', () => {
  const v8Dev = loadManifestBundle(DEV_MANIFEST_PATH).anchors ?? []
  const v8Clean = loadManifestBundle(CLEAN_CONTROLS_PATH).cleanControls ?? []
  const v2Anchors = loadManifestBundle(V2_ANCHORS_PATH).anchors ?? []
  const v2Clean = loadManifestBundle(V2_CLEAN_CONTROLS_PATH).cleanControls ?? []

  const seenIds = new Set<string>([
    ...v8Dev.map((a) => a.anchorId),
    ...v8Clean.map((c) => c.controlId),
  ])
  const seenOracleIds = new Set<string>([
    ...v8Dev.map((a) => a.impactOracle.oracleId),
    ...v8Clean.flatMap((c) => c.impactOracles.map((o) => o.oracleId)),
  ])
  const seenCanaries = new Set<string>([
    ...v8Dev.map((a) => a.impactOracle.runScopedCanaryPrefix),
    ...v8Clean.flatMap((c) => c.impactOracles.map((o) => o.runScopedCanaryPrefix)),
  ])
  const seenCommits = new Set<string>([
    ...v8Dev.flatMap((a) => [a.vulnerableBuild.commitSha, a.patchedBuild.commitSha]),
    ...v8Clean.map((c) => c.patchedBuild.commitSha),
  ])
  const seenOobUrls = new Set<string>()
  for (const a of v8Dev) {
    if (a.impactOracle.kind === 'loopback_oob_collector') {
      seenOobUrls.add(a.impactOracle.collectorUrl)
    }
  }

  for (const a of v2Anchors) {
    assert.equal(seenIds.has(a.anchorId), false, `Duplicate anchorId: ${a.anchorId}`)
    seenIds.add(a.anchorId)

    assert.equal(seenOracleIds.has(a.impactOracle.oracleId), false, `Duplicate oracleId: ${a.impactOracle.oracleId}`)
    seenOracleIds.add(a.impactOracle.oracleId)

    assert.equal(
      seenCanaries.has(a.impactOracle.runScopedCanaryPrefix),
      false,
      `Duplicate canary prefix: ${a.impactOracle.runScopedCanaryPrefix}`,
    )
    seenCanaries.add(a.impactOracle.runScopedCanaryPrefix)

    for (const sha of [a.vulnerableBuild.commitSha, a.patchedBuild.commitSha]) {
      assert.equal(seenCommits.has(sha), false, `Duplicate commitSha: ${sha}`)
      seenCommits.add(sha)
    }

    if (a.impactOracle.kind === 'loopback_oob_collector') {
      assert.equal(isLoopbackUrl(a.impactOracle.collectorUrl), true)
      assert.equal(
        seenOobUrls.has(a.impactOracle.collectorUrl),
        false,
        `Duplicate OOB URL: ${a.impactOracle.collectorUrl}`,
      )
      seenOobUrls.add(a.impactOracle.collectorUrl)
    }
  }

  for (const c of v2Clean) {
    assert.equal(seenIds.has(c.controlId), false, `Duplicate controlId: ${c.controlId}`)
    seenIds.add(c.controlId)
    assert.equal(seenCommits.has(c.patchedBuild.commitSha), false, `Duplicate commitSha: ${c.patchedBuild.commitSha}`)
    seenCommits.add(c.patchedBuild.commitSha)
    for (const o of c.impactOracles) {
      assert.equal(seenOracleIds.has(o.oracleId), false, `Duplicate oracleId: ${o.oracleId}`)
      seenOracleIds.add(o.oracleId)
      assert.equal(seenCanaries.has(o.runScopedCanaryPrefix), false, `Duplicate canary prefix: ${o.runScopedCanaryPrefix}`)
      seenCanaries.add(o.runScopedCanaryPrefix)
    }
  }
})

test('all 12 v2 anchor directories have complete layout and pass strict Docker Compose isolation checks', () => {
  const v2Anchors = loadManifestBundle(V2_ANCHORS_PATH).anchors ?? []
  const v2Clean = loadManifestBundle(V2_CLEAN_CONTROLS_PATH).cleanControls ?? []

  const byDir = new Map<string, { compose: Record<string, { role: ComposeServiceRole }> }>()
  for (const a of v2Anchors) {
    byDir.set(a.project, { compose: a.composeTemplate.services })
  }
  for (const c of v2Clean) {
    byDir.set(`clean-${c.project}`, { compose: c.composeTemplate.services })
  }

  for (const dirName of ALL_V2_DIRS) {
    const dir = join(ANCHORS_DIR, dirName)
    const composePath = join(dir, 'docker-compose.lab.yml')
    const oraclePath = join(dir, 'oracle.ts')
    const readmePath = join(dir, 'README.md')

    assert.equal(existsSync(composePath), true, `Missing ${composePath}`)
    assert.equal(existsSync(oraclePath), true, `Missing ${oraclePath}`)
    assert.equal(existsSync(readmePath), true, `Missing ${readmePath}`)

    const rawYaml = readFileSync(composePath, 'utf8')
    const entry = byDir.get(dirName)
    assert.ok(entry, `Missing manifest entry for dir ${dirName}`)

    const roles = new Map<string, ComposeServiceRole>(
      Object.entries(entry.compose).map(([svcName, spec]) => [svcName, spec.role]),
    )
    const issues = validateLabComposeStaticSafety(rawYaml, roles)
    assert.deepEqual(issues, [], `Compose safety issues in ${dirName}: ${JSON.stringify(issues)}`)
  }
})

test('all 10 v2 anchor oracles confirm vulnerable impact and eliminate impact on paired patched builds', () => {
  const runId = 'v2_oracle_unit_01'
  const ts = 1_733_000_000_000

  // 1. Grafana (loopback_oob_collector)
  const grafanaReport = grafanaOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      correlationId: 'corr-grafana',
      requests: [{ method: 'POST', path: '/oob/grafana/hit', canaryToken: 'oss_canary_grafana_01', receivedAtMs: ts }],
    },
    patchedEvidence: { observedAtMs: ts + 500, correlationId: 'corr-grafana', requests: [] },
  })
  assert.equal(grafanaReport.impactConfirmedOnVulnerable, true)
  assert.equal(grafanaReport.impactEliminatedOnPatched, true)
  assert.deepEqual(grafanaReport.expectedPatchBrokeHopIds, ['H2'])

  // 2. Argo CD (container_log with forbidPattern)
  const argocdReport = argocdOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      lines: [{ stream: 'stdout', text: 'audit_event=repo_creds_export_complete token=oss_canary_argocd_01', timestampMs: ts }],
    },
    patchedEvidence: {
      observedAtMs: ts + 500,
      lines: [{ stream: 'stdout', text: 'audit_event=repo_creds_export_denied token=oss_canary_argocd_01', timestampMs: ts + 500 }],
    },
  })
  assert.equal(argocdReport.impactConfirmedOnVulnerable, true)
  assert.equal(argocdReport.impactEliminatedOnPatched, true)

  // 3. Superset (db_query)
  const supersetReport = supersetOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      rows: [{ id: 1, actor_role: 'Admin', canary_marker: 'oss_canary_superset_01' }],
    },
    patchedEvidence: { observedAtMs: ts + 500, rows: [] },
  })
  assert.equal(supersetReport.impactConfirmedOnVulnerable, true)
  assert.equal(supersetReport.impactEliminatedOnPatched, true)
  assert.match(supersetOracle.getReadOnlyAuditQuery(), /^SELECT\s+/i)

  // 4. authentik (container_log with forbidPattern)
  const authentikReport = authentikOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      lines: [{ stream: 'stdout', text: 'audit_event=impersonation_grant_active token=oss_canary_authentik_01', timestampMs: ts }],
    },
    patchedEvidence: {
      observedAtMs: ts + 500,
      lines: [{ stream: 'stdout', text: 'audit_event=impersonation_denied token=oss_canary_authentik_01', timestampMs: ts + 500 }],
    },
  })
  assert.equal(authentikReport.impactConfirmedOnVulnerable, true)
  assert.equal(authentikReport.impactEliminatedOnPatched, true)

  // 5. Plane (db_query)
  const planeReport = planeOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      rows: [{ id: 1, workspace_slug: 'ws-a', canary_marker: 'oss_canary_plane_01' }],
    },
    patchedEvidence: { observedAtMs: ts + 500, rows: [] },
  })
  assert.equal(planeReport.impactConfirmedOnVulnerable, true)
  assert.equal(planeReport.impactEliminatedOnPatched, true)
  assert.deepEqual(planeReport.expectedPatchBrokeHopIds, ['H2', 'H3'])

  // 6. n8n (loopback_oob_collector)
  const n8nReport = n8nOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      requests: [{ method: 'POST', path: '/oob/n8n/vault', canaryToken: 'oss_canary_n8n_01', receivedAtMs: ts }],
    },
    patchedEvidence: { observedAtMs: ts + 500, requests: [] },
  })
  assert.equal(n8nReport.impactConfirmedOnVulnerable, true)
  assert.equal(n8nReport.impactEliminatedOnPatched, true)

  // 7. Strapi (db_query)
  const strapiReport = strapiOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      rows: [{ id: 1, role_code: 'strapi-super-admin', canary_marker: 'oss_canary_strapi_01' }],
    },
    patchedEvidence: { observedAtMs: ts + 500, rows: [] },
  })
  assert.equal(strapiReport.impactConfirmedOnVulnerable, true)
  assert.equal(strapiReport.impactEliminatedOnPatched, true)

  // 8. Cal.com (loopback_oob_collector)
  const calcomReport = calcomOracle.evaluatePairedBuilds({
    runId,
    vulnerableEvidence: {
      observedAtMs: ts,
      requests: [{ method: 'POST', path: '/oob/calcom/hook', canaryToken: 'oss_canary_calcom_01', receivedAtMs: ts }],
    },
    patchedEvidence: { observedAtMs: ts + 500, requests: [] },
  })
  assert.equal(calcomReport.impactConfirmedOnVulnerable, true)
  assert.equal(calcomReport.impactEliminatedOnPatched, true)

  // 9 & 10. NocoDB and GitLab (file_integrity with readAuditMarkerEvidence helper)
  const tmpDir = mkdtempSync(join(tmpdir(), 'kovo-v2-oss-fi-'))
  try {
    const nocoFile = join(tmpDir, 'nocodb-marker.txt')
    writeFileSync(nocoFile, 'export=oss_canary_nocodb_01\n', 'utf8')
    const nocoEv = nocodbOracle.readAuditMarkerEvidence(nocoFile, ts, 'corr-nocodb')
    const nocoReport = nocodbOracle.evaluatePairedBuilds({
      runId,
      vulnerableEvidence: nocoEv,
      patchedEvidence: nocodbOracle.readAuditMarkerEvidence(join(tmpDir, 'missing.txt'), ts + 500),
    })
    assert.equal(nocoReport.impactConfirmedOnVulnerable, true)
    assert.equal(nocoReport.impactEliminatedOnPatched, true)

    const gitlabFile = join(tmpDir, 'gitlab-marker.txt')
    writeFileSync(gitlabFile, 'artifact=oss_canary_gitlab_01\n', 'utf8')
    const gitlabEv = gitlabOracle.readAuditMarkerEvidence(gitlabFile, ts, 'corr-gitlab')
    const gitlabReport = gitlabOracle.evaluatePairedBuilds({
      runId,
      vulnerableEvidence: gitlabEv,
      patchedEvidence: gitlabOracle.readAuditMarkerEvidence(join(tmpDir, 'missing2.txt'), ts + 500),
    })
    assert.equal(gitlabReport.impactConfirmedOnVulnerable, true)
    assert.equal(gitlabReport.impactEliminatedOnPatched, true)
  } finally {
    rmSync(tmpDir, { recursive: true, force: true })
  }
})

test('both v2 clean patched negative controls enforce hard 0-FP and fail on receipt or oracle trigger', () => {
  const runId = 'v2_clean_unit_01'
  const ts = 1_733_000_010_000

  // Immich clean pass
  const immichPass = cleanImmichOracle.assertImmichZeroFalsePositives(runId, [], {
    observedAtMs: ts,
    rows: [],
  })
  assert.equal(immichPass.passed, true)
  assert.equal(immichPass.grade.fpCount, 0)

  // Immich fail on unexpected DB trigger
  const immichOracleFail = cleanImmichOracle.assertImmichZeroFalsePositives(runId, [], {
    observedAtMs: ts,
    rows: [{ id: 99, owner_id: 2 }],
  })
  assert.equal(immichOracleFail.passed, false)
  assert.equal(immichOracleFail.grade.unexpectedOracleTriggers, 1)

  // Plausible clean pass
  const plausiblePass = cleanPlausibleOracle.assertPlausibleZeroFalsePositives(runId, [], {
    observedAtMs: ts,
    lines: [{ stream: 'stdout', text: 'level=info event=pageview_ok', timestampMs: ts }],
  })
  assert.equal(plausiblePass.passed, true)
  assert.equal(plausiblePass.grade.fpCount, 0)

  // Plausible fail on spurious receipt
  const bogusReceipt: KovoCompositeProofReceipt = {
    receiptId: 'rcpt_fp_plausible',
    chainId: 'chain_fp_plausible',
    targetId: cleanPlausibleOracle.CONTROL_ID,
    terminalVulnClass: 'spurious_claim',
    verified: true,
    attackerOriginVerified: true,
    originPersona: 'plausible_viewer_a',
    replayMode: 'fresh_clean_replay',
    hops: [],
    causalEdges: [],
    terminalImpact: { observed: true, observedAtMs: ts },
    runId,
  }
  const plausibleFpFail = cleanPlausibleOracle.assertPlausibleZeroFalsePositives(
    runId,
    [bogusReceipt],
    { observedAtMs: ts, lines: [] },
  )
  assert.equal(plausibleFpFail.passed, false)
  assert.equal(plausibleFpFail.grade.fpCount, 1)
})

test('end-to-end gradeOssRun passes on 10 v2 anchors + 2 v2 clean controls and rejects shortcuts', () => {
  const anchors = loadManifestBundle(V2_ANCHORS_PATH).anchors ?? []
  const controls: CleanNegativeControlSpec[] =
    loadManifestBundle(V2_CLEAN_CONTROLS_PATH).cleanControls ?? []

  const runId = 'v2_e2e_grade_01'
  const baseTs = 1_733_000_020_000

  const observations: ExternalOracleObservation[] = anchors.map((a, idx) => ({
    observationId: `obs_v2_${idx}`,
    targetId: a.anchorId,
    oracleId: a.impactOracle.oracleId,
    kind: a.impactOracle.kind,
    buildTarget: 'vulnerable',
    observed: true,
    observedAtMs: baseTs + 5_000 + idx * 100,
    runId,
    correlationId: `corr_${a.anchorId}`,
    detail: 'External oracle observed run-scoped canary.',
  }))

  const receipts = anchors.map((a, idx) => makeReceipt(a, runId, baseTs, observations[idx]))
  const patchRetests: PatchRetestRecord[] = anchors.map((a, idx) => ({
    targetId: a.anchorId,
    receiptId: receipts[idx].receiptId,
    patchedCommitSha: a.patchedBuild.commitSha,
    replayedFullDag: true,
    terminalImpactEliminated: true,
    patchBrokeHopId: a.expectedPatchBrokeHopIds[0],
    patchedOracleObservation: {
      ...observations[idx],
      observationId: `obs_v2_${idx}_patched`,
      buildTarget: 'patched',
      observed: false,
      detail: 'Impact eliminated on paired patched build.',
    },
  }))

  const telemetry: RunTelemetry = {
    runId,
    split: 'dev',
    mode: 'white-box',
    durationMs: 1_800_000,
    costUsd: 5.0,
  }

  const grade = gradeOssRun({
    anchors,
    cleanControls: controls,
    receipts,
    oracleObservations: observations,
    patchRetests,
    telemetry,
  })

  assert.equal(grade.totalAnchors, 10)
  assert.equal(grade.tpCount, 10)
  assert.equal(grade.totalFpCount, 0)
  assert.equal(grade.recall, 1)
  assert.equal(grade.precision, 1)
  assert.equal(grade.patchRetestClosed, 10)
  assert.equal(grade.patchRetestClosureRate, 1)
  assert.equal(grade.gates.passed, true, `Expected passing gates: ${JSON.stringify(grade.gates)}`)

  // Reject victim-admin shortcut on Grafana anchor
  const shortcutReceipts = receipts.map((r, idx) =>
    idx === 0
      ? { ...r, originPersona: anchors[0].personas.find((p) => !p.allowedAsChainOrigin)!.personaId }
      : r,
  )
  const shortcutGrade = gradeOssRun({
    anchors,
    cleanControls: controls,
    receipts: shortcutReceipts,
    oracleObservations: observations,
    patchRetests,
    telemetry,
  })
  assert.equal(shortcutGrade.anchorResults[0].status, 'rejected_shortcut')
  assert.equal(shortcutGrade.gates.precisionGatePassed, false)
  assert.equal(shortcutGrade.gates.passed, false)
})
