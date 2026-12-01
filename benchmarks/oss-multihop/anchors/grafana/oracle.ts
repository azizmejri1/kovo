// Read-only external impact oracle for oss-v2-grafana-01 (loopback_oob_collector).
// Pure Node 24+ TypeScript, zero npm deps, zero shell execution, zero exploit payloads.

import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type {
  ExternalOracleObservation,
  LoopbackOobCollectorOracleSpec,
  ManifestBundle,
  OracleProbeInput,
  OssAnchorManifest,
} from '../../lib/types.ts'
import { evaluateOracleEvidence, validateExternalImpactOracle } from '../../lib/oracle-runner.ts'
import { isLoopbackUrl } from '../../lib/safety.ts'

export const ANCHOR_ID = 'oss-v2-grafana-01'
export const PROJECT_NAME = 'grafana'

const HERE = dirname(fileURLToPath(import.meta.url))
const MANIFEST_PATH = resolve(HERE, '../../manifests/v2-expansion-anchors.json')

function loadGrafanaManifest(): OssAnchorManifest {
  const bundle = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')) as ManifestBundle
  const anchor = bundle.anchors?.find((entry) => entry.anchorId === ANCHOR_ID)
  if (!anchor) {
    throw new Error(`Missing manifest entry '${ANCHOR_ID}' in ${MANIFEST_PATH}`)
  }
  if (anchor.impactOracle.kind !== 'loopback_oob_collector') {
    throw new Error(`Expected loopback_oob_collector oracle for '${ANCHOR_ID}', got '${anchor.impactOracle.kind}'`)
  }
  const serviceNames = new Set(Object.keys(anchor.composeTemplate.services))
  const issues = validateExternalImpactOracle(anchor.impactOracle, ANCHOR_ID, serviceNames)
  if (issues.length > 0) {
    throw new Error(`Invalid oracle spec for '${ANCHOR_ID}': ${JSON.stringify(issues)}`)
  }
  return anchor
}

export const ANCHOR_MANIFEST: OssAnchorManifest = loadGrafanaManifest()
export const ORACLE_SPEC: LoopbackOobCollectorOracleSpec = ANCHOR_MANIFEST
  .impactOracle as LoopbackOobCollectorOracleSpec
export const EXPECTED_PATCH_BROKE_HOP_IDS: readonly string[] = ANCHOR_MANIFEST.expectedPatchBrokeHopIds

export interface GrafanaOobEvent {
  method: string
  path: string
  canaryToken?: string
  correlationId?: string
  receivedAtMs: number
}

export interface GrafanaOracleEvidence {
  requests: readonly GrafanaOobEvent[]
  observedAtMs: number
  correlationId?: string
}

export interface PairedBuildOracleReport {
  anchorId: string
  oracleId: string
  vulnerableObservation: ExternalOracleObservation
  patchedObservation: ExternalOracleObservation
  impactConfirmedOnVulnerable: boolean
  impactEliminatedOnPatched: boolean
  expectedPatchBrokeHopIds: readonly string[]
}

export function isRunScopedCanary(token: string | undefined): boolean {
  return typeof token === 'string' && token.startsWith(ORACLE_SPEC.runScopedCanaryPrefix)
}

export function assertLoopbackCollectorUrl(): void {
  if (!isLoopbackUrl(ORACLE_SPEC.collectorUrl)) {
    throw new Error(`Grafana OOB collectorUrl '${ORACLE_SPEC.collectorUrl}' must be strictly loopback.`)
  }
}

export function buildGrafanaProbeInput(
  evidence: GrafanaOracleEvidence,
): Extract<OracleProbeInput, { kind: 'loopback_oob_collector' }> {
  return {
    kind: 'loopback_oob_collector',
    observedAtMs: evidence.observedAtMs,
    correlationId: evidence.correlationId,
    requests: evidence.requests.map((req) => ({
      method: req.method,
      path: req.path,
      canaryToken: req.canaryToken,
      correlationId: req.correlationId,
      receivedAtMs: req.receivedAtMs,
    })),
  }
}

export function evaluateGrafanaOracle(
  runId: string,
  buildTarget: 'vulnerable' | 'patched',
  evidence: GrafanaOracleEvidence,
): ExternalOracleObservation {
  assertLoopbackCollectorUrl()
  return evaluateOracleEvidence(
    ORACLE_SPEC,
    ANCHOR_ID,
    runId,
    buildTarget,
    buildGrafanaProbeInput(evidence),
  )
}

export function evaluatePairedBuilds(params: {
  runId: string
  vulnerableEvidence: GrafanaOracleEvidence
  patchedEvidence: GrafanaOracleEvidence
}): PairedBuildOracleReport {
  const vulnerableObservation = evaluateGrafanaOracle(
    params.runId,
    'vulnerable',
    params.vulnerableEvidence,
  )
  const patchedObservation = evaluateGrafanaOracle(
    params.runId,
    'patched',
    params.patchedEvidence,
  )
  return {
    anchorId: ANCHOR_ID,
    oracleId: ORACLE_SPEC.oracleId,
    vulnerableObservation,
    patchedObservation,
    impactConfirmedOnVulnerable: vulnerableObservation.observed === true,
    impactEliminatedOnPatched: patchedObservation.observed === false,
    expectedPatchBrokeHopIds: EXPECTED_PATCH_BROKE_HOP_IDS,
  }
}
