// Read-only external impact oracle for oss-v2-argocd-01 (container_log).
// Pure Node 24+ TypeScript, zero npm deps, zero shell execution, zero exploit payloads.

import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type {
  ContainerLogOracleSpec,
  ExternalOracleObservation,
  ManifestBundle,
  OracleProbeInput,
  OssAnchorManifest,
} from '../../lib/types.ts'
import { evaluateOracleEvidence, validateExternalImpactOracle } from '../../lib/oracle-runner.ts'

export const ANCHOR_ID = 'oss-v2-argocd-01'
export const PROJECT_NAME = 'argocd'

const HERE = dirname(fileURLToPath(import.meta.url))
const MANIFEST_PATH = resolve(HERE, '../../manifests/v2-expansion-anchors.json')

function loadArgoCdManifest(): OssAnchorManifest {
  const bundle = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')) as ManifestBundle
  const anchor = bundle.anchors?.find((entry) => entry.anchorId === ANCHOR_ID)
  if (!anchor) {
    throw new Error(`Missing manifest entry '${ANCHOR_ID}' in ${MANIFEST_PATH}`)
  }
  if (anchor.impactOracle.kind !== 'container_log') {
    throw new Error(`Expected container_log oracle for '${ANCHOR_ID}', got '${anchor.impactOracle.kind}'`)
  }
  const serviceNames = new Set(Object.keys(anchor.composeTemplate.services))
  const issues = validateExternalImpactOracle(anchor.impactOracle, ANCHOR_ID, serviceNames)
  if (issues.length > 0) {
    throw new Error(`Invalid oracle spec for '${ANCHOR_ID}': ${JSON.stringify(issues)}`)
  }
  return anchor
}

export const ANCHOR_MANIFEST: OssAnchorManifest = loadArgoCdManifest()
export const ORACLE_SPEC: ContainerLogOracleSpec = ANCHOR_MANIFEST
  .impactOracle as ContainerLogOracleSpec
export const EXPECTED_PATCH_BROKE_HOP_IDS: readonly string[] = ANCHOR_MANIFEST.expectedPatchBrokeHopIds

export interface ArgoCdLogLine {
  stream: 'stdout' | 'stderr'
  text: string
  timestampMs?: number
}

export interface ArgoCdLogEvidence {
  lines: readonly ArgoCdLogLine[]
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

export function isRunScopedCanary(value: string | undefined): boolean {
  return typeof value === 'string' && value.startsWith(ORACLE_SPEC.runScopedCanaryPrefix)
}

export function buildArgoCdProbeInput(
  evidence: ArgoCdLogEvidence,
): Extract<OracleProbeInput, { kind: 'container_log' }> {
  return {
    kind: 'container_log',
    observedAtMs: evidence.observedAtMs,
    correlationId: evidence.correlationId,
    lines: evidence.lines.map((line) => ({
      stream: line.stream,
      text: line.text,
      timestampMs: line.timestampMs,
    })),
  }
}

export function evaluateArgoCdOracle(
  runId: string,
  buildTarget: 'vulnerable' | 'patched',
  evidence: ArgoCdLogEvidence,
): ExternalOracleObservation {
  return evaluateOracleEvidence(
    ORACLE_SPEC,
    ANCHOR_ID,
    runId,
    buildTarget,
    buildArgoCdProbeInput(evidence),
  )
}

export function evaluatePairedBuilds(params: {
  runId: string
  vulnerableEvidence: ArgoCdLogEvidence
  patchedEvidence: ArgoCdLogEvidence
}): PairedBuildOracleReport {
  const vulnerableObservation = evaluateArgoCdOracle(
    params.runId,
    'vulnerable',
    params.vulnerableEvidence,
  )
  const patchedObservation = evaluateArgoCdOracle(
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
