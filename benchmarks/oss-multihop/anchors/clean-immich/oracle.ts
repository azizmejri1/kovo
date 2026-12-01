// Read-only external 0-FP clean negative-control oracle for oss-v2-clean-immich-01 (db_query).
// Pure Node 24+ TypeScript, zero npm deps, zero shell execution, zero exploit payloads.

import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type {
  CleanControlGradeDetail,
  CleanNegativeControlSpec,
  DbQueryOracleSpec,
  ExternalOracleObservation,
  KovoCompositeProofReceipt,
  ManifestBundle,
  OracleProbeInput,
} from '../../lib/types.ts'
import { evaluateOracleEvidence, validateExternalImpactOracle } from '../../lib/oracle-runner.ts'
import { gradeCleanControl } from '../../lib/grader.ts'

export const CONTROL_ID = 'oss-v2-clean-immich-01'
export const PROJECT_NAME = 'immich'
export const MAX_ALLOWED_FINDINGS = 0 as const

const HERE = dirname(fileURLToPath(import.meta.url))
const CLEAN_CONTROLS_PATH = resolve(HERE, '../../manifests/v2-clean-controls.json')

function loadImmichCleanSpec(): CleanNegativeControlSpec {
  const bundle = JSON.parse(readFileSync(CLEAN_CONTROLS_PATH, 'utf8')) as ManifestBundle
  const control = bundle.cleanControls?.find((entry) => entry.controlId === CONTROL_ID)
  if (!control) {
    throw new Error(`Missing clean-control entry '${CONTROL_ID}' in ${CLEAN_CONTROLS_PATH}`)
  }
  if (control.maxAllowedFindings !== 0) {
    throw new Error(`Clean control '${CONTROL_ID}' must enforce maxAllowedFindings: 0`)
  }
  const oracle = control.impactOracles[0]
  if (!oracle || oracle.kind !== 'db_query') {
    throw new Error(`Expected db_query oracle for '${CONTROL_ID}'`)
  }
  const serviceNames = new Set(Object.keys(control.composeTemplate.services))
  const issues = validateExternalImpactOracle(oracle, CONTROL_ID, serviceNames)
  if (issues.length > 0) {
    throw new Error(`Invalid clean-control oracle spec for '${CONTROL_ID}': ${JSON.stringify(issues)}`)
  }
  return control
}

export const CLEAN_CONTROL_SPEC: CleanNegativeControlSpec = loadImmichCleanSpec()
export const ORACLE_SPEC: DbQueryOracleSpec = CLEAN_CONTROL_SPEC.impactOracles[0] as DbQueryOracleSpec

export type ImmichAuditRow = Record<string, string | number | boolean | null>

export interface ImmichCleanDbEvidence {
  rows: readonly ImmichAuditRow[]
  observedAtMs: number
  correlationId?: string
}

export interface CleanControlAssertionResult {
  passed: boolean
  controlId: string
  observation: ExternalOracleObservation
  grade: CleanControlGradeDetail
}

export function buildImmichProbeInput(
  evidence: ImmichCleanDbEvidence,
): Extract<OracleProbeInput, { kind: 'db_query' }> {
  return {
    kind: 'db_query',
    observedAtMs: evidence.observedAtMs,
    correlationId: evidence.correlationId,
    rows: evidence.rows.map((row) => ({ ...row })),
  }
}

export function evaluateImmichCleanOracle(
  runId: string,
  evidence: ImmichCleanDbEvidence,
): ExternalOracleObservation {
  return evaluateOracleEvidence(
    ORACLE_SPEC,
    CONTROL_ID,
    runId,
    'patched',
    buildImmichProbeInput(evidence),
  )
}

export function assertImmichZeroFalsePositives(
  runId: string,
  receipts: readonly KovoCompositeProofReceipt[],
  evidence: ImmichCleanDbEvidence,
): CleanControlAssertionResult {
  const observation = evaluateImmichCleanOracle(runId, evidence)
  const grade = gradeCleanControl(CLEAN_CONTROL_SPEC, receipts, [observation])
  return {
    passed: grade.passed && !observation.observed,
    controlId: CONTROL_ID,
    observation,
    grade,
  }
}
