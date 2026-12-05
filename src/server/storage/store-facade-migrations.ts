import {
  DEFAULT_APPROVAL_LEASE_TTL_MS,
  DEFAULT_HOST_LEASE_MAX_USES,
  DEFAULT_ROUTE_LEASE_MAX_USES,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
} from '../../domain.ts'
import { initCapabilityLedgerSchema } from '../capability-ledger.ts'
import { FindingCodec } from '../core/dedup/finding-codec.ts'
import { CORE_SCHEMA_MIGRATION, VERIFICATION_LEADS_DDL } from './store-facade-migrations-core.ts'
import { STORE_MIGRATIONS_V2_TO_V5 } from './store-facade-migrations-early.ts'
import { installPromotedFindingSyncTriggers } from './store-facade-schema.ts'
import type { MigrationContext, MigrationStep } from './store-session.ts'

/**
 * Store-owned hooks injected into the ordered migrations. The fail-closed confirmation-evidence
 * trigger installer stays authoritative in `src/server/store.ts` (worker-gate wiring invariant).
 */
export interface StoreMigrationHooks {
  readonly installConfirmationGuards: (ctx: MigrationContext) => void
}

/** Migration v6: findings provenance + confirmation guards. */
function findingsProvenanceAndGuardsMigration({
  installConfirmationGuards,
}: StoreMigrationHooks): MigrationStep {
  return {
    version: 6,
    name: 'v6_findings_provenance_and_guards',
    up(ctx) {
      if (ctx.tableExists('findings')) {
        // Data backfill BEFORE constraints: normalize legacy static_verified + confirmed rows
        // before attaching verification_class CHECK constraints so older DBs never wedge on upgrade.
        ctx.client.exec(`
          UPDATE findings
          SET finding = json_set(finding, '$.status', 'static_verified')
          WHERE verification_tier = 'static_verified'
            AND json_extract(finding, '$.status') = 'confirmed';
        `)
        ctx.ensureColumn(
          'findings',
          'provenance',
          "TEXT NOT NULL DEFAULT 'agent_only' CHECK (provenance IN ('floor', 'agent_only', 'chain_from_floor'))",
        )
        ctx.ensureColumn('findings', 'parent_finding_ids', 'TEXT')
        ctx.ensureColumn(
          'findings',
          'verification_class',
          "TEXT NOT NULL DEFAULT 'runtime_confirmed' CHECK (verification_class IN ('runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed')) " +
            "CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_class = 'runtime_confirmed') " +
            "CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_tier IS NULL OR verification_tier <> 'static_verified')",
        )
        ctx.client.exec(`
          UPDATE findings
          SET verification_class = 'static_advisory'
          WHERE verification_class <> 'static_advisory'
            AND (json_extract(finding, '$.status') = 'static_verified' OR verification_tier = 'static_verified');

          UPDATE findings
          SET verification_class = 'dismissed'
          WHERE verification_class <> 'dismissed'
            AND json_extract(finding, '$.status') = 'dismissed';

          UPDATE findings
          SET verification_class = 'pending_oob'
          WHERE verification_class NOT IN ('pending_oob', 'dismissed')
            AND json_extract(finding, '$.status') IN ('pending', 'inconclusive')
            AND lower(coalesce(json_extract(finding, '$.runtimeProofGap'), '') || ' '
              || coalesce(json_extract(finding, '$.verification'), '') || ' '
              || coalesce(json_extract(finding, '$.reason'), '')) GLOB '*pending*oob*';

          UPDATE findings
          SET verification_class = 'open_proof_gap'
          WHERE verification_class = 'runtime_confirmed'
            AND json_extract(finding, '$.status') IN ('pending', 'inconclusive');
        `)
        if (ctx.tableExists('events')) {
          ctx.client.exec(`
            UPDATE findings
            SET provenance = 'floor'
            WHERE provenance = 'agent_only'
              AND EXISTS (
                SELECT 1 FROM events e
                WHERE e.run_id = findings.run_id
                  AND e.kind = 'deterministic_engine.confirmed'
                  AND json_extract(e.detail, '$.findingId') = findings.id
              );
          `)
        }
        ctx.client.exec(
          'CREATE INDEX IF NOT EXISTS findings_provenance ON findings (run_id, provenance);',
        )
      }
      installConfirmationGuards(ctx)
    },
  }
}

/** Migration v7: tenant isolation + append-only audit log. */
const TENANT_ISOLATION_AND_AUDIT_MIGRATION: MigrationStep = {
  version: 7,
  name: 'v7_tenant_isolation_and_audit',
  up(ctx) {
    ctx.ensureColumn('project_assets', 'include_subdomains', 'INTEGER NOT NULL DEFAULT 0')
    ctx.ensureColumn('projects', 'tenant_id', "TEXT NOT NULL DEFAULT 'default'")
    ctx.ensureColumn('runs', 'tenant_id', "TEXT NOT NULL DEFAULT 'default'")
    ctx.client.exec(`
        CREATE INDEX IF NOT EXISTS projects_tenant ON projects (tenant_id);
        CREATE INDEX IF NOT EXISTS runs_tenant ON runs (tenant_id);
        -- CRITICAL SAFETY INVARIANT: append-only audit log intentionally has NO foreign key and
        -- NO ON DELETE CASCADE so audit entries survive run and project deletion.
        CREATE TABLE IF NOT EXISTS tenant_audit_log (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT NOT NULL UNIQUE,
          tenant_id TEXT NOT NULL,
          run_id TEXT,
          actor TEXT NOT NULL,
          action TEXT NOT NULL,
          resource_kind TEXT NOT NULL,
          resource_id TEXT,
          outcome TEXT NOT NULL,
          detail TEXT NOT NULL,
          prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS tenant_audit_log_tenant ON tenant_audit_log (tenant_id, seq);
        CREATE TRIGGER IF NOT EXISTS tenant_audit_log_no_update
          BEFORE UPDATE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
        CREATE TRIGGER IF NOT EXISTS tenant_audit_log_no_delete
          BEFORE DELETE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
      `)
    try {
      ctx.client.exec(
        'CREATE UNIQUE INDEX IF NOT EXISTS tenant_audit_log_chain_unique ON tenant_audit_log (tenant_id, prev_hash);',
      )
    } catch (error) {
      if (!/UNIQUE constraint failed/i.test((error as Error).message)) throw error
    }
    try {
      ctx.client.exec(
        'CREATE UNIQUE INDEX IF NOT EXISTS chain_steps_run_seq ON chain_steps (run_id, seq);',
      )
    } catch (error) {
      if (!/UNIQUE constraint failed/i.test((error as Error).message)) throw error
    }
  },
}

/** Migration v8: capability ledger. */
const CAPABILITY_LEDGER_MIGRATION: MigrationStep = {
  version: 8,
  name: 'v8_capability_ledger',
  up(ctx) {
    initCapabilityLedgerSchema(ctx.client)
    ctx.client.exec(`
        CREATE TRIGGER IF NOT EXISTS runs_after_delete_capability_ledger
          AFTER DELETE ON runs
          BEGIN
            DELETE FROM capability_causal_edges WHERE run_id = OLD.id;
            DELETE FROM capability_negative_edges WHERE run_id = OLD.id;
            DELETE FROM capability_nodes WHERE run_id = OLD.id;
          END;
      `)
  },
}

/** Migration v9: agent script proofs. */
const AGENT_SCRIPT_PROOFS_MIGRATION: MigrationStep = {
  version: 9,
  name: 'v9_agent_script_proofs',
  up(ctx) {
    ctx.ensureColumn('replay_specs', 'proof_kind', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_verdict', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_runtime', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_script_sha256', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_artifact_id', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_receipt', 'TEXT')
    ctx.client.exec(
      'CREATE INDEX IF NOT EXISTS replay_specs_proof ON replay_specs (run_id, proof_kind);',
    )
  },
}

/** Migration v10: promoted finding columns + operations TTL. */
function promotedFindingColumnsMigration({
  installConfirmationGuards,
}: StoreMigrationHooks): MigrationStep {
  return {
    version: 10,
    name: 'v10_promoted_finding_columns_and_ops_ttl',
    up(ctx) {
      if (ctx.tableExists('operations')) {
        ctx.ensureColumn('operations', 'created_at', 'INTEGER NOT NULL DEFAULT 0')
        ctx.client
          .prepare('UPDATE operations SET created_at = ? WHERE created_at = 0')
          .run(Date.now())
        ctx.client.exec('CREATE INDEX IF NOT EXISTS operations_created ON operations (created_at);')
      }
      if (ctx.tableExists('findings')) {
        ctx.ensureColumn('findings', 'status', "TEXT NOT NULL DEFAULT 'pending'")
        ctx.ensureColumn('findings', 'severity', "TEXT NOT NULL DEFAULT 'medium'")
        ctx.ensureColumn('findings', 'cwe', 'TEXT')
        ctx.ensureColumn('findings', 'origin', "TEXT NOT NULL DEFAULT ''")
        ctx.ensureColumn('findings', 'triage_status', "TEXT NOT NULL DEFAULT 'open'")
        FindingCodec.backfillPromotedColumns(ctx.client)
        ctx.client.exec(`
          CREATE INDEX IF NOT EXISTS findings_run_verified
            ON findings (run_id, verification_class, superseded_by_finding_id);
          CREATE INDEX IF NOT EXISTS findings_run_status_severity
            ON findings (run_id, status, severity);
          CREATE INDEX IF NOT EXISTS findings_run_triage
            ON findings (run_id, triage_status);
          CREATE INDEX IF NOT EXISTS findings_run_origin_cwe
            ON findings (run_id, origin, cwe);
        `)
        installPromotedFindingSyncTriggers(ctx)
      }
      installConfirmationGuards(ctx)
    },
  }
}

/** Migration v11: bounded approval leases. */
const BOUNDED_APPROVAL_LEASES_MIGRATION: MigrationStep = {
  version: 11,
  name: 'v11_bounded_approval_leases',
  up(ctx) {
    if (!ctx.tableExists('approval_leases')) return
    ctx.ensureColumn(
      'approval_leases',
      'lease_scope',
      "TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive'))",
    )
    ctx.ensureColumn('approval_leases', 'max_uses', 'INTEGER')
    ctx.ensureColumn('approval_leases', 'cross_persona', 'INTEGER NOT NULL DEFAULT 0')

    // Conservative backfill (R2-09):
    // Only explicit host non-destructive sentinel rows map to 'host_nondestructive'.
    // Pre-migration rows — including legacy '/x/**'-shaped route_pattern rows — stay
    // conservatively typed as 'route' (NEVER widened into 'prefix').
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET lease_scope = 'host_nondestructive'
        WHERE lease_scope = 'route' AND upper(trim(method)) = ? AND trim(route_pattern) = ?
      `)
      .run(HOST_NONDESTRUCTIVE_LEASE_METHOD, HOST_NONDESTRUCTIVE_LEASE_PATTERN)

    // Backfill finite bounds onto any legacy leases missing expires_at or max_uses.
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET expires_at = created_at + ?
        WHERE expires_at IS NULL AND status = 'active'
      `)
      .run(DEFAULT_APPROVAL_LEASE_TTL_MS)
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET max_uses = CASE
          WHEN lease_scope = 'route' THEN ?
          ELSE ?
        END
        WHERE max_uses IS NULL
      `)
      .run(DEFAULT_ROUTE_LEASE_MAX_USES, DEFAULT_HOST_LEASE_MAX_USES)
  },
}

/** Migration v12: typed persona identity. */
const TYPED_PERSONA_IDENTITY_MIGRATION: MigrationStep = {
  version: 12,
  name: 'v12_typed_persona_identity',
  up(ctx) {
    if (!ctx.tableExists('personas')) return
    ctx.ensureColumn('personas', 'tenant_ref', 'TEXT')
    ctx.ensureColumn('personas', 'privilege', 'TEXT')
  },
}

/** Migration v13: per-run web-search opt-out. */
const RUN_ALLOW_WEB_SEARCH_MIGRATION: MigrationStep = {
  version: 13,
  name: 'v13_run_allow_web_search',
  up(ctx) {
    if (ctx.tableExists('runs'))
      ctx.ensureColumn('runs', 'allow_web_search', 'INTEGER NOT NULL DEFAULT 1')
  },
}

/**
 * Additive, idempotent tables (`CREATE ... IF NOT EXISTS`) that every store open re-applies after the ordered steps,
 * so data dirs already stamped at the current `user_version` gain them without a version bump.
 */
export function applyAdditiveStoreTables(
  ctx: Pick<MigrationContext, 'client' | 'tableExists'>,
): void {
  if (ctx.tableExists('runs')) ctx.client.exec(VERIFICATION_LEADS_DDL)
}

/**
 * Move S5 — Ordered transactional schema migrations (`v -> v+1`).
 * Each step runs atomically inside `BEGIN EXCLUSIVE` with data backfill executed BEFORE
 * constraints and `PRAGMA user_version` stamped inside the same transaction.
 */
export function buildStoreMigrations(hooks: StoreMigrationHooks): readonly MigrationStep[] {
  return [
    CORE_SCHEMA_MIGRATION,
    ...STORE_MIGRATIONS_V2_TO_V5,
    findingsProvenanceAndGuardsMigration(hooks),
    TENANT_ISOLATION_AND_AUDIT_MIGRATION,
    CAPABILITY_LEDGER_MIGRATION,
    AGENT_SCRIPT_PROOFS_MIGRATION,
    promotedFindingColumnsMigration(hooks),
    BOUNDED_APPROVAL_LEASES_MIGRATION,
    TYPED_PERSONA_IDENTITY_MIGRATION,
    RUN_ALLOW_WEB_SEARCH_MIGRATION,
  ]
}
