import type { MigrationStep } from './store-session.ts'

/** v1 `core_schema` DDL, moved verbatim from the original `src/server/store.ts` migration. */
const CORE_SCHEMA_DDL = `
        CREATE TABLE IF NOT EXISTS workspaces (
          id TEXT PRIMARY KEY NOT NULL,
          name TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS model_profiles (
          id TEXT PRIMARY KEY NOT NULL,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          name TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          model TEXT NOT NULL,
          protocol TEXT NOT NULL,
          credential_id TEXT NOT NULL,
          priority INTEGER NOT NULL DEFAULT 100,
          enabled INTEGER NOT NULL DEFAULT 1,
          context_window INTEGER NOT NULL DEFAULT 1048576,
          max_tokens INTEGER NOT NULL DEFAULT 16384,
          thinking_level TEXT NOT NULL DEFAULT 'medium',
          role_affinity TEXT NOT NULL DEFAULT 'any',
          input_cost_per_mtok REAL NOT NULL DEFAULT 0.15,
          cached_input_cost_per_mtok REAL NOT NULL DEFAULT 0.003,
          output_cost_per_mtok REAL NOT NULL DEFAULT 0.6,
          health_state TEXT NOT NULL DEFAULT 'closed',
          cooldown_until INTEGER,
          last_error TEXT,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS model_profiles_workspace ON model_profiles (workspace_id, priority);

        CREATE TABLE IF NOT EXISTS projects (
          id TEXT PRIMARY KEY NOT NULL,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          tenant_id TEXT NOT NULL DEFAULT 'default',
          name TEXT NOT NULL,
          environment TEXT NOT NULL DEFAULT 'public',
          seeds TEXT NOT NULL,
          default_scope TEXT NOT NULL,
          lab_config TEXT,
          sandbox_write_allowlist TEXT NOT NULL DEFAULT '[]',
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS project_assets (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          origin TEXT NOT NULL,
          source TEXT NOT NULL,
          third_party INTEGER NOT NULL,
          include_subdomains INTEGER NOT NULL DEFAULT 0,
          prepared TEXT,
          dns_source TEXT,
          access_policy TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS project_assets_origin ON project_assets (project_id, origin);

        CREATE TABLE IF NOT EXISTS project_specs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          origin TEXT,
          content TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS project_specs_project ON project_specs (project_id);

        CREATE TABLE IF NOT EXISTS personas (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          handle TEXT NOT NULL,
          role_label TEXT NOT NULL,
          tenant_ref TEXT,
          privilege TEXT,
          origin_allowlist TEXT NOT NULL,
          auth_kind TEXT NOT NULL,
          header_name TEXT,
          login_config TEXT,
          credential_id TEXT NOT NULL,
          canary_markers TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS personas_project_handle ON personas (project_id, handle);

        CREATE TABLE IF NOT EXISTS runs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          tenant_id TEXT NOT NULL DEFAULT 'default',
          original_goal TEXT NOT NULL,
          goal TEXT NOT NULL,
          goal_revision INTEGER NOT NULL,
          scope_revision INTEGER NOT NULL,
          coordinator_id TEXT NOT NULL,
          phase TEXT NOT NULL,
          status TEXT NOT NULL,
          source_mode TEXT NOT NULL DEFAULT 'public',
          capability_tier INTEGER NOT NULL DEFAULT 1,
          approval_policy TEXT NOT NULL DEFAULT 'auto_review',
          approved_endpoint_patterns TEXT NOT NULL DEFAULT '[]',
          approved_persona_ids TEXT NOT NULL,
          round_no INTEGER NOT NULL DEFAULT 0,
          budget_usd REAL NOT NULL DEFAULT 25,
          budget_requests INTEGER NOT NULL DEFAULT 0,
          spent_usd REAL NOT NULL DEFAULT 0,
          spent_tokens INTEGER NOT NULL DEFAULT 0,
          spent_requests INTEGER NOT NULL DEFAULT 0,
          turns_used INTEGER NOT NULL DEFAULT 0,
          max_rps_per_origin INTEGER NOT NULL DEFAULT 5,
          worker_concurrency INTEGER NOT NULL DEFAULT 6,
          worker_max_turns INTEGER NOT NULL DEFAULT 150,
          dynamic_step_budget INTEGER,
          multi_trial_enabled INTEGER NOT NULL DEFAULT 1, allow_web_search INTEGER NOT NULL DEFAULT 1,
          phase0_completed_at INTEGER,
          review_plan TEXT,
          candidates TEXT NOT NULL,
          approved TEXT NOT NULL,
          auth_origins TEXT NOT NULL DEFAULT '[]',
          asset_origins TEXT NOT NULL DEFAULT '[]',
          environment_mode TEXT NOT NULL DEFAULT 'prod_readonly',
          route_denylist TEXT NOT NULL DEFAULT '[]',
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS runs_project ON runs (project_id);

        CREATE TABLE IF NOT EXISTS threat_models (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          entries TEXT NOT NULL,
          summary TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS threat_models_run ON threat_models (run_id);

        CREATE TABLE IF NOT EXISTS chain_steps (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          goal_revision INTEGER NOT NULL,
          scope_revision INTEGER NOT NULL,
          seq INTEGER NOT NULL,
          title TEXT NOT NULL,
          hypothesis TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'misconfig-exposure',
          priority INTEGER NOT NULL DEFAULT 50,
          target_asset_ids TEXT NOT NULL,
          skills TEXT NOT NULL,
          depends_on_fact_ids TEXT NOT NULL,
          depends_on_step_ids TEXT NOT NULL,
          status TEXT NOT NULL,
          assigned_worker_id TEXT,
          specialist_profile TEXT,
          trial_group_id TEXT,
          trial_index INTEGER NOT NULL DEFAULT 0,
          source_origins TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS chain_steps_run ON chain_steps (run_id, status);
        CREATE UNIQUE INDEX IF NOT EXISTS chain_steps_run_seq ON chain_steps (run_id, seq);

        CREATE TABLE IF NOT EXISTS assignments (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          asset_id TEXT,
          step_id TEXT,
          input_assignment_id TEXT,
          phase TEXT NOT NULL,
          status TEXT NOT NULL,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          session_id TEXT NOT NULL,
          lease TEXT,
          lease_expires_at INTEGER,
          approval_parked_at INTEGER,
          attempt INTEGER NOT NULL DEFAULT 0,
          max_turns INTEGER NOT NULL DEFAULT 150,
          turns_used INTEGER NOT NULL DEFAULT 0,
          requests_used INTEGER NOT NULL DEFAULT 0,
          parent_fact_ids TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          title TEXT NOT NULL,
          objective TEXT NOT NULL,
          outcome TEXT,
          checks TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS assignments_run ON assignments (run_id);

        CREATE TABLE IF NOT EXISTS facts (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          kind TEXT NOT NULL,
          origin TEXT NOT NULL,
          summary TEXT NOT NULL,
          data TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          evidence_ids TEXT NOT NULL,
          exchange_ids TEXT NOT NULL,
          tainted INTEGER NOT NULL DEFAULT 0,
          cold_since_round INTEGER,
          digest_id TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS facts_run ON facts (run_id, tainted);

        CREATE TABLE IF NOT EXISTS graph_edges (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          from_kind TEXT NOT NULL,
          from_id TEXT NOT NULL,
          to_kind TEXT NOT NULL,
          to_id TEXT NOT NULL,
          edge_kind TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS graph_edges_run ON graph_edges (run_id, from_id);
        CREATE INDEX IF NOT EXISTS graph_edges_to ON graph_edges (run_id, to_id);

        CREATE TABLE IF NOT EXISTS graph_digests (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          round_no INTEGER NOT NULL,
          level TEXT NOT NULL,
          signature_hash TEXT NOT NULL,
          summary TEXT NOT NULL,
          covered_fact_ids TEXT NOT NULL,
          covered_assignment_ids TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS graph_digests_run ON graph_digests (run_id, active);

        CREATE TABLE IF NOT EXISTS broker_exchanges (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          final_origin TEXT NOT NULL,
          redirect_origins TEXT NOT NULL,
          method TEXT NOT NULL,
          path_and_query TEXT NOT NULL,
          persona_handle TEXT,
          status INTEGER NOT NULL,
          media_type TEXT NOT NULL,
          req_headers TEXT NOT NULL,
          resp_headers TEXT NOT NULL,
          body_preview TEXT NOT NULL,
          body_artifact_id TEXT,
          body_sha256 TEXT NOT NULL,
          secret_matches TEXT NOT NULL DEFAULT '[]',
          duration_ms INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS broker_exchanges_run ON broker_exchanges (run_id, origin);

        CREATE TABLE IF NOT EXISTS approval_requests (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_and_query TEXT NOT NULL,
          persona_handle TEXT,
          rationale TEXT NOT NULL,
          request_preview TEXT NOT NULL,
          status TEXT NOT NULL,
          decided_by TEXT,
          decided_at INTEGER,
          policy_note TEXT,
          risk_level TEXT,
          expires_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS approval_requests_run ON approval_requests (run_id, status);

        CREATE TABLE IF NOT EXISTS replay_specs (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          spec TEXT NOT NULL,
          spec_sha256 TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          attempt_count INTEGER NOT NULL DEFAULT 1,
          verified_inline INTEGER NOT NULL DEFAULT 0,
          last_verification_diff TEXT,
          proof_kind TEXT,
          proof_verdict TEXT,
          proof_runtime TEXT,
          proof_script_sha256 TEXT,
          proof_artifact_id TEXT,
          proof_receipt TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS replay_specs_run ON replay_specs (run_id);

        CREATE TABLE IF NOT EXISTS retest_runs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          replay_spec_id TEXT NOT NULL REFERENCES replay_specs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          verdict TEXT NOT NULL,
          summary TEXT NOT NULL,
          evidence_ids TEXT NOT NULL,
          exchange_ids TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS retest_runs_finding ON retest_runs (finding_id);

        CREATE TABLE IF NOT EXISTS coverage_entries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          category TEXT NOT NULL,
          status TEXT NOT NULL,
          summary TEXT NOT NULL,
          enforcing_control TEXT,
          proof_gap_reason TEXT,
          linked_finding_id TEXT,
          assignment_id TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS coverage_origin_cat ON coverage_entries (run_id, goal_revision, origin, category);

        CREATE TABLE IF NOT EXISTS canaries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL,
          token TEXT NOT NULL UNIQUE,
          purpose TEXT NOT NULL,
          protocol TEXT NOT NULL DEFAULT 'http',
          dns_host TEXT,
          hit_count INTEGER NOT NULL DEFAULT 0,
          triggered INTEGER NOT NULL DEFAULT 0,
          trigger_detail TEXT,
          created_at INTEGER NOT NULL,
          triggered_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS canaries_run ON canaries (run_id);

        CREATE TABLE IF NOT EXISTS evidence (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          title TEXT NOT NULL,
          kind TEXT NOT NULL,
          operation_id TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS evidence_run ON evidence (run_id);
        CREATE UNIQUE INDEX IF NOT EXISTS evidence_operation ON evidence (assignment_id, operation_id);

        CREATE TABLE IF NOT EXISTS findings (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          asset_id TEXT NOT NULL,
          goal_revision INTEGER NOT NULL,
          check_id TEXT NOT NULL DEFAULT 'hsts',
          case_id TEXT NOT NULL DEFAULT '',
          finding_kind TEXT NOT NULL DEFAULT 'baseline_check',
          replay_spec_id TEXT,
          provenance TEXT NOT NULL DEFAULT 'agent_only' CHECK (provenance IN ('floor', 'agent_only', 'chain_from_floor')),
          parent_finding_ids TEXT,
          verification_class TEXT NOT NULL DEFAULT 'runtime_confirmed'
            CHECK (verification_class IN ('runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed'))
            CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_class = 'runtime_confirmed')
            CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_tier IS NULL OR verification_tier <> 'static_verified'),
          source_origins TEXT NOT NULL,
          verification_tier TEXT,
          fingerprint_hash TEXT,
          superseded_by_finding_id TEXT,
          counterevidence TEXT,
          confidence_rationale TEXT,
          severity_change_conditions TEXT,
          code_locations TEXT,
          status TEXT NOT NULL DEFAULT 'pending',
          severity TEXT NOT NULL DEFAULT 'medium',
          cwe TEXT,
          origin TEXT NOT NULL DEFAULT '',
          triage_status TEXT NOT NULL DEFAULT 'open',
          finding TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS findings_run ON findings (run_id);
        CREATE UNIQUE INDEX IF NOT EXISTS findings_check_case ON findings (run_id, asset_id, goal_revision, check_id, case_id);

        CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          version INTEGER NOT NULL,
          partial INTEGER NOT NULL,
          body TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS report_version ON reports (run_id, version);

        CREATE TABLE IF NOT EXISTS messages (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          thread_id TEXT NOT NULL,
          role TEXT NOT NULL,
          content TEXT NOT NULL,
          reply_to TEXT,
          evidence_ids TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS thread_messages ON messages (run_id, thread_id);
        CREATE UNIQUE INDEX IF NOT EXISTS run_replies ON messages (run_id, reply_to);

        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
          kind TEXT NOT NULL,
          message TEXT NOT NULL,
          detail TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS events_run ON events (run_id, id);

        CREATE TABLE IF NOT EXISTS operations (
          id TEXT PRIMARY KEY NOT NULL,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          fingerprint TEXT NOT NULL,
          result TEXT NOT NULL,
          created_at INTEGER NOT NULL DEFAULT 0
        );
      `

/**
 * C19 unverified verification leads (`storage/repos/verification-leads.ts`). Additive + idempotent: part of the v1
 * baseline for fresh stores, and re-applied by `Store` on every open so existing (v13-stamped) data dirs gain it.
 */
export const VERIFICATION_LEADS_DDL = `
        CREATE TABLE IF NOT EXISTS verification_leads (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          vuln_class TEXT NOT NULL,
          oracle TEXT NOT NULL,
          reject_code TEXT,
          admit_class TEXT,
          missing_fact TEXT,
          witness_kind TEXT,
          kis_snapshot_id TEXT,
          exchange_ids_json TEXT NOT NULL DEFAULT '[]',
          evidence_json TEXT NOT NULL DEFAULT '{}',
          attempt_count INTEGER NOT NULL DEFAULT 1,
          superseded_by_finding_id TEXT,
          operator_disposition TEXT NOT NULL DEFAULT 'open'
            CHECK (operator_disposition IN ('open', 'dismissed', 'reverify_requested')),
          operator_note TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS verification_leads_identity
          ON verification_leads (run_id, origin, operation_key, vuln_class, oracle);
        CREATE INDEX IF NOT EXISTS verification_leads_run_operation
          ON verification_leads (run_id, origin, operation_key);
      `

/** Migration v1: the baseline Kovo store schema. */
export const CORE_SCHEMA_MIGRATION: MigrationStep = {
  version: 1,
  name: 'core_schema',
  up(ctx) {
    ctx.client.exec(CORE_SCHEMA_DDL)
    ctx.client.exec(VERIFICATION_LEADS_DDL)
  },
}
