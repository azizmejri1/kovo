import type { MigrationStep } from './store-session.ts'

/** Migrations v2-v5, moved verbatim from the original `src/server/store.ts` `STORE_MIGRATIONS`. */
export const STORE_MIGRATIONS_V2_TO_V5: readonly MigrationStep[] = [
  {
    version: 2,
    name: 'v3_sast_surface_patches',
    up(ctx) {
      ctx.ensureColumn(
        'model_profiles',
        'cached_input_cost_per_mtok',
        'REAL NOT NULL DEFAULT 0.003',
      )
      ctx.ensureColumn('projects', 'lab_config', 'TEXT')
      ctx.ensureColumn('personas', 'login_config', 'TEXT')
      ctx.ensureColumn('runs', 'approval_policy', "TEXT NOT NULL DEFAULT 'auto_review'")
      ctx.ensureColumn('runs', 'approved_endpoint_patterns', "TEXT NOT NULL DEFAULT '[]'")
      ctx.ensureColumn('approval_requests', 'policy_note', 'TEXT')
      ctx.ensureColumn('approval_requests', 'risk_level', 'TEXT')
      ctx.ensureColumn('findings', 'verification_tier', 'TEXT')
      ctx.ensureColumn('findings', 'fingerprint_hash', 'TEXT')
      ctx.ensureColumn('findings', 'superseded_by_finding_id', 'TEXT')
      ctx.ensureColumn('findings', 'counterevidence', 'TEXT')
      ctx.ensureColumn('findings', 'confidence_rationale', 'TEXT')
      ctx.ensureColumn('findings', 'severity_change_conditions', 'TEXT')
      ctx.ensureColumn('findings', 'code_locations', 'TEXT')
      ctx.ensureColumn('coverage_entries', 'enforcing_control', 'TEXT')
      ctx.ensureColumn('coverage_entries', 'proof_gap_reason', 'TEXT')
      ctx.ensureColumn('coverage_entries', 'linked_finding_id', 'TEXT')
      ctx.ensureColumn('canaries', 'protocol', "TEXT NOT NULL DEFAULT 'http'")
      ctx.ensureColumn('canaries', 'dns_host', 'TEXT')
      ctx.ensureColumn('canaries', 'hit_count', 'INTEGER NOT NULL DEFAULT 0')
      ctx.ensureColumn('broker_exchanges', 'secret_matches', "TEXT NOT NULL DEFAULT '[]'")
      ctx.client.exec(`
        CREATE INDEX IF NOT EXISTS findings_fingerprint ON findings (run_id, fingerprint_hash);

        CREATE TABLE IF NOT EXISTS sast_runs (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          repo TEXT NOT NULL,
          engine TEXT NOT NULL,
          raw_artifact_id TEXT,
          finding_count INTEGER NOT NULL DEFAULT 0,
          duration_ms INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sast_runs_run ON sast_runs (run_id);

        CREATE TABLE IF NOT EXISTS surface_probes (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          probe_kind TEXT NOT NULL,
          requests_sent INTEGER NOT NULL DEFAULT 0,
          anomalies_found INTEGER NOT NULL DEFAULT 0,
          baseline_signature TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS surface_probes_run ON surface_probes (run_id, origin);

        CREATE TABLE IF NOT EXISTS patch_proposals (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          repo TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'draft',
          caller_compatibility TEXT NOT NULL DEFAULT 'attacker_only',
          diff TEXT NOT NULL,
          code_locations TEXT NOT NULL,
          review_notes TEXT NOT NULL DEFAULT '',
          dynamic_retest_verdict TEXT NOT NULL DEFAULT 'skipped',
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS patch_proposals_run ON patch_proposals (run_id, finding_id);
      `)
    },
  },
  {
    version: 3,
    name: 'v4_state_graph_and_telemetry',
    up(ctx) {
      ctx.ensureColumn('model_profiles', 'role_affinity', "TEXT NOT NULL DEFAULT 'any'")
      ctx.ensureColumn('projects', 'sandbox_write_allowlist', "TEXT NOT NULL DEFAULT '[]'")
      ctx.ensureColumn('runs', 'dynamic_step_budget', 'INTEGER')
      ctx.ensureColumn('runs', 'multi_trial_enabled', 'INTEGER NOT NULL DEFAULT 1')
      ctx.ensureColumn('runs', 'phase0_completed_at', 'INTEGER')
      ctx.ensureColumn('chain_steps', 'specialist_profile', 'TEXT')
      ctx.ensureColumn('chain_steps', 'trial_group_id', 'TEXT')
      ctx.ensureColumn('chain_steps', 'trial_index', 'INTEGER NOT NULL DEFAULT 0')
      ctx.ensureColumn('replay_specs', 'attempt_count', 'INTEGER NOT NULL DEFAULT 1')
      ctx.ensureColumn('replay_specs', 'verified_inline', 'INTEGER NOT NULL DEFAULT 0')
      ctx.ensureColumn('replay_specs', 'last_verification_diff', 'TEXT')
      ctx.client.exec(`
        CREATE TABLE IF NOT EXISTS endpoints (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          source TEXT NOT NULL,
          framework TEXT,
          auth_requirement TEXT,
          ownership_guard TEXT,
          sink_kinds TEXT NOT NULL DEFAULT '[]',
          tested_classes TEXT NOT NULL DEFAULT '[]',
          coverage_pct REAL,
          risk_score INTEGER NOT NULL DEFAULT 50,
          code_location TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS endpoints_run_route ON endpoints (run_id, origin, method, path_template);
        CREATE INDEX IF NOT EXISTS endpoints_run_risk ON endpoints (run_id, risk_score);

        CREATE TABLE IF NOT EXISTS endpoint_params (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          location TEXT NOT NULL,
          inferred_type TEXT,
          is_csrf INTEGER NOT NULL DEFAULT 0,
          is_object_id INTEGER NOT NULL DEFAULT 0,
          source TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS endpoint_params_unique ON endpoint_params (endpoint_id, name, location);
        CREATE INDEX IF NOT EXISTS endpoint_params_run ON endpoint_params (run_id, endpoint_id);

        CREATE TABLE IF NOT EXISTS api_dependencies (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          producer_endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          consumer_endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          resource_key TEXT NOT NULL,
          sample_resource_id_hash TEXT,
          persona_handle TEXT,
          observed_transitions TEXT NOT NULL DEFAULT '[]',
          tested_bola INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS api_dependencies_edge ON api_dependencies (run_id, producer_endpoint_id, consumer_endpoint_id, resource_key);
        CREATE INDEX IF NOT EXISTS api_dependencies_run ON api_dependencies (run_id, tested_bola);

        CREATE TABLE IF NOT EXISTS second_order_canaries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL,
          marker TEXT NOT NULL UNIQUE,
          injected_origin TEXT NOT NULL,
          injected_endpoint TEXT NOT NULL,
          injected_param TEXT NOT NULL,
          injected_persona TEXT,
          surfaced_origin TEXT,
          surfaced_endpoint TEXT,
          surfaced_persona TEXT,
          surfaced_exchange_id TEXT,
          status TEXT NOT NULL DEFAULT 'planted',
          created_at INTEGER NOT NULL,
          surfaced_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS second_order_canaries_run ON second_order_canaries (run_id, status);

        CREATE TABLE IF NOT EXISTS lab_telemetry (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          exchange_id TEXT NOT NULL,
          trace_id TEXT NOT NULL,
          routes_hit TEXT NOT NULL DEFAULT '[]',
          new_lines_covered INTEGER NOT NULL DEFAULT 0,
          sink_events_count INTEGER NOT NULL DEFAULT 0,
          has_unhandled_exception INTEGER NOT NULL DEFAULT 0,
          artifact_id TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS lab_telemetry_run ON lab_telemetry (run_id, created_at);
        CREATE UNIQUE INDEX IF NOT EXISTS lab_telemetry_trace ON lab_telemetry (run_id, trace_id);

        CREATE TABLE IF NOT EXISTS benchmark_runs (
          id TEXT PRIMARY KEY NOT NULL,
          suite TEXT NOT NULL,
          git_sha TEXT NOT NULL,
          model_routing_config TEXT NOT NULL DEFAULT '{}',
          targets_total INTEGER NOT NULL,
          confirmed_count INTEGER NOT NULL,
          false_positive_count INTEGER NOT NULL,
          funnel_counts TEXT NOT NULL,
          failure_taxonomy TEXT NOT NULL,
          total_cost_usd REAL NOT NULL DEFAULT 0,
          duration_ms INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS benchmark_runs_suite ON benchmark_runs (suite, created_at);
      `)
    },
  },
  {
    version: 4,
    name: 'v5_swarm_board_and_resource_samples',
    up(ctx) {
      ctx.client.exec(`
        CREATE TABLE IF NOT EXISTS board_members (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          handle TEXT NOT NULL,
          role TEXT NOT NULL,
          specialist_profile TEXT,
          session_id TEXT NOT NULL,
          active_assignment_id TEXT,
          state TEXT NOT NULL,
          role_affinity TEXT,
          last_read_seq INTEGER NOT NULL DEFAULT 0,
          turns_used INTEGER NOT NULL DEFAULT 0,
          posts_count INTEGER NOT NULL DEFAULT 0,
          peer_hops_used INTEGER NOT NULL DEFAULT 0,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          source_origins TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS board_members_run_handle ON board_members (run_id, handle);
        CREATE INDEX IF NOT EXISTS board_members_run_state ON board_members (run_id, state);

        CREATE TABLE IF NOT EXISTS board_messages (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          seq INTEGER NOT NULL,
          author_handle TEXT NOT NULL,
          author_role TEXT NOT NULL,
          kind TEXT NOT NULL,
          mentions TEXT NOT NULL,
          body TEXT NOT NULL,
          ref_fact_ids TEXT NOT NULL,
          ref_exchange_ids TEXT NOT NULL,
          ref_finding_ids TEXT NOT NULL,
          ref_step_id TEXT,
          ref_approval_id TEXT,
          reply_to_seq INTEGER,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          source_origins TEXT NOT NULL,
          tainted INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS board_messages_run_seq ON board_messages (run_id, seq);
        CREATE INDEX IF NOT EXISTS board_messages_run_tainted ON board_messages (run_id, tainted, seq);

        CREATE TABLE IF NOT EXISTS resource_samples (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          owner_persona TEXT NOT NULL,
          resource_key TEXT NOT NULL,
          collection_path TEXT NOT NULL DEFAULT '',
          resource_id TEXT NOT NULL,
          origin TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          method TEXT NOT NULL,
          media_type TEXT,
          authenticated INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS resource_samples_key ON resource_samples (run_id, owner_persona, origin, collection_path, resource_key);
        CREATE INDEX IF NOT EXISTS resource_samples_run ON resource_samples (run_id, resource_key);
      `)
      for (const [column, definition] of [
        ['role_affinity', 'TEXT'],
        ['last_read_seq', 'INTEGER NOT NULL DEFAULT 0'],
        ['turns_used', 'INTEGER NOT NULL DEFAULT 0'],
        ['posts_count', 'INTEGER NOT NULL DEFAULT 0'],
        ['peer_hops_used', 'INTEGER NOT NULL DEFAULT 0'],
        ['active_assignment_id', 'TEXT'],
        ['updated_at', 'INTEGER NOT NULL DEFAULT 0'],
      ] as const) {
        ctx.ensureColumn('board_members', column, definition)
      }
      for (const [column, definition] of [
        ['ref_fact_ids', "TEXT NOT NULL DEFAULT '[]'"],
        ['ref_exchange_ids', "TEXT NOT NULL DEFAULT '[]'"],
        ['ref_finding_ids', "TEXT NOT NULL DEFAULT '[]'"],
        ['ref_step_id', 'TEXT'],
        ['ref_approval_id', 'TEXT'],
        ['reply_to_seq', 'INTEGER'],
        ['tainted', 'INTEGER NOT NULL DEFAULT 0'],
      ] as const) {
        ctx.ensureColumn('board_messages', column, definition)
      }
      ctx.client.exec(`
        INSERT OR IGNORE INTO board_members
          (id, run_id, handle, role, session_id, state, scope_revision, goal_revision, source_origins, created_at, updated_at)
        SELECT lower(hex(randomblob(16))), id, 'coordinator', 'coordinator', coordinator_id, 'waiting', scope_revision, goal_revision, '[]', created_at, created_at FROM runs;
        INSERT OR IGNORE INTO board_members
          (id, run_id, handle, role, session_id, state, scope_revision, goal_revision, source_origins, created_at, updated_at)
        SELECT lower(hex(randomblob(16))), id, 'verifier', 'verifier', 'system:verifier', 'waiting', scope_revision, goal_revision, '[]', created_at, created_at FROM runs;
        INSERT OR IGNORE INTO board_members
          (id, run_id, handle, role, session_id, state, scope_revision, goal_revision, source_origins, created_at, updated_at)
        SELECT lower(hex(randomblob(16))), id, 'broker', 'system', 'system:broker', 'waiting', scope_revision, goal_revision, '[]', created_at, created_at FROM runs;
        INSERT OR IGNORE INTO board_members
          (id, run_id, handle, role, session_id, state, scope_revision, goal_revision, source_origins, created_at, updated_at)
        SELECT lower(hex(randomblob(16))), id, 'canary', 'system', 'system:canary', 'waiting', scope_revision, goal_revision, '[]', created_at, created_at FROM runs;
      `)
    },
  },
  {
    version: 5,
    name: 'v6_scale_scope_and_leases',
    up(ctx) {
      ctx.ensureColumn('resource_samples', 'collection_path', "TEXT NOT NULL DEFAULT ''")
      ctx.client.exec(
        "UPDATE resource_samples SET collection_path = '' WHERE collection_path IS NULL",
      )

      const hadEnvironmentMode = ctx.existingColumns('runs').has('environment_mode')
      ctx.ensureColumn('runs', 'auth_origins', "TEXT NOT NULL DEFAULT '[]'")
      ctx.ensureColumn('runs', 'asset_origins', "TEXT NOT NULL DEFAULT '[]'")
      ctx.ensureColumn('runs', 'environment_mode', "TEXT NOT NULL DEFAULT 'prod_readonly'")
      ctx.ensureColumn('runs', 'route_denylist', "TEXT NOT NULL DEFAULT '[]'")
      ctx.ensureColumn('assignments', 'approval_parked_at', 'INTEGER')
      if (!hadEnvironmentMode) {
        ctx.client.exec(`
          UPDATE runs SET environment_mode = 'ephemeral_lab'
          WHERE project_id IN (SELECT id FROM projects WHERE environment = 'local-lab')
        `)
      }

      const desiredColumns = [
        'run_id',
        'owner_persona',
        'origin',
        'collection_path',
        'resource_key',
      ]
      const currentColumns = (
        ctx.client.prepare('PRAGMA index_info(resource_samples_key)').all() as Array<{
          name: string
        }>
      ).map(row => row.name)
      if (currentColumns.join(',') !== desiredColumns.join(',')) {
        ctx.client.exec(`
          DROP INDEX IF EXISTS resource_samples_key;
          CREATE UNIQUE INDEX resource_samples_key ON resource_samples (run_id, owner_persona, origin, collection_path, resource_key);
        `)
      }

      ctx.client.exec(`
        CREATE TABLE IF NOT EXISTS lab_containers (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT,
          container_name TEXT NOT NULL,
          image_name TEXT,
          status TEXT NOT NULL DEFAULT 'running',
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS lab_containers_name ON lab_containers (run_id, container_name);
        CREATE INDEX IF NOT EXISTS lab_containers_run ON lab_containers (run_id, status);

        CREATE TABLE IF NOT EXISTS approval_leases (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          route_pattern TEXT NOT NULL,
          lease_scope TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive')),
          persona_handle TEXT,
          cross_persona INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL,
          source_approval_id TEXT,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          expires_at INTEGER,
          uses INTEGER NOT NULL DEFAULT 0,
          max_uses INTEGER,
          last_used_at INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS approval_leases_route
          ON approval_leases (run_id, origin, method, route_pattern, scope_revision);
        CREATE INDEX IF NOT EXISTS approval_leases_run ON approval_leases (run_id, status);

        CREATE INDEX IF NOT EXISTS broker_exchanges_run_created ON broker_exchanges (run_id, created_at);
        CREATE INDEX IF NOT EXISTS broker_exchanges_body_artifact ON broker_exchanges (body_artifact_id);
        CREATE INDEX IF NOT EXISTS facts_run_created ON facts (run_id, created_at);
        CREATE INDEX IF NOT EXISTS endpoints_run_updated ON endpoints (run_id, updated_at);
        CREATE INDEX IF NOT EXISTS evidence_run_created ON evidence (run_id, created_at);

        CREATE TABLE IF NOT EXISTS store_settings (
          key TEXT PRIMARY KEY NOT NULL,
          value TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
      `)
    },
  },
]
