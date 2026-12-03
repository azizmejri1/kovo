#!/usr/bin/env bash
# shellcheck shell=bash
# Kovo OSS dogfood target plugin: Twenty CRM (NestJS GraphQL + React + Postgres + Redis).
#
# Plugin contract (see scripts/oss-dogfood-vm.sh):
#   * Sourcing this file has NO side effects: it only defines TARGET_* metadata and functions.
#   * The functions run as root INSIDE the disposable VM (shipped via `declare -f`), with the driver's
#     helpers (oss_say, oss_rand_hex, oss_compose, oss_wait_http, oss_psql, oss_cookie_header,
#     oss_write_persona, oss_seed_meta) and OSS_TARGET_DIR / OSS_PERSONA_DIR / OSS_TARGET_HOST /
#     OSS_TARGET_PORT / OSS_TARGET_ORIGIN in scope.
#   * Every secret is generated inside the VM, kept in 0600 files under /work, and never printed or
#     placed on a curl/jq argv (GraphQL bodies are built from env vars and sent over stdin; bearer
#     headers are read by curl from 0600 header files).
#
# Tenancy: multi-workspace mode (IS_MULTIWORKSPACE_ENABLED=true, workspace creation open to every
# user) so user-a and user-b each own a separate workspace, created through the app's own GraphQL
# flow: signUp -> signUpInNewWorkspace -> getAuthTokensFromLoginToken -> activateWorkspace.
#
# Endpoints: in v2.x the auth + workspace resolvers are @MetadataResolver()s served on /metadata (the
# frontend imports them from generated-metadata). /graphql is the workspace-data schema only and its
# direct-execution hook rejects any request without a resolved workspace with "Authentication required",
# so the pre-workspace auth flow must go to /metadata; only record mutations (createCompany) use /graphql.

TARGET_NAME="twenty"
TARGET_REPO_URL="https://github.com/twentyhq/twenty.git"
TARGET_STACK="NestJS GraphQL + React + Postgres + Redis"
TARGET_SECURITY_URL="https://github.com/twentyhq/twenty/security/policy"
TARGET_DEFAULT_REF="twenty/v2.66.2"
TARGET_PORT="3000"
TARGET_APP_SERVICE="server"
TARGET_TENANCY_MODEL="workspace (Workspace A / Workspace B), multi-workspace mode"
TARGET_SEED_STRATEGY="app /metadata GraphQL signUp + signUpInNewWorkspace + getAuthTokensFromLoginToken + activateWorkspace; private company via REST (/graphql fallback); org_a_member via signUpInWorkspace + workspace invite hash (default Member role)"
TARGET_IMAGE="twentycrm/twenty"
TARGET_REDIS_IMAGE="redis:7.4.12-alpine"

start_target_in_vm() {
  local tag="${REF:-$TARGET_DEFAULT_REF}"
  tag="${tag#twenty/}"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || tag="${TARGET_DEFAULT_REF#twenty/}"
  ( umask 077; cat > "$OSS_TARGET_DIR/.env" <<ENV
OSS_PG_PASSWORD=$(oss_rand_hex 16)
OSS_APP_SECRET=$(oss_rand_hex 32)
OSS_ENCRYPTION_KEY=$(oss_rand_hex 32)
ENV
  )
  cat > "$OSS_TARGET_DIR/compose.yml" <<YAML
# Minimal pinned stack derived from twentyhq/twenty packages/twenty-docker/docker-compose.yml @ ${tag}.
# Local Postgres + Redis + local storage; email/password auth only; no OAuth, no external services.
x-twenty-env: &twenty-env
  PG_DATABASE_URL: postgres://postgres:\${OSS_PG_PASSWORD}@db:5432/default
  SERVER_URL: ${OSS_TARGET_ORIGIN}
  REDIS_URL: redis://redis:6379
  STORAGE_TYPE: local
  APP_SECRET: \${OSS_APP_SECRET}
  ENCRYPTION_KEY: \${OSS_ENCRYPTION_KEY}
  IS_MULTIWORKSPACE_ENABLED: "true"
  IS_WORKSPACE_CREATION_LIMITED_TO_SERVER_ADMINS: "false"
  IS_EMAIL_VERIFICATION_REQUIRED: "false"
  ACCESS_TOKEN_EXPIRES_IN: 6h
  TELEMETRY_ENABLED: "false"
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_DB: default
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: \${OSS_PG_PASSWORD}
    healthcheck:
      test: pg_isready -U postgres -h localhost -d postgres
      interval: 5s
      timeout: 5s
      retries: 60
  redis:
    image: ${TARGET_REDIS_IMAGE}
    command: ["--maxmemory-policy", "noeviction"]
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 5s
      retries: 30
  server:
    image: ${TARGET_IMAGE}:${tag}
    volumes:
      - server-local-data:/app/packages/twenty-server/.local-storage
    ports:
      - "127.0.0.1:${OSS_TARGET_PORT}:3000"
    extra_hosts:
      - "${OSS_TARGET_HOST}:127.0.0.1"
    environment:
      <<: *twenty-env
      NODE_PORT: "3000"
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_healthy
  worker:
    image: ${TARGET_IMAGE}:${tag}
    command: ["yarn", "worker:prod"]
    volumes:
      - server-local-data:/app/packages/twenty-server/.local-storage
    environment:
      <<: *twenty-env
      DISABLE_DB_MIGRATIONS: "true"
      DISABLE_CRON_JOBS_REGISTRATION: "true"
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_healthy
volumes:
  server-local-data:
YAML
  oss_say "twenty: pulling + starting ${TARGET_IMAGE}:${tag} (postgres:16, ${TARGET_REDIS_IMAGE}, worker)"
  oss_compose pull -q >/dev/null
  oss_compose up -d >/dev/null
}

wait_for_target_health() {
  oss_wait_http "$OSS_TARGET_ORIGIN/healthz" 1200 '^200$'
}

# _tw_gql <metadata|graphql> <query> <variables-jq-filter> [bearer-env-var-name]: POST /<endpoint> with
# a body built by jq from env vars (stdin, never argv); the optional bearer is read by curl from a 0600
# header file. Auth/workspace mutations live on /metadata; workspace record mutations on /graphql.
_tw_gql() {
  local endpoint="$1" query="$2" vars="$3" bearer_var="${4-}" hdr="$OSS_PERSONA_DIR/.hdr"
  [[ "$endpoint" == metadata || "$endpoint" == graphql ]] || return 2
  local -a auth=()
  if [[ -n "$bearer_var" ]]; then
    ( umask 077; printf 'Authorization: Bearer %s\n' "${!bearer_var}" > "$hdr" )
    auth=(-H "@$hdr")
  fi
  OSS_GQL_QUERY="$query" jq -cn "{query: env.OSS_GQL_QUERY, variables: ($vars)}" \
    | curl -s --max-time 120 -H 'content-type: application/json' "${auth[@]}" --data-binary @- "$OSS_TARGET_ORIGIN/$endpoint"
  rm -f "$hdr"
}

# _tw_seed_tenant <handle> <org-label> <seed-object 0|1> [capture-invite 0|1]: sets _TW_LAST_WORKSPACE_ID; with
# capture-invite=1 it also reads the workspace's own public invite hash (owner-only GraphQL, SQL fallback) into
# _TW_ORG_A_INVITE_HASH (kept in memory, never printed) so org_a_member can join through the app's invite flow.
_tw_seed_tenant() {
  local handle="$1" org="$2" want_object="$3" capture_invite="${4:-0}" email resp canary object_created=false code ws_id hdr="$OSS_PERSONA_DIR/.hdr"
  email="${handle}-$(oss_rand_hex 4)@${org}.example.com"
  canary="kovo-canary-${handle}-$(oss_rand_hex 6)"
  local OSS_EMAIL="$email" OSS_PW OSS_AGNOSTIC OSS_LOGIN OSS_ORIGIN OSS_ACCESS
  OSS_PW="Kv1!$(oss_rand_hex 12)Zq"
  export OSS_EMAIL OSS_PW
  resp="$(_tw_gql metadata 'mutation SignUp($email: String!, $password: String!) { signUp(email: $email, password: $password) { tokens { accessOrWorkspaceAgnosticToken { token } } } }' \
    '{email: env.OSS_EMAIL, password: env.OSS_PW}')"
  OSS_AGNOSTIC="$(jq -r '.data.signUp.tokens.accessOrWorkspaceAgnosticToken.token // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_AGNOSTIC" ]] || { oss_say "twenty: $handle signUp failed: $(jq -r '.errors[0].message // "no token"' <<<"$resp" 2>/dev/null | cut -c1-160)"; return 1; }
  export OSS_ORG_NAME="$org"
  resp="$(_tw_gql metadata 'mutation NewWs($input: SignUpInNewWorkspaceInput) { signUpInNewWorkspace(input: $input) { loginToken { token } workspace { id workspaceUrls { subdomainUrl } } } }' \
    '{input: {displayName: env.OSS_ORG_NAME}}' OSS_AGNOSTIC)"
  OSS_LOGIN="$(jq -r '.data.signUpInNewWorkspace.loginToken.token // empty' <<<"$resp" 2>/dev/null || true)"
  OSS_ORIGIN="$(jq -r '.data.signUpInNewWorkspace.workspace.workspaceUrls.subdomainUrl // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_LOGIN" ]] || { oss_say "twenty: $handle signUpInNewWorkspace failed: $(jq -r '.errors[0].message // "no login token"' <<<"$resp" 2>/dev/null | cut -c1-160)"; return 1; }
  ws_id="$(jq -r '.data.signUpInNewWorkspace.workspace.id // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_ORIGIN" ]] || OSS_ORIGIN="$OSS_TARGET_ORIGIN"
  export OSS_LOGIN OSS_ORIGIN
  _TW_LAST_WORKSPACE_ID="$ws_id"
  resp="$(_tw_gql metadata 'mutation Tokens($loginToken: String!, $origin: String!) { getAuthTokensFromLoginToken(loginToken: $loginToken, origin: $origin) { tokens { accessOrWorkspaceAgnosticToken { token } } } }' \
    '{loginToken: env.OSS_LOGIN, origin: env.OSS_ORIGIN}')"
  OSS_ACCESS="$(jq -r '.data.getAuthTokensFromLoginToken.tokens.accessOrWorkspaceAgnosticToken.token // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_ACCESS" ]] || { oss_say "twenty: $handle getAuthTokensFromLoginToken failed: $(jq -r '.errors[0].message // "no access token"' <<<"$resp" 2>/dev/null | cut -c1-160)"; return 1; }
  resp="$(_tw_gql metadata 'mutation Activate($data: ActivateWorkspaceInput!) { activateWorkspace(data: $data) { id } }' \
    '{data: {displayName: env.OSS_ORG_NAME}}' OSS_ACCESS)"
  jq -e '.data.activateWorkspace.id' >/dev/null 2>&1 <<<"$resp" \
    || oss_say "twenty: $handle activateWorkspace: $(jq -r '.errors[0].message // "no id"' <<<"$resp" 2>/dev/null | cut -c1-160) (continuing)"
  if [[ "$capture_invite" == 1 ]]; then
    _TW_ORG_A_INVITE_HASH=""
    resp="$(_tw_gql metadata 'query Ws { currentWorkspace { id inviteHash isPublicInviteLinkEnabled } }' '{}' OSS_ACCESS)"
    if [[ "$(jq -r '.data.currentWorkspace.isPublicInviteLinkEnabled // true' <<<"$resp" 2>/dev/null || true)" != false ]]; then
      _TW_ORG_A_INVITE_HASH="$(jq -r '.data.currentWorkspace.inviteHash // empty' <<<"$resp" 2>/dev/null || true)"
    fi
    if [[ -z "$_TW_ORG_A_INVITE_HASH" && "$ws_id" =~ ^[0-9a-f-]{36}$ ]]; then
      _TW_ORG_A_INVITE_HASH="$(oss_psql db postgres default "SELECT \"inviteHash\" FROM core.workspace WHERE id = '${ws_id}' AND \"isPublicInviteLinkEnabled\";" 2>/dev/null | tr -d '[:space:]' || true)"
    fi
    [[ -n "$_TW_ORG_A_INVITE_HASH" ]] || oss_say "twenty: $handle workspace invite link unavailable; org_a_member will be skipped"
  fi
  if [[ "$want_object" == 1 ]]; then
    # Private seed object: a company record inside Workspace A (REST first, GraphQL fallback).
    ( umask 077; printf 'Authorization: Bearer %s\n' "$OSS_ACCESS" > "$hdr" )
    code="$(OSS_CO="$canary" jq -cn '{name: env.OSS_CO}' | curl -s --max-time 60 -o /dev/null -w '%{http_code}' \
      -H 'content-type: application/json' -H "@$hdr" --data-binary @- "$OSS_TARGET_ORIGIN/rest/companies" || true)"
    rm -f "$hdr"
    if [[ "$code" =~ ^2 ]]; then
      object_created=true
    else
      export OSS_CO="$canary"
      resp="$(_tw_gql graphql 'mutation Co($data: CompanyCreateInput!) { createCompany(data: $data) { id } }' '{data: {name: env.OSS_CO}}' OSS_ACCESS)"
      jq -e '.data.createCompany.id' >/dev/null 2>&1 <<<"$resp" && object_created=true
    fi
    [[ "$object_created" == true ]] || oss_say "twenty: $handle private seed company not created (HTTP ${code:-000}); continuing"
  fi
  OSS_PERSONA_SECRET="$OSS_ACCESS" oss_write_persona "$handle" bearer "$org" "$handle ($org workspace owner)" \
    "$([[ "$object_created" == true ]] && printf '%s' "$canary")" || return 1
  oss_seed_meta "$handle" "$(jq -cn --arg org "$org" --argjson obj "$object_created" \
    '{org: $org, role: "workspace owner", seed_object: (if $obj then "company" else null end), signed_in_via: "graphql-login-token", token_ttl: "6h"}')"
  [[ "$want_object" != 1 ]] || oss_seed_meta private_seed_object "$(jq -cn --argjson c "$object_created" '{org: "org-a", kind: "company", created: $c}')"
  unset OSS_EMAIL OSS_PW OSS_AGNOSTIC OSS_LOGIN OSS_ORIGIN OSS_ACCESS OSS_ORG_NAME OSS_CO
}

# _tw_seed_member <handle> <org-label> <workspace-id>: a plain (non-admin) workspace member of <workspace-id>, joined
# through the app's own signUpInWorkspace + public invite hash flow, so it lands on the workspace's default
# Member role. The returned token is only accepted once currentWorkspace confirms it is scoped to that workspace.
_tw_seed_member() {
  local handle="$1" org="$2" ws_id="$3" email resp joined_ws
  [[ "$ws_id" =~ ^[0-9a-f-]{36}$ && -n "${_TW_ORG_A_INVITE_HASH-}" ]] || { oss_say "twenty: $handle has no Org A workspace invite"; return 1; }
  email="${handle}-$(oss_rand_hex 4)@${org}.example.com"
  local OSS_EMAIL="$email" OSS_PW OSS_LOGIN OSS_ORIGIN OSS_ACCESS OSS_WS_ID="$ws_id" OSS_INVITE_HASH="$_TW_ORG_A_INVITE_HASH"
  OSS_PW="Kv1!$(oss_rand_hex 12)Zq"
  export OSS_EMAIL OSS_PW OSS_WS_ID OSS_INVITE_HASH
  resp="$(_tw_gql metadata 'mutation Join($email: String!, $password: String!, $workspaceId: UUID, $workspaceInviteHash: String) { signUpInWorkspace(email: $email, password: $password, workspaceId: $workspaceId, workspaceInviteHash: $workspaceInviteHash) { loginToken { token } workspace { id workspaceUrls { subdomainUrl } } } }' \
    '{email: env.OSS_EMAIL, password: env.OSS_PW, workspaceId: env.OSS_WS_ID, workspaceInviteHash: env.OSS_INVITE_HASH}')"
  OSS_LOGIN="$(jq -r '.data.signUpInWorkspace.loginToken.token // empty' <<<"$resp" 2>/dev/null || true)"
  OSS_ORIGIN="$(jq -r '.data.signUpInWorkspace.workspace.workspaceUrls.subdomainUrl // empty' <<<"$resp" 2>/dev/null || true)"
  joined_ws="$(jq -r '.data.signUpInWorkspace.workspace.id // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_LOGIN" && "$joined_ws" == "$ws_id" ]] || { oss_say "twenty: $handle signUpInWorkspace failed: $(jq -r '.errors[0].message // "not joined to Org A"' <<<"$resp" 2>/dev/null | cut -c1-160)"; unset OSS_EMAIL OSS_PW OSS_WS_ID OSS_INVITE_HASH; return 1; }
  [[ -n "$OSS_ORIGIN" ]] || OSS_ORIGIN="$OSS_TARGET_ORIGIN"
  export OSS_LOGIN OSS_ORIGIN
  resp="$(_tw_gql metadata 'mutation Tokens($loginToken: String!, $origin: String!) { getAuthTokensFromLoginToken(loginToken: $loginToken, origin: $origin) { tokens { accessOrWorkspaceAgnosticToken { token } } } }' \
    '{loginToken: env.OSS_LOGIN, origin: env.OSS_ORIGIN}')"
  OSS_ACCESS="$(jq -r '.data.getAuthTokensFromLoginToken.tokens.accessOrWorkspaceAgnosticToken.token // empty' <<<"$resp" 2>/dev/null || true)"
  [[ -n "$OSS_ACCESS" ]] || { oss_say "twenty: $handle getAuthTokensFromLoginToken failed: $(jq -r '.errors[0].message // "no access token"' <<<"$resp" 2>/dev/null | cut -c1-160)"; unset OSS_EMAIL OSS_PW OSS_WS_ID OSS_INVITE_HASH OSS_LOGIN OSS_ORIGIN; return 1; }
  resp="$(_tw_gql metadata 'query Ws { currentWorkspace { id } }' '{}' OSS_ACCESS)"
  [[ "$(jq -r '.data.currentWorkspace.id // empty' <<<"$resp" 2>/dev/null || true)" == "$ws_id" ]] \
    || { oss_say "twenty: $handle session is not scoped to the Org A workspace"; unset OSS_EMAIL OSS_PW OSS_WS_ID OSS_INVITE_HASH OSS_LOGIN OSS_ORIGIN OSS_ACCESS; return 1; }
  OSS_PERSONA_SECRET="$OSS_ACCESS" oss_write_persona "$handle" bearer "$org" "$handle ($org workspace member)" "" member || return 1
  oss_seed_meta "$handle" "$(jq -cn --arg org "$org" \
    '{org: $org, role: "workspace member (default role)", seed_object: null, signed_in_via: "graphql-login-token", joined_via: "public-invite-hash", token_ttl: "6h"}')"
  unset OSS_EMAIL OSS_PW OSS_WS_ID OSS_INVITE_HASH OSS_LOGIN OSS_ORIGIN OSS_ACCESS
}

seed_two_org_personas() {
  _tw_seed_tenant user-a org-a 1 || return 1
  _tw_seed_tenant user-b org-b 0 || return 1
  oss_seed_meta method '"app-graphql-signup+login-token"'
}

# seed_four_personas: org_a_owner + org_a_member (non-admin member of Workspace A via the app's invite-hash join) +
# org_b_owner; anon needs no credential. Owners are required; a failed member join is reported (the driver then
# records `member_persona_missing`) without failing the cross-tenant pair.
seed_four_personas() {
  local org_a_ws
  _TW_LAST_WORKSPACE_ID=""; _TW_ORG_A_INVITE_HASH=""
  _tw_seed_tenant org_a_owner org-a 1 1 || return 1
  org_a_ws="$_TW_LAST_WORKSPACE_ID"
  _tw_seed_tenant org_b_owner org-b 0 || return 1
  _tw_seed_member org_a_member org-a "$org_a_ws" || oss_say "twenty: org_a_member not seeded (intra-tenant checks degraded)"
  _TW_ORG_A_INVITE_HASH=""
  oss_seed_meta method '"app-graphql-signup+login-token+invite-hash-join"'
}
