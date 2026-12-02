#!/usr/bin/env bash
# shellcheck shell=bash
# Kovo OSS dogfood target plugin: Formbricks (Next.js App Router + Server Actions + Prisma + Postgres).
#
# Plugin contract (see scripts/oss-dogfood-vm.sh):
#   * Sourcing this file has NO side effects: it only defines TARGET_* metadata and three functions.
#   * The functions run as root INSIDE the disposable VM (shipped via `declare -f`), with the driver's
#     helpers (oss_say, oss_rand_hex, oss_compose, oss_wait_http, oss_psql, oss_cookie_header,
#     oss_write_persona, oss_seed_meta) and OSS_TARGET_DIR / OSS_PERSONA_DIR / OSS_TARGET_HOST /
#     OSS_TARGET_PORT / OSS_TARGET_ORIGIN in scope.
#   * Every secret (DB password, app secrets, persona passwords, session cookies) is generated inside
#     the VM, stored only in 0600 files under /work, and never printed or placed on a curl/jq argv.
#
# Tenancy: the community edition allows ONE organization per instance (a second organization is gated
# behind the enterprise multi-org license), so both organizations + owner memberships are seeded as
# SQL fixtures in the target's own Postgres (pgcrypto bcrypt hashes, verified by the app's bcryptjs).
# Both personas then sign in through the app's OWN NextAuth credentials endpoint, which proves the
# fixture credentials are live sessions the app itself issued.

TARGET_NAME="formbricks"
TARGET_REPO_URL="https://github.com/formbricks/formbricks.git"
TARGET_STACK="Next.js App Router + Server Actions + Prisma + Postgres"
TARGET_SECURITY_URL="https://github.com/formbricks/formbricks/security/policy"
TARGET_DEFAULT_REF="4.9.7"
TARGET_PORT="3000"
TARGET_APP_SERVICE="formbricks"
TARGET_TENANCY_MODEL="organization (Org A / Org B), each with one project + production/development environments"
TARGET_SEED_STRATEGY="SQL fixture users/orgs/memberships (pgcrypto bcrypt) + app NextAuth credentials sign-in (/api/auth/callback/credentials)"
TARGET_IMAGE="ghcr.io/formbricks/formbricks"

start_target_in_vm() {
  local tag="${REF:-$TARGET_DEFAULT_REF}"
  tag="${tag#v}"
  [[ "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || tag="$TARGET_DEFAULT_REF"
  ( umask 077; cat > "$OSS_TARGET_DIR/.env" <<ENV
OSS_PG_PASSWORD=$(oss_rand_hex 16)
OSS_NEXTAUTH_SECRET=$(oss_rand_hex 32)
OSS_ENCRYPTION_KEY=$(oss_rand_hex 32)
OSS_CRON_SECRET=$(oss_rand_hex 32)
ENV
  )
  cat > "$OSS_TARGET_DIR/compose.yml" <<YAML
# Minimal pinned stack derived from formbricks/formbricks docker/docker-compose.yml @ ${tag}.
# Local Postgres (pgvector) + Valkey; email/password auth only; no OAuth, no SMTP, no telemetry.
services:
  postgres:
    image: pgvector/pgvector:pg17
    environment:
      POSTGRES_PASSWORD: \${OSS_PG_PASSWORD}
      POSTGRES_DB: formbricks
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres || exit 1"]
      interval: 5s
      timeout: 3s
      retries: 60
  redis:
    image: valkey/valkey@sha256:12ba4f45a7c3e1d0f076acd616cb230834e75a77e8516dde382720af32832d6d
    command: valkey-server --appendonly yes
    healthcheck:
      test: ["CMD", "valkey-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 30
  formbricks:
    image: ${TARGET_IMAGE}:${tag}
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    ports:
      - "127.0.0.1:${OSS_TARGET_PORT}:3000"
    extra_hosts:
      - "${OSS_TARGET_HOST}:127.0.0.1"
    environment:
      WEBAPP_URL: ${OSS_TARGET_ORIGIN}
      NEXTAUTH_URL: ${OSS_TARGET_ORIGIN}
      DATABASE_URL: postgresql://postgres:\${OSS_PG_PASSWORD}@postgres:5432/formbricks?schema=public
      NEXTAUTH_SECRET: \${OSS_NEXTAUTH_SECRET}
      ENCRYPTION_KEY: \${OSS_ENCRYPTION_KEY}
      CRON_SECRET: \${OSS_CRON_SECRET}
      REDIS_URL: redis://redis:6379
      EMAIL_VERIFICATION_DISABLED: "1"
      PASSWORD_RESET_DISABLED: "1"
      TELEMETRY_DISABLED: "1"
YAML
  oss_say "formbricks: pulling + starting ${TARGET_IMAGE}:${tag} (postgres pgvector:pg17, valkey)"
  oss_compose pull -q >/dev/null
  oss_compose up -d >/dev/null
}

wait_for_target_health() {
  oss_wait_http "$OSS_TARGET_ORIGIN/health" 900 '^200$'
}

# _fb_seed_tenant <handle> <org-label>: SQL fixture (user + org + owner membership + project + envs),
# then the app's own NextAuth credentials sign-in. Writes the persona file; prints nothing secret.
_fb_seed_tenant() {
  local handle="$1" org="$2" uid oid pid canary email pwfile jar csrf code cookie
  uid="c$(oss_rand_hex 12)"; oid="c$(oss_rand_hex 12)"; pid="c$(oss_rand_hex 12)"
  canary="kovo-canary-${handle}-$(oss_rand_hex 6)"
  email="${handle}-$(oss_rand_hex 4)@${org}.example.com"
  pwfile="$OSS_PERSONA_DIR/.${handle}.pw"; jar="$OSS_PERSONA_DIR/.${handle}.jar"
  ( umask 077; printf 'Kv1!%s' "$(oss_rand_hex 12)" > "$pwfile" )
  # Hex-only identifiers + password ("Kv1!" + hex): no SQL quoting hazards. The SQL (including the
  # password) reaches psql over stdin, never argv, and psql output is discarded.
  local pw
  pw="$(<"$pwfile")"
  oss_compose exec -T postgres psql -X -q -t -A -v ON_ERROR_STOP=1 -U postgres -d formbricks >/dev/null <<SQL || return 1
CREATE EXTENSION IF NOT EXISTS pgcrypto;
BEGIN;
INSERT INTO "User" (id, created_at, updated_at, name, email, email_verified, password)
  VALUES ('${uid}', now(), now(), '${handle}', '${email}', now(), crypt('${pw}', gen_salt('bf', 10)));
INSERT INTO "Organization" (id, created_at, updated_at, name) VALUES ('${oid}', now(), now(), '${org}');
INSERT INTO "Membership" ("organizationId", "userId", accepted, role) VALUES ('${oid}', '${uid}', true, 'owner');
INSERT INTO "Project" (id, created_at, updated_at, name, "organizationId") VALUES ('${pid}', now(), now(), '${canary}', '${oid}');
INSERT INTO "Environment" (id, created_at, updated_at, type, "projectId")
  VALUES ('c$(oss_rand_hex 12)', now(), now(), 'production', '${pid}'), ('c$(oss_rand_hex 12)', now(), now(), 'development', '${pid}');
COMMIT;
SQL
  : > "$jar"
  csrf="$(curl -s --max-time 30 -c "$jar" -b "$jar" "$OSS_TARGET_ORIGIN/api/auth/csrf" | jq -r '.csrfToken // empty')"
  [[ -n "$csrf" ]] || { oss_say "formbricks: $handle csrf token unavailable"; return 1; }
  code="$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" \
    -X POST "$OSS_TARGET_ORIGIN/api/auth/callback/credentials" \
    --data-urlencode "csrfToken=$csrf" --data-urlencode "email=$email" --data-urlencode "password@$pwfile" \
    --data-urlencode "callbackUrl=$OSS_TARGET_ORIGIN/" --data-urlencode "json=true")"
  rm -f "$pwfile"
  grep -q 'next-auth.session-token' "$jar" || { oss_say "formbricks: $handle sign-in failed (HTTP $code)"; rm -f "$jar"; return 1; }
  # The app itself must accept the session (GET /api/auth/session returns the signed-in user).
  [[ "$(curl -s --max-time 30 -b "$jar" "$OSS_TARGET_ORIGIN/api/auth/session" | jq -r '.user.email // empty')" == "$email" ]] \
    || { oss_say "formbricks: $handle session not accepted"; rm -f "$jar"; return 1; }
  cookie="$(oss_cookie_header "$jar")"
  rm -f "$jar"
  OSS_PERSONA_SECRET="$cookie" oss_write_persona "$handle" cookie "$org" "$handle ($org owner)" "$canary" || return 1
  oss_seed_meta "$handle" "$(jq -cn --arg org "$org" '{org: $org, role: "owner", seed_object: "project+environments", signed_in_via: "nextauth-credentials"}')"
}

seed_two_org_personas() {
  _fb_seed_tenant user-a org-a || return 1
  _fb_seed_tenant user-b org-b || return 1
  oss_seed_meta method '"sql-fixture+app-signin"'
  oss_seed_meta private_seed_object '{"org":"org-a","kind":"project","created":true}'
}
