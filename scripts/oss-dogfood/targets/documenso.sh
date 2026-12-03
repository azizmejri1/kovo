#!/usr/bin/env bash
# shellcheck shell=bash
# Kovo OSS dogfood target plugin: Documenso (Next.js/React Router + tRPC + Prisma + Postgres).
#
# Plugin contract (see scripts/oss-dogfood-vm.sh):
#   * Sourcing this file has NO side effects: it only defines TARGET_* metadata and functions.
#   * The functions run as root INSIDE the disposable VM (shipped via `declare -f`), with the driver's
#     helpers (oss_say, oss_rand_hex, oss_compose, oss_wait_http, oss_psql, oss_cookie_header,
#     oss_write_persona, oss_seed_meta) and OSS_TARGET_DIR / OSS_PERSONA_DIR / OSS_TARGET_HOST /
#     OSS_TARGET_PORT / OSS_TARGET_ORIGIN in scope.
#   * Every secret is generated inside the VM, kept in 0600 files under /work, and never printed or
#     placed on a curl/jq argv (JSON bodies are built from env vars and sent over stdin).
#
# Tenancy: every signup creates the user's own personal organisation + team, so user-a and user-b
# are separate tenants by construction. Signup goes through the app's own email-password API; the
# verification mail is caught by a VM-local Mailpit (no external SMTP) and the link token is
# redeemed through the app's own verify-email endpoint (SQL emailVerified fallback if no mail lands).
#
# CSRF: since v2.x the app mounts an Origin-check middleware on /api/auth/*, /api/trpc/*, /api/v2/*,
# /api/files/* (apps/remix/server/csrf-middleware.ts): every non-GET request without a bearer must carry
# `Origin` exactly equal to new URL(NEXT_PUBLIC_WEBAPP_URL).origin or it gets a bare HTTP 403. All
# mutations below therefore send `Origin: $OSS_TARGET_ORIGIN` (== NEXT_PUBLIC_WEBAPP_URL in compose).

TARGET_NAME="documenso"
TARGET_REPO_URL="https://github.com/documenso/documenso.git"
TARGET_STACK="Next.js + tRPC + Prisma + Postgres"
TARGET_SECURITY_URL="https://github.com/documenso/documenso/security/policy"
TARGET_DEFAULT_REF="v2.22.0"
TARGET_PORT="3000"
TARGET_APP_SERVICE="documenso"
TARGET_TENANCY_MODEL="personal organisation + team per user (Org A / Org B)"
TARGET_SEED_STRATEGY="app signup (/api/auth/email-password/signup, same-origin Origin header) + Mailpit verify-email + csrf/authorize sign-in; private folder via tRPC"
TARGET_IMAGE="documenso/documenso"
TARGET_MAILPIT_IMAGE="axllent/mailpit:v1.34.1"
TARGET_MAILPIT_API_PORT="18025"

start_target_in_vm() {
  local tag="${REF:-$TARGET_DEFAULT_REF}"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || tag="$TARGET_DEFAULT_REF"
  ( umask 077; cat > "$OSS_TARGET_DIR/.env" <<ENV
OSS_PG_PASSWORD=$(oss_rand_hex 16)
OSS_NEXTAUTH_SECRET=$(oss_rand_hex 32)
OSS_ENC_KEY=$(oss_rand_hex 32)
OSS_ENC_KEY2=$(oss_rand_hex 32)
OSS_CERT_PASSPHRASE=$(oss_rand_hex 16)
ENV
  )
  # Throwaway self-signed signing certificate (the app health-checks it); never leaves the VM.
  install -d -m 0755 "$OSS_TARGET_DIR/cert"
  if command -v openssl >/dev/null 2>&1; then
    local pass
    pass="$(grep '^OSS_CERT_PASSPHRASE=' "$OSS_TARGET_DIR/.env" | cut -d= -f2)"
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=kovo-oss-dogfood" \
      -keyout "$OSS_TARGET_DIR/cert/key.pem" -out "$OSS_TARGET_DIR/cert/cert.pem" >/dev/null 2>&1 \
      && OSS_CERT_PASS="$pass" openssl pkcs12 -export -out "$OSS_TARGET_DIR/cert/cert.p12" \
        -inkey "$OSS_TARGET_DIR/cert/key.pem" -in "$OSS_TARGET_DIR/cert/cert.pem" -passout env:OSS_CERT_PASS >/dev/null 2>&1 \
      || oss_say "documenso: signing certificate generation failed (health may report a certificate warning)"
    rm -f "$OSS_TARGET_DIR/cert/key.pem"
  fi
  [[ -f "$OSS_TARGET_DIR/cert/cert.p12" ]] || : > "$OSS_TARGET_DIR/cert/cert.p12"
  chmod 0644 "$OSS_TARGET_DIR/cert/cert.p12"
  cat > "$OSS_TARGET_DIR/compose.yml" <<YAML
# Minimal pinned stack derived from documenso/documenso docker/production/compose.yml @ ${tag}.
# Local Postgres + VM-local Mailpit SMTP sink; email/password auth only; no OAuth, no external mail.
services:
  database:
    image: postgres:15
    environment:
      POSTGRES_USER: documenso
      POSTGRES_PASSWORD: \${OSS_PG_PASSWORD}
      POSTGRES_DB: documenso
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U documenso -d documenso"]
      interval: 5s
      timeout: 5s
      retries: 60
  mailpit:
    image: ${TARGET_MAILPIT_IMAGE}
    ports:
      - "127.0.0.1:${TARGET_MAILPIT_API_PORT}:8025"
  documenso:
    image: ${TARGET_IMAGE}:${tag}
    depends_on:
      database:
        condition: service_healthy
      mailpit:
        condition: service_started
    ports:
      - "127.0.0.1:${OSS_TARGET_PORT}:3000"
    extra_hosts:
      - "${OSS_TARGET_HOST}:127.0.0.1"
    environment:
      PORT: "3000"
      NEXTAUTH_SECRET: \${OSS_NEXTAUTH_SECRET}
      NEXT_PRIVATE_ENCRYPTION_KEY: \${OSS_ENC_KEY}
      NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY: \${OSS_ENC_KEY2}
      NEXT_PUBLIC_WEBAPP_URL: ${OSS_TARGET_ORIGIN}
      NEXT_PRIVATE_INTERNAL_WEBAPP_URL: http://localhost:3000
      NEXT_PRIVATE_DATABASE_URL: postgresql://documenso:\${OSS_PG_PASSWORD}@database:5432/documenso
      NEXT_PRIVATE_DIRECT_DATABASE_URL: postgresql://documenso:\${OSS_PG_PASSWORD}@database:5432/documenso
      NEXT_PUBLIC_UPLOAD_TRANSPORT: database
      NEXT_PRIVATE_SMTP_TRANSPORT: smtp-auth
      NEXT_PRIVATE_SMTP_HOST: mailpit
      NEXT_PRIVATE_SMTP_PORT: "1025"
      NEXT_PRIVATE_SMTP_UNSAFE_IGNORE_TLS: "true"
      NEXT_PRIVATE_SMTP_FROM_NAME: Kovo Dogfood
      NEXT_PRIVATE_SMTP_FROM_ADDRESS: noreply@documenso.example.com
      NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH: /opt/documenso/cert.p12
      NEXT_PRIVATE_SIGNING_PASSPHRASE: \${OSS_CERT_PASSPHRASE}
      NEXT_PUBLIC_DISABLE_SIGNUP: "false"
    volumes:
      - ${OSS_TARGET_DIR}/cert/cert.p12:/opt/documenso/cert.p12:ro
YAML
  oss_say "documenso: pulling + starting ${TARGET_IMAGE}:${tag} (postgres:15, mailpit)"
  oss_compose pull -q >/dev/null
  oss_compose up -d >/dev/null
}

wait_for_target_health() {
  # /api/health answers 200 for ok/warning (e.g. certificate warning) and 500 only on hard errors.
  oss_wait_http "$OSS_TARGET_ORIGIN/api/health" 900 '^200$'
}

# _ds_post_json <path> <jq-filter> [extra curl args...]: POST a JSON body built by jq from env vars
# (secrets never on argv), body over stdin; prints the HTTP status. Sends the same-origin `Origin`
# header the app's CSRF middleware requires (a browser sends it on every same-origin fetch POST).
_ds_post_json() {
  local path="$1" filter="$2"; shift 2
  jq -cn "$filter" | curl -s --max-time 60 -o "$OSS_PERSONA_DIR/.resp" -w '%{http_code}' \
    -H 'content-type: application/json' -H "Origin: $OSS_TARGET_ORIGIN" -H "Referer: $OSS_TARGET_ORIGIN/" \
    --data-binary @- "$@" "$OSS_TARGET_ORIGIN$path"
}

# _ds_verify_email <email>: redeem the signup verification token from the VM-local Mailpit inbox.
_ds_verify_email() {
  local email="$1" id="" token="" i
  for i in $(seq 1 30); do
    id="$(curl -s --max-time 10 "http://127.0.0.1:${TARGET_MAILPIT_API_PORT}/api/v1/search?query=to:${email}" \
      | jq -r '.messages[0].ID // empty' 2>/dev/null || true)"
    [[ -n "$id" ]] && break
    sleep 2
  done
  if [[ -n "$id" ]]; then
    token="$(curl -s --max-time 10 "http://127.0.0.1:${TARGET_MAILPIT_API_PORT}/api/v1/message/${id}" \
      | jq -r '(.Text // "") + " " + (.HTML // "")' | grep -oE '/verify-email/[A-Za-z0-9_-]{8,}' | head -n 1 | cut -d/ -f3)"
  fi
  if [[ -n "$token" ]] && [[ "$(OSS_TOKEN="$token" _ds_post_json /api/auth/email-password/verify-email '{token: env.OSS_TOKEN}')" =~ ^2 ]]; then
    printf 'mailpit-verify-email\n'
    return 0
  fi
  # Fallback: mark the address verified directly (the app's own login still gates the session).
  oss_psql database documenso documenso "UPDATE \"User\" SET \"emailVerified\" = now() WHERE email = '${email}';" >/dev/null || return 1
  printf 'sql-email-verified-fallback\n'
}

# _ds_seed_tenant <handle> <org-label> <seed-object 0|1>
_ds_seed_tenant() {
  local handle="$1" org="$2" want_object="$3" email pwfile jar code verified canary team_id cookie object_created=false
  email="${handle}-$(oss_rand_hex 4)@${org}.example.com"
  canary="kovo-canary-${handle}-$(oss_rand_hex 6)"
  pwfile="$OSS_PERSONA_DIR/.${handle}.pw"; jar="$OSS_PERSONA_DIR/.${handle}.jar"
  ( umask 077; printf 'Kv1!%sZq' "$(oss_rand_hex 12)" > "$pwfile" )
  code="$(OSS_NAME="$handle" OSS_EMAIL="$email" OSS_PW="$(<"$pwfile")" \
    _ds_post_json /api/auth/email-password/signup '{name: env.OSS_NAME, email: env.OSS_EMAIL, password: env.OSS_PW}')"
  [[ "$code" =~ ^2 ]] || { oss_say "documenso: $handle signup failed (HTTP $code: $(jq -r '.code // .message // empty' "$OSS_PERSONA_DIR/.resp" 2>/dev/null | cut -c1-80))"; rm -f "$pwfile"; return 1; }
  verified="$(_ds_verify_email "$email")" || { oss_say "documenso: $handle email verification failed"; rm -f "$pwfile"; return 1; }
  : > "$jar"
  local csrf
  csrf="$(curl -s --max-time 30 -c "$jar" -b "$jar" "$OSS_TARGET_ORIGIN/api/auth/csrf" | jq -r '.csrfToken // empty')"
  [[ -n "$csrf" ]] || { oss_say "documenso: $handle csrf token unavailable"; rm -f "$pwfile"; return 1; }
  code="$(OSS_EMAIL="$email" OSS_PW="$(<"$pwfile")" OSS_CSRF="$csrf" _ds_post_json /api/auth/email-password/authorize \
    '{email: env.OSS_EMAIL, password: env.OSS_PW, csrfToken: env.OSS_CSRF}' -c "$jar" -b "$jar")"
  rm -f "$pwfile"
  grep -qE '[[:space:]](__Secure-)?sessionId[[:space:]]' "$jar" || { oss_say "documenso: $handle sign-in failed (HTTP $code)"; rm -f "$jar"; return 1; }
  if [[ "$want_object" == 1 ]]; then
    # Private seed object: a folder owned by the user's own team (team id from the app's own DB).
    team_id="$(oss_psql database documenso documenso "SELECT t.id FROM \"Team\" t JOIN \"Organisation\" o ON o.id = t.\"organisationId\" JOIN \"User\" u ON u.id = o.\"ownerUserId\" WHERE u.email = '${email}' ORDER BY t.id LIMIT 1;" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$team_id" =~ ^[0-9]+$ ]]; then
      code="$(OSS_FOLDER="$canary" _ds_post_json /api/trpc/folder.createFolder '{json: {name: env.OSS_FOLDER, type: "DOCUMENT"}}' \
        -b "$jar" -H "x-team-id: $team_id")"
      [[ "$code" =~ ^2 ]] && object_created=true
    fi
    [[ "$object_created" == true ]] || oss_say "documenso: $handle private seed folder not created (HTTP ${code:-000}); continuing"
  fi
  cookie="$(oss_cookie_header "$jar")"
  rm -f "$jar" "$OSS_PERSONA_DIR/.resp"
  OSS_PERSONA_SECRET="$cookie" oss_write_persona "$handle" cookie "$org" "$handle ($org owner)" \
    "$([[ "$object_created" == true ]] && printf '%s' "$canary")" || return 1
  oss_seed_meta "$handle" "$(jq -cn --arg org "$org" --arg v "$verified" --argjson obj "$object_created" \
    '{org: $org, role: "owner", email_verification: $v, seed_object: (if $obj then "folder" else null end), signed_in_via: "csrf+authorize"}')"
  [[ "$want_object" != 1 ]] || oss_seed_meta private_seed_object "$(jq -cn --argjson c "$object_created" '{org: "org-a", kind: "folder", created: $c}')"
}

seed_two_org_personas() {
  _ds_seed_tenant user-a org-a 1 || return 1
  _ds_seed_tenant user-b org-b 0 || return 1
  oss_seed_meta method '"app-signup+app-signin"'
}
