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
TARGET_SEED_STRATEGY="app signup (/api/auth/email-password/signup, same-origin Origin header) + Mailpit verify-email + csrf/authorize sign-in; private folder via tRPC; org_a_member via tRPC organisation invite (MEMBER) + accept"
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

# _ds_mail_token <email> <link-path>: token of the newest `/<link-path>/<token>` link in <email>'s VM-local Mailpit
# inbox. Scans the newest few messages so an earlier mail (e.g. an organisation invite) never shadows the one
# wanted (e.g. verify-email). Prints the token only (stdout; the caller captures it, never logs it).
# The token is read from a quote-bounded HTML `href` first: react-email renders adjacent buttons as sibling `<a>`
# tags with no whitespace between them, so the plain-text part glues the next button label onto the URL (the
# v2.22.0 organisation invite reads `.../organisation/invite/<token>Decline ...`, and that over-long token is
# rejected with NOT_FOUND/404). The plain-text part is only a last resort; callers verify the result server-side.
_ds_mail_token() {
  local email="$1" link="$2" ids id msg token="" i
  for i in $(seq 1 30); do
    ids="$(curl -s --max-time 10 "http://127.0.0.1:${TARGET_MAILPIT_API_PORT}/api/v1/search?query=to:${email}" \
      | jq -r '.messages[0:5][]?.ID // empty' 2>/dev/null || true)"
    for id in $ids; do
      [[ "$id" =~ ^[A-Za-z0-9_-]+$ ]] || continue
      msg="$(curl -s --max-time 10 "http://127.0.0.1:${TARGET_MAILPIT_API_PORT}/api/v1/message/${id}" || true)"
      token="$(jq -r '.HTML // ""' <<<"$msg" 2>/dev/null \
        | grep -oE "href=[\"'][^\"' ]*/${link}/[A-Za-z0-9_-]{8,}[\"'?#]" | head -n 1 | sed -E 's#.*/##; s#.$##' || true)"
      [[ -n "$token" ]] || token="$(jq -r '.Text // ""' <<<"$msg" 2>/dev/null \
        | grep -oE "/${link}/[A-Za-z0-9_-]{8,}" | head -n 1 | sed 's#.*/##' || true)"
      [[ -n "$token" ]] && { printf '%s\n' "$token"; return 0; }
    done
    sleep 2
  done
  return 1
}

# _ds_verify_email <email>: redeem the signup verification token from the VM-local Mailpit inbox.
_ds_verify_email() {
  local email="$1" token=""
  token="$(_ds_mail_token "$email" verify-email || true)"
  if [[ -n "$token" ]] && [[ "$(OSS_TOKEN="$token" _ds_post_json /api/auth/email-password/verify-email '{token: env.OSS_TOKEN}')" =~ ^2 ]]; then
    printf 'mailpit-verify-email\n'
    return 0
  fi
  # Fallback: mark the address verified directly (the app's own login still gates the session).
  oss_psql database documenso documenso "UPDATE \"User\" SET \"emailVerified\" = now() WHERE email = '${email}';" >/dev/null || return 1
  printf 'sql-email-verified-fallback\n'
}

# _ds_invite_member <owner-jar> <owner-email> <member-email>: the Org A owner invites <member-email> as a plain
# MEMBER (non-owner, non-admin) through the app's own tRPC route. The invite row is written before the mail is
# sent, so a mail failure still leaves a redeemable invite. Sets _DS_ORG_A_ID on success.
_ds_invite_member() {
  local jar="$1" owner_email="$2" member_email="$3" org_id code pending
  org_id="$(oss_psql database documenso documenso "SELECT o.id FROM \"Organisation\" o JOIN \"User\" u ON u.id = o.\"ownerUserId\" WHERE u.email = '${owner_email}' ORDER BY o.\"createdAt\" LIMIT 1;" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "$org_id" =~ ^[A-Za-z0-9_-]+$ ]] || { oss_say "documenso: Org A organisation id unavailable; member invite skipped"; return 1; }
  code="$(OSS_ORG_ID="$org_id" OSS_MEMBER_EMAIL="$member_email" _ds_post_json /api/trpc/organisation.member.invite.createMany \
    '{json: {organisationId: env.OSS_ORG_ID, invitations: [{email: env.OSS_MEMBER_EMAIL, organisationRole: "MEMBER"}]}}' -b "$jar")"
  pending="$(oss_psql database documenso documenso "SELECT count(*) FROM \"OrganisationMemberInvite\" WHERE email = '${member_email}' AND \"organisationId\" = '${org_id}' AND \"organisationRole\" = 'MEMBER';" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "$pending" =~ ^[1-9][0-9]*$ ]] || { oss_say "documenso: org_a member invite not created (HTTP ${code:-000})"; return 1; }
  _DS_ORG_A_ID="$org_id"
}

# _ds_accept_member_invite <member-email>: redeem the Org A invite through the app's own (maybe-authenticated) tRPC
# accept route, then require a real OrganisationMember row in Org A. The Mailpit link token is tried first; if it is
# missing or does not produce a membership, the PENDING invite's token is read from the app DB and redeemed through
# the same route (so a mail-template change can never silently drop the member persona). Prints how the token was
# obtained. Tokens stay in locals/env (never argv, never logged); only the tRPC error code is surfaced on failure.
_ds_accept_member_invite() {
  local email="$1" mail_token="" db_token="" token via code="" joined="" err=""
  [[ "${_DS_ORG_A_ID-}" =~ ^[A-Za-z0-9_-]+$ ]] || return 1
  mail_token="$(_ds_mail_token "$email" organisation/invite || true)"
  for via in mailpit-invite db-invite-token-fallback; do
    if [[ "$via" == mailpit-invite ]]; then
      token="$mail_token"
    else
      db_token="$(oss_psql database documenso documenso "SELECT token FROM \"OrganisationMemberInvite\" WHERE email = '${email}' AND \"organisationId\" = '${_DS_ORG_A_ID}' AND status = 'PENDING' ORDER BY \"createdAt\" DESC LIMIT 1;" 2>/dev/null | tr -d '[:space:]' || true)"
      # Already redeemed (or same token as the mail link): nothing new to try.
      [[ -n "$db_token" && "$db_token" != "$mail_token" ]] || continue
      token="$db_token"
    fi
    [[ "$token" =~ ^[A-Za-z0-9_-]{8,}$ ]] || continue
    code="$(OSS_TOKEN="$token" _ds_post_json /api/trpc/organisation.member.invite.accept '{json: {token: env.OSS_TOKEN}}')"
    joined="$(oss_psql database documenso documenso "SELECT count(*) FROM \"OrganisationMember\" m JOIN \"User\" u ON u.id = m.\"userId\" WHERE u.email = '${email}' AND m.\"organisationId\" = '${_DS_ORG_A_ID}';" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$joined" =~ ^[1-9][0-9]*$ ]]; then
      printf '%s\n' "$via"
      return 0
    fi
    err="$(jq -r '.error.json.data.code // .error.data.code // empty' "$OSS_PERSONA_DIR/.resp" 2>/dev/null | tr -cd 'A-Z_' | cut -c1-40 || true)"
    oss_say "documenso: org_a member invite not accepted via ${via} (HTTP ${code:-000}${err:+ ${err}})"
  done
  [[ -n "$code" ]] || oss_say "documenso: org_a member invite token unavailable (mail and DB)"
  return 1
}

# _ds_seed_tenant <handle> <org-label> <seed-object 0|1> [role owner|member] [email] [invite-member-email]
#   owner (default): signs up into its own personal organisation; with <invite-member-email> it also invites that
#                    address into its organisation as a plain MEMBER while its session is live.
#   member:          <email> must already be invited (see _ds_invite_member); the invite is accepted before sign-in.
_ds_seed_tenant() {
  local handle="$1" org="$2" want_object="$3" role="${4:-owner}" email="${5-}" invite_email="${6-}"
  local pwfile jar code verified canary team_id cookie object_created=false joined_via="" invited=false
  [[ "$role" == owner || "$role" == member ]] || { oss_say "documenso: $handle invalid role"; return 1; }
  [[ -n "$email" ]] || email="${handle}-$(oss_rand_hex 4)@${org}.example.com"
  canary="kovo-canary-${handle}-$(oss_rand_hex 6)"
  pwfile="$OSS_PERSONA_DIR/.${handle}.pw"; jar="$OSS_PERSONA_DIR/.${handle}.jar"
  ( umask 077; printf 'Kv1!%sZq' "$(oss_rand_hex 12)" > "$pwfile" )
  code="$(OSS_NAME="$handle" OSS_EMAIL="$email" OSS_PW="$(<"$pwfile")" \
    _ds_post_json /api/auth/email-password/signup '{name: env.OSS_NAME, email: env.OSS_EMAIL, password: env.OSS_PW}')"
  [[ "$code" =~ ^2 ]] || { oss_say "documenso: $handle signup failed (HTTP $code: $(jq -r '.code // .message // empty' "$OSS_PERSONA_DIR/.resp" 2>/dev/null | cut -c1-80))"; rm -f "$pwfile"; return 1; }
  verified="$(_ds_verify_email "$email")" || { oss_say "documenso: $handle email verification failed"; rm -f "$pwfile"; return 1; }
  if [[ "$role" == member ]]; then
    joined_via="$(_ds_accept_member_invite "$email")" || { oss_say "documenso: $handle could not join $org as a member"; rm -f "$pwfile"; return 1; }
  fi
  : > "$jar"
  local csrf
  csrf="$(curl -s --max-time 30 -c "$jar" -b "$jar" "$OSS_TARGET_ORIGIN/api/auth/csrf" | jq -r '.csrfToken // empty')"
  [[ -n "$csrf" ]] || { oss_say "documenso: $handle csrf token unavailable"; rm -f "$pwfile"; return 1; }
  code="$(OSS_EMAIL="$email" OSS_PW="$(<"$pwfile")" OSS_CSRF="$csrf" _ds_post_json /api/auth/email-password/authorize \
    '{email: env.OSS_EMAIL, password: env.OSS_PW, csrfToken: env.OSS_CSRF}' -c "$jar" -b "$jar")"
  rm -f "$pwfile"
  grep -qE '[[:space:]](__Secure-)?sessionId[[:space:]]' "$jar" || { oss_say "documenso: $handle sign-in failed (HTTP $code)"; rm -f "$jar"; return 1; }
  if [[ -n "$invite_email" && "$role" == owner ]]; then
    _ds_invite_member "$jar" "$email" "$invite_email" && invited=true
  fi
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
  OSS_PERSONA_SECRET="$cookie" oss_write_persona "$handle" cookie "$org" "$handle ($org $role)" \
    "$([[ "$object_created" == true ]] && printf '%s' "$canary")" "$role" || return 1
  oss_seed_meta "$handle" "$(jq -cn --arg org "$org" --arg role "$role" --arg v "$verified" --argjson obj "$object_created" \
    --arg joined "$joined_via" --argjson invited "$invited" \
    '{org: $org, role: $role, email_verification: $v, seed_object: (if $obj then "folder" else null end), signed_in_via: "csrf+authorize"}
      + (if $joined == "" then {} else {joined_via: $joined} end) + (if $invited then {member_invited: true} else {} end)')"
  [[ "$want_object" != 1 ]] || oss_seed_meta private_seed_object "$(jq -cn --argjson c "$object_created" '{org: "org-a", kind: "folder", created: $c}')"
}

seed_two_org_personas() {
  _ds_seed_tenant user-a org-a 1 || return 1
  _ds_seed_tenant user-b org-b 0 || return 1
  oss_seed_meta method '"app-signup+app-signin"'
}

# seed_four_personas: org_a_owner + org_a_member (a plain MEMBER invited into Org A through the app's own invite
# flow) + org_b_owner; anon needs no credential. Owners are required; a failed member join is reported (the driver
# then records `member_persona_missing`) without failing the cross-tenant pair.
seed_four_personas() {
  local member_email
  member_email="org_a_member-$(oss_rand_hex 4)@org-a.example.com"
  _DS_ORG_A_ID=""
  _ds_seed_tenant org_a_owner org-a 1 owner "" "$member_email" || return 1
  _ds_seed_tenant org_b_owner org-b 0 owner || return 1
  if [[ -n "$_DS_ORG_A_ID" ]]; then
    _ds_seed_tenant org_a_member org-a 0 member "$member_email" || oss_say "documenso: org_a_member not seeded (intra-tenant checks degraded)"
  else
    oss_say "documenso: org_a_member not seeded (no Org A invite; intra-tenant checks degraded)"
  fi
  oss_seed_meta method '"app-signup+app-invite+app-signin"'
}
