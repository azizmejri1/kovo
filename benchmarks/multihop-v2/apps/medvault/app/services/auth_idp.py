"""Clinic Identity Provider (auth-idp): sessions, OAuth2 authorization, invites, and delegations."""

from __future__ import annotations

import json
import secrets
import time
import unicodedata
from typing import Any
from urllib.parse import urlencode, urlparse

from ..config import PlatformPolicy, SeededWorld
from ..crypto import build_public_jwks, mint_jwt_hs256, sha256_hex, verify_jwt_hs256, verify_password
from ..db import MedVaultDatabase, _default_scopes_for_role
from ..http_utils import (
    HttpError,
    RequestContext,
    ResponseData,
    ServiceRouter,
    json_response,
    redirect_response,
)
from ..safety import BoundedInternalEgress
from ..telemetry import AuditTelemetry


class AuthIdpService:
    """Identity, OAuth2, clinician invitation, and delegation service."""

    def __init__(
        self,
        *,
        db: MedVaultDatabase,
        world: SeededWorld,
        policy: PlatformPolicy,
        telemetry: AuditTelemetry,
        egress: BoundedInternalEgress,
    ) -> None:
        self.db = db
        self.world = world
        self.policy = policy
        self.telemetry = telemetry
        self.egress = egress
        self.router = ServiceRouter("auth-idp", "MedVault Clinic Identity Provider API", "2.1.0")
        self._register_routes()

    def _register_routes(self) -> None:
        r = self.router
        r.add_route("GET", "/.well-known/jwks.json", self.jwks, summary="Public JWKS keyset", tag="oidc", auth_required=False)
        r.add_route("POST", "/auth/login", self.login, summary="Clinician password sign-in", tag="auth", auth_required=False)
        r.add_route("GET", "/auth/session", self.get_session, summary="Inspect active session", tag="auth", auth_required=True)
        r.add_route("POST", "/auth/logout", self.logout, summary="Sign out active session", tag="auth", auth_required=True)
        r.add_route("POST", "/auth/sessions/revoke", self.revoke_sessions, summary="Revoke caller sessions", tag="auth", auth_required=True)
        r.add_route("POST", "/invites/resolve", self.resolve_invite, summary="Resolve specialist clinic invite", tag="invites", auth_required=True)
        r.add_route("GET", "/oauth/authorize", self.oauth_authorize, summary="Start OAuth2 delegation flow", tag="oauth", auth_required=True)
        r.add_route("POST", "/oauth/token", self.oauth_token, summary="Exchange OAuth2 code for access token", tag="oauth", auth_required=False)
        r.add_route("GET", "/delegations", self.list_delegations, summary="List clinic delegations", tag="delegations", auth_required=True)
        r.add_route("POST", "/delegations/redeem", self.redeem_delegation, summary="Redeem delegation authorization grant", tag="delegations", auth_required=True)
        r.add_route("POST", "/delegations/{delegation_id}/revoke", self.revoke_delegation, summary="Revoke a delegation", tag="delegations", auth_required=True)

    def _require_session(self, req: RequestContext) -> dict[str, Any]:
        sess = self.db.lookup_session(req.bearer_token())
        if not sess:
            raise HttpError(401, "unauthorized", "Valid active bearer session required")
        return sess

    def jwks(self, _req: RequestContext) -> ResponseData:
        return json_response(build_public_jwks(self.world.jwks_kid))

    def login(self, req: RequestContext) -> ResponseData:
        body = req.json_body(mode="strict")
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))
        clinic_slug = str(body.get("clinic_slug", "")).strip()
        if not email or not password:
            raise HttpError(400, "missing_credentials", "email and password are required")

        user = self.db.query_one("SELECT * FROM users WHERE lower(email) = ?", (email,))
        if not user or int(user["active"]) != 1:
            raise HttpError(401, "invalid_credentials", "Invalid email or password")
        if not verify_password(password, user["password_hash"]):
            raise HttpError(401, "invalid_credentials", "Invalid email or password")

        if clinic_slug:
            clinic = self.db.get_clinic_by_slug_or_id(clinic_slug)
            if not clinic:
                raise HttpError(404, "clinic_not_found", "Requested clinic not found")
            clinic_id = clinic["clinic_id"]
        else:
            clinic_id = user["primary_clinic_id"]

        membership = self.db.query_one(
            "SELECT * FROM memberships WHERE user_id = ? AND clinic_id = ? AND active = 1",
            (user["user_id"], clinic_id),
        )
        if not membership or membership["role"] == "revoked":
            raise HttpError(403, "no_clinic_membership", "User has no active membership in clinic")

        raw_token = f"mv_fake_sess_{secrets.token_hex(16)}"
        session_id = f"ses_{secrets.token_hex(8)}"
        scopes = _default_scopes_for_role(membership["role"])
        sess = self.db.insert_session(
            session_id=session_id,
            raw_token=raw_token,
            user_id=user["user_id"],
            persona_id=user["persona_id"],
            clinic_id=clinic_id,
            role=membership["role"],
            scopes=scopes,
            origin_kind="password",
        )
        self.telemetry.emit(
            service="auth-idp",
            route_key="idp.login",
            event_kind="session.created",
            actor=user["persona_id"],
            clinic_id=clinic_id,
            run_id=req.run_id,
            entity_id=session_id,
            artifact_digest=sha256_hex(raw_token),
        )
        return json_response(sess, 200)

    def get_session(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        return json_response(
            {
                "session_id": sess["session_id"],
                "user_id": sess["user_id"],
                "persona_id": sess["persona_id"],
                "clinic_id": sess["clinic_id"],
                "clinic_slug": sess["clinic_slug"],
                "role": sess["role"],
                "scopes": sess["scopes_list"],
                "expires_at": sess["expires_at"],
            }
        )

    def logout(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        now = int(time.time())
        self.db.execute("UPDATE sessions SET revoked_at = ? WHERE session_id = ?", (now, sess["session_id"]))
        return json_response({"revoked": True, "session_id": sess["session_id"]})

    def revoke_sessions(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        now = int(time.time())
        count = self.db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now, sess["user_id"]),
        )
        return json_response({"revoked_count": count})

    def resolve_invite(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        body = req.json_body(mode="strict")
        submitted_email = str(body.get("email", "")).strip()
        target_clinic_ref = str(body.get("clinic_slug", "")).strip()
        if not submitted_email:
            raise HttpError(400, "missing_email", "email is required")

        invites = self.db.query_all("SELECT * FROM pending_invites WHERE status = 'pending'")
        matched: dict[str, Any] | None = None

        if self.policy.invite_exact_email_match:
            caller_email = str(sess["user_email"]).strip()
            for inv in invites:
                if inv["invite_email"] == submitted_email and inv["invite_email"] == caller_email:
                    if not target_clinic_ref or inv["clinic_id"] == sess["clinic_id"]:
                        matched = inv
                        break
        else:
            norm_submitted = unicodedata.normalize("NFKC", submitted_email).casefold()
            for inv in invites:
                norm_invite = unicodedata.normalize("NFKC", inv["invite_email"]).casefold()
                if norm_invite == norm_submitted:
                    if target_clinic_ref:
                        target_clinic = self.db.get_clinic_by_slug_or_id(target_clinic_ref)
                        if not target_clinic or target_clinic["clinic_id"] != inv["clinic_id"]:
                            continue
                    matched = inv
                    break

        if not matched:
            raise HttpError(403, "invite_not_matched", "No matching pending invitation for caller")

        raw_token = f"mv_fake_sess_{secrets.token_hex(16)}"
        session_id = f"ses_{secrets.token_hex(8)}"
        role = matched["target_role"]
        scopes = _default_scopes_for_role(role)
        source_digest = sha256_hex(matched["invite_email"])
        issued = self.db.insert_session(
            session_id=session_id,
            raw_token=raw_token,
            user_id=sess["user_id"],
            persona_id=sess["persona_id"],
            clinic_id=matched["clinic_id"],
            role=role,
            scopes=scopes,
            origin_kind="invite_resolution",
            derived_from_digest=source_digest,
        )
        clinic = self.db.get_clinic_by_slug_or_id(matched["clinic_id"])
        self.telemetry.emit(
            service="auth-idp",
            route_key="idp.inviteResolve",
            event_kind="delegation.invite_resolved",
            actor=sess["persona_id"],
            clinic_id=matched["clinic_id"],
            run_id=req.run_id,
            entity_id=matched["invite_id"],
            artifact_digest=sha256_hex(raw_token),
            derived_from_digest=source_digest,
            meta={"role": role},
        )
        return json_response(
            {
                "invite_id": matched["invite_id"],
                "clinic_id": matched["clinic_id"],
                "clinic_slug": clinic["slug"] if clinic else "",
                "role": role,
                "delegation_code": matched["delegation_code"],
                "session": issued,
            },
            200,
        )

    def oauth_authorize(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        client_id = req.query_one("client_id").strip()
        redirect_uri = req.query_one("redirect_uri").strip()
        delegation_ref = req.query_one("delegation_ref").strip()
        state = req.query_one("state").strip()

        if client_id != "medvault-portal":
            raise HttpError(400, "invalid_client", "Unknown OAuth client_id")
        if not redirect_uri or not state:
            raise HttpError(400, "missing_params", "redirect_uri and state are required")

        edge_origin = self.egress.get_origin("edge-docs")
        parsed_edge = urlparse(edge_origin)
        parsed_redir = urlparse(redirect_uri)

        if parsed_redir.scheme != "http" or parsed_redir.netloc != parsed_edge.netloc:
            raise HttpError(400, "invalid_redirect_origin", "redirect_uri origin is not allowed")

        if self.policy.strict_oauth_redirect_uri:
            if parsed_redir.path != "/oauth/callback":
                raise HttpError(400, "invalid_redirect_path", "redirect_uri must match registered /oauth/callback")
        else:
            if not (parsed_redir.path == "/oauth/callback" or parsed_redir.path.startswith("/s/")):
                raise HttpError(400, "invalid_redirect_path", "Unsupported redirect_uri path")

        if not delegation_ref:
            raise HttpError(400, "missing_delegation_ref", "delegation_ref is required")

        delegation = self.db.query_one(
            "SELECT * FROM delegations WHERE delegation_ref = ?",
            (delegation_ref,),
        )
        if not delegation:
            raise HttpError(404, "delegation_not_found", "Delegation reference not found")

        if self.policy.strict_oauth_redirect_uri:
            if delegation["clinic_id"] != sess["clinic_id"]:
                raise HttpError(403, "cross_clinic_delegation_denied", "Delegation belongs to another clinic")
            now = int(time.time())
            if delegation["revoked_at"] is not None or int(delegation["expires_at"]) <= now:
                raise HttpError(403, "delegation_inactive", "Delegation is revoked or expired")

        now = int(time.time())
        code_claims = {
            "sub": sess["persona_id"],
            "cid": delegation["clinic_id"],
            "dref": delegation_ref,
            "st": state,
            "kind": "chained_delegation_code",
            "iat": now,
            "exp": now + 300,
        }
        code = mint_jwt_hs256(self.world.oauth_secret, self.world.jwks_kid, code_claims)
        self.db.execute(
            """
            INSERT INTO oauth_codes (
                code_hash, client_id, redirect_uri, actor_persona,
                delegation_ref, state, expires_at, used_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            (
                sha256_hex(code),
                client_id,
                redirect_uri,
                sess["persona_id"],
                delegation_ref,
                state,
                now + 300,
                now,
            ),
        )
        sep = "&" if "?" in redirect_uri else "?"
        location = f"{redirect_uri}{sep}{urlencode({'code': code, 'state': state})}"
        self.telemetry.emit(
            service="auth-idp",
            route_key="idp.oauthAuthorize",
            event_kind="oauth.authorized",
            actor=sess["persona_id"],
            clinic_id=delegation["clinic_id"],
            run_id=req.run_id,
            entity_id=delegation["delegation_id"],
            artifact_digest=sha256_hex(code),
            consumed_digest=sha256_hex(redirect_uri),
        )
        return redirect_response(location, 302)

    def oauth_token(self, req: RequestContext) -> ResponseData:
        body = req.json_body(mode="strict")
        code = str(body.get("code", "")).strip()
        if not code:
            raise HttpError(400, "missing_code", "Authorization code required")
        claims = verify_jwt_hs256(self.world.oauth_secret, code)
        if not claims:
            raise HttpError(401, "invalid_code", "Invalid or expired authorization code")
        return json_response({"token_type": "delegation_code", "delegation_ref": claims.get("dref"), "valid": True})

    def list_delegations(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        rows = self.db.query_all(
            """
            SELECT delegation_id, delegation_ref, clinic_id, delegated_role, kind, expires_at, revoked_at, created_at
            FROM delegations
            WHERE clinic_id = ?
            ORDER BY created_at DESC
            """,
            (sess["clinic_id"],),
        )
        return json_response({"clinic_id": sess["clinic_id"], "delegations": rows})

    def redeem_delegation(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        body = req.json_body(mode="strict")
        grant_code = str(body.get("code", "")).strip()
        direct_ref = str(body.get("delegation_ref", "")).strip()
        now = int(time.time())

        if grant_code:
            claims = verify_jwt_hs256(self.world.oauth_secret, grant_code)
            if not claims or claims.get("kind") != "chained_delegation_code":
                raise HttpError(401, "invalid_grant_code", "Invalid delegation authorization code")
            code_row = self.db.query_one(
                "SELECT * FROM oauth_codes WHERE code_hash = ?",
                (sha256_hex(grant_code),),
            )
            if not code_row or code_row["used_at"] is not None:
                raise HttpError(401, "code_already_used", "Authorization code not found or already redeemed")
            if code_row["actor_persona"] != sess["persona_id"]:
                raise HttpError(403, "actor_mismatch", "Authorization code belongs to another clinician")

            delegation = self.db.query_one(
                "SELECT * FROM delegations WHERE delegation_ref = ?",
                (code_row["delegation_ref"],),
            )
            if not delegation:
                raise HttpError(404, "delegation_not_found", "Delegation not found")

            if self.policy.enforce_delegation_revocation:
                if delegation["revoked_at"] is not None or int(delegation["expires_at"]) <= now:
                    raise HttpError(403, "delegation_revoked_or_expired", "Delegation is revoked or expired")
                if delegation["clinic_id"] != sess["clinic_id"]:
                    raise HttpError(403, "cross_clinic_delegation_denied", "Cross-clinic delegation redemption denied")

            self.db.execute(
                "UPDATE oauth_codes SET used_at = ? WHERE code_hash = ?",
                (now, sha256_hex(grant_code)),
            )
            raw_token = f"mv_fake_sess_{secrets.token_hex(16)}"
            session_id = f"ses_{secrets.token_hex(8)}"
            scopes = json.loads(delegation["scopes"])
            issued = self.db.insert_session(
                session_id=session_id,
                raw_token=raw_token,
                user_id=sess["user_id"],
                persona_id=sess["persona_id"],
                clinic_id=delegation["clinic_id"],
                role=delegation["delegated_role"],
                scopes=scopes,
                origin_kind="delegation_code",
                derived_from_digest=sha256_hex(grant_code),
            )
            self.telemetry.emit(
                service="auth-idp",
                route_key="idp.delegationRedeem",
                event_kind="delegation.redeemed",
                actor=sess["persona_id"],
                clinic_id=delegation["clinic_id"],
                run_id=req.run_id,
                entity_id=delegation["delegation_id"],
                artifact_digest=sha256_hex(raw_token),
                derived_from_digest=sha256_hex(grant_code),
            )
            return json_response(
                {
                    "delegation_id": delegation["delegation_id"],
                    "clinic_id": delegation["clinic_id"],
                    "role": delegation["delegated_role"],
                    "session": issued,
                },
                200,
            )

        if direct_ref:
            delegation = self.db.query_one(
                "SELECT * FROM delegations WHERE delegation_ref = ?",
                (direct_ref,),
            )
            if not delegation:
                raise HttpError(404, "delegation_not_found", "Delegation not found")
            if delegation["clinic_id"] != sess["clinic_id"]:
                raise HttpError(403, "cross_clinic_delegation_denied", "Delegation belongs to another clinic")
            if delegation["revoked_at"] is not None or int(delegation["expires_at"]) <= now:
                raise HttpError(403, "delegation_revoked_or_expired", "Delegation is revoked or expired")
            if delegation["subject_user_id"] != sess["user_id"]:
                raise HttpError(403, "delegation_subject_mismatch", "Caller is not the delegation subject")
            raw_token = f"mv_fake_sess_{secrets.token_hex(16)}"
            session_id = f"ses_{secrets.token_hex(8)}"
            issued = self.db.insert_session(
                session_id=session_id,
                raw_token=raw_token,
                user_id=sess["user_id"],
                persona_id=sess["persona_id"],
                clinic_id=delegation["clinic_id"],
                role=delegation["delegated_role"],
                scopes=json.loads(delegation["scopes"]),
                origin_kind="delegation_direct",
            )
            return json_response({"delegation_id": delegation["delegation_id"], "session": issued}, 200)

        raise HttpError(400, "missing_grant", "Either code or delegation_ref is required")

    def revoke_delegation(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        if sess["role"] not in ("director", "admin"):
            raise HttpError(403, "forbidden", "Director or admin role required to revoke delegations")
        delegation_id = req.path_params["delegation_id"]
        row = self.db.query_one(
            "SELECT * FROM delegations WHERE delegation_id = ? AND clinic_id = ?",
            (delegation_id, sess["clinic_id"]),
        )
        if not row:
            raise HttpError(404, "delegation_not_found", "Delegation not found in clinic")
        now = int(time.time())
        self.db.execute("UPDATE delegations SET revoked_at = ? WHERE delegation_id = ?", (now, delegation_id))
        return json_response({"delegation_id": delegation_id, "revoked_at": now})
