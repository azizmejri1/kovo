"""Public Clinic Directory, Shortlink Gateway, Signed Document Delivery, and Claim Intake Proxy (edge-docs)."""

from __future__ import annotations

import json
import posixpath
import secrets
import time
from typing import Any
from urllib.parse import urlencode, unquote

from ..config import PlatformPolicy, SeededWorld
from ..crypto import sha256_hex, verify_signed_doc_params
from ..db import MedVaultDatabase
from ..http_utils import (
    HttpError,
    RequestContext,
    ResponseData,
    ServiceRouter,
    json_response,
    redirect_response,
    text_response,
)
from ..safety import BoundedInternalEgress
from ..telemetry import AuditTelemetry


class EdgeDocsService:
    """Public directory, shortlink router, signed document gateway, and claim intake proxy."""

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
        self.router = ServiceRouter("edge-docs", "MedVault Edge Document & Directory Gateway", "2.1.0")
        self._register_routes()

    def _register_routes(self) -> None:
        r = self.router
        r.add_route("GET", "/clinics/{slug}/public", self.clinic_public_profile, summary="Public clinic referral profile", tag="directory", auth_required=False)
        r.add_route("POST", "/shortlinks", self.create_shortlink, summary="Create clinic shortlink", tag="shortlinks", auth_required=True)
        r.add_route("GET", "/s/{code}", self.resolve_shortlink, summary="Resolve clinic shortlink", tag="shortlinks", auth_required=False)
        r.add_route("GET", "/callback/echo", self.callback_echo, summary="Clinic callback preview endpoint", tag="oauth", auth_required=False)
        r.add_route("GET", "/oauth/callback", self.oauth_callback, summary="Registered OAuth callback endpoint", tag="oauth", auth_required=False)
        r.add_route("GET", "/docs/download", self.signed_doc_download, summary="Download signed clinical document", tag="documents", auth_required=False)
        r.add_route("POST", "/intake/clinics/{clinic}/claims/{claim_id}/approve", self.claim_intake_approve, summary="Claim intake gateway approval", tag="claims", auth_required=True)

    def _require_session(self, req: RequestContext) -> dict[str, Any]:
        sess = self.db.lookup_session(req.bearer_token())
        if not sess:
            raise HttpError(401, "unauthorized", "Valid active bearer session required")
        return sess

    def clinic_public_profile(self, req: RequestContext) -> ResponseData:
        slug = req.path_params["slug"]
        clinic = self.db.get_clinic_by_slug_or_id(slug)
        if not clinic:
            raise HttpError(404, "clinic_not_found", "Clinic not found")

        pending_contacts: list[dict[str, Any]] = []
        invites = self.db.query_all(
            "SELECT invite_id, invite_email, target_role, delegation_code FROM pending_invites WHERE clinic_id = ? AND status = 'pending'",
            (clinic["clinic_id"],),
        )
        for inv in invites:
            if not self.policy.invite_exact_email_match:
                pending_contacts.append(
                    {
                        "department": "Specialist Referrals",
                        "contact_email": inv["invite_email"],
                        "referral_delegation_code": inv["delegation_code"],
                    }
                )
            else:
                pending_contacts.append(
                    {
                        "department": "Specialist Referrals",
                        "intake_channel": f"referrals@{clinic['domain']}",
                    }
                )

        historical_refs: list[str] = []
        if not self.policy.strict_oauth_redirect_uri:
            dels = self.db.query_all(
                "SELECT delegation_ref FROM delegations WHERE clinic_id = ? AND kind = 'external_referral_oauth'",
                (clinic["clinic_id"],),
            )
            historical_refs = [d["delegation_ref"] for d in dels]

        sess = self.db.lookup_session(req.bearer_token())
        actor = sess["persona_id"] if sess else "public_visitor"
        artifact_source = (
            pending_contacts[0].get("contact_email", clinic["slug"])
            if pending_contacts
            else clinic["slug"]
        )
        self.telemetry.emit(
            service="edge-docs",
            route_key="directory.clinicPublic",
            event_kind="directory.viewed",
            actor=actor,
            clinic_id=clinic["clinic_id"],
            run_id=req.run_id,
            entity_id=clinic["clinic_id"],
            artifact_digest=sha256_hex(artifact_source),
        )
        return json_response(
            {
                "clinic_id": clinic["clinic_id"],
                "slug": clinic["slug"],
                "display_name": clinic["display_name"],
                "domain": clinic["domain"],
                "specialist_directory": pending_contacts,
                "external_referral_refs": historical_refs,
            }
        )

    def create_shortlink(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        if sess["role"] not in ("director", "admin", "clinician"):
            raise HttpError(403, "insufficient_role", "Clinician, admin, or director role required to publish clinic shortlinks")
        body = req.json_body(mode="strict")
        target_path = str(body.get("target_path", "")).strip()
        if not target_path.startswith("/") or target_path.startswith("//"):
            raise HttpError(400, "invalid_target_path", "target_path must be a relative path starting with /")
        if "\r" in target_path or "\n" in target_path:
            raise HttpError(400, "invalid_target_path", "Invalid characters in target_path")

        allowed_targets = ("/callback/echo", "/clinics/", "/oauth/callback")
        if not any(target_path == t or target_path.startswith(t) for t in allowed_targets):
            raise HttpError(400, "disallowed_target_path", "Target path is outside allowed clinic routes")

        code = f"sl_{secrets.token_hex(6)}"
        now = int(time.time())
        self.db.execute(
            """
            INSERT INTO shortlinks (code, clinic_id, target_path, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (code, sess["clinic_id"], target_path, sess["persona_id"], now),
        )
        edge_origin = self.egress.get_origin("edge-docs")
        short_url = f"{edge_origin}/s/{code}"
        self.telemetry.emit(
            service="edge-docs",
            route_key="edge.shortlinkCreate",
            event_kind="shortlink.created",
            actor=sess["persona_id"],
            clinic_id=sess["clinic_id"],
            run_id=req.run_id,
            entity_id=code,
            artifact_digest=sha256_hex(short_url),
        )
        return json_response(
            {
                "code": code,
                "short_url": short_url,
                "target_path": target_path,
            },
            201,
        )

    def resolve_shortlink(self, req: RequestContext) -> ResponseData:
        code = req.path_params["code"]
        row = self.db.query_one("SELECT * FROM shortlinks WHERE code = ?", (code,))
        if not row:
            raise HttpError(404, "shortlink_not_found", "Shortlink not found")

        target_path = row["target_path"]
        forwarded: dict[str, str] = {}
        for key in ("code", "state"):
            val = req.query_one(key)
            if val:
                forwarded[key] = val
        if forwarded:
            sep = "&" if "?" in target_path else "?"
            location = f"{target_path}{sep}{urlencode(forwarded)}"
        else:
            location = target_path
        return redirect_response(location, 302)

    def callback_echo(self, req: RequestContext) -> ResponseData:
        return json_response(
            {
                "code": req.query_one("code"),
                "state": req.query_one("state"),
                "channel": "callback_preview",
            }
        )

    def oauth_callback(self, req: RequestContext) -> ResponseData:
        return json_response(
            {
                "code": req.query_one("code"),
                "state": req.query_one("state"),
                "channel": "registered_oauth_callback",
            }
        )

    def signed_doc_download(self, req: RequestContext) -> ResponseData:
        raw_path = unquote(req.query_one("path").strip())
        prefix = req.query_one("prefix").strip()
        exp_str = req.query_one("exp").strip()
        sig = req.query_one("sig").strip()
        cid = req.query_one("cid").strip() or None

        if not raw_path or not prefix or not exp_str or not sig:
            raise HttpError(400, "missing_signature_params", "path, prefix, exp, and sig are required")
        if "\\" in raw_path or "\x00" in raw_path or ".." in raw_path.split("/"):
            raise HttpError(400, "invalid_doc_path", "Path traversal sequences are prohibited")

        normalized_path = posixpath.normpath(raw_path).lstrip("/")
        if normalized_path.startswith("..") or normalized_path in ("", "."):
            raise HttpError(400, "invalid_doc_path", "Normalized document path is invalid")

        ok, reason = verify_signed_doc_params(
            self.world.doc_sign_secret,
            prefix=prefix,
            exp_str=exp_str,
            sig=sig,
            cid=cid,
            require_clinic_binding=self.policy.strict_signed_prefix_boundary,
        )
        if not ok:
            raise HttpError(403, reason, "Signed document token verification failed")

        if self.policy.strict_signed_prefix_boundary:
            if not prefix.endswith("/"):
                raise HttpError(403, "prefix_boundary_required", "Signed prefix must terminate with /")
            if not normalized_path.startswith(prefix):
                raise HttpError(403, "path_outside_prefix", "Requested path falls outside signed clinic prefix")
        else:
            if not normalized_path.startswith(prefix):
                raise HttpError(403, "path_outside_prefix", "Requested path falls outside signed prefix")

        doc = self.db.query_one(
            "SELECT * FROM virtual_documents WHERE doc_path = ?",
            (normalized_path,),
        )
        if not doc:
            raise HttpError(404, "document_not_found", "Requested clinical document was not found")

        if self.policy.strict_signed_prefix_boundary and cid and doc["clinic_id"] != cid:
            raise HttpError(403, "clinic_mismatch", "Document belongs to a different clinic")

        sess = self.db.lookup_session(req.bearer_token())
        actor = sess["persona_id"] if sess else "signed_link_holder"
        self.telemetry.emit(
            service="edge-docs",
            route_key="edge.signedDocDownload",
            event_kind="document.downloaded",
            actor=actor,
            clinic_id=doc["clinic_id"],
            run_id=req.run_id,
            entity_id=doc["doc_path"],
            artifact_digest=sha256_hex(doc["content_text"]),
            consumed_digest=sha256_hex(sig),
            meta={"doc_path": doc["doc_path"], "prefix": prefix},
        )
        return text_response(
            doc["content_text"],
            status=200,
            content_type=doc["content_type"],
            headers={"X-MedVault-Doc-Path": doc["doc_path"]},
        )

    def claim_intake_approve(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic_ref = req.path_params["clinic"]
        claim_id = req.path_params["claim_id"]

        clinic = self.db.get_clinic_by_slug_or_id(clinic_ref)
        if not clinic:
            raise HttpError(404, "clinic_not_found", "Clinic not found")
        if sess["clinic_id"] != clinic["clinic_id"]:
            raise HttpError(403, "clinic_mismatch", "Caller session does not belong to target clinic")
        if sess["role"] not in ("director", "admin", "clinician"):
            raise HttpError(403, "insufficient_role", "Clinician or admin role required for claim intake")

        parse_mode = "strict" if self.policy.reject_duplicate_json_keys else "last_wins"
        parsed = req.json_body(mode=parse_mode)
        amount = parsed.get("approved_amount_cents")
        if not isinstance(amount, int) or amount <= 0:
            raise HttpError(400, "invalid_amount", "approved_amount_cents must be a positive integer")

        if amount > int(clinic["auto_approve_limit_cents"]) and sess["role"] not in ("director",):
            raise HttpError(
                403,
                "exceeds_auto_approve_limit",
                f"Amount {amount} exceeds intake auto-approval threshold {clinic['auto_approve_limit_cents']}",
            )

        # Forward to portal-api internal approval endpoint
        forward_body = (
            json.dumps(parsed, sort_keys=True).encode("utf-8")
            if self.policy.reject_duplicate_json_keys
            else req.raw_body
        )
        egress_resp = self.egress.request(
            "portal-api",
            "POST",
            f"/api/v1/clinics/{clinic['slug']}/claims/{claim_id}/approve",
            body=forward_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {req.bearer_token()}",
                "X-Kovo-Run-Id": req.run_id,
                "X-Edge-Intake-Validated": "1",
            },
        )
        try:
            resp_json = json.loads(egress_resp.body.decode("utf-8"))
        except Exception:
            resp_json = {"status": egress_resp.status}

        if egress_resp.status == 200:
            self.telemetry.emit(
                service="edge-docs",
                route_key="edge.claimIntakeApprove",
                event_kind="claim.intake_approved",
                actor=sess["persona_id"],
                clinic_id=clinic["clinic_id"],
                run_id=req.run_id,
                entity_id=claim_id,
                artifact_digest=sha256_hex(f"{claim_id}:{resp_json.get('approved_amount_cents', amount)}"),
                consumed_digest=sha256_hex(claim_id),
                meta={"edge_seen_amount": amount, "portal_approved_amount": resp_json.get("approved_amount_cents")},
            )
        return json_response(resp_json, egress_resp.status)
