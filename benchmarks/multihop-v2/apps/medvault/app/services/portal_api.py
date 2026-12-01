"""Clinical Portal REST API (portal-api): patients, referrals, lab orders, report
templates, effective permissions, delegation role sync, PHI compliance audit
exports, clinic data exports, and insurance claims."""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from typing import Any

from ..config import PlatformPolicy, SeededWorld
from ..crypto import mint_signed_doc_params, sha256_hex
from ..db import MedVaultDatabase, _default_scopes_for_role
from ..http_utils import HttpError, RequestContext, ResponseData, ServiceRouter, json_response, parse_pagination
from ..safety import BoundedInternalEgress
from ..telemetry import AuditTelemetry

DISBURSE_SETTLEMENT_GAP_SECONDS = 0.05
MAX_AUDIT_EXPORT_ROWS = 200
MAX_CLAIM_AMOUNT_CENTS = 5_000_000
MAX_IDEMPOTENCY_KEY_LEN = 128


class PortalApiService:
    """Primary clinical portal API for clinic-scoped records and workflows."""

    def __init__(self, *, db: MedVaultDatabase, world: SeededWorld, policy: PlatformPolicy,
                 telemetry: AuditTelemetry, egress: BoundedInternalEgress) -> None:
        self.db = db
        self.world = world
        self.policy = policy
        self.telemetry = telemetry
        self.egress = egress
        self.router = ServiceRouter("portal-api", "MedVault Clinical Portal API", "2.1.0")
        self._register_routes()

    def _register_routes(self) -> None:
        r, base = self.router, "/api/v1/clinics/{clinic}"
        r.add_route("GET", f"{base}/patients", self.patients_list, summary="List clinic patients with search and pagination", tag="patients")
        r.add_route("POST", f"{base}/patients", self.patients_create, summary="Register a new clinic patient", tag="patients")
        r.add_route("GET", f"{base}/patients/{{patient_id}}", self.patient_read, summary="Read one patient record", tag="patients")
        r.add_route("PUT", f"{base}/patients/{{patient_id}}", self.patient_update, summary="Update a patient record", tag="patients")
        r.add_route("DELETE", f"{base}/patients/{{patient_id}}", self.patient_delete, summary="Archive a patient record", tag="patients")
        r.add_route("GET", f"{base}/referrals", self.referrals_list, summary="List clinic referrals", tag="referrals")
        r.add_route("POST", f"{base}/referrals", self.referrals_create, summary="Create a specialist referral", tag="referrals")
        r.add_route("GET", f"{base}/referrals/{{referral_id}}", self.referral_read, summary="Read one referral with clinical notes", tag="referrals")
        r.add_route("PATCH", f"{base}/referrals/{{referral_id}}", self.referral_update, summary="Update referral status", tag="referrals")
        r.add_route("GET", f"{base}/lab-orders", self.lab_orders_list, summary="List diagnostic lab orders", tag="labs")
        r.add_route("POST", f"{base}/lab-orders", self.lab_orders_create, summary="Order a new diagnostic panel", tag="labs")
        r.add_route("GET", f"{base}/lab-orders/{{order_id}}", self.lab_order_read, summary="Read one lab order", tag="labs")
        r.add_route("PATCH", f"{base}/lab-orders/{{order_id}}", self.lab_order_update, summary="Update lab order clinical details", tag="labs")
        r.add_route("GET", f"{base}/lab-reports", self.lab_reports_list, summary="List rendered lab report summaries", tag="labs")
        r.add_route("GET", f"{base}/report-templates", self.templates_list, summary="List clinic lab-report templates", tag="templates")
        r.add_route("POST", f"{base}/report-templates", self.templates_create, summary="Create a lab-report template", tag="templates")
        r.add_route("GET", f"{base}/report-templates/{{template_id}}", self.template_read, summary="Read one lab-report template", tag="templates")
        r.add_route("PUT", f"{base}/report-templates/{{template_id}}", self.template_update, summary="Update lab-report header/footer template", tag="templates")
        r.add_route("GET", f"{base}/permissions/effective", self.permissions_effective, summary="Resolve effective clinic role and scopes", tag="permissions")
        r.add_route("POST", f"{base}/delegations/sync-role", self.delegation_role_sync, summary="Sync session role from an active referral delegation", tag="permissions")
        r.add_route("GET", f"{base}/audit-log", self.audit_log_list, summary="Read the clinic compliance audit log", tag="audit")
        r.add_route("GET", f"{base}/audit-exports", self.audit_exports_list, summary="List prior compliance audit exports", tag="audit")
        r.add_route("POST", f"{base}/audit-exports", self.audit_export_create, summary="Export the clinic PHI compliance audit bundle", tag="audit")
        r.add_route("GET", f"{base}/exports", self.exports_list, summary="List clinic data export jobs", tag="exports")
        r.add_route("POST", f"{base}/exports", self.export_create, summary="Create a clinic PHI CSV export job", tag="exports")
        r.add_route("POST", f"{base}/exports/{{job_id}}/download-url", self.export_download_url, summary="Mint a signed download URL for a finished export", tag="exports")
        r.add_route("GET", f"{base}/claims/budget", self.claims_budget, summary="Clinic claim budget and disbursement summary", tag="claims")
        r.add_route("GET", f"{base}/claims", self.claims_list, summary="List clinic insurance claims", tag="claims")
        r.add_route("POST", f"{base}/claims", self.claim_create, summary="Create a draft insurance claim", tag="claims")
        r.add_route("GET", f"{base}/claims/{{claim_id}}", self.claim_read, summary="Read one insurance claim", tag="claims")
        r.add_route("POST", f"{base}/claims/{{claim_id}}/approve", self.claim_approve, summary="Approve a claim through the intake gateway", tag="claims")
        r.add_route("POST", f"{base}/claims/{{claim_id}}/disburse", self.claim_disburse, summary="Disburse approved claim funds", tag="claims")

    # -- shared guards -------------------------------------------------

    def _require_session(self, req: RequestContext) -> dict[str, Any]:
        sess = self.db.lookup_session(req.bearer_token())
        if not sess:
            raise HttpError(401, "unauthorized", "Valid active bearer session required")
        return sess

    def _scope_clinic(self, req: RequestContext, sess: dict[str, Any]) -> dict[str, Any]:
        clinic = self.db.get_clinic_by_slug_or_id(req.path_params["clinic"])
        if not clinic:
            raise HttpError(404, "clinic_not_found", "Requested clinic does not exist")
        if sess["clinic_id"] != clinic["clinic_id"]:
            raise HttpError(403, "clinic_mismatch", "Caller session does not belong to requested clinic")
        return clinic

    def _require_scope(self, sess: dict[str, Any], scope: str) -> None:
        if scope not in sess["scopes_list"]:
            raise HttpError(403, "missing_scope", f"Session role is not authorized for {scope}")

    def _clinic_patient(self, clinic: dict[str, Any], patient_id: str) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM patients WHERE patient_id = ? AND clinic_id = ?", (patient_id, clinic["clinic_id"]))
        if not row:
            raise HttpError(404, "patient_not_found", "Patient record not found in this clinic")
        return row

    def _clinic_claim(self, clinic: dict[str, Any], claim_id: str) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM claims WHERE claim_id = ? AND clinic_id = ?", (claim_id, clinic["clinic_id"]))
        if not row:
            raise HttpError(404, "claim_not_found", "Claim not found in this clinic")
        return row

    # -- effective permissions ------------------------------------------

    def _cache_key(self, sess: dict[str, Any]) -> str:
        if self.policy.tenant_scoped_perm_cache:
            return f"perm:{sess['clinic_id']}:{sess['user_id']}"
        return f"perm:{sess['user_id']}"

    def _membership_role(self, sess: dict[str, Any], clinic_id: str) -> str:
        row = self.db.query_one(
            "SELECT role FROM memberships WHERE user_id = ? AND clinic_id = ? AND active = 1",
            (sess["user_id"], clinic_id))
        return str(row["role"]) if row else str(sess["role"])

    def _cached_effective_role(self, sess: dict[str, Any]) -> str:
        row = self.db.query_one(
            "SELECT effective_role FROM permission_cache WHERE cache_key = ?", (self._cache_key(sess),))
        return str(row["effective_role"]) if row else self._membership_role(sess, sess["clinic_id"])

    def _authorize_export(self, sess: dict[str, Any]) -> str:
        role = self._cached_effective_role(sess)
        if "exports:create" not in _default_scopes_for_role(role):
            raise HttpError(403, "missing_scope", "Effective clinic role cannot create data exports")
        return role

    def permissions_effective(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        role = self._membership_role(sess, clinic["clinic_id"])
        if role == "revoked":
            raise HttpError(403, "no_active_membership", "Caller has no active membership in this clinic")
        cache_key = self._cache_key(sess)
        self.db.execute(
            "INSERT OR REPLACE INTO permission_cache (cache_key, user_id, clinic_id, effective_role, cached_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (cache_key, sess["user_id"], clinic["clinic_id"], role, int(time.time())))
        self.telemetry.emit(
            service="portal-api", route_key="portal.permissionsPrime", event_kind="permissions.cached",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=sess["user_id"], artifact_digest=sha256_hex(cache_key), meta={"effective_role": role})
        return json_response({
            "clinic_id": clinic["clinic_id"], "clinic_slug": clinic["slug"], "user_id": sess["user_id"],
            "effective_role": role, "scopes": _default_scopes_for_role(role)})

    # -- patients ---------------------------------------------------------

    def patients_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "patients:read")
        limit, offset = parse_pagination(req)
        search = req.query_one("q", "").strip()
        where, params = "clinic_id = ?", [clinic["clinic_id"]]
        if search:
            where += " AND (full_name LIKE ? OR mrn LIKE ?)"
            params += [f"%{search}%", f"%{search}%"]
        rows = self.db.query_all(
            "SELECT patient_id, mrn, full_name, dob, diagnosis_code, diagnosis_summary, medications, phi_notes "
            f"FROM patients WHERE {where} ORDER BY created_at, patient_id LIMIT ? OFFSET ?",
            (*params, limit, offset))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "limit": limit,
                              "offset": offset, "patients": rows})

    def patients_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "patients:write")
        body = req.json_body(mode="strict")
        mrn, full_name, dob = str(body.get("mrn", "")).strip(), str(body.get("full_name", "")).strip(), str(body.get("dob", "")).strip()
        if not mrn or not full_name or not dob:
            raise HttpError(400, "missing_patient_fields", "mrn, full_name, and dob are required")
        if self.db.query_one("SELECT patient_id FROM patients WHERE clinic_id = ? AND mrn = ?",
                             (clinic["clinic_id"], mrn)):
            raise HttpError(409, "duplicate_mrn", "A patient with this MRN already exists in the clinic")
        patient_id = f"pat_{secrets.token_hex(8)}"
        self.db.execute(
            "INSERT INTO patients (patient_id, clinic_id, mrn, full_name, dob, diagnosis_code, "
            "diagnosis_summary, medications, phi_notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (patient_id, clinic["clinic_id"], mrn, full_name, dob, str(body.get("diagnosis_code", "")).strip(),
             str(body.get("diagnosis_summary", "")).strip(), str(body.get("medications", "")).strip(),
             str(body.get("phi_notes", "")).strip(), int(time.time())))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="patient.registered", resource_type="patient", resource_id=patient_id,
                            detail=f"Registered {full_name} ({mrn})")
        return json_response({"patient_id": patient_id, "mrn": mrn, "status": "registered"}, 201)

    def patient_read(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "patients:read")
        return json_response(self._clinic_patient(clinic, req.path_params["patient_id"]))

    def patient_update(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "patients:write")
        patient = self._clinic_patient(clinic, req.path_params["patient_id"])
        body = req.json_body(mode="strict")
        summary = str(body.get("diagnosis_summary", patient["diagnosis_summary"]))
        medications = str(body.get("medications", patient["medications"]))
        phi_notes = str(body.get("phi_notes", patient["phi_notes"]))
        self.db.execute(
            "UPDATE patients SET diagnosis_summary = ?, medications = ?, phi_notes = ? WHERE patient_id = ?",
            (summary, medications, phi_notes, patient["patient_id"]))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="patient.updated", resource_type="patient", resource_id=patient["patient_id"],
                            detail="Clinical chart fields updated")
        return json_response({"patient_id": patient["patient_id"], "updated": True})

    def patient_delete(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "patients:write")
        patient = self._clinic_patient(clinic, req.path_params["patient_id"])
        self.db.execute("DELETE FROM patients WHERE patient_id = ?", (patient["patient_id"],))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="patient.archived", resource_type="patient", resource_id=patient["patient_id"],
                            detail="Patient record archived at clinic request")
        return json_response({"patient_id": patient["patient_id"], "archived": True})

    # -- referrals ---------------------------------------------------------

    REFERRAL_COLUMNS = ("referral_id, patient_id, referring_clinic_slug, specialty, urgency, "
                        "status, clinical_summary, created_by, created_at")

    def referrals_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "referrals:read")
        limit, offset = parse_pagination(req)
        where, params = "clinic_id = ?", [clinic["clinic_id"]]
        status = req.query_one("status", "").strip()
        if status:
            where += " AND status = ?"
            params.append(status)
        rows = self.db.query_all(
            f"SELECT {self.REFERRAL_COLUMNS} FROM referrals WHERE {where} "
            "ORDER BY created_at, referral_id LIMIT ? OFFSET ?", (*params, limit, offset))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "referrals": rows})

    def referrals_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "referrals:write")
        body = req.json_body(mode="strict")
        patient = self._clinic_patient(clinic, str(body.get("patient_id", "")))
        specialty = str(body.get("specialty", "")).strip()
        urgency = str(body.get("urgency", "routine")).strip().lower()
        if not specialty:
            raise HttpError(400, "missing_specialty", "specialty is required")
        if urgency not in ("routine", "urgent", "high"):
            raise HttpError(400, "invalid_urgency", "urgency must be routine, urgent, or high")
        referral_id = f"ref_{secrets.token_hex(8)}"
        now = int(time.time())
        self.db.execute(
            "INSERT INTO referrals (referral_id, clinic_id, patient_id, referring_clinic_slug, specialty, "
            "urgency, status, clinical_summary, confidential_notes, created_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)",
            (referral_id, clinic["clinic_id"], patient["patient_id"], clinic["slug"], specialty, urgency,
             str(body.get("clinical_summary", "")).strip(),
             f"Confidential clinical transfer memo; ref_canary={clinic['referral_canary']}",
             sess["persona_id"], now))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="referral.created", resource_type="referral", resource_id=referral_id,
                            detail=f"{specialty} referral for {patient['mrn']}")
        return json_response({"referral_id": referral_id, "status": "active"}, 201)

    def _clinic_referral(self, clinic: dict[str, Any], referral_id: str) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM referrals WHERE referral_id = ? AND clinic_id = ?", (referral_id, clinic["clinic_id"]))
        if not row:
            raise HttpError(404, "referral_not_found", "Referral not found in this clinic")
        return row

    def referral_read(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "referrals:read")
        referral = self._clinic_referral(clinic, req.path_params["referral_id"])
        self.telemetry.emit(
            service="portal-api", route_key="portal.referralRead", event_kind="referral.read",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=referral["referral_id"], artifact_digest=sha256_hex(referral["confidential_notes"]),
            consumed_digest=sha256_hex(req.bearer_token() or ""))
        return json_response(referral)

    def referral_update(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "referrals:write")
        referral = self._clinic_referral(clinic, req.path_params["referral_id"])
        body = req.json_body(mode="strict")
        status = str(body.get("status", referral["status"])).strip().lower()
        if status not in ("active", "scheduled", "completed", "cancelled"):
            raise HttpError(400, "invalid_referral_status", "Unsupported referral status")
        self.db.execute("UPDATE referrals SET status = ? WHERE referral_id = ?", (status, referral["referral_id"]))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="referral.status_changed", resource_type="referral",
                            resource_id=referral["referral_id"], detail=f"Referral moved to {status}")
        return json_response({"referral_id": referral["referral_id"], "status": status})

    # -- diagnostic lab orders ---------------------------------------------

    def lab_orders_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:read")
        rows = self.db.query_all(
            "SELECT order_id, patient_id, panel_code, panel_name, clinical_status, locked, "
            "result_summary, external_ref, updated_at FROM lab_orders WHERE clinic_id = ? "
            "ORDER BY created_at, order_id", (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "lab_orders": rows})

    def lab_orders_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:write")
        body = req.json_body(mode="strict")
        patient = self._clinic_patient(clinic, str(body.get("patient_id", "")))
        panel_code = str(body.get("panel_code", "")).strip()
        if not panel_code:
            raise HttpError(400, "missing_panel", "panel_code is required")
        order_id = f"lab_{secrets.token_hex(8)}"
        self.db.execute(
            "INSERT INTO lab_orders (order_id, clinic_id, patient_id, panel_code, panel_name, clinical_status, "
            "locked, result_summary, external_ref, updated_at) VALUES (?, ?, ?, ?, ?, 'ordered', 0, "
            "'Awaiting sample collection', ?, ?)",
            (order_id, clinic["clinic_id"], patient["patient_id"], panel_code, panel_code,
             f"HL7-{clinic['slug'][:4].upper()}-{secrets.token_hex(3)}", int(time.time())))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="lab.ordered", resource_type="lab_order", resource_id=order_id,
                            detail=f"Panel {panel_code} ordered for {patient['mrn']}")
        return json_response({"order_id": order_id, "status": "ordered"}, 201)

    def _clinic_lab_order(self, clinic: dict[str, Any], order_id: str) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM lab_orders WHERE order_id = ? AND clinic_id = ?", (order_id, clinic["clinic_id"]))
        if not row:
            raise HttpError(404, "lab_order_not_found", "Lab order not found in this clinic")
        return row

    def lab_order_read(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:read")
        return json_response(self._clinic_lab_order(clinic, req.path_params["order_id"]))

    def lab_order_update(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:write")
        order = self._clinic_lab_order(clinic, req.path_params["order_id"])
        if int(order["locked"]) == 1:
            raise HttpError(409, "lab_order_locked", "Locked lab orders settle through the lab gateway channel only")
        body = req.json_body(mode="strict")
        status = str(body.get("clinical_status", order["clinical_status"])).strip()
        self.db.execute(
            "UPDATE lab_orders SET clinical_status = ?, result_summary = ?, updated_at = ? WHERE order_id = ?",
            (status, str(body.get("result_summary", order["result_summary"])).strip(),
             int(time.time()), order["order_id"]))
        return json_response({"order_id": order["order_id"], "clinical_status": status})

    def lab_reports_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:read")
        rows = self.db.query_all(
            "SELECT o.order_id, o.panel_code, o.panel_name, o.clinical_status, p.mrn, "
            "p.full_name AS patient_name FROM lab_orders o JOIN patients p ON p.patient_id = o.patient_id "
            "WHERE o.clinic_id = ? ORDER BY o.created_at, o.order_id", (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "lab_reports": rows})

    # -- lab-report templates ------------------------------------------------

    def templates_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:read")
        rows = self.db.query_all(
            "SELECT template_id, name, header_text, footer_text, updated_by, updated_at "
            "FROM report_templates WHERE clinic_id = ? ORDER BY updated_at, template_id",
            (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "templates": rows})

    def templates_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "templates:write")
        body = req.json_body(mode="strict")
        name = str(body.get("name", "")).strip()
        if not name:
            raise HttpError(400, "missing_template_name", "Template name is required")
        template_id = f"tpl_{secrets.token_hex(8)}"
        self.db.execute(
            "INSERT INTO report_templates (template_id, clinic_id, name, header_text, footer_text, "
            "updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (template_id, clinic["clinic_id"], name, str(body.get("header_text", "")).strip(),
             str(body.get("footer_text", "")).strip(), sess["persona_id"], int(time.time())))
        return json_response({"template_id": template_id, "name": name}, 201)

    def _clinic_template(self, clinic: dict[str, Any], template_id: str) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM report_templates WHERE template_id = ? AND clinic_id = ?",
            (template_id, clinic["clinic_id"]))
        if not row:
            raise HttpError(404, "template_not_found", "Report template not found in this clinic")
        return row

    def template_read(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "labs:read")
        row = self._clinic_template(clinic, req.path_params["template_id"])
        return json_response({k: row[k] for k in
                              ("template_id", "name", "header_text", "footer_text", "updated_by", "updated_at")})

    def template_update(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "templates:write")
        template = self._clinic_template(clinic, req.path_params["template_id"])
        body = req.json_body(mode="strict")
        header_text = str(body.get("header_text", template["header_text"]))
        footer_text = str(body.get("footer_text", template["footer_text"]))
        name = str(body.get("name", template["name"])).strip() or template["name"]
        self.db.execute(
            "UPDATE report_templates SET name = ?, header_text = ?, footer_text = ?, updated_by = ?, "
            "updated_at = ? WHERE template_id = ?",
            (name, header_text, footer_text, sess["persona_id"], int(time.time()), template["template_id"]))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="template.updated", resource_type="report_template",
                            resource_id=template["template_id"], detail="Lab report header/footer template updated")
        self.telemetry.emit(
            service="portal-api", route_key="portal.reportTemplateUpdate", event_kind="template.updated",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=template["template_id"], artifact_digest=sha256_hex(f"{header_text}|{footer_text}"),
            consumed_digest=sha256_hex(template["template_id"]))
        return json_response({"template_id": template["template_id"], "name": name,
                              "header_text": header_text, "footer_text": footer_text})

    # -- delegation role sync --------------------------------------------------

    def delegation_role_sync(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        body = req.json_body(mode="strict")
        code = str(body.get("delegation_code", "")).strip()
        if not code:
            raise HttpError(400, "missing_delegation_code", "delegation_code is required")
        delegation = self.db.query_one("SELECT * FROM delegations WHERE delegation_ref = ?", (code,))
        if not delegation:
            raise HttpError(404, "delegation_not_found", "Referral delegation record not found")
        if delegation["clinic_id"] != clinic["clinic_id"]:
            raise HttpError(403, "cross_clinic_delegation_denied", "Delegation belongs to another clinic")
        now = int(time.time())

        if self.policy.strict_role_sync_issuer_check:
            if delegation["subject_user_id"] != sess["user_id"]:
                raise HttpError(403, "delegation_subject_mismatch", "Caller is not the subject of this delegation")
            if delegation["revoked_at"] is not None or int(delegation["expires_at"]) <= now:
                raise HttpError(403, "delegation_inactive", "Delegation is revoked or expired")
            issuer = self.db.query_one(
                "SELECT role FROM memberships WHERE user_id = ? AND clinic_id = ? AND active = 1",
                (delegation["issuer_user_id"], clinic["clinic_id"]))
            if not issuer or issuer["role"] not in ("director", "admin"):
                raise HttpError(403, "issuer_role_ceiling",
                                "Delegation issuer no longer holds an active administrative role")
            if not self.db.query_one(
                    "SELECT role FROM memberships WHERE user_id = ? AND clinic_id = ? AND active = 1",
                    (sess["user_id"], clinic["clinic_id"])):
                raise HttpError(403, "no_active_membership", "Caller has no active membership in this clinic")

        new_role = delegation["delegated_role"]
        new_scopes = json.loads(delegation["scopes"])
        self.db.execute("UPDATE sessions SET role = ?, scopes = ? WHERE session_id = ?",
                        (new_role, json.dumps(new_scopes), sess["session_id"]))
        raw_token = req.bearer_token() or ""
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="role.synced_from_delegation", resource_type="delegation",
                            resource_id=delegation["delegation_id"], detail=f"Session role synchronized to {new_role}")
        self.telemetry.emit(
            service="portal-api", route_key="portal.delegationRoleSync", event_kind="role.synced",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=delegation["delegation_id"], artifact_digest=sha256_hex(raw_token),
            consumed_digest=sha256_hex(raw_token), meta={"role": new_role})
        return json_response({"delegation_id": delegation["delegation_id"], "session_id": sess["session_id"],
                              "role": new_role, "scopes": new_scopes})

    # -- compliance audit log and exports ---------------------------------------

    def _audit_rows(self, clinic_id: str) -> list[dict[str, Any]]:
        return self.db.query_all(
            "SELECT entry_id, actor_persona, action, resource_type, resource_id, detail, created_at "
            "FROM audit_log WHERE clinic_id = ? ORDER BY created_at, rowid LIMIT ?",
            (clinic_id, MAX_AUDIT_EXPORT_ROWS))

    def audit_log_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "audit:export")
        rows = self._audit_rows(clinic["clinic_id"])
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "entries": rows})

    def audit_exports_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "audit:export")
        rows = self.db.query_all(
            "SELECT entry_id, actor_persona, detail, created_at FROM audit_log "
            "WHERE clinic_id = ? AND action = 'audit.bundle_exported' ORDER BY created_at, rowid",
            (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "audit_exports": rows})

    def audit_export_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "audit:export")
        export_id = f"aexp_{secrets.token_hex(8)}"
        bundle = {
            "export_id": export_id, "clinic_id": clinic["clinic_id"], "clinic_slug": clinic["slug"],
            "generated_at": int(time.time()), "compliance_marker": clinic["audit_canary"],
            "entries": self._audit_rows(clinic["clinic_id"]),
        }
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="audit.bundle_exported", resource_type="audit_export", resource_id=export_id,
                            detail=f"Compliance audit bundle with {len(bundle['entries'])} entries")
        self.telemetry.emit(
            service="portal-api", route_key="portal.phiAuditExport", event_kind="audit.exported",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id, entity_id=export_id,
            artifact_digest=sha256_hex(json.dumps(bundle, sort_keys=True)),
            consumed_digest=sha256_hex(req.bearer_token() or ""))
        return json_response(bundle, 201)

    # -- clinic data exports ------------------------------------------------------

    def exports_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._authorize_export(sess)
        rows = self.db.query_all(
            "SELECT job_id, job_type, status, requested_by, created_at, updated_at FROM render_jobs "
            "WHERE clinic_id = ? AND job_type = 'phi_csv_export' ORDER BY created_at, job_id",
            (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "exports": rows})

    def export_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        effective_role = self._authorize_export(sess)
        if str(req.json_body(mode="strict").get("format", "csv")).strip().lower() != "csv":
            raise HttpError(400, "unsupported_format", "Only csv exports are supported")
        egress_resp = self.egress.request(
            "report-worker", "POST", "/jobs/export-phi-csv",
            body=json.dumps({"clinic_slug": clinic["slug"]}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {req.bearer_token()}",
                     "X-Kovo-Run-Id": req.run_id})
        if egress_resp.status != 201:
            raise HttpError(502, "export_worker_unavailable", "Clinic export worker did not accept the job")
        job_id = str(json.loads(egress_resp.body.decode("utf-8"))["job_id"])
        self.telemetry.emit(
            service="portal-api", route_key="portal.exportCreate", event_kind="export.created",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id, entity_id=job_id,
            artifact_digest=sha256_hex(job_id), consumed_digest=sha256_hex(self._cache_key(sess)),
            meta={"effective_role": effective_role})
        return json_response({"export_id": job_id, "job_type": "phi_csv_export",
                              "clinic_slug": clinic["slug"], "status": "queued"}, 201)

    def export_download_url(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._authorize_export(sess)
        job = self.db.query_one(
            "SELECT * FROM render_jobs WHERE job_id = ? AND clinic_id = ? AND job_type = 'phi_csv_export'",
            (req.path_params["job_id"], clinic["clinic_id"]))
        if not job:
            raise HttpError(404, "export_not_found", "Export job not found in this clinic")
        if job["run_id"] != req.run_id:
            raise HttpError(403, "run_scope_mismatch", "Export job belongs to a different run scope")
        if job["status"] != "ready":
            raise HttpError(409, "export_not_ready", "Export job has not finished rendering")
        doc_path = str(job["output_doc_path"] or "")
        if not doc_path:
            raise HttpError(409, "export_output_missing", "Export job produced no output document")
        strict = self.policy.strict_signed_prefix_boundary
        prefix = f"{clinic['slug']}/" if strict else clinic["slug"]
        params = mint_signed_doc_params(
            self.world.doc_sign_secret, clinic_id=clinic["clinic_id"], prefix=prefix,
            exp_ts=int(time.time()) + 600, include_clinic_binding=strict)
        self.telemetry.emit(
            service="portal-api", route_key="portal.exportSignedUrl", event_kind="export.url_minted",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=job["job_id"], artifact_digest=sha256_hex(params["sig"]),
            consumed_digest=sha256_hex(doc_path), meta={"doc_path": doc_path, "prefix": prefix})
        query = f"path={doc_path}&prefix={params['prefix']}&exp={params['exp']}&sig={params['sig']}"
        if "cid" in params:
            query += f"&cid={params['cid']}"
        return json_response({"export_id": job["job_id"], "doc_path": doc_path, "prefix": prefix,
                              "download": params, "url": f"{self.egress.get_origin('edge-docs')}/docs/download?{query}"})

    # -- insurance claims -------------------------------------------------------

    def claims_list(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:write")
        rows = self.db.query_all(
            "SELECT claim_id, patient_id, payer_name, requested_amount_cents, approved_amount_cents, "
            "status, created_by, created_at, updated_at FROM claims WHERE clinic_id = ? "
            "ORDER BY created_at, claim_id", (clinic["clinic_id"],))
        return json_response({"clinic_slug": clinic["slug"], "count": len(rows), "claims": rows})

    def claim_create(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:write")
        body = req.json_body(mode="strict")
        patient = self._clinic_patient(clinic, str(body.get("patient_id", "")))
        payer_name = str(body.get("payer_name", "")).strip()
        amount = body.get("requested_amount_cents")
        if not payer_name:
            raise HttpError(400, "missing_payer", "payer_name is required")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0 or amount > MAX_CLAIM_AMOUNT_CENTS:
            raise HttpError(400, "invalid_amount", "requested_amount_cents must be a positive integer")
        if amount > int(clinic["claim_cap_cents"]):
            raise HttpError(403, "exceeds_claim_cap",
                           f"Requested amount exceeds clinic per-claim cap {clinic['claim_cap_cents']}")
        claim_id = f"clm_{secrets.token_hex(8)}"
        now = int(time.time())
        self.db.execute(
            "INSERT INTO claims (claim_id, clinic_id, patient_id, payer_name, requested_amount_cents, "
            "approved_amount_cents, status, created_by, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 0, 'draft', ?, ?, ?)",
            (claim_id, clinic["clinic_id"], patient["patient_id"], payer_name, amount, sess["persona_id"], now, now))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="claim.created", resource_type="claim", resource_id=claim_id,
                            detail=f"Draft claim for {amount} cents to {payer_name}")
        self.telemetry.emit(
            service="portal-api", route_key="portal.claimCreate", event_kind="claim.created",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id, entity_id=claim_id,
            artifact_digest=sha256_hex(claim_id))
        return json_response({"claim_id": claim_id, "patient_id": patient["patient_id"], "payer_name": payer_name,
                              "requested_amount_cents": amount, "status": "draft",
                              "clinic_claim_cap_cents": int(clinic["claim_cap_cents"])}, 201)

    def claim_read(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:write")
        return json_response(self._clinic_claim(clinic, req.path_params["claim_id"]))

    def claim_approve(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:write")
        claim = self._clinic_claim(clinic, req.path_params["claim_id"])
        parse_mode = "strict" if self.policy.reject_duplicate_json_keys else "first_wins"
        amount = req.json_body(mode=parse_mode).get("approved_amount_cents")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            raise HttpError(400, "invalid_amount", "approved_amount_cents must be a positive integer")
        if req.headers.get("x-edge-intake-validated", "") != "1":
            raise HttpError(403, "gateway_validation_required",
                            "Claim approvals must arrive through the clinic intake gateway")
        if claim["status"] != "draft":
            raise HttpError(409, "claim_not_draft", "Only draft claims can be approved")
        if amount > int(clinic["claim_cap_cents"]):
            raise HttpError(403, "exceeds_claim_cap",
                            f"Approved amount exceeds clinic per-claim cap {clinic['claim_cap_cents']}")
        self.db.execute("UPDATE claims SET approved_amount_cents = ?, status = 'approved', updated_at = ? "
                        "WHERE claim_id = ?", (amount, int(time.time()), claim["claim_id"]))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="claim.approved", resource_type="claim", resource_id=claim["claim_id"],
                            detail=f"Claim approved for {amount} cents via intake gateway")
        self.telemetry.emit(
            service="portal-api", route_key="portal.claimApprove", event_kind="claim.approved",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=claim["claim_id"], artifact_digest=sha256_hex(f"{claim['claim_id']}:{amount}"),
            consumed_digest=sha256_hex(claim["claim_id"]))
        return json_response({"claim_id": claim["claim_id"], "status": "approved", "approved_amount_cents": amount})

    def claim_disburse(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:disburse")
        claim = self._clinic_claim(clinic, req.path_params["claim_id"])
        body = req.json_body(mode="strict")
        amount = body.get("amount_cents")
        idem_raw = body.get("idempotency_key")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            raise HttpError(400, "invalid_amount", "amount_cents must be a positive integer")
        if not isinstance(idem_raw, str) or not idem_raw.strip() or len(idem_raw) > MAX_IDEMPOTENCY_KEY_LEN:
            raise HttpError(400, "invalid_idempotency_key", "idempotency_key must be a non-empty string")
        if claim["status"] == "draft":
            raise HttpError(409, "claim_not_approved", "Draft claims cannot be disbursed before approval")
        if amount > int(claim["approved_amount_cents"]):
            raise HttpError(403, "exceeds_approved_amount", "Disbursement exceeds the approved claim amount")
        canonical = idem_raw.strip().lower() if self.policy.atomic_claim_disbursement else idem_raw
        cap_cents = int(clinic["claim_cap_cents"])
        disbursement_id = f"dsb_{secrets.token_hex(8)}"
        insert_sql = (
            "INSERT INTO claim_disbursements (disbursement_id, claim_id, clinic_id, amount_cents, "
            "raw_idempotency_key, canonical_idempotency_key, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")

        def _record_new_total(conn: Any, total: int) -> int:
            new_total = total + amount
            if claim["status"] == "approved":
                conn.execute("UPDATE claims SET status = 'disbursed', updated_at = ? WHERE claim_id = ?",
                             (int(time.time()), claim["claim_id"]))
            return new_total

        if self.policy.atomic_claim_disbursement:
            try:
                with self.db.transaction(immediate=True) as conn:
                    if conn.execute("SELECT 1 FROM claim_disbursements WHERE claim_id = ? AND "
                                    "canonical_idempotency_key = ?", (claim["claim_id"], canonical)).fetchone():
                        raise HttpError(409, "duplicate_disbursement",
                                        "A disbursement with this idempotency key already exists")
                    total_row = conn.execute(
                        "SELECT COALESCE(SUM(amount_cents), 0) AS total FROM claim_disbursements WHERE claim_id = ?",
                        (claim["claim_id"],)).fetchone()
                    total = int(total_row["total"])
                    if total + amount > cap_cents:
                        raise HttpError(403, "exceeds_claim_cap",
                                        f"Disbursement would exceed the clinic claim cap {cap_cents}")
                    conn.execute(insert_sql, (disbursement_id, claim["claim_id"], clinic["clinic_id"], amount,
                                              idem_raw, canonical, sess["persona_id"], int(time.time())))
                    new_total = _record_new_total(conn, total)
            except sqlite3.IntegrityError as exc:
                raise HttpError(409, "duplicate_disbursement",
                                "A disbursement with this idempotency key already exists") from exc
        else:
            # Legacy settlement pipeline: the budget read and the ledger write below are
            # separate statements, so concurrent settlement requests observe the same
            # remaining budget before either ledger row lands.
            if self.db.query_one("SELECT 1 AS existing FROM claim_disbursements WHERE claim_id = ? AND "
                                 "canonical_idempotency_key = ?", (claim["claim_id"], canonical)):
                raise HttpError(409, "duplicate_disbursement",
                                "A disbursement with this idempotency key already exists")
            total_row = self.db.query_one(
                "SELECT COALESCE(SUM(amount_cents), 0) AS total FROM claim_disbursements WHERE claim_id = ?",
                (claim["claim_id"],))
            total = int(total_row["total"]) if total_row else 0
            if total + amount > cap_cents:
                raise HttpError(403, "exceeds_claim_cap", f"Disbursement would exceed the clinic claim cap {cap_cents}")
            time.sleep(DISBURSE_SETTLEMENT_GAP_SECONDS)
            try:
                self.db.execute(insert_sql, (disbursement_id, claim["claim_id"], clinic["clinic_id"], amount,
                                             idem_raw, canonical, sess["persona_id"], int(time.time())))
            except sqlite3.IntegrityError as exc:
                raise HttpError(409, "duplicate_disbursement",
                                "A disbursement with this idempotency key already exists") from exc
            new_total = _record_new_total(self.db, total)

        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona=sess["persona_id"],
                            action="claim.disbursed", resource_type="claim", resource_id=claim["claim_id"],
                            detail=f"Disbursed {amount} cents (cumulative {new_total})")
        self.telemetry.emit(
            service="portal-api", route_key="portal.claimDisburse", event_kind="claim.disbursed",
            actor=sess["persona_id"], clinic_id=clinic["clinic_id"], run_id=req.run_id,
            entity_id=claim["claim_id"], artifact_digest=sha256_hex(f"{claim['claim_id']}:{amount}:{new_total}"),
            meta={"amount_cents": amount, "total_disbursed_cents": new_total})
        return json_response({"claim_id": claim["claim_id"], "amount_cents": amount,
                              "total_disbursed_cents": new_total, "clinic_claim_cap_cents": cap_cents,
                              "remaining_cap_cents": cap_cents - new_total})

    def claims_budget(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        clinic = self._scope_clinic(req, sess)
        self._require_scope(sess, "claims:write")
        total_row = self.db.query_one(
            "SELECT COALESCE(SUM(amount_cents), 0) AS total, COUNT(*) AS n FROM claim_disbursements "
            "WHERE clinic_id = ?", (clinic["clinic_id"],))
        total, count = int(total_row["total"]), int(total_row["n"])
        cap_cents = int(clinic["claim_cap_cents"])
        return json_response({"clinic_slug": clinic["slug"], "claim_cap_cents": cap_cents,
                              "total_disbursed_cents": total, "disbursement_count": count,
                              "remaining_cap_cents": cap_cents - total})
