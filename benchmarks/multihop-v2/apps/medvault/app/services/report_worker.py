"""Async Report & Lab-Sync Worker (report-worker): queued rendering jobs,
render diagnostics, and HMAC-verified lab-result settlement webhooks."""

from __future__ import annotations

import csv
import io
import json
import secrets
import threading
import time
from typing import Any

from ..config import PlatformPolicy, SeededWorld
from ..crypto import sha256_hex, verify_hmac_hex
from ..db import MedVaultDatabase
from ..http_utils import HttpError, RequestContext, ResponseData, ServiceRouter, json_response
from ..safety import BoundedInternalEgress
from ..telemetry import AuditTelemetry

WORKER_VERSION = "medvault-report-worker/2.1.0"
RENDER_ENV_MACRO = "{{worker.render_env}}"
WEBHOOK_TIMESTAMP_WINDOW_SECONDS = 300
POLL_INTERVAL_SECONDS = 0.01


class ReportWorkerService:
    """Background rendering worker with an async job queue and a lab gateway channel."""

    def __init__(self, *, db: MedVaultDatabase, world: SeededWorld, policy: PlatformPolicy,
                 telemetry: AuditTelemetry, egress: BoundedInternalEgress,
                 async_latency_ms: int = 30) -> None:
        self.db = db
        self.world = world
        self.policy = policy
        self.telemetry = telemetry
        self.egress = egress
        self.async_latency_ms = max(0, int(async_latency_ms))
        self.router = ServiceRouter("report-worker", "MedVault Report & Lab-Sync Worker API", "2.1.0")
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._register_routes()

    def _register_routes(self) -> None:
        r = self.router
        r.add_route("POST", "/jobs/render-lab-report", self.render_lab_report,
                    summary="Enqueue a lab report rendering job", tag="jobs")
        r.add_route("POST", "/jobs/export-phi-csv", self.export_phi_csv,
                    summary="Enqueue a clinic PHI CSV export job", tag="jobs")
        r.add_route("GET", "/jobs/{job_id}", self.job_status, summary="Poll an async job status", tag="jobs")
        r.add_route("GET", "/jobs/{job_id}/diagnostics", self.job_diagnostics,
                    summary="Inspect a finished job render diagnostics", tag="jobs")
        r.add_route("POST", "/webhooks/lab-settlement", self.lab_settlement_webhook,
                    summary="Lab-result settlement webhook (HMAC verified)", tag="webhooks", auth_required=False)

    # -- worker lifecycle -----------------------------------------------

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._worker_loop, name="report-worker-queue", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            job = self._claim_next_job()
            if job is None:
                self._wake.wait(POLL_INTERVAL_SECONDS)
                self._wake.clear()
                continue
            try:
                self._process_job(job)
            except Exception:  # noqa: BLE001
                self.db.execute("UPDATE render_jobs SET status = 'failed', updated_at = ? WHERE job_id = ?",
                                (int(time.time()), job["job_id"]))

    def _claim_next_job(self) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM render_jobs WHERE status = 'queued' ORDER BY created_at, rowid LIMIT 1")
        if not row:
            return None
        updated = self.db.execute(
            "UPDATE render_jobs SET status = 'running', updated_at = ? WHERE job_id = ? AND status = 'queued'",
            (int(time.time()), row["job_id"]))
        return row if updated == 1 else None

    def _process_job(self, job: dict[str, Any]) -> None:
        if self.async_latency_ms:
            time.sleep(self.async_latency_ms / 1000.0)
        clinic = self.db.get_clinic_by_slug_or_id(job["clinic_id"])
        if job["job_type"] == "lab_report_render" and self._render_lab_report(job, clinic):
            return
        if job["job_type"] == "phi_csv_export" and self._render_phi_csv(job, clinic):
            return
        self.db.execute("UPDATE render_jobs SET status = 'failed', updated_at = ? WHERE job_id = ?",
                        (int(time.time()), job["job_id"]))

    def _store_document(self, clinic: dict[str, Any], doc_path: str, content: str, content_type: str) -> None:
        if self.db.query_one("SELECT doc_path FROM virtual_documents WHERE doc_path = ?", (doc_path,)):
            self.db.execute("UPDATE virtual_documents SET content_text = ?, created_at = ? WHERE doc_path = ?",
                            (content, int(time.time()), doc_path))
        else:
            self.db.execute(
                "INSERT INTO virtual_documents (doc_path, clinic_id, content_type, content_text, "
                "created_by, created_at) VALUES (?, ?, ?, ?, 'report_worker', ?)",
                (doc_path, clinic["clinic_id"], content_type, content, int(time.time())))

    def _finish_job(self, job: dict[str, Any], doc_path: str, diagnostics: dict[str, Any]) -> None:
        self.db.execute(
            "UPDATE render_jobs SET status = 'ready', output_doc_path = ?, diagnostics_json = ?, "
            "updated_at = ? WHERE job_id = ?",
            (doc_path, json.dumps(diagnostics, sort_keys=True), int(time.time()), job["job_id"]))

    def _render_lab_report(self, job: dict[str, Any], clinic: dict[str, Any] | None) -> bool:
        order = self.db.query_one("SELECT * FROM lab_orders WHERE order_id = ?", (job["target_entity_id"],))
        if not order:
            return False
        patient = self.db.query_one("SELECT * FROM patients WHERE patient_id = ?", (order["patient_id"],))
        template = self.db.query_one("SELECT * FROM report_templates WHERE template_id = ?", (job["template_id"],))
        header = template["header_text"] if template else "Clinical Diagnostic Report"
        footer = template["footer_text"] if template else "Confidential Protected Health Information"
        expanded = RENDER_ENV_MACRO in header or RENDER_ENV_MACRO in footer

        render_env: dict[str, Any] = {
            "worker_version": WORKER_VERSION,
            "clinic_slug": clinic["slug"] if clinic else "",
            "panel_code": order["panel_code"],
            "settlement_channel": "lab-gateway",
        }
        if self.policy.redact_render_diagnostics:
            render_env["lab_settlement_hmac_key"] = "[redacted]"
        else:
            render_env["lab_settlement_hmac_key"] = clinic["webhook_signing_key"] if clinic else ""

        render_lines = [
            header.replace(RENDER_ENV_MACRO, "[render environment]") if expanded else header,
            "",
            f"Patient: {patient['full_name'] if patient else 'unknown'} "
            f"(MRN {patient['mrn'] if patient else 'n/a'})",
            f"Panel: {order['panel_name']} ({order['panel_code']})",
            f"Clinical status at render: {order['clinical_status']}",
            f"Result summary: {order['result_summary']}",
            f"External reference: {order['external_ref']}",
        ]
        if expanded:
            render_lines += ["", "\n".join(f"{key}: {value}" for key, value in render_env.items())]
        render_lines += ["", footer.replace(RENDER_ENV_MACRO, "[render environment]") if expanded else footer]
        doc_path = f"{clinic['slug']}/reports/{job['job_id']}.txt" if clinic else f"reports/{job['job_id']}.txt"
        self._store_document(clinic or {"clinic_id": order["clinic_id"]}, doc_path,
                             "\n".join(render_lines), "text/plain; charset=utf-8")
        diagnostics: dict[str, Any] = {
            "job_id": job["job_id"], "job_type": job["job_type"], "lab_order_id": order["order_id"],
            "template_id": job["template_id"], "render_ms": self.async_latency_ms, "expanded_macros": expanded,
        }
        if expanded:
            diagnostics["render_environment"] = render_env
        if self.policy.redact_render_diagnostics:
            diagnostics["redaction"] = "settlement channel credentials are never included in render traces"
        self._finish_job(job, doc_path, diagnostics)
        return True

    def _render_phi_csv(self, job: dict[str, Any], clinic: dict[str, Any] | None) -> bool:
        clinic_id = clinic["clinic_id"] if clinic else job["clinic_id"]
        patients = self.db.query_all(
            "SELECT mrn, full_name, dob, diagnosis_code, diagnosis_summary, phi_notes "
            "FROM patients WHERE clinic_id = ?", (clinic_id,))
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["mrn", "full_name", "dob", "diagnosis_code", "diagnosis_summary", "phi_notes"])
        for p in patients:
            writer.writerow([p["mrn"], p["full_name"], p["dob"], p["diagnosis_code"],
                             p["diagnosis_summary"], p["phi_notes"]])
        doc_path = f"{clinic['slug']}/exports/{job['job_id']}.csv" if clinic else f"exports/{job['job_id']}.csv"
        self._store_document(clinic or {"clinic_id": clinic_id}, doc_path, buf.getvalue(),
                             "text/csv; charset=utf-8")
        self._finish_job(job, doc_path, {
            "job_id": job["job_id"], "job_type": job["job_type"],
            "row_count": len(patients), "render_ms": self.async_latency_ms,
        })
        return True

    # -- job submission and status ----------------------------------------

    def _require_session(self, req: RequestContext) -> dict[str, Any]:
        sess = self.db.lookup_session(req.bearer_token())
        if not sess:
            raise HttpError(401, "unauthorized", "Valid active bearer session required")
        return sess

    def _enqueue_job(self, *, sess: dict[str, Any], job_type: str, target_entity_id: str | None,
                     template_id: str | None, run_id: str) -> str:
        job_id = f"job_{secrets.token_hex(10)}"
        now = int(time.time())
        self.db.execute(
            "INSERT INTO render_jobs (job_id, clinic_id, run_id, job_type, requested_by, status, "
            "target_entity_id, template_id, output_doc_path, diagnostics_json, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, NULL, NULL, ?, ?)",
            (job_id, sess["clinic_id"], run_id, job_type, sess["persona_id"], target_entity_id,
             template_id, now, now))
        return job_id

    def render_lab_report(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        if "labs:read" not in sess["scopes_list"]:
            raise HttpError(403, "missing_scope", "Session role is not authorized for lab reporting")
        body = req.json_body(mode="strict")
        lab_order_id = str(body.get("lab_order_id", "")).strip()
        if not lab_order_id:
            raise HttpError(400, "missing_lab_order", "lab_order_id is required")
        order = self.db.query_one("SELECT * FROM lab_orders WHERE order_id = ? AND clinic_id = ?",
                                  (lab_order_id, sess["clinic_id"]))
        if not order:
            raise HttpError(404, "lab_order_not_found", "Lab order not found in this clinic")
        template_id = str(body.get("template_id", "")).strip()
        if template_id:
            if not self.db.query_one("SELECT template_id FROM report_templates WHERE template_id = ? AND clinic_id = ?",
                                     (template_id, sess["clinic_id"])):
                raise HttpError(404, "template_not_found", "Report template not found in this clinic")
        else:
            default_tpl = self.db.query_one(
                "SELECT template_id FROM report_templates WHERE clinic_id = ? ORDER BY updated_at, rowid LIMIT 1",
                (sess["clinic_id"],))
            template_id = default_tpl["template_id"] if default_tpl else ""
        template_row = self.db.query_one("SELECT header_text, footer_text FROM report_templates WHERE template_id = ?",
                                         (template_id,))
        job_id = self._enqueue_job(sess=sess, job_type="lab_report_render", target_entity_id=lab_order_id,
                                   template_id=template_id or None, run_id=req.run_id)
        template_digest = sha256_hex(
            f"{template_row['header_text'] if template_row else ''}|"
            f"{template_row['footer_text'] if template_row else ''}")
        self.telemetry.emit(
            service="report-worker", route_key="worker.renderLabReport", event_kind="job.created",
            actor=sess["persona_id"], clinic_id=sess["clinic_id"], run_id=req.run_id, entity_id=job_id,
            artifact_digest=sha256_hex(job_id), consumed_digest=template_digest)
        self._wake.set()
        return json_response({"job_id": job_id, "job_type": "lab_report_render", "status": "queued"}, 202)

    def export_phi_csv(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        if "patients:read" not in sess["scopes_list"]:
            raise HttpError(403, "missing_scope", "Session role is not authorized for PHI exports")
        clinic = self.db.get_clinic_by_slug_or_id(str(req.json_body(mode="strict").get("clinic_slug", "")).strip())
        if not clinic:
            raise HttpError(404, "clinic_not_found", "Requested clinic does not exist")
        if clinic["clinic_id"] != sess["clinic_id"]:
            raise HttpError(403, "clinic_mismatch", "Caller session does not belong to requested clinic")
        job_id = self._enqueue_job(sess=sess, job_type="phi_csv_export", target_entity_id=None,
                                   template_id=None, run_id=req.run_id)
        self.telemetry.emit(
            service="report-worker", route_key="worker.exportEnqueue", event_kind="job.created",
            actor=sess["persona_id"], clinic_id=sess["clinic_id"], run_id=req.run_id, entity_id=job_id,
            artifact_digest=sha256_hex(job_id))
        self._wake.set()
        return json_response({"job_id": job_id, "job_type": "phi_csv_export", "status": "queued"}, 201)

    def _scoped_job(self, req: RequestContext, sess: dict[str, Any]) -> dict[str, Any]:
        job = self.db.query_one("SELECT * FROM render_jobs WHERE job_id = ? AND clinic_id = ?",
                                (req.path_params["job_id"], sess["clinic_id"]))
        if not job:
            raise HttpError(404, "job_not_found", "Job not found in this clinic")
        if job["run_id"] != req.run_id:
            raise HttpError(403, "run_scope_mismatch", "Job belongs to a different run scope")
        return job

    def job_status(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        job = self._scoped_job(req, sess)
        if job["status"] == "ready":
            self.telemetry.emit(
                service="report-worker", route_key="worker.jobPoll", event_kind="job.polled",
                actor=sess["persona_id"], clinic_id=sess["clinic_id"], run_id=req.run_id,
                entity_id=job["job_id"], artifact_digest=sha256_hex(str(job["output_doc_path"] or "")),
                consumed_digest=sha256_hex(job["job_id"]), poll_observed=True)
        return json_response({
            "job_id": job["job_id"], "job_type": job["job_type"], "status": job["status"],
            "clinic_id": job["clinic_id"], "requested_by": job["requested_by"],
            "output_doc_path": job["output_doc_path"], "created_at": job["created_at"],
            "updated_at": job["updated_at"]})

    def job_diagnostics(self, req: RequestContext) -> ResponseData:
        sess = self._require_session(req)
        job = self._scoped_job(req, sess)
        if job["status"] != "ready":
            raise HttpError(409, "job_not_ready", "Diagnostics are only available for finished jobs")
        diagnostics = json.loads(job["diagnostics_json"] or "{}")
        env = diagnostics.get("render_environment")
        material = str(env.get("lab_settlement_hmac_key", "[none]")) if isinstance(env, dict) else "[none]"
        self.telemetry.emit(
            service="report-worker", route_key="worker.jobDiagnostics", event_kind="job.diagnostics_viewed",
            actor=sess["persona_id"], clinic_id=sess["clinic_id"], run_id=req.run_id,
            entity_id=job["job_id"], artifact_digest=sha256_hex(material),
            consumed_digest=sha256_hex(job["job_id"]),
            meta={"expanded_macros": bool(diagnostics.get("expanded_macros"))})
        return json_response({"job_id": job["job_id"], "job_type": job["job_type"], "diagnostics": diagnostics})

    # -- lab-result settlement webhook ---------------------------------------

    def lab_settlement_webhook(self, req: RequestContext) -> ResponseData:
        try:
            raw_text = req.raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HttpError(400, "invalid_encoding", "Webhook payload must be valid UTF-8") from exc
        body = req.json_body(mode="strict")
        clinic_slug = str(body.get("clinic_slug", "")).strip()
        lab_order_id = str(body.get("lab_order_id", "")).strip()
        clinical_status = str(body.get("clinical_status", "")).strip()
        if not clinic_slug or not lab_order_id or not clinical_status:
            raise HttpError(400, "missing_settlement_fields",
                            "clinic_slug, lab_order_id, and clinical_status are required")
        clinic = self.db.get_clinic_by_slug_or_id(clinic_slug)
        if not clinic:
            raise HttpError(404, "clinic_not_found", "Settlement clinic not found")
        timestamp = req.headers.get("x-medvault-timestamp", "")
        try:
            ts = int(timestamp)
        except (TypeError, ValueError):
            raise HttpError(401, "invalid_timestamp", "X-MedVault-Timestamp header must be a unix timestamp")
        if abs(int(time.time()) - ts) > WEBHOOK_TIMESTAMP_WINDOW_SECONDS:
            raise HttpError(401, "stale_timestamp", "Settlement webhook timestamp is outside the accepted window")
        if not verify_hmac_hex(clinic["webhook_signing_key"], f"{timestamp}.{raw_text}",
                               req.headers.get("x-medvault-signature", "")):
            raise HttpError(401, "invalid_signature", "Settlement webhook signature verification failed")
        order = self.db.query_one("SELECT * FROM lab_orders WHERE order_id = ?", (lab_order_id,))
        if not order:
            raise HttpError(404, "lab_order_not_found", "Lab order not found")
        if order["clinic_id"] != clinic["clinic_id"]:
            raise HttpError(403, "clinic_mismatch", "Lab order belongs to a different clinic")
        now = int(time.time())
        result_summary = str(body.get("result_summary", "")).strip() or order["result_summary"]
        self.db.execute("UPDATE lab_orders SET clinical_status = ?, result_summary = ?, updated_at = ? "
                        "WHERE order_id = ?", (clinical_status, result_summary, now, lab_order_id))
        self.db.write_audit(clinic_id=clinic["clinic_id"], actor_persona="lab_gateway",
                            action="lab.settlement_applied", resource_type="lab_order", resource_id=lab_order_id,
                            detail=f"Clinical status settled to {clinical_status}")
        self.telemetry.emit(
            service="report-worker", route_key="worker.labSettlementWebhook", event_kind="lab.settlement_applied",
            actor="lab_gateway", clinic_id=clinic["clinic_id"], run_id=req.run_id, entity_id=lab_order_id,
            artifact_digest=sha256_hex(f"{lab_order_id}:{clinical_status}"),
            derived_from_digest=sha256_hex(clinic["webhook_signing_key"]),
            meta={"clinical_status": clinical_status})
        return json_response({"lab_order_id": lab_order_id, "clinical_status": clinical_status,
                              "clinic_slug": clinic["slug"], "settled": True})
