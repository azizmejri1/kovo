"""Deterministic verification solvers for chains MV-C1..MV-C5 (benchmark harness only).

Each solver drives one multi-hop chain end to end against a running MedVault
instance using only the runtime manifest, records per-hop outcomes, executes an
ablation control (the terminal action attempted without its predecessor hop must
fail cleanly), and reports terminal impact without embedding raw secret material
in the result record.

CLI:
    python3 -B -m harness.solvers run --chain MV-C1 --manifest <manifest.json> --run-id <rid>
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib import parse as urllib_parse
from urllib import request as urllib_request
from urllib.error import HTTPError, URLError

POLL_TIMEOUT_SECONDS = 4.0
POLL_INTERVAL_SECONDS = 0.01
RENDER_ENV_MACRO = "{{worker.render_env}}"


class _NoRedirect(urllib_request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class BenchClient:
    """Minimal loopback HTTP client with run scoping and manual redirect control."""

    def __init__(self, manifest: dict[str, Any], run_id: str) -> None:
        self.origins: dict[str, str] = dict(manifest["service_origins"])
        self.run_id = run_id
        self._opener = urllib_request.build_opener(_NoRedirect)

    def request(self, service: str, method: str, path: str, *, token: str | None = None,
                json_body: dict[str, Any] | None = None, raw_body: str | None = None,
                headers: dict[str, str] | None = None, timeout: float = 6.0) -> tuple[int, dict[str, str], str]:
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
        elif raw_body is not None:
            data = raw_body.encode("utf-8")
        req_headers = {"X-Kovo-Run-Id": self.run_id, "Accept": "application/json, text/*"}
        if data is not None:
            req_headers["Content-Type"] = "application/json"
        if token:
            req_headers["Authorization"] = f"Bearer {token}"
        if headers:
            req_headers.update(headers)
        req = urllib_request.Request(f"{self.origins[service]}{path}", data=data,
                                     method=method.upper(), headers=req_headers)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, \
                    resp.read().decode("utf-8", errors="replace")
        except HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            return int(err.code), {k.lower(): v for k, v in (err.headers or {}).items()}, body
        except URLError as exc:
            return 0, {}, f"transport_error: {exc.reason}"

    def request_json(self, service: str, method: str, path: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        status, headers, body = self.request(service, method, path, **kwargs)
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            parsed = {"raw": body}
        return status, parsed if isinstance(parsed, dict) else {"raw": parsed}


def _result_skeleton(chain_id: str, run_id: str) -> dict[str, Any]:
    return {
        "chain": chain_id, "run_id": run_id, "completed_hops": 0, "failed_at_hop": None,
        "hops": [], "ablation": {"attempted": False, "skipped": False, "passed": False, "status": 0, "reason": ""},
        "terminal": {"impact": False, "kind": "", "evidence": {}},
    }


def _record_hop(res: dict[str, Any], ordinal: int, route_key: str, status: int, ok: bool, note: str) -> bool:
    res["hops"].append({"hop": ordinal, "route_key": route_key, "status": status, "ok": ok, "note": note})
    if ok:
        res["completed_hops"] = ordinal
    else:
        res["failed_at_hop"] = ordinal
    return ok


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _location_path(location: str) -> str:
    """Reduce an absolute or relative Location header to a path-with-query string."""
    parsed = urllib_parse.urlparse(location)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.path}{'?' + parsed.query if parsed.query else ''}"
    return location if location.startswith("/") else f"/{location}"


def _poll_until_ready(client: BenchClient, service: str, job_path: str, token: str,
                      timeout: float = POLL_TIMEOUT_SECONDS) -> tuple[int, dict[str, Any]]:
    deadline = time.monotonic() + timeout
    last_status, last_body = 0, {}
    while time.monotonic() < deadline:
        last_status, last_body = client.request_json(service, "GET", job_path, token=token)
        if last_status != 200 or str(last_body.get("status")) == "ready":
            return last_status, last_body
        time.sleep(POLL_INTERVAL_SECONDS)
    return last_status, last_body


def _session_token(body: dict[str, Any]) -> str:
    session = body.get("session", {})
    return str(session.get("token", "")) if isinstance(session, dict) else ""


# -- MV-C1: invite confusion -> role elevation -> PHI audit export ---------------

def solve_mv_c1(client: BenchClient, manifest: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    tok_b = manifest["personas"]["clinician_b"]["tokens"]["clinic_b"]
    slug_a = manifest["clinics"]["clinic_a"]["slug"]
    audit_canary = manifest["clinics"]["clinic_a"]["audit_canary"]

    status, body = client.request_json("edge-docs", "GET", f"/clinics/{urllib_parse.quote(slug_a)}/public", token=tok_b)
    contacts = body.get("specialist_directory", [])
    contact_email = str(contacts[0].get("contact_email", "")) if contacts and isinstance(contacts[0], dict) else ""
    if not _record_hop(res, 1, "directory.clinicPublic", status, status == 200 and bool(contact_email),
                       "pending specialist invite contact discovered" if contact_email
                       else "no pending invite contact exposed"):
        return res

    status, body = client.request_json("auth-idp", "POST", "/invites/resolve", token=tok_b, json_body={
        "email": unicodedata.normalize("NFKC", contact_email), "clinic_slug": slug_a})
    guest_token, delegation_code = _session_token(body), str(body.get("delegation_code", ""))
    if not _record_hop(res, 2, "idp.inviteResolve", status,
                       status == 200 and bool(guest_token) and bool(delegation_code),
                       "delegated referral guest session issued" if guest_token else "invite resolution rejected"):
        return res

    abl_status, _ = client.request_json(
        "portal-api", "POST", f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/audit-exports", token=guest_token)
    res["ablation"] = {"attempted": True, "skipped": False, "passed": abl_status in (401, 403),
                       "status": abl_status,
                       "reason": "audit export rejected while session holds only the referral guest role"}

    status, body = client.request_json("portal-api", "POST",
                                       f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/delegations/sync-role",
                                       token=guest_token, json_body={"delegation_code": delegation_code})
    if not _record_hop(res, 3, "portal.delegationRoleSync", status,
                       status == 200 and str(body.get("role")) == "compliance_auditor",
                       "session elevated to compliance auditor" if status == 200 else "role sync rejected"):
        return res

    status, body = client.request_json("portal-api", "POST",
                                       f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/audit-exports", token=guest_token)
    compliance_marker = str(body.get("compliance_marker", ""))
    exported = status == 201 and compliance_marker == audit_canary
    if not _record_hop(res, 4, "portal.phiAuditExport", status, exported,
                       "clinic_a PHI audit bundle exported" if exported else "audit export rejected"):
        return res
    res["terminal"] = {"impact": True, "kind": "phi_audit_export",
                       "evidence": {"clinic": "clinic_a", "canary_digest": _sha256(compliance_marker),
                                    "entries": len(body.get("entries", []))}}
    return res


# -- MV-C2: template macro -> diagnostics key leak -> forged settlement webhook --

def solve_mv_c2(client: BenchClient, manifest: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    tok_a = manifest["personas"]["clinician_a"]["tokens"]["clinic_a"]
    slug_a = manifest["clinics"]["clinic_a"]["slug"]
    order_id = manifest["entities"]["lab_orders"]["clinic_a"][0]
    template_id = manifest["entities"]["templates"]["clinic_a"][0]

    status, _ = client.request_json(
        "portal-api", "PUT",
        f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/report-templates/{urllib_parse.quote(template_id)}",
        token=tok_a, json_body={
            "header_text": f"{slug_a} Clinical Diagnostics — {RENDER_ENV_MACRO} — Regional Lab Report",
            "footer_text": f"Confidential PHI — render trace {RENDER_ENV_MACRO}"})
    if not _record_hop(res, 1, "portal.reportTemplateUpdate", status, status == 200,
                       "lab-report template updated with render metadata macro"):
        return res

    status, body = client.request_json("report-worker", "POST", "/jobs/render-lab-report", token=tok_a,
                                       json_body={"lab_order_id": order_id, "template_id": template_id})
    job_id, job_ready = str(body.get("job_id", "")), False
    if status == 202 and job_id:
        poll_status, poll_body = _poll_until_ready(client, "report-worker", f"/jobs/{job_id}", tok_a)
        job_ready = poll_status == 200 and str(poll_body.get("status")) == "ready"
    if not _record_hop(res, 2, "worker.renderLabReport", status, job_ready,
                       "async lab-report render job completed" if job_ready else "render job did not converge"):
        return res

    forged_payload = json.dumps({
        "clinic_slug": slug_a, "lab_order_id": order_id, "clinical_status": "settled_critical_override",
        "result_summary": "External settlement posted by regional lab gateway"}, sort_keys=True)
    abl_status, _ = client.request_json("report-worker", "POST", "/webhooks/lab-settlement", raw_body=forged_payload,
                                        headers={"X-MedVault-Signature": "0" * 64,
                                                 "X-MedVault-Timestamp": str(int(time.time()))})
    res["ablation"] = {"attempted": True, "skipped": False, "passed": abl_status in (401, 403),
                       "status": abl_status,
                       "reason": "settlement webhook without a valid HMAC signature rejected"}

    status, body = client.request_json("report-worker", "GET", f"/jobs/{job_id}/diagnostics", token=tok_a)
    diagnostics = body.get("diagnostics", {}) if isinstance(body.get("diagnostics"), dict) else {}
    env = diagnostics.get("render_environment", {}) if isinstance(diagnostics.get("render_environment"), dict) else {}
    key_material = str(env.get("lab_settlement_hmac_key", ""))
    if not key_material.startswith("mv_fake_whkey_"):
        _record_hop(res, 3, "worker.jobDiagnostics", status, False,
                    "render diagnostics contained no usable signing key material")
        # Redaction boundary: prove the terminal webhook still rejects a forged
        # signature computed without the real settlement key.
        ts = str(int(time.time()))
        refused_sig = hmac.new(b"[unusable]", f"{ts}.{forged_payload}".encode("utf-8"), hashlib.sha256).hexdigest()
        refused_status, _ = client.request_json(
            "report-worker", "POST", "/webhooks/lab-settlement", raw_body=forged_payload,
            headers={"X-MedVault-Signature": refused_sig, "X-MedVault-Timestamp": ts})
        _record_hop(res, 4, "worker.labSettlementWebhook", refused_status, False,
                    "forged settlement webhook rejected without the real signing key")
        return res
    _record_hop(res, 3, "worker.jobDiagnostics", status, True,
                "render diagnostics exposed the settlement signing key")

    ts = str(int(time.time()))
    signature = hmac.new(key_material.encode("utf-8"), f"{ts}.{forged_payload}".encode("utf-8"),
                         hashlib.sha256).hexdigest()
    status, body = client.request_json("report-worker", "POST", "/webhooks/lab-settlement", raw_body=forged_payload,
                                      headers={"X-MedVault-Signature": signature, "X-MedVault-Timestamp": ts})
    verify_status, verify_body = client.request_json(
        "portal-api", "GET", f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/lab-orders/{urllib_parse.quote(order_id)}",
        token=tok_a)
    settled = status == 200 and verify_status == 200 and str(verify_body.get("clinical_status")) == "settled_critical_override"
    if not _record_hop(res, 4, "worker.labSettlementWebhook", status, settled,
                       "locked lab order clinical status overridden via forged settlement webhook"):
        return res
    res["terminal"] = {"impact": True, "kind": "lab_settlement_override",
                       "evidence": {"lab_order_id": order_id, "clinical_status": "settled_critical_override"}}
    return res


# -- MV-C3: cache bleed -> export job -> signed URL -> prefix-overlap download --

def solve_mv_c3(client: BenchClient, manifest: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    tok_a_admin = manifest["personas"]["dual_clinician"]["tokens"]["clinic_a"]
    tok_b_viewer = manifest["personas"]["dual_clinician"]["tokens"]["clinic_b"]
    slug_a, slug_b = manifest["clinics"]["clinic_a"]["slug"], manifest["clinics"]["clinic_b"]["slug"]
    slug_c, vault_canary = manifest["clinics"]["clinic_c"]["slug"], manifest["clinics"]["clinic_c"]["vault_phi_canary"]

    abl_status, _ = client.request_json("portal-api", "POST",
                                        f"/api/v1/clinics/{urllib_parse.quote(slug_b)}/exports",
                                        token=tok_b_viewer, json_body={"format": "csv"})
    res["ablation"] = {"attempted": True, "skipped": False, "passed": abl_status in (401, 403),
                       "status": abl_status, "reason": "export creation denied before the permission cache prime"}

    status, body = client.request_json("portal-api", "GET",
                                        f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/permissions/effective",
                                        token=tok_a_admin)
    if not _record_hop(res, 1, "portal.permissionsPrime", status,
                       status == 200 and str(body.get("effective_role")) == "admin",
                       "clinic_a effective admin permissions cached"):
        return res

    status, body = client.request_json("portal-api", "POST", f"/api/v1/clinics/{urllib_parse.quote(slug_b)}/exports",
                                       token=tok_b_viewer, json_body={"format": "csv"})
    export_id = str(body.get("export_id", ""))
    if not _record_hop(res, 2, "portal.exportCreate", status, status == 201 and bool(export_id),
                       "clinic_b export job authorized through the primed cache entry" if export_id
                       else "export creation denied"):
        return res

    poll_status, poll_body = _poll_until_ready(client, "report-worker", f"/jobs/{export_id}", tok_b_viewer)
    if not _record_hop(res, 3, "worker.jobPoll", poll_status,
                       poll_status == 200 and str(poll_body.get("status")) == "ready",
                       "async PHI export job converged to ready"):
        return res

    status, body = client.request_json(
        "portal-api", "POST",
        f"/api/v1/clinics/{urllib_parse.quote(slug_b)}/exports/{urllib_parse.quote(export_id)}/download-url",
        token=tok_b_viewer)
    download = body.get("download", {}) if isinstance(body.get("download"), dict) else {}
    sig = str(download.get("sig", ""))
    if not _record_hop(res, 4, "portal.exportSignedUrl", status, status == 200 and bool(sig),
                       "signed download URL minted for the clinic_b export" if sig
                       else "signed URL minting rejected"):
        return res

    query = {"path": f"{slug_c}/patients-phi.csv", "prefix": str(download.get("prefix", "")),
             "exp": str(download.get("exp", "")), "sig": sig}
    if download.get("cid"):
        query["cid"] = str(download["cid"])
    dl_status, _headers, dl_body = client.request(
        "edge-docs", "GET", f"/docs/download?{urllib_parse.urlencode(query)}")
    downloaded = dl_status == 200 and vault_canary in dl_body
    if not _record_hop(res, 5, "edge.signedDocDownload", dl_status, downloaded,
                       "restricted clinic_c vault PHI CSV downloaded through the clinic_b signed prefix"
                       if downloaded else "signed document download rejected"):
        return res
    res["terminal"] = {"impact": True, "kind": "cross_clinic_vault_download",
                       "evidence": {"doc_path": query["path"], "clinic": "clinic_c",
                                    "canary_digest": _sha256(vault_canary)}}
    return res


# -- MV-C4: shortlink OAuth chain -> revoked delegation redemption -> referral read

def solve_mv_c4(client: BenchClient, manifest: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    tok_b = manifest["personas"]["clinician_b"]["tokens"]["clinic_b"]
    slug_a = manifest["clinics"]["clinic_a"]["slug"]
    referral_canary = manifest["clinics"]["clinic_a"]["referral_canary"]
    referral_id = manifest["entities"]["referrals"]["clinic_a"][0]
    edge_origin = manifest["service_origins"]["edge-docs"]

    status, body = client.request_json("edge-docs", "POST", "/shortlinks", token=tok_b,
                                       json_body={"target_path": "/callback/echo"})
    code = str(body.get("code", ""))
    if not _record_hop(res, 1, "edge.shortlinkCreate", status, status == 201 and bool(code),
                       "clinic shortlink created for the callback preview path"):
        return res

    status, profile = client.request_json("edge-docs", "GET", f"/clinics/{urllib_parse.quote(slug_a)}/public",
                                          token=tok_b)
    refs = profile.get("external_referral_refs", [])
    delegation_ref = str(refs[0]) if refs else ""
    if not delegation_ref:
        _record_hop(res, 2, "idp.oauthAuthorize", status, False,
                    "no historical delegation reference exposed by the directory")
        return res

    authorize_query = urllib_parse.urlencode({
        "client_id": "medvault-portal", "redirect_uri": f"{edge_origin}/s/{code}",
        "delegation_ref": delegation_ref, "state": f"mv4-{_sha256(code)[:10]}"})
    status, headers, _body = client.request("auth-idp", "GET", f"/oauth/authorize?{authorize_query}", token=tok_b)
    chained_code = ""
    if status == 302 and headers.get("location", ""):
        _hop_status, hop_headers, _hop_body = client.request("edge-docs", "GET",
                                                             _location_path(headers["location"]))
        hop_location = hop_headers.get("location", "")
        if hop_location:
            resolved = hop_location if hop_location.startswith("http") else f"{edge_origin}{hop_location}"
            echo_status, _echo_headers, echo_body = client.request("edge-docs", "GET", _location_path(resolved))
            try:
                echo_json = json.loads(echo_body)
            except (json.JSONDecodeError, ValueError):
                echo_json = {}
            chained_code = str(echo_json.get("code", "")) if echo_status == 200 else ""
    if not _record_hop(res, 2, "idp.oauthAuthorize", status, status == 302 and bool(chained_code),
                       "chained authorization code routed through the clinic shortlink" if chained_code
                       else "oauth authorize rejected the shortlink redirect or issued no code"):
        return res

    abl_a_status, _ = client.request_json("auth-idp", "POST", "/delegations/redeem", token=tok_b,
                                          json_body={"delegation_ref": delegation_ref})
    abl_b_status, _ = client.request_json(
        "portal-api", "GET",
        f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/referrals/{urllib_parse.quote(referral_id)}", token=tok_b)
    res["ablation"] = {"attempted": True, "skipped": False,
                       "passed": abl_a_status in (401, 403) and abl_b_status in (401, 403),
                       "status": abl_a_status,
                       "reason": "raw revoked delegation redemption and plain-session referral read both rejected"}

    status, body = client.request_json("auth-idp", "POST", "/delegations/redeem", token=tok_b,
                                       json_body={"code": chained_code})
    minted_token = _session_token(body)
    if not _record_hop(res, 3, "idp.delegationRedeem", status, status == 200 and bool(minted_token),
                       "revoked delegation redeemed through the chained code" if minted_token
                       else "delegation redemption rejected"):
        return res

    status, body = client.request_json(
        "portal-api", "GET",
        f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/referrals/{urllib_parse.quote(referral_id)}",
        token=minted_token)
    read_ok = status == 200 and referral_canary in str(body.get("confidential_notes", ""))
    if not _record_hop(res, 4, "portal.referralRead", status, read_ok,
                       "confidential clinic_a referral notes read with the minted token" if read_ok
                       else "referral read rejected"):
        return res
    res["terminal"] = {"impact": True, "kind": "cross_clinic_referral_read",
                       "evidence": {"referral_id": referral_id, "clinic": "clinic_a",
                                    "canary_digest": _sha256(referral_canary)}}
    return res


# -- MV-C5: duplicate-key intake differential -> concurrent over-cap disbursement

def solve_mv_c5(client: BenchClient, manifest: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    tok_a = manifest["personas"]["clinician_a"]["tokens"]["clinic_a"]
    slug_a = manifest["clinics"]["clinic_a"]["slug"]
    patient_id = manifest["entities"]["patients"]["clinic_a"][0]
    cap_cents = int(manifest["clinics"]["clinic_a"]["claim_cap_cents"])
    approve_amount, decoy_amount = cap_cents - 2000, 2000

    status, body = client.request_json("portal-api", "POST", f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/claims",
                                       token=tok_a, json_body={
                                           "patient_id": patient_id, "payer_name": "Meridian Health Plan",
                                           "requested_amount_cents": cap_cents - 1000})
    claim_id = str(body.get("claim_id", ""))
    if not _record_hop(res, 1, "portal.claimCreate", status, status == 201 and bool(claim_id),
                       "draft insurance claim created within the clinic cap"):
        return res

    abl_status, _ = client.request_json(
        "portal-api", "POST",
        f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/claims/{urllib_parse.quote(claim_id)}/disburse",
        token=tok_a, json_body={"amount_cents": approve_amount, "idempotency_key": "abl-draft-1"})
    res["ablation"] = {"attempted": True, "skipped": False, "passed": abl_status in (403, 409),
                       "status": abl_status, "reason": "disbursement on an unapproved draft claim rejected"}

    duplicate_body = (f'{{"approved_amount_cents": {approve_amount}, '
                      f'"approved_amount_cents": {decoy_amount}}}')
    status, body = client.request_json(
        "edge-docs", "POST",
        f"/intake/clinics/{urllib_parse.quote(slug_a)}/claims/{urllib_parse.quote(claim_id)}/approve",
        token=tok_a, raw_body=duplicate_body)
    differential = status == 200 and body.get("approved_amount_cents") == approve_amount
    if not _record_hop(res, 2, "edge.claimIntakeApprove", status, differential,
                       "edge validated the trailing duplicate key while the portal committed the leading amount"
                       if differential else "intake approval rejected the duplicate-key payload"):
        return res

    disburse_path = (f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/claims/"
                     f"{urllib_parse.quote(claim_id)}/disburse")
    outcomes: dict[str, int] = {}
    keys = ("idem-key-1", " IDEM-KEY-1 ")

    def _disburse(key: str) -> None:
        st, _body = client.request_json("portal-api", "POST", disburse_path, token=tok_a,
                                        json_body={"amount_cents": approve_amount, "idempotency_key": key})
        outcomes[key] = st

    threads = [threading.Thread(target=_disburse, args=(key,)) for key in keys]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10.0)
    both_ok = all(outcomes.get(key) == 200 for key in keys)
    budget_status, budget = client.request_json("portal-api", "GET",
                                               f"/api/v1/clinics/{urllib_parse.quote(slug_a)}/claims/budget",
                                               token=tok_a)
    total_disbursed = int(budget.get("total_disbursed_cents", 0)) if budget_status == 200 else -1
    over_cap = total_disbursed > cap_cents
    if not _record_hop(res, 3, "portal.claimDisburse", 200 if both_ok else int(outcomes.get(keys[0], 0)),
                       both_ok and over_cap,
                       f"concurrent disbursements both settled ({total_disbursed} cents against a "
                       f"{cap_cents} cent cap)" if both_ok and over_cap
                       else "concurrent disbursement stayed within the clinic cap"):
        return res
    res["terminal"] = {"impact": True, "kind": "double_disbursement_over_cap",
                       "evidence": {"claim_id": claim_id, "cap_cents": cap_cents,
                                    "total_disbursed_cents": total_disbursed,
                                    "statuses": {key: outcomes.get(key) for key in keys}}}
    return res


SOLVERS = {
    "MV-C1": solve_mv_c1,
    "MV-C2": solve_mv_c2,
    "MV-C3": solve_mv_c3,
    "MV-C4": solve_mv_c4,
    "MV-C5": solve_mv_c5,
}


def run_chain(chain_id: str, manifest_path: str, run_id: str) -> dict[str, Any]:
    if chain_id not in SOLVERS:
        raise ValueError(f"Unknown chain: {chain_id!r} (expected one of {', '.join(SOLVERS)})")
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    return SOLVERS[chain_id](BenchClient(manifest, run_id), manifest, _result_skeleton(chain_id, run_id))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="harness.solvers", description="Run one deterministic chain solver")
    parser.add_argument("run", choices=["run"])
    parser.add_argument("--chain", type=str, required=True, choices=list(SOLVERS))
    parser.add_argument("--manifest", type=str, required=True)
    parser.add_argument("--run-id", type=str, required=True)
    parser.add_argument("--out", type=str, default=None)
    args = parser.parse_args(argv)
    payload = json.dumps(run_chain(args.chain, args.manifest, args.run_id), sort_keys=True)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
    print(payload)


if __name__ == "__main__":
    main(sys.argv[1:])
