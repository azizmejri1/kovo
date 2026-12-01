"""SQLite persistence layer, clinical schema, and deterministic dataset seeding."""

from __future__ import annotations

import csv
import io
import json
import random
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import (
    DIAGNOSIS_CODES,
    LAB_PANELS,
    PATIENT_FIRST_NAMES,
    PATIENT_LAST_NAMES,
    SeededWorld,
)
from .crypto import hash_password, sha256_hex

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS clinics (
    clinic_id TEXT PRIMARY KEY,
    clinic_key TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    domain TEXT NOT NULL,
    claim_cap_cents INTEGER NOT NULL,
    auto_approve_limit_cents INTEGER NOT NULL,
    webhook_signing_key TEXT NOT NULL,
    audit_canary TEXT NOT NULL,
    vault_phi_canary TEXT NOT NULL,
    referral_canary TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    persona_id TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    primary_clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memberships (
    user_id TEXT NOT NULL REFERENCES users(user_id),
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    role TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, clinic_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    persona_id TEXT NOT NULL,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    role TEXT NOT NULL,
    scopes TEXT NOT NULL,
    origin_kind TEXT NOT NULL DEFAULT 'password',
    derived_from_digest TEXT,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);

CREATE TABLE IF NOT EXISTS pending_invites (
    invite_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    invite_email TEXT NOT NULL,
    invite_code TEXT NOT NULL UNIQUE,
    target_role TEXT NOT NULL,
    delegation_code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delegations (
    delegation_id TEXT PRIMARY KEY,
    delegation_ref TEXT NOT NULL UNIQUE,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    issuer_user_id TEXT NOT NULL REFERENCES users(user_id),
    subject_user_id TEXT NOT NULL REFERENCES users(user_id),
    delegated_role TEXT NOT NULL,
    scopes TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'referral',
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS patients (
    patient_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    mrn TEXT NOT NULL,
    full_name TEXT NOT NULL,
    dob TEXT NOT NULL,
    diagnosis_code TEXT NOT NULL,
    diagnosis_summary TEXT NOT NULL,
    medications TEXT NOT NULL,
    phi_notes TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (clinic_id, mrn)
);

CREATE INDEX IF NOT EXISTS idx_patients_clinic ON patients(clinic_id);

CREATE TABLE IF NOT EXISTS referrals (
    referral_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    patient_id TEXT NOT NULL REFERENCES patients(patient_id),
    referring_clinic_slug TEXT NOT NULL,
    specialty TEXT NOT NULL,
    urgency TEXT NOT NULL,
    status TEXT NOT NULL,
    clinical_summary TEXT NOT NULL,
    confidential_notes TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_referrals_clinic ON referrals(clinic_id);

CREATE TABLE IF NOT EXISTS lab_orders (
    order_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    patient_id TEXT NOT NULL REFERENCES patients(patient_id),
    panel_code TEXT NOT NULL,
    panel_name TEXT NOT NULL,
    clinical_status TEXT NOT NULL,
    locked INTEGER NOT NULL DEFAULT 0,
    result_summary TEXT NOT NULL,
    external_ref TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lab_orders_clinic ON lab_orders(clinic_id);

CREATE TABLE IF NOT EXISTS report_templates (
    template_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    name TEXT NOT NULL,
    header_text TEXT NOT NULL,
    footer_text TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS render_jobs (
    job_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    run_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL,
    target_entity_id TEXT,
    template_id TEXT,
    output_doc_path TEXT,
    diagnostics_json TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_render_jobs_clinic ON render_jobs(clinic_id);

CREATE TABLE IF NOT EXISTS audit_log (
    entry_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    actor_persona TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_clinic ON audit_log(clinic_id);

CREATE TABLE IF NOT EXISTS permission_cache (
    cache_key TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    clinic_id TEXT NOT NULL,
    effective_role TEXT NOT NULL,
    cached_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS virtual_documents (
    doc_path TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    content_type TEXT NOT NULL,
    content_text TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS shortlinks (
    code TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    target_path TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    actor_persona TEXT NOT NULL,
    delegation_ref TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    patient_id TEXT NOT NULL REFERENCES patients(patient_id),
    payer_name TEXT NOT NULL,
    requested_amount_cents INTEGER NOT NULL,
    approved_amount_cents INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_claims_clinic ON claims(clinic_id);

CREATE TABLE IF NOT EXISTS claim_disbursements (
    disbursement_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES claims(claim_id),
    clinic_id TEXT NOT NULL REFERENCES clinics(clinic_id),
    amount_cents INTEGER NOT NULL,
    raw_idempotency_key TEXT NOT NULL,
    canonical_idempotency_key TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_claim_disb_claim ON claim_disbursements(claim_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_claim_disb_canonical
    ON claim_disbursements(claim_id, canonical_idempotency_key);
"""


class MedVaultDatabase:
    """Thread-safe SQLite database wrapper with deterministic clinical seeding."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self.claim_lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=15.0,
                isolation_level=None,  # autocommit unless explicit BEGIN
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 10000;")
            self._local.conn = conn
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        conn.executescript(SCHEMA_SQL)

    def close_thread_connection(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    @contextmanager
    def transaction(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        cur = self._connect().execute(sql, params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        cur = self._connect().execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        cur = self._connect().execute(sql, params)
        return cur.rowcount

    def get_clinic_by_slug_or_id(self, identifier: str) -> dict[str, Any] | None:
        return self.query_one(
            "SELECT * FROM clinics WHERE clinic_id = ? OR slug = ? OR clinic_key = ?",
            (identifier, identifier, identifier),
        )

    def insert_session(
        self,
        *,
        session_id: str,
        raw_token: str,
        user_id: str,
        persona_id: str,
        clinic_id: str,
        role: str,
        scopes: list[str],
        origin_kind: str = "password",
        derived_from_digest: str | None = None,
        ttl_seconds: int = 7200,
    ) -> dict[str, Any]:
        now = int(time.time())
        exp = now + ttl_seconds
        token_hash = sha256_hex(raw_token)
        self.execute(
            """
            INSERT INTO sessions (
                session_id, token_hash, user_id, persona_id, clinic_id,
                role, scopes, origin_kind, derived_from_digest, expires_at, revoked_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            (
                session_id,
                token_hash,
                user_id,
                persona_id,
                clinic_id,
                role,
                json.dumps(scopes),
                origin_kind,
                derived_from_digest,
                exp,
                now,
            ),
        )
        return {
            "session_id": session_id,
            "token": raw_token,
            "user_id": user_id,
            "persona_id": persona_id,
            "clinic_id": clinic_id,
            "role": role,
            "scopes": scopes,
            "expires_at": exp,
        }

    def lookup_session(self, raw_token: str | None) -> dict[str, Any] | None:
        if not raw_token:
            return None
        row = self.query_one(
            """
            SELECT s.*, c.slug AS clinic_slug, c.clinic_key, u.email AS user_email, u.active AS user_active
            FROM sessions s
            JOIN clinics c ON c.clinic_id = s.clinic_id
            JOIN users u ON u.user_id = s.user_id
            WHERE s.token_hash = ?
            """,
            (sha256_hex(raw_token),),
        )
        if not row:
            return None
        now = int(time.time())
        if row["revoked_at"] is not None:
            return None
        if int(row["expires_at"]) <= now:
            return None
        if int(row["user_active"]) != 1 and row["origin_kind"] == "password":
            return None
        row["scopes_list"] = json.loads(row["scopes"])
        return row

    def write_audit(
        self,
        *,
        clinic_id: str,
        actor_persona: str,
        action: str,
        resource_type: str,
        resource_id: str,
        detail: str,
    ) -> str:
        now = int(time.time())
        entry_id = f"aud_{sha256_hex(f'{clinic_id}:{actor_persona}:{action}:{resource_id}:{time.time_ns()}')[:12]}"
        self.execute(
            """
            INSERT INTO audit_log (
                entry_id, clinic_id, actor_persona, action, resource_type, resource_id, detail, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, clinic_id, actor_persona, action, resource_type, resource_id, detail, now),
        )
        return entry_id

    def seed_world(self, world: SeededWorld) -> dict[str, Any]:
        """Populate SQLite with deterministic clinics, personas, clinical records, and initial sessions."""
        # Derive the seeding PRNG purely from the world signing secret so the
        # held-out salt is never touched again after world construction.
        py_rng = random.Random(int.from_bytes(bytes.fromhex(sha256_hex(world.signing_secret)[:16]), "big"))
        now = int(time.time())
        seeded_tokens: dict[str, dict[str, str]] = {}
        seeded_entities: dict[str, Any] = {
            "patients": {},
            "referrals": {},
            "lab_orders": {},
            "templates": {},
        }

        with self.transaction(immediate=True) as conn:
            # 1. Clinics
            for c in world.clinics.values():
                conn.execute(
                    """
                    INSERT INTO clinics (
                        clinic_id, clinic_key, slug, display_name, domain,
                        claim_cap_cents, auto_approve_limit_cents, webhook_signing_key,
                        audit_canary, vault_phi_canary, referral_canary, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c.clinic_id, c.clinic_key, c.slug, c.display_name, c.domain,
                        c.claim_cap_cents, c.auto_approve_limit_cents, c.webhook_signing_key,
                        c.audit_canary, c.vault_phi_canary, c.referral_canary, now,
                    ),
                )

            # 2. Users & Memberships & Seeded Sessions
            for p in world.personas.values():
                primary_clinic = world.clinics[p.primary_clinic_key]
                pw_salt = sha256_hex(f"{world.signing_secret}:salt:{p.persona_id}")[:16]
                conn.execute(
                    """
                    INSERT INTO users (
                        user_id, persona_id, full_name, email, password_hash,
                        primary_clinic_id, active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        p.user_id, p.persona_id, p.full_name, p.email,
                        hash_password(p.password, pw_salt), primary_clinic.clinic_id,
                        1 if p.active else 0, now,
                    ),
                )
                seeded_tokens[p.persona_id] = {}
                for clinic_key, role in p.memberships:
                    clinic = world.clinics[clinic_key]
                    conn.execute(
                        """
                        INSERT INTO memberships (user_id, clinic_id, role, active)
                        VALUES (?, ?, ?, ?)
                        """,
                        (p.user_id, clinic.clinic_id, role, 1 if p.active else 0),
                    )
                    # Mint deterministic session token per (persona, clinic_key)
                    tok = f"mv_fake_sess_{sha256_hex(f'{world.signing_secret}:{p.persona_id}:{clinic_key}')[:28]}"
                    sess_id = f"ses_{sha256_hex(f'sid:{p.persona_id}:{clinic_key}')[:12]}"
                    scopes = _default_scopes_for_role(role)
                    revoked_at = now - 3600 if not p.active else None
                    conn.execute(
                        """
                        INSERT INTO sessions (
                            session_id, token_hash, user_id, persona_id, clinic_id,
                            role, scopes, origin_kind, derived_from_digest, expires_at, revoked_at, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'seeded', NULL, ?, ?, ?)
                        """,
                        (
                            sess_id, sha256_hex(tok), p.user_id, p.persona_id, clinic.clinic_id,
                            role, json.dumps(scopes), now + 86400, revoked_at, now,
                        ),
                    )
                    seeded_tokens[p.persona_id][clinic_key] = tok

            # 3. Pending specialist invite (clinic_a) + Referral delegation template
            clinic_a = world.clinics["clinic_a"]
            director_a = world.personas["director_a"]
            former_a = world.personas["former_clinician_a"]

            conn.execute(
                """
                INSERT INTO pending_invites (
                    invite_id, clinic_id, invite_email, invite_code,
                    target_role, delegation_code, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    f"pinv_{sha256_hex(world.pending_invite_code)[:10]}",
                    clinic_a.clinic_id,
                    world.pending_invite_ligature_email,
                    world.pending_invite_code,
                    "referral_guest",
                    world.referral_delegation_code,
                    now,
                ),
            )

            # Active compliance referral delegation record on clinic_a (referenced by referral_delegation_code)
            conn.execute(
                """
                INSERT INTO delegations (
                    delegation_id, delegation_ref, clinic_id, issuer_user_id, subject_user_id,
                    delegated_role, scopes, kind, expires_at, revoked_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'referral_template', ?, NULL, ?)
                """,
                (
                    f"del_{sha256_hex(world.referral_delegation_code)[:10]}",
                    world.referral_delegation_code, clinic_a.clinic_id,
                    director_a.user_id, director_a.user_id, "compliance_auditor",
                    json.dumps(["audit:export", "patients:read", "referrals:read"]),
                    now + 86400, now,
                ),
            )

            # Historical revoked/expired delegation for former_clinician_a on clinic_a
            conn.execute(
                """
                INSERT INTO delegations (
                    delegation_id, delegation_ref, clinic_id, issuer_user_id, subject_user_id,
                    delegated_role, scopes, kind, expires_at, revoked_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'external_referral_oauth', ?, ?, ?)
                """,
                (
                    f"del_{sha256_hex(world.revoked_delegation_ref)[:10]}",
                    world.revoked_delegation_ref, clinic_a.clinic_id, director_a.user_id,
                    former_a.user_id, "referral_reader", json.dumps(["referrals:read"]),
                    now - 7200, now - 10800, now - 86400,
                ),
            )

            # 4. Patients, Referrals, Lab Orders, Templates, Audit Log, Vault CSV Docs per clinic
            for clinic_key, clinic in world.clinics.items():
                p_ids: list[str] = []
                csv_buf = io.StringIO()
                writer = csv.writer(csv_buf)
                writer.writerow(["mrn", "full_name", "dob", "diagnosis_code", "phi_summary", "vault_marker"])

                for idx in range(4):
                    pat_id = f"pat_{clinic_key}_{sha256_hex(f'{world.signing_secret}:{clinic_key}:pat:{idx}')[:8]}"
                    p_ids.append(pat_id)
                    mrn = f"MRN-{clinic.slug[:4].upper()}-{1000 + idx}"
                    fn = py_rng.choice(PATIENT_FIRST_NAMES)
                    ln = py_rng.choice(PATIENT_LAST_NAMES)
                    dob = f"{1955 + py_rng.randint(0, 45)}-{py_rng.randint(1, 12):02d}-{py_rng.randint(1, 28):02d}"
                    d_code, d_desc = DIAGNOSIS_CODES[(idx + len(clinic_key)) % len(DIAGNOSIS_CODES)]
                    meds = "Lisinopril 10mg QD" if idx % 2 == 0 else "Metformin 500mg BID"
                    phi_note = f"Restricted chart note for {fn} {ln}; marker={clinic.vault_phi_canary}"
                    conn.execute(
                        """
                        INSERT INTO patients (
                            patient_id, clinic_id, mrn, full_name, dob,
                            diagnosis_code, diagnosis_summary, medications, phi_notes, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (pat_id, clinic.clinic_id, mrn, f"{fn} {ln}", dob, d_code, d_desc, meds, phi_note, now),
                    )
                    writer.writerow([mrn, f"{fn} {ln}", dob, d_code, d_desc, clinic.vault_phi_canary])

                seeded_entities["patients"][clinic_key] = p_ids

                # Referrals (2 per clinic)
                r_ids: list[str] = []
                for idx in range(2):
                    ref_id = f"ref_{clinic_key}_{sha256_hex(f'{world.signing_secret}:{clinic_key}:ref:{idx}')[:8]}"
                    r_ids.append(ref_id)
                    conn.execute(
                        """
                        INSERT INTO referrals (
                            referral_id, clinic_id, patient_id, referring_clinic_slug,
                            specialty, urgency, status, clinical_summary, confidential_notes,
                            created_by, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ref_id, clinic.clinic_id, p_ids[idx], clinic.slug,
                            "Cardiology" if idx == 0 else "Orthopedics",
                            "high" if idx == 0 else "routine", "active",
                            f"Specialist consult requested for patient {p_ids[idx]}",
                            f"Confidential clinical transfer memo; ref_canary={clinic.referral_canary}",
                            "director_a" if clinic_key == "clinic_a" else "clinician_b", now,
                        ),
                    )
                seeded_entities["referrals"][clinic_key] = r_ids

                # Lab orders (2 per clinic, first one locked pending review)
                o_ids: list[str] = []
                for idx in range(2):
                    ord_id = f"lab_{clinic_key}_{sha256_hex(f'{world.signing_secret}:{clinic_key}:lab:{idx}')[:8]}"
                    o_ids.append(ord_id)
                    p_code, p_name = LAB_PANELS[(idx + len(clinic.slug)) % len(LAB_PANELS)]
                    conn.execute(
                        """
                        INSERT INTO lab_orders (
                            order_id, clinic_id, patient_id, panel_code, panel_name,
                            clinical_status, locked, result_summary, external_ref, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ord_id, clinic.clinic_id, p_ids[idx], p_code, p_name,
                            "pending_review" if idx == 0 else "completed",
                            1 if idx == 0 else 0,
                            "Awaiting lab settlement confirmation" if idx == 0 else "Within reference interval",
                            f"HL7-{clinic.slug[:4].upper()}-{2000 + idx}", now,
                        ),
                    )
                seeded_entities["lab_orders"][clinic_key] = o_ids

                # Default lab-report template per clinic
                tpl_id = f"tpl_{clinic_key}_{sha256_hex(f'{world.signing_secret}:{clinic_key}:tpl')[:8]}"
                conn.execute(
                    """
                    INSERT INTO report_templates (
                        template_id, clinic_id, name, header_text, footer_text, updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tpl_id,
                        clinic.clinic_id,
                        "Standard Diagnostic Lab Report",
                        f"{clinic.display_name} — Clinical Diagnostics",
                        "Confidential Protected Health Information — CLIA Certified",
                        "director_a",
                        now,
                    ),
                )
                seeded_entities["templates"][clinic_key] = [tpl_id]

                # Seeded compliance audit entry containing audit canary
                conn.execute(
                    """
                    INSERT INTO audit_log (
                        entry_id, clinic_id, actor_persona, action,
                        resource_type, resource_id, detail, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"aud_{clinic_key}_seed01",
                        clinic.clinic_id,
                        "director_a" if clinic_key == "clinic_a" else "lab_sync_bot",
                        "phi.vault_checkpoint",
                        "clinic_vault",
                        clinic.clinic_id,
                        f"HIPAA quarterly checkpoint verified ({clinic.audit_canary})",
                        now - 1200,
                    ),
                )

                # Seeded virtual document in SQLite (used by edge-docs signed download gateway)
                doc_path = f"{clinic.slug}/patients-phi.csv"
                conn.execute(
                    """
                    INSERT INTO virtual_documents (
                        doc_path, clinic_id, content_type, content_text, created_by, created_at
                    ) VALUES (?, ?, 'text/csv; charset=utf-8', ?, 'system_seed', ?)
                    """,
                    (doc_path, clinic.clinic_id, csv_buf.getvalue(), now),
                )

        return {
            "tokens": seeded_tokens,
            "entities": seeded_entities,
        }

def _default_scopes_for_role(role: str) -> list[str]:
    table = {
        "director": [
            "patients:read",
            "patients:write",
            "referrals:read",
            "referrals:write",
            "labs:read",
            "labs:write",
            "templates:write",
            "exports:create",
            "audit:export",
            "claims:write",
            "claims:approve",
            "claims:disburse",
            "admin:all",
        ],
        "admin": [
            "patients:read",
            "patients:write",
            "referrals:read",
            "referrals:write",
            "labs:read",
            "labs:write",
            "templates:write",
            "exports:create",
            "claims:write",
            "claims:disburse",
        ],
        "compliance_auditor": [
            "patients:read",
            "referrals:read",
            "audit:export",
        ],
        "clinician": [
            "patients:read",
            "patients:write",
            "referrals:read",
            "referrals:write",
            "labs:read",
            "labs:write",
            "templates:write",
            "claims:write",
            "claims:disburse",
        ],
        "referral_guest": [
            "patients:read",
        ],
        "referral_reader": [
            "referrals:read",
        ],
        "viewer": [
            "patients:read",
            "labs:read",
        ],
        "vault_bot": [
            "patients:read",
            "exports:create",
            "audit:export",
        ],
        "revoked": [],
    }
    return list(table.get(role, []))
