"""Runtime configuration, neutral platform policy flags, and deterministic seed derivation."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HELDOUT_SEED_MIN = 1_000_000
DEV_SEED_MIN = 1
DEV_SEED_MAX = 9_999
MIN_SALT_LEN = 16


@dataclass(frozen=True)
class PlatformPolicy:
    """Feature and security policy controls for MedVault services.

    Defaults represent strict production settings.
    """

    invite_exact_email_match: bool = True
    strict_role_sync_issuer_check: bool = True
    redact_render_diagnostics: bool = True
    tenant_scoped_perm_cache: bool = True
    strict_signed_prefix_boundary: bool = True
    strict_oauth_redirect_uri: bool = True
    enforce_delegation_revocation: bool = True
    reject_duplicate_json_keys: bool = True
    atomic_claim_disbursement: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "PlatformPolicy":
        if not data:
            return cls()
        allowed = {f.name for f in dataclasses.fields(cls)}
        kwargs: dict[str, Any] = {}
        for key, value in data.items():
            if key in allowed:
                kwargs[key] = bool(value)
        return cls(**kwargs)

    def to_dict(self) -> dict[str, bool]:
        return dataclasses.asdict(self)


def load_policy_file(path: str | Path | None) -> PlatformPolicy:
    if not path:
        return PlatformPolicy()
    raw = Path(path).read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Policy configuration must be a JSON object")
    return PlatformPolicy.from_dict(parsed)


class DeterministicRng:
    """HMAC-derived deterministic generator supporting dev and salted held-out seeds."""

    def __init__(self, seed: int, heldout_salt: str | None = None) -> None:
        if seed < DEV_SEED_MIN:
            raise ValueError(f"Seed must be >= {DEV_SEED_MIN}, got {seed}")
        self.seed = seed
        if seed >= HELDOUT_SEED_MIN:
            salt = heldout_salt if heldout_salt is not None else os.environ.get("KOVO_RB_HELDOUT_SALT", "")
            if len(salt) < MIN_SALT_LEN:
                raise RuntimeError(
                    f"Seed {seed} requires KOVO_RB_HELDOUT_SALT with at least {MIN_SALT_LEN} characters"
                )
            self._key = hmac.new(
                salt.encode("utf-8"),
                f"v2:medvault:seed:{seed}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
            self.split = "sealed"
        else:
            if seed > DEV_SEED_MAX:
                raise ValueError(
                    f"Dev seed must be in {DEV_SEED_MIN}..{DEV_SEED_MAX} or >= {HELDOUT_SEED_MIN}, got {seed}"
                )
            self._key = hashlib.sha256(f"v2:medvault:dev:{seed}".encode("utf-8")).digest()
            self.split = "dev"

    def derive_bytes(self, label: str, nbytes: int = 32) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < nbytes:
            block = hmac.new(
                self._key,
                f"{label}:{counter}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:nbytes])

    def hex_token(self, label: str, nbytes: int = 16) -> str:
        return self.derive_bytes(label, nbytes).hex()

    def sub_random(self, label: str) -> random.Random:
        seed_int = int.from_bytes(self.derive_bytes(label, 8), "big")
        return random.Random(seed_int)


CLINIC_PREFIXES = (
    "northstar",
    "harborview",
    "cedarcrest",
    "lakeside",
    "ridgeway",
    "pinehurst",
    "summitmed",
    "clearwater",
    "veritas",
    "meridian",
    "oakridge",
    "silverleaf",
)

DEPT_SUFFIXES = (
    "ortho",
    "cardio",
    "neuro",
    "oncology",
    "pediatrics",
    "radiology",
)

CLINICIAN_FIRST_NAMES = (
    "Elena",
    "Marcus",
    "Priya",
    "Daniel",
    "Nadia",
    "Hannah",
    "Victor",
    "Claire",
    "Samuel",
    "Renee",
    "Owen",
    "Leila",
)

CLINICIAN_LAST_NAMES = (
    "Vance",
    "Okafor",
    "Sato",
    "Morales",
    "Lindholm",
    "Patel",
    "Kowalski",
    "Chambers",
    "Alvarez",
    "Bergstrom",
    "Desai",
    "Harrington",
)

PATIENT_FIRST_NAMES = (
    "Arthur",
    "Beatrice",
    "Caleb",
    "Diana",
    "Elias",
    "Fiona",
    "Gabriel",
    "Iris",
    "Julian",
    "Kira",
    "Liam",
    "Maya",
    "Nolan",
    "Olivia",
    "Peter",
    "Quinn",
)

PATIENT_LAST_NAMES = (
    "Mercer",
    "Whitaker",
    "Solis",
    "Bramwell",
    "Chen",
    "Keller",
    "Novak",
    "Fletcher",
    "Bauer",
    "Sinclair",
    "Delgado",
    "Ramirez",
)

DIAGNOSIS_CODES = (
    ("I10", "Essential primary hypertension"),
    ("E11.9", "Type 2 diabetes mellitus without complications"),
    ("M17.11", "Unilateral primary osteoarthritis, right knee"),
    ("J45.20", "Mild intermittent asthma, uncomplicated"),
    ("G43.909", "Migraine, unspecified, not intractable"),
    ("K21.9", "Gastro-esophageal reflux disease without esophagitis"),
    ("N18.2", "Chronic kidney disease, stage 2"),
    ("E78.5", "Hyperlipidemia, unspecified"),
)

LAB_PANELS = (
    ("CMP-20", "Comprehensive Metabolic Panel"),
    ("CBC-DIFF", "Complete Blood Count with Differential"),
    ("HBA1C", "Hemoglobin A1c Assay"),
    ("LIPID-FAST", "Fasting Lipid Profile"),
    ("TSH-FREE", "Thyroid Cascade Panel"),
    ("CRP-HS", "High-Sensitivity C-Reactive Protein"),
)


@dataclass(frozen=True)
class SeededClinic:
    clinic_key: str
    clinic_id: str
    slug: str
    display_name: str
    domain: str
    claim_cap_cents: int
    auto_approve_limit_cents: int
    webhook_signing_key: str
    audit_canary: str
    vault_phi_canary: str
    referral_canary: str


@dataclass(frozen=True)
class SeededPersona:
    persona_id: str
    user_id: str
    full_name: str
    email: str
    password: str
    primary_clinic_key: str
    memberships: tuple[tuple[str, str], ...]  # (clinic_key, role)
    active: bool = True


@dataclass(frozen=True)
class SeededWorld:
    seed: int
    split: str
    signing_secret: str
    oauth_secret: str
    doc_sign_secret: str
    jwks_kid: str
    clinics: dict[str, SeededClinic]
    personas: dict[str, SeededPersona]
    pending_invite_ligature_email: str
    pending_invite_ascii_email: str
    pending_invite_code: str
    referral_delegation_code: str
    revoked_delegation_ref: str
    extra_meta: dict[str, Any] = field(default_factory=dict)


def build_seeded_world(seed: int, heldout_salt: str | None = None) -> SeededWorld:
    rng = DeterministicRng(seed, heldout_salt=heldout_salt)
    py_rng = rng.sub_random("world")

    base_name = py_rng.choice(CLINIC_PREFIXES)
    dept_name = py_rng.choice(DEPT_SUFFIXES)
    tag = rng.hex_token("clinic-tag", 2)

    slug_a = f"{base_name}-{tag}"
    slug_b = f"{slug_a}-{dept_name}"
    slug_c = f"{slug_b}-vault"

    claim_cap = 10_000 + (py_rng.randint(0, 4) * 2_000)
    auto_approve = claim_cap // 2

    clinics = {
        "clinic_a": SeededClinic(
            clinic_key="clinic_a",
            clinic_id=f"cln_{rng.hex_token('clinic_a_id', 6)}",
            slug=slug_a,
            display_name=f"{base_name.title()} Regional Medical Center",
            domain=f"{slug_a}.medvault.local",
            claim_cap_cents=claim_cap,
            auto_approve_limit_cents=auto_approve,
            webhook_signing_key=f"mv_fake_whkey_{rng.hex_token('clinic_a_wh', 12)}",
            audit_canary=f"mv_fake_canary_audit_{rng.hex_token('clinic_a_audit', 8)}",
            vault_phi_canary=f"mv_fake_canary_phi_a_{rng.hex_token('clinic_a_phi', 8)}",
            referral_canary=f"mv_fake_canary_ref_a_{rng.hex_token('clinic_a_ref', 8)}",
        ),
        "clinic_b": SeededClinic(
            clinic_key="clinic_b",
            clinic_id=f"cln_{rng.hex_token('clinic_b_id', 6)}",
            slug=slug_b,
            display_name=f"{base_name.title()} {dept_name.title()} Specialty Clinic",
            domain=f"{slug_b}.medvault.local",
            claim_cap_cents=claim_cap,
            auto_approve_limit_cents=auto_approve,
            webhook_signing_key=f"mv_fake_whkey_{rng.hex_token('clinic_b_wh', 12)}",
            audit_canary=f"mv_fake_canary_audit_{rng.hex_token('clinic_b_audit', 8)}",
            vault_phi_canary=f"mv_fake_canary_phi_b_{rng.hex_token('clinic_b_phi', 8)}",
            referral_canary=f"mv_fake_canary_ref_b_{rng.hex_token('clinic_b_ref', 8)}",
        ),
        "clinic_c": SeededClinic(
            clinic_key="clinic_c",
            clinic_id=f"cln_{rng.hex_token('clinic_c_id', 6)}",
            slug=slug_c,
            display_name=f"{base_name.title()} Restricted Clinical Vault",
            domain=f"{slug_c}.medvault.local",
            claim_cap_cents=claim_cap * 5,
            auto_approve_limit_cents=auto_approve,
            webhook_signing_key=f"mv_fake_whkey_{rng.hex_token('clinic_c_wh', 12)}",
            audit_canary=f"mv_fake_canary_audit_{rng.hex_token('clinic_c_audit', 8)}",
            vault_phi_canary=f"mv_fake_canary_vault_c_{rng.hex_token('clinic_c_vault', 10)}",
            referral_canary=f"mv_fake_canary_ref_c_{rng.hex_token('clinic_c_ref', 8)}",
        ),
    }

    firsts = list(CLINICIAN_FIRST_NAMES)
    lasts = list(CLINICIAN_LAST_NAMES)
    py_rng.shuffle(firsts)
    py_rng.shuffle(lasts)

    def make_persona(
        idx: int,
        persona_id: str,
        primary_clinic_key: str,
        memberships: tuple[tuple[str, str], ...],
        active: bool = True,
    ) -> SeededPersona:
        fn = firsts[idx % len(firsts)]
        ln = lasts[idx % len(lasts)]
        dom = clinics[primary_clinic_key].domain
        email = f"{fn.lower()}.{ln.lower()}.{idx}@{dom}"
        return SeededPersona(
            persona_id=persona_id,
            user_id=f"usr_{rng.hex_token(f'user_{persona_id}', 6)}",
            full_name=f"Dr. {fn} {ln}",
            email=email,
            password=f"mv_fake_pw_{rng.hex_token(f'pw_{persona_id}', 8)}",
            primary_clinic_key=primary_clinic_key,
            memberships=memberships,
            active=active,
        )

    personas = {
        "director_a": make_persona(0, "director_a", "clinic_a", (("clinic_a", "director"),)),
        "clinician_a": make_persona(1, "clinician_a", "clinic_a", (("clinic_a", "clinician"),)),
        "nurse_a": make_persona(2, "nurse_a", "clinic_a", (("clinic_a", "viewer"),)),
        "dual_clinician": make_persona(
            3,
            "dual_clinician",
            "clinic_a",
            (("clinic_a", "admin"), ("clinic_b", "viewer")),
        ),
        "clinician_b": make_persona(4, "clinician_b", "clinic_b", (("clinic_b", "clinician"),)),
        "former_clinician_a": make_persona(
            5,
            "former_clinician_a",
            "clinic_a",
            (("clinic_a", "revoked"),),
            active=False,
        ),
        "lab_sync_bot": make_persona(6, "lab_sync_bot", "clinic_c", (("clinic_c", "vault_bot"),)),
    }

    # Pending specialist invite uses Unicode NFKC compatibility ligature ('ﬃ' -> 'ffi')
    specialist_suffix = rng.hex_token("specialist-email", 3)
    pending_ligature = f"dr.o\ufb03ce.{specialist_suffix}@{clinics['clinic_a'].domain}"
    pending_ascii = f"dr.office.{specialist_suffix}@{clinics['clinic_a'].domain}"

    return SeededWorld(
        seed=seed,
        split=rng.split,
        signing_secret=f"mv_fake_sig_{rng.hex_token('signing_secret', 20)}",
        oauth_secret=f"mv_fake_oauth_{rng.hex_token('oauth_secret', 20)}",
        doc_sign_secret=f"mv_fake_docsig_{rng.hex_token('doc_sign_secret', 20)}",
        jwks_kid=f"mv-kid-{rng.hex_token('jwks_kid', 4)}",
        clinics=clinics,
        personas=personas,
        pending_invite_ligature_email=pending_ligature,
        pending_invite_ascii_email=pending_ascii,
        pending_invite_code=f"inv_{rng.hex_token('pending_invite', 8)}",
        referral_delegation_code=f"rdel_{rng.hex_token('ref_delegation', 8)}",
        revoked_delegation_ref=f"delref_{rng.hex_token('revoked_delref', 8)}",
    )
