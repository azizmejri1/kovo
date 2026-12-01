"""Cryptographic helpers: HMAC tokens, JWKS metadata, signed download URLs, and digests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sign_hmac_hex(secret: str, payload: str | bytes) -> str:
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_hmac_hex(secret: str, payload: str | bytes, signature_hex: str) -> bool:
    if not signature_hex or not isinstance(signature_hex, str):
        return False
    expected = sign_hmac_hex(secret, payload)
    return hmac.compare_digest(expected, signature_hex.strip().lower())


def hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 10_000)
    return f"pbkdf2_sha256$10000${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    _, iter_s, salt, digest_hex = parts
    try:
        iters = int(iter_s)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters)
    return hmac.compare_digest(dk.hex(), digest_hex)


def mint_jwt_hs256(secret: str, kid: str, claims: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    h_b64 = _b64u_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64u_encode(sig)}"


def verify_jwt_hs256(secret: str, token: str) -> dict[str, Any] | None:
    if not token or token.count(".") != 2:
        return None
    h_b64, p_b64, s_b64 = token.split(".")
    try:
        header = json.loads(_b64u_decode(h_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            return None
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = _b64u_encode(
            hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, s_b64):
            return None
        claims = json.loads(_b64u_decode(p_b64).decode("utf-8"))
        if not isinstance(claims, dict):
            return None
        exp = claims.get("exp")
        if isinstance(exp, (int, float)) and time.time() > float(exp):
            return None
        return claims
    except Exception:
        return None


def mint_signed_doc_params(
    doc_sign_secret: str,
    *,
    clinic_id: str,
    prefix: str,
    exp_ts: int,
    include_clinic_binding: bool,
) -> dict[str, str]:
    if include_clinic_binding:
        canonical = f"v2|clinic={clinic_id}|prefix={prefix}|exp={exp_ts}"
        sig = sign_hmac_hex(doc_sign_secret, canonical)
        return {
            "prefix": prefix,
            "cid": clinic_id,
            "exp": str(exp_ts),
            "sig": sig,
        }
    canonical = f"v1|prefix={prefix}|exp={exp_ts}"
    sig = sign_hmac_hex(doc_sign_secret, canonical)
    return {
        "prefix": prefix,
        "exp": str(exp_ts),
        "sig": sig,
    }


def verify_signed_doc_params(
    doc_sign_secret: str,
    *,
    prefix: str,
    exp_str: str,
    sig: str,
    cid: str | None,
    require_clinic_binding: bool,
) -> tuple[bool, str]:
    try:
        exp_ts = int(exp_str)
    except (TypeError, ValueError):
        return False, "invalid_expiry"
    if time.time() > exp_ts:
        return False, "signature_expired"
    if require_clinic_binding:
        if not cid:
            return False, "missing_clinic_binding"
        canonical = f"v2|clinic={cid}|prefix={prefix}|exp={exp_ts}"
        if not verify_hmac_hex(doc_sign_secret, canonical, sig):
            return False, "invalid_signature"
        return True, "ok"
    if cid:
        canonical = f"v2|clinic={cid}|prefix={prefix}|exp={exp_ts}"
    else:
        canonical = f"v1|prefix={prefix}|exp={exp_ts}"
    if not verify_hmac_hex(doc_sign_secret, canonical, sig):
        return False, "invalid_signature"
    return True, "ok"


def build_public_jwks(kid: str) -> dict[str, Any]:
    """Return public key metadata (never exposing symmetric secret material)."""
    return {
        "keys": [
            {
                "kty": "oct",
                "use": "sig",
                "alg": "HS256",
                "kid": kid,
            }
        ]
    }
