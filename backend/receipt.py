import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

def _get_signing_config() -> tuple[bytes, str, str]:
    secret = os.getenv("RECEIPT_SIGNING_SECRET", "").strip()
    if not secret:
        raise RuntimeError("RECEIPT_SIGNING_SECRET is not configured in environment.")
    algorithm = os.getenv("RECEIPT_SIGNATURE_ALGORITHM", "").strip()
    if not algorithm:
        raise RuntimeError("RECEIPT_SIGNATURE_ALGORITHM is not configured in environment.")
    schema_version = os.getenv("RECEIPT_SCHEMA_VERSION", "").strip()
    if not schema_version:
        raise RuntimeError("RECEIPT_SCHEMA_VERSION is not configured in environment.")
    return secret.encode("utf-8"), algorithm, schema_version

def _canonicalize(payload: dict[str, Any]) -> str:
    """Produces deterministic JSON string with sorted keys and no whitespace variance."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _sign_digest(payload_hash: str, secret_bytes: bytes) -> str:
    return hmac.new(secret_bytes, payload_hash.encode("utf-8"), hashlib.sha256).hexdigest()

def build_signed_receipt(
    provenance: dict[str, Any],
    acceptance_param: dict[str, Any],
    blast_radius_param: dict[str, Any],
    scope_param: dict[str, Any],
    gate_decision_param: dict[str, Any],
    pm_summary: str,
) -> dict[str, Any]:
    """
    Constructs the 4-Parameter Verification Receipt and signs it using HMAC-SHA256.
    """
    secret_bytes, algorithm, schema_version = _get_signing_config()

    unsigned_receipt: dict[str, Any] = {
        "receipt_id": str(uuid.uuid4()),
        "schema_version": schema_version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "provenance": provenance,
        "parameters": {
            "1_acceptance_verification": acceptance_param,
            "2_blast_radius": blast_radius_param,
            "3_scope_compliance": scope_param,
            "4_gate_decision": gate_decision_param,
        },
        "pm_summary": pm_summary,
    }

    canonical_body = _canonicalize(unsigned_receipt)
    payload_hash = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
    signature = _sign_digest(payload_hash, secret_bytes)

    return {
        **unsigned_receipt,
        "integrity": {
            "canonicalization": "canonical_json_sorted_keys",
            "payload_hash": payload_hash,
            "signature_algorithm": algorithm,
            "signature": signature,
        },
    }

def verify_receipt_integrity(receipt: dict[str, Any]) -> dict[str, Any]:
    """
    Recomputes canonical payload_hash and HMAC signature to detect any tampering.
    Used by `GET /api/receipts/{receipt_id}/verify`.
    """
    integrity = receipt.get("integrity")
    if not isinstance(integrity, dict):
        return {"status": "TAMPERED", "valid": False, "reason": "Missing integrity block."}

    recorded_hash = integrity.get("payload_hash", "")
    recorded_sig = integrity.get("signature", "")

    unsigned_copy = {k: v for k, v in receipt.items() if k != "integrity"}
    canonical_body = _canonicalize(unsigned_copy)
    recomputed_hash = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()

    if not hmac.compare_digest(recorded_hash, recomputed_hash):
        return {
            "status": "TAMPERED",
            "valid": False,
            "reason": "Canonical payload SHA-256 hash mismatch.",
            "recorded_hash": recorded_hash,
            "recomputed_hash": recomputed_hash,
        }

    secret_bytes, _, _ = _get_signing_config()
    expected_sig = _sign_digest(recomputed_hash, secret_bytes)

    if not hmac.compare_digest(recorded_sig, expected_sig):
        return {
            "status": "TAMPERED",
            "valid": False,
            "reason": "Cryptographic signature verification failed.",
        }

    return {
        "status": "VALID",
        "valid": True,
        "receipt_id": receipt.get("receipt_id"),
        "payload_hash": recomputed_hash,
    }
