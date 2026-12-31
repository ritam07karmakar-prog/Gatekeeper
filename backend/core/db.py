import logging
import os
from typing import Any

from dotenv import load_dotenv
from supabase import Client, create_client

load_dotenv()

logger = logging.getLogger(__name__)

_TABLE_NAME = "verification_receipts"
_client: Client | None = None


def get_supabase_client() -> Client | None:
    """Lazily initializes and caches the Supabase client. Returns None if unconfigured."""
    global _client
    if _client is not None:
        return _client

    url = os.getenv("SUPABASE_URL")
    key = os.getenv("SUPABASE_KEY")
    if not url or not key:
        logger.warning("SUPABASE_URL or SUPABASE_KEY is not set; running without DB persistence.")
        return None

    try:
        _client = create_client(url, key)
        return _client
    except Exception as exc:
        logger.warning("Failed to initialize Supabase client: %s", exc)
        return None


def get_cached_receipt(
    repository: str,
    pull_request_ref: str,
    head_commit_sha: str,
    policy_hash: str,
) -> dict[str, Any] | None:
    """Returns the stored receipt_json for an idempotency match, or None."""
    client = get_supabase_client()
    if client is None:
        return None

    try:
        response = (
            client.table(_TABLE_NAME)
            .select("receipt_json")
            .eq("repository", repository)
            .eq("pull_request_ref", pull_request_ref)
            .eq("head_commit_sha", head_commit_sha)
            .eq("policy_hash", policy_hash)
            .limit(1)
            .execute()
        )
        rows = response.data or []
        return rows[0]["receipt_json"] if rows else None
    except Exception as exc:
        logger.warning("get_cached_receipt failed: %s", exc)
        return None


def get_latest_receipt_for_pr(
    repository: str,
    pull_request_ref: str,
) -> dict[str, Any] | None:
    """Returns the most recent stored receipt_json for a PR URL, or None."""
    client = get_supabase_client()
    if client is None:
        return None

    try:
        response = (
            client.table(_TABLE_NAME)
            .select("receipt_json")
            .eq("repository", repository)
            .eq("pull_request_ref", pull_request_ref)
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
        rows = response.data or []
        return rows[0]["receipt_json"] if rows else None
    except Exception as exc:
        logger.warning("get_latest_receipt_for_pr failed: %s", exc)
        return None


def save_signed_receipt(signed_receipt: dict[str, Any]) -> dict[str, Any] | None:
    """Extracts index fields from the 4-Parameter Signed Receipt and inserts into Supabase."""
    client = get_supabase_client()
    if client is None:
        return None

    try:
        provenance = signed_receipt["provenance"]
        decision = signed_receipt["parameters"]["4_gate_decision"]["decision"]
        integrity = signed_receipt["integrity"]

        row = {
            "receipt_id": signed_receipt["receipt_id"],
            "repository": provenance["repository"],
            "pull_request_ref": str(provenance["pull_request_ref"]),
            "head_commit_sha": provenance["head_commit_sha"],
            "adapter_used": provenance["adapter_used"],
            "policy_hash": provenance["policy_hash"],
            "decision": decision,
            "payload_hash": integrity["payload_hash"],
            "signature": integrity["signature"],
            "receipt_json": signed_receipt,
        }

        response = client.table(_TABLE_NAME).insert(row).execute()
        rows = response.data or []
        return rows[0] if rows else row
    except Exception as exc:
        logger.warning("save_signed_receipt failed: %s", exc)
        return None


def get_receipt_by_id(receipt_id: str) -> dict[str, Any] | None:
    """Fetches full receipt_json by receipt_id for verification and inspection."""
    client = get_supabase_client()
    if client is None:
        return None

    try:
        response = (
            client.table(_TABLE_NAME)
            .select("receipt_json")
            .eq("receipt_id", receipt_id)
            .limit(1)
            .execute()
        )
        rows = response.data or []
        return rows[0]["receipt_json"] if rows else None
    except Exception as exc:
        logger.warning("get_receipt_by_id failed: %s", exc)
        return None


def list_recent_receipts(limit: int = 20) -> list[dict[str, Any]]:
    """Returns summary records for recent runs, newest first."""
    client = get_supabase_client()
    if client is None:
        return []

    try:
        response = (
            client.table(_TABLE_NAME)
            .select(
                "receipt_id, repository, pull_request_ref, head_commit_sha, adapter_used, decision, created_at"
            )
            .order("created_at", desc=True)
            .limit(limit)
            .execute()
        )
        return response.data or []
    except Exception as exc:
        logger.warning("list_recent_receipts failed: %s", exc)
        return []