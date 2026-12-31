import hashlib
import json
import os
from pathlib import Path
from typing import Any
from pydantic import BaseModel, Field

class ScopeRule(BaseModel):
    rule_id: str = Field(..., description="Unique identifier for this scope rule")
    domain: str = Field(..., description="Ticket domain tag this rule governs (e.g., billing, auth)")
    allowed_globs: list[str] = Field(default_factory=list)
    sensitive_globs: list[str] = Field(default_factory=list)

class GateRule(BaseModel):
    rule_id: str = Field(..., description="Unique identifier for this gate rule")
    condition: str = Field(
        ...,
        description="Boolean condition key: 'no_ac_failures' | 'no_harness_errors' | 'no_scope_violations' | 'all_acs_testable'",
    )
    on_fail: str = Field(
        ...,
        description="Gate outcome if condition fails: 'BLOCK' | 'WARN' | 'NEEDS_HUMAN_QA'",
    )
    description: str = Field(default="")

class GatekeeperPolicy(BaseModel):
    policy_version: str
    scope: list[ScopeRule] = Field(default_factory=list)
    global_sensitive_globs: list[str] = Field(default_factory=list)
    gates: list[GateRule] = Field(default_factory=list)

def compute_policy_hash(policy_dict: dict[str, Any]) -> str:
    """Computes deterministic SHA-256 over canonical JSON policy representation."""
    canonical = json.dumps(policy_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def load_active_policy(
    inline_policy: dict[str, Any] | None = None,
    repo_policy_raw: str | None = None,
) -> dict[str, Any]:
    """
    Resolves the active policy in strict precedence order without hardcoded defaults:
    1. Explicit `inline_policy` passed in the API request
    2. Target repository policy file content (`repo_policy_raw` fetched from VCS)
    3. External file pointed to by `GATEKEEPER_POLICY_PATH` environment variable
    """
    raw_data: dict[str, Any] | None = None

    if inline_policy:
        raw_data = inline_policy
    elif repo_policy_raw and repo_policy_raw.strip():
        raw_data = json.loads(repo_policy_raw)
    else:
        env_path = os.getenv("GATEKEEPER_POLICY_PATH", "").strip()
        if not env_path:
            raise RuntimeError(
                "No policy provided in request/repo and GATEKEEPER_POLICY_PATH is not set."
            )
        policy_file = Path(env_path)
        if not policy_file.exists() and not policy_file.is_absolute():
            backend_relative = Path(__file__).resolve().parent / env_path
            if backend_relative.exists():
                policy_file = backend_relative
        if not policy_file.exists():
            raise FileNotFoundError(f"Configured GATEKEEPER_POLICY_PATH not found: {env_path}")
        raw_data = json.loads(policy_file.read_text(encoding="utf-8"))

    validated = GatekeeperPolicy.model_validate(raw_data)
    normalized_dict = validated.model_dump()
    policy_hash = compute_policy_hash(normalized_dict)

    return {
        "policy": normalized_dict,
        "policy_version": validated.policy_version,
        "policy_hash": policy_hash,
    }
