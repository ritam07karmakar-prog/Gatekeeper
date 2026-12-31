import asyncio
import hashlib
import json
import os
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv()

try:
    from backend.agent import summarize_evidence, synthesize_blind_tests  # pyright: ignore[reportMissingImports]
    from backend.ast_mapper import (  # pyright: ignore[reportMissingImports]
        build_blast_radius_graph,
        extract_modified_symbols,
        extract_public_interface_contract,
    )
    from backend.gatekeeper import evaluate_gate_decision  # pyright: ignore[reportMissingImports]
    from backend.policy import load_active_policy  # pyright: ignore[reportMissingImports]
    from backend.receipt import build_signed_receipt, verify_receipt_integrity  # pyright: ignore[reportMissingImports]
    from backend.sandbox import get_sandbox_status, run_pytest_sandbox  # pyright: ignore[reportMissingImports]
    from backend.scope_guard import evaluate_scope_compliance  # pyright: ignore[reportMissingImports]
except ImportError:
    from agent import summarize_evidence, synthesize_blind_tests
    from ast_mapper import (
        build_blast_radius_graph,
        extract_modified_symbols,
        extract_public_interface_contract,
    )
    from gatekeeper import evaluate_gate_decision
    from policy import load_active_policy
    from receipt import build_signed_receipt, verify_receipt_integrity
    from sandbox import get_sandbox_status, run_pytest_sandbox
    from scope_guard import evaluate_scope_compliance

# Optional Supabase persistence layer (gracefully degrades to in-memory if unconfigured)
try:
    from backend.core.db import (  # pyright: ignore[reportMissingImports]
        get_cached_receipt,
        get_latest_receipt_for_pr,
        get_receipt_by_id,
        list_recent_receipts,
        save_signed_receipt,
    )
except ImportError:
    try:
        from core.db import (  # pyright: ignore[reportMissingImports]
            get_cached_receipt,
            get_latest_receipt_for_pr,
            get_receipt_by_id,
            list_recent_receipts,
            save_signed_receipt,
        )
    except ImportError:
        get_cached_receipt = None  # type: ignore
        get_latest_receipt_for_pr = None  # type: ignore
        get_receipt_by_id = None  # type: ignore
        list_recent_receipts = None  # type: ignore
        save_signed_receipt = None  # type: ignore

PR_URL_PATTERN = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)(?:[/?#].*)?$"
)
GITHUB_API_BASE = "https://api.github.com"

# In-memory run & receipt store (fast lookup + fallback when DB is offline)
_RUN_STORE: dict[str, dict[str, Any]] = {}
_RECEIPT_STORE: dict[str, dict[str, Any]] = {}
_IDEMPOTENCY_INDEX: dict[str, str] = {}
_PR_LATEST_INDEX: dict[str, str] = {}

app = FastAPI(
    title="PR Verification Gatekeeper API",
    description="Pre-review PR verification gatekeeper with diff-blind test synthesis, AST blast-radius, and signed receipts",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    pr_url: str = Field(..., description="GitHub Pull Request URL")
    ticket_source: str = Field(default="manual", description="manual | github_issue | jira")
    ticket_ref: str = Field(default="", description="Ticket identifier, e.g., TICKET-103")
    acceptance_criteria: list[str] = Field(
        default_factory=list,
        description="List of Acceptance Criteria bullets; if empty, extracted from ticket_text/PR body",
    )
    ticket_text: str = Field(
        default="",
        description="Raw ticket description + Acceptance Criteria block",
    )
    domain_hint: str = Field(
        default="",
        description="Ticket domain tag mapped in policy.scope (e.g., billing, cache)",
    )
    inline_policy: dict[str, Any] | None = Field(
        default=None,
        description="Optional policy JSON overriding repository/env policy",
    )
    execute_tests: bool = Field(default=True)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_github_pr_url(pr_url: str) -> tuple[str, str, int]:
    match = PR_URL_PATTERN.match(pr_url.strip())
    if not match:
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub PR URL. Expected: https://github.com/{owner}/{repo}/pull/{pull_number}",
        )
    owner, repo, pull_number = match.groups()
    return owner, repo, int(pull_number)


def _github_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pr-verification-gatekeeper",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _raise_for_github_error(resp: httpx.Response, context: str) -> None:
    if resp.is_success:
        return
    if resp.status_code == 404:
        raise HTTPException(status_code=404, detail=f"GitHub resource not found while {context}.")
    if resp.status_code in (401, 403, 429):
        gh_msg = ""
        try:
            gh_msg = (resp.json() or {}).get("message", "")
        except Exception:
            gh_msg = ""
        detail = f"GitHub API error ({resp.status_code}) while {context}."
        if gh_msg:
            detail += f" GitHub says: '{gh_msg}'."
        if not os.getenv("GITHUB_TOKEN", "").strip():
            detail += " Configure GITHUB_TOKEN in .env to increase rate limit."
        raise HTTPException(status_code=resp.status_code, detail=detail)
    raise HTTPException(status_code=502, detail=f"GitHub API error ({resp.status_code}) while {context}.")


def _normalize_acceptance_criteria(
    explicit_acs: list[str], ticket_text: str, pr_title: str, pr_body: str
) -> list[str]:
    cleaned = [ac.strip() for ac in explicit_acs if ac.strip()]
    if cleaned:
        return cleaned

    raw_block = ticket_text.strip() or pr_body.strip()
    if raw_block:
        lines = [
            ln.lstrip("-*• ").strip()
            for ln in raw_block.splitlines()
            if ln.strip() and not ln.strip().endswith(":")
        ]
        if lines:
            return lines

    fallback = pr_title.strip() or "Verify modified behavior executes without unhandled exceptions."
    return [f"AC-1: {fallback}"]


def _detect_languages(changed_files: list[str]) -> list[str]:
    ext_map = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".jsx": "javascript",
        ".java": "java",
        ".go": "go",
        ".rs": "rust",
    }
    detected = {
        ext_map[PurePosixPath(f).suffix.lower()]
        for f in changed_files
        if PurePosixPath(f).suffix.lower() in ext_map
    }
    return sorted(detected) or ["unknown"]


async def _fetch_vcs_context(pr_url: str) -> dict[str, Any]:
    owner, repo, pull_number = _parse_github_pr_url(pr_url)
    repo_api = f"{GITHUB_API_BASE}/repos/{owner}/{repo}"

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            pr_resp = await client.get(f"{repo_api}/pulls/{pull_number}", headers=_github_headers())
            _raise_for_github_error(pr_resp, f"fetching PR #{pull_number}")
            pr_json = pr_resp.json()

            head_sha = (pr_json.get("head") or {}).get("sha", "")
            base_sha = (pr_json.get("base") or {}).get("sha", "")
            if not head_sha:
                raise HTTPException(status_code=502, detail="GitHub PR missing head commit SHA.")

            files_resp = await client.get(
                f"{repo_api}/pulls/{pull_number}/files",
                headers=_github_headers(),
                params={"per_page": 100},
            )
            _raise_for_github_error(files_resp, f"fetching changed files for PR #{pull_number}")
            files_json = files_resp.json()

            changed_files: list[str] = []
            patches: dict[str, str] = {}
            file_contents: dict[str, str] = {}

            for f in files_json:
                fname = f.get("filename", "")
                if not fname or f.get("status") == "removed":
                    continue
                changed_files.append(fname)
                if f.get("patch"):
                    patches[fname] = f["patch"]

                encoded = quote(fname, safe="/")
                c_resp = await client.get(
                    f"{repo_api}/contents/{encoded}",
                    headers=_github_headers(accept="application/vnd.github.raw"),
                    params={"ref": head_sha},
                )
                if c_resp.is_success:
                    file_contents[fname] = c_resp.text

            # Also fetch shallow repo Python files for intra-repo AST call graph
            tree_resp = await client.get(
                f"{repo_api}/git/trees/{head_sha}",
                headers=_github_headers(),
                params={"recursive": "1"},
            )
            if tree_resp.is_success:
                for item in tree_resp.json().get("tree", []):
                    p = item.get("path", "")
                    if (
                        item.get("type") == "blob"
                        and p.endswith(".py")
                        and p not in file_contents
                        and len(file_contents) < 25
                    ):
                        encoded = quote(p, safe="/")
                        extra = await client.get(
                            f"{repo_api}/contents/{encoded}",
                            headers=_github_headers(accept="application/vnd.github.raw"),
                            params={"ref": head_sha},
                        )
                        if extra.is_success:
                            file_contents[p] = extra.text

            # Check if target repo has an externalized policy file
            repo_policy_raw: str | None = None
            pol_resp = await client.get(
                f"{repo_api}/contents/.gatekeeper-policy.json",
                headers=_github_headers(accept="application/vnd.github.raw"),
                params={"ref": head_sha},
            )
            if pol_resp.is_success:
                repo_policy_raw = pol_resp.text

    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Failed to reach GitHub API: {exc}") from exc

    return {
        "repository": f"{owner}/{repo}",
        "pull_request_ref": str(pull_number),
        "head_commit_sha": head_sha,
        "base_commit_sha": base_sha,
        "pr_title": pr_json.get("title") or "",
        "pr_body": pr_json.get("body") or "",
        "changed_files": changed_files,
        "patches": patches,
        "file_contents": file_contents,
        "repo_policy_raw": repo_policy_raw,
    }


def _select_primary_python_target(changed_files: list[str], patches: dict[str, str]) -> str | None:
    py_candidates = [f for f in changed_files if f.endswith(".py") and f in patches]
    if not py_candidates:
        return None
    for f in py_candidates:
        name = PurePosixPath(f).name.lower()
        if name != "__init__.py" and not name.startswith("test_"):
            return f
    return py_candidates[0]


async def _run_python_adapter(
    vcs: dict[str, Any],
    target_py: str,
    ticket_ref: str,
    acs: list[str],
    sensitive_globs: list[str],
    execute_tests: bool,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Full live Python runtime adapter: AST blast-radius + diff-blind pytest + isolated sandbox."""
    file_content = vcs["file_contents"].get(target_py, "")
    pr_diff = vcs["patches"].get(target_py, "")

    # 1. Deterministic AST blast-radius & diff-blind interface extraction
    modified_symbols = extract_modified_symbols(target_py, file_content, pr_diff)
    blast_data = build_blast_radius_graph(
        repo_files=vcs["file_contents"],
        modified_symbols=modified_symbols,
        sensitive_globs=sensitive_globs,
    )
    interface_contract = extract_public_interface_contract(target_py, file_content)

    # 2. Blind Spec -> Check Translation (zero diff/implementation passed)
    synthesis = await asyncio.to_thread(
        synthesize_blind_tests,
        ticket_ref=ticket_ref,
        acceptance_criteria=acs,
        target_filepath=target_py,
        interface_contract=interface_contract,
    )

    counts = {"pass": 0, "fail_ac": 0, "harness_error": 0, "needs_human_qa": 0}
    receipt_items: list[dict[str, Any]] = []
    detailed_ac_results: list[dict[str, Any]] = []

    if synthesis.get("error") or (acs and not synthesis.get("checks")):
        err_msg = synthesis.get("error") or "Blind test synthesis returned zero checks for provided ACs."
        counts["harness_error"] = len(acs)
        for idx, ac_text in enumerate(acs, start=1):
            ac_id = f"AC-{idx}"
            receipt_items.append(
                {
                    "ac_id": ac_id,
                    "status": "HARNESS_ERROR",
                    "evidence_hash": _sha256_text(err_msg),
                    "summary": f"Blind test synthesis error: {err_msg}",
                }
            )
            detailed_ac_results.append(
                {
                    "ac_id": ac_id,
                    "criterion_text": ac_text,
                    "status": "HARNESS_ERROR",
                    "generated_test": None,
                    "logs": err_msg,
                }
            )
    else:
        for check in synthesis.get("checks", []):
            ac_id = check["ac_id"]
            if check["classification"] == "NEEDS_HUMAN_QA":
                counts["needs_human_qa"] += 1
                receipt_items.append(
                    {
                        "ac_id": ac_id,
                        "status": "NEEDS_HUMAN_QA",
                        "evidence_hash": _sha256_text(check["rationale"]),
                        "summary": check["rationale"],
                    }
                )
                detailed_ac_results.append(
                    {
                        "ac_id": ac_id,
                        "criterion_text": check["criterion_text"],
                        "status": "NEEDS_HUMAN_QA",
                        "generated_test": None,
                        "logs": check["rationale"],
                    }
                )
                continue

            if not check.get("syntax_valid", False) or not check.get("pytest_code"):
                counts["harness_error"] += 1
                err = check.get("syntax_error") or "Missing generated pytest code."
                receipt_items.append(
                    {
                        "ac_id": ac_id,
                        "status": "HARNESS_ERROR",
                        "evidence_hash": _sha256_text(err),
                        "summary": f"Generated test failed pre-flight ast.parse(): {err}",
                    }
                )
                detailed_ac_results.append(
                    {
                        "ac_id": ac_id,
                        "criterion_text": check["criterion_text"],
                        "status": "HARNESS_ERROR",
                        "generated_test": check.get("pytest_code"),
                        "logs": err,
                    }
                )
                continue

            if not execute_tests:
                counts["needs_human_qa"] += 1
                msg = "Sandbox execution disabled by request (execute_tests=false)."
                receipt_items.append(
                    {
                        "ac_id": ac_id,
                        "status": "NEEDS_HUMAN_QA",
                        "evidence_hash": _sha256_text(check["pytest_code"]),
                        "summary": msg,
                    }
                )
                detailed_ac_results.append(
                    {
                        "ac_id": ac_id,
                        "criterion_text": check["criterion_text"],
                        "status": "NEEDS_HUMAN_QA",
                        "generated_test": check["pytest_code"],
                        "logs": msg,
                    }
                )
                continue

            sbx = await asyncio.to_thread(
                run_pytest_sandbox,
                target_filename=target_py,
                file_content=file_content,
                test_filename=f"test_{ac_id.lower().replace('-', '_')}.py",
                test_code=check["pytest_code"],
                extra_files=vcs["file_contents"],
            )

            sbx_verdict = sbx.get("verdict", "BLOCKED")
            if sbx_verdict == "PASSED":
                status = "PASS"
                counts["pass"] += 1
                summary_msg = f"{ac_id} passed runtime verification in {sbx['sandbox_mode']}."
            elif sbx_verdict == "HARNESS_ERROR":
                status = "HARNESS_ERROR"
                counts["harness_error"] += 1
                summary_msg = f"{ac_id} encountered a sandbox harness error."
            else:
                status = "FAIL_AC"
                counts["fail_ac"] += 1
                summary_msg = f"{ac_id} failed runtime assertions in {sbx['sandbox_mode']}."

            trace_str = sbx.get("trace", "")
            receipt_items.append(
                {
                    "ac_id": ac_id,
                    "status": status,
                    "evidence_hash": _sha256_text(trace_str),
                    "summary": summary_msg,
                }
            )
            detailed_ac_results.append(
                {
                    "ac_id": ac_id,
                    "criterion_text": check["criterion_text"],
                    "status": status,
                    "generated_test": check["pytest_code"],
                    "logs": trace_str,
                    "sandbox_meta": {
                        "sandbox_id": sbx.get("sandbox_id"),
                        "sandbox_mode": sbx.get("sandbox_mode"),
                        "exit_code": sbx.get("exit_code"),
                        "sandbox_ms": sbx.get("sandbox_ms"),
                    },
                }
            )

    acceptance_param = {
        "verification_mode": "RUNTIME_UNIT_VERIFIED",
        "blind_prompt_hash": synthesis["blind_prompt_hash"],
        "summary_counts": counts,
        "items": receipt_items,
    }
    return acceptance_param, blast_data["blast_radius_summary"], blast_data["graph_result"], detailed_ac_results


def _run_generic_fallback_adapter(
    vcs: dict[str, Any],
    acs: list[str],
    sensitive_globs: list[str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """
    Graceful fallback adapter for non-Python PRs (JS/TS/Java/Go/etc.).
    Builds a file-level heuristic graph and flags ACs for static/human QA without crashing.
    """
    changed = vcs["changed_files"]
    nodes = [
        {
            "id": f,
            "label": PurePosixPath(f).name,
            "type": "file",
            "file": f,
            "is_modified": True,
            "is_sensitive": any(PurePosixPath(f).match(p) for p in sensitive_globs if p.strip()),
            "is_impacted": False,
        }
        for f in sorted(changed)
    ]
    graph_result = {"ast_mode": "file_diff_heuristic", "nodes": nodes, "edges": []}
    graph_hash = _sha256_text(json.dumps(graph_result, sort_keys=True))

    blast_summary = {
        "ast_mode": "file_diff_heuristic",
        "modified_symbols_count": len(changed),
        "upstream_impacted_count": 0,
        "impacted_nodes": [],
        "graph_hash": graph_hash,
    }

    items: list[dict[str, Any]] = []
    detailed: list[dict[str, Any]] = []
    for idx, ac_text in enumerate(acs, start=1):
        ac_id = f"AC-{idx}"
        msg = "Non-Python PR routed to static invariant fallback; requires human QA verification."
        items.append(
            {
                "ac_id": ac_id,
                "status": "NEEDS_HUMAN_QA",
                "evidence_hash": _sha256_text(ac_text),
                "summary": msg,
            }
        )
        detailed.append(
            {
                "ac_id": ac_id,
                "criterion_text": ac_text,
                "status": "NEEDS_HUMAN_QA",
                "generated_test": None,
                "logs": msg,
            }
        )

    acceptance_param = {
        "verification_mode": "STATIC_INVARIANT_VERIFIED",
        "blind_prompt_hash": _sha256_text("\n".join(acs)),
        "summary_counts": {
            "pass": 0,
            "fail_ac": 0,
            "harness_error": 0,
            "needs_human_qa": len(acs),
        },
        "items": items,
    }
    return acceptance_param, blast_summary, graph_result, detailed
@app.get("/health")
async def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "pr-verification-gatekeeper",
        "sandbox": await asyncio.to_thread(get_sandbox_status),
    }


@app.post("/api/analyze")
async def analyze_pull_request(payload: AnalyzeRequest) -> dict[str, Any]:
    owner, repo, pull_number = _parse_github_pr_url(payload.pr_url)
    pr_cache_key = f"{owner}/{repo}:{pull_number}"
    is_default_request = (
        not payload.acceptance_criteria
        and not payload.ticket_text.strip()
        and not payload.domain_hint.strip()
        and payload.inline_policy is None
        and payload.execute_tests
    )

    # Fast pre-fetch cache hit: return stored run immediately without re-running GitHub/LLM/sandbox
    if is_default_request:
        cached_run_id = _PR_LATEST_INDEX.get(pr_cache_key)
        if cached_run_id and cached_run_id in _RUN_STORE:
            return {**_RUN_STORE[cached_run_id], "cached": True}

        if callable(get_latest_receipt_for_pr):
            db_receipt = await asyncio.to_thread(
                get_latest_receipt_for_pr,
                f"{owner}/{repo}",
                str(pull_number),
            )
            if db_receipt:
                db_counts = (
                    db_receipt.get("parameters", {})
                    .get("1_acceptance_verification", {})
                    .get("summary_counts", {})
                )
                if int(db_counts.get("harness_error", 0)) == 0:
                    db_id = db_receipt["receipt_id"]
                    _RECEIPT_STORE[db_id] = db_receipt
                    _PR_LATEST_INDEX[pr_cache_key] = db_id
                    cached_payload: dict[str, Any] = {
                        "run_id": db_id,
                        "receipt": db_receipt,
                        "graph": None,
                        "ac_details": [],
                        "cached": True,
                    }
                    _RUN_STORE[db_id] = cached_payload
                    return cached_payload

    vcs = await _fetch_vcs_context(payload.pr_url)

    # Idempotency check on (repository, pull_request_ref, head_commit_sha)
    idem_key = f"{vcs['repository']}:{vcs['pull_request_ref']}:{vcs['head_commit_sha']}"
    if idem_key in _IDEMPOTENCY_INDEX and payload.inline_policy is None:
        cached_run_id = _IDEMPOTENCY_INDEX[idem_key]
        if cached_run_id in _RUN_STORE:
            return _RUN_STORE[cached_run_id]

    try:
        policy_bundle = load_active_policy(
            inline_policy=payload.inline_policy,
            repo_policy_raw=vcs["repo_policy_raw"],
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Policy configuration error: {exc}") from exc

    active_policy = policy_bundle["policy"]
    policy_hash = policy_bundle["policy_hash"]

    # Check Supabase cache for an existing receipt matching this PR + policy
    if payload.inline_policy is None and callable(get_cached_receipt):
        cached_receipt = await asyncio.to_thread(
            get_cached_receipt,
            vcs["repository"],
            vcs["pull_request_ref"],
            vcs["head_commit_sha"],
            policy_hash,
        )
        if cached_receipt:
            cached_counts = (
                cached_receipt.get("parameters", {})
                .get("1_acceptance_verification", {})
                .get("summary_counts", {})
            )
            if int(cached_counts.get("harness_error", 0)) == 0:
                cached_id = cached_receipt["receipt_id"]
                _RECEIPT_STORE[cached_id] = cached_receipt
                cached_payload: dict[str, Any] = {
                    "run_id": cached_id,
                    "receipt": cached_receipt,
                    "graph": None,
                    "ac_details": [],
                    "cached": True,
                }
                _RUN_STORE[cached_id] = cached_payload
                return cached_payload

    all_sensitive_globs = list(active_policy.get("global_sensitive_globs", []))
    for rule in active_policy.get("scope", []):
        all_sensitive_globs.extend(rule.get("sensitive_globs", []))

    ticket_ref = payload.ticket_ref.strip() or f"PR-{vcs['pull_request_ref']}"
    acs = _normalize_acceptance_criteria(
        payload.acceptance_criteria,
        payload.ticket_text,
        vcs["pr_title"],
        vcs["pr_body"],
    )
    detected_langs = _detect_languages(vcs["changed_files"])
    primary_py = _select_primary_python_target(vcs["changed_files"], vcs["patches"])

    if primary_py:
        adapter_used = "python_live_adapter"
        acceptance_param, blast_summary, graph_result, detailed_acs = await _run_python_adapter(
            vcs=vcs,
            target_py=primary_py,
            ticket_ref=ticket_ref,
            acs=acs,
            sensitive_globs=all_sensitive_globs,
            execute_tests=payload.execute_tests,
        )
    else:
        adapter_used = "generic_static_fallback"
        acceptance_param, blast_summary, graph_result, detailed_acs = _run_generic_fallback_adapter(
            vcs=vcs,
            acs=acs,
            sensitive_globs=all_sensitive_globs,
        )

    scope_param = evaluate_scope_compliance(
        changed_files=vcs["changed_files"],
        ticket_domain=payload.domain_hint,
        policy=active_policy,
        graph_result=graph_result,
    )

    gate_decision_param = evaluate_gate_decision(
        acceptance_param=acceptance_param,
        blast_radius_param=blast_summary,
        scope_param=scope_param,
        policy=active_policy,
    )

    parameters_snapshot = {
        "1_acceptance_verification": acceptance_param,
        "2_blast_radius": blast_summary,
        "3_scope_compliance": scope_param,
        "4_gate_decision": gate_decision_param,
    }
    pm_summary = await asyncio.to_thread(summarize_evidence, parameters_snapshot)

    provenance = {
        "repository": vcs["repository"],
        "pull_request_ref": vcs["pull_request_ref"],
        "head_commit_sha": vcs["head_commit_sha"],
        "base_commit_sha": vcs["base_commit_sha"],
        "ticket_source": payload.ticket_source,
        "ticket_ref": ticket_ref,
        "detected_languages": detected_langs,
        "adapter_used": adapter_used,
        "policy_version": policy_bundle["policy_version"],
        "policy_hash": policy_bundle["policy_hash"],
    }

    signed_receipt = build_signed_receipt(
        provenance=provenance,
        acceptance_param=acceptance_param,
        blast_radius_param=blast_summary,
        scope_param=scope_param,
        gate_decision_param=gate_decision_param,
        pm_summary=pm_summary,
    )

    receipt_id = signed_receipt["receipt_id"]
    run_payload: dict[str, Any] = {
        "run_id": receipt_id,
        "receipt": signed_receipt,
        "graph": graph_result,
        "ac_details": detailed_acs,
    }

    _RUN_STORE[receipt_id] = run_payload
    _RECEIPT_STORE[receipt_id] = signed_receipt
    if acceptance_param["summary_counts"]["harness_error"] == 0:
        _IDEMPOTENCY_INDEX[idem_key] = receipt_id
        _PR_LATEST_INDEX[pr_cache_key] = receipt_id
        if callable(save_signed_receipt):
            await asyncio.to_thread(save_signed_receipt, signed_receipt)

    return run_payload


@app.post("/api/audit")
async def legacy_audit_alias(payload: AnalyzeRequest) -> dict[str, Any]:
    """Backward-compatible alias pointing to /api/analyze."""
    return await analyze_pull_request(payload)


@app.get("/api/runs")
async def list_runs(limit: int = 20) -> dict[str, Any]:
    safe_limit = max(1, min(limit, 100))
    if callable(list_recent_receipts):
        db_runs = await asyncio.to_thread(list_recent_receipts, safe_limit)
        if db_runs:
            return {"runs": db_runs}

    # In-memory fallback when Supabase is unconfigured or empty
    memory_runs = [
        {
            "receipt_id": r["receipt_id"],
            "repository": r["provenance"]["repository"],
            "pull_request_ref": r["provenance"]["pull_request_ref"],
            "head_commit_sha": r["provenance"]["head_commit_sha"],
            "adapter_used": r["provenance"]["adapter_used"],
            "decision": r["parameters"]["4_gate_decision"]["decision"],
            "created_at": r["generated_at"],
        }
        for r in reversed(list(_RECEIPT_STORE.values()))
    ][:safe_limit]
    return {"runs": memory_runs}


@app.get("/api/runs/{run_id}")
async def get_run_by_id(run_id: str) -> dict[str, Any]:
    if run_id in _RUN_STORE:
        return _RUN_STORE[run_id]
    if callable(get_receipt_by_id):
        db_receipt = await asyncio.to_thread(get_receipt_by_id, run_id)
        if db_receipt:
            return {
                "run_id": db_receipt["receipt_id"],
                "receipt": db_receipt,
                "graph": None,
                "ac_details": [],
            }
    raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")


@app.get("/api/receipts/{receipt_id}/verify")
async def verify_receipt_endpoint(receipt_id: str) -> dict[str, Any]:
    receipt = _RECEIPT_STORE.get(receipt_id)
    if not receipt and callable(get_receipt_by_id):
        receipt = await asyncio.to_thread(get_receipt_by_id, receipt_id)
        if receipt:
            _RECEIPT_STORE[receipt_id] = receipt
    if not receipt:
        raise HTTPException(status_code=404, detail=f"Receipt '{receipt_id}' not found.")
    return verify_receipt_integrity(receipt)



