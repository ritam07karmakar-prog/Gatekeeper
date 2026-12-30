import asyncio
import os
import re
import time
from core import db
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
    from backend.agent import generate_gatekeeper_audit  # pyright: ignore[reportMissingImports]
    from backend.sandbox import get_sandbox_status, run_pytest_sandbox  # pyright: ignore[reportMissingImports]
except ImportError:
    from agent import generate_gatekeeper_audit
    from sandbox import get_sandbox_status, run_pytest_sandbox

PR_URL_PATTERN = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)(?:[/?#].*)?$"
)
GITHUB_API_BASE = "https://api.github.com"

app = FastAPI(
    title="Gatekeeper API",
    description="FastAPI backend for deterministic PR verification, Gemini auditing, and isolated pytest execution",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AuditRequest(BaseModel):
    pr_url: str = Field(..., description="GitHub Pull Request URL")
    jira_ticket: str = Field(
        default="",
        description="Optional Jira ticket description and Acceptance Criteria",
    )
    execute_tests: bool = Field(
        default=True,
        description="When true, executes generated pytest code inside the isolated sandbox",
    )


class SandboxRunRequest(BaseModel):
    filename: str = Field(..., description="Target Python module path, e.g., billing/prorate.py")
    file_content: str = Field(..., description="Full Python source code of the target file")
    test_filename: str = Field(
        default="test_gatekeeper_audit.py",
        description="Filename for the pytest script",
    )
    test_code: str = Field(..., description="Standalone pytest script to execute")
    timeout_seconds: int = Field(default=15, ge=1, le=60)


def _parse_github_pr_url(pr_url: str) -> tuple[str, str, int]:
    """Parses owner, repo, and pull_number from a GitHub PR URL."""
    match = PR_URL_PATTERN.match(pr_url.strip())
    if not match:
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid GitHub Pull Request URL. "
                "Expected format: https://github.com/{owner}/{repo}/pull/{pull_number}"
            ),
        )
    owner, repo, pull_number = match.groups()
    return owner, repo, int(pull_number)


def _github_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "gatekeeper-backend",
    }
    github_token = os.getenv("GITHUB_TOKEN", "").strip()
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    return headers


def _raise_for_github_error(resp: httpx.Response, context: str) -> None:
    if resp.is_success:
        return
    if resp.status_code == 404:
        raise HTTPException(
            status_code=404,
            detail=f"GitHub resource not found while {context}. Check the PR URL and repository visibility.",
        )
    if resp.status_code in (403, 429):
        detail = f"GitHub API rate limit or permission error while {context}."
        if not os.getenv("GITHUB_TOKEN", "").strip():
            detail += " Set GITHUB_TOKEN in your .env file to increase the rate limit."
        raise HTTPException(status_code=resp.status_code, detail=detail)
    raise HTTPException(
        status_code=502,
        detail=f"GitHub API error ({resp.status_code}) while {context}.",
    )


def _is_low_priority_py_file(filename: str) -> bool:
    """Identifies test files and __init__.py so production source files are preferred."""
    path = PurePosixPath(filename)
    name = path.name.lower()
    parts = {part.lower() for part in path.parts[:-1]}
    if name == "__init__.py":
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return True
    if "tests" in parts or "test" in parts:
        return True
    return False


def _select_target_python_file(files: list[dict[str, Any]]) -> dict[str, Any]:
    """Selects the first modified Python source file with a diff patch."""
    candidates = [
        f
        for f in files
        if f.get("filename", "").endswith(".py")
        and f.get("status") != "removed"
        and f.get("patch")
    ]

    if not candidates:
        raise HTTPException(
            status_code=422,
            detail="No Python files modified in this PR.",
        )

    for file_info in candidates:
        if not _is_low_priority_py_file(file_info["filename"]):
            return file_info

    return candidates[0]


async def fetch_github_pr_data(pr_url: str) -> dict[str, Any]:
    """Fetches PR metadata, target Python diff, and full file content from GitHub."""
    owner, repo, pull_number = _parse_github_pr_url(pr_url)
    repo_api = f"{GITHUB_API_BASE}/repos/{owner}/{repo}"

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            # 1. Fetch PR metadata
            pr_resp = await client.get(
                f"{repo_api}/pulls/{pull_number}",
                headers=_github_headers(),
            )
            _raise_for_github_error(pr_resp, f"fetching PR #{pull_number}")
            pr_json = pr_resp.json()

            head = pr_json.get("head") or {}
            head_sha = head.get("sha")
            head_ref = head.get("ref")
            if not head_sha:
                raise HTTPException(
                    status_code=502,
                    detail="GitHub PR response did not include head commit SHA.",
                )

            title = pr_json.get("title") or ""
            body = pr_json.get("body") or ""

            # 2. Fetch changed files and pick target Python file
            files_resp = await client.get(
                f"{repo_api}/pulls/{pull_number}/files",
                headers=_github_headers(),
                params={"per_page": 100},
            )
            _raise_for_github_error(files_resp, f"fetching changed files for PR #{pull_number}")
            files_json = files_resp.json()

            target_file = _select_target_python_file(files_json)
            filename = target_file["filename"]
            pr_diff = target_file["patch"]
            changed_files = [f.get("filename", "") for f in files_json if f.get("filename")]

            # 3. Fetch full file content at head_sha
            encoded_path = quote(filename, safe="/")
            content_resp = await client.get(
                f"{repo_api}/contents/{encoded_path}",
                headers=_github_headers(accept="application/vnd.github.raw"),
                params={"ref": head_sha},
            )
            _raise_for_github_error(content_resp, f"fetching '{filename}' at {head_sha[:7]}")
            file_content = content_resp.text

    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to reach GitHub API: {exc}",
        ) from exc

    return {
        "owner": owner,
        "repo": repo,
        "pull_number": pull_number,
        "head_sha": head_sha,
        "head_ref": head_ref,
        "title": title,
        "body": body,
        "filename": filename,
        "changed_files": changed_files,
        "pr_diff": pr_diff,
        "file_content": file_content,
    }


def _compute_final_verdict(
    execute_tests: bool,
    sandbox_result: dict[str, Any],
    audit_result: dict[str, Any],
) -> tuple[str, bool, list[str]]:
    """Combines sandbox exit status with Jira AC fulfillment and scope-creep checks."""
    block_reasons: list[str] = []

    if not audit_result.get("jira_ac_met", False):
        block_reasons.append("Jira Acceptance Criteria not fully satisfied.")

    if audit_result.get("scope_creep_detected", False):
        block_reasons.append("Scope creep detected (changes unrelated to linked Jira ticket).")

    if not execute_tests:
        if block_reasons:
            return "BLOCKED", False, block_reasons
        return "SKIPPED", True, []

    sandbox_verdict = sandbox_result.get("verdict", "BLOCKED")
    if sandbox_verdict == "HARNESS_ERROR":
        block_reasons.insert(0, "Test harness or generated import error in sandbox.")
        return "HARNESS_ERROR", False, block_reasons

    if not sandbox_result.get("passed", False):
        block_reasons.insert(0, "One or more pytest assertions failed in sandbox.")

    if block_reasons:
        return "BLOCKED", False, block_reasons

    return "PASSED", True, []


@app.get("/health")
async def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "gatekeeper-backend",
        "sandbox": await asyncio.to_thread(get_sandbox_status),
    }


@app.post("/api/sandbox/run")
async def run_sandbox_only(payload: SandboxRunRequest) -> dict[str, Any]:
    """Direct sandbox endpoint for testing pytest execution without calling GitHub or Gemini."""
    return await asyncio.to_thread(
        run_pytest_sandbox,
        target_filename=payload.filename,
        file_content=payload.file_content,
        test_filename=payload.test_filename,
        test_code=payload.test_code,
        timeout_seconds=payload.timeout_seconds,
    )


@app.post("/api/audit")
async def run_pr_audit(payload: AuditRequest) -> dict[str, Any]:
    diff_start = time.perf_counter()
    pr_data = await fetch_github_pr_data(payload.pr_url)
    diff_ms = round((time.perf_counter() - diff_start) * 1000)
    repository = f"{pr_data['owner']}/{pr_data['repo']}"
    pull_request_ref = str(pr_data["pull_number"])
    head_commit_sha = pr_data["head_sha"]
    policy_hash = "default"  # replace when your policy hasher is wired in

    # Check Supabase for an existing signed receipt (idempotency cache)
    cached = await asyncio.to_thread(
        db.get_cached_receipt,
        repository,
        pull_request_ref,
        head_commit_sha,
        policy_hash,
    )
    if cached is not None:
        return {**cached, "cached": True}

    jira_context = payload.jira_ticket.strip()
    if not jira_context:
        description = pr_data["body"].strip() or "No PR description provided."
        jira_context = f"PR Title: {pr_data['title']}\n\nPR Description:\n{description}"

    audit_start = time.perf_counter()
    audit_result = await asyncio.to_thread(
        generate_gatekeeper_audit,
        pr_diff=pr_data["pr_diff"],
        file_content=pr_data["file_content"],
        filename=pr_data["filename"],
        jira_ticket=jira_context,
    )
    audit_ms = round((time.perf_counter() - audit_start) * 1000)

    if not payload.execute_tests:
        sandbox_result: dict[str, Any] = {
            "sandbox_id": "sandbox://skipped",
            "sandbox_mode": "skipped",
            "verdict": "SKIPPED",
            "passed": None,
            "exit_code": None,
            "exit_tag": "SKIPPED",
            "repro_cmd": f"pytest {audit_result.get('test_filename', 'test_gatekeeper_audit.py')} --tb=short",
            "sandbox_ms": 0,
            "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0},
            "trace": "Sandbox execution skipped (execute_tests=false).",
            "warning": "",
        }
    elif audit_result.get("test_filename") == "test_fallback.py":
        sandbox_result = {
            "sandbox_id": "sandbox://skipped-agent-error",
            "sandbox_mode": "skipped",
            "verdict": "HARNESS_ERROR",
            "passed": False,
            "exit_code": None,
            "exit_tag": "AGENT FALLBACK",
            "repro_cmd": "pytest test_fallback.py --tb=short",
            "sandbox_ms": 0,
            "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 1, "skipped": 0},
            "trace": audit_result.get("vulnerability_reason", "LLM audit failed to generate tests."),
            "warning": "Skipped sandbox run because the audit agent returned its error fallback.",
        }
    else:
        sandbox_result = await asyncio.to_thread(
            run_pytest_sandbox,
            target_filename=pr_data["filename"],
            file_content=pr_data["file_content"],
            test_filename=audit_result["test_filename"],
            test_code=audit_result["test_code"],
        )

    final_verdict, gatekeeper_passed, block_reasons = _compute_final_verdict(
        execute_tests=payload.execute_tests,
        sandbox_result=sandbox_result,
        audit_result=audit_result,
    )

    sandbox_ms = int(sandbox_result.get("sandbox_ms", 0))
    owner = pr_data["owner"]
    repo = pr_data["repo"]
    pull_number = pr_data["pull_number"]

    result = {
        "meta": f"{owner}/{repo} · PR #{pull_number} · python/pytest",
        "head_sha": pr_data["head_sha"],
        "head_ref": pr_data["head_ref"],
        "filename": pr_data["filename"],
        "changed_files": pr_data["changed_files"],
        "verdict": final_verdict,
        "passed": gatekeeper_passed,
        "block_reasons": block_reasons,
        "timings": {
            "diff_ms": diff_ms,
            "audit_ms": audit_ms,
            "sandbox_ms": sandbox_ms,
            "total_ms": diff_ms + audit_ms + sandbox_ms,
        },
        "sandbox": sandbox_result,
        **audit_result,
    }

    # Save the receipt to Supabase before returning
    await asyncio.to_thread(db.save_signed_receipt, result)
    return {**result, "cached": False}
@app.get("/api/runs")
async def get_runs(limit: int = 20):
    runs = await asyncio.to_thread(db.list_recent_receipts, limit)
    return {"runs": runs}


@app.get("/api/receipts/{receipt_id}/verify")
async def verify_receipt_endpoint(receipt_id: str):
    stored = await asyncio.to_thread(db.get_receipt_by_id, receipt_id)
    if not stored:
        return {"receipt_id": receipt_id, "valid": False}
   # Re-enable once backend/core/receipt.py is added:
    # is_valid = receipt.verify_receipt(stored)
    # return {"receipt_id": receipt_id, "valid": is_valid}
    return {"receipt_id": receipt_id, "valid": False, "error": "receipt.py not added yet"}