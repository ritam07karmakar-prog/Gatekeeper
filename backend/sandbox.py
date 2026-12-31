import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

DEFAULT_TIMEOUT_SECONDS = int(os.getenv("SANDBOX_TIMEOUT_SECONDS", "15"))

MAX_TRACE_CHARS = 8000
DEFAULT_DOCKER_IMAGE = os.getenv("GATEKEEPER_DOCKER_IMAGE", "python:3.12-slim")

_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)

_HARNESS_ERROR_PATTERNS = (
    "ModuleNotFoundError:",
    "ImportError:",
    "SyntaxError:",
    "IndentationError:",
    "ERROR collecting ",
    "no tests ran",
)

_SUMMARY_COUNT_PATTERN = re.compile(
    r"(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed)\b",
    re.IGNORECASE,
)


def _sanitize_relative_path(raw_path: str, fallback_name: str) -> PurePosixPath:
    """Normalizes a path and rejects absolute paths or parent traversal ('..')."""
    normalized = (raw_path or "").replace("\\", "/").strip()
    if not normalized:
        return PurePosixPath(fallback_name)

    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts or re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(f"Unsafe file path rejected by sandbox: {raw_path!r}")

    clean_parts = [p for p in path.parts if p not in ("", ".")]
    if not clean_parts:
        return PurePosixPath(fallback_name)
    return PurePosixPath(*clean_parts)


def _ensure_package_inits(workspace_dir: Path, target_rel: PurePosixPath) -> None:
    """Creates empty __init__.py files in parent folders so package imports resolve."""
    current = workspace_dir
    for part in target_rel.parts[:-1]:
        current = current / part
        current.mkdir(parents=True, exist_ok=True)
        init_file = current / "__init__.py"
        if not init_file.exists():
            init_file.write_text("", encoding="utf-8")


def _build_sanitized_env(workspace_dir: Path) -> dict[str, str]:
    """Builds a minimal environment so secrets (.env tokens) never leak into tests."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    env["PYTHONPATH"] = str(workspace_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _docker_executable() -> str | None:
    return shutil.which("docker")


def is_docker_ready(image: str = DEFAULT_DOCKER_IMAGE) -> tuple[bool, str]:
    """Returns (ready, reason) after checking Docker daemon and target image."""
    docker_bin = _docker_executable()
    if not docker_bin:
        return False, "Docker CLI not found on PATH."

    try:
        info = subprocess.run(
            [docker_bin, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        if info.returncode != 0:
            return False, "Docker daemon is not running."

        inspect = subprocess.run(
            [docker_bin, "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        if inspect.returncode != 0:
            return False, f"Docker image '{image}' is not pulled locally."
    except (subprocess.SubprocessError, OSError) as exc:
        return False, f"Docker check failed: {exc}"

    return True, "ready"


def get_sandbox_status() -> dict[str, Any]:
    """Reports the active sandbox strategy without executing any test code."""
    configured = os.getenv("GATEKEEPER_SANDBOX_MODE", "auto").strip().lower()
    docker_ready, docker_reason = is_docker_ready(DEFAULT_DOCKER_IMAGE)

    if configured == "local":
        active_mode = "local_tempdir"
    elif configured == "docker":
        active_mode = "docker" if docker_ready else "docker_unavailable"
    else:
        active_mode = "docker" if docker_ready else "local_tempdir"

    return {
        "configured_mode": configured,
        "active_mode": active_mode,
        "docker_ready": docker_ready,
        "docker_image": DEFAULT_DOCKER_IMAGE,
        "docker_reason": "" if docker_ready else docker_reason,
        "json_report_plugin": importlib.util.find_spec("pytest_jsonreport") is not None,
        "timeout_plugin": importlib.util.find_spec("pytest_timeout") is not None,
    }


def _trim_trace(text: str, limit: int = MAX_TRACE_CHARS) -> tuple[str, bool]:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit] + "\n... [output truncated]", True


def _parse_summary_from_output(output: str) -> dict[str, int]:
    counts = {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    lines = [line for line in output.splitlines() if line.strip()]
    tail = "\n".join(lines[-8:])
    for raw_count, label in _SUMMARY_COUNT_PATTERN.findall(tail):
        count = int(raw_count)
        norm = label.lower()
        if norm == "passed":
            counts["passed"] = count
        elif norm == "failed":
            counts["failed"] = count
        elif norm.startswith("error"):
            counts["errors"] = count
        elif norm == "skipped":
            counts["skipped"] = count
    counts["total"] = (
        counts["passed"] + counts["failed"] + counts["errors"] + counts["skipped"]
    )
    return counts


def _parse_json_report(report_path: Path) -> tuple[dict[str, int], list[dict[str, Any]]] | None:
    if not report_path.exists():
        return None
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    raw_summary = data.get("summary") or {}
    collectors = data.get("collectors") or []
    collector_errors = sum(
        1 for item in collectors if item.get("outcome") == "failed"
    )
    summary = {
        "total": int(raw_summary.get("total", 0)),
        "passed": int(raw_summary.get("passed", 0)),
        "failed": int(raw_summary.get("failed", 0)),
        "errors": int(raw_summary.get("error", 0)) or collector_errors,
        "skipped": int(raw_summary.get("skipped", 0)),
    }
    if summary["total"] == 0 and summary["errors"] > 0:
        summary["total"] = summary["errors"]
    tests = data.get("tests") or []
    return summary, tests


def _looks_like_harness_failure(
    exit_code: int,
    trace: str,
    summary: dict[str, int],
    tests: list[dict[str, Any]] | None,
) -> bool:
    """Distinguishes broken generated tests/missing deps from real PR code failures."""
    if exit_code in (2, 3, 4, 5):
        return True
    if summary.get("errors", 0) > 0 and summary.get("failed", 0) == 0:
        return True
    if summary.get("total", 0) == 0 and exit_code != 0:
        return True

    if tests:
        failed_tests = [t for t in tests if t.get("outcome") == "failed"]
        if failed_tests:
            all_import_or_syntax = True
            for test_case in failed_tests:
                crash_msg = ((test_case.get("call") or {}).get("longrepr") or "")
                if not any(
                    tok in crash_msg
                    for tok in ("ModuleNotFoundError:", "ImportError:", "SyntaxError:")
                ):
                    all_import_or_syntax = False
                    break
            if all_import_or_syntax:
                return True

    if exit_code != 0 and any(pat in trace for pat in _HARNESS_ERROR_PATTERNS):
        if summary.get("failed", 0) == 0:
            return True
    return False


def _classify_outcome(
    exit_code: int,
    trace: str,
    summary: dict[str, int],
    tests: list[dict[str, Any]] | None,
) -> tuple[str, bool]:
    if exit_code == 0 and summary.get("total", 0) > 0:
        return "PASSED", True
    if _looks_like_harness_failure(exit_code, trace, summary, tests):
        return "HARNESS_ERROR", False
    if exit_code == 0:
        # Exit code 0 with zero collected tests should not count as verified pass.
        return "HARNESS_ERROR", False
    return "BLOCKED", False


def _run_in_local_tempdir(
    workspace_dir: Path,
    test_rel: PurePosixPath,
    timeout_seconds: int,
) -> tuple[int, str, Path | None]:
    report_path: Path | None = None
    has_json_report = importlib.util.find_spec("pytest_jsonreport") is not None
    has_timeout = importlib.util.find_spec("pytest_timeout") is not None

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        test_rel.as_posix(),
        "--tb=short",
        "-v",
        "--no-header",
        "-o",
        "addopts=",
        "-p",
        "no:cacheprovider",
    ]
    if has_timeout:
        cmd.append(f"--timeout={timeout_seconds}")
    if has_json_report:
        report_path = workspace_dir / ".gk_pytest_report.json"
        cmd.extend(["--json-report", f"--json-report-file={report_path}"])

    proc = subprocess.run(
        cmd,
        cwd=str(workspace_dir),
        env=_build_sanitized_env(workspace_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds + 5,
    )
    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part.strip())
    return proc.returncode, combined, report_path


def _run_in_docker(
    workspace_dir: Path,
    test_rel: PurePosixPath,
    timeout_seconds: int,
    image: str = DEFAULT_DOCKER_IMAGE,
) -> tuple[int, str, Path | None]:
    docker_bin = _docker_executable()
    if not docker_bin:
        raise RuntimeError("Docker CLI not found.")

    mount_src = str(workspace_dir.resolve())
    cmd = [
        docker_bin,
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--memory",
        "256m",
        "--cpus",
        "1.0",
        "--pids-limit",
        "64",
        "--security-opt",
        "no-new-privileges",
        "-e",
        "PYTHONPATH=/workspace",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-v",
        f"{mount_src}:/workspace:ro",
        "-w",
        "/workspace",
        image,
        "pytest",
        test_rel.as_posix(),
        "--tb=short",
        "-v",
        "--no-header",
        "-p",
        "no:cacheprovider",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds + 10,
    )
    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part.strip())
    return proc.returncode, combined, None


def run_pytest_sandbox(
    target_filename: str,
    file_content: str,
    test_filename: str,
    test_code: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    prefer_docker: bool | None = None,
    extra_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    Executes a generated pytest suite against a target Python file inside an
    isolated ephemeral workspace (zero-network Docker when available, otherwise
    a secret-stripped local temp directory).
    """
    started = time.perf_counter()
    run_suffix = secrets.token_hex(2)
    safe_timeout = max(1, min(int(timeout_seconds), 60))

    try:
        target_rel = _sanitize_relative_path(target_filename, "target_module.py")
        test_rel = _sanitize_relative_path(test_filename, "test_gatekeeper_audit.py")
    except ValueError as exc:
        return {
            "sandbox_id": f"sandbox://rejected-gk-{run_suffix}",
            "sandbox_mode": "none",
            "verdict": "HARNESS_ERROR",
            "passed": False,
            "exit_code": 2,
            "exit_tag": "EXIT CODE 2",
            "repro_cmd": f"pytest {test_filename} --tb=short",
            "sandbox_ms": round((time.perf_counter() - started) * 1000),
            "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 1, "skipped": 0},
            "trace": str(exc),
            "warning": "Rejected unsafe path before creating sandbox.",
        }

    if not test_rel.name.startswith("test_") and not test_rel.name.endswith("_test.py"):
        test_rel = test_rel.with_name(f"test_{test_rel.name}")
    if test_rel.suffix != ".py":
        test_rel = test_rel.with_suffix(".py")

    repro_cmd = f"pytest {test_rel.as_posix()} --tb=short"
    configured = os.getenv("GATEKEEPER_SANDBOX_MODE", "auto").strip().lower()
    warnings: list[str] = []

    if prefer_docker is True or configured == "docker":
        docker_ok, docker_reason = is_docker_ready(DEFAULT_DOCKER_IMAGE)
        if not docker_ok:
            if configured == "docker" and prefer_docker is not False:
                return {
                    "sandbox_id": f"sandbox://docker-gk-{run_suffix}",
                    "sandbox_mode": "docker",
                    "verdict": "HARNESS_ERROR",
                    "passed": False,
                    "exit_code": 127,
                    "exit_tag": "DOCKER UNAVAILABLE",
                    "repro_cmd": repro_cmd,
                    "sandbox_ms": round((time.perf_counter() - started) * 1000),
                    "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 1, "skipped": 0},
                    "trace": f"Docker sandbox required but unavailable: {docker_reason}",
                    "warning": f"Start Docker and pull '{DEFAULT_DOCKER_IMAGE}' or set GATEKEEPER_SANDBOX_MODE=auto.",
                }
            use_docker = False
            warnings.append(f"Docker unavailable ({docker_reason}); ran in local temp directory.")
        else:
            use_docker = True
    elif prefer_docker is False or configured == "local":
        use_docker = False
    else:
        docker_ok, docker_reason = is_docker_ready(DEFAULT_DOCKER_IMAGE)
        use_docker = docker_ok
        if not docker_ok:
            warnings.append(
                f"Docker unavailable ({docker_reason}); fell back to secret-stripped local temp directory."
            )

    sandbox_mode = "docker" if use_docker else "local_tempdir"
    sandbox_id = f"sandbox://{'docker' if use_docker else 'local'}-gk-{run_suffix}"

    try:
        with tempfile.TemporaryDirectory(prefix="gatekeeper_sbx_") as tmp_dir:
            workspace_dir = Path(tmp_dir)

            # Write optional sibling repo files so cross-module imports resolve
            if extra_files:
                for raw_extra_path, extra_content in extra_files.items():
                    try:
                        extra_rel = _sanitize_relative_path(raw_extra_path, "")
                    except ValueError:
                        continue
                    if not extra_rel.parts or extra_rel == test_rel:
                        continue
                    _ensure_package_inits(workspace_dir, extra_rel)
                    extra_dest = workspace_dir / Path(*extra_rel.parts)
                    extra_dest.parent.mkdir(parents=True, exist_ok=True)
                    extra_dest.write_text(extra_content, encoding="utf-8")

            # Write target file & package __init__.py markers
            _ensure_package_inits(workspace_dir, target_rel)
            target_path = workspace_dir / Path(*target_rel.parts)
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(file_content, encoding="utf-8")

            # Write generated test file
            test_path = workspace_dir / Path(*test_rel.parts)
            test_path.parent.mkdir(parents=True, exist_ok=True)
            test_path.write_text(test_code, encoding="utf-8")

            # Execute inside chosen isolation mode
            if use_docker:
                exit_code, raw_output, report_path = _run_in_docker(
                    workspace_dir, test_rel, safe_timeout, DEFAULT_DOCKER_IMAGE
                )
            else:
                exit_code, raw_output, report_path = _run_in_local_tempdir(
                    workspace_dir, test_rel, safe_timeout
                )

            parsed_report = _parse_json_report(report_path) if report_path else None
            if parsed_report:
                summary, tests = parsed_report
            else:
                summary = _parse_summary_from_output(raw_output)
                tests = None

    except subprocess.TimeoutExpired:
        return {
            "sandbox_id": sandbox_id,
            "sandbox_mode": sandbox_mode,
            "verdict": "HARNESS_ERROR",
            "passed": False,
            "exit_code": 124,
            "exit_tag": "TIMEOUT",
            "repro_cmd": repro_cmd,
            "sandbox_ms": round((time.perf_counter() - started) * 1000),
            "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 1, "skipped": 0},
            "trace": f"Sandbox execution timed out after {safe_timeout}s.",
            "warning": " ".join(warnings),
        }
    except Exception as exc:
        return {
            "sandbox_id": sandbox_id,
            "sandbox_mode": sandbox_mode,
            "verdict": "HARNESS_ERROR",
            "passed": False,
            "exit_code": 1,
            "exit_tag": "SANDBOX ERROR",
            "repro_cmd": repro_cmd,
            "sandbox_ms": round((time.perf_counter() - started) * 1000),
            "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 1, "skipped": 0},
            "trace": f"Sandbox runner error: {exc}",
            "warning": " ".join(warnings),
        }

    trace, truncated = _trim_trace(raw_output)
    if truncated:
        warnings.append(f"Sandbox output exceeded {MAX_TRACE_CHARS} characters and was truncated.")

    verdict, passed = _classify_outcome(exit_code, trace, summary, tests)
    return {
        "sandbox_id": sandbox_id,
        "sandbox_mode": sandbox_mode,
        "verdict": verdict,
        "passed": passed,
        "exit_code": exit_code,
        "exit_tag": f"EXIT CODE {exit_code}",
        "repro_cmd": repro_cmd,
        "sandbox_ms": round((time.perf_counter() - started) * 1000),
        "summary": summary,
        "trace": trace or "(no output captured)",
        "warning": " ".join(warnings),
    }
