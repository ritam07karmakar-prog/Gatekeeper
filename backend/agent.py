import ast
import hashlib
import os
from pathlib import Path
from typing import Literal
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

load_dotenv()


def _get_client() -> genai.Client:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not configured in environment.")
    # Prevent stale local proxy env vars (e.g. GOOGLE_GEMINI_BASE_URL=http://localhost:20128)
    # from hijacking Google Gemini API requests.
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(base_url="https://generativelanguage.googleapis.com"),
    )


def _get_model_name() -> str:
    model = os.getenv("LLM_MODEL", "").strip()
    if not model:
        raise RuntimeError("LLM_MODEL is not configured in environment.")
    return model


def _get_temperature(default: float = 0.1) -> float:
    raw = os.getenv("LLM_TEMPERATURE", "").strip()
    if not raw:
        return default
    try:
        return max(0.0, min(1.0, float(raw)))
    except ValueError:
        return default


# --- Pydantic Schemas for LLM Job #1: Blind Spec -> Check Translator ---

class AcceptanceCriterionCheck(BaseModel):
    ac_id: str = Field(..., description="Unique identifier for the criterion (e.g., AC-1)")
    criterion_text: str = Field(..., description="Exact Acceptance Criterion text from the ticket")
    classification: Literal["TESTABLE", "NEEDS_HUMAN_QA"] = Field(
        ...,
        description="TESTABLE only if verifiable via deterministic assertions against the interface contract; otherwise NEEDS_HUMAN_QA.",
    )
    rationale: str = Field(
        ...,
        description="Why this criterion can be deterministically asserted or why it requires human QA.",
    )
    pytest_function_name: str | None = Field(
        default=None,
        description="Name of the pytest function if TESTABLE (must start with test_), else null.",
    )
    pytest_code: str | None = Field(
        default=None,
        description="Standalone pytest function importing from the target module path, else null.",
    )


class BlindSpecSynthesis(BaseModel):
    ticket_ref: str
    checks: list[AcceptanceCriterionCheck]


def _to_python_module(filepath: str) -> str:
    """Converts 'services/billing.py' -> 'services.billing' safely."""
    path = Path(filepath)
    return ".".join(path.with_suffix("").parts)


def _validate_python_syntax(code: str) -> tuple[bool, str]:
    """Deterministic ast.parse() pre-flight guard (LLM is forbidden from grading syntax)."""
    try:
        ast.parse(code)
        return True, ""
    except SyntaxError as exc:
        return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"


# --- LLM Job #1: Strictly Diff-Blind Spec -> Test Translator ---

def synthesize_blind_tests(
    ticket_ref: str,
    acceptance_criteria: list[str],
    target_filepath: str,
    interface_contract: str,
    fixture_description: str = "Standard unit/function call without external network.",
) -> dict:
    """
    Translates Ticket ACs + public interface contract into executable pytest checks.
    STRICT INVARIANT: Never accepts pr_diff or source implementation.
    Proves diff-blindness via SHA-256 `blind_prompt_hash`.
    """
    module_path = _to_python_module(target_filepath)
    formatted_acs = "\n".join(f"- {ac}" for ac in acceptance_criteria)

    prompt = f"""
You are a deterministic QA specification translator.
Your ONLY job is to translate Acceptance Criteria into independent black-box `pytest` assertions using the public interface contract below.

Ticket Reference: {ticket_ref}
Target Python Import Module: {module_path}

--- ACCEPTANCE CRITERIA ---
{formatted_acs}

--- PUBLIC INTERFACE / API CONTRACT ---
{interface_contract}

--- TEST FIXTURE CONTEXT ---
{fixture_description}

Strict Rules:
1. Classify each Acceptance Criterion as `TESTABLE` ONLY if it specifies observable behavior (inputs, outputs, return types, exceptions, or status codes) verifiable against the interface contract.
2. If a criterion is subjective, visual, or underspecified (e.g., "fast", "clean UI", "intuitive"), classify it as `NEEDS_HUMAN_QA` and set `pytest_function_name` and `pytest_code` to null. Never guess or invent fake assertions.
3. For every `TESTABLE` criterion, write a standalone `pytest` function importing from `{module_path}` (e.g., `from {module_path} import ...`).
4. Include boundary/edge-case assertions implied by the criterion (e.g., zero, negative, empty, or invalid inputs).
5. Use ONLY Python standard library + `pytest` (no network calls, no external services).
"""

    blind_prompt_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

    try:
        client = _get_client()
        model_name = _get_model_name()

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=BlindSpecSynthesis,
                temperature=_get_temperature(0.1),
            ),
        )

        if not response.parsed:
            raise ValueError("Empty structured response from configured LLM.")

        synthesis: BlindSpecSynthesis = response.parsed
        processed_checks: list[dict] = []

        for item in synthesis.checks:
            entry = item.model_dump()
            entry["syntax_valid"] = True
            entry["syntax_error"] = ""

            if item.classification == "TESTABLE" and item.pytest_code:
                is_valid, err_msg = _validate_python_syntax(item.pytest_code)
                entry["syntax_valid"] = is_valid
                entry["syntax_error"] = err_msg

            processed_checks.append(entry)

        return {
            "ticket_ref": synthesis.ticket_ref,
            "module_path": module_path,
            "blind_prompt_hash": blind_prompt_hash,
            "checks": processed_checks,
            "error": None,
        }

    except Exception as exc:
        return {
            "ticket_ref": ticket_ref,
            "module_path": module_path,
            "blind_prompt_hash": blind_prompt_hash,
            "checks": [],
            "error": str(exc),
        }


# --- LLM Job #2: Evidence -> Plain-English Summary (UX) ---

def summarize_evidence(receipt_parameters: dict) -> str:
    """
    Translates already-computed deterministic parameters (1 through 4)
    into a concise 2-3 sentence summary for PMs, QA, and reviewers.
    """
    prompt = f"""
You are a technical release assistant summarizing verified pull request audit evidence for Product Managers and QA engineers.
Write a crisp, factual 2-3 sentence summary based strictly on the deterministic parameters below. Do not invent metrics or speculate beyond the provided facts.

--- VERIFIED DETERMINISTIC PARAMETERS ---
{receipt_parameters}
"""
    try:
        client = _get_client()
        model_name = _get_model_name()
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(temperature=_get_temperature(0.2)),
        )
        return (response.text or "").strip()
    except Exception:
        decision = receipt_parameters.get("4_gate_decision", {}).get("decision", "UNKNOWN")
        return f"Automated verification completed with gate decision: {decision}. Review itemized parameters for details."
