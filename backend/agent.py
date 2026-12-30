import os
from pathlib import Path
from typing import Literal
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

load_dotenv()

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))


class AdversarialAudit(BaseModel):
    title: str = Field(..., description="Short summary of the primary risk or requirement gap")
    risky_function: str = Field(..., description="Name of the primary function modified or added")
    vulnerability_reason: str = Field(..., description="Why the code fails edge cases or Jira Acceptance Criteria")
    jira_ac_met: bool = Field(..., description="True ONLY if the code satisfies all provided Jira Acceptance Criteria")
    scope_creep_detected: bool = Field(..., description="True if the diff modifies logic unrelated to the Jira ticket")
    risk_score: int = Field(..., ge=0, le=100)
    tier: Literal["CRITICAL", "HIGH", "LOW RISK"]
    test_filename: str = Field(..., description="e.g., test_gatekeeper_audit.py")
    test_code: str = Field(..., description="Standalone runnable pytest script")


def _to_python_module(filepath: str) -> str:
    """Converts 'services/billing.py' -> 'services.billing' safely."""
    path = Path(filepath)
    return ".".join(path.with_suffix("").parts)


def generate_gatekeeper_audit(
    pr_diff: str,
    file_content: str,
    filename: str,
    jira_ticket: str = "No Jira ticket linked.",
) -> dict:
    """
    Audits a PR diff against BOTH business intent (Jira AC) and adversarial edge cases,
    returning a structured audit and a runnable pytest suite for the sandbox.
    """  
    module_path = _to_python_module(filename)

    prompt = f"""
You are a ruthless senior security engineer and Release Gatekeeper auditing a Pull Request before it moves a Jira ticket to 'Done'.

Target File: {filename}
Python Import Path: {module_path}

--- LINKED JIRA TICKET & ACCEPTANCE CRITERIA ---
{jira_ticket}

--- PR DIFF ---
{pr_diff}

--- FULL FILE CONTENT ---
{file_content}

Your job:
1. Business Intent & Scope Check:
   - Verify whether the code fulfills EVERY requirement in the Linked Jira Ticket (`jira_ac_met`).
   - Flag `scope_creep_detected = True` if the diff alters unrelated functions or introduces unrequested behavior.
2. Edge-Case & Security Audit:
   - Identify the primary changed or newly added function (`risky_function`).
   - Check for boundary bugs (division by zero, negative numbers, None/empty inputs) and security flaws (SQL injection, hardcoded secrets).
3. Executable Proof (`test_code`):
   - Write a standalone, runnable `pytest` script importing from `{module_path}` (e.g., `from {module_path} import ...`).
   - Include tests for BOTH the Jira Acceptance Criteria AND hostile boundary inputs.
   - Ensure assertions reflect safe expected behavior (e.g., raising `ValueError` or returning safe defaults on invalid input, never crashing with `ZeroDivisionError`).
   - Use ONLY standard library + `pytest` (no external network calls).
4. Scoring:
   - Assign a realistic `risk_score` (0-100) and `tier` ("CRITICAL", "HIGH", or "LOW RISK").
"""

    try:
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=AdversarialAudit,
                temperature=0.1,
            ),
        )
        # response.parsed is already a validated AdversarialAudit Pydantic object
        if response.parsed:
            return response.parsed.model_dump()
        raise ValueError("Empty structured response from Gemini.")

    except Exception as e:
        # Safe fallback so your FastAPI backend never crashes mid-demo
        return {
            "title": "Audit Execution Error",
            "risky_function": "unknown",
            "vulnerability_reason": f"Agent error: {str(e)}",
            "jira_ac_met": False,
            "scope_creep_detected": False,
            "risk_score": 80,
            "tier": "HIGH",
            "test_filename": "test_fallback.py",
            "test_code": "def test_agent_fallback():\n    assert False, 'Gatekeeper LLM audit failed to generate tests'\n",
        }
