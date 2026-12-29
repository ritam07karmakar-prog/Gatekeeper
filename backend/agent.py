import os
import json
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel

load_dotenv()

# Initialize the official Google GenAI client (works with AQ. and AIza keys)
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

# 1. Enforce strict JSON output structure using Pydantic
class AdversarialAudit(BaseModel):
    title: str
    risky_function: str
    vulnerability_reason: str
    risk_score: int
    tier: str  # "CRITICAL", "HIGH", or "LOW RISK"
    test_filename: str
    test_code: str

def generate_adversarial_test(pr_diff: str, file_content: str, filename: str) -> dict:
    """
    Reads a GitHub PR diff + full file content, spots risky logic,
    and generates a runnable pytest script designed to break edge cases.
    """
    prompt = f"""
You are a ruthless, senior security and QA engineer auditing a Pull Request.
Analyze the PR diff and the full file content below.

Target File: {filename}

--- PR DIFF ---
{pr_diff}

--- FULL FILE CONTENT ---
{file_content}

Your job:
1. Identify the primary changed or newly added function.
2. Determine if there are edge cases, boundary bugs (like division by zero, negative numbers, None/empty inputs), or security flaws (like SQL injection).
3. Write a standalone, runnable `pytest` file that imports the function from `{filename.replace('.py', '')}` and tests both normal behavior and hostile/adversarial boundary inputs.
4. Make sure the `pytest` assertions reflect what SHOULD happen safely (e.g., if `active_cycle_days=0`, a safe billing function should return `0` or raise `ValueError`, NOT crash with an unhandled `ZeroDivisionError`; if a SQL query builder receives `' OR '1'='1`, it must NOT interpolate raw quotes).
5. Assign a realistic `risk_score` (0-100) and `tier` ("CRITICAL", "HIGH", or "LOW RISK").
"""

    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=AdversarialAudit,
            temperature=0.2,  # Low temperature for deterministic, valid Python code
        ),
    )

    return json.loads(response.text)
