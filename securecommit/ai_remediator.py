import os
from typing import List
import httpx
from securecommit.models import Finding

GEMINI_ENDPOINT = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "gemini-2.5-flash:generateContent"
)


def suggest_ai_fixes(findings: List[Finding]) -> List[Finding]:
    """Attach AI-generated remediation advice to non-secret findings when enabled."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return findings

    with httpx.Client(timeout=10.0) as client:
        for f in findings:
            # Never transmit hardcoded credentials to external LLMs
            if f.category == "SECRET":
                continue

            prompt = (
                f"You are an AppSec engineer. Provide a concise 2-line fix for this "
                f"{f.category} issue ({f.rule_id}):\n"
                f"File: {f.file_path}:{f.line_number}\n"
                f"Code: {f.code_snippet}\n"
                f"Issue: {f.message}\n"
                f"Return only the short remediation advice and secure code snippet."
            )

            try:
                resp = client.post(
                    f"{GEMINI_ENDPOINT}?key={api_key}",
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                resp.raise_for_status()
                candidates = resp.json().get("candidates", [])
                if candidates:
                    text = candidates[0]["content"]["parts"][0]["text"].strip()
                    f.remediation = f"{f.remediation}\n[AI Patch]: {text}"
            except (httpx.HTTPError, KeyError, IndexError):
                continue

    return findings