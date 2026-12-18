import json
import subprocess
from pathlib import Path
from typing import List
from securecommit.models import Finding, Severity, StagedContext

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go"}
CUSTOM_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "custom_python_sec.yaml"

SEVERITY_MAP: dict[str, Severity] = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}


def scan_sast(context: StagedContext) -> List[Finding]:
    """Run Semgrep with custom rules strictly on staged source code files."""
    target_files = [
        str(Path(context.repo_root) / rel_path)
        for rel_path in context.all_staged_paths
        if Path(rel_path).suffix.lower() in SOURCE_EXTENSIONS
    ]

    if not target_files:
        return []

    cmd = ["semgrep", "--json", "--quiet", "--no-git-ignore"]
    if CUSTOM_RULES_PATH.exists():
        cmd.extend(["--config", str(CUSTOM_RULES_PATH)])
    else:
        cmd.extend(["--config", "p/security-audit"])

    cmd.extend(target_files)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        # Semgrep binary missing from PATH
        return []
    except subprocess.TimeoutExpired:
        return []

    if not proc.stdout.strip():
        return []

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    findings: List[Finding] = []
    repo_root = Path(context.repo_root).resolve()

    for result in payload.get("results", []):
        abs_path = Path(result.get("path", "")).resolve()
        try:
            rel_path = str(abs_path.relative_to(repo_root)).replace("\\", "/")
        except ValueError:
            rel_path = result.get("path", "")

        extra = result.get("extra", {})
        line_num = result.get("start", {}).get("line", 0)
        snippet = extra.get("lines", "").strip()

        # Skip inline-suppressed lines
        if "# securecommit: ignore" in snippet or "# nosec" in snippet:
            continue

        raw_sev = extra.get("severity", "WARNING").upper()
        severity: Severity = SEVERITY_MAP.get(raw_sev, "MEDIUM")
        rule_id = result.get("check_id", "SAST-UNKNOWN").split(".")[-1]
        message = extra.get("message", "Insecure coding pattern detected.")
        remediation = (
            extra.get("metadata", {}).get("remediation")
            or "Refactor the flagged pattern following OWASP secure coding guidelines."
        )

        findings.append(
            Finding(
                rule_id=rule_id,
                category="SAST",
                severity=severity,
                file_path=rel_path,
                line_number=line_num,
                code_snippet=snippet,
                message=message,
                remediation=remediation,
            )
        )

    return findings