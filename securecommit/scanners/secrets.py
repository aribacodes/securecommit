import math
import re
from collections import Counter
from typing import List
from securecommit.models import Finding, StagedContext

# Layer 1: High-confidence provider token signatures
TOKEN_PATTERNS = [
    ("SEC-AWS-KEY", "AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("SEC-GH-TOKEN", "GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b")),
    ("SEC-GH-FINE", "GitHub Fine-Grained Token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,})\b")),
    ("SEC-OPENAI-STRIPE", "API Secret Key (sk- prefix)", re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b")),
    ("SEC-SLACK-TOKEN", "Slack Bot/User Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("SEC-PRIV-KEY", "Private Key Header", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
]

# Layer 2: Sensitive variable assignment context
ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|password|passwd|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']([^"'\s]{16,})["']"""
)

# Common false-positive placeholder values to skip
ALLOWLIST_SUBSTRINGS = (
    "example", "your_", "placeholder", "changeme", "dummy", "sample", "xxxx", "<", "{"
)


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def redact_secret(value: str) -> str:
    """Mask sensitive values so SecureCommit never leaks secrets in reports."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}{'*' * min(len(value) - 6, 12)}{value[-2:]}"


def scan_secrets(context: StagedContext) -> List[Finding]:
    """Scan staged added lines for hardcoded credentials and high-entropy secrets."""
    findings: List[Finding] = []

    for rel_path, sfile in context.files.items():
        for line in sfile.added_lines:
            raw = line.content

            # Skip lines explicitly suppressed by inline triage comment
            if "# securecommit: ignore" in raw or "# nosec" in raw:
                continue

            matched_on_line = False

            # 1. Check known token prefixes
            for rule_id, label, pattern in TOKEN_PATTERNS:
                match = pattern.search(raw)
                if match:
                    secret_val = match.group(1)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category="SECRET",
                            severity="CRITICAL",
                            file_path=rel_path,
                            line_number=line.line_number,
                            code_snippet=raw.strip().replace(secret_val, redact_secret(secret_val)),
                            message=f"Hardcoded {label} detected in staged diff.",
                            remediation="Remove the credential, revoke/rotate it immediately, and load it from an environment variable or secret manager.",
                        )
                    )
                    matched_on_line = True
                    break

            if matched_on_line:
                continue

            # 2. Check variable context + Shannon entropy
            assign_match = ASSIGNMENT_RE.search(raw)
            if assign_match:
                var_name, candidate = assign_match.group(1), assign_match.group(2)
                if any(word in candidate.lower() for word in ALLOWLIST_SUBSTRINGS):
                    continue

                entropy = shannon_entropy(candidate)
                if entropy >= 3.8:
                    findings.append(
                        Finding(
                            rule_id="SEC-HIGH-ENTROPY",
                            category="SECRET",
                            severity="HIGH",
                            file_path=rel_path,
                            line_number=line.line_number,
                            code_snippet=raw.strip().replace(candidate, redact_secret(candidate)),
                            message=f"High-entropy string (H={entropy:.2f}) assigned to sensitive variable '{var_name}'.",
                            remediation="Move this value to a .env file (gitignored) or inject it via CI/CD secrets.",
                        )
                    )

    return findings