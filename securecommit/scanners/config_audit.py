import re
from typing import List
from securecommit.models import Finding, StagedContext

CONFIG_RULES = [
    (
        "CFG-DEBUG-TRUE",
        "HIGH",
        re.compile(r"(?i)\bDEBUG\s*[:=]\s*['\"]?true['\"]?"),
        "Debug mode is enabled in configuration.",
        "Set DEBUG=False in production configs and control it via environment variables.",
    ),
    (
        "CFG-BIND-ALL",
        "MEDIUM",
        re.compile(r"""["']?0\.0\.0\.0["']?"""),
        "Service binds to all network interfaces (0.0.0.0).",
        "Bind to 127.0.0.1 for local services or restrict access behind a reverse proxy/firewall.",
    ),
    (
        "CFG-DOCKER-ROOT",
        "HIGH",
        re.compile(r"(?i)^\s*USER\s+root\b"),
        "Container is explicitly configured to run as root.",
        "Create and switch to a non-root user (e.g., USER appuser) in the Dockerfile.",
    ),
    (
        "CFG-DOCKER-PRIV",
        "CRITICAL",
        re.compile(r"(?i)\bprivileged\s*:\s*true\b"),
        "Docker container runs in privileged mode, granting host-level access.",
        "Remove 'privileged: true' and grant only the specific Linux capabilities required.",
    ),
    (
        "CFG-INSECURE-HTTP",
        "LOW",
        re.compile(r"""["']http://(?!localhost|127\.0\.0\.1)[^"'\s]+["']"""),
        "Unencrypted HTTP endpoint detected in configuration.",
        "Switch the endpoint URL to HTTPS to protect data in transit.",
    ),
]


def scan_configs(context: StagedContext) -> List[Finding]:
    """Audit staged configuration and container files for common misconfigurations."""
    findings: List[Finding] = []

    for sfile in context.config_files:
        for line in sfile.added_lines:
            raw = line.content
            if "# securecommit: ignore" in raw or "# nosec" in raw:
                continue

            for rule_id, severity, pattern, message, remediation in CONFIG_RULES:
                if pattern.search(raw):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category="CONFIG",
                            severity=severity,  # type: ignore[arg-type]
                            file_path=sfile.path,
                            line_number=line.line_number,
                            code_snippet=raw.strip(),
                            message=message,
                            remediation=remediation,
                        )
                    )

    return findings