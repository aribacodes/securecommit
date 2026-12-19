import pytest
from securecommit.models import Finding, StagedContext, StagedFile, StagedLine
from securecommit.policy import evaluate_findings
from securecommit.reporter import format_markdown_report
from securecommit.scanners.config_audit import scan_configs
from securecommit.scanners.secrets import redact_secret, scan_secrets, shannon_entropy


def _make_context(path: str, lines: list[str], is_config: bool = False) -> StagedContext:
    ctx = StagedContext(repo_root=".")
    ctx.files[path] = StagedFile(
        path=path,
        added_lines=[StagedLine(line_number=i + 1, content=line) for i, line in enumerate(lines)],
        is_config=is_config,
    )
    return ctx


def test_secret_scanner_catches_aws_and_redacts():
    ctx = _make_context("app.py", ['AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'])
    findings = scan_secrets(ctx)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-AWS-KEY"
    assert findings[0].severity == "CRITICAL"
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].code_snippet
    assert "AKIA" in findings[0].code_snippet


def test_secret_scanner_catches_high_entropy_and_ignores_placeholders():
    ctx = _make_context(
        "config.py",
        [
            'api_key = "x9K2mP8qR4vW7zN1cB5tY0uL3"',
            'db_password = "your_placeholder_password_here"',
            'secret = "x9K2mP8qR4vW7zN1cB5tY0uL3"  # securecommit: ignore test fixture',
        ],
    )
    findings = scan_secrets(ctx)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-HIGH-ENTROPY"
    assert findings[0].line_number == 1


def test_shannon_entropy_and_redaction():
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("x9K2mP8qR4vW7zN1cB5tY0uL3") > 3.8
    assert redact_secret("short") == "****"
    assert redact_secret("ghp_1234567890abcdef").startswith("ghp_")


def test_config_auditor_flags_docker_root_and_debug():
    ctx = _make_context(
        "Dockerfile",
        [
            "FROM python:3.11-slim",
            "USER root",
            "ENV DEBUG=True",
            "ENV DEBUG=False  # nosec",
        ],
        is_config=True,
    )
    findings = scan_configs(ctx)
    rule_ids = {f.rule_id for f in findings}
    assert "CFG-DOCKER-ROOT" in rule_ids
    assert "CFG-DEBUG-TRUE" in rule_ids
    assert len(findings) == 2


def test_policy_engine_splits_blocking_and_warnings(tmp_path):
    policy_file = tmp_path / ".securecommit.yml"
    policy_file.write_text("fail_on:\n  - CRITICAL\n  - HIGH\nwarn_on:\n  - MEDIUM\nignore_rules:\n  - LOW-NOISE\n")

    findings = [
        Finding("SEC-AWS-KEY", "SECRET", "CRITICAL", "a.py", 1, "x", "msg", "fix"),
        Finding("CFG-BIND-ALL", "CONFIG", "MEDIUM", "b.yml", 2, "x", "msg", "fix"),
        Finding("LOW-NOISE", "CONFIG", "LOW", "c.yml", 3, "x", "msg", "fix"),
    ]
    blocking, warnings = evaluate_findings(findings, str(tmp_path))
    assert len(blocking) == 1
    assert blocking[0].rule_id == "SEC-AWS-KEY"
    assert len(warnings) == 1
    assert warnings[0].rule_id == "CFG-BIND-ALL"


def test_markdown_report_clean_and_flagged():
    assert "No secrets, SAST vulnerabilities" in format_markdown_report([], [])
    blocking = [Finding("SEC-AWS-KEY", "SECRET", "CRITICAL", "a.py", 1, "x", "AWS key leaked", "Rotate key")]
    md = format_markdown_report(blocking, [])
    assert "`BLOCK`" in md
    assert "`SEC-AWS-KEY`" in md