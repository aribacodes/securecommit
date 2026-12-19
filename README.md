# SecureCommit

A fast, shift-left **pre-commit and CI/CD security assistant** built in Python. SecureCommit inspects only staged Git diffs to catch hardcoded secrets, insecure coding patterns, vulnerable dependencies, and container/config misconfigurations—blocking risky commits locally before they ever reach GitHub.

## Features

* **Staged-Diff Engine (`GitPython`)**: Scans only newly added lines (`+`) in staged diffs to eliminate legacy noise and keep commits fast.
* **3-Layer Secret Scanner**: Combines provider token signatures (`AKIA`, `ghp_`, `sk-`, `xox*`, private keys), variable-context matching, and **Shannon entropy** ($H \ge 3.8$) with automatic redaction so secrets are never leaked in logs.
* **Custom Semgrep SAST Rules**: 6 high-signal OWASP-aligned rules targeting `eval`/`exec` injection, SQL string formatting, `verify=False` TLS bypasses, weak hashes (MD5/SHA1), hardcoded JWT secrets, and unsafe deserialization.
* **Batch Dependency Scanning (`OSV API`)**: Parses staged `requirements.txt` and `package.json` manifests and queries `api.osv.dev/v1/querybatch` in a single request (fails open gracefully when offline).
* **Configuration & Container Auditor**: Flags `USER root`, `privileged: true`, `DEBUG=True`, `0.0.0.0` bindings, and insecure HTTP endpoints.
* **Policy Engine (`.securecommit.yml`)**: Configurable `fail_on` / `warn_on` severity gates, rule ignoring, and inline `# securecommit: ignore` / `# nosec` suppression.
* **CycloneDX v1.5 SBOM Export (`--sbom`)**: Automatically generates `sbom.json` for staged manifests.
* **Optional AI Remediation (`--ai-fix`)**: Suggests concise secure code patches via Gemini for non-secret findings (`SECRET` findings are strictly excluded).
* **Dual-Mode CI/CD Integration**: GitHub Actions workflow (`ci-report`) posts formatted Markdown triage tables directly on Pull Requests.

##  Performance Benchmarks

Benchmarked locally on **20 staged files (1,000 added lines)** using `benchmarks/run_benchmarks.py`:

| Scanner | Avg Latency | Findings |
| :--- | :--- | :--- |
| **Secrets (Entropy)** | **5.18 ms** | 280 |
| **Config Auditor** | **2.20 ms** | 140 |

*Combined local regex/entropy/config overhead: **~7.38 ms** per 1,000 added lines.*

## Quick Start

```bash
git clone [https://github.com/aribacodes/securecommit.git](https://github.com/aribacodes/securecommit.git)
cd securecommit
python -m venv .venv
.venv\Scripts\activate      # Windows
pip install -e ".[dev]"

## USAGE

# Install the automatic Git pre-commit hook
securecommit install-hook

# Manually scan staged changes
securecommit scan

# Scan + export CycloneDX SBOM
securecommit scan --sbom

# Generate a GitHub PR-ready Markdown report
securecommit ci-report --output securecommit-report.md


##TESTING
pytest tests/ -v

##ARCHITECTURE
securecommit/
├── cli.py                 # Typer CLI entry point (scan, install-hook, ci-report)
├── git_diff.py            # GitPython staged diff parser & file classifier
├── models.py              # Unified Finding & StagedContext dataclasses
├── policy.py              # .securecommit.yml severity gate & suppression engine
├── reporter.py            # Rich terminal table & Markdown PR report formatters
├── ai_remediator.py       # Optional Gemini fix generator (secrets excluded)
└── scanners/
    ├── secrets.py         # Signatures + context + Shannon entropy + redaction
    ├── sast_semgrep.py    # Semgrep JSON runner with custom YAML rules
    ├── sca_osv.py         # Batch OSV API client + CycloneDX SBOM generator
    └── config_audit.py    # Dockerfile, YAML, and .env misconfig auditor