import json
import re
from pathlib import Path
from typing import List, Tuple
import httpx
from securecommit.models import Finding, StagedContext

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)")


def _parse_requirements(file_path: Path) -> List[Tuple[str, str, str, int]]:
    """Return list of (package, version, ecosystem, line_number) from requirements.txt."""
    deps: List[Tuple[str, str, str, int]] = []
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return deps

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = REQ_LINE_RE.match(stripped)
        if match:
            deps.append((match.group(1), match.group(2), "PyPI", idx))
    return deps


def _parse_package_json(file_path: Path) -> List[Tuple[str, str, str, int]]:
    """Return list of (package, version, ecosystem, line_number) from package.json."""
    deps: List[Tuple[str, str, str, int]] = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except (OSError, json.JSONDecodeError):
        return deps

    for section in ("dependencies", "devDependencies"):
        for name, raw_ver in data.get(section, {}).items():
            clean_ver = str(raw_ver).lstrip("^~>=< ")
            if clean_ver and clean_ver[0].isdigit():
                deps.append((name, clean_ver, "npm", 1))
    return deps


def scan_dependencies(context: StagedContext) -> List[Finding]:
    """Batch-query OSV API for known vulnerabilities in staged manifest files."""
    if not context.manifest_files:
        return []

    queries = []
    meta = []  # (rel_path, pkg, version, ecosystem, line_num)

    for sfile in context.manifest_files:
        abs_path = Path(context.repo_root) / sfile.path
        if not abs_path.exists():
            continue

        if abs_path.name == "requirements.txt":
            parsed = _parse_requirements(abs_path)
        elif abs_path.name == "package.json":
            parsed = _parse_package_json(abs_path)
        else:
            parsed = []

        for pkg, ver, eco, line_num in parsed:
            queries.append({"version": ver, "package": {"name": pkg, "ecosystem": eco}})
            meta.append((sfile.path, pkg, ver, eco, line_num))

    if not queries:
        return []

    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(OSV_BATCH_URL, json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])
    except httpx.HTTPError:
        # Fail open gracefully if offline or API is unreachable
        return []

    findings: List[Finding] = []
    for (rel_path, pkg, ver, eco, line_num), res in zip(meta, results):
        vulns = res.get("vulns", [])
        if not vulns:
            continue

        vuln_ids = [v.get("id", "UNKNOWN") for v in vulns[:3]]
        id_summary = ", ".join(vuln_ids)
        extra = f" (+{len(vulns) - 3} more)" if len(vulns) > 3 else ""

        findings.append(
            Finding(
                rule_id=vuln_ids[0],
                category="SCA",
                severity="HIGH",
                file_path=rel_path,
                line_number=line_num,
                code_snippet=f"{pkg}=={ver} ({eco})",
                message=f"Package '{pkg}' ({ver}) has {len(vulns)} known vulnerability(ies): {id_summary}{extra}.",
                remediation=f"Upgrade '{pkg}' to the latest patched version and re-run pip/npm audit.",
            )
        )

    return findings

import uuid
from datetime import datetime, timezone


def generate_sbom(context: StagedContext, output_path: str = "sbom.json") -> Path | None:
    """Export a CycloneDX v1.5 JSON SBOM for dependencies in staged manifest files."""
    if not context.manifest_files:
        return None

    components = []
    seen = set()

    for sfile in context.manifest_files:
        abs_path = Path(context.repo_root) / sfile.path
        if not abs_path.exists():
            continue

        if abs_path.name == "requirements.txt":
            parsed = _parse_requirements(abs_path)
        elif abs_path.name == "package.json":
            parsed = _parse_package_json(abs_path)
        else:
            parsed = []

        for pkg, ver, eco, _ in parsed:
            key = (eco, pkg, ver)
            if key in seen:
                continue
            seen.add(key)
            purl_eco = "pypi" if eco == "PyPI" else "npm"
            components.append(
                {
                    "type": "library",
                    "name": pkg,
                    "version": ver,
                    "purl": f"pkg:{purl_eco}/{pkg}@{ver}",
                }
            )

    if not components:
        return None

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "SecureCommit", "name": "securecommit", "version": "0.1.0"}],
        },
        "components": components,
    }

    target = Path(context.repo_root) / output_path
    target.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return target