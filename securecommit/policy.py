from pathlib import Path
from typing import List, Set, Tuple
import yaml
from securecommit.models import Finding

DEFAULT_FAIL_ON: Set[str] = {"CRITICAL", "HIGH"}
DEFAULT_WARN_ON: Set[str] = {"MEDIUM", "LOW"}


def load_policy(repo_root: str) -> Tuple[Set[str], Set[str], Set[str]]:
    """Return (fail_on, warn_on, ignore_rules) from .securecommit.yml or defaults."""
    policy_path = Path(repo_root) / ".securecommit.yml"
    if not policy_path.exists():
        return DEFAULT_FAIL_ON, DEFAULT_WARN_ON, set()

    try:
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return DEFAULT_FAIL_ON, DEFAULT_WARN_ON, set()

    fail_on = {s.upper() for s in data.get("fail_on", DEFAULT_FAIL_ON)}
    warn_on = {s.upper() for s in data.get("warn_on", DEFAULT_WARN_ON)}
    ignore_rules = set(data.get("ignore_rules", []))
    return fail_on, warn_on, ignore_rules


def evaluate_findings(
    findings: List[Finding], repo_root: str
) -> Tuple[List[Finding], List[Finding]]:
    """Split findings into (blocking, warnings) based on repository policy."""
    fail_on, warn_on, ignore_rules = load_policy(repo_root)
    blocking: List[Finding] = []
    warnings: List[Finding] = []

    for f in findings:
        if f.rule_id in ignore_rules:
            continue
        if f.severity in fail_on:
            blocking.append(f)
        elif f.severity in warn_on:
            warnings.append(f)

    return blocking, warnings