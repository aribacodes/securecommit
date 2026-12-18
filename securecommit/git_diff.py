import re
from pathlib import Path
from typing import List
from git import Repo, InvalidGitRepositoryError, NULL_TREE
from securecommit.models import StagedContext, StagedFile, StagedLine

MANIFEST_NAMES = {"requirements.txt", "package.json", "pyproject.toml", "pom.xml"}
CONFIG_EXTENSIONS = {".yml", ".yaml", ".env", ".tf"}
CONFIG_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env"}

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _classify_file(rel_path: str) -> tuple[bool, bool]:
    p = Path(rel_path)
    is_manifest = p.name in MANIFEST_NAMES
    is_config = (
        p.name in CONFIG_NAMES
        or p.name.startswith(".env.")
        or p.suffix.lower() in CONFIG_EXTENSIONS
    )
    return is_manifest, is_config


def _parse_added_lines(patch_text: str) -> List[StagedLine]:
    added: List[StagedLine] = []
    current_new_line = 0

    for raw_line in patch_text.splitlines():
        hunk_match = HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_new_line = int(hunk_match.group(1))
            continue

        if current_new_line == 0:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added.append(StagedLine(line_number=current_new_line, content=raw_line[1:]))
            current_new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        else:
            current_new_line += 1

    return added


def get_staged_context(repo_path: str = ".") -> StagedContext:
    try:
        repo = Repo(repo_path, search_parent_directories=True)
    except InvalidGitRepositoryError as exc:
        raise RuntimeError(f"Not inside a valid Git repository: {repo_path}") from exc

    repo_root = str(Path(repo.working_tree_dir).resolve())
    context = StagedContext(repo_root=repo_root)

    if repo.head.is_valid():
        diffs = repo.index.diff("HEAD", create_patch=True, R=True)
    else:
        diffs = repo.index.diff(NULL_TREE, create_patch=True)

    for diff_item in diffs:
        if diff_item.deleted_file:
            continue

        rel_path = diff_item.b_path or diff_item.a_path
        if not rel_path:
            continue

        try:
            patch_text = diff_item.diff.decode("utf-8", errors="replace")
        except Exception:
            continue

        is_manifest, is_config = _classify_file(rel_path)
        added_lines = _parse_added_lines(patch_text)

        context.files[rel_path] = StagedFile(
            path=rel_path,
            added_lines=added_lines,
            is_manifest=is_manifest,
            is_config=is_config,
        )

    return context