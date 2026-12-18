from dataclasses import dataclass, field
from typing import Dict, List, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Category = Literal["SECRET", "SAST", "SCA", "CONFIG"]


@dataclass
class StagedLine:
    line_number: int
    content: str


@dataclass
class StagedFile:
    path: str
    added_lines: List[StagedLine] = field(default_factory=list)
    is_manifest: bool = False
    is_config: bool = False


@dataclass
class StagedContext:
    repo_root: str
    files: Dict[str, StagedFile] = field(default_factory=dict)

    @property
    def all_staged_paths(self) -> List[str]:
        return list(self.files.keys())

    @property
    def manifest_files(self) -> List[StagedFile]:
        return [f for f in self.files.values() if f.is_manifest]

    @property
    def config_files(self) -> List[StagedFile]:
        return [f for f in self.files.values() if f.is_config]


@dataclass
class Finding:
    rule_id: str
    category: Category
    severity: Severity
    file_path: str
    line_number: int
    code_snippet: str
    message: str
    remediation: str