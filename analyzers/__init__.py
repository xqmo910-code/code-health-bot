"""Temel analiz sınıfları — Severity, Issue, AnalysisResult, BaseAnalyzer."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from utils.metrics import SEVERITY_WEIGHTS, calculate_asymptotic_score


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IssueCategory(Enum):
    QUALITY = "quality"
    SECURITY = "security"
    PERFORMANCE = "performance"
    TEST = "test"
    DUPLICATION = "duplication"
    DEPENDENCY = "dependency"
    STYLE = "style"
    MAINTAINABILITY = "maintainability"


@dataclass
class Issue:
    file_path: str
    line_number: int
    column: int = 1
    message: str = ""
    severity: Severity = Severity.LOW
    category: IssueCategory = IssueCategory.QUALITY
    code_snippet: str = ""
    suggestion: str = ""
    rule_id: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.line_number, int) or self.line_number < 1:
            self.line_number = 1
        if not isinstance(self.column, int) or self.column < 1:
            self.column = 1

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file_path, "line": self.line_number,
                "column": self.column, "message": self.message,
                "severity": self.severity.value, "category": self.category.value,
                "snippet": self.code_snippet, "suggestion": self.suggestion,
                "rule": self.rule_id}


@dataclass
class AnalysisResult:
    analyzer_name: str
    issues: List[Issue] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    files_analyzed: int = 0
    execution_time: float = 0.0

    @property
    def score(self) -> float:
        if not self.issues or self.files_analyzed == 0:
            return 100.0
        penalty = sum(SEVERITY_WEIGHTS.get(i.severity.value, 0) for i in self.issues)
        return calculate_asymptotic_score(self.files_analyzed, penalty)

    @property
    def summary(self) -> Dict[str, int]:
        summary = {s.value: 0 for s in Severity}
        for issue in self.issues:
            summary[issue.severity.value] += 1
        return summary

    def add_issue(self, issue: Issue):
        self.issues.append(issue)

    def add_metric(self, key: str, value: Any):
        self.metrics[key] = value

    def to_dict(self) -> Dict[str, Any]:
        return {"analyzer": self.analyzer_name, "score": round(self.score, 2),
                "summary": self.summary,
                "issues": [i.to_dict() for i in self.issues],
                "metrics": self.metrics, "files_analyzed": self.files_analyzed,
                "execution_time": round(self.execution_time, 3)}


class BaseAnalyzer(ABC):
    def __init__(self):
        self.name: str = "BaseAnalyzer"
        self.description: str = "Temel analiz sınıfı"
        self.category: IssueCategory = IssueCategory.QUALITY

    @abstractmethod
    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        pass

    def _count_indent(self, line: str) -> int:
        return len(line) - len(line.lstrip())

    def _is_comment(self, line: str, comment_chars: tuple = ('#', '//')):
        stripped = line.strip()
        if not stripped:
            return False
        if stripped.startswith('/*'):
            return True
        return any(stripped.startswith(c) for c in comment_chars)

    def _is_empty(self, line: str) -> bool:
        return len(line.strip()) == 0

    def _get_function_name(self, line: str) -> Optional[str]:
        import re as _re
        for pattern in (
            r'\b(?:async\s+)?def\s+(\w+)',
            r'\bfunction\s+(\w+)',
            r'\bfunc\s+(?:\([^)]*\)\s*)?(\w+)\s*\(',
            r'\bfn\s+(\w+)',
            r'\b(?:public|private|protected|internal|static|final|virtual|async|pub(?:\([^)]*\))?)\s+(?:[\w<>\[\],.?]+\s+)+(\w+)\s*\(',
            r'(\w+)\s*\([^)]*\)\s*(?:->[^{]+)?\{',
        ):
            match = _re.search(pattern, line)
            if match:
                name = match.group(1)
                if name not in ('if', 'for', 'while', 'switch', 'catch', 'else', 'return', 'with'):
                    return name
        return None

    @staticmethod
    def _is_pattern_line(line: str) -> bool:
        import re as _re
        stripped = line.strip()
        if _re.match(r"""^[a-zA-Z_]\w*\s*=\s*r['"]""", stripped):
            return True
        if _re.match(r"""\(?\s*r['"]""", stripped):
            return True
        if _re.match(r"""^['"]\s*""", stripped) and stripped.endswith(("',", "'", '",', '"')):
            return True
        return False
