"""
Pydantic modelleri — Code Health Bot REST API request/response şemaları.
"""

from __future__ import annotations

import copy
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ── Severity & categories ────────────────────────────────────────


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SeverityOrder(int, Enum):
    """CI fail-on threshold ordering."""
    critical = 4
    high = 3
    medium = 2
    low = 1
    info = 0


class AnalyzerName(str, Enum):
    QUALITY = "quality"
    SECURITY = "security"
    PERFORMANCE = "performance"
    TEST = "test"
    DUPLICATION = "duplication"
    DEPENDENCY = "dependency"


class ReportFormat(str, Enum):
    HTML = "html"
    JSON = "json"
    SARIF = "sarif"


class LLMProvider(str, Enum):
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GOOGLE = "google"
    GROQ = "groq"
    DEEPSEEK = "deepseek"
    OPENROUTER = "openrouter"
    OLLAMA = "ollama"
    CUSTOM = "custom"


# ── Request models ───────────────────────────────────────────────


class LLMOptions(BaseModel):
    """LLM/API tabanlı analiz yapılandırması."""
    enabled: Optional[bool] = None  # None = auto-detect (.env varsa LLM), True = zorla LLM, False = statik
    provider: LLMProvider = LLMProvider.CUSTOM
    model: Optional[str] = None
    api_key: Optional[str] = None
    api_base: Optional[str] = None
    max_file_chars: int = Field(default=12000, ge=1000, le=100000)


class ScanOptions(BaseModel):
    """Ek tarama seçenekleri."""
    diff_ref: Optional[str] = Field(
        default=None,
        description="Git referansı (HEAD~1, main, commit hash) — sadece değişen dosyalar",
    )
    parallel: int = Field(default=0, ge=0, le=64, description="İş parçacığı sayısı (0=sıralı)")
    fail_on: Optional[Severity] = Field(
        default=None,
        description="Bu seviye ve üzerinde sorun varsa HTTP 409 döndür",
    )
    config_file: Optional[str] = Field(
        default=None,
        description="Özel yapılandırma dosyası yolu (.json/.yml)",
    )


class ScanRequest(BaseModel):
    """POST /scan — bir projeyi taramak için istek gövdesi."""
    target: str = Field(
        ...,
        min_length=1,
        description="Taranacak proje dizininin mutlak yolu",
    )
    analyzers: List[AnalyzerName] = Field(
        default=[
            AnalyzerName.QUALITY,
            AnalyzerName.SECURITY,
            AnalyzerName.PERFORMANCE,
            AnalyzerName.TEST,
            AnalyzerName.DUPLICATION,
            AnalyzerName.DEPENDENCY,
        ],
        min_length=1,
    )
    extensions: Optional[str] = Field(
        default=None,
        description="Virgülle ayrılmış dosya uzantıları (.py,.js)",
        examples=[".py,.js,.ts"],
    )
    formats: List[ReportFormat] = Field(
        default=[ReportFormat.HTML, ReportFormat.JSON],
        min_length=1,
    )
    output_directory: str = Field(default="./reports")
    llm: LLMOptions = Field(default_factory=LLMOptions)
    options: ScanOptions = Field(default_factory=ScanOptions)

    @field_validator("target")
    @classmethod
    def _validate_target_not_empty(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Hedef dizin boş olamaz")
        return cleaned

    @field_validator("output_directory")
    @classmethod
    def _validate_output_dir_not_empty(cls, v: str) -> str:
        cleaned = v.strip()
        return cleaned or "./reports"


# ── Response models ──────────────────────────────────────────────


class IssueItem(BaseModel):
    """Tek bir kod sorunu."""
    file: str = Field(description="Dosya yolu (proje köküne göre)")
    line: int = Field(default=1, ge=1)
    column: int = Field(default=1, ge=1)
    severity: Severity
    category: str
    message: str
    suggestion: str = ""
    rule_id: str = ""
    snippet: str = ""


class AnalyzerResult(BaseModel):
    """Bir analizörün sonucu."""
    name: str
    score: float = Field(ge=0.0, le=100.0)
    files_analyzed: int = Field(default=0, ge=0)
    execution_time: float = Field(default=0.0, ge=0.0)
    summary: Dict[str, int] = Field(default_factory=dict)
    issues: List[IssueItem] = Field(default_factory=list)
    metrics: Dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_engine_result(cls, name: str, combined: Dict[str, Any]) -> "AnalyzerResult":
        """engine.py çıktısından AnalyzerResult oluştur."""
        issues = [
            IssueItem(
                file=i.get("file", ""),
                line=i.get("line", 0),
                column=i.get("column", 0),
                severity=Severity(i.get("severity", "low")),
                category=i.get("category", "quality"),
                message=i.get("message", ""),
                suggestion=i.get("suggestion", ""),
                rule_id=i.get("rule", ""),
                snippet=i.get("snippet", ""),
            )
            for i in combined.get("issues", [])
        ]
        return cls(
            name=name,
            score=combined.get("score", 0),
            files_analyzed=combined.get("files_analyzed", 0),
            execution_time=combined.get("execution_time", 0),
            summary=combined.get("summary", {}),
            issues=issues,
            metrics=copy.deepcopy(combined.get("metrics", {})),
        )


class OverallSummary(BaseModel):
    """Taramanın genel özeti."""
    overall_score: float = Field(ge=0.0, le=100.0)
    total_issues: int = Field(default=0, ge=0)
    total_files: int = Field(default=0, ge=0)
    execution_time: float = Field(default=0.0, ge=0.0)
    breakdown: Dict[str, int] = Field(default_factory=dict)
    analyzers: Dict[str, float] = Field(default_factory=dict)
    llm_mode: bool = False


class ScanResponse(BaseModel):
    """POST /scan — başarılı tarama yanıtı."""
    status: str = "completed"
    project: str
    summary: OverallSummary
    results: Dict[str, AnalyzerResult]
    reports: List[str] = Field(default_factory=list)


class ErrorDetail(BaseModel):
    """Hata detayı."""
    error: str
    detail: str = ""


class HealthResponse(BaseModel):
    """GET /health — sağlık kontrolü."""
    status: str = "ok"
    version: str = "1.0.0"
    llm_available: bool = False
    available_analyzers: List[str] = Field(default_factory=list)


class ConfigInfo(BaseModel):
    """GET /config — varsayılan yapılandırma."""
    default_analyzers: List[str]
    default_formats: List[str]
    default_output_dir: str
    severity_weights: Dict[str, int]
