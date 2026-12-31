"""Konfigürasyon — JSON/YAML/TOML desteği, sıfır zorunlu bağımlılık."""

import json
import os
from dataclasses import dataclass, field, fields
from typing import List, Optional


@dataclass
class QualityConfig:
    max_function_lines: int = 50
    max_file_lines: int = 500
    max_complexity: int = 10
    max_parameters: int = 5
    max_nesting_depth: int = 8
    max_loc: int = 1000


@dataclass
class SecurityConfig:
    extra_secret_patterns: List[str] = field(default_factory=list)
    check_weak_crypto: bool = True
    check_sql_injection: bool = True
    check_path_traversal: bool = True


@dataclass
class PerformanceConfig:
    n_plus_one_enabled: bool = True
    max_loop_query_depth: int = 2
    check_wildcard_imports: bool = True
    check_string_concat_in_loop: bool = True


@dataclass
class DuplicationConfig:
    similarity_threshold: float = 0.85
    min_block_size: int = 6
    window_size: int = 4


@dataclass
class TestConfig:
    test_file_patterns: List[str] = field(default_factory=lambda: [
        'test_*', '*_test', '*.spec.*', '*_spec.*', '*_tests.*'])
    test_function_patterns: List[str] = field(default_factory=lambda: [
        'test_*', '*_test'])
    low_coverage_threshold: float = 0.3


DEPENDENCY_FILE_PATTERNS: List[str] = [
    'requirements.txt', 'requirements*.txt', 'package.json',
    'setup.py', 'setup.cfg', 'Pipfile', 'pyproject.toml',
    'Cargo.toml', 'go.mod', 'Gemfile', 'composer.json',
]

# 23+ programming languages scanned by default
DEFAULT_EXTENSIONS: List[str] = [
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".java", ".go", ".rs", ".rb", ".php", ".cs",
    ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp",
    ".swift", ".kt", ".kts", ".scala", ".sh", ".bash",
    ".ps1", ".sql", ".vue", ".svelte", ".dart", ".lua", ".r", ".pl",
]


@dataclass
class DependencyConfig:
    dependency_files: List[str] = field(default_factory=lambda: list(DEPENDENCY_FILE_PATTERNS))


@dataclass
class APIConfig:
    api_key: Optional[str] = None
    allowed_origins: List[str] = field(default_factory=list)
    allowed_scan_roots: List[str] = field(default_factory=list)
    reports_dir: str = "./reports"
    allow_auto_llm: bool = False


@dataclass
class AnalysisConfig:
    target_directory: str = "."
    extensions: List[str] = field(default_factory=lambda: list(DEFAULT_EXTENSIONS))
    exclude_dirs: List[str] = field(default_factory=lambda: [
        "node_modules", "__pycache__", ".git", ".venv",
        "venv", "env", ".env", "dist", "build",
        ".next", ".nuxt", "vendor", "target",
        ".tox", ".eggs", "*.egg-info"])
    exclude_files: List[str] = field(default_factory=lambda: [
        "*.min.js", "*.min.css", "*.map",
        "package-lock.json", "yarn.lock", "poetry.lock",
        "*.pyc", "*.pyo"])
    active_analyzers: List[str] = field(default_factory=lambda: [
        "quality", "security", "performance",
        "test", "duplication", "dependency"])
    report_format: str = "html"
    output_directory: str = "./reports"
    max_file_size: int = 25 * 1024 * 1024
    fail_on: Optional[str] = None
    diff_ref: Optional[str] = None
    parallel: int = 0
    # LLM/API modu
    use_llm: bool = False
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None
    llm_api_base: Optional[str] = None
    llm_max_file_chars: int = 12000
    quality: QualityConfig = field(default_factory=QualityConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    performance: PerformanceConfig = field(default_factory=PerformanceConfig)
    duplication: DuplicationConfig = field(default_factory=DuplicationConfig)
    test: TestConfig = field(default_factory=TestConfig)
    dependency: DependencyConfig = field(default_factory=DependencyConfig)
    api: APIConfig = field(default_factory=APIConfig)


_SUB_CONFIG_MAP = {
    'quality': QualityConfig, 'security': SecurityConfig,
    'performance': PerformanceConfig, 'duplication': DuplicationConfig,
    'test': TestConfig, 'dependency': DependencyConfig, 'api': APIConfig,
}
_TOP_LEVEL_FIELDS = {f.name for f in fields(AnalysisConfig)}


def load_config_file(path: str) -> dict:
    """JSON, YAML veya TOML yapılandırma dosyasını yükle."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Yapılandırma dosyası bulunamadı: {path}")
    ext = os.path.splitext(path)[1].lower()
    if ext == '.json':
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    if ext in ('.yml', '.yaml'):
        try:
            import yaml
        except ImportError as exc:
            raise ImportError("pyyaml yükleyin: pip install pyyaml") from exc
        with open(path, encoding='utf-8') as f:
            return yaml.safe_load(f) or {}
    if ext == '.toml':
        try:
            import tomllib
        except ModuleNotFoundError:
            try:
                import tomli as tomllib
            except ImportError as exc:
                raise ImportError("tomli yükleyin: pip install tomli") from exc
        with open(path, 'rb') as f:
            return tomllib.load(f)
    raise ValueError(f"Desteklenmeyen format: {ext} (JSON/YAML/TOML)")


def apply_config_file(base: AnalysisConfig, data: dict) -> AnalysisConfig:
    """Yüklenen sözlükten AnalysisConfig'i güncelle."""
    for key, value in data.items():
        if key in _SUB_CONFIG_MAP and isinstance(value, dict):
            sub_cls = _SUB_CONFIG_MAP[key]
            current = getattr(base, key)
            setattr(base, key, sub_cls(**{
                k: v for k, v in value.items() if hasattr(current, k)}))
        elif key in _TOP_LEVEL_FIELDS:
            setattr(base, key, value)
    return base


def auto_load_config(target_dir: str) -> Optional[str]:
    """Hedef dizinde .codehealth.* yapılandırma dosyası arar."""
    for name in ('.codehealth.json', '.codehealth.yml',
                 '.codehealth.yaml', '.codehealth.toml'):
        path = os.path.join(target_dir, name)
        if os.path.isfile(path):
            return path
    return None


def get_default_config() -> AnalysisConfig:
    return AnalysisConfig()
