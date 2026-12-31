"""
Code Health Bot REST API — FastAPI HTTP sunucusu.

Endpointler:
  GET  /              → API dokümantasyonuna yönlendir
  GET  /health        → Sağlık kontrolü
  GET  /config        → Varsayılan yapılandırma bilgisi (auth gerekli)
  POST /scan          → Proje tara ve rapor üret (auth gerekli)

Güvenlik:
  - Varsayılan olarak kimlik doğrulama zorunludur (API_KEY / X-API-Key veya Bearer).
  - CORS varsayılan olarak kapalıdır (API_ALLOWED_ORIGINS ile açıkça açılmalıdır).
  - Yabancı Origin/Referer istekleri (CSRF) engellenir.
  - Tarama hedefleri API_ALLOWED_SCAN_ROOTS, rapor çıktıları API_REPORTS_DIR ile sınırlıdır.

Başlatma:
  python -m api.server
  # veya
  ./run_api.sh --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
import sys
import time
from pathlib import Path as _Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

# Proje kökünü sys.path'e ekle (farklı dizinden python3 api/server.py ile çalıştırıldığında da çalışsın)
_PROJECT_ROOT = str(_Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# ── .env auto-load ───────────────────────────────────────────────
_DOTENV_LOADED = False
try:
    _env_file = _Path(_PROJECT_ROOT) / ".env"
    if _env_file.is_file():
        with open(_env_file, encoding="utf-8-sig") as _f:
            for _line in _f:
                _line = _line.strip()
                if not _line or _line.startswith("#") or "=" not in _line:
                    continue
                _key, _, _val = _line.partition("=")
                _key = _key.strip()
                _val = _val.strip().strip('"').strip("'")
                # Örnek/placeholder anahtarları geçerli anahtar olarak yükleme
                if "your-" in _val.lower() or "your_" in _val.lower():
                    continue
                if _key and _key not in os.environ:
                    os.environ[_key] = _val
        _DOTENV_LOADED = True
except Exception:
    pass

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from api.models import (
    AnalyzerResult,
    ConfigInfo,
    ErrorDetail,
    HealthResponse,
    OverallSummary,
    ReportFormat,
    ScanRequest,
    ScanResponse,
)

from config import AnalysisConfig
from engine import generate_reports, run_analysis, should_fail
from utils.colors import Colors
from utils.metrics import SEVERITY_WEIGHTS

# ── Logging ──────────────────────────────────────────────────────

logger = logging.getLogger("code-health-bot.api")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "testclient"})
_BLOCKED_SYSTEM_ROOTS = frozenset({
    "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/lib",
    "c:\\windows", "c:\\windows\\system32",
})
_ALLOWED_CONFIG_EXTS = (".json", ".yml", ".yaml", ".toml")
_EPHEMERAL_API_KEY: Optional[str] = None


def _clean_secret(val: Optional[str]) -> str:
    if not val:
        return ""
    cleaned = val.strip().strip('"').strip("'")
    low = cleaned.lower()
    if any(tok in low for tok in ("your-", "your_", "change-me", "change_me")):
        return ""
    return cleaned


def _get_configured_api_key() -> str:
    """Ortamdan veya süreç içi geçici anahtardan API anahtarını al."""
    env_key = _clean_secret(os.environ.get("CODE_HEALTH_API_KEY")) or _clean_secret(os.environ.get("API_KEY"))
    if env_key:
        return env_key
    return _EPHEMERAL_API_KEY or ""


def _is_unauthenticated_explicitly_allowed() -> bool:
    """Yalnızca loopback dinlemede ve açık opt-in ile kimlik doğrulamayı kapatmaya izin ver."""
    return os.environ.get("API_ALLOW_UNAUTHENTICATED", "0").strip().lower() in ("1", "true", "yes")


def _get_allowed_origins() -> List[str]:
    """İzin verilen CORS origin listesi (varsayılan: boş — her siteye izin verilmez)."""
    raw = os.environ.get("API_ALLOWED_ORIGINS", "").strip()
    if not raw:
        return []
    origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return origins


def _get_allowed_hosts() -> List[str]:
    raw = os.environ.get("API_ALLOWED_HOSTS", "").strip()
    if not raw:
        return ["127.0.0.1", "localhost", "[::1]", "testserver"]
    return [h.strip() for h in raw.split(",") if h.strip()]


def _split_paths_env(raw: str) -> List[str]:
    paths: List[str] = []
    for chunk in raw.replace(";", os.pathsep).split(os.pathsep):
        chunk = chunk.strip()
        if chunk:
            paths.append(chunk)
    return paths


def _get_allowed_scan_roots() -> List[str]:
    """API üzerinden taranmasına izin verilen kök dizinler (varsayılan: çalışma dizini)."""
    raw = os.environ.get("API_ALLOWED_SCAN_ROOTS", "").strip() or os.environ.get("API_SCAN_ROOT", "").strip()
    if raw:
        return [os.path.realpath(p) for p in _split_paths_env(raw) if os.path.isdir(p)]
    return [os.path.realpath(os.getcwd())]


def _get_reports_dir() -> str:
    """Raporların yazılmasına izin verilen tek kök dizin."""
    raw = os.environ.get("API_REPORTS_DIR", "").strip()
    if raw:
        return os.path.realpath(raw)
    return os.path.realpath(os.path.join(os.getcwd(), "reports"))


def _is_within_root(path: str, root: str) -> bool:
    try:
        real_path = os.path.realpath(path)
        real_root = os.path.realpath(root)
        return os.path.commonpath([real_path, real_root]) == real_root
    except ValueError:
        return False


def _is_blocked_system_path(real_path: str) -> bool:
    norm = os.path.realpath(real_path).lower()
    for blocked in _BLOCKED_SYSTEM_ROOTS:
        if norm == blocked or norm.startswith(blocked + os.sep):
            return True
    return False


def _extract_origin_host(origin_url: str) -> Optional[str]:
    try:
        parsed = urlparse(origin_url)
        if parsed.scheme not in ("http", "https"):
            return None
        return (parsed.hostname or "").lower()
    except Exception:
        return None


def _is_origin_allowed(origin_value: str) -> bool:
    """Sadece loopback veya açıkça API_ALLOWED_ORIGINS ile tanımlanmış origin'lere izin ver."""
    allowed = _get_allowed_origins()
    normalized = origin_value.strip().rstrip("/")
    if normalized in [a.rstrip("/") for a in allowed]:
        return True
    host = _extract_origin_host(normalized)
    return host in _LOOPBACK_HOSTS and host != "testclient"


def _extract_request_api_key(request: Request) -> str:
    x_api_key = request.headers.get("x-api-key", "").strip()
    if x_api_key:
        return x_api_key
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _is_loopback_client(request: Request) -> bool:
    client = request.client
    if not client:
        return False
    return (client.host or "").lower() in _LOOPBACK_HOSTS


def verify_api_key(request: Request) -> None:
    """Korumalı endpoint'ler (/scan, /config) için sıkı kimlik doğrulama."""
    configured_key = _get_configured_api_key()
    provided_key = _extract_request_api_key(request)

    if configured_key:
        if not provided_key or not hmac.compare_digest(provided_key, configured_key):
            raise HTTPException(
                status_code=401,
                detail="Geçersiz veya eksik API anahtarı (X-API-Key veya Authorization: Bearer gerekli).",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return

    # API_KEY tanımlı değilse varsayılan olarak kimlik doğrulama zorunludur
    if _is_unauthenticated_explicitly_allowed() and _is_loopback_client(request):
        return

    raise HTTPException(
        status_code=401,
        detail=(
            "Kimlik doğrulama gerekli. API_KEY ortam değişkenini ayarlayın "
            "veya sunucuyu 'python -m api.server' / './run_api.sh' ile başlatın."
        ),
        headers={"WWW-Authenticate": "Bearer"},
    )


# ── FastAPI uygulaması ───────────────────────────────────────────

app = FastAPI(
    title="Code Health Bot API",
    description=(
        "Kapsamlı kod sağlık analizi REST API'si. "
        "Statik ve LLM tabanlı analiz, HTML/JSON/SARIF rapor çıktısı."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# Host header koruması (DNS rebinding saldırılarına karşı)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=_get_allowed_hosts(),
)

# CORS — varsayılan olarak KAPALI; yalnızca API_ALLOWED_ORIGINS belirtilirse eklenir
_configured_origins = _get_allowed_origins()
if _configured_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_configured_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key", "Authorization"],
    )


@app.middleware("http")
async def _security_guard(request: Request, call_next):
    """Yabancı Origin/Referer (CSRF), content-type ve tarayıcı kaynaklı saldırıları engelle."""
    origin = request.headers.get("origin")
    if origin and not _is_origin_allowed(origin):
        return JSONResponse(
            status_code=403,
            content=ErrorDetail(
                error="forbidden_origin",
                detail="Bu origin için API erişimine izin verilmiyor.",
            ).model_dump(),
        )

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        referer = request.headers.get("referer")
        if referer and not _is_origin_allowed(referer):
            return JSONResponse(
                status_code=403,
                content=ErrorDetail(
                    error="forbidden_referer",
                    detail="Bu referer üzerinden yapılan isteklere izin verilmiyor.",
                ).model_dump(),
            )
        content_type = request.headers.get("content-type", "").lower()
        if not content_type.startswith("application/json"):
            return JSONResponse(
                status_code=415,
                content=ErrorDetail(
                    error="unsupported_media_type",
                    detail="İstek gövdesi application/json olmalıdır.",
                ).model_dump(),
            )

    response = await call_next(request)
    configured_origins = _get_allowed_origins()
    if origin and configured_origins and origin.strip().rstrip("/") in [o.rstrip("/") for o in configured_origins]:
        response.headers["Access-Control-Allow-Origin"] = origin.strip().rstrip("/")
        response.headers["Vary"] = "Origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


# ── Yol doğrulama / sandbox yardımcıları ────────────────────────


def _resolve_scan_target(raw_target: str) -> str:
    """Tarama hedefinin izin verilen köklerden biri içinde olduğunu doğrula."""
    allowed_roots = _get_allowed_scan_roots()
    candidate = raw_target
    if not os.path.isabs(candidate):
        base = allowed_roots[0] if allowed_roots else os.getcwd()
        candidate = os.path.join(base, candidate)
    real_target = os.path.realpath(candidate)

    if _is_blocked_system_path(real_target):
        raise HTTPException(
            status_code=403,
            detail="Sistem dizinlerinin taranmasına izin verilmiyor.",
        )
    if not os.path.isdir(real_target):
        raise HTTPException(
            status_code=404,
            detail=f"Hedef dizin bulunamadı: {raw_target}",
        )
    if not any(_is_within_root(real_target, root) for root in allowed_roots):
        raise HTTPException(
            status_code=403,
            detail=(
                "Hedef dizin izin verilen tarama kökleri dışında. "
                "Gerekirse API_ALLOWED_SCAN_ROOTS ortam değişkenini ayarlayın."
            ),
        )
    return real_target


def _resolve_report_output_dir(raw_output: Optional[str]) -> str:
    """Rapor çıktısının yalnızca API_REPORTS_DIR içine yazılmasını garanti et."""
    base_dir = _get_reports_dir()
    if not raw_output or raw_output.strip() in ("", ".", "./reports", "reports"):
        return base_dir

    cleaned = raw_output.strip()
    if os.path.isabs(cleaned):
        candidate = os.path.realpath(cleaned)
    else:
        candidate = os.path.realpath(os.path.join(base_dir, cleaned))

    if not _is_within_root(candidate, base_dir):
        raise HTTPException(
            status_code=403,
            detail=(
                "Rapor çıktı dizini API_REPORTS_DIR dışına yazılamaz. "
                "Gerekirse API_REPORTS_DIR ortam değişkenini ayarlayın."
            ),
        )
    return candidate


def _resolve_config_file(raw_config: str) -> str:
    """Özel config dosyasının izin verilen kök içinde ve geçerli uzantıda olduğunu doğrula."""
    allowed_roots = _get_allowed_scan_roots()
    candidate = raw_config
    if not os.path.isabs(candidate):
        base = allowed_roots[0] if allowed_roots else os.getcwd()
        candidate = os.path.join(base, candidate)
    real_cfg = os.path.realpath(candidate)

    if _is_blocked_system_path(real_cfg) or not any(_is_within_root(real_cfg, root) for root in allowed_roots):
        raise HTTPException(
            status_code=403,
            detail="Yapılandırma dosyası izin verilen dizinlerin dışında.",
        )
    if not real_cfg.lower().endswith(_ALLOWED_CONFIG_EXTS) or not os.path.isfile(real_cfg):
        raise HTTPException(
            status_code=400,
            detail="Geçersiz yapılandırma dosyası (.json, .yml, .yaml veya .toml olmalı).",
        )
    return real_cfg


# ── Yardımcılar ──────────────────────────────────────────────────


def _build_config(req: ScanRequest) -> AnalysisConfig:
    """ScanRequest → AnalysisConfig dönüşümü."""
    analyzer_names = [a.value for a in req.analyzers]
    format_str = ",".join(f.value for f in req.formats)
    safe_target = _resolve_scan_target(req.target)
    safe_output = _resolve_report_output_dir(req.output_directory)

    config = AnalysisConfig(
        target_directory=safe_target,
        active_analyzers=analyzer_names,
        report_format=format_str,
        output_directory=safe_output,
    )

    if req.extensions:
        config.extensions = [e.strip() for e in req.extensions.split(",") if e.strip()]

    if req.options.diff_ref:
        config.diff_ref = req.options.diff_ref

    if req.options.fail_on:
        config.fail_on = req.options.fail_on.value

    if req.options.parallel:
        config.parallel = req.options.parallel

    # LLM — sadece açıkça istenirse veya API_ALLOW_AUTO_LLM=1 ise etkinleşir
    llm_explicit = req.llm.enabled is True
    llm_forbidden = req.llm.enabled is False
    allow_auto_llm = os.environ.get("API_ALLOW_AUTO_LLM", "0").strip().lower() in ("1", "true", "yes")
    if llm_explicit:
        config.use_llm = True
        config.llm_provider = req.llm.provider.value
        if req.llm.model:
            config.llm_model = req.llm.model
        if req.llm.api_key:
            config.llm_api_key = req.llm.api_key
        if req.llm.api_base:
            config.llm_api_base = req.llm.api_base
        config.llm_max_file_chars = req.llm.max_file_chars
    elif not llm_forbidden and allow_auto_llm and os.environ.get("LLM_API_KEY"):
        config.use_llm = True
        config.llm_provider = os.environ.get("LLM_PROVIDER", "custom")
        if os.environ.get("LLM_MODEL"):
            config.llm_model = os.environ["LLM_MODEL"]
        config.llm_api_key = os.environ["LLM_API_KEY"]
        if os.environ.get("LLM_API_BASE"):
            config.llm_api_base = os.environ["LLM_API_BASE"]
        logger.info("🔑 .env'den LLM anahtarı algılandı, otomatik LLM modu aktif")

    if req.options.config_file:
        from config import apply_config_file, load_config_file
        safe_cfg = _resolve_config_file(req.options.config_file)
        try:
            data = load_config_file(safe_cfg)
            config = apply_config_file(config, data)
            # Config dosyası output_directory veya target_directory'i sandbox dışına taşıyamasın
            config.target_directory = safe_target
            config.output_directory = safe_output
            logger.info("Özel yapılandırma yüklendi: %s", safe_cfg)
        except Exception as e:
            raise HTTPException(
                status_code=400,
                detail=f"Yapılandırma dosyası yüklenemedi: {e}",
            )

    return config


def _build_summary(results: Dict[str, Any], total_time: float, llm_mode: bool) -> OverallSummary:
    """Analiz sonuçlarından genel özet oluştur."""
    weights = {
        "Quality": 0.25, "Security": 0.30, "Performance": 0.15,
        "Test Coverage": 0.15, "Duplication": 0.10, "Dependencies": 0.05,
    }
    analyzer_scores: Dict[str, float] = {}
    breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_issues = 0
    total_files = 0

    for name, data in results.items():
        analyzer_scores[name] = data.get("score", 0)
        total_files = max(total_files, data.get("files_analyzed", 0))
        for issue in data.get("issues", []):
            total_issues += 1
            sev = issue.get("severity", "low")
            breakdown[sev] = breakdown.get(sev, 0) + 1

    overall = sum(analyzer_scores.get(n, 100) * w for n, w in weights.items())

    return OverallSummary(
        overall_score=round(overall, 1),
        total_issues=total_issues,
        total_files=total_files,
        execution_time=round(total_time, 2),
        breakdown=breakdown,
        analyzers=analyzer_scores,
        llm_mode=llm_mode,
    )


def _check_llm_available() -> bool:
    """LLM modülünün kullanılabilir olup olmadığını kontrol et."""
    try:
        from ai.client import create_client  # noqa: F401
        return True
    except ImportError:
        return False


# ── Exception handler ────────────────────────────────────────────


@app.exception_handler(Exception)
async def _global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Yakalanmamış hataları JSON olarak döndür (iç detayları sızdırmadan)."""
    logger.exception("İstek işlenirken hata: %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content=ErrorDetail(
            error="internal_error",
            detail="İstek işlenirken beklenmeyen bir hata oluştu.",
        ).model_dump(),
    )


# ── Endpointler ──────────────────────────────────────────────────


@app.get("/", include_in_schema=False)
async def _root():
    """API dokümantasyonuna yönlendir."""
    return RedirectResponse(url="/docs")


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    """Sunucu durumunu ve kullanılabilir analizörleri döndür."""
    return HealthResponse(
        status="ok",
        version="1.0.0",
        llm_available=_check_llm_available(),
        available_analyzers=[
            "quality", "security", "performance",
            "test", "duplication", "dependency",
        ],
    )


@app.get("/config", response_model=ConfigInfo, tags=["System"], dependencies=[Depends(verify_api_key)])
async def get_config():
    """Varsayılan API yapılandırmasını döndür (kimlik doğrulama gerekli)."""
    return ConfigInfo(
        default_analyzers=[
            "quality", "security", "performance",
            "test", "duplication", "dependency",
        ],
        default_formats=["html", "json", "sarif"],
        default_output_dir="./reports",
        severity_weights={
            k: v for k, v in SEVERITY_WEIGHTS.items()
        },
    )


@app.post("/scan", response_model=ScanResponse, tags=["Analysis"], dependencies=[Depends(verify_api_key)])
async def scan_project(req: ScanRequest):
    """
    Bir projeyi tara ve kod sağlık raporunu döndür (kimlik doğrulama gerekli).
    """
    Colors.disable()

    total_start = time.time()
    safe_target = _resolve_scan_target(req.target)
    logger.info("Tarama başladı: %s", safe_target)

    try:
        config = _build_config(req)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Yapılandırma hatası: {e}",
        )

    try:
        results = run_analysis(config.target_directory, config)
    except SystemExit:
        raise HTTPException(
            status_code=500,
            detail="Analiz çalıştırılamadı.",
        )
    except Exception:
        logger.exception("Analiz sırasında beklenmeyen hata")
        raise HTTPException(
            status_code=500,
            detail="Analiz sırasında bir hata oluştu.",
        )

    if not results:
        raise HTTPException(
            status_code=404,
            detail="Analiz edilecek dosya bulunamadı.",
        )

    project_name = os.path.basename(os.path.abspath(config.target_directory))
    report_paths: list[str] = []
    try:
        generate_reports(results, config, project_name)
        for fmt in req.formats:
            ext = "sarif" if fmt == ReportFormat.SARIF else fmt.value
            path = os.path.join(config.output_directory, f"health-report.{ext}")
            if os.path.exists(path):
                report_paths.append(os.path.abspath(path))
    except Exception as e:
        logger.warning("Rapor üretimi hatası: %s", e)

    total_time = time.time() - total_start
    analyzer_results: Dict[str, AnalyzerResult] = {}
    for name, data in results.items():
        analyzer_results[name] = AnalyzerResult.from_engine_result(name, data)

    summary = _build_summary(results, total_time, config.use_llm)
    logger.info(
        "Tarama tamamlandı: %s — skor=%.1f, sorun=%d, süre=%.2fs",
        project_name, summary.overall_score, summary.total_issues, total_time,
    )

    if config.fail_on and should_fail(results, config.fail_on):
        raise HTTPException(
            status_code=409,
            detail=(
                f"CI kalite kapısı başarısız: {config.fail_on.upper()} "
                f"ve üzeri {summary.breakdown.get(config.fail_on, 0)} sorun tespit edildi."
            ),
        )

    return ScanResponse(
        status="completed",
        project=project_name,
        summary=summary,
        results=analyzer_results,
        reports=report_paths,
    )


def validate_bind_security(host: str) -> str:
    """Loopback dışına bağlanırken API_KEY zorunluluğunu doğrula; gerekirse geçici anahtar üret."""
    global _EPHEMERAL_API_KEY
    if host.lower() not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        if not _get_configured_api_key():
            raise SystemExit(
                "❌ Güvenlik hatası: Sunucu loopback (127.0.0.1) dışına bağlanıyor ancak "
                "API_KEY tanımlanmamış. Başlatmadan önce API_KEY ortam değişkenini ayarlayın."
            )
        return _get_configured_api_key()
    if not _get_configured_api_key() and not _is_unauthenticated_explicitly_allowed():
        _EPHEMERAL_API_KEY = secrets.token_urlsafe(24)
        return _EPHEMERAL_API_KEY
    return _get_configured_api_key()


# ── Doğrudan çalıştırma desteği ──────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("API_HOST", "127.0.0.1")
    port = int(os.environ.get("API_PORT", "8000"))
    reload = os.environ.get("API_RELOAD", "").lower() in ("1", "true", "yes")

    active_key = validate_bind_security(host)
    print(f"\n🚀 Code Health Bot API başlatılıyor: http://{host}:{port}")
    print(f"   Dokümantasyon: http://{host}:{port}/docs")
    if active_key:
        print(f"   🔑 API Key (X-API-Key): {active_key}")
    print()

    uvicorn.run(
        "api.server:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )
