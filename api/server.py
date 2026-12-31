"""
Code Health Bot REST API — FastAPI HTTP sunucusu.

Endpointler:
  GET  /              → API dokümantasyonuna yönlendir
  GET  /health        → Sağlık kontrolü
  GET  /config        → Varsayılan yapılandırma bilgisi
  POST /scan          → Proje tara ve rapor üret

Başlatma:
  uvicorn api.server:app --host 0.0.0.0 --port 8000
  # veya
  python -m api.server
"""

from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path as _Path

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
from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from api.models import (
    AnalyzerResult,
    ConfigInfo,
    ErrorDetail,
    HealthResponse,
    OverallSummary,
    ReportFormat,
    ScanRequest,
    ScanResponse,
    Severity,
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

# CORS — tüm origin'lere izin ver (geliştirme için)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Yardımcılar ──────────────────────────────────────────────────


def _build_config(req: ScanRequest) -> AnalysisConfig:
    """ScanRequest → AnalysisConfig dönüşümü."""
    # Analizör isimlerini string listesine çevir
    analyzer_names = [a.value for a in req.analyzers]
    format_str = ",".join(f.value for f in req.formats)

    config = AnalysisConfig(
        target_directory=req.target,
        active_analyzers=analyzer_names,
        report_format=format_str,
        output_directory=req.output_directory,
    )

    # Ek seçenekler
    if req.extensions:
        config.extensions = req.extensions.split(",")

    if req.options.diff_ref:
        config.diff_ref = req.options.diff_ref

    if req.options.fail_on:
        config.fail_on = req.options.fail_on.value

    if req.options.parallel:
        config.parallel = req.options.parallel

    # LLM
    llm_explicit = req.llm.enabled is True
    llm_forbidden = req.llm.enabled is False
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
    elif not llm_forbidden and os.environ.get("LLM_API_KEY"):
        # İstekte llm.enabled belirtilmemişse (None) ama .env'de API key varsa
        # otomatik LLM moduna geç
        config.use_llm = True
        config.llm_provider = os.environ.get("LLM_PROVIDER", "custom")
        if os.environ.get("LLM_MODEL"):
            config.llm_model = os.environ["LLM_MODEL"]
        config.llm_api_key = os.environ["LLM_API_KEY"]
        if os.environ.get("LLM_API_BASE"):
            config.llm_api_base = os.environ["LLM_API_BASE"]
        logger.info("🔑 .env'den LLM anahtarı algılandı, otomatik LLM modu aktif")

    # Özel config dosyası
    if req.options.config_file:
        from config import apply_config_file, load_config_file
        try:
            data = load_config_file(req.options.config_file)
            config = apply_config_file(config, data)
            logger.info("Özel yapılandırma yüklendi: %s", req.options.config_file)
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
    """Yakalanmamış hataları JSON olarak döndür."""
    logger.exception("İstek işlenirken hata: %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content=ErrorDetail(
            error="internal_error",
            detail=str(exc),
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


@app.get("/config", response_model=ConfigInfo, tags=["System"])
async def get_config():
    """Varsayılan API yapılandırmasını döndür."""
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


@app.post("/scan", response_model=ScanResponse, tags=["Analysis"])
async def scan_project(req: ScanRequest):
    """
    Bir projeyi tara ve kod sağlık raporunu döndür.

    Tüm analizörleri çalıştırır, HTML/JSON/SARIF raporlarını üretir
    ve yapılandırılmış sonuçları JSON olarak döndürür.

    LLM modu (`llm.enabled: true`) ile statik analiz yerine seçilen
    LLM sağlayıcısı üzerinden analiz yapılır.
    """
    # Scoped terminal renklerini kapat
    Colors.disable()

    total_start = time.time()
    logger.info("Tarama başladı: %s", req.target)

    try:
        config = _build_config(req)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Yapılandırma hatası: {e}",
        )

    # ── Analizi çalıştır ──────────────────────────────────────
    try:
        results = run_analysis(config.target_directory, config)
    except SystemExit as e:
        raise HTTPException(
            status_code=500,
            detail=f"Analiz başarısız: {e}",
        )
    except Exception as e:
        logger.exception("Analiz sırasında beklenmeyen hata")
        raise HTTPException(
            status_code=500,
            detail=f"Analiz hatası: {e}",
        )

    if not results:
        raise HTTPException(
            status_code=404,
            detail="Analiz edilecek dosya bulunamadı.",
        )

    # ── Raporları üret ────────────────────────────────────────
    project_name = os.path.basename(os.path.abspath(req.target))
    report_paths: list[str] = []
    try:
        # Orijinal dizine yazmamak için geçici olarak output_dir'i değiştir
        generate_reports(results, config, project_name)
        for fmt in req.formats:
            ext = "sarif" if fmt == ReportFormat.SARIF else fmt.value
            path = os.path.join(req.output_directory, f"health-report.{ext}")
            if os.path.exists(path):
                report_paths.append(os.path.abspath(path))
    except Exception as e:
        logger.warning("Rapor üretimi hatası: %s", e)

    # ── Yanıtı oluştur ────────────────────────────────────────
    total_time = time.time() - total_start
    analyzer_results: Dict[str, AnalyzerResult] = {}
    for name, data in results.items():
        analyzer_results[name] = AnalyzerResult.from_engine_result(name, data)

    summary = _build_summary(results, total_time, config.use_llm)
    logger.info(
        "Tarama tamamlandı: %s — skor=%.1f, sorun=%d, süre=%.2fs",
        project_name, summary.overall_score, summary.total_issues, total_time,
    )

    # CI fail-on kontrolü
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


# ── Doğrudan çalıştırma desteği ──────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("API_HOST", "127.0.0.1")
    port = int(os.environ.get("API_PORT", "8000"))
    reload = os.environ.get("API_RELOAD", "").lower() in ("1", "true", "yes")

    print(f"\n🚀 Code Health Bot API başlatılıyor: http://{host}:{port}")
    print(f"   Dokümantasyon: http://{host}:{port}/docs\n")

    uvicorn.run(
        "api.server:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )
