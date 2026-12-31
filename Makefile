.PHONY: help run venv install-api serve serve-prod test test-verbose lint lint-fix type-check clean

# ── Varsayılanlar ──────────────────────────────────────

PYTHON ?= $(shell command -v python3 >/dev/null 2>&1 && echo python3 || echo python)
VENV_DIR ?= .venv
API_HOST ?= 127.0.0.1
API_PORT ?= 8000
TARGET ?= .
ARGS ?=

help: ## Bu yardım mesajını göster
	@echo "Kullanım:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ── Ortam ──────────────────────────────────────────────

venv: ## Yerel sanal ortam oluştur (.venv)
	$(PYTHON) -m venv $(VENV_DIR)
	$(VENV_DIR)/bin/pip install --upgrade pip

# ── Çalıştırma ──────────────────────────────────────────

run: ## Analiz çalıştır (ör: make run TARGET=.)
	$(PYTHON) main.py $(TARGET) $(ARGS)

# ── API ──────────────────────────────────────────────────

install-api: ## FastAPI bağımlılıklarını aktif/yerel ortama yükle
	@if [ -x "$(VENV_DIR)/bin/pip" ]; then \
		$(VENV_DIR)/bin/pip install "fastapi>=0.100" "uvicorn[standard]>=0.23" "pydantic>=2.0"; \
	else \
		$(PYTHON) -m pip install "fastapi>=0.100" "uvicorn[standard]>=0.23" "pydantic>=2.0"; \
	fi

serve: ## API sunucusunu başlat (.env'den LLM ayarlarını okur)
	bash ./run_api.sh

serve-prod: ## API sunucusunu production modda başlat
	@if [ ! -f .env ]; then cp .env.example .env; fi
	@echo "🚀 Production API başlatılıyor (http://$(API_HOST):$(API_PORT))..."
	@if [ -x "$(VENV_DIR)/bin/python3" ]; then \
		$(VENV_DIR)/bin/python3 -m uvicorn api.server:app --host $(API_HOST) --port $(API_PORT) --log-level warning; \
	else \
		$(PYTHON) -m uvicorn api.server:app --host $(API_HOST) --port $(API_PORT) --log-level warning; \
	fi

# ── Test ────────────────────────────────────────────────

test: ## Tüm testleri çalıştır
	@if [ -x "$(VENV_DIR)/bin/python3" ]; then \
		$(VENV_DIR)/bin/python3 test_all.py; \
	else \
		$(PYTHON) test_all.py; \
	fi

test-verbose: ## Testleri ayrıntılı çalıştır (pytest -v)
	@if [ -x "$(VENV_DIR)/bin/python3" ]; then \
		$(VENV_DIR)/bin/python3 -m pytest tests/ -v; \
	else \
		$(PYTHON) -m pytest tests/ -v; \
	fi

# ── Kalite ──────────────────────────────────────────────

lint: ## Kod kalitesi kontrolü (ruff)
	@command -v ruff >/dev/null 2>&1 || { echo "❌ ruff yüklü değil: pip install ruff"; exit 1; }
	ruff check .
	ruff format --check .

lint-fix: ## Otomatik düzeltmeler uygula
	@command -v ruff >/dev/null 2>&1 || { echo "❌ ruff yüklü değil: pip install ruff"; exit 1; }
	ruff check --fix .
	ruff format .

type-check: ## Tip kontrolü (mypy)
	@command -v mypy >/dev/null 2>&1 || { echo "❌ mypy yüklü değil: pip install mypy"; exit 1; }
	mypy --ignore-missing-imports *.py utils/ analyzers/ reports/

# ── Temizlik ────────────────────────────────────────────

clean: ## Oluşturulan dosyaları temizle
	rm -rf reports/health-report.* reports/.last-scan.json .test-results.log
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -f *.pyc
	rm -rf .mypy_cache .ruff_cache
	rm -rf *.egg-info dist build
