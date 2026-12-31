# 🩺 Code Health Bot

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://python.org)
[![Platform: Linux | Windows](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-success.svg)](#installation)
[![Zero Core Dependencies](https://img.shields.io/badge/Core%20Dependencies-Zero-orange.svg)](#installation)
[![Tests: 64/64 Passing](https://img.shields.io/badge/Tests-64%2F64-brightgreen.svg)](#tests)
[![CI](https://github.com/xqmo910-code/code-health-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/xqmo910-code/code-health-bot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Static Code Analysis · Security Scanning · Performance Auditing · Duplication Detection · Test Coverage · Dependency Management**

**Code Health Bot** is a zero-dependency static code analysis engine and REST API written in Python. Scan entire projects across **20+ programming languages**, catch security risks and code smells, enforce CI/CD quality gates, and generate rich **HTML, JSON, and SARIF 2.1.0** reports — all out of the box on **Linux and Windows**.

*6 güçlü analiz motoru, FastAPI REST sunucusu, opsiyonel LLM destekli analiz ve GitHub Code Scanning (SARIF 2.1.0) çıktısı sunan kapsamlı kod sağlık analiz aracı.*

---

## ✨ Key Features / Özellikler

| Analyzer | What It Detects |
|----------|-----------------|
| 📊 **Code Quality** | Function length, cyclomatic complexity, parameter count, nesting depth, style issues |
| 🔒 **Security** | Hardcoded secrets, `eval`/`exec`, `shell=True`, unsafe deserialization, SQL injection, weak crypto, path traversal |
| ⚡ **Performance** | N+1 query patterns in loops, string concatenation in loops, wildcard imports, unnecessary loops |
| 🧪 **Test Coverage** | Source-to-test file mapping, test function counts, assertion ratio analysis |
| 🔄 **Duplication** | Rabin-Karp intra-file & cross-file code duplication + Jaccard function similarity |
| 📦 **Dependencies** | Unpinned packages, known CVE matching, circular imports, unused imports |

- **Zero Required Dependencies** — Core CLI runs with standard library only.
- **Three Report Formats** — Responsive dark-theme **HTML**, structured **JSON**, and **SARIF 2.1.0** for GitHub Code Scanning.
- **CI/CD Quality Gate** — Fail pipelines cleanly with `--fail-on critical|high|medium|low` or `--diff HEAD~1`.
- **REST API Server** — Optional FastAPI service (`/health`, `/config`, `/scan`) with interactive Swagger UI (`/docs`).
- **Optional LLM Mode** — Pluggable OpenAI, Anthropic, Google Gemini, Groq, DeepSeek, OpenRouter, and local Ollama analyzers.
- **Cross-Platform** — Verified on Linux (Debian/Ubuntu/Fedora/Arch) and Windows (PowerShell/CMD), with GitHub Actions CI matrix for both OSes.

---

## 🚀 Quick Start / Hızlı Başlangıç

### Linux (Debian / Ubuntu / Fedora / Arch)

```bash
# Instant zero-dependency scan
python3 main.py /path/to/project --format html,json,sarif

# Optional virtual environment (for API server & pytest)
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api,yaml]"

# Launch REST API server
./run_api.sh --host 127.0.0.1 --port 8000
```

### Windows (PowerShell / CMD)

```powershell
# Instant zero-dependency scan
python main.py C:\path\to\project --format html,json,sarif

# Optional virtual environment
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev,api,windows,yaml]"

# Launch REST API server
.\run_api.bat --host 127.0.0.1 --port 8000
```

---

## 💻 CLI Examples / Komut Satırı

```bash
# Run all 6 analyzers and generate HTML, JSON, and SARIF reports
python3 main.py . --format html,json,sarif

# Run specific analyzers
python3 main.py . --analyzers security,quality

# Only analyze git-changed files and enforce a CI quality gate
python3 main.py . --diff HEAD~1 --fail-on high --format sarif --quiet

# Compare against a previous scan (trend report)
python3 main.py . --compare-with ./reports/.last-scan.json

# Optional LLM-powered analysis (requires .env — copy .env.example to .env)
python3 main.py . --llm --llm-provider ollama --llm-model llama3.1
```

---

## 🌐 REST API / FastAPI Sunucusu

```bash
cp .env.example .env
./run_api.sh --host 127.0.0.1 --port 8000
```

- `GET /health` — Server status and available analyzers
- `GET /config` — Default analyzer configuration and severity weights
- `POST /scan` — Run full scan and return structured results + generated reports
- `GET /docs` — Interactive OpenAPI / Swagger UI

---

## 🔄 GitHub Actions Integration

```yaml
name: Code Health Scan
on: [push, pull_request]
jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: python main.py . --format sarif --output ./results --fail-on critical
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: ./results/health-report.sarif }
```

---

## 🧪 Tests

```bash
# Run full suite (64 tests)
python3 test_all.py
python3 -m pytest tests/ -v
make test
```

**64 automated tests (41 core + 23 LLM)** covering analyzers, config loaders (JSON/YAML/TOML), scanner, git diff, report generators, LLM client/prompts, and end-to-end CLI pipelines.

---

## 🔒 Security Note

Never commit `.env` to version control. `.env` is listed in `.gitignore`; use `.env.example` as a template.

---

## 📄 License

MIT License — free for personal and commercial use. See [LICENSE](LICENSE).
