# Code Health Bot

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://python.org)
[![Platform: Linux | Windows](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-success.svg)](#installation)
[![Zero Core Dependencies](https://img.shields.io/badge/Core%20Dependencies-Zero-orange.svg)](#installation)
[![CI](https://github.com/xqmo910-code/code-health-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/xqmo910-code/code-health-bot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A zero-dependency static code analyzer, security scanner, and REST API written in Python. Scans projects across **23+ programming languages** by default, catches security risks, dependency vulnerabilities (with version comparison), and code smells, enforces CI/CD quality gates, and generates **HTML, JSON, and SARIF 2.1.0** reports on **Linux and Windows**.

## Analyzers

| Analyzer | What It Checks |
|----------|----------------|
| **Code Quality** | Function length, cyclomatic complexity, parameter count, nesting depth, style issues |
| **Security** | Hardcoded secrets, `eval`/`exec`, `shell=True`, unsafe deserialization, SQL injection, weak crypto, path traversal, JS/PHP injection patterns (never skips user `config.py`, `client.py`, or `tests/`) |
| **Performance** | N+1 query patterns in loops, string concatenation in loops, wildcard imports, inefficient loops |
| **Test Coverage** | Source-to-test file mapping, test function counts, assertion ratio analysis |
| **Duplication** | Rabin-Karp intra-file & cross-file duplication + Jaccard function similarity |
| **Dependencies** | Automatic manifest discovery (`requirements*.txt`, `package.json`, `pyproject.toml`, `Pipfile`, etc.), version-aware CVE matching, unpinned packages, circular/unused imports |

### Language Coverage

- **Scanned by default (23+ languages):** Python, JavaScript, TypeScript, Java, Go, Rust, Ruby, PHP, C#, C, C++, Swift, Kotlin, Scala, Shell/Bash, PowerShell, SQL, Vue, Svelte, Dart, Lua, R, Perl. Override anytime with `--extensions .py,.go` or `.codehealth.json`.
- **Analysis depth:** Static AST-level inspection is deepest for **Python** and **JavaScript/TypeScript**; cross-language static analyzers (secrets, security patterns, complexity/length, duplication, dependency manifests) run across all 23+ languages out of the box. Optional `--llm` mode analyzes any supported language via OpenAI, Anthropic, Google Gemini, Groq, DeepSeek, OpenRouter, or local Ollama.

## Quick Start

### Linux (Debian / Ubuntu / Fedora / Arch)

```bash
# Instant zero-dependency scan
python3 main.py /path/to/project --format html,json,sarif

# Optional virtual environment (for REST API server & pytest)
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api,yaml]"

# Launch REST API server (prints ephemeral API key if API_KEY is not set)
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

# Launch REST API server (prints ephemeral API key if API_KEY is not set)
.\run_api.bat --host 127.0.0.1 --port 8000
```

## CLI Examples

```bash
# Run all 6 analyzers and generate HTML, JSON, and SARIF reports
python3 main.py . --format html,json,sarif

# Run specific analyzers
python3 main.py . --analyzers security,quality

# Only analyze git-changed files and enforce a CI quality gate
python3 main.py . --diff HEAD~1 --fail-on high --format sarif --quiet

# Compare against a previous scan (trend report)
python3 main.py . --compare-with ./reports/.last-scan.json

# Scan only specific languages
python3 main.py . --extensions .py,.ts

# Optional LLM-powered analysis (copy .env.example to .env first)
python3 main.py . --llm --llm-provider ollama --llm-model llama3.1
```

## REST API & Security

Copy `.env.example` to `.env` to configure settings (or export environment variables directly):

```bash
cp .env.example .env
./run_api.sh --host 127.0.0.1 --port 8000
```

Security defaults enforced out of the box:

- **Authentication required:** `/scan` and `/config` require `X-API-Key: <key>` or `Authorization: Bearer <key>` (configured via `API_KEY` / `CODE_HEALTH_API_KEY`; `python -m api.server` / `run_api.sh` generates and prints a random ephemeral key if unset).
- **Safe network binding:** Binds to `127.0.0.1` by default. Binding to non-loopback addresses (e.g. `0.0.0.0`) is refused unless a strong `API_KEY` is explicitly set.
- **No wildcard CORS & CSRF protection:** Cross-origin requests are blocked by default; foreign `Origin`/`Referer` headers are rejected with `403` and `POST /scan` requires `Content-Type: application/json`. Allow specific origins explicitly via `API_ALLOWED_ORIGINS`.
- **Path sandboxing:** Scans are restricted to `API_ALLOWED_SCAN_ROOTS` (defaults to the working directory) and reports can only be written inside `API_REPORTS_DIR` (defaults to `./reports`). Arbitrary paths and `..` traversal return `403`.

| Endpoint | Auth | Description |
|----------|------|-------------|
| `GET /health` | Public | Server status and available analyzers |
| `GET /config` | Required | Default analyzer configuration and severity weights |
| `POST /scan` | Required | Run full scan inside allowed roots and return results + reports |
| `GET /docs` | Public (local) | Interactive OpenAPI / Swagger UI |

Example authenticated request:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"target": ".", "formats": ["html", "json", "sarif"]}'
```

## GitHub Actions Integration

Add this workflow to **any repository** (works without `main.py` in your repo):

```yaml
name: Code Health Scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "git+https://github.com/xqmo910-code/code-health-bot.git"
      - run: code-health-bot . --format sarif --output ./results --fail-on critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && hashFiles('results/health-report.sarif') != ''
        with:
          sarif_file: ./results/health-report.sarif
```

*Zero-pip alternative:* clone the tool into a hidden directory inside the runner:

```yaml
      - run: |
          git clone --depth 1 https://github.com/xqmo910-code/code-health-bot.git .chb
          python .chb/main.py . --format sarif --output ./results --fail-on critical
```

## Tests

```bash
python3 test_all.py
python3 -m pytest tests/ -v
make test
```

## Security Note

Never commit `.env` to version control. `.env` is listed in `.gitignore`; use `.env.example` as a template and set a strong random `API_KEY` before exposing the API beyond `127.0.0.1`.

## License

MIT License — free for personal and commercial use. See [LICENSE](LICENSE).
