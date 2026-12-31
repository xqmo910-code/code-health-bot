#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# Code Health Bot API — Linux/macOS başlatma scripti
# ═══════════════════════════════════════════════════════════════════
#
# Kullanım:
#   ./run_api.sh                      # .env varsa onu kullanarak başlat
#   ./run_api.sh --port 9000          # özel port
#   ./run_api.sh --reload             # hot-reload (geliştirme)
#
# .env dosyası yoksa .env.example'dan kopyalar.
# Windows için: run_api.bat
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Python yorumlayıcısını seç (.venv öncelikli) ───────────────────
if [ -x "$SCRIPT_DIR/.venv/bin/python3" ]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python)"
else
    echo "❌ Python 3 bulunamadı."
    exit 1
fi

# ── .env yükle ────────────────────────────────────────────────────
if [ ! -f .env ]; then
    if [ -f .env.example ]; then
        echo "⚠️  .env bulunamadı. .env.example'dan kopyalanıyor..."
        cp .env.example .env
        echo "📝 .env dosyasını düzenleyip API key'inizi girin: nano .env"
        if [ -t 0 ]; then
            echo "   En kolay yol: https://openrouter.ai/keys → key al → .env'e yapıştır"
            echo ""
            read -rp "Devam etmek için ENTER (önce .env'i düzenleyin) veya CTRL+C"
        fi
    fi
fi

# .env'i CRLF güvenli ve bash syntax hatasına düşmeden yükle
if [ -f .env ]; then
    set -a
    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
        line="${raw_line%$'\r'}"
        line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -z "$line" ] || [[ "$line" == \#* ]] || [[ "$line" != *=* ]]; then
            continue
        fi
        key="${line%%=*}"
        val="${line#*=}"
        key="$(printf '%s' "$key" | sed 's/[[:space:]]*$//')"
        val="$(printf '%s' "$val" | sed 's/^[[:space:]]*//')"
        # Baştaki ve sondaki tırnakları temizle
        if [[ "$val" == \"*\" && "$val" == *\" ]]; then
            val="${val:1:${#val}-2}"
        elif [[ "$val" == \'*\' && "$val" == *\' ]]; then
            val="${val:1:${#val}-2}"
        fi
        if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && [ -z "${!key+x}" ]; then
            export "$key=$val"
        fi
    done < .env
    set +a
    echo "✅ .env yüklendi"
    echo "   Provider : ${LLM_PROVIDER:-custom}"
    echo "   Model    : ${LLM_MODEL:-(belirtilmedi)}"
fi

# ── Argümanları işle ──────────────────────────────────────────────
HOST="${API_HOST:-127.0.0.1}"
PORT="${API_PORT:-8000}"
RELOAD=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port|-p) PORT="$2"; shift 2 ;;
        --host|-h) HOST="$2"; shift 2 ;;
        --reload)  RELOAD="--reload"; shift ;;
        *) echo "❌ Bilinmeyen argüman: $1"; exit 1 ;;
    esac
done

# ── Başlat ────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  🚀 Code Health Bot API                             ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║  Adres : http://${HOST}:${PORT}"
echo "║  Doküman: http://${HOST}:${PORT}/docs"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

if [ -n "$RELOAD" ]; then
    exec "$PYTHON_BIN" -m uvicorn api.server:app \
        --host "$HOST" \
        --port "$PORT" \
        --reload \
        --log-level info
else
    exec "$PYTHON_BIN" -m uvicorn api.server:app \
        --host "$HOST" \
        --port "$PORT" \
        --log-level info
fi
